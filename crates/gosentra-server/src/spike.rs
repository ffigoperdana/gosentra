//! Temporary, unauthenticated HTTP API for testing against a real agent.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use gosentra_ingest::{AgentDirectory, IngestEvent, LogEvent, RemotedHandle, SendError};
use gosentra_proto::ar::execd_message;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;

/// Events kept in memory; older ones are dropped.
const MAX_EVENTS: usize = 1000;
/// Events returned by one query unless it asks otherwise, and at most.
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 500;
/// Origin name of the active response messages.
const ORIGIN: &str = "gosentra";
/// Component names counted per agent, and the longest one accepted. The names
/// come from the agent, so both are limited.
const MAX_COMPONENTS: usize = 32;
pub const MAX_COMPONENT_LEN: usize = 64;

/// What the API works with.
#[derive(Clone)]
pub struct SpikeState {
    handle: RemotedHandle,
    agents: Arc<AgentDirectory>,
    observed: Arc<Mutex<Observed>>,
}

/// Filled from [`SpikeState::apply`].
#[derive(Default)]
struct Observed {
    /// State messages received, by agent id and component.
    state_rows: HashMap<Arc<str>, BTreeMap<String, u64>>,
    /// Oldest first.
    events: VecDeque<StoredEvent>,
}

struct StoredEvent {
    agent_id: Arc<str>,
    mq: char,
    location: String,
    message: Vec<u8>,
}

impl SpikeState {
    pub fn new(handle: RemotedHandle, agents: Arc<AgentDirectory>) -> SpikeState {
        SpikeState {
            handle,
            agents,
            observed: Arc::default(),
        }
    }

    /// Records what an agent reported.
    pub fn apply(&self, event: IngestEvent) {
        match event {
            IngestEvent::Log(LogEvent {
                agent_id,
                mq,
                location,
                message,
                ..
            }) => self.store_event(StoredEvent {
                agent_id,
                mq,
                location,
                message,
            }),
            IngestEvent::RsyncState {
                agent_id,
                component,
                ..
            } => self.count_state_row(agent_id, component),
        }
    }

    fn store_event(&self, event: StoredEvent) {
        let events = &mut self.lock().events;
        if events.len() == MAX_EVENTS {
            events.pop_front();
        }
        events.push_back(event);
    }

    fn count_state_row(&self, agent_id: Arc<str>, component: String) {
        let mut observed = self.lock();
        let components = observed.state_rows.entry(agent_id).or_default();
        if let Some(rows) = components.get_mut(&component) {
            *rows += 1;
        } else if components.len() < MAX_COMPONENTS && component.len() <= MAX_COMPONENT_LEN {
            components.insert(component, 1);
        }
    }

    /// Never hold the guard across an await.
    fn lock(&self) -> MutexGuard<'_, Observed> {
        // Nothing can panic halfway through a change, so a poisoned lock is
        // still consistent.
        self.observed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub fn router(state: SpikeState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/spike/agents", get(agents))
        .route("/spike/events", get(events))
        .route("/spike/ar", post(active_response))
        .with_state(state)
}

async fn healthz() -> &'static str {
    "ok"
}

#[derive(Serialize)]
struct AgentView {
    id: String,
    name: String,
    connected: bool,
    /// This and what follows is only known of a connected agent.
    last_seen_at: Option<String>,
    version: Option<String>,
    uname: Option<String>,
    state_rows: BTreeMap<String, u64>,
}

/// Every enrolled agent, whether or not it has connected.
async fn agents(State(state): State<SpikeState>) -> Json<Vec<AgentView>> {
    let enrolled = state.agents.list();
    let sessions = state.handle.sessions();
    let observed = state.lock();
    let views = enrolled
        .into_iter()
        .map(|agent| {
            let session = sessions.iter().find(|session| session.agent_id == agent.id);
            let keepalive = session.and_then(|session| session.keepalive.as_ref());
            let state_rows = observed.state_rows.get(&agent.id);
            AgentView {
                id: agent.id.to_string(),
                name: agent.name.to_string(),
                connected: session.is_some(),
                // Only fails for years that do not fit four digits.
                last_seen_at: session.and_then(|s| s.last_seen_at.format(&Rfc3339).ok()),
                version: keepalive.and_then(|info| info.agent_version.clone()),
                uname: keepalive.map(|info| info.uname.clone()),
                state_rows: state_rows.cloned().unwrap_or_default(),
            }
        })
        .collect();
    Json(views)
}

#[derive(Deserialize)]
struct EventQuery {
    mq: Option<char>,
    contains: Option<String>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct EventView {
    agent_id: String,
    mq: char,
    location: String,
    message: String,
}

/// The matching events, newest first.
async fn events(
    State(state): State<SpikeState>,
    Query(query): Query<EventQuery>,
) -> Json<Vec<EventView>> {
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
    let observed = state.lock();
    let views = observed
        .events
        .iter()
        .rev()
        .filter(|event| query.mq.is_none_or(|mq| event.mq == mq))
        .filter_map(|event| {
            let message = String::from_utf8_lossy(&event.message);
            let wanted = query
                .contains
                .as_deref()
                .is_none_or(|text| message.contains(text));
            wanted.then(|| EventView {
                agent_id: event.agent_id.to_string(),
                mq: event.mq,
                location: event.location.clone(),
                message: message.into_owned(),
            })
        })
        .take(limit)
        .collect();
    Json(views)
}

#[derive(Deserialize)]
struct ArRequest {
    agent_id: String,
    command: String,
    srcip: String,
}

#[derive(Serialize)]
struct ArResponse {
    sent: bool,
}

/// Makes a connected agent run an active response command.
async fn active_response(
    State(state): State<SpikeState>,
    Json(request): Json<ArRequest>,
) -> Result<(StatusCode, Json<ArResponse>), StatusCode> {
    // The input is checked before the agent is looked up.
    let srcip: IpAddr = request
        .srcip
        .parse()
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let message = execd_message(ORIGIN, &request.command, srcip)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    state
        .handle
        .send(&request.agent_id, message.into_bytes())
        .map_err(|err| match err {
            SendError::NotConnected => StatusCode::NOT_FOUND,
            // Only an overlong command name gets here.
            SendError::TooLarge => StatusCode::UNPROCESSABLE_ENTITY,
        })?;
    tracing::info!(
        agent_id = ?request.agent_id,
        command = ?request.command,
        %srcip,
        "active response sent"
    );
    Ok((StatusCode::ACCEPTED, Json(ArResponse { sent: true })))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use gosentra_ingest::{AgentDirectory, IngestEvent, QueueLimits, Remoted, RemotedConfig};
    use gosentra_proto::keys::AgentKey;
    use gosentra_proto::secure::encode;
    use gosentra_store::{KeySeal, Store};
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use time::OffsetDateTime;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;
    use tokio::sync::mpsc::UnboundedReceiver;
    use tokio::time::{sleep, timeout};
    use tokio_util::sync::CancellationToken;
    use tower::ServiceExt;

    use super::*;

    struct Fixture {
        _dir: TempDir,
        store: Store,
        agents: Arc<AgentDirectory>,
        state: SpikeState,
        /// Where agents can connect, and what they send.
        addr: SocketAddr,
        events: UnboundedReceiver<IngestEvent>,
    }

    impl Fixture {
        /// State around a running server.
        async fn new() -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join("gosentra.db")).await.unwrap();
            let seal = KeySeal::from_hex(&"a1".repeat(32)).unwrap();
            let agents = AgentDirectory::load(store.clone(), seal).await.unwrap();
            let agents = Arc::new(agents);
            let cfg = RemotedConfig {
                addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                probe_rsync_no_data: false,
                queue: QueueLimits::default(),
                idle_timeout: Duration::from_secs(120),
                dump_frames_dir: None,
            };
            let (remoted, events) = Remoted::bind(cfg, agents.clone()).await.unwrap();
            let state = SpikeState::new(remoted.handle(), agents.clone());
            let addr = remoted.local_addr();
            tokio::spawn(remoted.run(CancellationToken::new()));
            Fixture {
                _dir: dir,
                store,
                agents,
                state,
                addr,
                events,
            }
        }

        async fn enroll(&self, name: &str) -> AgentKey {
            let ttl = Duration::from_secs(3600);
            let new = self
                .store
                .create_token(None, ttl, OffsetDateTime::now_utc());
            let token = new.await.unwrap().token;
            self.agents.enroll(Some(&token), name).await.unwrap()
        }

        fn router(&self) -> Router {
            router(self.state.clone())
        }

        async fn send(&self, request: Request<Body>) -> (StatusCode, String) {
            let response = self.router().oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }

        async fn get(&self, uri: &str) -> (StatusCode, String) {
            self.send(Request::get(uri).body(Body::empty()).unwrap())
                .await
        }

        async fn get_json(&self, uri: &str) -> Value {
            let (status, body) = self.get(uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            serde_json::from_str(&body).unwrap()
        }

        async fn post_ar(&self, agent_id: &str, command: &str, srcip: &str) -> StatusCode {
            let body = json!({"agent_id": agent_id, "command": command, "srcip": srcip});
            let request = Request::post("/spike/ar")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            self.send(request).await.0
        }
    }

    #[tokio::test]
    async fn healthz_is_ok() {
        let fixture = Fixture::new().await;
        assert_eq!(
            fixture.get("/healthz").await,
            (StatusCode::OK, "ok".to_owned())
        );
    }

    #[tokio::test]
    async fn agents_lists_enrolled_but_disconnected() {
        let fixture = Fixture::new().await;
        fixture.enroll("web01").await;

        assert_eq!(
            fixture.get_json("/spike/agents").await,
            json!([{
                "id": "001",
                "name": "web01",
                "connected": false,
                "last_seen_at": null,
                "version": null,
                "uname": null,
                "state_rows": {},
            }])
        );
    }

    #[tokio::test]
    async fn shows_what_a_connected_agent_reports() {
        let mut fixture = Fixture::new().await;
        let key = fixture.enroll("web01").await;
        let mut agent = TcpStream::connect(fixture.addr).await.unwrap();
        let payloads = [
            &b"#!-Linux |web01.example.internal - Wazuh v4.14.12\n"[..],
            b"1:/var/log/test/access.log:GET /gosentra-e2e-1",
            br#"5:syscheck:{"component":"fim_file","type":"state","data":{}}"#,
            br#"5:syscheck:{"component":"fim_file","type":"state","data":{}}"#,
        ];
        for (n, payload) in (1..).zip(payloads) {
            let body = encode(payload, &key.derived(), (0, n), 1).unwrap();
            let msg = [&b"!001!"[..], &body].concat();
            agent.write_u32_le(msg.len() as u32).await.unwrap();
            agent.write_all(&msg).await.unwrap();
        }
        for _ in 0..3 {
            let event = timeout(Duration::from_secs(5), fixture.events.recv());
            fixture.state.apply(event.await.unwrap().unwrap());
        }

        let agents = fixture.get_json("/spike/agents").await;
        let view = &agents[0];
        assert_eq!(view["connected"], true);
        assert_eq!(view["version"], "v4.14.12");
        assert_eq!(
            view["uname"],
            "Linux |web01.example.internal - Wazuh v4.14.12"
        );
        assert_eq!(view["state_rows"]["fim_file"], 2);
        let last_seen_at = view["last_seen_at"].as_str().unwrap();
        OffsetDateTime::parse(last_seen_at, &Rfc3339).unwrap();

        let found = fixture
            .get_json("/spike/events?mq=1&contains=gosentra-e2e-1")
            .await;
        assert_eq!(
            found,
            json!([{
                "agent_id": "001",
                "mq": "1",
                "location": "/var/log/test/access.log",
                "message": "GET /gosentra-e2e-1",
            }])
        );
        let missing = fixture.get_json("/spike/events?contains=tidak-ada").await;
        assert_eq!(missing, json!([]));
        let other_queue = fixture.get_json("/spike/events?mq=4").await;
        assert_eq!(other_queue, json!([]));

        drop(agent);
        let is_disconnected = async {
            while fixture.get_json("/spike/agents").await[0]["connected"] == true {
                sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(Duration::from_secs(5), is_disconnected)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn event_buffer_is_bounded() {
        let fixture = Fixture::new().await;
        for n in 0..1500 {
            fixture.state.store_event(StoredEvent {
                agent_id: "001".into(),
                mq: '1',
                location: "test".to_owned(),
                message: format!("line {n}").into_bytes(),
            });
        }

        let events = fixture.get_json("/spike/events?limit=500").await;
        let events = events.as_array().unwrap();
        assert_eq!(events.len(), 500);
        assert_eq!(events[0]["message"], "line 1499");
        assert_eq!(events[499]["message"], "line 1000");

        let by_default = fixture.get_json("/spike/events").await;
        assert_eq!(by_default.as_array().unwrap().len(), 50);
        let capped = fixture.get_json("/spike/events?limit=100000").await;
        assert_eq!(capped.as_array().unwrap().len(), 500);

        let stored = &fixture.state.lock().events;
        assert_eq!(stored.len(), 1000);
        assert_eq!(stored[0].message, b"line 500");
    }

    #[tokio::test]
    async fn state_rows_are_bounded() {
        let fixture = Fixture::new().await;
        fixture.enroll("web01").await;
        let state_row = |component: String| {
            fixture.state.count_state_row("001".into(), component);
        };

        let too_long = "a".repeat(65);
        let longest = "b".repeat(64);
        state_row(too_long.clone());
        state_row(longest.clone());
        for n in 1..32 {
            state_row(format!("component_{n}"));
        }
        state_row("one_too_many".to_owned());
        state_row("component_1".to_owned());

        let agents = fixture.get_json("/spike/agents").await;
        let rows = agents[0]["state_rows"].as_object().unwrap();
        assert_eq!(rows.len(), 32);
        assert_eq!(rows.get(&too_long), None);
        assert_eq!(rows[&longest], 1);
        assert_eq!(rows.get("one_too_many"), None);
        assert_eq!(rows["component_1"], 2);
    }

    #[tokio::test]
    async fn ar_validates_input() {
        let fixture = Fixture::new().await;
        assert_eq!(
            fixture
                .post_ar("042", "firewall-drop", "203.0.113.7; id")
                .await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            fixture.post_ar("042", "a b", "203.0.113.7").await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            fixture.post_ar("042", "firewall-drop", "203.0.113.7").await,
            StatusCode::NOT_FOUND
        );
    }
}
