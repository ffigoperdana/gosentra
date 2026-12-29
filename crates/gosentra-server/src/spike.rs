//! Temporary, unauthenticated HTTP API for testing against a real agent.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use gosentra_ingest::{AgentDirectory, IngestEvent, RemotedHandle, SendError};
use gosentra_proto::ar::execd_message;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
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

/// What the API knows about the agents, filled from [`SpikeState::apply`].
#[derive(Clone)]
pub struct SpikeState {
    handle: RemotedHandle,
    agents: Arc<AgentDirectory>,
    observed: Arc<Mutex<Observed>>,
}

#[derive(Default)]
struct Observed {
    /// By agent id.
    agents: HashMap<String, AgentState>,
    /// Oldest first.
    events: VecDeque<StoredEvent>,
}

#[derive(Default, Clone)]
struct AgentState {
    connected: bool,
    last_keepalive: Option<OffsetDateTime>,
    version: Option<String>,
    uname: Option<String>,
    /// State messages received, by component.
    state_rows: BTreeMap<String, u64>,
}

struct StoredEvent {
    agent_id: String,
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
    pub fn apply(&self, ev: IngestEvent) {
        let mut observed = self.lock();
        match ev {
            IngestEvent::Connected { agent_id, .. } => {
                observed.agents.entry(agent_id).or_default().connected = true;
            }
            IngestEvent::Disconnected { agent_id } => {
                observed.agents.entry(agent_id).or_default().connected = false;
            }
            IngestEvent::Keepalive { agent_id, info } => {
                let agent = observed.agents.entry(agent_id).or_default();
                agent.last_keepalive = Some(OffsetDateTime::now_utc());
                agent.version = info.agent_version;
                agent.uname = Some(info.uname);
            }
            IngestEvent::Event {
                agent_id,
                mq,
                location,
                message,
            } => {
                if observed.events.len() == MAX_EVENTS {
                    observed.events.pop_front();
                }
                observed.events.push_back(StoredEvent {
                    agent_id,
                    mq,
                    location,
                    message,
                });
            }
            IngestEvent::RsyncState {
                agent_id,
                component,
            } => {
                let agent = observed.agents.entry(agent_id).or_default();
                if let Some(rows) = agent.state_rows.get_mut(&component) {
                    *rows += 1;
                } else if agent.state_rows.len() < MAX_COMPONENTS
                    && component.len() <= MAX_COMPONENT_LEN
                {
                    agent.state_rows.insert(component, 1);
                }
            }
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
    last_keepalive: Option<String>,
    version: Option<String>,
    uname: Option<String>,
    state_rows: BTreeMap<String, u64>,
}

/// Every enrolled agent, whether or not it has connected.
async fn agents(State(state): State<SpikeState>) -> Json<Vec<AgentView>> {
    let enrolled = state.agents.list();
    let observed = state.lock();
    let views = enrolled
        .into_iter()
        .map(|enrolled| {
            let agent = observed.agents.get(&*enrolled.id);
            let agent = agent.cloned().unwrap_or_default();
            AgentView {
                id: enrolled.id.to_string(),
                name: enrolled.name.to_string(),
                connected: agent.connected,
                // Only fails for years that do not fit four digits.
                last_keepalive: agent.last_keepalive.and_then(|t| t.format(&Rfc3339).ok()),
                version: agent.version,
                uname: agent.uname,
                state_rows: agent.state_rows,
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
                agent_id: event.agent_id.clone(),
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

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use gosentra_ingest::{AgentDirectory, IngestEvent, Remoted, RemotedConfig};
    use gosentra_proto::control::Keepalive;
    use gosentra_store::{KeySeal, Store};
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt;

    use super::*;

    struct Fixture {
        _dir: TempDir,
        store: Store,
        agents: Arc<AgentDirectory>,
        state: SpikeState,
    }

    impl Fixture {
        /// State around a bound server that no agent connects to.
        async fn new() -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join("gosentra.db")).await.unwrap();
            let seal = KeySeal::from_hex(&"a1".repeat(32)).unwrap();
            let agents = AgentDirectory::load(store.clone(), seal).await.unwrap();
            let agents = Arc::new(agents);
            let cfg = RemotedConfig {
                addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                probe_rsync_no_data: false,
                event_buffer: 16,
                dump_frames_dir: None,
            };
            let (remoted, _events) = Remoted::bind(cfg, agents.clone()).await.unwrap();
            let state = SpikeState::new(remoted.handle(), agents.clone());
            Fixture {
                _dir: dir,
                store,
                agents,
                state,
            }
        }

        async fn enroll(&self, name: &str) {
            let ttl = std::time::Duration::from_secs(3600);
            let new = self
                .store
                .create_token(None, ttl, OffsetDateTime::now_utc());
            let token = new.await.unwrap().token;
            self.agents.enroll(Some(&token), name).await.unwrap();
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

        fn event(&self, mq: char, location: &str, message: &[u8]) {
            self.state.apply(IngestEvent::Event {
                agent_id: "001".to_owned(),
                mq,
                location: location.to_owned(),
                message: message.to_vec(),
            });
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
                "last_keepalive": null,
                "version": null,
                "uname": null,
                "state_rows": {},
            }])
        );
    }

    #[tokio::test]
    async fn apply_updates_agent_and_events() {
        let fixture = Fixture::new().await;
        fixture.enroll("web01").await;
        let agent_id = || "001".to_owned();

        fixture.state.apply(IngestEvent::Connected {
            agent_id: agent_id(),
            peer: SocketAddr::from(([192, 0, 2, 10], 40000)),
        });
        fixture.state.apply(IngestEvent::Keepalive {
            agent_id: agent_id(),
            info: Keepalive {
                uname: "Linux |web01.example.internal".to_owned(),
                agent_version: Some("v4.14.12".to_owned()),
                config_md5: None,
                merged_sum: None,
                agent_ip: None,
            },
        });
        fixture.event('1', "/var/log/test/access.log", b"GET /gosentra-e2e-1");
        for _ in 0..2 {
            fixture.state.apply(IngestEvent::RsyncState {
                agent_id: agent_id(),
                component: "fim_file".to_owned(),
            });
        }

        let agents = fixture.get_json("/spike/agents").await;
        let agent = &agents[0];
        assert_eq!(agent["connected"], true);
        assert_eq!(agent["version"], "v4.14.12");
        assert_eq!(agent["uname"], "Linux |web01.example.internal");
        assert_eq!(agent["state_rows"]["fim_file"], 2);
        let keepalive = agent["last_keepalive"].as_str().unwrap();
        OffsetDateTime::parse(keepalive, &Rfc3339).unwrap();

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

        fixture.state.apply(IngestEvent::Disconnected {
            agent_id: agent_id(),
        });
        let agents = fixture.get_json("/spike/agents").await;
        assert_eq!(agents[0]["connected"], false);
    }

    #[tokio::test]
    async fn event_buffer_is_bounded() {
        let fixture = Fixture::new().await;
        for n in 0..1500 {
            fixture.event('1', "test", format!("line {n}").as_bytes());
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
            fixture.state.apply(IngestEvent::RsyncState {
                agent_id: "001".to_owned(),
                component,
            });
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
