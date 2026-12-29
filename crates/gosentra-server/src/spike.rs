//! Temporary, unauthenticated HTTP API for testing against a real agent.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use gosentra_ingest::{AgentDirectory, RemotedHandle, SendError};
use gosentra_proto::ar::execd_message;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;

/// Origin name of the active response messages.
const ORIGIN: &str = "gosentra";
/// Component names counted per agent, and the longest one accepted. The names
/// come from the agent, so both are limited.
const MAX_COMPONENTS: usize = 32;
const MAX_COMPONENT_LEN: usize = 64;

/// What the API works with.
#[derive(Clone)]
pub struct SpikeState {
    handle: RemotedHandle,
    agents: Arc<AgentDirectory>,
    state_rows: Arc<Mutex<StateRows>>,
}

/// State messages received, by agent id and component.
type StateRows = HashMap<Arc<str>, BTreeMap<String, u64>>;

impl SpikeState {
    pub fn new(handle: RemotedHandle, agents: Arc<AgentDirectory>) -> SpikeState {
        SpikeState {
            handle,
            agents,
            state_rows: Arc::default(),
        }
    }

    /// Counts a row of the state that an agent synchronizes.
    pub fn count_state_row(&self, agent_id: Arc<str>, component: String) {
        let mut state_rows = self.lock();
        let components = state_rows.entry(agent_id).or_default();
        if let Some(rows) = components.get_mut(&component) {
            *rows += 1;
        } else if components.len() < MAX_COMPONENTS && component.len() <= MAX_COMPONENT_LEN {
            components.insert(component, 1);
        }
    }

    #[cfg(test)]
    pub fn state_rows(&self, agent_id: &str, component: &str) -> u64 {
        self.lock()[agent_id][component]
    }

    /// Never hold the guard across an await.
    fn lock(&self) -> MutexGuard<'_, StateRows> {
        // Nothing can panic halfway through a change, so a poisoned lock is
        // still consistent.
        let state_rows = self.state_rows.lock();
        state_rows.unwrap_or_else(PoisonError::into_inner)
    }
}

pub fn router(state: SpikeState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/spike/agents", get(agents))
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
    let counted = state.lock();
    let views = enrolled
        .into_iter()
        .map(|agent| {
            let session = sessions.iter().find(|session| session.agent_id == agent.id);
            let keepalive = session.and_then(|session| session.keepalive.as_ref());
            let state_rows = counted.get(&agent.id);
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
    use std::time::Duration;

    use axum::body::{Body, to_bytes};
    use axum::http::{Request, header};
    use gosentra_ingest::IngestEvent;
    use serde_json::{Value, json};
    use time::OffsetDateTime;
    use tokio::sync::mpsc::UnboundedReceiver;
    use tokio::time::sleep;
    use tower::ServiceExt;

    use super::*;
    use crate::testutil::{Server, within};

    struct Fixture {
        server: Server,
        state: SpikeState,
        /// What the agents send.
        events: UnboundedReceiver<IngestEvent>,
    }

    impl Fixture {
        /// State around a running server.
        async fn new() -> Fixture {
            let (server, events) = Server::start().await;
            let state = SpikeState::new(server.handle.clone(), server.agents.clone());
            Fixture {
                server,
                state,
                events,
            }
        }

        async fn send(&self, request: Request<Body>) -> (StatusCode, String) {
            let router = router(self.state.clone());
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }

        async fn get(&self, uri: &str) -> (StatusCode, String) {
            self.send(Request::get(uri).body(Body::empty()).unwrap())
                .await
        }

        async fn agents(&self) -> Value {
            let (status, body) = self.get("/spike/agents").await;
            assert_eq!(status, StatusCode::OK, "{body}");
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
        fixture.server.enroll("web01").await;

        assert_eq!(
            fixture.agents().await,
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
        let mut agent = fixture.server.agent("web01").await;
        let keepalive = "#!-Linux |web01.example.internal - Wazuh v4.14.12\n";
        agent.send(keepalive).await;
        // Queued after the keepalive has been handled.
        agent.send("1:/srv/a.log:hello").await;
        within(fixture.events.recv()).await.unwrap();
        for _ in 0..2 {
            fixture
                .state
                .count_state_row("001".into(), "fim_file".to_owned());
        }

        let agents = fixture.agents().await;
        let view = &agents[0];
        assert_eq!(view["connected"], true);
        assert_eq!(view["version"], "v4.14.12");
        assert_eq!(
            view["uname"],
            "Linux |web01.example.internal - Wazuh v4.14.12"
        );
        assert_eq!(view["state_rows"], json!({"fim_file": 2}));
        let last_seen_at = view["last_seen_at"].as_str().unwrap();
        OffsetDateTime::parse(last_seen_at, &Rfc3339).unwrap();

        drop(agent);
        within(async {
            while fixture.agents().await[0]["connected"] == true {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    async fn state_rows_are_bounded() {
        let fixture = Fixture::new().await;
        fixture.server.enroll("web01").await;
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

        let agents = fixture.agents().await;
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
