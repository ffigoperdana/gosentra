//! What has to be done regularly while the server runs: saving which agents are
//! connected and their message counters, and loading new GeoIP databases.

use std::sync::Arc;
use std::time::Duration;

use gosentra_decode::GeoIp;
use gosentra_ingest::{AgentDirectory, RemotedHandle, SessionInfo};
use gosentra_store::{LiveAgent, Store};
use metrics::gauge;
use time::OffsetDateTime;
use tokio::task::spawn_blocking;
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

/// How often. After a crash, messages of this last while can be replayed.
const PERIOD: Duration = Duration::from_secs(10);

/// Every status that an agent can have in the database.
const STATUSES: [&str; 3] = ["never_connected", "active", "disconnected"];

pub struct Status {
    pub store: Store,
    pub agents: Arc<AgentDirectory>,
    pub remoted: RemotedHandle,
    /// How long an agent may be silent and still count as connected.
    pub idle_timeout: Duration,
    pub geoip: Arc<GeoIp>,
}

impl Status {
    /// Saves at once, then regularly, and a last time on `shutdown`. A failure
    /// is logged and does not end it: all that could not be saved is still there
    /// the next time.
    pub async fn run(self, shutdown: CancellationToken) {
        let mut ticks = interval(PERIOD);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut geoip_error = None;
        loop {
            let tick = shutdown.run_until_cancelled(ticks.tick()).await;
            let now = OffsetDateTime::now_utc();
            let live = live_agents(self.remoted.sessions(), now, self.idle_timeout);
            save_status(&self.store, &live, now).await;
            save_counters(&self.agents).await;
            if tick.is_none() {
                return;
            }
            self.count_agents().await;
            geoip_error = self.reload_geoip(geoip_error).await;
        }
    }

    /// Sets the gauges of the agents per status.
    async fn count_agents(&self) {
        let agents = match self.store.list_agents().await {
            Ok(agents) => agents,
            Err(err) => {
                error!(error = ?err, "counting the agents failed");
                return;
            }
        };
        for status in STATUSES {
            let count = agents.iter().filter(|agent| agent.status == status).count();
            gauge!("gosentra_agents", "status" => status).set(count as f64);
        }
    }

    /// Returns the error, if there is one, and only logs it if it is not `last`.
    async fn reload_geoip(&self, last: Option<String>) -> Option<String> {
        let geoip = self.geoip.clone();
        // Reads files, which would hold up a thread of the runtime.
        let reloaded = spawn_blocking(move || geoip.reload_if_changed()).await;
        let error = match reloaded {
            Ok(Ok(reloaded)) => {
                if reloaded {
                    info!("GeoIP databases reloaded");
                }
                return None;
            }
            Ok(Err(err)) => format!("{err:?}"),
            Err(err) => format!("{err:?}"),
        };
        if last.as_ref() != Some(&error) {
            error!(%error, "reloading the GeoIP databases failed, using the old ones");
        }
        Some(error)
    }
}

/// The agents that count as connected. Being listed is not enough: while the
/// event queue is full, the session of an agent that has vanished stays open.
fn live_agents(
    sessions: Vec<SessionInfo>,
    now: OffsetDateTime,
    idle_timeout: Duration,
) -> Vec<LiveAgent> {
    let live = sessions
        .into_iter()
        .filter(|session| now - session.last_seen_at < idle_timeout);
    live.map(|session| {
        let keepalive = session.keepalive;
        let (version, uname, agent_ip, merged_sum) = match keepalive {
            Some(info) => (
                info.agent_version,
                Some(info.uname),
                info.agent_ip,
                info.merged_sum,
            ),
            None => (None, None, None, None),
        };
        LiveAgent {
            id: session.agent_id,
            connected_at: session.connected_at,
            last_seen_at: session.last_seen_at,
            peer_ip: session.peer.ip(),
            version,
            uname,
            agent_ip,
            merged_sum,
        }
    })
    .collect()
}

/// Saves that no agent is connected, for when the server starts or has stopped.
pub async fn save_nobody_connected(store: &Store) {
    save_status(store, &[], OffsetDateTime::now_utc()).await;
}

async fn save_status(store: &Store, live: &[LiveAgent], now: OffsetDateTime) {
    if let Err(err) = store.record_status(live, now).await {
        error!(error = ?err, "saving the agent status failed");
    }
}

/// The counters stay in memory, so a failure is made up for the next time.
pub async fn save_counters(agents: &AgentDirectory) {
    if let Err(err) = agents.save_counters().await {
        error!(error = ?err, "saving the message counters failed");
    }
}
#[cfg(test)]
mod tests {
    use std::fs;

    use gosentra_ingest::IngestEvent;
    use gosentra_proto::control::Keepalive;
    use sqlx::sqlite::SqliteConnectOptions;
    use sqlx::{ConnectOptions, Executor};
    use tokio::sync::mpsc::UnboundedReceiver;
    use tokio::task::{JoinHandle, yield_now};
    use tokio::time::advance;

    use super::*;
    use crate::testutil::{
        Agent, Metrics, Server, freeze_clock, logged, mmdb, real_sleep, until, within,
    };

    fn session(agent_id: &str, last_seen_at: OffsetDateTime) -> SessionInfo {
        SessionInfo {
            agent_id: agent_id.into(),
            peer: ([192, 0, 2, 10], 40_000).into(),
            connected_at: OffsetDateTime::UNIX_EPOCH,
            last_seen_at,
            keepalive: None,
        }
    }

    #[test]
    fn a_listed_agent_is_live_until_the_idle_timeout() {
        let now = OffsetDateTime::from_unix_timestamp(1_798_500_000).unwrap();
        let sessions = vec![
            session("001", now),
            session("002", now - Duration::from_millis(119_999)),
            session("003", now - Duration::from_secs(120)),
            // The clock was set back.
            session("004", now + Duration::from_secs(60)),
        ];
        let live = |idle_timeout| {
            let live = live_agents(sessions.clone(), now, idle_timeout);
            live.iter().map(|agent| agent.id.to_string()).collect()
        };
        let ids: Vec<_> = live(Duration::from_secs(120));
        assert_eq!(ids, ["001", "002", "004"]);
        let ids: Vec<_> = live(Duration::MAX);
        assert_eq!(ids, ["001", "002", "003", "004"]);
    }

    #[test]
    fn a_live_agent_has_what_it_reported() {
        let now = OffsetDateTime::from_unix_timestamp(1_798_500_000).unwrap();
        let keepalive = Keepalive {
            uname: "Linux".to_owned(),
            agent_version: Some("v4.14.12".to_owned()),
            config_md5: Some("c0".to_owned()),
            merged_sum: Some("5e".to_owned()),
            agent_ip: Some("198.51.100.7".to_owned()),
        };
        let session = SessionInfo {
            keepalive: Some(keepalive),
            ..session("001", now)
        };
        let live = live_agents(vec![session], now, Duration::from_secs(1));
        let agent = &live[0];
        assert_eq!(agent.connected_at, OffsetDateTime::UNIX_EPOCH);
        assert_eq!(agent.last_seen_at, now);
        assert_eq!(agent.peer_ip.to_string(), "192.0.2.10");
        assert_eq!(agent.uname.as_deref(), Some("Linux"));
        assert_eq!(agent.version.as_deref(), Some("v4.14.12"));
        assert_eq!(agent.merged_sum.as_deref(), Some("5e"));
        assert_eq!(agent.agent_ip.as_deref(), Some("198.51.100.7"));
    }

    /// The task on a clock that stands still, and an agent `web01`.
    struct Rig {
        server: Server,
        events: UnboundedReceiver<IngestEvent>,
        agent: Agent,
        shutdown: CancellationToken,
        task: JoinHandle<()>,
    }

    impl Rig {
        async fn start(geoip: GeoIp) -> Rig {
            let (server, mut events) = Server::start().await;
            let mut agent = server.agent("web01").await;
            agent.send("1:/srv/a.log:first").await;
            within(events.recv()).await.unwrap();
            let status = Status {
                store: server.store.clone(),
                agents: server.agents.clone(),
                remoted: server.handle.clone(),
                idle_timeout: Duration::from_secs(120),
                geoip: Arc::new(geoip),
            };
            let shutdown = CancellationToken::new();
            let task = tokio::spawn(status.run(shutdown.clone()));
            // Even the first tick waits for the next full millisecond.
            yield_now().await;
            advance(Duration::from_millis(1)).await;
            Rig {
                task,
                server,
                events,
                agent,
                shutdown,
            }
        }

        /// Sends another message and waits until the server has it.
        async fn send(&mut self) {
            self.agent.send("1:/srv/a.log:next").await;
            within(self.events.recv()).await.unwrap();
        }

        /// The status and message counter of the agent in the database.
        async fn saved(&self) -> (String, u64) {
            let agent = self.server.store.list_agents().await.unwrap().remove(0);
            (agent.status, self.server.saved_counter().await)
        }

        async fn until_saved(&self, status: &str, counter: u64) {
            within(async {
                while self.saved().await != (status.to_owned(), counter) {
                    real_sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
        }

        async fn stop(self) {
            self.shutdown.cancel();
            within(self.task).await.unwrap();
        }
    }

    /// With a margin, because timers go off at full milliseconds.
    async fn advance_a_period() {
        advance(PERIOD + Duration::from_millis(1)).await;
    }

    fn no_geoip() -> GeoIp {
        GeoIp::open(None, None).unwrap()
    }

    #[tokio::test]
    async fn status_and_counters_are_saved_every_ten_seconds() {
        let _clock = freeze_clock();
        let metrics = Metrics::new();
        let _recorder = metrics::set_default_local_recorder(&metrics.0);
        let mut rig = Rig::start(no_geoip()).await;
        rig.server.enroll("web02").await;
        let agents = |status| metrics.get(&format!("gosentra_agents{{status=\"{status}\"}}"));

        rig.until_saved("active", 1).await;
        for counter in 2..4 {
            rig.send().await;
            advance(Duration::from_millis(9_900)).await;
            real_sleep(Duration::from_millis(50)).await;
            assert_eq!(rig.saved().await, ("active".to_owned(), counter - 1));
            advance(Duration::from_millis(101)).await;
            rig.until_saved("active", counter).await;
        }
        assert_eq!(agents("active"), Some(1.0));
        assert_eq!(agents("disconnected"), Some(0.0));
        assert_eq!(agents("never_connected"), Some(1.0));

        rig.agent.disconnect().await;
        until(|| rig.server.handle.sessions().is_empty()).await;
        advance_a_period().await;
        rig.until_saved("disconnected", 3).await;
        until(|| agents("disconnected") == Some(1.0)).await;
        assert_eq!(agents("active"), Some(0.0));
        rig.stop().await;
    }

    /// Otherwise the last contact of every agent would be up to ten seconds off
    /// after a restart.
    #[tokio::test]
    async fn status_and_counters_are_saved_when_the_server_stops() {
        let _clock = freeze_clock();
        let mut rig = Rig::start(no_geoip()).await;
        rig.until_saved("active", 1).await;
        rig.send().await;
        rig.shutdown.cancel();
        within(&mut rig.task).await.unwrap();
        assert_eq!(rig.saved().await, ("active".to_owned(), 2));
    }

    #[tokio::test]
    async fn a_failing_database_is_tried_again() {
        let _clock = freeze_clock();
        let mut rig = Rig::start(no_geoip()).await;
        rig.until_saved("active", 1).await;
        let options = SqliteConnectOptions::new().filename(rig.server.database());
        let mut other = options.connect().await.unwrap();
        let fail = "CREATE TRIGGER fail BEFORE UPDATE ON agents \
                    BEGIN SELECT RAISE(ABORT, 'no space'); END";
        other.execute(fail).await.unwrap();

        rig.send().await;
        for failures in 1..3 {
            advance_a_period().await;
            for what in ["agent status", "message counters"] {
                until(|| logged(&format!("saving the {what} failed")).len() == failures).await;
            }
        }
        assert_eq!(rig.saved().await, ("active".to_owned(), 1));

        other.execute("DROP TRIGGER fail").await.unwrap();
        advance_a_period().await;
        rig.until_saved("active", 2).await;
        rig.stop().await;
    }

    #[tokio::test]
    async fn a_geoip_error_is_logged_once() {
        let _clock = freeze_clock();
        let dir = tempfile::tempdir().unwrap();
        let (path, other) = (dir.path().join("city.mmdb"), dir.path().join("other"));
        let fixture = mmdb("GeoIP2-City-Test");
        fs::copy(&fixture, &path).unwrap();
        let mut rig = Rig::start(GeoIp::open(Some(path.clone()), None).unwrap()).await;

        let failed = || logged("reloading the GeoIP databases failed").len();
        let mut counter = 1;
        for failures in 1..3 {
            fs::rename(&path, dir.path().join("away")).unwrap();
            for _ in 0..3 {
                rig.send().await;
                counter += 1;
                advance_a_period().await;
                rig.until_saved("active", counter).await;
                // Only then has the task gone on to the databases.
                until(|| failed() == failures).await;
            }
            fs::copy(&fixture, &other).unwrap();
            fs::rename(&other, &path).unwrap();
            advance_a_period().await;
            until(|| logged("GeoIP databases reloaded").len() == failures).await;
        }
        assert_eq!(failed(), 2);
        rig.stop().await;
    }

    #[tokio::test]
    async fn nobody_is_connected_after_a_restart() {
        let (server, mut events) = Server::start().await;
        let mut agent = server.agent("web01").await;
        agent.send("1:/srv/a.log:first").await;
        within(events.recv()).await.unwrap();
        let now = OffsetDateTime::now_utc();
        let live = live_agents(server.handle.sessions(), now, Duration::from_secs(120));
        server.store.record_status(&live, now).await.unwrap();
        save_nobody_connected(&server.store).await;
        let agents = server.store.list_agents().await.unwrap();
        assert_eq!(agents[0].status, "disconnected");
        assert!(agents[0].last_seen_at.is_some());
    }
}
