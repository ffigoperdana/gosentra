//! From the events of the agents to the rows for VictoriaLogs.
//!
//! An event holds its room in the event queue until it is dropped. The room of a
//! log line goes on with its row and is only returned once the row is stored or
//! counted as dropped. So agents have to wait while VictoriaLogs does not keep
//! up, and nothing in between can grow.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use gosentra_decode::{Geo, GeoIp, SourceMap, TrustedProxies};
use gosentra_ingest::{IngestEvent, LogEvent, LogLimiter, QueueRoom};
use gosentra_store::Row;
use metrics::counter;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::row::build_row;
use crate::spike::SpikeState;

/// How many rows may wait for the batcher. Few, because the room of a line
/// counts its raw text, while a control character takes six bytes in its row.
/// With at most 250 kB for each row, these are about 32 MB.
pub const WAITING_ROWS: usize = 128;

/// What the pipeline counts dropped lines under, in
/// `gosentra_events_dropped_total`.
pub const DROP_REASON: &str = "shutdown";

/// How often an agent is reported whose lines name a proxy as the client.
const PROXY_WARNING_PERIOD: Duration = Duration::from_secs(60 * 60);

pub struct Pipeline {
    sources: SourceMap,
    proxies: TrustedProxies,
    geoip: Arc<GeoIp>,
    /// Counts the state rows, which are not stored yet.
    state: SpikeState,
    /// By agent id, for those that needed the warning.
    proxy_warnings: HashMap<Arc<str>, LogLimiter>,
}

impl Pipeline {
    pub fn new(
        sources: SourceMap,
        proxies: TrustedProxies,
        geoip: Arc<GeoIp>,
        state: SpikeState,
    ) -> Pipeline {
        Pipeline {
            sources,
            proxies,
            geoip,
            state,
            proxy_warnings: HashMap::new(),
        }
    }

    /// Turns `events` into `rows` until all senders of events are gone.
    ///
    /// After `give_up`, or if the batcher is gone, it only counts the lines that
    /// are left as dropped, and takes no more events. It adds each of them to
    /// `lost` at once, for a caller who cannot wait for the end.
    pub async fn run(
        mut self,
        mut events: mpsc::UnboundedReceiver<IngestEvent>,
        rows: mpsc::Sender<Row<QueueRoom>>,
        give_up: CancellationToken,
        lost: Arc<AtomicU64>,
    ) {
        let dropped = counter!("gosentra_events_dropped_total", "reason" => DROP_REASON);
        let count_dropped = || {
            dropped.increment(1);
            lost.fetch_add(1, Ordering::Relaxed);
        };
        while let Some(Some(event)) = give_up.run_until_cancelled(events.recv()).await {
            log_event(&event);
            let Some(log) = self.accept(event) else {
                continue;
            };
            if let Err(_row) = rows.send(self.row(log)).await {
                count_dropped();
                break;
            }
        }
        events.close();
        // Without logging them, as there is only a second for all.
        while let Some(event) = events.recv().await {
            if let Some(_log) = self.accept(event) {
                count_dropped();
            }
        }
    }

    /// Counts an event and returns it if it is a line to store.
    fn accept(&self, event: IngestEvent) -> Option<LogEvent> {
        let (queue, log) = match event {
            IngestEvent::Log(log) => (queue_label(log.mq), log),
            IngestEvent::RsyncState {
                agent_id,
                component,
                room: _room,
            } => {
                counter!("gosentra_events_received_total", "mq" => "5").increment(1);
                counter!("gosentra_events_ignored_total", "mq" => "5").increment(1);
                self.state.count_state_row(agent_id, component);
                return None;
            }
        };
        counter!("gosentra_events_received_total", "mq" => queue).increment(1);
        if queue != LOGCOLLECTOR || log.message.is_empty() {
            counter!("gosentra_events_ignored_total", "mq" => queue).increment(1);
            return None;
        }
        Some(log)
    }

    fn row(&mut self, log: LogEvent) -> Row<QueueRoom> {
        let text = String::from_utf8_lossy(&log.message);
        let decoder = self.sources.decoder_for(&log.location);
        let decoded = decoder.decode(&text);
        if !decoded.parsed {
            counter!("gosentra_decode_failures_total", "decoder" => decoder.name()).increment(1);
        }
        let event = decoded.event;
        let client = self.proxies.client_ip(&event);
        let geo = match client {
            Some(client) if client.is_proxy => {
                self.report_proxy(&log, event.source, client.ip);
                // Where the proxy is says nothing about the client.
                Geo::default()
            }
            Some(client) => self.geoip.lookup(client.ip),
            None => Geo::default(),
        };
        let json = build_row(
            &log.agent_id,
            &log.agent_name,
            &log.location,
            &text,
            log.received_at,
            &event,
            client,
            &geo,
        );
        Row {
            json,
            source: event.source,
            guard: log.room,
        }
    }

    fn report_proxy(&mut self, log: &LogEvent, source: &'static str, proxy: IpAddr) {
        counter!(
            "gosentra_src_ip_is_proxy_total",
            "agent" => log.agent_name.clone(),
            "source" => source
        )
        .increment(1);
        let limiter = self
            .proxy_warnings
            .entry(log.agent_id.clone())
            .or_insert_with(|| LogLimiter::new(1, PROXY_WARNING_PERIOD));
        if limiter.allow().is_some() {
            warn!(
                agent = ?log.agent_name,
                source = ?source,
                %proxy,
                "log lines name a trusted proxy instead of the client, \
                 see deploy/bunkerweb/README.md for how to log the client's address"
            );
        }
    }
}

/// Messages may hold credentials, so none is logged above this level.
fn log_event(event: &IngestEvent) {
    match event {
        IngestEvent::Log(log) => debug!(
            agent_id = ?log.agent_id,
            mq = ?log.mq,
            location = ?log.location,
            message = ?String::from_utf8_lossy(&log.message),
            "event"
        ),
        IngestEvent::RsyncState {
            agent_id,
            component,
            ..
        } => debug!(?agent_id, ?component, "state row"),
    }
}

/// The queue that log lines come in.
const LOGCOLLECTOR: &str = "1";

/// The name of a queue as a metric label. Agents can send any character, so all
/// that Wazuh does not use share one label.
fn queue_label(mq: char) -> &'static str {
    match mq {
        '1' => LOGCOLLECTOR,
        // Integrity synchronization.
        '5' => "5",
        // File integrity monitoring.
        '8' => "8",
        // Rootcheck.
        '9' => "9",
        // Inventory changes.
        'd' => "d",
        // Security configuration assessment.
        'p' => "p",
        // Agent upgrades.
        'u' => "u",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use gosentra_store::{BatchLimits, BatchTotals, VlogsClient, run_batcher};
    use tokio::task::JoinHandle;

    use super::*;
    use crate::fake_vlogs::FakeVlogs;
    use crate::testutil::{
        Agent, Metrics, Server, capture_debug_logs, logged, mmdb, until, within,
    };

    /// Addresses that the test database places in London.
    const LONDON_PROXY: &str = "81.2.69.142";
    const LONDON_CLIENT: &str = "81.2.69.160";

    /// The pipeline between an agent server and a fake VictoriaLogs.
    struct Rig {
        server: Server,
        vlogs: FakeVlogs,
        state: SpikeState,
        give_up: CancellationToken,
        /// How many lines the pipeline has dropped.
        lost: Arc<AtomicU64>,
        pipeline: JoinHandle<()>,
        batcher: JoinHandle<BatchTotals>,
    }

    impl Rig {
        /// Batches hold at most `rows` rows.
        async fn start(status: Option<StatusCode>, rows: usize) -> Rig {
            let vlogs = FakeVlogs::start(status).await;
            let client = VlogsClient::new(&vlogs.url).unwrap();
            let (server, events) = Server::start().await;
            let state = SpikeState::new(server.handle.clone(), server.agents.clone());
            let (sender, receiver) = mpsc::channel(WAITING_ROWS);
            let (give_up, lost) = (CancellationToken::new(), Arc::default());
            let limits = BatchLimits {
                rows,
                wait: Duration::from_millis(50),
                ..BatchLimits::default()
            };
            let batcher = run_batcher(receiver, client, limits, give_up.clone());
            let pipeline = pipeline(state.clone());
            let pipeline = pipeline.run(events, sender, give_up.clone(), Arc::clone(&lost));
            Rig {
                server,
                vlogs,
                state,
                pipeline: tokio::spawn(pipeline),
                batcher: tokio::spawn(batcher),
                give_up,
                lost,
            }
        }

        async fn agent(&self) -> Agent {
            self.server.agent("web01").await
        }

        /// Stops the agent server and waits for all else to end. Returns how
        /// many lines the pipeline dropped and what became of the rows.
        async fn finish(self) -> (u64, BatchTotals) {
            self.server.stop().await;
            within(self.pipeline).await.unwrap();
            let totals = within(self.batcher).await.unwrap();
            (self.lost.load(Ordering::Relaxed), totals)
        }
    }

    fn pipeline(state: SpikeState) -> Pipeline {
        let geoip = GeoIp::open(Some(mmdb("GeoIP2-City-Test")), None).unwrap();
        let proxy = format!("{LONDON_PROXY}/32").parse().unwrap();
        Pipeline::new(
            SourceMap::new(&[]).unwrap(),
            TrustedProxies::new(vec![proxy]),
            Arc::new(geoip),
            state,
        )
    }

    fn access_line(peer: &str) -> String {
        format!(
            "1:/var/log/nginx/access.log:{peer} - - [30/Dec/2026:10:00:00 +0700] \
             \"GET /x HTTP/1.1\" 404 153 \"-\" \"curl/8\""
        )
    }

    #[tokio::test]
    async fn pipeline_stores_logs_and_ignores_other_queues() {
        let metrics = Metrics::new();
        let _recorder = metrics::set_default_local_recorder(&metrics.0);
        let rig = Rig::start(Some(StatusCode::OK), 1000).await;
        let mut agent = rig.agent().await;
        agent.send(access_line(LONDON_CLIENT)).await;
        for other in ["8", "p", "9", "d", "u", "x", ":"] {
            agent.send(format!("{other}:syscheck:{{}}")).await;
        }
        let state_row = r#"5:syscheck:{"component":"fim_file","type":"state","data":{}}"#;
        agent.send(state_row).await;
        agent.send(state_row).await;
        agent.disconnect().await;
        let (state, vlogs) = (rig.state.clone(), rig.vlogs.clone());
        let totals = BatchTotals {
            stored: 1,
            ..BatchTotals::default()
        };
        assert_eq!(rig.finish().await, (0, totals));

        let rows = vlogs.rows();
        for (field, value) in [
            ("agent_id", "001"),
            ("agent_name", "web01"),
            ("source", "nginx"),
            ("type", "access"),
            ("location", "/var/log/nginx/access.log"),
            ("src_ip", LONDON_CLIENT),
            ("url", "/x"),
            ("geo.city", "London"),
        ] {
            assert_eq!(rows[0][field], value, "{field}");
        }
        for (queue, received, ignored) in [
            ("1", 1.0, None),
            ("8", 1.0, Some(1.0)),
            ("p", 1.0, Some(1.0)),
            ("9", 1.0, Some(1.0)),
            ("d", 1.0, Some(1.0)),
            ("u", 1.0, Some(1.0)),
            ("5", 2.0, Some(2.0)),
            // The label never comes from the agent.
            ("other", 2.0, Some(2.0)),
        ] {
            let count = |what: &str| {
                metrics.get(&format!("gosentra_events_{what}_total{{mq=\"{queue}\"}}"))
            };
            assert_eq!(count("received"), Some(received), "{queue}");
            assert_eq!(count("ignored"), ignored, "{queue}");
        }
        assert_eq!(state.state_rows("001", "fim_file"), 2);
    }

    #[tokio::test]
    async fn empty_message_is_not_stored() {
        let metrics = Metrics::new();
        let _recorder = metrics::set_default_local_recorder(&metrics.0);
        let rig = Rig::start(Some(StatusCode::OK), 1000).await;
        let mut agent = rig.agent().await;
        agent.send("1:/var/log/nginx/access.log:").await;
        agent.disconnect().await;
        assert_eq!(rig.finish().await, (0, BatchTotals::default()));
        let get = |series| metrics.get(series);
        assert_eq!(get("gosentra_events_ignored_total{mq=\"1\"}"), Some(1.0));
        // Nothing is lost with it.
        assert_eq!(
            get("gosentra_events_dropped_total{reason=\"shutdown\"}").unwrap_or(0.0),
            0.0
        );
    }

    #[tokio::test]
    async fn non_utf8_message_is_kept_lossy() {
        let rig = Rig::start(Some(StatusCode::OK), 1000).await;
        let mut agent = rig.agent().await;
        agent.send(b"1:/srv/a.log:f\xffo").await;
        agent.disconnect().await;
        until(|| rig.vlogs.rows().len() == 1).await;
        assert_eq!(rig.vlogs.rows()[0]["_msg"], "f\u{fffd}o");
        rig.finish().await;
    }

    #[tokio::test]
    async fn line_that_does_not_decode_is_stored_and_counted() {
        let metrics = Metrics::new();
        let _recorder = metrics::set_default_local_recorder(&metrics.0);
        let rig = Rig::start(Some(StatusCode::OK), 1000).await;
        let mut agent = rig.agent().await;
        agent.send("1:/var/log/nginx/access.log:what is this").await;
        agent.send("1:/srv/a.log:raw").await;
        agent.disconnect().await;
        until(|| rig.vlogs.rows().len() == 2).await;
        let rows = rig.vlogs.rows();
        assert_eq!(rows[0]["_msg"], "what is this");
        assert_eq!(rows[0]["source"], "nginx");
        let failures = "gosentra_decode_failures_total{decoder=\"nginx-access\"}";
        assert_eq!(metrics.get(failures), Some(1.0));
        let raw = "gosentra_decode_failures_total{decoder=\"raw\"}";
        assert_eq!(metrics.get(raw), None);
        rig.finish().await;
    }

    #[tokio::test]
    async fn src_ip_from_proxy_is_counted() {
        let metrics = Metrics::new();
        let _recorder = metrics::set_default_local_recorder(&metrics.0);
        let rig = Rig::start(Some(StatusCode::OK), 1000).await;
        for name in ["web01", "web02"] {
            let mut agent = rig.server.agent(name).await;
            for _ in 0..3 {
                agent.send(access_line(LONDON_PROXY)).await;
            }
            agent.send(access_line(LONDON_CLIENT)).await;
        }
        until(|| rig.vlogs.rows().len() == 8).await;
        let rows = rig.vlogs.rows();
        let proxied: Vec<_> = rows
            .iter()
            .filter(|row| row["src_ip"] == LONDON_PROXY)
            .collect();
        assert_eq!(proxied.len(), 6);
        for row in proxied {
            // Where the proxy is would pass for where the client is.
            let geo = row
                .as_object()
                .unwrap()
                .keys()
                .find(|name| name.starts_with("geo."));
            assert_eq!(geo, None);
        }
        for name in ["web01", "web02"] {
            let series =
                format!("gosentra_src_ip_is_proxy_total{{agent=\"{name}\",source=\"nginx\"}}");
            assert_eq!(metrics.get(&series), Some(3.0));
            let warned = logged(&format!("agent=\"{name}\""));
            assert_eq!(warned.len(), 1, "{warned:?}");
            for part in ["WARN", "source=\"nginx\"", "deploy/bunkerweb/README.md"] {
                assert!(warned[0].contains(part), "{part}: {warned:?}");
            }
        }
        rig.finish().await;
    }

    #[tokio::test]
    async fn queue_room_is_held_until_stored() {
        let rig = Rig::start(Some(StatusCode::SERVICE_UNAVAILABLE), 1000).await;
        let mut agent = rig.agent().await;
        for _ in 0..3 {
            agent.send("1:/srv/a.log:hello").await;
        }
        // The text and what is counted for each event on top of it.
        let taken = 3 * ("/srv/a.log".len() + "hello".len() + 512);
        for tries in 1..=2 {
            until(|| rig.vlogs.requests() >= tries).await;
            assert_eq!(rig.server.handle.queue_bytes(), taken);
        }
        rig.vlogs.answer_with(StatusCode::OK);
        until(|| rig.server.handle.queue_bytes() == 0).await;
        assert_eq!(rig.vlogs.rows().len(), 3);
        agent.disconnect().await;
        rig.finish().await;
    }

    const LINES: usize = 300;

    async fn send_lines(agent: &mut Agent) {
        for n in 0..LINES {
            agent.send(format!("1:/srv/a.log:line {n}")).await;
        }
        // Not lost in a shutdown, so not to be counted with the others.
        agent.send("8:syscheck:{}").await;
    }

    #[tokio::test]
    async fn everything_is_stored_when_the_agents_are_gone() {
        let metrics = Metrics::new();
        let _recorder = metrics::set_default_local_recorder(&metrics.0);
        let rig = Rig::start(Some(StatusCode::OK), 10).await;
        let mut agent = rig.agent().await;
        send_lines(&mut agent).await;
        agent.disconnect().await;
        let vlogs = rig.vlogs.clone();
        let (unsent, totals) = rig.finish().await;
        assert_eq!(
            (unsent, totals.stored, totals.dropped),
            (0, LINES as u64, 0)
        );
        let stored: Vec<_> = vlogs.rows().iter().map(|row| row["_msg"].clone()).collect();
        let sent: Vec<_> = (0..LINES).map(|n| format!("line {n}")).collect();
        assert_eq!(stored, sent);
        let dropped = metrics.get("gosentra_events_dropped_total{reason=\"shutdown\"}");
        assert_eq!(dropped.unwrap_or(0.0), 0.0);
    }

    /// The lines are in the batch, in the channel of rows, in the hands of the
    /// pipeline and in the queue of events.
    #[tokio::test]
    async fn giving_up_counts_every_line_once() {
        let metrics = Metrics::new();
        let _recorder = metrics::set_default_local_recorder(&metrics.0);
        let rig = Rig::start(None, 10).await;
        let mut agent = rig.agent().await;
        send_lines(&mut agent).await;
        agent.disconnect().await;
        until(|| rig.vlogs.requests() == 1).await;
        let received = "gosentra_events_received_total{mq=\"1\"}";
        let taken = 10 + WAITING_ROWS + 1;
        until(|| metrics.get(received) == Some(taken as f64)).await;
        let (handle, give_up) = (rig.server.handle.clone(), rig.give_up.clone());
        rig.server.stop().await;
        assert!(!rig.pipeline.is_finished() && !rig.batcher.is_finished());

        // Logging each line would take the time that counting them needs.
        let _debug = capture_debug_logs();
        give_up.cancel();
        within(rig.pipeline).await.unwrap();
        assert_eq!(logged("DEBUG gosentra::pipeline"), [""; 0]);
        let unsent = rig.lost.load(Ordering::Relaxed);
        let totals = within(rig.batcher).await.unwrap();
        // At least what the pipeline had not taken yet.
        assert!(unsent >= (LINES - taken) as u64, "{unsent}");
        assert_eq!(unsent + totals.unsent, LINES as u64);
        assert_eq!(totals.stored, 0);
        assert_eq!(handle.queue_bytes(), 0);
        let get = |series| metrics.get(series);
        let dropped = "gosentra_events_dropped_total{reason=\"shutdown\"}";
        assert_eq!(get(dropped), Some(LINES as f64));
        assert_eq!(get(received), Some(LINES as f64));
        assert_eq!(get("gosentra_events_ignored_total{mq=\"8\"}"), Some(1.0));
    }

    /// An agent that stays connected must not keep the pipeline from ending.
    #[tokio::test]
    async fn giving_up_does_not_wait_for_the_agents() {
        let rig = Rig::start(None, 10).await;
        let mut agent = rig.agent().await;
        agent.send("1:/srv/a.log:hello").await;
        until(|| rig.vlogs.requests() == 1).await;
        rig.give_up.cancel();
        within(rig.pipeline).await.unwrap();
        assert_eq!(rig.lost.load(Ordering::Relaxed), 0);
        assert_eq!(within(rig.batcher).await.unwrap().unsent, 1);
        // Nobody would take what it sends.
        agent.closed().await;
    }

    #[tokio::test]
    async fn pipeline_ends_if_the_batcher_is_gone() {
        let metrics = Metrics::new();
        let _recorder = metrics::set_default_local_recorder(&metrics.0);
        let rig = Rig::start(None, 10).await;
        let mut agent = rig.agent().await;
        rig.batcher.abort();
        assert!(within(rig.batcher).await.unwrap_err().is_cancelled());
        agent.send("1:/srv/a.log:hello").await;
        within(rig.pipeline).await.unwrap();
        assert_eq!(rig.lost.load(Ordering::Relaxed), 1);
        let dropped = metrics.get("gosentra_events_dropped_total{reason=\"shutdown\"}");
        assert_eq!(dropped, Some(1.0));
    }
}
