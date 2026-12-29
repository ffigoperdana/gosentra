mod common;

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use common::{AgentCounters, FakeAgent, TestDirectory};
use gosentra_ingest::{IngestEvent, Remoted, RemotedConfig, RemotedHandle, SendError};
use gosentra_proto::frame::write_frame;
use gosentra_proto::keys::AgentKey;
use gosentra_proto::secure::{MAX_PAYLOAD, encode};
use metrics::{Key, Label};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::{CompositeKey, MetricKind};
use rand::Rng;
use tokio::sync::mpsc::Receiver;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

const STARTUP: &[u8] = br#"#!-agent startup {"version":"v4.14.12"}"#;
const ACK: &[u8] = b"#!-agent ack ";
const LOG: &[u8] = b"1:/var/log/test/access.log:hello";
const KEEPALIVE: &[u8] = b"#!-Linux |web01 |6.1.0-18-amd64 |#1 SMP Debian 6.1.76-1 |x86_64 [Debian GNU/Linux|debian: 12 (bookworm)] - Wazuh v4.14.12 / ab73af41699f13fdd81903b5f23d8d00\n\"env\":\"prod\"\nfd756ba04d9c32c8848d4608bec41251 merged.mg\n#\"_agent_ip\":192.0.2.10\n";
const RSYNC_GLOBAL: &[u8] = br#"5:syscheck:{"component":"fim_file","type":"integrity_check_global","data":{"id":1700000000,"begin":"/etc/a","end":"/etc/z","checksum":"da39a3ee5e6b4b0d3255bfef95601890afd80709"}}"#;
const RSYNC_STATE: &[u8] =
    br#"5:syscheck:{"component":"fim_file","type":"state","data":{"path":"/etc/a","timestamp":1}}"#;

/// How long "nothing happens" is observed.
const QUIET: Duration = Duration::from_millis(500);

struct Server {
    addr: SocketAddr,
    /// The key of `web01`, id `001`.
    key: AgentKey,
    /// The counters of `web01`, which continue on each connection.
    counters: AgentCounters,
    directory: TestDirectory,
    handle: RemotedHandle,
    events: Receiver<IngestEvent>,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

async fn start() -> Server {
    start_with(|_| {}).await
}

async fn start_with(adjust: impl FnOnce(&mut RemotedConfig)) -> Server {
    let directory = TestDirectory::new().await;
    let key = directory.enroll("web01").await;
    serve(directory, key, AgentCounters::new(), adjust).await
}

async fn serve(
    directory: TestDirectory,
    key: AgentKey,
    counters: AgentCounters,
    adjust: impl FnOnce(&mut RemotedConfig),
) -> Server {
    let mut cfg = RemotedConfig {
        addr: "127.0.0.1:0".parse().unwrap(),
        probe_rsync_no_data: false,
        event_buffer: 20_000,
        dump_frames_dir: None,
    };
    adjust(&mut cfg);
    let (remoted, events) = Remoted::bind(cfg, directory.agents.clone()).await.unwrap();
    let shutdown = CancellationToken::new();
    Server {
        addr: remoted.local_addr(),
        key,
        counters,
        directory,
        handle: remoted.handle(),
        events,
        task: tokio::spawn(remoted.run(shutdown.clone())),
        shutdown,
    }
}

impl Server {
    /// Connects as `web01` without sending anything.
    async fn connect(&self) -> FakeAgent {
        FakeAgent::connect(self.addr, self.key.clone(), self.counters.clone()).await
    }

    /// Connects as `web01` and waits for the startup ack.
    async fn start_agent(&self) -> FakeAgent {
        let mut agent = self.connect().await;
        agent.send(STARTUP).await;
        assert_eq!(agent.recv().await.as_deref(), Some(ACK));
        agent
    }

    /// Closes the connection of `agent`, the only one, and waits until the
    /// server has noticed.
    async fn go_offline(&mut self, agent: FakeAgent) {
        drop(agent);
        while self.next_event().await != disconnected() {}
    }

    /// Requires that `web01` is turned away without a reply.
    async fn assert_refused(&self) {
        let mut agent = self.connect().await;
        agent.send(STARTUP).await;
        assert_eq!(agent.recv_raw().await, None);
    }

    /// Stops the server and starts another one on the same database file.
    async fn restart(mut self) -> Server {
        self.stop().await;
        serve(
            self.directory.reopen().await,
            self.key,
            self.counters,
            |_| {},
        )
        .await
    }

    async fn next_event(&mut self) -> IngestEvent {
        timeout(Duration::from_secs(5), self.events.recv())
            .await
            .expect("no event")
            .expect("event channel closed")
    }

    fn assert_no_event(&mut self) {
        if let Ok(event) = self.events.try_recv() {
            panic!("unexpected event: {event:?}");
        }
    }

    async fn assert_no_event_for_a_while(&mut self) {
        if let Ok(event) = timeout(QUIET, self.events.recv()).await {
            panic!("unexpected event: {event:?}");
        }
    }

    /// Cancels the server and requires `run` to return promptly.
    async fn stop(&mut self) {
        self.shutdown.cancel();
        timeout(Duration::from_secs(1), &mut self.task)
            .await
            .expect("run did not return")
            .unwrap();
    }
}

fn connected(agent: &FakeAgent) -> IngestEvent {
    IngestEvent::Connected {
        agent_id: "001".to_owned(),
        peer: agent.local_addr(),
    }
}

fn disconnected() -> IngestEvent {
    IngestEvent::Disconnected {
        agent_id: "001".to_owned(),
    }
}

fn log_event(location: &str, message: &[u8]) -> IngestEvent {
    IngestEvent::Event {
        agent_id: "001".to_owned(),
        mq: '1',
        location: location.to_owned(),
        message: message.to_vec(),
    }
}

/// Replies come in order, so a pong as the next message also proves that
/// nothing sent before the ping was answered.
async fn assert_next_reply_is_pong(agent: &mut FakeAgent) {
    agent.send_raw_frame(b"#ping").await;
    assert_eq!(agent.recv_raw().await.as_deref(), Some(&b"#pong"[..]));
}

async fn assert_silent(agent: &mut FakeAgent) {
    if let Ok(reply) = timeout(QUIET, agent.recv_raw()).await {
        panic!("unexpected reply or close: {reply:?}");
    }
}

#[tokio::test]
async fn startup_gets_ack() {
    let mut server = start().await;
    let agent = server.start_agent().await;
    assert_eq!(server.next_event().await, connected(&agent));
}

#[tokio::test]
async fn keepalive_gets_ack_and_event() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    agent.send(KEEPALIVE).await;

    assert_eq!(agent.recv().await.as_deref(), Some(ACK));
    assert_eq!(server.next_event().await, connected(&agent));
    let IngestEvent::Keepalive { agent_id, info } = server.next_event().await else {
        panic!("expected a keepalive event");
    };
    assert_eq!(agent_id, "001");
    assert_eq!(info.agent_version.as_deref(), Some("v4.14.12"));
}

#[tokio::test]
async fn log_event_is_emitted() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    agent.send(LOG).await;

    assert_next_reply_is_pong(&mut agent).await;
    assert_eq!(server.next_event().await, connected(&agent));
    assert_eq!(
        server.next_event().await,
        log_event("/var/log/test/access.log", b"hello")
    );
}

#[tokio::test]
async fn non_utf8_log_is_preserved() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    agent.send(b"1:/a:\x66\xff\x6f").await;

    assert_eq!(server.next_event().await, connected(&agent));
    assert_eq!(
        server.next_event().await,
        log_event("/a", &[0x66, 0xff, 0x6f])
    );
}

#[tokio::test]
async fn shutdown_and_request_response_get_no_reply() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    agent.send(b"#!-agent shutdown ").await;
    agent.send(b"#!-req 1a2b ok done").await;

    assert_next_reply_is_pong(&mut agent).await;
    assert_eq!(server.next_event().await, connected(&agent));
    server.assert_no_event();
}

#[tokio::test]
async fn ping_gets_pong() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    assert_next_reply_is_pong(&mut agent).await;

    // A ping needs no key, so it must not count as authentication.
    server.assert_no_event();
    assert!(server.handle.connected().is_empty());
}

#[tokio::test]
async fn unknown_agent_is_disconnected() {
    let mut server = start().await;
    let key = AgentKey {
        id: "999".to_owned(),
        ..server.key.clone()
    };
    let mut agent = FakeAgent::connect(server.addr, key, AgentCounters::new()).await;
    agent.send(STARTUP).await;
    assert_eq!(agent.recv().await, None);
    server.assert_no_event();
}

#[tokio::test]
async fn wrong_key_is_disconnected() {
    let mut server = start().await;
    let key = AgentKey {
        raw_key: "0".repeat(64),
        ..server.key.clone()
    };
    let mut agent = FakeAgent::connect(server.addr, key, AgentCounters::new()).await;
    agent.send(STARTUP).await;
    assert_eq!(agent.recv().await, None);
    server.assert_no_event();
}

#[tokio::test]
async fn missing_id_prefix_is_disconnected() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    let msg = encode(STARTUP, &server.key.derived(), (1, 1), 1).unwrap();
    agent.send_raw_frame(&msg).await;
    assert_eq!(agent.recv().await, None);
    server.assert_no_event();
}

#[tokio::test]
async fn oversized_frame_is_disconnected() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    agent.write_bytes(&65537u32.to_le_bytes()).await;
    assert_eq!(agent.recv().await, None);
    server.assert_no_event();
}

#[tokio::test]
async fn frame_split_across_writes() {
    let server = start().await;
    let mut agent = server.connect().await;
    let mut frame = BytesMut::new();
    write_frame(&agent.seal(STARTUP), &mut frame).unwrap();

    // The first cut is inside the length prefix.
    for part in [&frame[..2], &frame[2..40], &frame[40..]] {
        agent.write_bytes(part).await;
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(agent.recv().await.as_deref(), Some(ACK));
}

#[tokio::test]
async fn second_connection_replaces_first() {
    let server = start().await;
    let mut first = server.start_agent().await;
    let mut second = server.start_agent().await;

    assert_eq!(first.recv().await, None);
    server.handle.send("001", b"hi".to_vec()).unwrap();
    assert_eq!(second.recv().await.as_deref(), Some(&b"hi"[..]));
    assert_eq!(server.handle.connected(), ["001"]);
}

#[tokio::test]
async fn replaced_session_does_not_emit_disconnected() {
    let mut server = start().await;
    let mut first = server.start_agent().await;
    let second = server.start_agent().await;
    assert_eq!(first.recv().await, None);

    assert_eq!(server.next_event().await, connected(&first));
    assert_eq!(server.next_event().await, connected(&second));
    server.assert_no_event_for_a_while().await;
    assert_eq!(server.handle.connected(), ["001"]);
}

#[tokio::test]
async fn closed_connection_emits_disconnected() {
    let mut server = start().await;
    let agent = server.start_agent().await;
    assert_eq!(server.next_event().await, connected(&agent));
    drop(agent);
    assert_eq!(server.next_event().await, disconnected());
    assert!(server.handle.connected().is_empty());
}

/// The old connection closes at about the time the new one starts, with a
/// varying lead, so that both sessions change the registry at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnects_never_leave_a_live_agent_offline() {
    let mut server = start_with(|cfg| cfg.event_buffer = 1).await;
    let mut previous = None;
    for round in 0..1000 {
        let mut agent = server.connect().await;
        let startup = agent.seal(STARTUP);
        drop(previous.take());
        let lead = Instant::now();
        while lead.elapsed() < Duration::from_micros(round % 100) {
            std::hint::spin_loop();
        }
        agent.send_raw_frame(&startup).await;
        let marker = round.to_string();
        agent.send(format!("1:round:{marker}").as_bytes()).await;

        let mut lifecycle = Vec::new();
        loop {
            let event = server.next_event().await;
            if event == log_event("round", marker.as_bytes()) {
                break;
            }
            lifecycle.push(event);
        }
        let online = connected(&agent);
        assert!(
            lifecycle == [online.clone()] || lifecycle == [disconnected(), online],
            "round {round}: {lifecycle:?}"
        );
        assert_eq!(server.handle.connected(), ["001"]);
        previous = Some(agent);
    }
}

#[tokio::test]
async fn second_agent_id_closes_the_connection() {
    let mut server = start().await;
    let other_key = server.directory.enroll("web02").await;
    let mut other = FakeAgent::connect(server.addr, other_key, AgentCounters::new()).await;
    let mut agent = server.start_agent().await;

    let foreign = other.seal(LOG);
    agent.send_raw_frame(&foreign).await;
    assert_eq!(agent.recv().await, None);
    assert_eq!(server.next_event().await, connected(&agent));
    assert_eq!(server.next_event().await, disconnected());
    server.assert_no_event();
}

#[tokio::test]
async fn replacing_an_agent_ends_its_session() {
    let mut server = start().await;
    let mut old = server.start_agent().await;
    let new_key = server.directory.enroll("web01").await;

    assert_eq!(
        server.handle.send("001", b"hi".to_vec()),
        Err(SendError::NotConnected)
    );
    // The old agent sends nothing, and is still cut off.
    assert_eq!(old.recv().await, None);
    assert_eq!(server.next_event().await, connected(&old));
    assert_eq!(server.next_event().await, disconnected());

    let mut old = server.connect().await;
    old.send(STARTUP).await;
    assert_eq!(old.recv().await, None);
    server.assert_no_event();

    let mut new = FakeAgent::connect(server.addr, new_key, AgentCounters::new()).await;
    new.send(STARTUP).await;
    assert_eq!(new.recv().await.as_deref(), Some(ACK));
    assert_eq!(server.handle.connected(), ["002"]);
}

#[tokio::test]
async fn replacing_an_agent_closes_a_connection_waiting_to_register() {
    let mut server = start_with(|cfg| cfg.event_buffer = 1).await;
    // Its `Connected` fills the channel, so no later connection can register.
    let first = server.start_agent().await;
    let key = server.directory.enroll("web02").await;
    let mut waiting = FakeAgent::connect(server.addr, key, AgentCounters::new()).await;
    waiting.send(STARTUP).await;
    assert_silent(&mut waiting).await;

    server.directory.enroll("web02").await;
    assert_eq!(waiting.recv().await, None);
    assert_eq!(server.next_event().await, connected(&first));
    // It never was connected, so it is not reported as disconnected either.
    server.assert_no_event_for_a_while().await;
}

/// The older session has left its place to the connection that now gives up.
#[tokio::test]
async fn replacing_an_agent_during_its_reconnect_reports_it_disconnected() {
    let mut server = start_with(|cfg| cfg.event_buffer = 1).await;
    // Its `Connected` fills the channel, so the reconnect has to wait.
    let mut first = server.start_agent().await;
    let mut second = server.connect().await;
    second.send(STARTUP).await;
    assert_eq!(first.recv().await, None);
    assert_silent(&mut second).await;

    server.directory.enroll("web01").await;
    // Closes at once, although the channel is still full.
    assert_eq!(second.recv().await, None);
    assert_eq!(server.next_event().await, connected(&first));
    assert_eq!(server.next_event().await, disconnected());
    assert!(server.handle.connected().is_empty());
    server.assert_no_event_for_a_while().await;
}

#[tokio::test]
async fn reconnect_without_event_receiver_leaves_no_session() {
    let mut server = start().await;
    let mut first = server.start_agent().await;
    server.events.close();

    let mut second = server.connect().await;
    second.send(STARTUP).await;
    assert_eq!(first.recv().await, None);
    assert_eq!(second.recv().await, None);
    assert!(server.handle.connected().is_empty());
}

#[tokio::test]
async fn unparseable_payload_keeps_the_connection_open() {
    let mut server = start_with(|cfg| cfg.probe_rsync_no_data = true).await;
    let mut agent = server.start_agent().await;
    for payload in [
        &b"1:/no-separator"[..],
        b"",
        b"5:syscheck:not json",
        b"5:syscheck:{\"component\":\"fim_file\",\"type\":\"state\",\"data\":\"\xff\"}",
        br#"5:syscheck:{"component":"a b","type":"integrity_check_global","data":{"id":1,"begin":"a","end":"b","checksum":"c"}}"#,
    ] {
        agent.send(payload).await;
    }
    agent.send(LOG).await;

    assert_next_reply_is_pong(&mut agent).await;
    assert_eq!(server.next_event().await, connected(&agent));
    assert_eq!(
        server.next_event().await,
        log_event("/var/log/test/access.log", b"hello")
    );
}

#[tokio::test]
async fn send_delivers_and_counters_increase() {
    let server = start().await;
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut agent = server.connect().await;
    agent.send(LOG).await;
    assert_next_reply_is_pong(&mut agent).await;

    let payload = b"#!-force_reconnect";
    server.handle.send("001", payload.to_vec()).unwrap();
    server.handle.send("001", payload.to_vec()).unwrap();
    let first = agent.recv_decoded().await.unwrap();
    let second = agent.recv_decoded().await.unwrap();

    assert_eq!(first.payload, payload);
    assert_eq!(second.payload, payload);
    assert!((second.global, second.local) > (first.global, first.local));
    // The counter starts at the current time, so it keeps rising across sessions.
    assert!(u64::from(first.global) >= started);
}

#[tokio::test]
async fn replies_never_reuse_a_counter() {
    let mut server = start().await;
    let mut used = Vec::new();
    // Three sessions within about a second, the last one after a restart.
    for session in 0..3 {
        if session == 2 {
            server = server.restart().await;
        }
        let mut agent = server.connect().await;
        for _ in 0..2 {
            agent.send(STARTUP).await;
            let reply = agent.recv_decoded().await.unwrap();
            used.push((reply.global, reply.local));
        }
    }
    assert!(used.is_sorted_by(|a, b| a < b), "{used:?}");
}

#[tokio::test]
async fn store_failure_closes_only_the_connection_it_hits() {
    let server = start().await;
    let mut bystander = server.connect().await;
    assert_next_reply_is_pong(&mut bystander).await;
    server.directory.store.close().await;

    // Its ack needs a counter from the store.
    server.assert_refused().await;
    assert_next_reply_is_pong(&mut bystander).await;
}

/// How often `gosentra_messages_refused_total{reason="replayed"}` was raised.
fn replayed_messages(recorder: &DebuggingRecorder) -> u64 {
    let name = "gosentra_messages_refused_total";
    let labels = vec![Label::new("reason", "replayed")];
    let key = CompositeKey::new(MetricKind::Counter, Key::from_parts(name, labels));
    let metrics = recorder.snapshotter().snapshot().into_vec();
    let value = metrics.into_iter().find(|(found, ..)| *found == key);
    match value {
        Some((.., DebugValue::Counter(count))) => count,
        _ => 0,
    }
}

#[tokio::test]
async fn replayed_startup_does_not_displace_a_live_agent() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start().await;
    let mut agent = server.connect().await;
    let startup = agent.seal(STARTUP);
    agent.send_raw_frame(&startup).await;
    assert_eq!(agent.recv().await.as_deref(), Some(ACK));

    let mut replay = server.connect().await;
    replay.send_raw_frame(&startup).await;
    assert_eq!(replay.recv_raw().await, None);
    assert_eq!(replayed_messages(&recorder), 1);

    assert_next_reply_is_pong(&mut agent).await;
    assert_eq!(server.next_event().await, connected(&agent));
    server.assert_no_event();
}

#[tokio::test]
async fn replayed_startup_does_not_displace_a_waiting_agent() {
    let mut server = start_with(|cfg| cfg.event_buffer = 1).await;
    // Its `Connected` fills the channel, so no later connection can register.
    let other_key = server.directory.enroll("web02").await;
    let mut other = FakeAgent::connect(server.addr, other_key, AgentCounters::new()).await;
    other.send(STARTUP).await;
    assert_eq!(other.recv().await.as_deref(), Some(ACK));
    let mut waiting = server.connect().await;
    let startup = waiting.seal(STARTUP);
    waiting.send_raw_frame(&startup).await;
    assert_silent(&mut waiting).await;

    let mut replay = server.connect().await;
    replay.send_raw_frame(&startup).await;
    assert_eq!(replay.recv_raw().await, None);

    server.next_event().await;
    assert_eq!(waiting.recv().await.as_deref(), Some(ACK));
    assert_eq!(server.next_event().await, connected(&waiting));
}

#[tokio::test]
async fn replayed_message_in_a_session_is_dropped() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start().await;
    let mut agent = server.start_agent().await;
    let log = agent.seal(LOG);
    agent.send_raw_frame(&log).await;
    agent.send_raw_frame(&log).await;

    assert_next_reply_is_pong(&mut agent).await;
    assert_eq!(server.next_event().await, connected(&agent));
    assert_eq!(
        server.next_event().await,
        log_event("/var/log/test/access.log", b"hello")
    );
    server.assert_no_event();
    assert_eq!(replayed_messages(&recorder), 1);
}

/// The threads of an agent may send their messages in another order than the
/// one in which they were numbered.
#[tokio::test]
async fn swapped_messages_are_both_accepted() {
    let mut server = start().await;
    let mut agent = server.start_agent().await;
    let first = agent.seal(b"1:/a:first");
    let second = agent.seal(b"1:/a:second");
    agent.send_raw_frame(&second).await;
    agent.send_raw_frame(&first).await;

    assert_eq!(server.next_event().await, connected(&agent));
    assert_eq!(server.next_event().await, log_event("/a", b"second"));
    assert_eq!(server.next_event().await, log_event("/a", b"first"));
}

#[tokio::test]
async fn agent_with_rolled_back_counter_reconnects() {
    let mut server = start().await;
    server.counters.set(0, 1000);
    let agent = server.start_agent().await;
    server.go_offline(agent).await;

    server.counters.set(0, 500);
    let mut agent = server.start_agent().await;
    // The session goes on from there.
    agent.send(LOG).await;
    assert_eq!(server.next_event().await, connected(&agent));
    assert_eq!(
        server.next_event().await,
        log_event("/var/log/test/access.log", b"hello")
    );
}

#[tokio::test]
async fn far_rolled_back_counter_needs_a_reset() {
    let mut server = start().await;
    let store = server.directory.store.clone();
    server.counters.set(5, 0);
    let agent = server.start_agent().await;
    server.go_offline(agent).await;

    // 50 000 messages back, as after restoring an old copy of the machine.
    server.counters.set(0, 0);
    server.assert_refused().await;
    assert!(store.request_counter_reset("web01").await.unwrap());
    let agent = server.start_agent().await;
    server.go_offline(agent).await;

    // The reset was good for one time.
    server.counters.set(5, 100);
    let agent = server.start_agent().await;
    server.go_offline(agent).await;
    server.counters.set(0, 100);
    server.assert_refused().await;
}

/// Otherwise the next replay, however old, would use it.
#[tokio::test]
async fn unneeded_counter_reset_is_withdrawn() {
    let mut server = start().await;
    let store = server.directory.store.clone();
    server.counters.set(5, 0);
    let agent = server.start_agent().await;
    server.go_offline(agent).await;

    assert!(store.request_counter_reset("web01").await.unwrap());
    let agent = server.start_agent().await;
    server.go_offline(agent).await;
    server.counters.set(0, 0);
    server.assert_refused().await;
}

/// The store fails while the server asks it for a requested reset.
#[tokio::test]
async fn failing_look_for_a_counter_reset_keeps_the_connection() {
    let server = start().await;
    server.directory.store.close().await;
    let mut agent = server.connect().await;
    // Gets no reply, which would need a counter from the store.
    agent.send(LOG).await;
    assert_next_reply_is_pong(&mut agent).await;
}

/// A replay can look like this as well.
#[tokio::test]
async fn small_rollback_does_not_use_up_a_counter_reset() {
    let mut server = start().await;
    let store = server.directory.store.clone();
    server.counters.set(5, 0);
    let agent = server.start_agent().await;
    server.go_offline(agent).await;

    assert!(store.request_counter_reset("web01").await.unwrap());
    server.counters.set(4, 0);
    let agent = server.start_agent().await;
    server.go_offline(agent).await;
    server.counters.set(0, 0);
    server.start_agent().await;
}

#[tokio::test]
async fn replay_next_to_a_live_agent_does_not_use_up_a_counter_reset() {
    let server = start().await;
    let store = &server.directory.store;
    let mut agent = server.connect().await;
    let startup = agent.seal(STARTUP);
    agent.send_raw_frame(&startup).await;
    assert_eq!(agent.recv().await.as_deref(), Some(ACK));

    assert!(store.request_counter_reset("web01").await.unwrap());
    let mut replay = server.connect().await;
    replay.send_raw_frame(&startup).await;
    assert_eq!(replay.recv_raw().await, None);
    assert_next_reply_is_pong(&mut agent).await;
    assert!(store.take_counter_reset("001").await.unwrap());
}

#[tokio::test]
async fn saved_counters_are_checked_after_a_restart() {
    let mut server = start().await;
    server.counters.set(5, 0);
    let agent = server.start_agent().await;
    server.go_offline(agent).await;
    server.directory.agents.save_counters().await.unwrap();

    let server = server.restart().await;
    server.counters.set(0, 0);
    server.assert_refused().await;
    server.counters.set(5, 1);
    server.start_agent().await;
}

/// `restart` saves nothing, like a crash.
#[tokio::test]
async fn granted_counter_reset_survives_a_crash() {
    let mut server = start().await;
    server.counters.set(5, 0);
    let agent = server.start_agent().await;
    server.go_offline(agent).await;
    server.directory.agents.save_counters().await.unwrap();

    server.counters.set(0, 0);
    let store = &server.directory.store;
    assert!(store.request_counter_reset("web01").await.unwrap());
    server.start_agent().await;
    let server = server.restart().await;
    server.start_agent().await;
}

#[tokio::test]
async fn send_to_unknown_agent_errors() {
    let server = start().await;
    assert_eq!(
        server.handle.send("042", b"hi".to_vec()),
        Err(SendError::NotConnected)
    );
}

#[tokio::test]
async fn send_rejects_oversized_payload() {
    let server = start().await;
    let mut agent = server.start_agent().await;
    assert_eq!(
        server.handle.send("001", vec![b'a'; MAX_PAYLOAD + 1]),
        Err(SendError::TooLarge)
    );

    let largest = vec![b'a'; MAX_PAYLOAD];
    server.handle.send("001", largest.clone()).unwrap();
    assert_eq!(agent.recv().await, Some(largest));
}

/// The agent never reads, so its socket fills up, then the queue behind it.
#[tokio::test]
async fn full_send_queue_closes_the_session() {
    let mut server = start().await;
    let agent = server.start_agent().await;
    assert_eq!(server.next_event().await, connected(&agent));

    // Random, so that it does not compress.
    let mut payload = vec![0; 60_000];
    rand::rng().fill_bytes(&mut payload);
    let mut result = Ok(());
    while result.is_ok() {
        result = server.handle.send("001", payload.clone());
        tokio::task::yield_now().await;
    }
    assert_eq!(result, Err(SendError::NotConnected));
    assert_eq!(server.next_event().await, disconnected());
    assert!(server.handle.connected().is_empty());
}

#[tokio::test]
async fn rsync_probe_replies_no_data() {
    let mut server = start_with(|cfg| cfg.probe_rsync_no_data = true).await;
    let mut agent = server.connect().await;
    agent.send(RSYNC_GLOBAL).await;
    assert_eq!(
        agent.recv().await.as_deref(),
        Some(
            &br#"#!-fim_file dbsync no_data {"begin":"/etc/a","end":"/etc/z","id":1700000000}"#[..]
        )
    );

    agent.send(RSYNC_STATE).await;
    assert_eq!(server.next_event().await, connected(&agent));
    assert_eq!(
        server.next_event().await,
        IngestEvent::RsyncState {
            agent_id: "001".to_owned(),
            component: "fim_file".to_owned(),
        }
    );
}

#[tokio::test]
async fn rsync_is_silent_without_probe() {
    let server = start().await;
    let mut agent = server.connect().await;
    agent.send(RSYNC_GLOBAL).await;
    assert_silent(&mut agent).await;
}

#[tokio::test]
async fn dumps_inbound_frames() {
    let dir = tempfile::tempdir().unwrap();
    let server = start_with(|cfg| cfg.dump_frames_dir = Some(dir.path().to_owned())).await;
    let mut agent = server.connect().await;
    let msg = agent.seal(STARTUP);
    agent.send_raw_frame(&msg).await;
    assert_eq!(agent.recv().await.as_deref(), Some(ACK));

    assert_eq!(
        fs::read_to_string(dir.path().join("001-0001.hex")).unwrap(),
        hex::encode(&msg)
    );
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn dumps_first_20_messages_across_reconnects() {
    let dir = tempfile::tempdir().unwrap();
    let server = start_with(|cfg| cfg.dump_frames_dir = Some(dir.path().to_owned())).await;

    let mut sent = Vec::new();
    for connection in 0..2 {
        let mut agent = server.connect().await;
        for n in 0..15 {
            let startup = format!(r#"#!-agent startup {{"version":"{connection}.{n}"}}"#);
            let msg = agent.seal(startup.as_bytes());
            agent.send_raw_frame(&msg).await;
            assert_eq!(agent.recv().await.as_deref(), Some(ACK));
            sent.push(hex::encode(&msg));
        }
    }

    let expected: Vec<_> = (1..=20).map(|n| format!("001-{n:04}.hex")).collect();
    assert_eq!(file_names(dir.path()), expected);
    for (name, msg) in expected.iter().zip(&sent) {
        assert_eq!(&fs::read_to_string(dir.path().join(name)).unwrap(), msg);
    }
}

#[tokio::test]
async fn undecodable_messages_are_not_dumped() {
    let dir = tempfile::tempdir().unwrap();
    let server = start_with(|cfg| cfg.dump_frames_dir = Some(dir.path().to_owned())).await;
    let key = AgentKey {
        raw_key: "0".repeat(64),
        ..server.key.clone()
    };
    let mut agent = FakeAgent::connect(server.addr, key, AgentCounters::new()).await;
    agent.send(STARTUP).await;
    assert_eq!(agent.recv().await, None);
    assert!(file_names(dir.path()).is_empty());
}

#[tokio::test]
async fn failing_dump_does_not_end_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let frames = dir.path().join("frames");
    let server = start_with(|cfg| cfg.dump_frames_dir = Some(frames.clone())).await;
    fs::remove_dir(&frames).unwrap();

    let mut agent = server.start_agent().await;
    assert_next_reply_is_pong(&mut agent).await;
}

#[tokio::test]
async fn unauthenticated_connection_is_closed_after_30_seconds() {
    let server = start().await;
    let mut online = server.start_agent().await;
    let mut silent = server.connect().await;
    // Also shows that the server has accepted the connection.
    assert_next_reply_is_pong(&mut silent).await;

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(25)).await;
    tokio::time::resume();
    assert_next_reply_is_pong(&mut silent).await;

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::time::resume();
    assert_eq!(silent.recv_raw().await, None);
    assert_next_reply_is_pong(&mut online).await;
}

#[tokio::test]
async fn serves_at_most_256_connections() {
    let server = start().await;
    let mut agents = Vec::new();
    for _ in 0..256 {
        let mut agent = server.connect().await;
        assert_next_reply_is_pong(&mut agent).await;
        agents.push(agent);
    }

    let mut waiting = server.connect().await;
    waiting.send_raw_frame(b"#ping").await;
    assert_silent(&mut waiting).await;
    agents.pop();
    assert_eq!(waiting.recv_raw().await.as_deref(), Some(&b"#pong"[..]));
}

#[tokio::test]
async fn shutdown_ends_idle_connections_and_the_event_stream() {
    let mut server = start().await;
    let mut unauthenticated = server.connect().await;
    assert_next_reply_is_pong(&mut unauthenticated).await;
    let mut agent = server.start_agent().await;
    server.stop().await;

    assert_eq!(unauthenticated.recv_raw().await, None);
    assert_eq!(agent.recv().await, None);
    assert_eq!(server.next_event().await, connected(&agent));
    assert_eq!(server.next_event().await, disconnected());
    // Closed although `server.handle` still exists, so a consumer can finish.
    assert_eq!(server.events.recv().await, None);
    assert!(server.handle.connected().is_empty());
}

#[tokio::test]
async fn full_event_channel_pauses_reading_but_not_shutdown() {
    let mut server = start_with(|cfg| cfg.event_buffer = 1).await;
    // Its `Connected` stays in the channel and fills it.
    let mut agent = server.start_agent().await;
    agent.send(LOG).await;
    agent.send_raw_frame(b"#ping").await;
    assert_silent(&mut agent).await;

    server.stop().await;
    assert_eq!(agent.recv().await, None);
    assert!(server.handle.connected().is_empty());
}

#[tokio::test]
async fn session_blocked_on_full_event_channel_can_be_replaced() {
    let mut server = start_with(|cfg| cfg.event_buffer = 1).await;
    let mut first = server.start_agent().await;
    first.send(LOG).await;
    first.send_raw_frame(b"#ping").await;
    assert_silent(&mut first).await;

    // Nothing takes events yet, and still the first connection must close.
    let mut second = server.connect().await;
    second.send(STARTUP).await;
    assert_eq!(first.recv().await, None);

    assert_eq!(server.next_event().await, connected(&first));
    assert_eq!(server.next_event().await, connected(&second));
    assert_eq!(second.recv().await.as_deref(), Some(ACK));
    assert_eq!(server.handle.connected(), ["001"]);
}

#[tokio::test]
async fn connection_waiting_to_register_can_be_replaced() {
    let mut server = start_with(|cfg| cfg.event_buffer = 1).await;
    let mut first = server.start_agent().await;
    let mut second = server.connect().await;
    second.send(STARTUP).await;
    // The second connection has authenticated, and waits for room for its event.
    assert_eq!(first.recv().await, None);

    let mut third = server.connect().await;
    third.send(STARTUP).await;
    assert_eq!(second.recv().await, None);

    // The second connection never became a session, so it leaves no events.
    assert_eq!(server.next_event().await, connected(&first));
    assert_eq!(server.next_event().await, connected(&third));
    assert_eq!(third.recv().await.as_deref(), Some(ACK));
    assert_eq!(server.handle.connected(), ["001"]);
    server.handle.send("001", b"hi".to_vec()).unwrap();
    assert_eq!(third.recv().await.as_deref(), Some(&b"hi"[..]));

    server.stop().await;
    assert_eq!(server.next_event().await, disconnected());
    assert_eq!(server.events.recv().await, None);
}

#[tokio::test]
async fn reconnect_storm_leaves_room_for_other_connections() {
    let mut server = start_with(|cfg| cfg.event_buffer = 1).await;
    // Its `Connected` fills the channel, so no later connection can register.
    let _first = server.start_agent().await;
    // More than the server has connection slots.
    for _ in 0..300 {
        let mut agent = server.connect().await;
        agent.send(STARTUP).await;
    }

    let mut other = server.connect().await;
    assert_next_reply_is_pong(&mut other).await;
    server.stop().await;
}

#[tokio::test]
async fn agent_that_never_reads_does_not_delay_shutdown() {
    let mut server = start().await;
    let mut agent = server.start_agent().await;
    let mut pings = BytesMut::new();
    for _ in 0..10_000 {
        write_frame(b"#ping", &mut pings).unwrap();
    }
    // Stalls once the pongs fill the socket and the writer queue, because the
    // server then stops reading.
    while timeout(QUIET, agent.write_bytes(&pings)).await.is_ok() {}
    server.stop().await;
}
