mod common;

use std::fs::{self, File};
use std::future::ready;
use std::net::SocketAddr;
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use common::{AgentCounters, FakeAgent, TestDirectory, connect_from};
use gosentra_ingest::{
    IngestEvent, LogEvent, QueueLimits, Remoted, RemotedConfig, RemotedHandle, SendError,
    SessionInfo,
};
use gosentra_proto::frame::write_frame;
use gosentra_proto::keys::AgentKey;
use gosentra_proto::secure::{MAX_PAYLOAD, encode};
use metrics::{Key, Label};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::{CompositeKey, MetricKind};
use rand::Rng;
use time::OffsetDateTime;
use tokio::sync::mpsc::UnboundedReceiver;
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
/// How long to wait for what must happen.
const PATIENCE: Duration = Duration::from_secs(5);

/// The number of small events for which [`small_queue`] has room.
const SMALL_QUEUE_EVENTS: usize = 7;

fn small_queue(cfg: &mut RemotedConfig) {
    cfg.queue = QueueLimits {
        bytes: 4096,
        bytes_per_agent: 4096,
    };
}

struct Server {
    addr: SocketAddr,
    /// The key of `web01`, id `001`.
    key: AgentKey,
    /// The counters of `web01`, which continue on each connection.
    counters: AgentCounters,
    directory: TestDirectory,
    handle: RemotedHandle,
    events: UnboundedReceiver<IngestEvent>,
    shutdown: CancellationToken,
    task: JoinHandle<u64>,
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
        queue: QueueLimits::default(),
        idle_timeout: Duration::from_secs(120),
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

    /// Connects as `web01` from another address, without sending anything.
    async fn connect_from(&self, source: [u8; 4]) -> FakeAgent {
        let stream = connect_from(source, self.addr).await;
        FakeAgent::on(stream, self.key.clone(), self.counters.clone())
    }

    /// Opens `count` connections from `source` that the server keeps.
    async fn connect_idle(&self, source: [u8; 4], count: usize) -> Vec<FakeAgent> {
        let mut idle = Vec::new();
        for _ in 0..count {
            let mut agent = self.connect_from(source).await;
            assert_next_reply_is_pong(&mut agent).await;
            idle.push(agent);
        }
        idle
    }

    /// Requires that a connection from `source` is closed at once.
    async fn assert_no_slot(&self, source: [u8; 4]) {
        let mut agent = self.connect_from(source).await;
        assert_eq!(agent.recv_raw().await, None);
    }

    /// Connects as `web01` and waits for the startup ack.
    async fn start_agent(&self) -> FakeAgent {
        let mut agent = self.connect().await;
        agent.send(STARTUP).await;
        assert_eq!(agent.recv().await.as_deref(), Some(ACK));
        agent
    }

    /// Enrolls `name` and connects as it, without sending anything.
    async fn connect_as_new(&self, name: &str) -> FakeAgent {
        let key = self.directory.enroll(name).await;
        FakeAgent::connect(self.addr, key, AgentCounters::new()).await
    }

    /// Connects as `web01` and sends `count` lines, more than [`small_queue`]
    /// has room for. Returns once it is full.
    async fn start_blocked_agent(&self, count: usize) -> FakeAgent {
        let mut agent = self.start_agent().await;
        self.fill_queue(&mut agent, count).await;
        agent
    }

    /// Lets the new agent `web02` fill [`small_queue`] with the first of 8
    /// lines.
    async fn start_busy_neighbor(&self) -> FakeAgent {
        let mut agent = self.connect_as_new("web02").await;
        self.fill_queue(&mut agent, 8).await;
        agent
    }

    async fn fill_queue(&self, agent: &mut FakeAgent, count: usize) {
        assert!(count > SMALL_QUEUE_EVENTS);
        send_lines(agent, 0..count).await;
        self.wait_until("the queue is full", |server| {
            server.events.len() == SMALL_QUEUE_EVENTS
        })
        .await;
    }

    /// Closes the connection of `agent`, the only one, and waits until the
    /// server has noticed.
    async fn go_offline(&self, agent: FakeAgent) {
        drop(agent);
        self.wait_until_offline().await;
    }

    async fn wait_until_offline(&self) {
        self.wait_until("no agent is connected", |server| {
            server.handle.sessions().is_empty()
        })
        .await;
    }

    async fn wait_until(&self, what: &str, is_done: impl Fn(&Server) -> bool) {
        let done = async {
            while !is_done(self) {
                sleep(Duration::from_millis(5)).await;
            }
        };
        let waited = timeout(PATIENCE, done).await;
        assert!(waited.is_ok(), "waited in vain until {what}");
    }

    /// Requires that `web01` is turned away without a reply.
    async fn assert_refused(&self) {
        let mut agent = self.connect().await;
        agent.send(STARTUP).await;
        assert_eq!(agent.recv_raw().await, None);
    }

    /// Requires that a connection that starts with `msg` is closed without a
    /// reply.
    async fn assert_message_refused(&self, msg: &[u8]) {
        let mut agent = self.connect().await;
        agent.send_raw_frame(msg).await;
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

    /// The only session.
    fn session(&self) -> SessionInfo {
        let mut sessions = self.handle.sessions();
        assert_eq!(sessions.len(), 1, "{sessions:?}");
        sessions.remove(0)
    }

    async fn next_event(&mut self) -> IngestEvent {
        timeout(PATIENCE, self.events.recv())
            .await
            .expect("no event")
            .expect("event channel closed")
    }

    async fn next_log(&mut self) -> LogEvent {
        match self.next_event().await {
            IngestEvent::Log(log) => log,
            event => panic!("not a log event: {event:?}"),
        }
    }

    async fn assert_next_log(&mut self, location: &str, message: &[u8]) {
        let log = self.next_log().await;
        assert_eq!((log.mq, &*log.location), ('1', location));
        assert_eq!(log.message, message);
    }

    /// Requires the lines of [`send_lines`] with these numbers as the next
    /// events.
    async fn assert_next_lines(&mut self, numbers: Range<usize>) {
        for n in numbers {
            let log = self.next_log().await;
            let message = String::from_utf8(log.message).unwrap();
            assert_eq!(message, format!("line {n}"));
        }
    }

    fn assert_no_event(&mut self) {
        if let Ok(event) = self.events.try_recv() {
            panic!("unexpected event: {event:?}");
        }
    }

    /// Requires that the event stream ends here.
    async fn assert_no_more_events(&mut self) {
        let next = timeout(PATIENCE, self.events.recv()).await;
        let next = next.expect("the event stream did not end");
        assert!(next.is_none(), "unexpected event: {next:?}");
    }

    /// Cancels the server and requires `run` to return without using up the
    /// time that sessions have to drain. Returns what `run` does, the number of
    /// events lost since then.
    async fn stop(&mut self) -> u64 {
        self.shutdown.cancel();
        timeout(Duration::from_secs(3), &mut self.task)
            .await
            .expect("run did not return")
            .unwrap()
    }
}

/// Sends `line <n>` for each of the numbers, in one write.
async fn send_lines(agent: &mut FakeAgent, numbers: Range<usize>) {
    let mut out = BytesMut::new();
    for n in numbers {
        let msg = agent.seal(format!("1:/a:line {n}").as_bytes());
        write_frame(&msg, &mut out).unwrap();
    }
    agent.write_bytes(&out).await;
}

/// Sends lines of which some stay on their way, because a blocked server has no
/// room for them.
async fn send_more_than_fits(agent: &mut FakeAgent, numbers: Range<usize>) {
    send_lines(agent, numbers).await;
    let received = timeout(QUIET, agent.wait_until_received()).await;
    assert!(received.is_err(), "the server has room for all lines");
}

/// The value of the counter `name` with this label. Reading resets all of them.
fn counted(recorder: &DebuggingRecorder, name: &'static str, label: Label) -> u64 {
    let labels = vec![label];
    let key = CompositeKey::new(MetricKind::Counter, Key::from_parts(name, labels));
    let metrics = recorder.snapshotter().snapshot().into_vec();
    let value = metrics.into_iter().find(|(found, ..)| *found == key);
    match value {
        Some((.., DebugValue::Counter(count))) => count,
        _ => 0,
    }
}

fn dropped_events(recorder: &DebuggingRecorder, reason: &'static str) -> u64 {
    let reason = Label::new("reason", reason);
    counted(recorder, "gosentra_events_dropped_total", reason)
}

fn refused_messages(recorder: &DebuggingRecorder, reason: &'static str) -> u64 {
    let reason = Label::new("reason", reason);
    counted(recorder, "gosentra_messages_refused_total", reason)
}

fn refused_connections(recorder: &DebuggingRecorder) -> u64 {
    let listener = Label::new("listener", "remoted");
    counted(recorder, "gosentra_connections_refused_total", listener)
}

fn replayed_messages(recorder: &DebuggingRecorder) -> u64 {
    refused_messages(recorder, "replayed")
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
async fn startup_gets_ack_and_a_session() {
    let server = start().await;
    let before = OffsetDateTime::now_utc();
    let agent = server.start_agent().await;

    let session = server.session();
    assert_eq!(&*session.agent_id, "001");
    assert_eq!(session.peer, agent.local_addr());
    assert!(session.connected_at >= before);
    assert_eq!(session.keepalive, None);
}

#[tokio::test]
async fn sessions_report_keepalive_details() {
    let server = start().await;
    let mut agent = server.connect().await;
    agent.send(KEEPALIVE).await;
    assert_eq!(agent.recv().await.as_deref(), Some(ACK));

    let first = server.session();
    let keepalive = first.keepalive.unwrap();
    assert_eq!(keepalive.agent_version.as_deref(), Some("v4.14.12"));
    assert_eq!(keepalive.agent_ip.as_deref(), Some("192.0.2.10"));

    agent.send(KEEPALIVE).await;
    assert_eq!(agent.recv().await.as_deref(), Some(ACK));
    let second = server.session();
    assert!(second.last_seen_at > first.last_seen_at);
    assert_eq!(second.connected_at, first.connected_at);
}

#[tokio::test]
async fn log_event_carries_agent_name_and_time() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    let before = OffsetDateTime::now_utc();
    agent.send(LOG).await;

    let log = server.next_log().await;
    assert_eq!((&*log.agent_id, &*log.agent_name), ("001", "web01"));
    assert_eq!(log.mq, '1');
    assert_eq!(log.location, "/var/log/test/access.log");
    assert_eq!(log.message, b"hello");
    assert!((before..=OffsetDateTime::now_utc()).contains(&log.received_at));
    // It gets no reply.
    assert_next_reply_is_pong(&mut agent).await;
}

#[tokio::test]
async fn non_utf8_log_is_preserved() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    agent.send(b"1:/a:\x66\xff\x6f").await;
    server.assert_next_log("/a", &[0x66, 0xff, 0x6f]).await;
}

#[tokio::test]
async fn shutdown_and_request_response_get_no_reply() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    agent.send(b"#!-agent shutdown ").await;
    agent.send(b"#!-req 1a2b ok done").await;

    assert_next_reply_is_pong(&mut agent).await;
    server.assert_no_event();
}

#[tokio::test]
async fn ping_gets_pong() {
    let server = start().await;
    let mut agent = server.connect().await;
    assert_next_reply_is_pong(&mut agent).await;
    // A ping needs no key, so it must not count as authentication.
    assert!(server.handle.sessions().is_empty());
}

#[tokio::test]
async fn unknown_agent_is_disconnected() {
    let server = start().await;
    let key = AgentKey {
        id: "999".to_owned(),
        ..server.key.clone()
    };
    let mut agent = FakeAgent::connect(server.addr, key, AgentCounters::new()).await;
    agent.send(STARTUP).await;
    assert_eq!(agent.recv().await, None);
    assert!(server.handle.sessions().is_empty());
}

#[tokio::test]
async fn wrong_key_is_disconnected() {
    let server = start().await;
    let key = AgentKey {
        raw_key: "0".repeat(64),
        ..server.key.clone()
    };
    let mut agent = FakeAgent::connect(server.addr, key, AgentCounters::new()).await;
    agent.send(STARTUP).await;
    assert_eq!(agent.recv().await, None);
    assert!(server.handle.sessions().is_empty());
}

#[tokio::test]
async fn missing_id_prefix_is_disconnected() {
    let server = start().await;
    let msg = encode(STARTUP, &server.key.derived(), (1, 1), 1).unwrap();
    server.assert_message_refused(&msg).await;
}

#[tokio::test]
async fn oversized_frame_is_disconnected() {
    let server = start().await;
    let mut agent = server.connect().await;
    agent.write_bytes(&65537u32.to_le_bytes()).await;
    assert_eq!(agent.recv().await, None);
}

#[tokio::test]
async fn zero_length_frame_closes() {
    let server = start().await;
    let mut agent = server.start_agent().await;
    agent.write_bytes(&0u32.to_le_bytes()).await;
    assert_eq!(agent.recv().await, None);
    server.wait_until_offline().await;
}

#[tokio::test]
async fn zlib_bomb_closes() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start().await;
    let mut agent = server.start_agent().await;
    let mut frames = BytesMut::new();
    write_frame(&agent.seal_bomb(), &mut frames).unwrap();
    // Not taken any more.
    write_frame(&agent.seal(LOG), &mut frames).unwrap();
    agent.write_bytes(&frames).await;
    assert_eq!(agent.recv().await, None);
    server.wait_until_offline().await;
    server.assert_no_event();
    assert_eq!(dropped_events(&recorder, "undecodable"), 2);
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
async fn two_frames_in_one_write() {
    let mut server = start().await;
    let mut agent = server.connect().await;
    let mut frames = BytesMut::new();
    write_frame(&agent.seal(STARTUP), &mut frames).unwrap();
    write_frame(&agent.seal(LOG), &mut frames).unwrap();
    agent.write_bytes(&frames).await;

    assert_eq!(agent.recv().await.as_deref(), Some(ACK));
    server
        .assert_next_log("/var/log/test/access.log", b"hello")
        .await;
}

#[tokio::test]
async fn second_connection_replaces_first() {
    let server = start().await;
    let mut first = server.start_agent().await;
    let mut second = server.start_agent().await;

    assert_eq!(first.recv().await, None);
    assert_eq!(server.session().peer, second.local_addr());
    server.handle.send("001", b"hi".to_vec()).unwrap();
    assert_eq!(second.recv().await.as_deref(), Some(&b"hi"[..]));
}

#[tokio::test]
async fn closed_connection_ends_its_session() {
    let server = start().await;
    let agent = server.start_agent().await;
    server.go_offline(agent).await;
    assert_eq!(
        server.handle.send("001", b"hi".to_vec()),
        Err(SendError::NotConnected)
    );
}

/// The old connection closes at about the time the new one starts, with a
/// varying lead, so that both sessions change the registry at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnects_never_leave_a_live_agent_offline() {
    let mut server = start_with(small_queue).await;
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

        server.assert_next_log("round", marker.as_bytes()).await;
        assert_eq!(server.session().peer, agent.local_addr());
        previous = Some(agent);
    }
}

#[tokio::test]
async fn second_agent_id_closes_the_connection() {
    let mut server = start().await;
    let mut other = server.connect_as_new("web02").await;
    let mut agent = server.start_agent().await;

    let foreign = other.seal(LOG);
    agent.send_raw_frame(&foreign).await;
    assert_eq!(agent.recv().await, None);
    server.wait_until_offline().await;
    server.assert_no_event();
}

/// The agent may have sent its last lines just before it was cut off, or the
/// machine crashed.
#[tokio::test]
async fn lines_survive_a_reset_connection() {
    let mut server = start_with(small_queue).await;
    let mut agent = server.start_agent().await;
    for part in 0..5 {
        send_lines(&mut agent, part * 100..(part + 1) * 100).await;
        // Its ack cannot be sent any more, which must not stop the reading.
        agent.send(KEEPALIVE).await;
    }
    agent.wait_until_received().await;
    agent.reset();

    server.assert_next_lines(0..500).await;
    server.wait_until_offline().await;
    server.assert_no_event();
}

/// A stock agent does this when it could not send for 30 seconds.
#[tokio::test]
async fn message_cut_off_by_the_end_of_the_connection_counts_as_lost() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start().await;
    let mut agent = server.start_agent().await;
    send_lines(&mut agent, 0..1).await;
    let mut frame = BytesMut::new();
    write_frame(&agent.seal(LOG), &mut frame).unwrap();
    agent.write_bytes(&frame[..frame.len() - 1]).await;
    server.go_offline(agent).await;

    server.assert_next_lines(0..1).await;
    server.assert_no_event();
    assert_eq!(dropped_events(&recorder, "truncated"), 1);
}

/// What the agent had not sent yet is gone, and nobody knows how much that was.
#[tokio::test]
async fn reset_connection_counts_as_a_loss() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start().await;
    let mut agent = server.start_agent().await;
    send_lines(&mut agent, 0..1).await;
    agent.wait_until_received().await;
    agent.reset();

    server.assert_next_lines(0..1).await;
    server.wait_until_offline().await;
    assert_eq!(dropped_events(&recorder, "failed"), 1);
}

/// The system reports the reset only once. Here it is the writer that gets the
/// report, because the session waits for the queue.
#[tokio::test]
async fn reset_noticed_while_an_answer_waits_counts_as_a_loss() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start_with(small_queue).await;
    let mut agent = server.start_agent().await;
    let mut frames = BytesMut::new();
    write_frame(&agent.seal(KEEPALIVE), &mut frames).unwrap();
    for n in 0..20 {
        let line = agent.seal(format!("1:/a:line {n}").as_bytes());
        write_frame(&line, &mut frames).unwrap();
    }
    agent.write_bytes(&frames).await;
    // The server shares the only thread, so it has not answered yet.
    agent.reset();
    sleep(QUIET).await;

    server.assert_next_lines(0..20).await;
    server.wait_until_offline().await;
    assert_eq!(dropped_events(&recorder, "failed"), 1);
}

/// The writer gets no answer out, because the agent has closed the connection.
/// Everything that it sent before is there, so nothing is lost.
#[tokio::test]
async fn answers_to_a_closed_connection_are_no_loss() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start_with(small_queue).await;
    let mut agent = server.start_agent().await;
    agent.send(KEEPALIVE).await;
    send_lines(&mut agent, 0..250).await;
    agent.send(KEEPALIVE).await;
    send_lines(&mut agent, 250..500).await;
    agent.wait_until_received().await;
    drop(agent);

    // The answer to each keepalive, once it is read. The first one makes the
    // system of the agent refuse the second one.
    server.assert_next_lines(0..10).await;
    let_time_pass(Duration::from_secs(5)).await;
    sleep(QUIET).await;
    server.assert_next_lines(10..260).await;
    let_time_pass(Duration::from_secs(5)).await;
    sleep(QUIET).await;
    server.assert_next_lines(260..500).await;
    server.wait_until_offline().await;
    assert_eq!(dropped_events(&recorder, "failed"), 0);
}

/// There is always something left to read, although the server keeps up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn steady_fast_sender_gets_its_acks() {
    const PACE: Duration = Duration::from_micros(500);

    let server = start().await;
    let mut agent = server.start_agent().await;
    let line = [&b"1:/a:"[..], &[b'x'; 250]].concat();
    let started = Instant::now();
    let mut lines = 0;
    for keepalive in 0..2 {
        agent.send(KEEPALIVE).await;
        let sent_at = Instant::now();
        let ack = loop {
            assert!(
                sent_at.elapsed() < Duration::from_secs(8),
                "no ack for keepalive {keepalive}"
            );
            // Timers of tokio are too coarse for a steady pace. The server has
            // other threads.
            thread::sleep((PACE * lines).saturating_sub(started.elapsed()));
            tokio::select! {
                biased;
                ack = agent.recv() => break ack,
                () = ready(()) => {}
            }
            agent.send(&line).await;
            lines += 1;
        };
        assert_eq!(ack.as_deref(), Some(ACK));
    }
    let rate = f64::from(lines) / started.elapsed().as_secs_f64();
    assert!(rate >= 1000.0, "only {rate:.0} lines per second");
}

/// An agent that got its last ack in time gets the next one as well, however
/// much is left to read.
#[tokio::test]
async fn acks_do_not_wait_for_a_full_queue() {
    let mut server = start_with(small_queue).await;
    let mut agent = server.start_agent().await;
    for _ in 0..3 {
        let_time_pass(Duration::from_secs(20)).await;
        agent.send(KEEPALIVE).await;
        send_lines(&mut agent, 0..500).await;
        // The keepalive is read now, but not all of the lines.
        server.assert_next_lines(0..10).await;
        let_time_pass(Duration::from_secs(4)).await;
        assert_eq!(agent.recv().await.as_deref(), Some(ACK));
        server.assert_next_lines(10..500).await;
    }
}

/// The agent gave up while the server did not read. Its system still has lines
/// to deliver, but throws them away if the server writes to it now.
#[tokio::test]
async fn late_reply_does_not_destroy_lines_on_their_way() {
    let mut server = start_with(small_queue).await;
    let mut agent = server.start_blocked_agent(20).await;
    agent.send(KEEPALIVE).await;
    send_more_than_fits(&mut agent, 20..4000).await;
    drop(agent);

    server.assert_next_lines(0..4000).await;
}

/// As above, but the server needs so long to read the lines that an agent that
/// is certainly there would have got its answer meanwhile.
#[tokio::test]
async fn late_reply_waits_for_a_slow_queue() {
    let mut server = start_with(small_queue).await;
    let mut agent = server.start_blocked_agent(20).await;
    agent.send(KEEPALIVE).await;
    send_more_than_fits(&mut agent, 20..4000).await;
    drop(agent);
    let_time_pass(Duration::from_secs(31)).await;

    // The keepalive is read now.
    server.assert_next_lines(0..100).await;
    let_time_pass(Duration::from_secs(6)).await;
    sleep(QUIET).await;
    server.assert_next_lines(100..4000).await;
}

/// The agent could not send any more when it got the ack, so it gives up sooner
/// than 30 seconds after it.
#[tokio::test]
async fn late_command_does_not_destroy_lines_on_their_way() {
    let mut server = start_with(small_queue).await;
    let mut agent = server.start_agent().await;
    agent.send(KEEPALIVE).await;
    send_more_than_fits(&mut agent, 0..4000).await;
    let_time_pass(Duration::from_secs(5)).await;
    assert_eq!(agent.recv().await.as_deref(), Some(ACK));

    let_time_pass(Duration::from_secs(23)).await;
    server.handle.send("001", b"hi".to_vec()).unwrap();
    // The writer has it when the time passes.
    sleep(Duration::from_millis(20)).await;
    let_time_pass(Duration::from_secs(2)).await;
    // It is stuck for 30 seconds now.
    drop(agent);
    let_time_pass(Duration::from_secs(4)).await;
    sleep(QUIET).await;
    server.assert_next_lines(0..4000).await;
}

/// Checks the counters as well: the startup of the second connection has a
/// higher one than all the lines that are still to be read from the first.
#[tokio::test]
async fn lines_survive_replacement() {
    let mut server = start_with(small_queue).await;
    let mut first = server.start_blocked_agent(500).await;
    first.wait_until_received().await;

    // Gives way before it gets a reply. Its lines are lost.
    let mut interim = server.connect().await;
    send_lines(&mut interim, 1000..1002).await;
    // Closes for writing at once, although nothing takes events yet.
    assert_eq!(first.recv().await, None);
    drop(first);
    let mut second = server.connect().await;
    second.send(STARTUP).await;
    assert_eq!(interim.recv().await, None);
    assert_silent(&mut second).await;

    server.assert_next_lines(0..250).await;
    // Waiting for the queue does not use up the time to drain.
    let_time_pass(Duration::from_secs(11)).await;
    server.assert_next_lines(250..500).await;
    assert_eq!(second.recv().await.as_deref(), Some(ACK));
    send_lines(&mut second, 500..501).await;
    server.assert_next_lines(500..501).await;
    assert_eq!(server.session().peer, second.local_addr());
}

/// A stock agent closes its old connection. This one does not.
#[tokio::test]
async fn replaced_connection_that_stays_open_is_closed_after_a_second() {
    let mut server = start().await;
    let mut first = server.start_agent().await;
    let mut second = server.connect().await;
    second.send(STARTUP).await;
    assert_eq!(first.recv().await, None);
    send_lines(&mut first, 0..1).await;
    // A replaced session answers nothing.
    first.send(KEEPALIVE).await;
    assert_silent(&mut second).await;

    assert_eq!(second.recv().await.as_deref(), Some(ACK));
    server.assert_next_lines(0..1).await;
    assert_eq!(first.recv().await, None);
}

#[tokio::test]
async fn replaced_connection_that_keeps_sending_is_closed_after_8_mib() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let server = start().await;
    let mut first = server.start_agent().await;
    let mut pings = BytesMut::new();
    for _ in 0..10_000 {
        write_frame(b"#ping", &mut pings).unwrap();
    }
    let mut second = server.connect().await;
    second.send(STARTUP).await;
    assert_eq!(first.recv().await, None);

    let mut sent = 0;
    let flood = async {
        while first.try_write_bytes(&pings).await.is_ok() {
            sent += pings.len();
        }
    };
    timeout(Duration::from_secs(30), flood).await.unwrap();
    assert!(sent >= 8 << 20, "closed after {sent} bytes");
    assert_eq!(second.recv().await.as_deref(), Some(ACK));
    // How much was lost is not known.
    assert_eq!(dropped_events(&recorder, "drain_limit"), 1);
}

/// While the agent is offline, its recorded startup is accepted. What follows
/// needs no key either, and must not keep the agent itself out.
#[tokio::test]
async fn replayer_cannot_lock_an_agent_out() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start().await;
    let mut agent = server.connect().await;
    let startup = agent.seal(STARTUP);
    agent.send_raw_frame(&startup).await;
    assert_eq!(agent.recv().await.as_deref(), Some(ACK));
    let lines: Vec<_> = (0..60).map(|_| agent.seal(LOG)).collect();
    for line in &lines {
        agent.send_raw_frame(line).await;
        server.next_event().await;
    }
    server.go_offline(agent).await;
    let mut replayer = server.connect().await;
    replayer.send_raw_frame(&startup).await;
    assert_eq!(replayer.recv().await.as_deref(), Some(ACK));

    let reconnected_at = tokio::time::Instant::now();
    let mut agent = server.connect().await;
    agent.send(STARTUP).await;
    assert_eq!(replayer.recv().await, None);
    let mut reply = None;
    for line in &lines {
        let mut frames = BytesMut::new();
        write_frame(b"#ping", &mut frames).unwrap();
        write_frame(line, &mut frames).unwrap();
        // Fails once the server has closed the connection.
        let _ = replayer.try_write_bytes(&frames).await;
        tokio::select! {
            // The line has been read, so the time that passes now counts.
            _ = server.next_event() => {}
            ack = agent.recv() => {
                reply = ack;
                break;
            }
        }
        let_time_pass(Duration::from_millis(300)).await;
    }
    let waited = reconnected_at.elapsed();
    let expected = Duration::from_secs(10)..Duration::from_secs(15);
    assert!(expected.contains(&waited), "closed after {waited:?}");
    assert_eq!(reply.as_deref(), Some(ACK));
    assert_eq!(server.session().peer, agent.local_addr());
    assert_eq!(dropped_events(&recorder, "drain_limit"), 1);
}

#[tokio::test]
async fn replaced_session_gets_no_messages() {
    let server = start_with(small_queue).await;
    let mut first = server.start_blocked_agent(8).await;
    let mut second = server.connect().await;
    second.send(STARTUP).await;
    assert_eq!(first.recv().await, None);

    // The session is still there, but its agent has gone.
    assert_eq!(server.session().peer, first.local_addr());
    assert_eq!(
        server.handle.send("001", b"hi".to_vec()),
        Err(SendError::NotConnected)
    );
}

/// Without the ack, an agent keeps its lines in its log files. It is there all
/// the same, so it is listed.
#[tokio::test]
async fn full_queue_withholds_the_startup_ack() {
    for event in [LOG, RSYNC_STATE] {
        let mut server = start_with(small_queue).await;
        let mut busy = server.connect_as_new("web02").await;
        while server.events.len() < SMALL_QUEUE_EVENTS {
            busy.send(event).await;
            assert_next_reply_is_pong(&mut busy).await;
        }

        let before = OffsetDateTime::now_utc();
        let mut agent = server.connect().await;
        agent.send(STARTUP).await;
        assert_silent(&mut agent).await;
        let sessions = server.handle.sessions();
        let peers: Vec<_> = sessions.iter().map(|session| session.peer).collect();
        assert_eq!(peers, [agent.local_addr(), busy.local_addr()]);
        let waiting = &sessions[0];
        assert_eq!(&*waiting.agent_id, "001");
        assert!(waiting.connected_at >= before && waiting.last_seen_at >= before);
        assert_eq!(
            server.handle.send("001", b"hi".to_vec()),
            Err(SendError::NotConnected)
        );

        for _ in 0..SMALL_QUEUE_EVENTS {
            server.next_event().await;
        }
        assert_eq!(agent.recv().await.as_deref(), Some(ACK));
        let sessions = server.handle.sessions();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].connected_at, waiting.connected_at);
        server.handle.send("001", b"hi".to_vec()).unwrap();
    }
}

#[tokio::test]
async fn silent_agent_is_dropped() {
    let server = start_with(|cfg| cfg.idle_timeout = Duration::from_millis(300)).await;
    let mut agent = server.start_agent().await;
    for _ in 0..4 {
        sleep(Duration::from_millis(150)).await;
        agent.send(KEEPALIVE).await;
        assert_eq!(agent.recv().await.as_deref(), Some(ACK));
    }
    assert_eq!(agent.recv().await, None);
    server.wait_until_offline().await;
}

/// They need no key.
#[tokio::test]
async fn pings_do_not_keep_a_session_alive() {
    let server = start_with(|cfg| cfg.idle_timeout = Duration::from_millis(300)).await;
    let mut agent = server.start_agent().await;
    let pings = async {
        let ping = b"\x05\0\0\0#ping";
        while agent.try_write_bytes(ping).await.is_ok() {
            sleep(Duration::from_millis(50)).await;
        }
    };
    timeout(PATIENCE, pings).await.expect("still connected");
    server.wait_until_offline().await;
}

#[tokio::test]
async fn waiting_for_the_queue_is_not_idle() {
    let mut server = start_with(|cfg| {
        small_queue(cfg);
        cfg.idle_timeout = Duration::from_millis(300);
    })
    .await;
    let mut agent = server.start_blocked_agent(SMALL_QUEUE_EVENTS + 1).await;
    sleep(Duration::from_secs(1)).await;
    assert_eq!(server.session().peer, agent.local_addr());

    // The time starts when the session waits for the agent again.
    server.assert_next_lines(0..SMALL_QUEUE_EVENTS + 1).await;
    sleep(Duration::from_millis(100)).await;
    send_lines(&mut agent, 8..9).await;
    server.assert_next_lines(8..9).await;
}

/// The queue is stuck, while the agent tries to connect again.
#[tokio::test]
async fn waiting_connection_counts_as_a_sign_of_life() {
    let server = start_with(small_queue).await;
    let mut first = server.start_blocked_agent(8).await;
    let before = server.session();
    let mut second = server.connect().await;
    second.send(STARTUP).await;
    assert_eq!(first.recv().await, None);

    let after = server.session();
    assert_eq!(after.peer, before.peer);
    assert_eq!(after.connected_at, before.connected_at);
    assert!(after.last_seen_at > before.last_seen_at);
}

#[tokio::test]
async fn replacing_an_agent_ends_its_session() {
    let server = start().await;
    let mut old = server.start_agent().await;
    let new_key = server.directory.enroll("web01").await;

    assert_eq!(
        server.handle.send("001", b"hi".to_vec()),
        Err(SendError::NotConnected)
    );
    // The old agent sends nothing, and is still cut off.
    assert_eq!(old.recv().await, None);
    server.wait_until_offline().await;
    server.assert_refused().await;

    let mut new = FakeAgent::connect(server.addr, new_key, AgentCounters::new()).await;
    new.send(STARTUP).await;
    assert_eq!(new.recv().await.as_deref(), Some(ACK));
    assert_eq!(&*server.session().agent_id, "002");
}

#[tokio::test]
async fn replacing_an_agent_closes_a_connection_waiting_for_room() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let server = start_with(small_queue).await;
    let _busy = server.start_blocked_agent(8).await;
    let mut waiting = server.connect_as_new("web02").await;
    waiting.send(LOG).await;
    assert_silent(&mut waiting).await;

    server.directory.enroll("web02").await;
    assert_eq!(waiting.recv().await, None);
    assert_eq!(server.handle.sessions().len(), 1);
    assert_eq!(dropped_events(&recorder, "revoked"), 1);
}

/// What the old agent sent must not appear under a name that is not its any
/// more, so nothing is drained.
#[tokio::test]
async fn replacing_an_agent_during_its_reconnect_leaves_no_session() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start_with(small_queue).await;
    let mut first = server.start_blocked_agent(20).await;
    let mut second = server.connect().await;
    second.send(STARTUP).await;
    assert_eq!(first.recv().await, None);
    assert_silent(&mut second).await;

    server.directory.enroll("web01").await;
    // Closes at once, although the queue is still full.
    assert_eq!(second.recv().await, None);
    server.wait_until_offline().await;
    assert_eq!(dropped_events(&recorder, "revoked"), 13);
    server.assert_next_lines(0..SMALL_QUEUE_EVENTS).await;
    server.assert_no_event();
}

#[tokio::test]
async fn sessions_end_when_the_event_receiver_is_gone() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start_with(small_queue).await;
    let mut idle = server.connect_as_new("web02").await;
    idle.send(STARTUP).await;
    assert_eq!(idle.recv().await.as_deref(), Some(ACK));
    let mut blocked = server.start_blocked_agent(20).await;
    server.events.close();

    assert_eq!(idle.recv().await, None);
    assert_eq!(blocked.recv().await, None);
    server.wait_until_offline().await;
    assert_eq!(dropped_events(&recorder, "receiver_gone"), 13);
    server.assert_refused().await;
}

/// The session has read all of this, and waits for room for the last line.
#[tokio::test]
async fn only_events_count_as_lost() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start_with(small_queue).await;
    let mut agent = server.start_agent().await;
    let line = agent.seal(LOG);
    let queued = (0..SMALL_QUEUE_EVENTS).map(|_| agent.seal(LOG));
    let mut messages: Vec<_> = queued.collect();
    messages.extend([line.clone(), line, b"#ping".to_vec()]);
    let payloads = [KEEPALIVE, RSYNC_GLOBAL, RSYNC_STATE, b"1:/no-separator"];
    messages.extend(payloads.map(|payload| agent.seal(payload)));
    let mut frames = BytesMut::new();
    for message in &messages {
        write_frame(message, &mut frames).unwrap();
    }
    agent.write_bytes(&frames).await;
    server
        .wait_until("the queue is full", |server| {
            server.events.len() == SMALL_QUEUE_EVENTS
        })
        .await;

    server.events.close();
    server.wait_until_offline().await;
    // The line, the state row and the one that does not parse.
    assert_eq!(dropped_events(&recorder, "receiver_gone"), 3);
}

#[tokio::test]
async fn unparseable_payload_keeps_the_connection_open() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start_with(|cfg| cfg.probe_rsync_no_data = true).await;
    let mut agent = server.start_agent().await;
    let unparseable = [
        &b"1:/no-separator"[..],
        b"",
        b"5:syscheck:not json",
        b"5:syscheck:{\"component\":\"fim_file\",\"type\":\"state\",\"data\":\"\xff\"}",
        br#"5:syscheck:{"component":"a b","type":"integrity_check_global","data":{"id":1,"begin":"a","end":"b","checksum":"c"}}"#,
    ];
    for payload in unparseable {
        agent.send(payload).await;
    }
    agent.send(LOG).await;

    assert_next_reply_is_pong(&mut agent).await;
    server
        .assert_next_log("/var/log/test/access.log", b"hello")
        .await;
    assert_eq!(dropped_events(&recorder, "malformed"), 5);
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
    // Three sessions, the last one after a restart.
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

#[tokio::test]
async fn replayed_startup_does_not_displace_a_live_agent() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let server = start().await;
    let mut agent = server.connect().await;
    let startup = agent.seal(STARTUP);
    agent.send_raw_frame(&startup).await;
    assert_eq!(agent.recv().await.as_deref(), Some(ACK));

    server.assert_message_refused(&startup).await;
    assert_eq!(replayed_messages(&recorder), 1);
    assert_next_reply_is_pong(&mut agent).await;
}

#[tokio::test]
async fn replayed_startup_does_not_displace_a_waiting_agent() {
    let mut server = start_with(small_queue).await;
    let _busy = server.start_busy_neighbor().await;
    let mut waiting = server.connect().await;
    let startup = waiting.seal(STARTUP);
    waiting.send_raw_frame(&startup).await;
    assert_silent(&mut waiting).await;

    server.assert_message_refused(&startup).await;
    server.assert_next_lines(0..8).await;
    assert_eq!(waiting.recv().await.as_deref(), Some(ACK));
}

/// None of the two startups is in the agent's window while the old session
/// drains, and still each of them has been used.
#[tokio::test]
async fn startups_received_during_a_drain_cannot_be_replayed() {
    let mut server = start_with(small_queue).await;
    let mut first = server.start_blocked_agent(8).await;
    let mut second = server.connect().await;
    let second_startup = second.seal(STARTUP);
    second.send_raw_frame(&second_startup).await;
    assert_eq!(first.recv().await, None);
    drop(first);

    let mut third = server.connect().await;
    let third_startup = third.seal(STARTUP);
    third.send_raw_frame(&third_startup).await;
    // Gives way to the third one while it waits.
    assert_eq!(second.recv().await, None);
    for startup in [&second_startup, &third_startup] {
        server.assert_message_refused(startup).await;
    }
    assert_silent(&mut third).await;

    server.assert_next_lines(0..8).await;
    assert_eq!(third.recv().await.as_deref(), Some(ACK));
    for startup in [&second_startup, &third_startup] {
        server.assert_message_refused(startup).await;
    }
    assert_next_reply_is_pong(&mut third).await;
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
    server
        .assert_next_log("/var/log/test/access.log", b"hello")
        .await;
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

    server.assert_next_log("/a", b"second").await;
    server.assert_next_log("/a", b"first").await;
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
    server
        .assert_next_log("/var/log/test/access.log", b"hello")
        .await;
}

/// A power loss closes no connection. To the server the agent is still there,
/// and its old counter looks like a replay.
#[tokio::test]
async fn agent_with_rolled_back_counter_gets_in_after_its_stale_session() {
    let server = start_with(|cfg| cfg.idle_timeout = Duration::from_secs(1)).await;
    server.counters.set(0, 1000);
    let stale = server.start_agent().await;

    server.counters.set(0, 500);
    server.assert_refused().await;
    assert_eq!(server.session().peer, stale.local_addr());
    let reconnect = async {
        loop {
            // As a stock agent does, only faster.
            sleep(Duration::from_millis(100)).await;
            let mut agent = server.connect().await;
            agent.send(STARTUP).await;
            if let Some(reply) = agent.recv().await {
                assert_eq!(reply, ACK);
                return agent;
            }
        }
    };
    let agent = timeout(PATIENCE, reconnect).await.expect("still refused");
    assert_eq!(server.session().peer, agent.local_addr());
}

#[tokio::test]
async fn far_rolled_back_counter_needs_a_reset() {
    let server = start().await;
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

/// Its connection is closed, but not all that it received has been read. A
/// reset now would not outlive the lines that follow.
#[tokio::test]
async fn counter_reset_is_not_granted_while_a_session_drains() {
    let mut server = start_with(small_queue).await;
    let store = server.directory.store.clone();
    server.counters.set(5, 0);
    let agent = server.start_blocked_agent(20).await;
    drop(agent);

    assert!(store.request_counter_reset("web01").await.unwrap());
    server.counters.set(0, 0);
    server.assert_refused().await;
    server.assert_next_lines(0..20).await;
    server.wait_until_offline().await;
    server.start_agent().await;
}

/// Otherwise the next replay, however old, would use it.
#[tokio::test]
async fn unneeded_counter_reset_is_withdrawn() {
    let server = start().await;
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
    let server = start().await;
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
    server.assert_message_refused(&startup).await;
    assert_next_reply_is_pong(&mut agent).await;
    assert!(store.take_counter_reset("001").await.unwrap());
}

#[tokio::test]
async fn saved_counters_are_checked_after_a_restart() {
    let server = start().await;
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
    let server = start().await;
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
async fn agent_that_never_reads_is_dropped() {
    let mut server = start().await;
    let mut agent = server.start_agent().await;

    // Random, so that it does not compress.
    let mut payload = vec![0; 60_000];
    rand::rng().fill_bytes(&mut payload);
    let mut result = Ok(());
    while result.is_ok() {
        result = server.handle.send("001", payload.clone());
        tokio::task::yield_now().await;
    }
    assert_eq!(result, Err(SendError::NotConnected));
    // What it sent before it closes is still taken.
    send_lines(&mut agent, 0..1).await;
    drop(agent);
    server.assert_next_lines(0..1).await;
    server.wait_until_offline().await;
}

/// Nothing is written meanwhile, because the test does not wait.
#[tokio::test]
async fn outbound_bytes_are_bounded() {
    let server = start().await;
    let _agent = server.start_agent().await;
    // 16 of them are just below 1 MiB.
    for _ in 0..16 {
        let sent = server.handle.send("001", vec![b'a'; MAX_PAYLOAD]);
        assert_eq!(sent, Ok(()));
    }
    for size in [MAX_PAYLOAD, 1] {
        assert_eq!(
            server.handle.send("001", vec![b'a'; size]),
            Err(SendError::NotConnected)
        );
    }
    server.wait_until_offline().await;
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
    let event = server.next_event().await;
    let IngestEvent::RsyncState {
        agent_id,
        component,
        ..
    } = event
    else {
        panic!("not a state message: {event:?}");
    };
    assert_eq!((&*agent_id, &*component), ("001", "fim_file"));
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

/// A recorded message can be sent again.
#[cfg(unix)]
#[tokio::test]
async fn dumps_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let (created, existing) = (dir.path().join("a/b"), dir.path().join("c"));
    fs::create_dir(&existing).unwrap();
    // The choice of the operator.
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o750)).unwrap();
    for (frames, expected) in [(&created, 0o700), (&existing, 0o750)] {
        let server = start_with(|cfg| cfg.dump_frames_dir = Some(frames.clone())).await;
        server.start_agent().await;
        assert_eq!(mode(frames), expected);
        assert_eq!(mode(&frames.join("001-0001.hex")), 0o600);
    }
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
async fn unauthenticated_connection_is_closed_after_10_seconds() {
    let server = start().await;
    let mut online = server.start_agent().await;
    let mut silent = server.connect().await;
    // Also shows that the server has accepted the connection.
    assert_next_reply_is_pong(&mut silent).await;

    let_time_pass(Duration::from_secs(8)).await;
    assert_next_reply_is_pong(&mut silent).await;
    let_time_pass(Duration::from_secs(3)).await;
    assert_eq!(silent.recv_raw().await, None);
    assert_next_reply_is_pong(&mut online).await;
}

async fn let_time_pass(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}

/// Requires that the server keeps a new connection from `source`, once a slot
/// that was given up has had time to come back.
async fn wait_for_slot(server: &Server, source: [u8; 4]) {
    let served = async {
        loop {
            let mut agent = server.connect_from(source).await;
            // Fails if the server has closed the connection already.
            let _ = agent.try_write_bytes(b"\x05\0\0\0#ping").await;
            if agent.recv_raw().await.is_some() {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(PATIENCE, served)
        .await
        .expect("the slot is not free");
}

#[tokio::test]
async fn idle_peers_cannot_block_an_agent() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let server = start().await;
    let mut idle = server.connect_idle([127, 0, 0, 2], 16).await;

    server.assert_no_slot([127, 0, 0, 2]).await;
    assert_eq!(refused_connections(&recorder), 1);
    server.start_agent().await;

    idle.pop();
    wait_for_slot(&server, [127, 0, 0, 2]).await;
}

#[tokio::test]
async fn serves_at_most_256_unauthenticated_connections() {
    let server = start().await;
    let mut idle = Vec::new();
    for host in 1..=16 {
        idle.extend(server.connect_idle([127, 0, 1, host], 16).await);
    }

    server.assert_no_slot([127, 0, 2, 1]).await;
    idle.pop();
    wait_for_slot(&server, [127, 0, 2, 1]).await;
}

/// Also while the connection waits for its ack.
#[tokio::test]
async fn first_valid_message_gives_up_the_slot() {
    let server = start_with(small_queue).await;
    let _busy = server.start_busy_neighbor().await;
    let mut waiting = server.connect_from([127, 0, 0, 2]).await;
    waiting.send(STARTUP).await;
    assert_silent(&mut waiting).await;

    server.connect_idle([127, 0, 0, 2], 16).await;
}

#[tokio::test]
async fn refused_messages_are_counted_by_reason() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let server = start().await;
    let stranger = AgentKey {
        id: "999".to_owned(),
        ..server.key.clone()
    };
    let wrong_key = AgentKey {
        raw_key: "0".repeat(64),
        ..server.key.clone()
    };
    for (key, reason) in [(stranger, "unknown_agent"), (wrong_key, "undecodable")] {
        let mut agent = FakeAgent::connect(server.addr, key, AgentCounters::new()).await;
        agent.send(STARTUP).await;
        assert_eq!(agent.recv().await, None);
        assert_eq!(refused_messages(&recorder, reason), 1, "{reason}");
    }

    // Without an agent id, and with an impossible length.
    let unaddressed = encode(STARTUP, &server.key.derived(), (1, 1), 1).unwrap();
    server.assert_message_refused(&unaddressed).await;
    assert_eq!(refused_messages(&recorder, "bad_frame"), 1);
    let mut agent = server.connect().await;
    agent.write_bytes(&0u32.to_le_bytes()).await;
    assert_eq!(agent.recv().await, None);
    assert_eq!(refused_messages(&recorder, "bad_frame"), 1);
}

/// Returns the log of this thread, and what keeps it going.
fn capture_log() -> (impl Fn() -> String, impl Sized) {
    // `tracing` remembers whether anyone listens to a log line. As long as there
    // is only one subscriber, it asks the thread that gets there first, which
    // may run another test. With two it asks both.
    let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(Arc::new(File::create(&path).unwrap()))
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let log = move || fs::read_to_string(&path).unwrap();
    (log, (second, guard, dir))
}

#[tokio::test]
async fn warnings_of_each_kind_are_limited_to_10_a_minute() {
    let (log, _guard) = capture_log();
    let recorder = DebuggingRecorder::new();
    let _recording = metrics::set_default_local_recorder(&recorder);
    let mut server = start().await;

    let _idle = server.connect_idle([127, 0, 0, 2], 16).await;
    for _ in 0..12 {
        server.assert_no_slot([127, 0, 0, 2]).await;
    }
    assert_eq!(refused_connections(&recorder), 12);

    for _ in 0..12 {
        server.assert_message_refused(b"nonsense").await;
    }
    assert_eq!(refused_messages(&recorder, "bad_frame"), 12);

    let mut agent = server.start_agent().await;
    let line = agent.seal(LOG);
    for _ in 0..13 {
        agent.send_raw_frame(&line).await;
    }
    for _ in 0..12 {
        agent.send(b"1:/no-separator").await;
    }
    assert_next_reply_is_pong(&mut agent).await;
    server.next_event().await;
    assert_eq!(refused_messages(&recorder, "replayed"), 12);

    let log = log();
    let warnings = |what: &str| {
        let found = log.lines().filter(|line| line.contains(what));
        found
            .inspect(|line| assert!(line.contains("suppressed=0"), "{line}"))
            .count()
    };
    assert_eq!(warnings("connection refused"), 10, "{log}");
    assert!(log.contains("127.0.0.2:"), "{log}");
    assert_eq!(warnings("replayed message skipped"), 10, "{log}");
    // Bad messages are one kind, whether they end the connection or not.
    let bad = warnings("closing agent connection") + warnings("event skipped");
    assert_eq!(bad, 10, "{log}");
}

/// Anybody who has recorded one message of an agent can send it again and again
/// while the agent is offline.
#[tokio::test]
async fn lines_about_one_offline_agent_are_limited() {
    let (log, _guard) = capture_log();
    let server = start().await;
    let mut agent = server.connect().await;
    let startup = agent.seal(STARTUP);
    agent.send_raw_frame(&startup).await;
    assert_eq!(agent.recv().await.as_deref(), Some(ACK));
    server.go_offline(agent).await;
    for _ in 0..15 {
        let mut replayer = server.connect().await;
        replayer.send_raw_frame(&startup).await;
        assert_eq!(replayer.recv().await.as_deref(), Some(ACK));
        server.go_offline(replayer).await;
    }
    // Another agent is not silenced by that.
    let mut other = server.connect_as_new("web02").await;
    other.send(STARTUP).await;
    assert_eq!(other.recv().await.as_deref(), Some(ACK));
    server.go_offline(other).await;

    let log = log();
    let lines = |what: &str, id: &str| {
        let id = format!("agent_id=\"{id}\"");
        let name = format!("agent_name=\"{id}\"");
        let found = log.lines().filter(|line| line.contains(what));
        found
            .filter(|line| line.contains(&id) || line.contains(&name))
            .inspect(|line| assert!(line.contains("suppressed=0"), "{line}"))
            .count()
    };
    assert_eq!(
        log.matches("message counter went back").count(),
        10,
        "{log}"
    );
    assert_eq!(lines("agent connected", "001"), 10, "{log}");
    assert_eq!(lines("agent session ended", "001"), 10, "{log}");
    assert_eq!(lines("agent connected", "002"), 1, "{log}");
    assert_eq!(lines("agent session ended", "002"), 1, "{log}");
}

/// As with a full disk: no agent gets its ack then, and all of them try again
/// every 10 seconds.
#[tokio::test]
async fn errors_of_a_failing_store_are_limited_over_all_agents() {
    let (log, _guard) = capture_log();
    let server = start().await;
    let other = (server.directory.enroll("web02").await, AgentCounters::new());
    server.directory.store.close().await;
    for _ in 0..8 {
        server.assert_refused().await;
        let (key, counters) = other.clone();
        let mut agent = FakeAgent::connect(server.addr, key, counters).await;
        agent.send(STARTUP).await;
        assert_eq!(agent.recv_raw().await, None);
    }
    server.wait_until_offline().await;
    let errors = || {
        let log = log();
        let errors = log.lines().filter(|line| line.contains("ERROR"));
        errors.map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(errors().len(), 10, "{:#?}", errors());

    let_time_pass(Duration::from_secs(60)).await;
    server.assert_refused().await;
    // Each connection fails twice: at the look for a counter reset, and at the
    // counter for the ack.
    let next = &errors()[10];
    assert!(next.contains("suppressed=22"), "{next}");
}

#[tokio::test]
async fn warnings_about_an_agent_that_does_not_read_are_limited() {
    let (log, _guard) = capture_log();
    let server = start().await;
    // Nothing is written meanwhile, because this does not wait.
    let fill = |id: &str| while server.handle.send(id, vec![b'a'; MAX_PAYLOAD]).is_ok() {};
    for _ in 0..12 {
        let agent = server.start_agent().await;
        fill("001");
        server.go_offline(agent).await;
    }
    // Another agent is not silenced by that.
    let mut other = server.connect_as_new("web02").await;
    other.send(STARTUP).await;
    assert_eq!(other.recv().await.as_deref(), Some(ACK));
    fill("002");
    server.go_offline(other).await;
    let warnings = |id: &str| {
        let id = format!("agent_id=\"{id}\"");
        let log = log();
        let found = log.lines().filter(|line| line.contains(&id));
        found
            .filter(|line| line.contains("does not read its messages"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(warnings("001").len(), 10, "{}", log());
    assert_eq!(warnings("002").len(), 1, "{}", log());

    let_time_pass(Duration::from_secs(60)).await;
    let _agent = server.start_agent().await;
    fill("001");
    let next = &warnings("001")[10];
    assert!(next.contains("suppressed=2"), "{next}");
}

/// The warnings about messages skipped in a session are limited per agent, and
/// apart from those that may ask the operator to act.
#[tokio::test]
async fn skipped_replays_do_not_silence_other_warnings() {
    let (log, _guard) = capture_log();
    let server = start().await;
    let mut noisy = server.start_agent().await;
    let startup = noisy.seal(STARTUP);
    noisy.send_raw_frame(&startup).await;
    assert_eq!(noisy.recv().await.as_deref(), Some(ACK));
    for _ in 0..12 {
        noisy.send_raw_frame(&startup).await;
    }
    assert_next_reply_is_pong(&mut noisy).await;

    let mut other = server.connect_as_new("web02").await;
    let line = other.seal(STARTUP);
    other.send_raw_frame(&line).await;
    other.send_raw_frame(&line).await;
    assert_eq!(other.recv().await.as_deref(), Some(ACK));
    assert_next_reply_is_pong(&mut other).await;
    server.assert_message_refused(&startup).await;

    let log = log();
    assert_eq!(log.matches("replayed message skipped").count(), 11, "{log}");
    let refused = "an old message while the agent is connected";
    assert_eq!(log.matches(refused).count(), 1, "{log}");
}

#[tokio::test]
async fn connection_waiting_for_room_can_be_replaced() {
    let mut server = start_with(small_queue).await;
    let _busy = server.start_busy_neighbor().await;
    let mut second = server.connect().await;
    second.send(STARTUP).await;
    assert_silent(&mut second).await;

    let mut third = server.connect().await;
    third.send(STARTUP).await;
    assert_eq!(second.recv().await, None);
    assert_silent(&mut third).await;

    server.assert_next_lines(0..8).await;
    assert_eq!(third.recv().await.as_deref(), Some(ACK));
    server.handle.send("001", b"hi".to_vec()).unwrap();
    assert_eq!(third.recv().await.as_deref(), Some(&b"hi"[..]));
}

#[tokio::test]
async fn reconnect_storm_leaves_room_for_other_connections() {
    let server = start_with(small_queue).await;
    let _busy = server.start_blocked_agent(8).await;
    // More than the server has connection slots. None of them can register.
    let mut newest = server.connect().await;
    newest.send(STARTUP).await;
    for _ in 0..300 {
        let mut agent = server.connect().await;
        agent.send(STARTUP).await;
        // The older one is closed once the server has read the new message.
        assert_eq!(newest.recv().await, None);
        newest = agent;
    }

    let mut other = server.connect().await;
    assert_next_reply_is_pong(&mut other).await;
}

/// The queue is not read until the server stops, so that much of what the agent
/// has sent by then is still in its socket.
#[tokio::test]
async fn shutdown_loses_nothing_from_a_busy_agent() {
    let mut server = start_with(small_queue).await;
    let mut agent = server.start_agent().await;
    let agent = tokio::spawn(async move {
        let mut sent = 0;
        loop {
            send_lines(&mut agent, sent..sent + 1).await;
            sent += 1;
            let reply = timeout(Duration::from_millis(10), agent.recv_raw());
            if let Ok(reply) = reply.await {
                assert_eq!(reply, None);
                return sent;
            }
        }
    });
    sleep(QUIET).await;
    server.shutdown.cancel();

    let sent = agent.await.unwrap();
    assert!(sent > 2 * SMALL_QUEUE_EVENTS, "only {sent} lines");
    server.assert_next_lines(0..sent).await;
    server.assert_no_more_events().await;
    assert_eq!(server.stop().await, 0);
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
    // Closed although `server.handle` still exists, so a consumer can finish.
    server.assert_no_more_events().await;
    assert!(server.handle.sessions().is_empty());
}

#[tokio::test]
async fn shutdown_closes_a_waiting_connection_without_an_ack() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start_with(small_queue).await;
    let busy = server.start_busy_neighbor().await;
    let mut waiting = server.connect().await;
    send_lines(&mut waiting, 0..2).await;
    assert_silent(&mut waiting).await;

    server.shutdown.cancel();
    assert_eq!(waiting.recv().await, None);
    drop(busy);
    server.assert_next_lines(0..8).await;
    server.assert_no_more_events().await;
    assert_eq!(dropped_events(&recorder, "unacknowledged"), 2);
    assert_eq!(server.stop().await, 2);
}

/// Before the shutdown, `/metrics` shows them.
#[tokio::test]
async fn run_returns_the_events_lost_since_the_shutdown() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start().await;
    let mut agent = server.start_agent().await;
    agent.send(b"no event").await;
    assert_next_reply_is_pong(&mut agent).await;
    assert_eq!(dropped_events(&recorder, "malformed"), 1);

    server.shutdown.cancel();
    assert_eq!(agent.recv().await, None);
    agent.send(b"no event").await;
    // Cannot be opened, and nothing after it is trusted.
    agent.send_raw_frame(b"!001!:garbage").await;
    drop(agent);
    assert_eq!(server.stop().await, 2);
    assert_eq!(dropped_events(&recorder, "undecodable"), 1);
}

/// Nothing takes events, so the session cannot be drained.
#[tokio::test]
async fn shutdown_cuts_sessions_after_5_seconds() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(Arc::new(File::create(&log).unwrap()))
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let mut server = start_with(small_queue).await;
    let mut agent = server.start_blocked_agent(20).await;

    server.shutdown.cancel();
    assert_eq!(agent.recv().await, None);
    let_time_pass(Duration::from_millis(4500)).await;
    sleep(Duration::from_millis(100)).await;
    assert!(!server.task.is_finished());
    let_time_pass(Duration::from_millis(500)).await;
    assert_eq!(server.stop().await, 13);

    let log = fs::read_to_string(&log).unwrap();
    assert!(log.contains("cut before they were drained"), "{log}");
    assert!(log.contains("sessions=1"), "{log}");
    assert_eq!(dropped_events(&recorder, "shutdown"), 13);
    server.assert_next_lines(0..SMALL_QUEUE_EVENTS).await;
    server.assert_no_more_events().await;
}
