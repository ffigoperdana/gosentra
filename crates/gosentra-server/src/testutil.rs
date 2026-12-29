//! What the unit tests share: a running agent server, agents that connect to it,
//! the metrics and the log.

use std::cell::RefCell;
use std::future::Future;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use std::time::Duration;

use gosentra_ingest::{
    AgentDirectory, IngestEvent, QueueLimits, Remoted, RemotedConfig, RemotedHandle,
};
use gosentra_proto::keys::AgentKey;
use gosentra_proto::secure::encode;
use gosentra_store::{KeySeal, Store};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusRecorder};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc::UnboundedReceiver, oneshot};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::Level;
use tracing::subscriber::DefaultGuard;

const DATABASE: &str = "gosentra.db";

fn seal() -> KeySeal {
    KeySeal::from_hex(&"a1".repeat(32)).unwrap()
}

/// A running server for agent messages, and its database.
pub struct Server {
    dir: TempDir,
    pub store: Store,
    pub agents: Arc<AgentDirectory>,
    pub handle: RemotedHandle,
    addr: SocketAddr,
    stop: CancellationToken,
    running: JoinSet<u64>,
}

impl Server {
    pub async fn start() -> (Server, UnboundedReceiver<IngestEvent>) {
        let (mut server, remoted, events) = Server::bind(QueueLimits::default()).await;
        server.running.spawn(remoted.run(server.stop.clone()));
        (server, events)
    }

    /// Leaves it to the caller to run and stop the part that takes messages.
    pub async fn bind(queue: QueueLimits) -> (Server, Remoted, UnboundedReceiver<IngestEvent>) {
        capture_logs();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join(DATABASE)).await.unwrap();
        let agents = AgentDirectory::load(store.clone(), seal()).await.unwrap();
        let agents = Arc::new(agents);
        let cfg = RemotedConfig {
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            probe_rsync_no_data: false,
            queue,
            idle_timeout: Duration::from_secs(120),
            dump_frames_dir: None,
        };
        let (remoted, events) = Remoted::bind(cfg, agents.clone()).await.unwrap();
        let server = Server {
            dir,
            store,
            agents,
            handle: remoted.handle(),
            addr: remoted.local_addr(),
            stop: CancellationToken::new(),
            running: JoinSet::new(),
        };
        (server, remoted, events)
    }

    pub fn database(&self) -> PathBuf {
        self.dir.path().join(DATABASE)
    }

    /// The message counter in the database of the first agent.
    pub async fn saved_counter(&self) -> u64 {
        self.store.load_agents(&seal()).await.unwrap()[0].rx_seq
    }

    pub async fn enroll(&self, name: &str) -> AgentKey {
        let ttl = Duration::from_secs(3600);
        let new = self
            .store
            .create_token(None, ttl, OffsetDateTime::now_utc());
        let token = new.await.unwrap().token;
        self.agents.enroll(Some(&token), name).await.unwrap()
    }

    /// Enrolls an agent and connects it.
    pub async fn agent(&self, name: &str) -> Agent {
        self.connect(self.enroll(name).await, 0).await
    }

    /// Connects `agent` once more, while its first connection stays open.
    pub async fn connect_again(&self, agent: &Agent) -> Agent {
        self.connect(agent.key.clone(), agent.sent).await
    }

    async fn connect(&self, key: AgentKey, sent: u32) -> Agent {
        let stream = TcpStream::connect(self.addr).await.unwrap();
        // What is sent without a pause is there at once.
        stream.set_nodelay(true).unwrap();
        Agent { key, stream, sent }
    }

    /// Drains the agents that are still connected, and closes the channel of
    /// events.
    pub async fn stop(self) {
        self.stop.cancel();
        within(self.running.join_all()).await;
    }
}

pub struct Agent {
    key: AgentKey,
    stream: TcpStream,
    /// The counter of the last message.
    sent: u32,
}

impl Agent {
    pub async fn send(&mut self, payload: impl AsRef<[u8]>) {
        self.try_send(payload).await.unwrap();
    }

    /// Fails if the server has closed the connection.
    pub async fn try_send(&mut self, payload: impl AsRef<[u8]>) -> io::Result<()> {
        self.sent += 1;
        // The second part goes up to 9999.
        let counter = (self.sent / 10_000, (self.sent % 10_000) as u16);
        let body = encode(payload.as_ref(), &self.key.derived(), counter, 1).unwrap();
        let msg = [format!("!{}!", self.key.id).as_bytes(), &body].concat();
        let frame = [&(msg.len() as u32).to_le_bytes(), &msg[..]].concat();
        self.stream.write_all(&frame).await
    }

    /// Disconnects. When this returns, the server has queued all that was sent.
    pub async fn disconnect(&mut self) {
        self.stream.shutdown().await.unwrap();
        self.closed().await;
    }

    /// Waits until the server closes the connection.
    pub async fn closed(&mut self) {
        let mut answers = Vec::new();
        within(self.stream.read_to_end(&mut answers)).await.unwrap();
    }
}

/// One of the GeoIP databases for tests.
pub fn mmdb(name: &str) -> PathBuf {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let dir = crates.join("gosentra-decode/tests/fixtures/mmdb");
    dir.join(name).with_extension("mmdb")
}

/// A recorder for the metrics of one test. Install it with
/// `metrics::set_default_local_recorder`; it then sees what happens on the
/// thread of the test.
pub struct Metrics(pub PrometheusRecorder);

impl Metrics {
    pub fn new() -> Metrics {
        Metrics(PrometheusBuilder::new().build_recorder())
    }

    /// The value of a series such as `name{label="value"}`.
    pub fn get(&self, series: &str) -> Option<f64> {
        value_of(&self.0.handle().render(), series)
    }
}

/// The value of `series` in what `/metrics` answers.
pub fn value_of(text: &str, series: &str) -> Option<f64> {
    let mut lines = text.lines();
    let value = lines.find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))?;
    Some(value.parse().unwrap())
}

/// Stops the clock of tokio until the returned value is dropped. A paused clock
/// jumps forward whenever the runtime has nothing else to do, unless a blocking
/// task is running. With this one, time only moves when a test advances it.
pub fn freeze_clock() -> std::sync::mpsc::Sender<()> {
    tokio::time::pause();
    let (release, hold) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || {
        let _ = hold.recv();
    });
    release
}

/// Sleeps in real time, also while the clock of tokio is paused.
pub async fn real_sleep(duration: Duration) {
    let (done, woken) = oneshot::channel();
    std::thread::spawn(move || {
        std::thread::sleep(duration);
        let _ = done.send(());
    });
    woken.await.unwrap();
}

pub async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::select! {
        value = future => value,
        () = real_sleep(Duration::from_secs(10)) => panic!("timed out"),
    }
}

/// Waits in real time until `done`.
pub async fn until(done: impl Fn() -> bool) {
    within(async {
        while !done() {
            real_sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

thread_local! {
    /// What was logged on this thread.
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Sends the log of every test to a buffer of its thread.
pub fn capture_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_writer(|| LogWriter)
            .with_ansi(false)
            .init();
    });
}

/// Also captures the debug messages of this thread, until the returned value is
/// dropped.
pub fn capture_debug_logs() -> DefaultGuard {
    let subscriber = tracing_subscriber::fmt()
        .with_writer(|| LogWriter)
        .with_ansi(false)
        .with_max_level(Level::DEBUG)
        .finish();
    tracing::subscriber::set_default(subscriber)
}

struct LogWriter;

impl Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        LOGGED.with_borrow_mut(|log| log.extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The lines logged on this thread that contain `text`.
pub fn logged(text: &str) -> Vec<String> {
    let log = LOGGED.with_borrow(|log| String::from_utf8(log.clone()).unwrap());
    log.lines()
        .filter(|line| line.contains(text))
        .map(str::to_owned)
        .collect()
}
