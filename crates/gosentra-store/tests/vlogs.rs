//! The VictoriaLogs client and the batcher against a fake HTTP server.
//!
//! The tests use real sockets on a paused clock. tokio would jump a paused clock
//! forward whenever the runtime waits for a socket, so `freeze_clock` turns that
//! off: time then moves only when a test calls `advance`.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::IntoResponse;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use gosentra_store::{
    BatchLimits, BatchTotals, InsertError, Row, VlogsClient, VlogsError, run_batcher,
};
use metrics::{
    Counter, Gauge, GaugeFn, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
};
use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const INSERT: &str =
    "/insert/jsonline?_stream_fields=agent_name,source,type&_time_field=_time&_msg_field=_msg";

#[derive(Clone)]
enum Reply {
    Status(u16, &'static str),
    Redirect,
    /// Never answers.
    Hang,
}

const OK: Reply = Reply::Status(200, "");
const BUSY: Reply = Reply::Status(503, "try later");
const BAD: Reply = Reply::Status(400, "cannot process jsonline request");

/// One request as the fake server saw it; `body` is already decompressed.
struct Seen {
    method: Method,
    uri: String,
    encoding: Option<String>,
    body: String,
}

struct Script {
    next: Mutex<VecDeque<Reply>>,
    then: Mutex<Reply>,
    seen: mpsc::UnboundedSender<Seen>,
}

struct Fake {
    url: String,
    script: Arc<Script>,
    seen: mpsc::UnboundedReceiver<Seen>,
    /// The requests taken with `request`.
    received: usize,
}

impl Fake {
    /// Answers with `replies` in order, and with `then` once they are used up.
    async fn start(replies: &[Reply], then: Reply) -> Fake {
        let (sender, seen) = mpsc::unbounded_channel();
        let script = Arc::new(Script {
            next: Mutex::new(replies.iter().cloned().collect()),
            then: Mutex::new(then),
            seen: sender,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(answer).with_state(script.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Fake {
            url,
            script,
            seen,
            received: 0,
        }
    }

    fn answer_with(&self, reply: Reply) {
        *self.script.then.lock().unwrap() = reply;
    }

    fn client(&self) -> VlogsClient {
        VlogsClient::new(&self.url).unwrap()
    }

    async fn request(&mut self) -> Seen {
        let request = within(self.seen.recv()).await.unwrap();
        self.received += 1;
        request
    }

    /// Fails if a request arrives during a short real pause.
    async fn expect_quiet(&mut self) {
        real_sleep(Duration::from_millis(50)).await;
        assert!(self.seen.try_recv().is_err(), "unexpected request");
    }
}

async fn answer(
    State(script): State<Arc<Script>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let encoding = headers
        .get(header::CONTENT_ENCODING)
        .map(|value| value.to_str().unwrap().to_owned());
    let mut text = String::new();
    if encoding.as_deref() == Some("gzip") {
        GzDecoder::new(&body[..]).read_to_string(&mut text).unwrap();
    } else {
        text = String::from_utf8(body.to_vec()).unwrap();
    }
    let reply = script.next.lock().unwrap().pop_front();
    let reply = reply.unwrap_or_else(|| script.then.lock().unwrap().clone());
    let _ = script.seen.send(Seen {
        method,
        uri: uri.to_string(),
        encoding,
        body: text,
    });
    match reply {
        Reply::Status(status, body) => {
            (StatusCode::from_u16(status).unwrap(), body).into_response()
        }
        Reply::Redirect => (StatusCode::FOUND, [(header::LOCATION, "/elsewhere")]).into_response(),
        Reply::Hang => std::future::pending().await,
    }
}

/// Sleeps in real time, also while the tokio clock is paused.
async fn real_sleep(duration: Duration) {
    let (done, woken) = oneshot::channel();
    std::thread::spawn(move || {
        std::thread::sleep(duration);
        let _ = done.send(());
    });
    woken.await.unwrap();
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::select! {
        value = future => value,
        () = real_sleep(Duration::from_secs(10)) => panic!("timed out"),
    }
}

/// Waits in real time until `done`.
async fn until(done: impl Fn() -> bool) {
    within(async {
        while !done() {
            real_sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

/// Stops the clock until the returned value is dropped. tokio does not advance a
/// paused clock on its own while a blocking task is running.
fn freeze_clock() -> std::sync::mpsc::Sender<()> {
    tokio::time::pause();
    let (release, hold) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || {
        let _ = hold.recv();
    });
    release
}

async fn advance(millis: u64) {
    tokio::time::advance(Duration::from_millis(millis)).await;
}

/// A `DebuggingRecorder` that also counts how often `gosentra_vlogs_up` is set
/// to 0. The batcher does that once at its start, and then after each failed try
/// right before the pause, with nothing awaited in between. So a test that sees
/// the count go up knows that the pause has begun.
struct Watch {
    inner: DebuggingRecorder,
    downs: Arc<AtomicUsize>,
}

impl Watch {
    fn new() -> Watch {
        Watch {
            inner: DebuggingRecorder::new(),
            downs: Arc::default(),
        }
    }
}

struct WatchedUp {
    inner: Gauge,
    downs: Arc<AtomicUsize>,
}

impl GaugeFn for WatchedUp {
    fn increment(&self, value: f64) {
        self.inner.increment(value);
    }

    fn decrement(&self, value: f64) {
        self.inner.decrement(value);
    }

    fn set(&self, value: f64) {
        self.inner.set(value);
        if value == 0.0 {
            self.downs.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Recorder for Watch {
    fn describe_counter(&self, name: KeyName, unit: Option<Unit>, text: SharedString) {
        self.inner.describe_counter(name, unit, text);
    }

    fn describe_gauge(&self, name: KeyName, unit: Option<Unit>, text: SharedString) {
        self.inner.describe_gauge(name, unit, text);
    }

    fn describe_histogram(&self, name: KeyName, unit: Option<Unit>, text: SharedString) {
        self.inner.describe_histogram(name, unit, text);
    }

    fn register_counter(&self, key: &Key, metadata: &Metadata<'_>) -> Counter {
        self.inner.register_counter(key, metadata)
    }

    fn register_gauge(&self, key: &Key, metadata: &Metadata<'_>) -> Gauge {
        let inner = self.inner.register_gauge(key, metadata);
        if key.name() != "gosentra_vlogs_up" {
            return inner;
        }
        Gauge::from_arc(Arc::new(WatchedUp {
            inner,
            downs: self.downs.clone(),
        }))
    }

    fn register_histogram(&self, key: &Key, metadata: &Metadata<'_>) -> Histogram {
        self.inner.register_histogram(key, metadata)
    }
}

/// Passes one retry pause of `millis` and returns the request that follows.
/// Every request before it must have failed, and `watch` must be the recorder.
async fn retry_after(fake: &mut Fake, watch: &Watch, millis: u64) -> Seen {
    // One more than the failed tries: the batcher's start.
    let downs = fake.received + 1;
    until(|| watch.downs.load(Ordering::SeqCst) >= downs).await;
    advance(millis - 10).await;
    fake.expect_quiet().await;
    advance(20).await;
    fake.request().await
}

fn row(number: usize, guard: &Arc<()>) -> Row<Arc<()>> {
    Row {
        json: format!(r#"{{"_msg":"line {number}"}}"#).into_bytes(),
        source: "nginx",
        guard: guard.clone(),
    }
}

fn lines(numbers: std::ops::Range<usize>) -> String {
    let rows: Vec<String> = numbers
        .map(|number| format!(r#"{{"_msg":"line {number}"}}"#))
        .collect();
    rows.join("\n")
}

/// The number of rows whose guard is still alive.
fn held(guard: &Arc<()>) -> usize {
    Arc::strong_count(guard) - 1
}

fn limits(rows: usize) -> BatchLimits {
    BatchLimits {
        rows,
        ..BatchLimits::default()
    }
}

struct Batcher {
    rows: mpsc::Sender<Row<Arc<()>>>,
    give_up: CancellationToken,
    task: JoinHandle<BatchTotals>,
    guard: Arc<()>,
}

impl Batcher {
    fn start(client: VlogsClient, limits: BatchLimits, capacity: usize) -> Batcher {
        capture_logs();
        let (rows, receiver) = mpsc::channel(capacity);
        let give_up = CancellationToken::new();
        let task = tokio::spawn(run_batcher(receiver, client, limits, give_up.clone()));
        Batcher {
            rows,
            give_up,
            task,
            guard: Arc::new(()),
        }
    }

    async fn send(&self, numbers: std::ops::Range<usize>) {
        for number in numbers {
            self.rows.send(row(number, &self.guard)).await.unwrap();
        }
    }

    /// Closes the channel and waits for the batcher to flush.
    async fn close(self) -> BatchTotals {
        drop(self.rows);
        within(self.task).await.unwrap()
    }

    async fn give_up(self) -> BatchTotals {
        self.give_up.cancel();
        let totals = within(self.task).await.unwrap();
        assert!(self.rows.is_closed());
        assert_eq!(held(&self.guard), 0);
        totals
    }
}

/// Counters and gauges by name, with the label value in braces if there is one.
struct Metrics {
    snapshotter: Snapshotter,
    values: HashMap<String, u64>,
}

impl Metrics {
    fn new(recorder: &DebuggingRecorder) -> Metrics {
        Metrics {
            snapshotter: recorder.snapshotter(),
            values: HashMap::new(),
        }
    }

    /// A snapshot resets every counter and gauge. Counters are added up here; a
    /// gauge reads as 0 unless it was set since the previous call. A metric that
    /// was never registered has no entry.
    fn read(&mut self) -> &HashMap<String, u64> {
        for (key, _, _, value) in self.snapshotter.snapshot().into_vec() {
            let (_, key) = key.into_parts();
            let name = match key.labels().next() {
                Some(label) => format!("{}{{{}}}", key.name(), label.value()),
                None => key.name().to_owned(),
            };
            match value {
                DebugValue::Counter(count) => *self.values.entry(name).or_default() += count,
                DebugValue::Gauge(level) => {
                    self.values.insert(name, level.into_inner() as u64);
                }
                DebugValue::Histogram(_) => panic!("unexpected histogram"),
            }
        }
        &self.values
    }
}

thread_local! {
    /// What was logged on this thread.
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Sends the logs of all tests to the buffer of the logging thread. There is one
/// subscriber for the whole process, set before any batcher runs: with one per
/// test, a test without it can reach a log call first, and tracing then keeps
/// that call switched off for the others.
fn capture_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_writer(|| LogWriter)
            .with_ansi(false)
            .init();
    });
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
fn logged(text: &str) -> Vec<String> {
    let log = LOGGED.with_borrow(|log| String::from_utf8(log.clone()).unwrap());
    log.lines()
        .filter(|line| line.contains(text))
        .map(str::to_owned)
        .collect()
}

fn gzip(text: &str) -> bytes::Bytes {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(text.as_bytes()).unwrap();
    encoder.finish().unwrap().into()
}

#[test]
fn accepts_only_plain_http_addresses() {
    for url in [
        "http://127.0.0.1:9428",
        "http://127.0.0.1:9428/",
        "http://victoria-logs:9428/logs",
        "http://[::1]:9428/logs/",
    ] {
        assert!(VlogsClient::new(url).is_ok(), "{url}");
    }
    for url in [
        "",
        "127.0.0.1:9428",
        "localhost:9428",
        "https://127.0.0.1:9428",
        "ftp://127.0.0.1",
        "http://",
        "http://user:hunter2@127.0.0.1:9428",
        "http://127.0.0.1:9428?tenant=1",
        "http://127.0.0.1:9428#top",
    ] {
        let Err(error) = VlogsClient::new(url) else {
            panic!("{url:?} was accepted");
        };
        assert!(matches!(error, VlogsError::InvalidUrl), "{url:?}");
        assert!(!error.to_string().contains("hunter2"));
    }
}

#[tokio::test]
async fn a_path_prefix_is_kept() {
    let mut fake = Fake::start(&[], OK).await;
    for prefix in ["/logs", "/logs/"] {
        let client = VlogsClient::new(&format!("{}{prefix}", fake.url)).unwrap();
        client.insert(gzip("{}")).await.unwrap();
        assert_eq!(fake.request().await.uri, format!("/logs{INSERT}"));
    }
}

#[tokio::test]
async fn only_400_and_413_reject_a_batch() {
    let unsupported = "unsupported path requested: \"/x/insert/jsonline\"";
    let prefix = "missing -http.pathPrefix=\"/logs\" in the requested path \"/insert/jsonline\"";
    let disabled = "requests to /insert/* are disabled with -insert.disable command-line flag";
    // A real parse error quotes the line, which an attacker writes.
    let quoting = "cannot process jsonline request; line contents: \"unsupported path requested \
                   missing -http.pathPrefix= requests to /insert/* are disabled\"";
    let cases = [
        (Reply::Status(200, ""), "stored"),
        (Reply::Status(204, ""), "stored"),
        (Reply::Status(400, "cannot parse JSON"), "rejected"),
        (Reply::Status(400, quoting), "rejected"),
        (Reply::Status(413, "too big"), "rejected"),
        (Reply::Status(400, unsupported), "unavailable"),
        (Reply::Status(400, prefix), "unavailable"),
        (Reply::Status(400, disabled), "unavailable"),
        (Reply::Status(401, ""), "unavailable"),
        (Reply::Status(404, ""), "unavailable"),
        (Reply::Status(429, ""), "unavailable"),
        (Reply::Status(500, ""), "unavailable"),
        (Reply::Status(503, ""), "unavailable"),
        (Reply::Redirect, "unavailable"),
    ];
    for (reply, expected) in cases {
        let mut fake = Fake::start(&[reply], OK).await;
        let result = fake.client().insert(gzip("{}")).await;
        let found = match result {
            Ok(()) => "stored",
            Err(InsertError::Rejected { .. }) => "rejected",
            Err(InsertError::Unavailable(_)) => "unavailable",
        };
        assert_eq!(found, expected, "{result:?}");
        fake.request().await;
        // A redirect is not followed.
        fake.expect_quiet().await;
    }
}

#[tokio::test]
async fn a_server_that_is_not_there_is_unavailable() {
    // Bound but not listening: connections are refused, and nothing else can
    // take the port while the test runs.
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    let client = VlogsClient::new(&url).unwrap();
    let Err(InsertError::Unavailable(reason)) = client.insert(gzip("{}")).await else {
        panic!("not unavailable");
    };
    // The cause, not only that sending failed.
    assert!(reason.contains("refused"), "{reason}");
}

#[tokio::test]
async fn the_body_of_an_error_is_cut() {
    let long: &'static str = "é".repeat(5000).leak();
    let fake = Fake::start(&[Reply::Status(400, long)], OK).await;
    let Err(InsertError::Rejected { status, body }) = fake.client().insert(gzip("{}")).await else {
        panic!("not rejected");
    };
    assert_eq!(status, 400);
    assert_eq!(body.chars().count(), 300);
}

/// Answers one request with `status` and a body that ends before its length.
fn cut_off_answer(status: &'static str) -> VlogsClient {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        let mut request = [0; 4096];
        let _ = peer.read(&mut request).unwrap();
        let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 100\r\n\r\ncannot");
        peer.write_all(answer.as_bytes()).unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        // Closing with unread data would reset the connection.
        let _ = io::copy(&mut peer, &mut io::sink());
    });
    VlogsClient::new(&url).unwrap()
}

#[tokio::test]
async fn a_400_with_an_unreadable_body_is_unavailable() {
    let client = cut_off_answer("400 Bad Request");
    let result = within(client.insert(gzip("{}"))).await;
    assert!(
        matches!(&result, Err(InsertError::Unavailable(reason)) if reason.contains("400")),
        "{result:?}"
    );
    // 413 says enough by itself.
    let client = cut_off_answer("413 Content Too Large");
    let result = within(client.insert(gzip("{}"))).await;
    assert!(
        matches!(&result, Err(InsertError::Rejected { status: 413, .. })),
        "{result:?}"
    );
}

#[tokio::test]
async fn query_posts_a_form_and_reads_json_lines() {
    let answer = "{\"_msg\":\"a\",\"agent_name\":\"web01\"}\n{\"_msg\":\"b\"}\n";
    let mut fake = Fake::start(&[Reply::Status(200, answer)], OK).await;
    let rows = fake
        .client()
        .query("agent_name:=\"web01\" & more")
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["agent_name"], "web01");
    assert_eq!(rows[1]["_msg"], "b");

    let request = fake.request().await;
    assert_eq!(request.method, Method::POST);
    assert_eq!(request.uri, "/select/logsql/query");
    assert_eq!(request.body, "query=agent_name%3A%3D%22web01%22+%26+more");
}

#[tokio::test]
async fn query_reports_failures() {
    let fake = Fake::start(
        &[
            Reply::Status(400, "bad filter"),
            Reply::Status(200, "{\"_msg\":\"a\"}\nsomething broke"),
        ],
        OK,
    )
    .await;
    let client = fake.client();
    let error = client.query("*").await.unwrap_err();
    assert!(
        matches!(&error, VlogsError::Status { status: 400, body } if body == "bad filter"),
        "{error}"
    );
    let error = client.query("*").await.unwrap_err();
    assert!(matches!(error, VlogsError::BadAnswer(_)), "{error}");
    // Nothing found.
    assert!(client.query("*").await.unwrap().is_empty());
}

#[test]
fn default_limits() {
    let limits = BatchLimits::default();
    assert_eq!(limits.rows, 1000);
    assert_eq!(limits.bytes, 1024 * 1024);
    assert_eq!(limits.wait, Duration::from_secs(1));
}

#[tokio::test]
async fn sends_a_full_batch_at_once() {
    let _clock = freeze_clock();
    let mut fake = Fake::start(&[], OK).await;
    let batcher = Batcher::start(fake.client(), BatchLimits::default(), 2000);
    batcher.send(0..1000).await;

    // The clock stands still, so the wait cannot have ended this batch.
    let request = fake.request().await;
    assert_eq!(request.method, Method::POST);
    assert_eq!(request.uri, INSERT);
    assert_eq!(request.encoding.as_deref(), Some("gzip"));
    assert_eq!(request.body, lines(0..1000));
    until(|| held(&batcher.guard) == 0).await;
    fake.expect_quiet().await;

    let totals = batcher.close().await;
    assert_eq!((totals.stored, totals.dropped), (1000, 0));
}

#[tokio::test]
async fn sends_a_partial_batch_after_the_wait() {
    let _clock = freeze_clock();
    let mut fake = Fake::start(&[], OK).await;
    let batcher = Batcher::start(fake.client(), BatchLimits::default(), 10);
    batcher.send(0..1).await;
    fake.expect_quiet().await;
    // The wait runs from the first row, later rows do not restart it.
    advance(600).await;
    batcher.send(1..3).await;
    fake.expect_quiet().await;
    advance(390).await;
    fake.expect_quiet().await;
    advance(20).await;
    assert_eq!(fake.request().await.body, lines(0..3));
    assert_eq!(batcher.close().await.stored, 3);
}

#[tokio::test]
async fn splits_by_rows_and_bytes() {
    let _clock = freeze_clock();
    let one = lines(0..1).len();
    let cases = [
        (2, 1 << 20, vec![0..2, 2..4, 4..5]),
        // Exactly two rows and the newline between them.
        (100, 2 * one + 1, vec![0..2, 2..4, 4..5]),
        (100, 2 * one, vec![0..1, 1..2, 2..3, 3..4, 4..5]),
        // A row larger than the limit goes alone.
        (100, 1, vec![0..1, 1..2, 2..3, 3..4, 4..5]),
    ];
    for (rows, bytes, batches) in cases {
        let mut fake = Fake::start(&[], OK).await;
        let limits = BatchLimits {
            rows,
            bytes,
            ..BatchLimits::default()
        };
        let batcher = Batcher::start(fake.client(), limits, 10);
        batcher.send(0..5).await;
        let totals = batcher.close().await;
        assert_eq!(totals.stored, 5);
        for batch in batches {
            assert_eq!(fake.request().await.body, lines(batch), "{rows} {bytes}");
        }
        fake.expect_quiet().await;
    }
}

#[tokio::test]
async fn retries_until_available() {
    let watch = Watch::new();
    let mut metrics = Metrics::new(&watch.inner);
    let _recorder = metrics::set_default_local_recorder(&watch);
    let _clock = freeze_clock();

    let mut fake = Fake::start(&[BUSY, BUSY], OK).await;
    let batcher = Batcher::start(fake.client(), limits(3), 10);
    batcher.send(0..3).await;
    assert_eq!(fake.request().await.body, lines(0..3));
    assert_eq!(retry_after(&mut fake, &watch, 500).await.body, lines(0..3));
    assert_eq!(metrics.read()["gosentra_vlogs_up"], 0);
    assert_eq!(retry_after(&mut fake, &watch, 1000).await.body, lines(0..3));

    batcher.send(3..6).await;
    assert_eq!(fake.request().await.body, lines(3..6));
    let totals = batcher.close().await;
    assert_eq!((totals.stored, totals.dropped), (6, 0));

    let values = metrics.read();
    assert_eq!(values["gosentra_vlogs_up"], 1);
    assert_eq!(values["gosentra_events_stored_total{nginx}"], 6);
    assert!(!values.contains_key("gosentra_events_dropped_total{rejected}"));
    assert_eq!(values["gosentra_vlogs_retries_total"], 2);

    // Once per outage, not once per try.
    let down = logged("VictoriaLogs is unavailable");
    assert_eq!(down.len(), 1, "{down:?}");
    assert!(down[0].contains("WARN") && down[0].contains("try later"));
    let up = logged("VictoriaLogs is available again");
    assert_eq!(up.len(), 1, "{up:?}");
    assert!(up[0].contains("INFO"));
}

#[tokio::test]
async fn the_pause_doubles_up_to_five_seconds() {
    let watch = Watch::new();
    let _recorder = metrics::set_default_local_recorder(&watch);
    let _clock = freeze_clock();
    let mut fake = Fake::start(&[], BUSY).await;
    let batcher = Batcher::start(fake.client(), limits(1), 10);
    batcher.send(0..1).await;
    fake.request().await;
    for pause in [500, 1000, 2000, 4000, 5000, 5000] {
        retry_after(&mut fake, &watch, pause).await;
    }
    assert_eq!(batcher.give_up().await.dropped, 1);
}

#[tokio::test]
async fn up_stays_zero_until_the_first_answer() {
    let recorder = DebuggingRecorder::new();
    let mut metrics = Metrics::new(&recorder);
    let _recorder = metrics::set_default_local_recorder(&recorder);

    let mut fake = Fake::start(&[], Reply::Hang).await;
    let batcher = Batcher::start(fake.client(), limits(1), 10);
    batcher.send(0..1).await;
    fake.request().await;
    // Exported from the start, not only after the first answer.
    assert_eq!(metrics.read().get("gosentra_vlogs_up"), Some(&0));
    batcher.give_up().await;
}

#[tokio::test]
async fn keeps_the_guard_until_stored() {
    let watch = Watch::new();
    let _recorder = metrics::set_default_local_recorder(&watch);
    let _clock = freeze_clock();
    let mut fake = Fake::start(&[], BUSY).await;
    let batcher = Batcher::start(fake.client(), limits(3), 10);
    batcher.send(0..3).await;
    fake.request().await;
    retry_after(&mut fake, &watch, 500).await;
    assert_eq!(held(&batcher.guard), 3);

    fake.answer_with(OK);
    retry_after(&mut fake, &watch, 1000).await;
    until(|| held(&batcher.guard) == 0).await;
    assert_eq!(batcher.close().await.stored, 3);
}

#[tokio::test]
async fn rows_wait_in_the_channel_while_a_batch_is_retried() {
    let watch = Watch::new();
    let _recorder = metrics::set_default_local_recorder(&watch);
    let _clock = freeze_clock();
    let mut fake = Fake::start(&[], BUSY).await;
    let batcher = Batcher::start(fake.client(), limits(2), 4);
    batcher.send(0..2).await;
    fake.request().await;

    batcher.send(2..6).await;
    for pause in [500, 1000] {
        retry_after(&mut fake, &watch, pause).await;
        assert_eq!(batcher.rows.capacity(), 0);
        assert!(batcher.rows.try_send(row(6, &batcher.guard)).is_err());
    }

    fake.answer_with(OK);
    assert_eq!(retry_after(&mut fake, &watch, 2000).await.body, lines(0..2));
    assert_eq!(fake.request().await.body, lines(2..4));
    assert_eq!(fake.request().await.body, lines(4..6));
    assert_eq!(batcher.close().await.stored, 6);
}

#[tokio::test]
async fn rejected_batch_is_counted_and_skipped() {
    let recorder = DebuggingRecorder::new();
    let mut metrics = Metrics::new(&recorder);
    let _recorder = metrics::set_default_local_recorder(&recorder);

    let mut fake = Fake::start(&[BAD], OK).await;
    let batcher = Batcher::start(fake.client(), limits(3), 10);
    let guard = batcher.guard.clone();
    batcher.send(0..6).await;
    assert_eq!(fake.request().await.body, lines(0..3));
    assert_eq!(fake.request().await.body, lines(3..6));
    let totals = batcher.close().await;
    assert_eq!((totals.stored, totals.dropped), (3, 3));
    assert_eq!(Arc::strong_count(&guard), 1);
    fake.expect_quiet().await;

    let values = metrics.read();
    assert_eq!(values["gosentra_events_dropped_total{rejected}"], 3);
    assert_eq!(values["gosentra_events_stored_total{nginx}"], 3);
    assert_eq!(values["gosentra_vlogs_up"], 1);
    let warned = logged("VictoriaLogs rejected a batch");
    assert_eq!(warned.len(), 1, "{warned:?}");
    for part in ["WARN", "status=400", "rows=3", "cannot process jsonline"] {
        assert!(warned[0].contains(part), "{part}: {warned:?}");
    }
}

#[tokio::test]
async fn wrong_path_is_retried_not_dropped() {
    let watch = Watch::new();
    let _recorder = metrics::set_default_local_recorder(&watch);
    let _clock = freeze_clock();
    let unsupported = Reply::Status(400, "unsupported path requested: \"/nope\"");
    let prefix = Reply::Status(
        400,
        "missing -http.pathPrefix=\"/logs\" in the requested path",
    );
    let disabled = Reply::Status(
        400,
        "requests to /insert/* are disabled with -insert.disable",
    );
    let replies = [Reply::Status(404, ""), unsupported, prefix, disabled];
    let mut fake = Fake::start(&replies, OK).await;
    let batcher = Batcher::start(fake.client(), limits(2), 10);
    batcher.send(0..2).await;
    fake.request().await;
    for pause in [500, 1000, 2000] {
        retry_after(&mut fake, &watch, pause).await;
    }
    assert_eq!(retry_after(&mut fake, &watch, 4000).await.body, lines(0..2));
    let totals = batcher.close().await;
    assert_eq!((totals.stored, totals.dropped), (2, 0));
}

#[tokio::test]
async fn closing_the_channel_flushes() {
    let watch = Watch::new();
    let _recorder = metrics::set_default_local_recorder(&watch);
    let _clock = freeze_clock();
    let mut fake = Fake::start(&[BUSY, BUSY, BUSY], OK).await;
    let batcher = Batcher::start(fake.client(), limits(2), 10);
    batcher.send(0..5).await;
    drop(batcher.rows);
    fake.request().await;
    for pause in [500, 1000, 2000] {
        assert_eq!(
            retry_after(&mut fake, &watch, pause).await.body,
            lines(0..2)
        );
    }
    assert_eq!(fake.request().await.body, lines(2..4));
    // The last batch does not wait for more rows.
    assert_eq!(fake.request().await.body, lines(4..5));
    let totals = within(batcher.task).await.unwrap();
    assert_eq!((totals.stored, totals.dropped), (5, 0));
    assert_eq!(held(&batcher.guard), 0);
}

#[tokio::test]
async fn give_up_reports_unsent_rows() {
    let recorder = DebuggingRecorder::new();
    let mut metrics = Metrics::new(&recorder);
    let _recorder = metrics::set_default_local_recorder(&recorder);
    // The clock stands still: giving up must not need the pause to end.
    let _clock = freeze_clock();

    let mut fake = Fake::start(&[OK], BUSY).await;
    let batcher = Batcher::start(fake.client(), limits(2), 10);
    batcher.send(0..7).await;
    fake.request().await;
    fake.request().await;
    fake.expect_quiet().await;
    let totals = batcher.give_up().await;
    assert_eq!((totals.stored, totals.dropped), (2, 5));
    let values = metrics.read();
    assert_eq!(values["gosentra_events_dropped_total{shutdown}"], 5);
    assert_eq!(values["gosentra_events_stored_total{nginx}"], 2);
    let warned = logged("unstored rows are dropped");
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(warned[0].contains("rows=5"), "{warned:?}");
}

#[tokio::test]
async fn give_up_interrupts_a_hanging_request() {
    let _clock = freeze_clock();
    let two_rows = BatchLimits {
        bytes: 2 * lines(0..1).len() + 1,
        ..BatchLimits::default()
    };
    // The third row stays in the channel, or has been taken and did not fit.
    for limits in [limits(2), two_rows] {
        let mut fake = Fake::start(&[], Reply::Hang).await;
        let batcher = Batcher::start(fake.client(), limits, 10);
        batcher.send(0..3).await;
        fake.request().await;
        let totals = batcher.give_up().await;
        assert_eq!((totals.stored, totals.dropped), (0, 3));
    }
}

#[tokio::test]
async fn give_up_interrupts_the_wait_for_rows() {
    let _clock = freeze_clock();
    let mut fake = Fake::start(&[], OK).await;
    // With no row at all, and with a batch that is still filling.
    let idle = Batcher::start(fake.client(), limits(5), 10);
    let filling = Batcher::start(fake.client(), limits(5), 10);
    filling.send(0..2).await;
    fake.expect_quiet().await;
    assert_eq!(idle.give_up().await.dropped, 0);
    assert_eq!(filling.give_up().await.dropped, 2);
    fake.expect_quiet().await;
}

/// A sender that reserved room before the shutdown can still hand over its row.
#[tokio::test]
async fn give_up_counts_a_row_sent_on_an_earlier_permit() {
    let mut fake = Fake::start(&[], Reply::Hang).await;
    let batcher = Batcher::start(fake.client(), limits(1), 10);
    batcher.send(0..1).await;
    fake.request().await;
    let permit = batcher.rows.reserve().await.unwrap();
    batcher.give_up.cancel();
    within(batcher.rows.closed()).await;
    permit.send(row(1, &batcher.guard));
    let totals = within(batcher.task).await.unwrap();
    assert_eq!(totals.dropped, 2);
    assert_eq!(held(&batcher.guard), 0);
}
