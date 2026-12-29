//! VictoriaLogs over plain HTTP: a client for inserting and querying, and the
//! batcher that stores rows.

use std::error::Error as _;
use std::io::Write as _;
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use metrics::{counter, gauge};
use reqwest::header::{CONTENT_ENCODING, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::{Response, Url};
use serde_json::{Map, Value};
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

const INSERT_PATH: &str =
    "insert/jsonline?_stream_fields=agent_name,source,type&_time_field=_time&_msg_field=_msg";
const QUERY_PATH: &str = "select/logsql/query";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How much of an error answer is kept; it can quote a whole log line.
const ERROR_BODY_CHARS: usize = 300;
/// How VictoriaLogs starts a 400 that is about the address or its own flags, not
/// about the batch: an unknown path, a missing `-http.pathPrefix`, and
/// `-insert.disable`. Only the start of an answer is compared, as a parse error
/// quotes the line.
const NOT_THE_BATCH: [&str; 3] = [
    "unsupported path requested",
    "missing -http.pathPrefix=",
    "requests to /insert/* are disabled",
];
const FIRST_PAUSE: Duration = Duration::from_millis(500);
const LONGEST_PAUSE: Duration = Duration::from_secs(5);

/// VictoriaLogs did not take the rows.
const REJECTED: &str = "rejected";
/// The rows were not stored in time before the server stopped.
const SHUTDOWN: &str = "shutdown";

/// Every `reason` that `gosentra_events_dropped_total` can have from here.
pub const DROP_REASONS: [&str; 2] = [REJECTED, SHUTDOWN];

/// Why the client could not be built or a query failed.
#[derive(Debug, Error)]
pub enum VlogsError {
    #[error("the VictoriaLogs address must be a plain http:// URL with a host")]
    InvalidUrl,
    #[error("request to VictoriaLogs failed: {0}")]
    Http(String),
    #[error("VictoriaLogs answered {status}: {body:?}")]
    Status { status: u16, body: String },
    #[error("unreadable answer from VictoriaLogs: {0}")]
    BadAnswer(#[from] serde_json::Error),
}

/// Why a batch was not stored.
#[derive(Debug, Error)]
pub enum InsertError {
    /// Sending the same batch again cannot succeed.
    #[error("VictoriaLogs rejected the batch with {status}: {body:?}")]
    Rejected { status: u16, body: String },
    #[error("VictoriaLogs is unavailable: {0:?}")]
    Unavailable(String),
}

#[derive(Clone)]
pub struct VlogsClient {
    http: reqwest::Client,
    insert_url: Url,
    query_url: Url,
}

impl VlogsClient {
    /// `base_url` may carry a path prefix. There is no TLS: VictoriaLogs
    /// listens on the same host.
    pub fn new(base_url: &str) -> Result<VlogsClient, VlogsError> {
        let mut base = Url::parse(base_url).map_err(|_| VlogsError::InvalidUrl)?;
        if base.scheme() != "http"
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(VlogsError::InvalidUrl);
        }
        // Without the slash, joining would replace the last part of the prefix.
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let join = |path| base.join(path).map_err(|_| VlogsError::InvalidUrl);
        let http = reqwest::Client::builder()
            .no_proxy()
            // A redirected POST can turn into a GET that answers 200 while the
            // data is gone.
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|error| VlogsError::Http(describe(error)))?;
        Ok(VlogsClient {
            insert_url: join(INSERT_PATH)?,
            query_url: join(QUERY_PATH)?,
            http,
        })
    }

    /// Stores gzip-compressed JSON lines.
    pub async fn insert(&self, gzip: Bytes) -> Result<(), InsertError> {
        let response = self
            .http
            .post(self.insert_url.clone())
            .header(CONTENT_TYPE, "application/stream+json")
            .header(CONTENT_ENCODING, "gzip")
            .body(gzip)
            .send()
            .await
            .map_err(|error| InsertError::Unavailable(describe(error)))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let status = status.as_u16();
        let (body, cut_off) = excerpt(response).await;
        let rejected = match status {
            // Without the whole answer a wrong address looks like a bad batch.
            400 => !cut_off && !NOT_THE_BATCH.iter().any(|start| body.starts_with(start)),
            413 => true,
            _ => false,
        };
        if rejected {
            Err(InsertError::Rejected { status, body })
        } else {
            Err(InsertError::Unavailable(format!("status {status}: {body}")))
        }
    }

    /// The whole answer is held in memory, so the query has to limit it.
    pub async fn query(&self, logsql: &str) -> Result<Vec<Map<String, Value>>, VlogsError> {
        let response = self
            .http
            .post(self.query_url.clone())
            .form(&[("query", logsql)])
            .send()
            .await
            .map_err(|error| VlogsError::Http(describe(error)))?;
        let status = response.status();
        if !status.is_success() {
            return Err(VlogsError::Status {
                status: status.as_u16(),
                body: excerpt(response).await.0,
            });
        }
        let body = response
            .bytes()
            .await
            .map_err(|error| VlogsError::Http(describe(error)))?;
        serde_json::Deserializer::from_slice(&body)
            .into_iter()
            .map(|row| row.map_err(VlogsError::from))
            .collect()
    }
}

/// reqwest only says that sending failed; the reason is in the sources.
fn describe(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}

/// The start of an error answer, without reading all of a long one, and whether
/// reading it failed.
async fn excerpt(mut response: Response) -> (String, bool) {
    let mut body = Vec::new();
    let mut cut_off = false;
    // A character takes at most four bytes.
    while body.len() < 4 * ERROR_BODY_CHARS {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(_) => {
                cut_off = true;
                break;
            }
        }
    }
    let start = String::from_utf8_lossy(&body)
        .chars()
        .take(ERROR_BODY_CHARS)
        .collect();
    (start, cut_off)
}

/// One event on its way to VictoriaLogs.
pub struct Row<G> {
    /// One JSON object, without a line ending.
    pub json: Vec<u8>,
    pub source: &'static str,
    /// Dropped only after the row is stored or counted as dropped.
    pub guard: G,
}

/// When a batch is complete.
#[derive(Debug, Clone, Copy)]
pub struct BatchLimits {
    pub rows: usize,
    /// Uncompressed. A single larger row goes alone.
    pub bytes: usize,
    /// Counted from the first row of the batch.
    pub wait: Duration,
}

impl Default for BatchLimits {
    fn default() -> Self {
        BatchLimits {
            rows: 1000,
            bytes: 1024 * 1024,
            wait: Duration::from_secs(1),
        }
    }
}

/// What became of the rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchTotals {
    pub stored: u64,
    pub dropped: u64,
    /// The part of `dropped` that was still to be sent at `give_up`.
    pub unsent: u64,
}

struct Batch<G> {
    body: Vec<u8>,
    /// The source and guard of each row in `body`.
    rows: Vec<(&'static str, G)>,
}

impl<G> Batch<G> {
    fn new() -> Self {
        Batch {
            body: Vec::new(),
            rows: Vec::new(),
        }
    }

    fn push(&mut self, row: Row<G>) {
        if !self.rows.is_empty() {
            self.body.push(b'\n');
        }
        self.body.extend_from_slice(&row.json);
        self.rows.push((row.source, row.guard));
    }

    /// Takes rows until the batch is complete or the channel is closed. It stays
    /// empty only when no row can come any more. A row that does not fit is left
    /// in `next`. Cancelling this loses no row.
    async fn fill(
        &mut self,
        rows: &mut mpsc::Receiver<Row<G>>,
        next: &mut Option<Row<G>>,
        limits: BatchLimits,
    ) {
        let first = match next.take() {
            Some(row) => row,
            None => match rows.recv().await {
                Some(row) => row,
                None => return,
            },
        };
        self.push(first);
        let deadline = Instant::now() + limits.wait;
        while self.rows.len() < limits.rows && self.body.len() < limits.bytes {
            let Ok(Some(row)) = timeout_at(deadline, rows.recv()).await else {
                break;
            };
            if self.body.len() + 1 + row.json.len() > limits.bytes {
                *next = Some(row);
                break;
            }
            self.push(row);
        }
    }
}

/// Whether VictoriaLogs answers, for the gauge and for one log line per change.
struct Link {
    down: bool,
}

impl Link {
    fn new() -> Self {
        gauge!("gosentra_vlogs_up").set(0.0);
        Link { down: false }
    }

    fn answered(&mut self) {
        gauge!("gosentra_vlogs_up").set(1.0);
        if std::mem::take(&mut self.down) {
            info!("VictoriaLogs is available again");
        }
    }

    fn failed(&mut self, reason: &str) {
        gauge!("gosentra_vlogs_up").set(0.0);
        if !std::mem::replace(&mut self.down, true) {
            warn!(
                ?reason,
                "VictoriaLogs is unavailable, keeping the batch and retrying"
            );
        }
    }
}

/// Stores the rows of `rows` in batches, in order.
///
/// A batch is retried until VictoriaLogs stores or rejects it, and no further
/// rows are taken meanwhile, so the senders are held back. Delivery is at least
/// once: a request that times out after VictoriaLogs stored the batch leads to a
/// second copy.
///
/// Closing the channel flushes every row and then returns. `give_up` returns at
/// once and counts the rows that are not stored as dropped. Logging that is left
/// to the caller, who may have dropped more. It closes the channel: a send that
/// fails from then on hands the row back, and the sender has to count it. A
/// sender that still holds a `reserve` permit delays the return until it sends
/// or drops the permit; plain `send` does not.
pub async fn run_batcher<G: Send + 'static>(
    mut rows: mpsc::Receiver<Row<G>>,
    client: VlogsClient,
    limits: BatchLimits,
    give_up: CancellationToken,
) -> BatchTotals {
    let mut totals = BatchTotals::default();
    let mut link = Link::new();
    let mut next = None;
    loop {
        // Outside the cancellable part, so that its rows can still be counted.
        let mut batch = Batch::new();
        let delivery = give_up.run_until_cancelled(async {
            batch.fill(&mut rows, &mut next, limits).await;
            if batch.rows.is_empty() {
                return None;
            }
            let body = compress(std::mem::take(&mut batch.body)).await;
            Some(deliver(&client, body, &mut link).await)
        });
        match delivery.await {
            Some(Some(Ok(()))) => {
                for (source, _) in &batch.rows {
                    counter!("gosentra_events_stored_total", "source" => *source).increment(1);
                }
                totals.stored += batch.rows.len() as u64;
            }
            Some(Some(Err((status, body)))) => {
                let count = batch.rows.len() as u64;
                warn!(
                    status,
                    rows = count,
                    ?body,
                    "VictoriaLogs rejected a batch, its rows are dropped"
                );
                counter!("gosentra_events_dropped_total", "reason" => REJECTED).increment(count);
                totals.dropped += count;
            }
            // The channel is closed and empty.
            Some(None) => return totals,
            None => {
                rows.close();
                let dropped = counter!("gosentra_events_dropped_total", "reason" => SHUTDOWN);
                let mut count = (batch.rows.len() + usize::from(next.is_some())) as u64;
                dropped.increment(count);
                // `recv` also waits for rows sent on a permit taken earlier. Each
                // row, and with it its guard, lives until it is counted.
                while let Some(_row) = rows.recv().await {
                    dropped.increment(1);
                    count += 1;
                }
                totals.dropped += count;
                totals.unsent = count;
                return totals;
            }
        }
    }
}

/// Off the async threads: there are only two.
async fn compress(body: Vec<u8>) -> Bytes {
    tokio::task::spawn_blocking(move || {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let gzip = encoder.write_all(&body).and_then(|()| encoder.finish());
        Bytes::from(gzip.expect("writing to memory cannot fail"))
    })
    .await
    .expect("compression does not panic")
}

/// Sends until VictoriaLogs stores the batch or rejects it.
async fn deliver(client: &VlogsClient, body: Bytes, link: &mut Link) -> Result<(), (u16, String)> {
    let mut pause = FIRST_PAUSE;
    loop {
        match client.insert(body.clone()).await {
            Ok(()) => {
                link.answered();
                return Ok(());
            }
            Err(InsertError::Rejected { status, body }) => {
                link.answered();
                return Err((status, body));
            }
            Err(InsertError::Unavailable(reason)) => link.failed(&reason),
        }
        sleep(pause).await;
        pause = (pause * 2).min(LONGEST_PAUSE);
        counter!("gosentra_vlogs_retries_total").increment(1);
    }
}
