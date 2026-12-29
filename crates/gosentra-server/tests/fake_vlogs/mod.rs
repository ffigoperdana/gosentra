//! A server that answers like VictoriaLogs and keeps the rows it is sent. Used by
//! the unit tests of the binary as well.

#![allow(dead_code, reason = "not every test needs all of it")]

use std::future::pending;
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use flate2::read::GzDecoder;
use serde_json::{Deserializer, Value};
use tokio::net::TcpListener;

#[derive(Clone)]
pub struct FakeVlogs {
    pub url: String,
    shared: Arc<Shared>,
}

struct Shared {
    /// Without one, requests are never answered.
    status: Mutex<Option<StatusCode>>,
    requests: AtomicUsize,
    rows: Mutex<Vec<Value>>,
}

impl FakeVlogs {
    pub async fn start(status: Option<StatusCode>) -> FakeVlogs {
        let shared = Arc::new(Shared {
            status: Mutex::new(status),
            requests: AtomicUsize::new(0),
            rows: Mutex::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(insert).with_state(shared.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        FakeVlogs { url, shared }
    }

    pub fn answer_with(&self, status: StatusCode) {
        *self.shared.status.lock().unwrap() = Some(status);
    }

    /// The number of requests so far.
    pub fn requests(&self) -> usize {
        self.shared.requests.load(Ordering::SeqCst)
    }

    /// The rows of all requests that were answered with success.
    pub fn rows(&self) -> Vec<Value> {
        self.shared.rows.lock().unwrap().clone()
    }
}

async fn insert(State(shared): State<Arc<Shared>>, body: Bytes) -> StatusCode {
    let mut text = String::new();
    GzDecoder::new(&body[..]).read_to_string(&mut text).unwrap();
    let rows = Deserializer::from_str(&text).into_iter();
    let rows: Vec<Value> = rows.collect::<Result<_, _>>().unwrap();
    // One JSON object per line.
    assert_eq!(rows.len(), text.lines().count());

    shared.requests.fetch_add(1, Ordering::SeqCst);
    let status = *shared.status.lock().unwrap();
    let Some(status) = status else {
        return pending().await;
    };
    if status.is_success() {
        shared.rows.lock().unwrap().extend(rows);
    }
    status
}
