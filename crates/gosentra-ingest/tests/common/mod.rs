//! Shared by the test binaries, none of which uses all of it.
#![allow(dead_code)]

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use gosentra_ingest::AgentDirectory;
use gosentra_proto::frame::{split_frame, write_frame};
use gosentra_proto::keys::{AgentKey, DerivedKey};
use gosentra_proto::secure::{Counters, Decoded, decode, encode};
use gosentra_store::{KeySeal, Store};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const RECV_TIMEOUT: Duration = Duration::from_secs(5);

pub fn seal() -> KeySeal {
    KeySeal::from_hex(&"a1".repeat(32)).unwrap()
}

/// An agent directory on a temporary database.
pub struct TestDirectory {
    pub agents: Arc<AgentDirectory>,
    pub store: Store,
    _dir: TempDir,
}

impl TestDirectory {
    pub async fn new() -> TestDirectory {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("gosentra.db")).await.unwrap();
        let agents = AgentDirectory::load(store.clone(), seal()).await.unwrap();
        TestDirectory {
            agents: Arc::new(agents),
            store,
            _dir: dir,
        }
    }

    pub async fn token(&self, agent_name: Option<&str>) -> String {
        let ttl = Duration::from_secs(3600);
        let now = OffsetDateTime::now_utc();
        let new = self.store.create_token(agent_name, ttl, now).await;
        new.unwrap().token
    }

    /// Enrolls `name`, replacing the agent if it exists.
    pub async fn enroll(&self, name: &str) -> AgentKey {
        let token = self.token(Some(name)).await;
        self.agents.enroll(Some(&token), name).await.unwrap()
    }
}

/// A minimal agent, built only on `gosentra-proto`.
pub struct FakeAgent {
    stream: TcpStream,
    buf: BytesMut,
    id: String,
    key: DerivedKey,
    counters: Counters,
}

impl FakeAgent {
    pub async fn connect(addr: SocketAddr, key: AgentKey) -> FakeAgent {
        FakeAgent {
            stream: TcpStream::connect(addr).await.unwrap(),
            buf: BytesMut::new(),
            key: key.derived(),
            id: key.id,
            counters: Counters {
                global: 0,
                local: 0,
            },
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.stream.local_addr().unwrap()
    }

    /// Encodes `payload` into a complete message, `!<id>!` prefix included.
    pub fn seal(&mut self, payload: &[u8]) -> Vec<u8> {
        let mut msg = format!("!{}!", self.id).into_bytes();
        msg.extend(encode(payload, &self.key, self.counters.next(), 12345).unwrap());
        msg
    }

    pub async fn send(&mut self, payload: &[u8]) {
        let msg = self.seal(payload);
        self.send_raw_frame(&msg).await;
    }

    pub async fn send_raw_frame(&mut self, msg: &[u8]) {
        let mut out = BytesMut::new();
        write_frame(msg, &mut out).unwrap();
        self.write_bytes(&out).await;
    }

    pub async fn write_bytes(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.unwrap();
    }

    /// The next decoded payload, or `None` once the server has closed.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.recv_decoded().await.map(|decoded| decoded.payload)
    }

    pub async fn recv_decoded(&mut self) -> Option<Decoded> {
        let msg = self.recv_raw().await?;
        Some(decode(&msg, &self.key).unwrap())
    }

    /// The next message as sent on the wire, without its length prefix.
    pub async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        timeout(RECV_TIMEOUT, self.read_frame())
            .await
            .expect("server neither replied nor closed the connection")
    }

    async fn read_frame(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(frame) = split_frame(&mut self.buf).unwrap() {
                return Some(frame.to_vec());
            }
            match self.stream.read_buf(&mut self.buf).await {
                Ok(0) => return None,
                Ok(_) => {}
                // What a peer sees when the server closes with unread input.
                Err(err) if err.kind() == ErrorKind::ConnectionReset => return None,
                Err(err) => panic!("reading from the server failed: {err}"),
            }
        }
    }
}
