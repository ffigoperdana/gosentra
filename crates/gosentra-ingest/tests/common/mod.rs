//! Shared by the test binaries, none of which uses all of it.
#![allow(dead_code)]

use std::fs;
use std::io::{self, ErrorKind, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aes::Aes256;
use bytes::BytesMut;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use gosentra_ingest::AgentDirectory;
use gosentra_proto::frame::{split_frame, write_frame};
use gosentra_proto::keys::{AgentKey, DerivedKey};
use gosentra_proto::secure::{Counters, Decoded, decode, encode};
use gosentra_store::{KeySeal, Store};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{sleep, timeout};

const RECV_TIMEOUT: Duration = Duration::from_secs(5);

pub fn seal() -> KeySeal {
    KeySeal::from_hex(&"a1".repeat(32)).unwrap()
}

/// An agent directory on a temporary database.
pub struct TestDirectory {
    pub agents: Arc<AgentDirectory>,
    pub store: Store,
    dir: TempDir,
}

impl TestDirectory {
    pub async fn new() -> TestDirectory {
        TestDirectory::open(tempfile::tempdir().unwrap()).await
    }

    async fn open(dir: TempDir) -> TestDirectory {
        let store = Store::open(&dir.path().join("gosentra.db")).await.unwrap();
        let agents = AgentDirectory::load(store.clone(), seal()).await.unwrap();
        TestDirectory {
            agents: Arc::new(agents),
            store,
            dir,
        }
    }

    /// Loads everything again from the database file, saving nothing before.
    pub async fn reopen(self) -> TestDirectory {
        self.store.close().await;
        TestDirectory::open(self.dir).await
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

/// The message counters that an agent keeps on its disk; clones share them.
#[derive(Clone)]
pub struct AgentCounters(Arc<Mutex<Counters>>);

impl AgentCounters {
    /// As on a newly enrolled agent.
    pub fn new() -> AgentCounters {
        AgentCounters(Arc::new(Mutex::new(Counters {
            global: 0,
            local: 0,
        })))
    }

    /// Makes the next message use `local + 1`.
    pub fn set(&self, global: u32, local: u16) {
        *self.0.lock().unwrap() = Counters { global, local };
    }

    fn next(&self) -> (u32, u16) {
        self.0.lock().unwrap().next()
    }
}

/// Connects with `source` as the address of this end. All of `127.0.0.0/8` is
/// loopback on Linux.
pub async fn connect_from(source: [u8; 4], addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from((source, 0))).unwrap();
    socket.connect(addr).await.unwrap()
}

/// A minimal agent, built only on `gosentra-proto`.
pub struct FakeAgent {
    stream: TcpStream,
    buf: BytesMut,
    id: String,
    key: DerivedKey,
    counters: AgentCounters,
}

impl FakeAgent {
    /// Connects with the counters where the last connection left them.
    pub async fn connect(addr: SocketAddr, key: AgentKey, counters: AgentCounters) -> FakeAgent {
        FakeAgent::on(TcpStream::connect(addr).await.unwrap(), key, counters)
    }

    /// An agent on a connection that is already open.
    pub fn on(stream: TcpStream, key: AgentKey, counters: AgentCounters) -> FakeAgent {
        FakeAgent {
            stream,
            buf: BytesMut::new(),
            key: key.derived(),
            id: key.id,
            counters,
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

    /// A small message, encrypted with the agent's key, that inflates to 1 MiB.
    pub fn seal_bomb(&self) -> Vec<u8> {
        let mut zlib = ZlibEncoder::new(Vec::new(), Compression::best());
        zlib.write_all(&vec![0; 1 << 20]).unwrap();
        let plaintext = [&b"!"[..], &zlib.finish().unwrap()].concat();
        let iv = *b"FEDCBA0987654321";
        let cipher = cbc::Encryptor::<Aes256>::new(self.key.aes_key().into(), &iv.into());
        let mut msg = format!("!{}!#AES:", self.id).into_bytes();
        msg.extend(cipher.encrypt_padded_vec::<Pkcs7>(&plaintext));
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
        self.try_write_bytes(bytes).await.unwrap();
    }

    /// Fails once the server has closed the connection for good.
    pub async fn try_write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes).await
    }

    /// Waits until all that was written has arrived at the server's socket,
    /// whether or not the server has read it.
    pub async fn wait_until_received(&self) {
        // Both, because a connection of another test can have one of them.
        let port = format!(":{:04X}", self.local_addr().port());
        let peer_port = format!(":{:04X}", self.stream.peer_addr().unwrap().port());
        let is_received = || {
            let sockets = fs::read_to_string("/proc/net/tcp").unwrap();
            sockets.lines().any(|socket| {
                let fields: Vec<_> = socket.split_whitespace().collect();
                fields[1].ends_with(&port)
                    && fields[2].ends_with(&peer_port)
                    // The bytes that are not acknowledged, then those not read.
                    && fields[4].starts_with("00000000:")
            })
        };
        let received = async {
            while !is_received() {
                sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(RECV_TIMEOUT, received)
            .await
            .expect("the server's receive buffer is too small for this test");
    }

    /// Closes the connection with a reset, as after a crash.
    pub fn reset(self) {
        self.stream.set_zero_linger().unwrap();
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
