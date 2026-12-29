mod common;

use std::fs::{self, File};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{TestDirectory, connect_from, seal};
use gosentra_ingest::{Authd, AuthdConfig};
use metrics::{Key, Label};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::{CompositeKey, MetricKind};
use regex::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DEFAULT_VERSIONS, DigitallySignedStruct, ProtocolVersion, SignatureScheme,
    SupportedProtocolVersion,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;

const BAD_PASSWORD: &str = "ERROR: Invalid password. Unable to add agent";

/// Accepts any server certificate, like a stock agent does by default.
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct Server {
    addr: SocketAddr,
    directory: TestDirectory,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
    _tls_dir: TempDir,
}

fn config(tls_dir: &Path) -> AuthdConfig {
    AuthdConfig {
        addr: "127.0.0.1:0".parse().unwrap(),
        tls_dir: tls_dir.to_path_buf(),
    }
}

async fn start() -> Server {
    let directory = TestDirectory::new().await;
    let tls_dir = tempfile::tempdir().unwrap();
    let authd = Authd::bind(config(tls_dir.path()), directory.agents.clone())
        .await
        .unwrap();
    let addr = authd.local_addr();
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(authd.run(shutdown.clone()));
    Server {
        addr,
        directory,
        shutdown,
        task,
        _tls_dir: tls_dir,
    }
}

impl Server {
    /// The names of the agents in memory.
    fn names(&self) -> Vec<String> {
        let agents = self.directory.agents.list();
        agents.iter().map(|agent| agent.name.to_string()).collect()
    }

    /// The names of the agents in the database.
    async fn stored_names(&self) -> Vec<String> {
        let agents = self.directory.store.load_agents(&seal()).await.unwrap();
        agents.into_iter().map(|agent| agent.key.name).collect()
    }
}

/// Connects like a stock agent, but with the given TLS versions.
async fn connect(
    addr: SocketAddr,
    versions: &[&'static SupportedProtocolVersion],
) -> TlsStream<TcpStream> {
    #[expect(deprecated)] // As in the server: `ring` has no post-quantum groups.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

/// Writes `request` and returns everything the server sends until EOF.
async fn exchange(mut tls: TlsStream<TcpStream>, request: &[u8]) -> String {
    // The server may close before an oversized request is fully sent.
    let _ = tls.write_all(request).await;
    let _ = tls.flush().await;
    let mut response = Vec::new();
    let _ = timeout(Duration::from_secs(10), tls.read_to_end(&mut response))
        .await
        .expect("server did not close the connection");
    String::from_utf8(response).unwrap()
}

async fn ask(addr: SocketAddr, request: &[u8]) -> String {
    exchange(connect(addr, DEFAULT_VERSIONS).await, request).await
}

/// What a stock agent sends to enroll as `name`.
fn request(token: &str, name: &str) -> Vec<u8> {
    format!("OSSEC PASS: {token} OSSEC A:'{name}' V:'v4.14.12'\n").into_bytes()
}

#[tokio::test]
async fn enrolls_with_token() {
    let server = start().await;
    let token = server.directory.token(None).await;
    let response = ask(server.addr, &request(&token, "web01")).await;

    let expected = Regex::new(r"^OSSEC K:'001 web01 any [0-9a-f]{64}'$").unwrap();
    assert!(expected.is_match(&response), "unexpected response");
    assert!(server.directory.agents.get("001").is_some());
    assert_eq!(server.stored_names().await, ["web01"]);
}

#[tokio::test]
async fn enrolls_over_tls_1_2() {
    let server = start().await;
    let token = server.directory.token(None).await;
    let tls = connect(server.addr, &[&rustls::version::TLS12]).await;
    let version = tls.get_ref().1.protocol_version();
    assert_eq!(version, Some(ProtocolVersion::TLSv1_2));

    let response = exchange(tls, &request(&token, "web01")).await;
    assert!(response.starts_with("OSSEC K:'001 web01 any "));
}

#[tokio::test]
async fn refuses_without_token() {
    let server = start().await;
    // A valid token exists, but the peer does not know it.
    server.directory.token(None).await;
    for request in [&b"OSSEC A:'web01'\n"[..], &request("guessed", "web01")] {
        assert_eq!(ask(server.addr, request).await, BAD_PASSWORD);
    }
    assert!(server.names().is_empty());
}

#[tokio::test]
async fn refuses_used_token() {
    let server = start().await;
    let token = server.directory.token(None).await;
    let first = ask(server.addr, &request(&token, "web01")).await;
    assert!(first.starts_with("OSSEC K:'"));

    let second = ask(server.addr, &request(&token, "web02")).await;
    assert_eq!(second, BAD_PASSWORD);
    assert_eq!(server.names(), ["web01"]);
}

#[tokio::test]
async fn refuses_a_name_in_use() {
    let server = start().await;
    server.directory.enroll("web01").await;
    let token = server.directory.token(None).await;
    assert_eq!(
        ask(server.addr, &request(&token, "web01")).await,
        "ERROR: Duplicate agent name: web01. Unable to add agent"
    );
    assert!(server.directory.agents.get("001").is_some());
}

#[tokio::test]
async fn rejects_invalid_name() {
    let server = start().await;
    let token = server.directory.token(None).await;
    assert_eq!(
        ask(server.addr, &request(&token, "bad name")).await,
        "ERROR: Invalid agent name: bad name. Unable to add agent"
    );
    assert!(server.names().is_empty());
}

/// The tasks of this test run on its own thread, so its subscriber sees them.
#[tokio::test]
async fn refusal_is_logged_with_the_name_but_not_the_token() {
    // `tracing` remembers whether anyone listens to a log line. As long as there
    // is only one subscriber, it asks the thread that gets there first, which
    // may run another test. With two it asks both.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(Arc::new(File::create(&log).unwrap()))
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let server = start().await;
    let used = server.directory.token(None).await;
    ask(server.addr, &request(&used, "web01")).await;
    let named = server.directory.token(Some("web02")).await;
    let plain = server.directory.token(None).await;
    for (token, name) in [
        (used.as_str(), "web03"),
        (&named, "web03"),
        (&plain, "web01"),
        (&plain, "bad name"),
        (&plain, "web03' junk"),
        ("guessed-token", "web03"),
    ] {
        let response = ask(server.addr, &request(token, name)).await;
        assert!(response.starts_with("ERROR:"), "{response}");
    }

    let log = fs::read_to_string(log).unwrap();
    assert_eq!(log.matches("enrollment refused").count(), 6, "{log}");
    for token in [&used, &named, &plain, "guessed-token"] {
        assert!(!log.contains(token));
    }
    let refused: Vec<_> = log
        .lines()
        .filter(|line| line.contains("enrollment refused"))
        .collect();
    let named = |field: &str| refused.iter().filter(|line| line.contains(field)).count();
    // The two requests that do not parse have no name to show.
    assert_eq!(named(" name="), 4, "{log}");
    assert_eq!(named(" name=\"web03\""), 3, "{log}");
    assert_eq!(named(" name=\"web01\""), 1, "{log}");
}

#[tokio::test]
async fn refusals_are_logged_10_times_a_minute() {
    // As above.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let subscriber = tracing_subscriber::fmt()
        .with_writer(Arc::new(File::create(&log).unwrap()))
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let server = start().await;
    for _ in 0..12 {
        let response = ask(server.addr, &request("guessed", "web01")).await;
        assert_eq!(response, BAD_PASSWORD);
    }

    let log = fs::read_to_string(log).unwrap();
    assert_eq!(log.matches("enrollment refused").count(), 10, "{log}");
}

/// A fault of the server's own is no peer's doing, and every one of them shows.
#[tokio::test]
async fn failing_enrollments_are_all_logged_as_errors() {
    // As above.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(Arc::new(File::create(&log).unwrap()))
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let server = start().await;
    let token = server.directory.token(None).await;
    server.directory.store.close().await;
    for _ in 0..12 {
        let response = ask(server.addr, &request(&token, "web01")).await;
        assert_eq!(
            response,
            "ERROR: Internal server error. Unable to add agent"
        );
    }

    let log = fs::read_to_string(log).unwrap();
    let errors = log.lines().filter(|line| line.contains("ERROR"));
    let errors = errors.inspect(|line| assert!(line.contains("name=\"web01\""), "{line}"));
    assert_eq!(errors.count(), 12, "{log}");
    assert!(!log.contains("enrollment refused"), "{log}");
    assert!(!log.contains(&token));
}

/// The value of the refused connections counter. Reading resets it.
fn refused_connections(recorder: &DebuggingRecorder) -> u64 {
    let labels = vec![Label::new("listener", "authd")];
    let name = "gosentra_connections_refused_total";
    let key = CompositeKey::new(MetricKind::Counter, Key::from_parts(name, labels));
    let metrics = recorder.snapshotter().snapshot().into_vec();
    let value = metrics.into_iter().find(|(found, ..)| *found == key);
    match value {
        Some((.., DebugValue::Counter(count))) => count,
        _ => 0,
    }
}

/// Requires that the server closes a new connection from `source` at once.
async fn assert_no_slot(addr: SocketAddr, source: [u8; 4]) {
    let mut refused = connect_from(source, addr).await;
    let mut answer = Vec::new();
    let closed = timeout(Duration::from_secs(5), refused.read_to_end(&mut answer)).await;
    assert!(closed.is_ok(), "server did not close the connection");
}

async fn let_time_pass(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}

#[tokio::test]
async fn silent_connection_times_out() {
    let server = start().await;
    // The handshake shows that the server has accepted the connection.
    let mut silent = connect(server.addr, DEFAULT_VERSIONS).await;
    let mut rest = Vec::new();

    let_time_pass(Duration::from_secs(8)).await;
    let early = timeout(Duration::from_millis(200), silent.read_to_end(&mut rest)).await;
    assert!(early.is_err(), "closed too early");

    let_time_pass(Duration::from_secs(3)).await;
    let closed = timeout(Duration::from_secs(1), silent.read_to_end(&mut rest)).await;
    assert!(closed.is_ok(), "the connection is still open");
    assert!(rest.is_empty());
}

#[tokio::test]
async fn idle_peers_cannot_block_enrollment() {
    let recorder = DebuggingRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let server = start().await;
    let mut idle = Vec::new();
    for _ in 0..8 {
        idle.push(connect_from([127, 0, 0, 2], server.addr).await);
    }

    assert_no_slot(server.addr, [127, 0, 0, 2]).await;
    assert_eq!(refused_connections(&recorder), 1);
    let token = server.directory.token(None).await;
    let response = ask(server.addr, &request(&token, "web01")).await;
    assert!(response.starts_with("OSSEC K:'"));
}

#[tokio::test]
async fn serves_at_most_64_connections() {
    let server = start().await;
    let mut idle = Vec::new();
    for host in 1..=8 {
        for _ in 0..8 {
            idle.push(connect_from([127, 0, 1, host], server.addr).await);
        }
    }

    assert_no_slot(server.addr, [127, 0, 2, 1]).await;
}

#[tokio::test]
async fn closes_on_oversized_request() {
    let server = start().await;
    let response = ask(server.addr, &[b'A'; 8192]).await;
    assert!(response.is_empty() || response.starts_with("ERROR:"));
    assert!(server.names().is_empty());
}

#[tokio::test]
async fn keeps_serving_after_a_failed_connection() {
    let server = start().await;
    let mut plain = TcpStream::connect(server.addr).await.unwrap();
    plain.write_all(b"this is not TLS\n").await.unwrap();
    let mut answer = Vec::new();
    let closed = timeout(Duration::from_secs(5), plain.read_to_end(&mut answer)).await;
    assert!(closed.is_ok(), "server did not close the connection");

    let token = server.directory.token(None).await;
    let response = ask(server.addr, &request(&token, "web01")).await;
    assert!(response.starts_with("OSSEC K:'"));
}

#[tokio::test]
async fn reuses_tls_certificate() {
    let directory = TestDirectory::new().await;
    let dir = tempfile::tempdir().unwrap();
    let tls_dir = dir.path().join("tls");

    let first = Authd::bind(config(&tls_dir), directory.agents.clone())
        .await
        .unwrap();
    let cert = fs::read(tls_dir.join("authd.crt")).unwrap();
    drop(first);
    Authd::bind(config(&tls_dir), directory.agents.clone())
        .await
        .unwrap();

    assert_eq!(fs::read(tls_dir.join("authd.crt")).unwrap(), cert);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(tls_dir.join("authd.key")).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }
}

#[tokio::test]
async fn refuses_to_start_with_half_a_certificate() {
    let directory = TestDirectory::new().await;
    for (present, missing) in [("authd.key", "authd.crt"), ("authd.crt", "authd.key")] {
        let tls_dir = tempfile::tempdir().unwrap();
        fs::write(tls_dir.path().join(present), "kept").unwrap();

        let err = Authd::bind(config(tls_dir.path()), directory.agents.clone())
            .await
            .err()
            .unwrap_or_else(|| panic!("bind accepted {present} alone"))
            .to_string();
        assert!(err.contains(missing), "{err}");
        let kept = fs::read_to_string(tls_dir.path().join(present)).unwrap();
        assert_eq!(kept, "kept");
        assert!(!tls_dir.path().join(missing).exists());
    }
}

#[tokio::test]
async fn run_returns_promptly_on_cancel_with_idle_peer() {
    let server = start().await;
    let _idle = TcpStream::connect(server.addr).await.unwrap();
    server.shutdown.cancel();
    timeout(Duration::from_secs(1), server.task)
        .await
        .expect("run did not return")
        .unwrap();
}

#[tokio::test]
async fn cancel_ends_an_accepted_connection() {
    let server = start().await;
    // The handshake shows that the server has accepted the connection.
    let mut idle = connect(server.addr, DEFAULT_VERSIONS).await;
    server.shutdown.cancel();

    let mut rest = Vec::new();
    let closed = timeout(Duration::from_secs(1), idle.read_to_end(&mut rest)).await;
    assert!(closed.is_ok(), "the connection is still open");
    assert!(rest.is_empty());
}

/// Cancels at varying moments, some of them while the database commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_enrollment_leaves_memory_and_database_equal() {
    for round in 0..60 {
        let server = start().await;
        let token = server.directory.token(None).await;
        let mut tls = connect(server.addr, DEFAULT_VERSIONS).await;
        tls.write_all(&request(&token, "web01")).await.unwrap();
        tls.flush().await.unwrap();
        sleep(Duration::from_micros(round * 50)).await;
        server.shutdown.cancel();
        let _ = tls.read_to_end(&mut Vec::new()).await;

        let equal = async {
            while server.names() != server.stored_names().await {
                sleep(Duration::from_millis(5)).await;
            }
        };
        let equal = timeout(Duration::from_secs(2), equal).await;
        assert!(equal.is_ok(), "round {round}: they stay different");
    }
}
