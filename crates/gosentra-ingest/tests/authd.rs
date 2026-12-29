use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use gosentra_ingest::{Authd, AuthdConfig, KeyStore};
use regex::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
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
    keys: Arc<KeyStore>,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
    _dir: TempDir,
}

fn config(password: Option<&str>, tls_dir: &Path) -> AuthdConfig {
    AuthdConfig {
        addr: "127.0.0.1:0".parse().unwrap(),
        password: password.map(str::to_owned),
        tls_dir: tls_dir.to_path_buf(),
    }
}

async fn start(password: Option<&str>) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(KeyStore::open(dir.path().join("client.keys")).unwrap());
    let authd = Authd::bind(config(password, &dir.path().join("tls")), keys.clone())
        .await
        .unwrap();
    let addr = authd.local_addr();
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(authd.run(shutdown.clone()));
    Server {
        addr,
        keys,
        shutdown,
        task,
        _dir: dir,
    }
}

/// Writes `request` and returns everything the server sends until EOF.
async fn ask(addr: SocketAddr, request: &[u8]) -> String {
    #[expect(deprecated)] // As in the server: `ring` has no post-quantum groups.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    // The server may close before an oversized request is fully sent.
    let _ = tls.write_all(request).await;
    let _ = tls.flush().await;
    let mut response = Vec::new();
    let _ = timeout(Duration::from_secs(10), tls.read_to_end(&mut response))
        .await
        .expect("server did not close the connection");
    String::from_utf8(response).unwrap()
}

#[tokio::test]
async fn enrolls_and_persists() {
    let server = start(Some("test-pass")).await;
    let response = ask(
        server.addr,
        b"OSSEC PASS: test-pass OSSEC A:'web01' V:'v4.14.12'\n",
    )
    .await;

    let expected = Regex::new(r"^OSSEC K:'001 web01 any [0-9a-f]{64}'$").unwrap();
    assert!(expected.is_match(&response), "unexpected response");
    assert!(server.keys.get("001").is_some());
}

#[tokio::test]
async fn rejects_wrong_password() {
    let server = start(Some("test-pass")).await;
    let response = ask(server.addr, b"OSSEC PASS: nope OSSEC A:'web01'\n").await;
    assert_eq!(response, BAD_PASSWORD);
    assert!(server.keys.list().is_empty());
}

#[tokio::test]
async fn rejects_missing_password_when_required() {
    let server = start(Some("test-pass")).await;
    let response = ask(server.addr, b"OSSEC A:'web01'\n").await;
    assert_eq!(response, BAD_PASSWORD);
    assert!(server.keys.list().is_empty());
}

#[tokio::test]
async fn bind_rejects_unusable_password() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(KeyStore::open(dir.path().join("client.keys")).unwrap());

    // Empty would admit anyone; with a space it could never match.
    for password in ["", "two words"] {
        let cfg = config(Some(password), &dir.path().join("tls"));
        let err = Authd::bind(cfg, keys.clone())
            .await
            .err()
            .unwrap_or_else(|| panic!("bind accepted {password:?}"));
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn allows_no_password_when_not_configured() {
    let server = start(None).await;
    let response = ask(server.addr, b"OSSEC A:'web01'\n").await;
    assert!(response.starts_with("OSSEC K:'"));
}

#[tokio::test]
async fn rejects_invalid_name() {
    let server = start(None).await;
    let response = ask(server.addr, b"OSSEC A:'bad name'\n").await;
    assert_eq!(
        response,
        "ERROR: Invalid agent name: bad name. Unable to add agent"
    );
    assert!(server.keys.list().is_empty());
}

#[tokio::test]
async fn closes_on_oversized_request() {
    let server = start(None).await;
    let response = ask(server.addr, &[b'A'; 8192]).await;
    assert!(response.is_empty() || response.starts_with("ERROR:"));
    assert!(server.keys.list().is_empty());
}

#[tokio::test]
async fn reuses_tls_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(KeyStore::open(dir.path().join("client.keys")).unwrap());
    let tls_dir = dir.path().join("tls");

    let first = Authd::bind(config(None, &tls_dir), keys.clone())
        .await
        .unwrap();
    let cert = std::fs::read(tls_dir.join("authd.crt")).unwrap();
    drop(first);
    Authd::bind(config(None, &tls_dir), keys).await.unwrap();

    assert_eq!(std::fs::read(tls_dir.join("authd.crt")).unwrap(), cert);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(tls_dir.join("authd.key")).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }
}

#[tokio::test]
async fn run_returns_promptly_on_cancel_with_idle_peer() {
    let server = start(None).await;
    let _idle = TcpStream::connect(server.addr).await.unwrap();
    server.shutdown.cancel();
    timeout(Duration::from_secs(1), server.task)
        .await
        .expect("run did not return")
        .unwrap();
}
