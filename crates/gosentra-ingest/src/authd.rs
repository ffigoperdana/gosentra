//! Enrollment (authd) server over TLS.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gosentra_proto::enroll::{EnrollError, enroll_err, enroll_ok, parse_enroll_request};
use gosentra_proto::keys::AgentKey;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::keystore::{KeyStore, write_atomic};

/// Longest accepted request line, including the newline.
const MAX_REQUEST: usize = 4096;
/// Time allowed for one connection, TLS handshake included.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);
/// Connections served at once; further ones wait in the listen backlog.
const MAX_CONNECTIONS: usize = 64;
/// Pause after a failed `accept`, so running out of descriptors cannot spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

pub struct AuthdConfig {
    pub addr: SocketAddr,
    pub password: Option<String>,
    /// Holds `authd.crt` and `authd.key`, generated on first use.
    pub tls_dir: PathBuf,
}

/// A bound enrollment server.
pub struct Authd {
    listener: TcpListener,
    local_addr: SocketAddr,
    service: Arc<Service>,
}

/// What every connection needs.
struct Service {
    acceptor: TlsAcceptor,
    password: Option<String>,
    keys: Arc<KeyStore>,
}

impl Authd {
    /// Fails with `InvalidInput` for a password that is empty or has a space.
    pub async fn bind(cfg: AuthdConfig, keys: Arc<KeyStore>) -> io::Result<Authd> {
        // An empty password protects nothing, and the request parser ends a
        // password at the first space.
        if let Some(password) = &cfg.password
            && (password.is_empty() || password.contains(' '))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "enrollment password must be non-empty and without spaces",
            ));
        }
        let acceptor = tls_acceptor(&cfg.tls_dir)?;
        let listener = TcpListener::bind(cfg.addr).await?;
        Ok(Authd {
            local_addr: listener.local_addr()?,
            listener,
            service: Arc::new(Service {
                acceptor,
                password: cfg.password,
                keys,
            }),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves enrollments until `shutdown` is cancelled.
    pub async fn run(self, shutdown: CancellationToken) {
        let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let next = async {
                let permit = limit.clone().acquire_owned().await;
                (permit, self.listener.accept().await)
            };
            let Some((permit, accepted)) = shutdown.run_until_cancelled(next).await else {
                break;
            };
            match accepted {
                Ok((stream, peer)) => {
                    let service = self.service.clone();
                    let shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let exchange = timeout(EXCHANGE_TIMEOUT, service.serve(stream, peer));
                        match shutdown.run_until_cancelled(exchange).await {
                            Some(Ok(Err(err))) => {
                                tracing::debug!(%peer, error = ?err, "enrollment connection failed");
                            }
                            Some(Err(_)) => {
                                tracing::debug!(%peer, "enrollment connection timed out");
                            }
                            Some(Ok(Ok(()))) | None => {}
                        }
                    });
                }
                Err(err) => {
                    tracing::warn!(error = ?err, "enrollment accept failed");
                    shutdown.run_until_cancelled(sleep(ACCEPT_RETRY)).await;
                }
            }
        }
    }
}

impl Service {
    /// Handles one request and closes the connection.
    async fn serve(&self, stream: TcpStream, peer: SocketAddr) -> io::Result<()> {
        let mut tls = self.acceptor.accept(stream).await?;
        let mut buf = [0; MAX_REQUEST];
        let line = read_line(&mut tls, &mut buf).await?;

        let response = match self.enroll(line).await {
            Ok(key) => {
                tracing::info!(%peer, id = %key.id, name = ?key.name, "agent enrolled");
                enroll_ok(&key)
            }
            Err(err) => {
                // `err` may quote the peer's bytes, so only its escaped form is logged.
                tracing::warn!(%peer, error = ?err, "enrollment refused");
                enroll_err(&err)
            }
        };
        tls.write_all(response.as_bytes()).await?;
        tls.shutdown().await
    }

    /// `line` is `None` when the peer sent no complete line.
    async fn enroll(&self, line: Option<&[u8]>) -> Result<AgentKey, EnrollError> {
        let line = line
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or(EnrollError::InvalidRequest)?;
        let request = parse_enroll_request(line)?;
        if let Some(expected) = &self.password {
            let matches = request
                .password
                .is_some_and(|given| bool::from(given.as_bytes().ct_eq(expected.as_bytes())));
            if !matches {
                return Err(EnrollError::InvalidPassword);
            }
        }
        // Persisting syncs to disk, which must not block a runtime worker.
        let keys = self.keys.clone();
        tokio::task::spawn_blocking(move || keys.enroll(&request.name))
            .await
            .map_err(|err| EnrollError::Internal(err.to_string()))?
    }
}

/// Reads up to and including the first newline. Returns `None` if the peer
/// closes or fills `buf` without sending one.
async fn read_line<'a>(
    stream: &mut (impl AsyncRead + Unpin),
    buf: &'a mut [u8],
) -> io::Result<Option<&'a [u8]>> {
    let mut len = 0;
    while len < buf.len() {
        let read = stream.read(&mut buf[len..]).await?;
        if read == 0 {
            break;
        }
        if let Some(pos) = buf[len..len + read].iter().position(|&b| b == b'\n') {
            return Ok(Some(&buf[..=len + pos]));
        }
        len += read;
    }
    Ok(None)
}

/// Builds the TLS acceptor, generating a self-signed certificate on first use.
fn tls_acceptor(dir: &Path) -> io::Result<TlsAcceptor> {
    let cert_path = dir.join("authd.crt");
    let key_path = dir.join("authd.key");
    // The key is written first: a certificate without one was put there by
    // someone else and must not be overwritten.
    if !cert_path.try_exists()? {
        fs::create_dir_all(dir)?;
        let generated = rcgen::generate_simple_self_signed(vec!["gosentra".to_owned()])
            .map_err(io::Error::other)?;
        write_atomic(&key_path, generated.signing_key.serialize_pem().as_bytes())?;
        write_atomic(&cert_path, generated.cert.pem().as_bytes())?;
    }

    let certs = CertificateDer::pem_slice_iter(&fs::read(&cert_path)?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid_data)?;
    let key = PrivateKeyDer::from_pem_slice(&fs::read(&key_path)?).map_err(invalid_data)?;
    // Deprecated for lacking post-quantum key exchange; `ring` is required to
    // keep static musl builds free of aws-lc-rs.
    #[expect(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(invalid_data)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(invalid_data)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn invalid_data(err: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}
