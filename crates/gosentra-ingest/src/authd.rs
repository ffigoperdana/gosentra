//! Enrollment (authd) server over TLS.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gosentra_proto::enroll::{
    EnrollError, EnrollRequest, enroll_err, enroll_ok, parse_enroll_request,
};
use gosentra_proto::keys::AgentKey;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::field;

use crate::directory::AgentDirectory;
use crate::fsutil::write_atomic;
use crate::limits::{LogLimits, Slots, refuse_connection};

/// Longest accepted request line, including the newline.
const MAX_REQUEST: usize = 4096;
/// Time allowed for one connection, TLS handshake included.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections served at once; further ones are closed.
const MAX_CONNECTIONS: usize = 64;
/// How many of them may come from one address.
const MAX_PER_ADDRESS: usize = 8;
/// Pause after a failed `accept`, so running out of descriptors cannot spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

pub struct AuthdConfig {
    pub addr: SocketAddr,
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
    agents: Arc<AgentDirectory>,
    logs: LogLimits,
}

impl Authd {
    pub async fn bind(cfg: AuthdConfig, agents: Arc<AgentDirectory>) -> io::Result<Authd> {
        let acceptor = tls_acceptor(&cfg.tls_dir)?;
        let listener = TcpListener::bind(cfg.addr).await?;
        Ok(Authd {
            local_addr: listener.local_addr()?,
            listener,
            service: Arc::new(Service {
                acceptor,
                agents,
                logs: LogLimits::default(),
            }),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves enrollments until `shutdown` is cancelled.
    pub async fn run(self, shutdown: CancellationToken) {
        let slots = Slots::new(MAX_CONNECTIONS, MAX_PER_ADDRESS);
        while let Some(accepted) = shutdown.run_until_cancelled(self.listener.accept()).await {
            match accepted {
                Ok((stream, peer)) => {
                    let Some(slot) = slots.try_take(peer.ip()) else {
                        refuse_connection("authd", peer, &self.service.logs.bad_connection);
                        continue;
                    };
                    let service = self.service.clone();
                    let shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        let _slot = slot;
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

        let request = read_request(line);
        let name = match &request {
            Ok(request) => Some(request.name.clone()),
            Err(_) => None,
        };
        let enrolled = match request {
            Ok(request) => self.enroll(request).await,
            Err(err) => Err(err),
        };
        let response = match enrolled {
            Ok(key) => {
                tracing::info!(%peer, id = %key.id, name = ?key.name, "agent enrolled");
                enroll_ok(&key)
            }
            Err(err) => {
                // `err` may quote the peer's bytes, so only its escaped form is logged.
                let name = name.as_deref().map(field::debug);
                if matches!(err, EnrollError::Internal(_)) {
                    // A fault of the server, which no limit may hide.
                    tracing::error!(%peer, name, error = ?err, "enrollment failed");
                } else if let Some(suppressed) = self.logs.refused_enrollment.allow() {
                    tracing::warn!(%peer, name, error = ?err, suppressed, "enrollment refused");
                }
                enroll_err(&err)
            }
        };
        tls.write_all(response.as_bytes()).await?;
        tls.shutdown().await
    }

    async fn enroll(&self, request: EnrollRequest) -> Result<AgentKey, EnrollError> {
        let agents = self.agents.clone();
        let enrollment = async move {
            // Agents send the enrollment token as their password.
            let token = request.password.as_deref();
            agents.enroll(token, &request.name).await
        };
        // A task of its own, because this one ends with the connection, and an
        // enrollment must not stop halfway.
        tokio::spawn(enrollment)
            .await
            .map_err(|err| EnrollError::Internal(err.to_string()))?
    }
}

/// `line` is `None` when the peer sent no complete line.
fn read_request(line: Option<&[u8]>) -> Result<EnrollRequest, EnrollError> {
    let line = line
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or(EnrollError::InvalidRequest)?;
    parse_enroll_request(line)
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
    let has_cert = cert_path.try_exists()?;
    if has_cert != key_path.try_exists()? {
        // The remaining file may be the operator's own, so it is not replaced.
        let (present, missing) = if has_cert {
            (cert_path, key_path)
        } else {
            (key_path, cert_path)
        };
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "{} is missing; restore it, or delete {} to get a new certificate",
                missing.display(),
                present.display()
            ),
        ));
    }
    if !has_cert {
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
