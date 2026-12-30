//! Getting a key from the enrollment server.

use std::io;
use std::sync::Arc;

use gosentra_proto::keys::AgentKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Accepts any server certificate, like a stock agent does by default.
#[derive(Debug)]
struct AcceptAny(Vec<SignatureScheme>);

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
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

/// How to connect to the enrollment server.
pub fn tls() -> Result<TlsConnector, rustls::Error> {
    #[expect(deprecated)] // As in the server: `ring` has no post-quantum groups.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let schemes = provider.signature_verification_algorithms;
    let accept_any = AcceptAny(schemes.supported_schemes());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(accept_any))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Enrolls `name` at `authd`, which uses up the token.
pub async fn enroll(
    tls: &TlsConnector,
    authd: &str,
    token: &str,
    name: &str,
) -> io::Result<AgentKey> {
    let tcp = TcpStream::connect(authd).await?;
    let server = ServerName::try_from("gosentra").map_err(io::Error::other)?;
    let mut stream = tls.connect(server, tcp).await?;
    let request = format!("OSSEC PASS: {token} OSSEC A:'{name}' V:'v4.14.12'\n");
    stream.write_all(request.as_bytes()).await?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await?;
    read_answer(&answer)
}

/// Reads `OSSEC K:'<id> <name> <ip> <key>'`.
fn read_answer(answer: &str) -> io::Result<AgentKey> {
    match answer.trim_end().strip_prefix("OSSEC K:'") {
        // The error does not quote the line, which holds a key.
        Some(line) => {
            AgentKey::parse_client_keys_line(line.trim_end_matches('\'')).map_err(io::Error::other)
        }
        None => Err(io::Error::other(format!("the server answered {answer:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_is_a_key_or_an_error() {
        let raw_key = "a1".repeat(32);
        let key = read_answer(&format!("OSSEC K:'001 load-001 any {raw_key}'")).unwrap();
        assert_eq!((key.id.as_str(), key.name.as_str()), ("001", "load-001"));
        assert_eq!(key.raw_key, raw_key);

        let refused = "ERROR: Invalid password. Unable to add agent";
        let err = read_answer(refused).unwrap_err().to_string();
        assert!(err.contains(refused), "{err}");
        let err = read_answer(&format!("OSSEC K:'{raw_key}'")).unwrap_err();
        assert!(!err.to_string().contains(&raw_key), "{err}");
        assert!(read_answer("").is_err());
    }
}
