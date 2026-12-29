//! Agent keys as stored in `client.keys`, and the key derived from them.

use std::fmt;

use md5::{Digest, Md5};

use crate::ProtoError;

/// Length of the derived key: 32 hex characters plus 15 more.
const DERIVED_LEN: usize = 47;

/// One enrolled agent, as stored in a `client.keys` line.
#[derive(Clone, PartialEq, Eq)]
pub struct AgentKey {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub raw_key: String,
}

impl AgentKey {
    /// Parses an `id name ip key` line.
    pub fn parse_client_keys_line(line: &str) -> Result<AgentKey, ProtoError> {
        let mut fields = line.split_ascii_whitespace();
        let (Some(id), Some(name), Some(ip), Some(raw_key), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(ProtoError::Malformed("client.keys line needs 4 fields"));
        };
        if id.len() > 8 || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ProtoError::Malformed("invalid agent id"));
        }
        validate_agent_name(name)?;
        Ok(AgentKey {
            id: id.to_owned(),
            name: name.to_owned(),
            ip: ip.to_owned(),
            raw_key: raw_key.to_owned(),
        })
    }

    /// Formats the `client.keys` line, without a trailing newline.
    pub fn to_client_keys_line(&self) -> String {
        format!("{} {} {} {}", self.id, self.name, self.ip, self.raw_key)
    }

    /// Derives the key used to encrypt messages with this agent.
    pub fn derived(&self) -> DerivedKey {
        let name_and_id = md5_hex(&self.name) + &md5_hex(&self.id);
        let joined = md5_hex(&self.raw_key) + &md5_hex(&name_and_id)[..15];
        let mut bytes = [0; DERIVED_LEN];
        bytes.copy_from_slice(joined.as_bytes());
        DerivedKey(bytes)
    }
}

impl fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("ip", &self.ip)
            .field("raw_key", &"<redacted>")
            .finish()
    }
}

/// The 47 ASCII characters derived from an [`AgentKey`].
pub struct DerivedKey([u8; DERIVED_LEN]);

impl DerivedKey {
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("derived key is ASCII hex")
    }

    /// The AES-256 key: the first 32 ASCII bytes.
    pub fn aes_key(&self) -> &[u8; 32] {
        self.0.first_chunk().expect("derived key is longer than 32")
    }
}

impl fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedKey(<redacted>)")
    }
}

/// Accepts 2 to 128 characters of `[A-Za-z0-9._-]` not starting with `.`.
pub fn validate_agent_name(name: &str) -> Result<(), ProtoError> {
    let valid = (2..=128).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(ProtoError::Malformed("invalid agent name"))
    }
}

/// Generates a new raw agent key: 64 lowercase hex characters.
pub fn generate_raw_key(rng: &mut impl rand::CryptoRng) -> String {
    let mut bytes = [0; 32];
    rng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn md5_hex(data: &str) -> String {
    hex::encode(Md5::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str =
        "001 web01 any 6dc6a55a3a1ea0cf02f4d44c2bbe2b0e1c5b2b6ad7b4d3a3a8f3f6b4b6a1c9d2";

    #[test]
    fn derives_key_from_client_keys_entry() {
        let k = AgentKey::parse_client_keys_line(LINE).unwrap();
        assert_eq!(
            k.derived().as_str(),
            "e5a65c0c12243495e57db58c87e43c0355ca7fce424e2b9"
        );
        assert_eq!(k.derived().aes_key(), b"e5a65c0c12243495e57db58c87e43c03");
    }

    #[test]
    fn client_keys_line_round_trips() {
        assert_eq!(
            AgentKey::parse_client_keys_line(LINE)
                .unwrap()
                .to_client_keys_line(),
            LINE
        );
        assert!(AgentKey::parse_client_keys_line("001 web01 any").is_err());
    }

    #[test]
    fn rejects_invalid_client_keys_fields() {
        for bad in [
            "001 web01 any key extra",
            "abc web01 any key",
            "123456789 web01 any key",
            "001 .web any key",
        ] {
            assert!(AgentKey::parse_client_keys_line(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn validates_agent_names() {
        for ok in ["web01", "db-01.example.internal", "A_b"] {
            assert!(validate_agent_name(ok).is_ok());
        }
        let long = "x".repeat(129);
        for bad in ["a", ".hidden", "has space", "semi;colon", long.as_str()] {
            assert!(validate_agent_name(bad).is_err());
        }
    }

    #[test]
    fn generated_key_is_64_lower_hex() {
        let k = generate_raw_key(&mut rand::rng());
        assert!(k.len() == 64 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }

    #[test]
    fn debug_output_redacts_key_material() {
        let k = AgentKey::parse_client_keys_line(LINE).unwrap();
        let printed = format!("{k:?} {:?}", k.derived());
        assert!(printed.contains("web01"));
        assert!(!printed.contains(&k.raw_key));
        assert!(!printed.contains(k.derived().as_str()));
        assert!(!printed.contains("e5a65c0c"));
    }
}
