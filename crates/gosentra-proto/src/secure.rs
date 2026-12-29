//! Encrypted agent messages: `["!"<id>"!"]"#AES:"<ciphertext>`.
//!
//! The plaintext is `"!" x (1..=8) || zlib(md5hex(R) || R)`, where
//! `R = <rand:05><global:010>":"<local:04>":"<payload>`.

use std::io::{Read, Write};

use aes::Aes256;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use md5::{Digest, Md5};

use crate::ProtoError;
use crate::keys::DerivedKey;

/// Largest message on the wire, and largest inflated plaintext.
pub const MAX_MSG: usize = 65536;
/// Largest payload accepted for encoding.
pub const MAX_PAYLOAD: usize = 65408;

const AES_PREFIX: &[u8] = b"#AES:";
const IV: [u8; 16] = *b"FEDCBA0987654321";
/// Length of the hex MD5 in front of `R`.
const CHECKSUM_LEN: usize = 32;
/// The local counter never exceeds this before the global counter advances.
pub const LOCAL_MAX: u16 = 9997;

/// Sequence counters of outgoing messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    pub global: u32,
    pub local: u16,
}

impl Counters {
    /// Advances the counters and returns the `(global, local)` pair to send.
    // Not an iterator: the sequence never ends.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> (u32, u16) {
        if self.local >= LOCAL_MAX {
            self.local = 0;
            self.global = self.global.wrapping_add(1);
        }
        self.local += 1;
        (self.global, self.local)
    }
}

/// A decrypted and verified message.
#[derive(Debug)]
pub struct Decoded {
    pub rand: u16,
    pub global: u32,
    pub local: u16,
    pub payload: Vec<u8>,
}

/// Splits the optional `!<id>!` prefix off an incoming message.
pub fn split_agent_id(msg: &[u8]) -> Result<(Option<&str>, &[u8]), ProtoError> {
    let Some(rest) = msg.strip_prefix(b"!") else {
        return Ok((None, msg));
    };
    let invalid = ProtoError::Malformed("invalid agent id prefix");
    // An id has at most 8 digits, so the closing "!" is within 9 bytes.
    let Some(end) = rest.iter().take(9).position(|&b| b == b'!') else {
        return Err(invalid);
    };
    let Some((id, [b'!', body @ ..])) = rest.split_at_checked(end) else {
        return Err(invalid);
    };
    if id.is_empty() || !id.iter().all(u8::is_ascii_digit) {
        return Err(invalid);
    }
    match std::str::from_utf8(id) {
        Ok(id) => Ok((Some(id), body)),
        Err(_) => Err(invalid),
    }
}

/// Decrypts, inflates and verifies a `#AES:` message body.
pub fn decode(body: &[u8], key: &DerivedKey) -> Result<Decoded, ProtoError> {
    let ciphertext = body
        .strip_prefix(AES_PREFIX)
        .ok_or(ProtoError::UnsupportedEncryption)?;
    let plaintext = cbc::Decryptor::<Aes256>::new(key.aes_key().into(), &IV.into())
        .decrypt_padded_vec::<Pkcs7>(ciphertext)
        .map_err(|_| ProtoError::Decrypt)?;

    let start = plaintext
        .iter()
        .position(|&b| b != b'!')
        .ok_or(ProtoError::Inflate)?;
    let inflated = inflate(plaintext.get(start..).unwrap_or_default())?;

    let (checksum, record) = inflated
        .split_at_checked(CHECKSUM_LEN)
        .ok_or(ProtoError::Malformed("message too short"))?;
    if checksum != md5_hex(record).as_bytes() {
        return Err(ProtoError::ChecksumMismatch);
    }
    parse_record(record)
}

/// Builds a `#AES:` message carrying `payload`.
pub fn encode(
    payload: &[u8],
    key: &DerivedKey,
    counter: (u32, u16),
    rand: u16,
) -> Result<Vec<u8>, ProtoError> {
    if payload.len() > MAX_PAYLOAD {
        return Err(ProtoError::TooLarge);
    }
    let (global, local) = counter;
    // The header gives the local counter 4 digits.
    if local > 9999 {
        return Err(ProtoError::Malformed("local counter above 9999"));
    }
    let mut record = format!("{rand:05}{global:010}:{local:04}:").into_bytes();
    record.extend_from_slice(payload);

    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
    zlib.write_all(md5_hex(&record).as_bytes())
        .and_then(|()| zlib.write_all(&record))
        .expect("writing to a Vec cannot fail");
    let compressed = zlib.finish().expect("writing to a Vec cannot fail");

    Ok(seal(&compressed, key))
}

/// Number of `!` bytes put in front of the compressed data: 1 to 8.
pub(crate) fn pad_len(compressed_len: usize) -> usize {
    8 - (compressed_len % 8)
}

/// Pads, encrypts and prefixes already compressed data.
pub(crate) fn seal(compressed: &[u8], key: &DerivedKey) -> Vec<u8> {
    let mut plaintext = vec![b'!'; pad_len(compressed.len())];
    plaintext.extend_from_slice(compressed);

    let mut message = AES_PREFIX.to_vec();
    message.extend(
        cbc::Encryptor::<Aes256>::new(key.aes_key().into(), &IV.into())
            .encrypt_padded_vec::<Pkcs7>(&plaintext),
    );
    message
}

/// Inflates at most [`MAX_MSG`] bytes, stopping as soon as the data exceeds it.
fn inflate(compressed: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::new();
    ZlibDecoder::new(compressed)
        .take(MAX_MSG as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| ProtoError::Inflate)?;
    if out.len() > MAX_MSG {
        return Err(ProtoError::TooLarge);
    }
    Ok(out)
}

/// Parses the fixed-width `R` record.
fn parse_record(record: &[u8]) -> Result<Decoded, ProtoError> {
    let invalid = ProtoError::Malformed("invalid message header");
    let Some((rand, rest)) = record.split_first_chunk::<5>() else {
        return Err(invalid);
    };
    let Some((global, [b':', rest @ ..])) = rest.split_first_chunk::<10>() else {
        return Err(invalid);
    };
    let Some((local, [b':', payload @ ..])) = rest.split_first_chunk::<4>() else {
        return Err(invalid);
    };
    Ok(Decoded {
        rand: parse_digits(rand)?,
        global: parse_digits(global)?,
        local: parse_digits(local)?,
        payload: payload.to_vec(),
    })
}

/// Parses an unsigned decimal field; signs and spaces are rejected.
fn parse_digits<T: std::str::FromStr>(field: &[u8]) -> Result<T, ProtoError> {
    std::str::from_utf8(field)
        .ok()
        .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .ok_or(ProtoError::Malformed("invalid number in message header"))
}

fn md5_hex(data: &[u8]) -> String {
    hex::encode(Md5::digest(data))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    use super::*;
    use crate::keys::AgentKey;

    const FRAME_HEX: &str = "2130303121234145533aa5f19cf58686a36863bb625aa4107237f257e356ca1d736963fa2951aa3332b15588\
ea4f1bc97fb4d0fafd94c244c132836b716e3b158a6cf4e8d0c32b8c7954160c093d1a6314fe9c48a3a4fb703cd4037e\
3c4b4913b9608caebf3701adcea99ddde418082c11d8aeb0fc642530690c";

    fn key() -> DerivedKey {
        AgentKey::parse_client_keys_line(
            "001 web01 any 6dc6a55a3a1ea0cf02f4d44c2bbe2b0e1c5b2b6ad7b4d3a3a8f3f6b4b6a1c9d2",
        )
        .unwrap()
        .derived()
    }

    #[test]
    fn decodes_spec_vector() {
        let msg = hex::decode(FRAME_HEX).unwrap();
        assert_eq!(msg.len(), 122);
        let (id, body) = split_agent_id(&msg).unwrap();
        assert_eq!(id, Some("001"));
        let d = decode(body, &key()).unwrap();
        assert_eq!((d.rand, d.global, d.local), (12345, 1, 1));
        assert_eq!(d.payload, br#"#!-agent startup {"version":"v4.14.12"}"#);
    }

    #[test]
    fn message_without_id_prefix_has_none() {
        assert_eq!(split_agent_id(b"#AES:xx").unwrap(), (None, &b"#AES:xx"[..]));
        assert!(split_agent_id(b"!001#AES:").is_err());
    }

    #[test]
    fn encode_shape_and_round_trip() {
        let m = encode(b"#!-agent ack ", &key(), (7, 42), 999).unwrap();
        assert!(m.starts_with(b"#AES:") && (m.len() - 5) % 16 == 0);
        let d = decode(&m, &key()).unwrap();
        assert_eq!(
            (d.rand, d.global, d.local, d.payload.as_slice()),
            (999, 7, 42, &b"#!-agent ack "[..])
        );
    }

    #[test]
    fn padding_rule() {
        assert_eq!((pad_len(103), pad_len(97), pad_len(96)), (1, 7, 8));
    }

    #[test]
    fn counters_roll_over() {
        let mut c = Counters {
            global: 0,
            local: 9996,
        };
        assert_eq!(c.next(), (0, 9997));
        assert_eq!(c.next(), (1, 1));
    }

    #[test]
    fn rejects_tampering_and_wrong_key() {
        let mut m = encode(b"hello", &key(), (1, 1), 1).unwrap();
        let last = m.len() - 1;
        m[last] ^= 0x01;
        assert!(decode(&m, &key()).is_err());
        let other = AgentKey::parse_client_keys_line(
            "002 web02 any 0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap()
        .derived();
        assert!(decode(&encode(b"hello", &key(), (1, 1), 1).unwrap(), &other).is_err());
    }

    #[test]
    fn rejects_unsupported_encryption() {
        assert!(matches!(
            decode(b":blowfish", &key()),
            Err(ProtoError::UnsupportedEncryption)
        ));
    }

    #[test]
    fn preserves_non_utf8_payload() {
        let p = [0x66, 0xff, 0x00, 0x6f];
        assert_eq!(
            decode(&encode(&p, &key(), (1, 2), 3).unwrap(), &key())
                .unwrap()
                .payload,
            p
        );
    }

    // 1 MiB of zeroes compresses to about 1 KB.
    #[test]
    fn rejects_zlib_bomb() {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut e, &vec![0u8; 1 << 20]).unwrap();
        assert!(matches!(
            decode(&seal(&e.finish().unwrap(), &key()), &key()),
            Err(ProtoError::TooLarge)
        ));
    }

    #[test]
    fn rejects_oversized_payload_on_encode() {
        assert!(matches!(
            encode(&vec![b'a'; MAX_PAYLOAD + 1], &key(), (1, 1), 1),
            Err(ProtoError::TooLarge)
        ));
    }

    #[test]
    fn encode_rejects_local_above_9999() {
        assert!(encode(b"a", &key(), (1, 9999), 1).is_ok());
        assert!(matches!(
            encode(b"a", &key(), (1, 10_000), 1),
            Err(ProtoError::Malformed(_))
        ));
    }

    #[test]
    fn largest_incompressible_payload_fits_max_msg() {
        let mut payload = vec![0; MAX_PAYLOAD];
        StdRng::seed_from_u64(1).fill_bytes(&mut payload);
        let message = encode(&payload, &key(), (u32::MAX, 9999), u16::MAX).unwrap();
        // The longest id prefix has 8 digits.
        assert!("!12345678!".len() + message.len() <= MAX_MSG);
        assert_eq!(decode(&message, &key()).unwrap().payload, payload);
    }

    /// Seals `checksum || record` the way `encode` does, without its checks.
    fn sealed(checksum: &str, record: &[u8]) -> Vec<u8> {
        let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib.write_all(checksum.as_bytes()).unwrap();
        zlib.write_all(record).unwrap();
        seal(&zlib.finish().unwrap(), &key())
    }

    #[test]
    fn checksum_mismatch_is_reported() {
        let record = b"000010000000001:0001:hello";
        assert!(decode(&sealed(&md5_hex(record), record), &key()).is_ok());
        assert!(matches!(
            decode(&sealed(&md5_hex(b"other"), record), &key()),
            Err(ProtoError::ChecksumMismatch)
        ));
    }

    #[test]
    fn malformed_header_is_reported() {
        for record in [
            &b""[..],
            b"00001",
            b"000010000000001-0001:hello",
            b"000010000000001:0001",
            b"00001000000000x:0001:hello",
            b"+00010000000001:0001:hello",
        ] {
            assert!(
                matches!(
                    decode(&sealed(&md5_hex(record), record), &key()),
                    Err(ProtoError::Malformed(_))
                ),
                "{record:?}"
            );
        }
    }

    proptest! {
        #[test]
        fn round_trips(
            p in proptest::collection::vec(any::<u8>(), 0..2000),
            g in any::<u32>(),
            l in 0u16..=9999,
            r in any::<u16>(),
        ) {
            let d = decode(&encode(&p, &key(), (g, l), r).unwrap(), &key()).unwrap();
            prop_assert_eq!((d.payload, d.global, d.local, d.rand), (p, g, l, r));
        }
    }
}
