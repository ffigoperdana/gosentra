//! Encryption of agent keys at rest.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::Rng;

use crate::{Store, StoreError};

const NONCE_LEN: usize = 24;

/// What [`Store::check_seal`] seals to recognize the master key later.
const CHECK_VALUE: &[u8] = b"gosentra";
const CHECK_AAD: &str = "gosentra/master-key-check/v1";

/// The master key that seals agent keys in the database.
pub struct KeySeal(XChaCha20Poly1305);

impl KeySeal {
    /// Takes the master key as exactly 64 hex characters.
    pub fn from_hex(text: &str) -> Result<KeySeal, StoreError> {
        let mut key = [0; 32];
        hex::decode_to_slice(text, &mut key).map_err(|_| StoreError::InvalidMasterKey)?;
        Ok(KeySeal(XChaCha20Poly1305::new(&key.into())))
    }

    /// Seals the raw key of agent `name`; it can only be opened for that name.
    pub(crate) fn seal_agent_key(&self, name: &str, raw_key: &str) -> Vec<u8> {
        self.seal(&agent_key_aad(name), raw_key.as_bytes())
    }

    /// `None` if the key was altered, or sealed for another agent or by another
    /// master key.
    pub(crate) fn open_agent_key(&self, name: &str, sealed: &[u8]) -> Option<String> {
        String::from_utf8(self.open(&agent_key_aad(name), sealed)?).ok()
    }

    /// Returns a random nonce followed by the ciphertext.
    fn seal(&self, aad: &str, plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce);
        let payload = Payload {
            msg: plaintext,
            aad: aad.as_bytes(),
        };
        let ciphertext = self
            .0
            .encrypt(&XNonce::from(nonce), payload)
            .expect("the plaintext is far below the cipher's length limit");
        [&nonce[..], &ciphertext].concat()
    }

    fn open(&self, aad: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        let (nonce, ciphertext) = sealed.split_first_chunk::<NONCE_LEN>()?;
        let payload = Payload {
            msg: ciphertext,
            aad: aad.as_bytes(),
        };
        self.0.decrypt(&XNonce::from(*nonce), payload).ok()
    }
}

impl fmt::Debug for KeySeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeySeal(<redacted>)")
    }
}

fn agent_key_aad(name: &str) -> String {
    format!("gosentra/agent-key/v1/{name}")
}

impl Store {
    /// Checks that `seal` is the master key this database was first used with.
    /// Call it before [`Store::enroll`], which seals with whatever key it gets.
    pub async fn check_seal(&self, seal: &KeySeal) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO meta (key, value) VALUES ('master_key_check', ?) ON CONFLICT DO NOTHING",
        )
        .bind(seal.seal(CHECK_AAD, CHECK_VALUE))
        .execute(&self.writer)
        .await?;
        let stored: Vec<u8> =
            sqlx::query_scalar("SELECT value FROM meta WHERE key = 'master_key_check'")
                .fetch_one(&self.writer)
                .await?;
        match seal.open(CHECK_AAD, &stored) {
            Some(value) if value == CHECK_VALUE => Ok(()),
            _ => Err(StoreError::WrongMasterKey),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{seal, store};

    #[test]
    fn master_key_is_exactly_64_hex_characters() {
        assert!(KeySeal::from_hex(&"0aF9".repeat(16)).is_ok());
        for bad in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "a".repeat(66),
            "g".repeat(64),
            "a".repeat(64) + "\n",
        ] {
            assert!(
                matches!(KeySeal::from_hex(&bad), Err(StoreError::InvalidMasterKey)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn debug_output_redacts_the_master_key() {
        assert_eq!(format!("{:?}", seal()), "KeySeal(<redacted>)");
    }

    #[tokio::test]
    async fn wrong_master_key_is_reported() {
        let (_dir, path, store) = store().await;
        store.check_seal(&seal()).await.unwrap();
        store.close().await;

        let reopened = Store::open(&path).await.unwrap();
        let other = KeySeal::from_hex(&"b2".repeat(32)).unwrap();
        assert!(matches!(
            reopened.check_seal(&other).await,
            Err(StoreError::WrongMasterKey)
        ));
        reopened.check_seal(&seal()).await.unwrap();
    }
}
