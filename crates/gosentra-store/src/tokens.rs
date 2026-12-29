//! One-time enrollment tokens.

use std::fmt;
use std::time::Duration;

use gosentra_proto::keys::validate_agent_name;
use rand::distr::{Alphanumeric, SampleString};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::db::unix_millis;
use crate::{Store, StoreError};

const TOKEN_LEN: usize = 32;

/// A new enrollment token. Its text is not stored, so it cannot be shown again.
pub struct NewToken {
    pub token: String,
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for NewToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewToken")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Store {
    /// Creates a token that enrolls one agent before `now + ttl`.
    ///
    /// Without `agent_name` it is valid for any name not in use yet. With one it
    /// is valid for that name only, and replaces the agent if it exists.
    pub async fn create_token(
        &self,
        agent_name: Option<&str>,
        ttl: Duration,
        now: OffsetDateTime,
    ) -> Result<NewToken, StoreError> {
        if agent_name.is_some_and(|name| validate_agent_name(name).is_err()) {
            return Err(StoreError::InvalidAgentName);
        }
        let token = Alphanumeric.sample_string(&mut rand::rng(), TOKEN_LEN);
        let expires_at = time::Duration::try_from(ttl)
            .ok()
            .and_then(|ttl| now.checked_add(ttl))
            .ok_or(StoreError::InvalidTokenLifetime)?;
        sqlx::query(
            "INSERT INTO enrollment_tokens (token_hash, agent_name, created_at, expires_at) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(hash_token(&token))
        .bind(agent_name)
        .bind(unix_millis(now))
        .bind(unix_millis(expires_at))
        .execute(&self.writer)
        .await?;
        Ok(NewToken { token, expires_at })
    }
}

/// The form in which a token is stored. A plain hash is enough because the
/// token itself is random.
pub(crate) fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token).to_vec()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::StoreError;
    use crate::testutil::{NOW, TTL, store};

    #[tokio::test]
    async fn new_token_is_random_text_with_an_expiry() {
        let (_dir, _path, store) = store().await;
        let first = store.create_token(None, TTL, NOW).await.unwrap();
        let second = store.create_token(None, TTL, NOW).await.unwrap();

        assert_eq!(first.token.len(), 32);
        assert!(first.token.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_ne!(first.token, second.token);
        assert_eq!(first.expires_at, NOW + TTL);
    }

    #[tokio::test]
    async fn token_for_an_invalid_name_is_refused() {
        let (_dir, _path, store) = store().await;
        assert!(matches!(
            store.create_token(Some("bad name"), TTL, NOW).await,
            Err(StoreError::InvalidAgentName)
        ));
    }

    #[tokio::test]
    async fn token_lifetime_out_of_range_is_refused() {
        let (_dir, _path, store) = store().await;
        let ten_thousand_years = Duration::from_secs(10_000 * 366 * 24 * 3600);
        for ttl in [ten_thousand_years, Duration::MAX] {
            assert!(matches!(
                store.create_token(None, ttl, NOW).await,
                Err(StoreError::InvalidTokenLifetime)
            ));
        }
    }

    #[tokio::test]
    async fn debug_output_redacts_the_token() {
        let (_dir, _path, store) = store().await;
        let new = store.create_token(None, TTL, NOW).await.unwrap();
        let printed = format!("{new:?}");
        assert!(printed.contains("expires_at"));
        assert!(!printed.contains(&new.token));
    }
}
