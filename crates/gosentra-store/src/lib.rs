//! Persistent state in one SQLite file: agents with their sealed keys, and
//! one-time enrollment tokens.

mod agents;
mod db;
mod error;
mod seal;
mod tokens;

pub use agents::{AgentInfo, StoredAgent};
pub use db::Store;
pub use error::StoreError;
pub use seal::KeySeal;
pub use tokens::NewToken;

#[cfg(test)]
mod testutil {
    use std::path::PathBuf;
    use std::time::Duration;

    use tempfile::TempDir;
    use time::OffsetDateTime;
    use time::macros::datetime;

    use crate::{KeySeal, Store};

    pub const NOW: OffsetDateTime = datetime!(2026-12-29 10:00 UTC);
    pub const TTL: Duration = Duration::from_secs(3600);

    /// An empty store. The directory must outlive it.
    pub async fn store() -> (TempDir, PathBuf, Store) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gosentra.db");
        let store = Store::open(&path).await.unwrap();
        (dir, path, store)
    }

    pub fn seal() -> KeySeal {
        KeySeal::from_hex(&"a1".repeat(32)).unwrap()
    }

    /// Creates a token and returns its text.
    pub async fn token(store: &Store, agent_name: Option<&str>) -> String {
        store
            .create_token(agent_name, TTL, NOW)
            .await
            .unwrap()
            .token
    }
}
