//! Enrolled agents.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use gosentra_proto::enroll::EnrollError;
use gosentra_proto::keys::{AgentKey, generate_raw_key, validate_agent_name};
use sqlx::Row as _;
use time::OffsetDateTime;

use crate::db::{from_unix_millis, unix_millis};
use crate::tokens::hash_token;
use crate::{KeySeal, Store, StoreError};

/// An enrolled agent as loaded at startup.
#[derive(Debug)]
pub struct StoredAgent {
    pub key: AgentKey,
    /// The highest message counter saved for this agent.
    pub rx_seq: u64,
}

/// A connected agent. What it has not reported yet on this connection is
/// `None`.
#[derive(Debug, Clone)]
pub struct LiveAgent {
    pub id: Arc<str>,
    pub connected_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
    pub peer_ip: IpAddr,
    pub version: Option<String>,
    pub uname: Option<String>,
    pub agent_ip: Option<String>,
    pub merged_sum: Option<String>,
}

/// What an operator sees of an agent. All after `last_seen_at` is as it was
/// last known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRow {
    pub id: String,
    pub name: String,
    /// `never_connected`, `active` or `disconnected`.
    pub status: String,
    pub last_seen_at: Option<OffsetDateTime>,
    pub version: Option<String>,
    pub uname: Option<String>,
    pub agent_ip: Option<String>,
    pub peer_ip: Option<String>,
}

impl Store {
    /// Uses up `token` to issue a new key for `name`.
    pub async fn enroll(
        &self,
        seal: &KeySeal,
        token: Option<&str>,
        name: &str,
        now: OffsetDateTime,
    ) -> Result<AgentKey, EnrollError> {
        if validate_agent_name(name).is_err() {
            return Err(EnrollError::InvalidName(name.to_owned()));
        }
        let token = token.ok_or(EnrollError::InvalidPassword)?;
        let now = unix_millis(now);
        let internal =
            |err: sqlx::Error| EnrollError::Internal(format!("enrolling {name:?}: {err}"));

        // Takes the write lock before reading, so no other enrollment can use the
        // same token or name in between. An early return rolls back.
        let mut tx = self
            .writer
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(internal)?;
        let valid_token: Option<(i64, Option<String>)> = sqlx::query_as(
            "SELECT id, agent_name FROM enrollment_tokens \
             WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
        )
        .bind(hash_token(token))
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?;
        let Some((token_id, token_name)) = valid_token else {
            return Err(EnrollError::InvalidPassword);
        };

        match token_name {
            Some(token_name) if token_name != name => return Err(EnrollError::InvalidPassword),
            Some(_) => {
                sqlx::query("DELETE FROM agents WHERE name = ?")
                    .bind(name)
                    .execute(&mut *tx)
                    .await
                    .map_err(internal)?;
            }
            None => {
                let taken: bool =
                    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE name = ?)")
                        .bind(name)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(internal)?;
                if taken {
                    return Err(EnrollError::DuplicateName(name.to_owned()));
                }
            }
        }

        let raw_key = generate_raw_key(&mut rand::rng());
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO agents (name, sealed_key, enrolled_at) VALUES (?, ?, ?) RETURNING id",
        )
        .bind(name)
        .bind(seal.seal_agent_key(name, &raw_key))
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        sqlx::query("UPDATE enrollment_tokens SET used_at = ?, used_by = ? WHERE id = ?")
            .bind(now)
            .bind(name)
            .bind(token_id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(agent_key(id, name.to_owned(), raw_key))
    }

    /// Loads all agents, ordered by id.
    pub async fn load_agents(&self, seal: &KeySeal) -> Result<Vec<StoredAgent>, StoreError> {
        let rows: Vec<(i64, String, Vec<u8>, i64)> =
            sqlx::query_as("SELECT id, name, sealed_key, rx_seq FROM agents ORDER BY id")
                .fetch_all(&self.reader)
                .await?;
        rows.into_iter()
            .map(|(id, name, sealed_key, rx_seq)| {
                let corrupt = |problem| {
                    StoreError::Corrupt(format!("agent {} {name:?}: {problem}", agent_id(id)))
                };
                let raw_key = seal
                    .open_agent_key(&name, &sealed_key)
                    .ok_or_else(|| corrupt("its key cannot be opened"))?;
                let rx_seq =
                    u64::try_from(rx_seq).map_err(|_| corrupt("its counter is negative"))?;
                Ok(StoredAgent {
                    key: agent_key(id, name, raw_key),
                    rx_seq,
                })
            })
            .collect()
    }

    /// Lists all agents without their keys, ordered by id.
    pub async fn list_agents(&self) -> Result<Vec<AgentRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, status, last_seen_at, version, uname, agent_ip, peer_ip \
             FROM agents ORDER BY id",
        )
        .fetch_all(&self.reader)
        .await?;
        rows.into_iter()
            .map(|row| {
                let id = agent_id(row.try_get("id")?);
                let name: String = row.try_get("name")?;
                let last_seen_at: Option<i64> = row.try_get("last_seen_at")?;
                let last_seen_at = last_seen_at
                    .map(|millis| {
                        from_unix_millis(millis).ok_or_else(|| {
                            StoreError::Corrupt(format!("agent {id} {name:?}: invalid time"))
                        })
                    })
                    .transpose()?;
                Ok(AgentRow {
                    id,
                    name,
                    status: row.try_get("status")?,
                    last_seen_at,
                    version: row.try_get("version")?,
                    uname: row.try_get("uname")?,
                    agent_ip: row.try_get("agent_ip")?,
                    peer_ip: row.try_get("peer_ip")?,
                })
            })
            .collect()
    }

    /// Saves which agents are connected: `live` become `active`, and all others
    /// that were active become `disconnected`, as of `now`. Agents that no
    /// longer exist are skipped.
    pub async fn record_status(
        &self,
        live: &[LiveAgent],
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let live = live
            .iter()
            .map(|agent| Ok((row_id(&agent.id)?, agent)))
            .collect::<Result<HashMap<_, _>, StoreError>>()?;
        let mut tx = self.writer.begin_with("BEGIN IMMEDIATE").await?;
        let active: Vec<i64> = sqlx::query_scalar("SELECT id FROM agents WHERE status = 'active'")
            .fetch_all(&mut *tx)
            .await?;
        for id in active.iter().filter(|id| !live.contains_key(id)) {
            sqlx::query(
                "UPDATE agents SET status = 'disconnected', disconnected_at = ? WHERE id = ?",
            )
            .bind(unix_millis(now))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
        for (id, agent) in &live {
            sqlx::query(
                "UPDATE agents SET status = 'active', disconnected_at = NULL, connected_at = ?1, \
                 last_seen_at = MAX(COALESCE(last_seen_at, ?2), ?2), peer_ip = ?3, \
                 version = COALESCE(?4, version), uname = COALESCE(?5, uname), \
                 agent_ip = COALESCE(?6, agent_ip), merged_sum = COALESCE(?7, merged_sum) \
                 WHERE id = ?8",
            )
            .bind(unix_millis(agent.connected_at))
            .bind(unix_millis(agent.last_seen_at))
            .bind(agent.peer_ip.to_canonical().to_string())
            .bind(&agent.version)
            .bind(&agent.uname)
            .bind(&agent.agent_ip)
            .bind(&agent.merged_sum)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Reserves a global counter for messages to the agent: higher than any
    /// before, and at least the current unix time. The time keeps it rising even
    /// if the database is restored from an old backup.
    pub async fn reserve_tx_global(
        &self,
        agent_id: &str,
        now: OffsetDateTime,
    ) -> Result<u32, StoreError> {
        // A time outside of what the counter can hold must not use it up.
        let now = u32::try_from(now.unix_timestamp()).unwrap_or(0);
        // Without a transaction, sqlx would return the row but not the error if
        // committing it fails.
        let mut tx = self.writer.begin_with("BEGIN IMMEDIATE").await?;
        let reserved: Option<i64> = sqlx::query_scalar(
            "UPDATE agents SET tx_global = MAX(tx_global + 1, ?) WHERE id = ? RETURNING tx_global",
        )
        .bind(now)
        .bind(row_id(agent_id)?)
        .fetch_optional(&mut *tx)
        .await?;
        let reserved = reserved.ok_or(StoreError::UnknownAgent)?;
        let reserved = u32::try_from(reserved).map_err(|_| {
            StoreError::Corrupt(format!("agent {agent_id}: its outgoing counter ran out"))
        })?;
        tx.commit().await?;
        Ok(reserved)
    }

    /// Saves the highest counter received per agent id, as given: after a reset
    /// it is lower than before. Agents that no longer exist are skipped.
    pub async fn save_rx(&self, counters: &[(Arc<str>, u64)]) -> Result<(), StoreError> {
        let mut tx = self.writer.begin_with("BEGIN IMMEDIATE").await?;
        for (agent_id, rx_seq) in counters {
            sqlx::query("UPDATE agents SET rx_seq = ? WHERE id = ?")
                // Fits: on the wire a counter has 14 digits.
                .bind(*rx_seq as i64)
                .bind(row_id(agent_id)?)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Lets the agent restart its message counter once, however low. Returns
    /// `false` if no agent has this name.
    pub async fn request_counter_reset(&self, name: &str) -> Result<bool, StoreError> {
        let updated = sqlx::query("UPDATE agents SET rx_reset = 1 WHERE name = ?")
            .bind(name)
            .execute(&self.writer)
            .await?;
        Ok(updated.rows_affected() > 0)
    }

    /// Uses up a requested counter reset. Returns `false` if there is none.
    pub async fn take_counter_reset(&self, agent_id: &str) -> Result<bool, StoreError> {
        let id = row_id(agent_id)?;
        // Read first: a replayed message is enough to get here, and must not
        // cause a disk write each time.
        let requested: Option<bool> =
            sqlx::query_scalar("SELECT rx_reset FROM agents WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.reader)
                .await?;
        if requested != Some(true) {
            return Ok(false);
        }
        let updated = sqlx::query("UPDATE agents SET rx_reset = 0 WHERE id = ? AND rx_reset = 1")
            .bind(id)
            .execute(&self.writer)
            .await?;
        Ok(updated.rows_affected() > 0)
    }
}

/// The form in which agents know their id.
fn agent_id(id: i64) -> String {
    format!("{id:03}")
}

/// The reverse of [`agent_id`].
fn row_id(agent_id: &str) -> Result<i64, StoreError> {
    agent_id.parse().map_err(|_| StoreError::UnknownAgent)
}

fn agent_key(id: i64, name: String, raw_key: String) -> AgentKey {
    AgentKey {
        id: agent_id(id),
        name,
        // Agents behind NAT share an address, so keys are never bound to one.
        ip: "any".to_owned(),
        raw_key,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use gosentra_proto::enroll::EnrollError;
    use time::OffsetDateTime;

    use crate::testutil::{NOW, seal, store, token};
    use crate::{AgentRow, LiveAgent, Store, StoreError};

    #[tokio::test]
    async fn token_enrolls_exactly_once() {
        let (_dir, _path, store) = store().await;
        let text = token(&store, None).await;

        let key = store
            .enroll(&seal(), Some(&text), "web01", NOW)
            .await
            .unwrap();
        assert_eq!(
            (key.id.as_str(), key.name.as_str(), key.ip.as_str()),
            ("001", "web01", "any")
        );
        assert_eq!(key.raw_key.len(), 64);
        assert!(key.raw_key.bytes().all(|b| b.is_ascii_hexdigit()));

        assert!(matches!(
            store.enroll(&seal(), Some(&text), "web02", NOW).await,
            Err(EnrollError::InvalidPassword)
        ));

        let agents = store.load_agents(&seal()).await.unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].key, key);
        assert_eq!(agents[0].rx_seq, 0);
    }

    #[tokio::test]
    async fn token_expires() {
        let (_dir, _path, store) = store().await;
        let first = token(&store, None).await;
        let second = token(&store, None).await;

        let last_second = NOW + Duration::from_secs(3599);
        store
            .enroll(&seal(), Some(&first), "web01", last_second)
            .await
            .unwrap();
        let expiry = NOW + Duration::from_secs(3600);
        assert!(matches!(
            store.enroll(&seal(), Some(&second), "web02", expiry).await,
            Err(EnrollError::InvalidPassword)
        ));
    }

    #[tokio::test]
    async fn missing_or_unknown_token_is_refused() {
        let (_dir, _path, store) = store().await;
        token(&store, None).await;
        for bad in [None, Some("x")] {
            assert!(matches!(
                store.enroll(&seal(), bad, "web01", NOW).await,
                Err(EnrollError::InvalidPassword)
            ));
        }
        assert!(store.load_agents(&seal()).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn invalid_name_is_refused_without_using_the_token() {
        let (_dir, _path, store) = store().await;
        let text = token(&store, None).await;
        assert!(matches!(
            store.enroll(&seal(), Some(&text), "bad name", NOW).await,
            Err(EnrollError::InvalidName(name)) if name == "bad name"
        ));
        store
            .enroll(&seal(), Some(&text), "web01", NOW)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn plain_token_cannot_take_over_a_name() {
        let (_dir, _path, store) = store().await;
        let first = token(&store, None).await;
        let original = store
            .enroll(&seal(), Some(&first), "web01", NOW)
            .await
            .unwrap();

        let second = token(&store, None).await;
        assert!(matches!(
            store.enroll(&seal(), Some(&second), "web01", NOW).await,
            Err(EnrollError::DuplicateName(name)) if name == "web01"
        ));
        assert_eq!(store.load_agents(&seal()).await.unwrap()[0].key, original);
        store
            .enroll(&seal(), Some(&second), "web02", NOW)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn named_token_replaces_only_its_agent() {
        let (_dir, _path, store) = store().await;
        let plain = token(&store, None).await;
        let original = store
            .enroll(&seal(), Some(&plain), "web01", NOW)
            .await
            .unwrap();

        let named = token(&store, Some("web01")).await;
        assert!(matches!(
            store.enroll(&seal(), Some(&named), "web02", NOW).await,
            Err(EnrollError::InvalidPassword)
        ));
        let replacement = store
            .enroll(&seal(), Some(&named), "web01", NOW)
            .await
            .unwrap();
        assert_eq!(replacement.id, "002");
        assert_ne!(replacement.raw_key, original.raw_key);

        let agents = store.load_agents(&seal()).await.unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].key, replacement);
    }

    #[tokio::test]
    async fn named_token_enrolls_a_new_agent() {
        let (_dir, _path, store) = store().await;
        let named = token(&store, Some("web01")).await;
        let key = store.enroll(&seal(), Some(&named), "web01", NOW).await;
        assert_eq!(key.unwrap().id, "001");
    }

    #[tokio::test]
    async fn database_failure_leaks_no_token_and_does_not_use_it_up() {
        let (_dir, _path, store) = store().await;
        let text = token(&store, None).await;
        sqlx::query(
            "CREATE TRIGGER broken BEFORE INSERT ON agents \
             BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END",
        )
        .execute(&store.writer)
        .await
        .unwrap();

        match store.enroll(&seal(), Some(&text), "web01", NOW).await {
            Err(EnrollError::Internal(detail)) => {
                assert!(detail.contains("synthetic failure"), "{detail}");
                assert!(!detail.contains(&text));
            }
            other => panic!("unexpected result: {other:?}"),
        }

        sqlx::query("DROP TRIGGER broken")
            .execute(&store.writer)
            .await
            .unwrap();
        store
            .enroll(&seal(), Some(&text), "web01", NOW)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn secrets_are_not_readable_on_disk() {
        let (_dir, path, store) = store().await;
        let used = token(&store, None).await;
        let unused = token(&store, None).await;
        let key = store
            .enroll(&seal(), Some(&used), "web01", NOW)
            .await
            .unwrap();

        let mut wal = path.clone().into_os_string();
        wal.push("-wal");
        let mut disk = std::fs::read(&path).unwrap();
        disk.extend(std::fs::read(wal).unwrap());
        let contains = |text: &[u8]| disk.windows(text.len()).any(|window| window == text);

        // Proves that the search sees what was written.
        assert!(contains(b"web01"));
        assert!(!contains(key.raw_key.as_bytes()));
        assert!(!contains(&hex::decode(&key.raw_key).unwrap()));
        assert!(!contains(used.as_bytes()));
        assert!(!contains(unused.as_bytes()));
    }

    #[tokio::test]
    async fn sealed_key_is_bound_to_its_agent() {
        let (_dir, _path, store) = store().await;
        for name in ["web01", "web02"] {
            let text = token(&store, None).await;
            store.enroll(&seal(), Some(&text), name, NOW).await.unwrap();
        }

        let sealed: Vec<Vec<u8>> = sqlx::query_scalar("SELECT sealed_key FROM agents ORDER BY id")
            .fetch_all(&store.writer)
            .await
            .unwrap();
        for (id, key) in [(1, &sealed[1]), (2, &sealed[0])] {
            sqlx::query("UPDATE agents SET sealed_key = ? WHERE id = ?")
                .bind(key)
                .bind(id)
                .execute(&store.writer)
                .await
                .unwrap();
        }

        assert!(matches!(
            store.load_agents(&seal()).await,
            Err(StoreError::Corrupt(_))
        ));
    }

    fn never_connected(id: &str, name: &str) -> AgentRow {
        AgentRow {
            id: id.to_owned(),
            name: name.to_owned(),
            status: "never_connected".to_owned(),
            last_seen_at: None,
            version: None,
            uname: None,
            agent_ip: None,
            peer_ip: None,
        }
    }

    #[tokio::test]
    async fn agents_are_listed_without_the_master_key() {
        let (_dir, _path, store) = store().await;
        for name in ["web02", "web01"] {
            let text = token(&store, None).await;
            store.enroll(&seal(), Some(&text), name, NOW).await.unwrap();
        }
        assert_eq!(
            store.list_agents().await.unwrap(),
            [
                never_connected("001", "web02"),
                never_connected("002", "web01")
            ]
        );
    }

    /// An agent that has just connected and not sent a keepalive yet.
    fn connected(id: &str, at: OffsetDateTime) -> LiveAgent {
        LiveAgent {
            id: id.into(),
            connected_at: at,
            last_seen_at: at,
            peer_ip: [192, 0, 2, 10].into(),
            version: None,
            uname: None,
            agent_ip: None,
            merged_sum: None,
        }
    }

    /// The columns of agent 1 that `list_agents` does not show.
    async fn times_and_sum(store: &Store) -> (Option<i64>, Option<i64>, Option<String>) {
        sqlx::query_as("SELECT connected_at, disconnected_at, merged_sum FROM agents WHERE id = 1")
            .fetch_one(&store.reader)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn status_follows_live_sessions() {
        let (_dir, store) = store_with_agents().await;
        let minute = Duration::from_secs(60);
        let web02 = never_connected("002", "web02");

        let reported = LiveAgent {
            last_seen_at: NOW + minute,
            version: Some("v4.14.12".to_owned()),
            uname: Some("Linux |web01".to_owned()),
            agent_ip: Some("192.0.2.20".to_owned()),
            merged_sum: Some("fd756ba04d9c32c8848d4608bec41251".to_owned()),
            ..connected("001", NOW)
        };
        let sum = reported.merged_sum.clone();
        store
            .record_status(&[reported], NOW + minute)
            .await
            .unwrap();
        let active = |last_seen_at| AgentRow {
            status: "active".to_owned(),
            last_seen_at: Some(last_seen_at),
            version: Some("v4.14.12".to_owned()),
            uname: Some("Linux |web01".to_owned()),
            agent_ip: Some("192.0.2.20".to_owned()),
            peer_ip: Some("192.0.2.10".to_owned()),
            ..never_connected("001", "web01")
        };
        assert_eq!(
            store.list_agents().await.unwrap(),
            [active(NOW + minute), web02.clone()]
        );
        let millis = |time: OffsetDateTime| Some(time.unix_timestamp() * 1000);
        assert_eq!(
            times_and_sum(&store).await,
            (millis(NOW), None, sum.clone())
        );

        store.record_status(&[], NOW + 2 * minute).await.unwrap();
        let disconnected = AgentRow {
            status: "disconnected".to_owned(),
            ..active(NOW + minute)
        };
        assert_eq!(
            store.list_agents().await.unwrap(),
            [disconnected, web02.clone()]
        );
        let since = millis(NOW + 2 * minute);
        assert_eq!(times_and_sum(&store).await.1, since);
        // Not again: it says since when.
        store.record_status(&[], NOW + 3 * minute).await.unwrap();
        assert_eq!(times_and_sum(&store).await.1, since);

        // What it has not reported on this connection is still known.
        let back = connected("001", NOW + 4 * minute);
        store
            .record_status(&[back], NOW + 4 * minute)
            .await
            .unwrap();
        assert_eq!(
            store.list_agents().await.unwrap(),
            [active(NOW + 4 * minute), web02]
        );
        assert_eq!(
            times_and_sum(&store).await,
            (millis(NOW + 4 * minute), None, sum)
        );
    }

    #[tokio::test]
    async fn restart_marks_agents_disconnected() {
        let (_dir, path, store) = store().await;
        for name in ["web01", "web02", "web03"] {
            let text = token(&store, None).await;
            store.enroll(&seal(), Some(&text), name, NOW).await.unwrap();
        }
        let live = [connected("001", NOW), connected("002", NOW)];
        store.record_status(&live, NOW).await.unwrap();
        store.close().await;

        let restarted = Store::open(&path).await.unwrap();
        restarted.record_status(&[], NOW).await.unwrap();
        let agents = restarted.list_agents().await.unwrap();
        let statuses: Vec<_> = agents.iter().map(|agent| agent.status.as_str()).collect();
        assert_eq!(
            statuses,
            ["disconnected", "disconnected", "never_connected"]
        );
    }

    /// The clock of the server can be set back.
    #[tokio::test]
    async fn last_seen_at_never_goes_backwards() {
        let (_dir, store) = store_with_agents().await;
        for time in [NOW, NOW - Duration::from_secs(3600)] {
            let live = [connected("001", time)];
            store.record_status(&live, time).await.unwrap();
            let agents = store.list_agents().await.unwrap();
            assert_eq!(agents[0].last_seen_at, Some(NOW));
        }
    }

    /// An agent can be replaced between reading the sessions and saving them.
    #[tokio::test]
    async fn status_of_an_agent_that_is_gone_is_skipped() {
        let (_dir, store) = store_with_agents().await;
        let live = [connected("009", NOW), connected("002", NOW)];
        store.record_status(&live, NOW).await.unwrap();
        let agents = store.list_agents().await.unwrap();
        assert_eq!(agents.len(), 2);
        assert_eq!(agents[0].status, "never_connected");
        assert_eq!(agents[1].status, "active");
    }

    #[tokio::test]
    async fn damaged_agent_is_named_in_the_error() {
        for damage in ["sealed_key = x'00'", "rx_seq = -1"] {
            let (_dir, _path, store) = store().await;
            for name in ["web01", "web02"] {
                let text = token(&store, None).await;
                store.enroll(&seal(), Some(&text), name, NOW).await.unwrap();
            }
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE agents SET {damage} WHERE id = 2"
            )))
            .execute(&store.writer)
            .await
            .unwrap();

            let err = store.load_agents(&seal()).await.unwrap_err().to_string();
            assert!(err.contains(r#"agent 002 "web02""#), "{damage}: {err}");
        }
    }

    /// A store with the agents `web01` and `web02`, ids 1 and 2.
    async fn store_with_agents() -> (tempfile::TempDir, Store) {
        let (dir, _path, store) = store().await;
        for name in ["web01", "web02"] {
            let text = token(&store, None).await;
            store.enroll(&seal(), Some(&text), name, NOW).await.unwrap();
        }
        (dir, store)
    }

    async fn rx_seqs(store: &Store) -> Vec<u64> {
        let agents = store.load_agents(&seal()).await.unwrap();
        agents.iter().map(|agent| agent.rx_seq).collect()
    }

    #[tokio::test]
    async fn reserve_tx_global_always_rises() {
        let (_dir, store) = store_with_agents().await;
        let now = u32::try_from(NOW.unix_timestamp()).unwrap();
        let hour = Duration::from_secs(3600);

        // The clock stands still, goes back an hour, then ahead by one.
        let mut reserved = Vec::new();
        for time in [NOW, NOW, NOW - hour, NOW + hour, NOW] {
            reserved.push(store.reserve_tx_global("001", time).await.unwrap());
        }
        assert_eq!(
            reserved,
            [now, now + 1, now + 2, now + 3600, now + 3601],
            "started at {now}"
        );
        // Each agent has its own.
        assert_eq!(store.reserve_tx_global("002", NOW).await.unwrap(), now);
    }

    #[tokio::test]
    async fn reserve_tx_global_ignores_a_time_that_does_not_fit() {
        let (_dir, store) = store_with_agents().await;
        let after_2106 = OffsetDateTime::from_unix_timestamp(1 << 32).unwrap();
        let before_1970 = OffsetDateTime::from_unix_timestamp(-1).unwrap();
        for (time, expected) in [(after_2106, 1), (before_1970, 2)] {
            let reserved = store.reserve_tx_global("001", time).await;
            assert_eq!(reserved.unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn no_counter_is_reserved_for_an_unknown_agent() {
        let (_dir, store) = store_with_agents().await;
        for id in ["003", "", "web01"] {
            assert!(matches!(
                store.reserve_tx_global(id, NOW).await,
                Err(StoreError::UnknownAgent)
            ));
        }
    }

    #[tokio::test]
    async fn received_counters_are_saved_as_given() {
        let (_dir, store) = store_with_agents().await;
        store
            .save_rx(&[("001".into(), 50_000), ("002".into(), 7)])
            .await
            .unwrap();
        assert_eq!(rx_seqs(&store).await, [50_000, 7]);

        // Lower than before, next to an agent that is gone.
        store
            .save_rx(&[("009".into(), 1), ("001".into(), 3)])
            .await
            .unwrap();
        assert_eq!(rx_seqs(&store).await, [3, 7]);
    }

    #[tokio::test]
    async fn counter_reset_is_taken_once() {
        let (_dir, store) = store_with_agents().await;
        assert!(!store.take_counter_reset("001").await.unwrap());
        assert!(!store.request_counter_reset("web03").await.unwrap());

        for _ in 0..2 {
            assert!(store.request_counter_reset("web01").await.unwrap());
            assert!(!store.take_counter_reset("002").await.unwrap());
            assert!(store.take_counter_reset("001").await.unwrap());
            assert!(!store.take_counter_reset("001").await.unwrap());
        }
    }

    /// Stands in for a full disk, which also shows only when SQLite commits. An
    /// unreported failure would let a counter be used twice.
    #[tokio::test]
    async fn failed_commits_are_reported() {
        let (_dir, store) = store_with_agents().await;
        assert!(store.request_counter_reset("web01").await.unwrap());
        let reserved = store.reserve_tx_global("001", NOW).await.unwrap();
        // A deferred foreign key is checked by the commit, not by the statement.
        for sql in [
            "CREATE TABLE parent (id INTEGER PRIMARY KEY)",
            "CREATE TABLE child (id INTEGER REFERENCES parent DEFERRABLE INITIALLY DEFERRED)",
            "CREATE TRIGGER broken AFTER UPDATE ON agents BEGIN INSERT INTO child VALUES (1); END",
        ] {
            sqlx::query(sql).execute(&store.writer).await.unwrap();
        }

        let errors = [
            store.reserve_tx_global("001", NOW).await.err(),
            store.save_rx(&[("001".into(), 7)]).await.err(),
            store.request_counter_reset("web02").await.err(),
            store.take_counter_reset("001").await.err(),
            store
                .record_status(&[connected("001", NOW)], NOW)
                .await
                .err(),
        ];
        for (call, err) in errors.iter().enumerate() {
            let text = err.as_ref().map(ToString::to_string).unwrap_or_default();
            assert!(text.contains("FOREIGN KEY"), "call {call}: {err:?}");
        }

        sqlx::query("DROP TRIGGER broken")
            .execute(&store.writer)
            .await
            .unwrap();
        assert_eq!(rx_seqs(&store).await, [0, 0]);
        assert!(!store.take_counter_reset("002").await.unwrap());
        assert!(store.take_counter_reset("001").await.unwrap());
        let next = store.reserve_tx_global("001", NOW).await.unwrap();
        assert_eq!(next, reserved + 1);
    }

    /// Anyone who replays a recorded message can trigger the question.
    #[tokio::test]
    async fn asking_for_a_missing_counter_reset_writes_nothing() {
        let (_dir, store) = store_with_agents().await;
        // Keeps every write waiting.
        let _write_lock = store.writer.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let question = store.take_counter_reset("001");
        let answer = tokio::time::timeout(Duration::from_secs(1), question).await;
        assert!(!answer.expect("waited for the write lock").unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_enrollments_get_distinct_ids() {
        const AGENTS: usize = 16;
        let (_dir, path, store) = store().await;
        // Two stores on one file, so that database connections really compete.
        let stores = [store, Store::open(&path).await.unwrap()];

        let mut tasks = Vec::new();
        for n in 0..AGENTS {
            let store = stores[n % 2].clone();
            let text = token(&store, None).await;
            tasks.push(tokio::spawn(async move {
                let name = format!("web{n:02}");
                store.enroll(&seal(), Some(&text), &name, NOW).await
            }));
        }
        let mut ids = Vec::new();
        for task in tasks {
            ids.push(task.await.unwrap().unwrap().id);
        }

        ids.sort();
        let expected: Vec<_> = (1..=AGENTS).map(|n| format!("{n:03}")).collect();
        assert_eq!(ids, expected);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_uses_of_one_token_enroll_one_agent() {
        let (_dir, path, store) = store().await;
        let stores = [store, Store::open(&path).await.unwrap()];
        let text = token(&stores[0], None).await;

        let tasks: Vec<_> = (0..16)
            .map(|n| {
                let store = stores[n % 2].clone();
                let text = text.clone();
                tokio::spawn(async move {
                    let name = format!("web{n:02}");
                    store.enroll(&seal(), Some(&text), &name, NOW).await
                })
            })
            .collect();
        let mut enrolled = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(_) => enrolled += 1,
                Err(EnrollError::InvalidPassword) => {}
                Err(err) => panic!("unexpected error: {err:?}"),
            }
        }
        assert_eq!(enrolled, 1);
    }
}
