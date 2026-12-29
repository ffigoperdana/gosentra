//! Enrolled agents.

use gosentra_proto::enroll::EnrollError;
use gosentra_proto::keys::{AgentKey, generate_raw_key, validate_agent_name};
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

/// What an operator sees of an agent.
#[derive(Debug, PartialEq, Eq)]
pub struct AgentInfo {
    pub id: String,
    pub name: String,
    pub enrolled_at: OffsetDateTime,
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
    pub async fn list_agents(&self) -> Result<Vec<AgentInfo>, StoreError> {
        let rows: Vec<(i64, String, i64)> =
            sqlx::query_as("SELECT id, name, enrolled_at FROM agents ORDER BY id")
                .fetch_all(&self.reader)
                .await?;
        rows.into_iter()
            .map(|(id, name, enrolled_at)| {
                let id = agent_id(id);
                let enrolled_at = from_unix_millis(enrolled_at).ok_or_else(|| {
                    StoreError::Corrupt(format!("agent {id} {name:?}: invalid enrollment time"))
                })?;
                Ok(AgentInfo {
                    id,
                    name,
                    enrolled_at,
                })
            })
            .collect()
    }
}

/// The form in which agents know their id.
fn agent_id(id: i64) -> String {
    format!("{id:03}")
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

    use crate::testutil::{NOW, seal, store, token};
    use crate::{AgentInfo, Store, StoreError};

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

    #[tokio::test]
    async fn agents_are_listed_without_the_master_key() {
        let (_dir, _path, store) = store().await;
        for name in ["web02", "web01"] {
            let text = token(&store, None).await;
            store.enroll(&seal(), Some(&text), name, NOW).await.unwrap();
        }
        let info = |id: &str, name: &str| AgentInfo {
            id: id.to_owned(),
            name: name.to_owned(),
            enrolled_at: NOW,
        };
        assert_eq!(
            store.list_agents().await.unwrap(),
            [info("001", "web02"), info("002", "web01")]
        );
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
