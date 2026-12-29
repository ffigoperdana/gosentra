//! The enrolled agents, kept in memory and saved in the state database.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use gosentra_proto::enroll::EnrollError;
use gosentra_proto::keys::{AgentKey, DerivedKey};
use gosentra_store::{KeySeal, Store, StoreError};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

/// An enrolled agent.
#[derive(Debug)]
pub struct Agent {
    pub id: Arc<str>,
    pub name: Arc<str>,
    pub(crate) key: DerivedKey,
    /// Cancelled when another agent takes over the name.
    pub(crate) revoked: CancellationToken,
}

impl Agent {
    fn new(key: &AgentKey) -> Agent {
        Agent {
            id: key.id.as_str().into(),
            name: key.name.as_str().into(),
            key: key.derived(),
            revoked: CancellationToken::new(),
        }
    }
}

/// All enrolled agents.
pub struct AgentDirectory {
    store: Store,
    seal: KeySeal,
    /// By id. Only locked briefly, never across an await.
    agents: RwLock<HashMap<Arc<str>, Arc<Agent>>>,
    /// Held from saving an agent until `agents` has it, so that both see the
    /// enrollments in the same order.
    enrolling: Mutex<()>,
}

impl AgentDirectory {
    /// Loads the agents from `store`. Fails if `seal` is not the master key the
    /// database was first used with.
    pub async fn load(store: Store, seal: KeySeal) -> Result<AgentDirectory, StoreError> {
        store.check_seal(&seal).await?;
        let stored = store.load_agents(&seal).await?;
        let agents = stored
            .iter()
            .map(|stored| Agent::new(&stored.key))
            .map(|agent| (agent.id.clone(), Arc::new(agent)))
            .collect();
        Ok(AgentDirectory {
            store,
            seal,
            agents: RwLock::new(agents),
            enrolling: Mutex::new(()),
        })
    }

    /// Uses up `token` to issue a new key for `name`. An agent that had the name
    /// is revoked, which only a token made for that name can do.
    ///
    /// Must run to its end: if the call is dropped, the agent may be saved but
    /// stay unknown here until the next start.
    pub async fn enroll(&self, token: Option<&str>, name: &str) -> Result<AgentKey, EnrollError> {
        let _enrolling = self.enrolling.lock().await;
        let now = OffsetDateTime::now_utc();
        let key = self.store.enroll(&self.seal, token, name, now).await?;
        self.insert(Agent::new(&key));
        Ok(key)
    }

    pub fn get(&self, id: &str) -> Option<Arc<Agent>> {
        let agents = self.agents.read().unwrap_or_else(PoisonError::into_inner);
        agents.get(id).cloned()
    }

    /// All agents, ordered by id.
    pub fn list(&self) -> Vec<Arc<Agent>> {
        let agents = self.agents.read().unwrap_or_else(PoisonError::into_inner);
        let mut agents: Vec<_> = agents.values().cloned().collect();
        // Ids are zero-padded to 3 digits only, so longer ones are higher.
        agents.sort_by(|a, b| (a.id.len(), &a.id).cmp(&(b.id.len(), &b.id)));
        agents
    }

    /// Adds `agent`, revoking the one that had its name.
    fn insert(&self, agent: Agent) {
        // Nothing can panic halfway through a change, so a poisoned lock is
        // still consistent.
        let mut agents = self.agents.write().unwrap_or_else(PoisonError::into_inner);
        agents
            .extract_if(|_, old| old.name == agent.name)
            .for_each(|(_, old)| old.revoked.cancel());
        agents.insert(agent.id.clone(), Arc::new(agent));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use tempfile::TempDir;
    use tokio::time::timeout;

    use super::*;

    fn seal() -> KeySeal {
        KeySeal::from_hex(&"a1".repeat(32)).unwrap()
    }

    /// An empty directory and the store behind it. The `TempDir` must outlive
    /// both.
    pub(crate) async fn directory() -> (TempDir, Store, AgentDirectory) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("gosentra.db")).await.unwrap();
        let directory = AgentDirectory::load(store.clone(), seal()).await.unwrap();
        (dir, store, directory)
    }

    async fn token(store: &Store, agent_name: Option<&str>) -> String {
        let ttl = Duration::from_secs(3600);
        let new = store.create_token(agent_name, ttl, OffsetDateTime::now_utc());
        new.await.unwrap().token
    }

    fn ids(directory: &AgentDirectory) -> Vec<String> {
        let agents = directory.list();
        agents.iter().map(|agent| agent.id.to_string()).collect()
    }

    #[tokio::test]
    async fn replacing_an_agent_revokes_the_old_one() {
        let (_dir, store, directory) = directory().await;
        for name in ["web01", "web02"] {
            let plain = token(&store, None).await;
            directory.enroll(Some(&plain), name).await.unwrap();
        }
        let old = directory.get("001").unwrap();
        assert!(!old.revoked.is_cancelled());

        let named = token(&store, Some("web01")).await;
        let key = directory.enroll(Some(&named), "web01").await.unwrap();
        assert_eq!(key.id, "003");
        assert!(old.revoked.is_cancelled());
        assert!(directory.get("001").is_none());

        let new = directory.get("003").unwrap();
        assert_eq!((&*new.id, &*new.name), ("003", "web01"));
        assert_eq!(new.key.as_str(), key.derived().as_str());
        assert!(!new.revoked.is_cancelled());
        assert!(!directory.get("002").unwrap().revoked.is_cancelled());
    }

    #[tokio::test]
    async fn refused_enrollment_changes_nothing() {
        let (_dir, store, directory) = directory().await;
        let named = token(&store, Some("web01")).await;
        directory.enroll(Some(&named), "web01").await.unwrap();

        for token in [None, Some(named.as_str())] {
            assert!(matches!(
                directory.enroll(token, "web01").await,
                Err(EnrollError::InvalidPassword)
            ));
        }
        assert_eq!(ids(&directory), ["001"]);
        assert!(!directory.get("001").unwrap().revoked.is_cancelled());
    }

    #[tokio::test]
    async fn loads_agents_after_restart() {
        let (_dir, store, first) = directory().await;
        let text = token(&store, None).await;
        let key = first.enroll(Some(&text), "web01").await.unwrap();

        let restarted = AgentDirectory::load(store, seal()).await.unwrap();
        let agent = restarted.get("001").unwrap();
        assert_eq!((&*agent.id, &*agent.name), ("001", "web01"));
        assert_eq!(agent.key.as_str(), key.derived().as_str());
    }

    #[tokio::test]
    async fn load_refuses_another_master_key() {
        let (_dir, store, _directory) = directory().await;
        let other = KeySeal::from_hex(&"b2".repeat(32)).unwrap();
        assert!(matches!(
            AgentDirectory::load(store, other).await,
            Err(StoreError::WrongMasterKey)
        ));
    }

    #[tokio::test]
    async fn lists_agents_by_number() {
        let (_dir, _store, directory) = directory().await;
        for id in ["1000", "999", "002", "1001", "010"] {
            directory.insert(Agent::new(&AgentKey {
                id: id.to_owned(),
                name: format!("web{id}"),
                ip: "any".to_owned(),
                raw_key: "0".repeat(64),
            }));
        }
        assert_eq!(ids(&directory), ["002", "010", "999", "1000", "1001"]);
    }

    /// Otherwise the database could keep one of two replacements and the memory
    /// the other.
    #[tokio::test]
    async fn nothing_is_saved_while_another_enrollment_is_unfinished() {
        let (_dir, store, directory) = directory().await;
        let text = token(&store, None).await;

        let unfinished = directory.enrolling.lock().await;
        let enroll = directory.enroll(Some(&text), "web01");
        let waited = timeout(Duration::from_millis(200), enroll).await;
        assert!(waited.is_err());
        assert!(store.load_agents(&seal()).await.unwrap().is_empty());

        drop(unfinished);
        directory.enroll(Some(&text), "web01").await.unwrap();
    }

    #[tokio::test]
    async fn debug_output_redacts_the_key() {
        let (_dir, store, directory) = directory().await;
        let text = token(&store, None).await;
        directory.enroll(Some(&text), "web01").await.unwrap();
        let agent = directory.get("001").unwrap();
        let printed = format!("{agent:?}");
        assert!(printed.contains("web01"));
        assert!(!printed.contains(agent.key.as_str()));
    }
}
