//! File-backed agent key store in `client.keys` format.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use gosentra_proto::enroll::EnrollError;
use gosentra_proto::keys::{AgentKey, generate_raw_key, validate_agent_name};

/// Largest id that fits the 8 digits a `client.keys` line may carry.
const MAX_ID: u32 = 99_999_999;

/// The enrolled agents, kept in memory and mirrored to a `client.keys` file.
pub struct KeyStore {
    path: PathBuf,
    /// Only locked briefly, so readers never wait for the disk.
    agents: Mutex<Vec<AgentKey>>,
    /// Held for a whole enrollment: one writer at a time.
    writer: Mutex<()>,
}

impl KeyStore {
    /// Loads `path`, creating an empty file if there is none.
    pub fn open(path: impl AsRef<Path>) -> io::Result<KeyStore> {
        let path = path.as_ref().to_path_buf();
        let agents = match fs::read_to_string(&path) {
            Ok(text) => parse(&text)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                write_atomic(&path, b"")?;
                Vec::new()
            }
            Err(err) => return Err(err),
        };
        Ok(KeyStore {
            path,
            agents: Mutex::new(agents),
            writer: Mutex::new(()),
        })
    }

    /// Issues a new key for `name`, replacing any entry with the same name.
    pub fn enroll(&self, name: &str) -> Result<AgentKey, EnrollError> {
        if validate_agent_name(name).is_err() {
            return Err(EnrollError::InvalidName(name.to_owned()));
        }
        // Guards no data, so a poisoned lock needs no recovery beyond taking it.
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let agents = self.list();
        // Taken before the replaced entry is removed, so its id is not reused.
        let highest = agents.iter().filter_map(|k| k.id.parse::<u32>().ok()).max();
        let id = highest.unwrap_or(0) + 1;
        if id > MAX_ID {
            return Err(EnrollError::Internal("agent ids exhausted".to_owned()));
        }
        let key = AgentKey {
            id: format!("{id:03}"),
            name: name.to_owned(),
            ip: "any".to_owned(),
            raw_key: generate_raw_key(&mut rand::rng()),
        };

        let mut updated = agents;
        updated.retain(|k| k.name != name);
        updated.push(key.clone());
        let text: String = updated
            .iter()
            .map(|k| k.to_client_keys_line() + "\n")
            .collect();
        write_atomic(&self.path, text.as_bytes())
            .map_err(|err| EnrollError::Internal(format!("writing {:?}: {err}", self.path)))?;
        *self.lock() = updated;
        Ok(key)
    }

    pub fn get(&self, id: &str) -> Option<AgentKey> {
        self.lock().iter().find(|k| k.id == id).cloned()
    }

    pub fn list(&self) -> Vec<AgentKey> {
        self.lock().clone()
    }

    fn lock(&self) -> MutexGuard<'_, Vec<AgentKey>> {
        // The list is only ever replaced whole, so a poisoned lock is still consistent.
        self.agents.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Parses a whole `client.keys` file. Errors never quote the file's content.
fn parse(text: &str) -> io::Result<Vec<AgentKey>> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            AgentKey::parse_client_keys_line(line).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("client.keys line {}: {err}", index + 1),
                )
            })
        })
        .collect()
}

/// Replaces `path` with `data` through a synced temporary file, mode 0600.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);

    // A leftover file could have wider permissions, so always create it anew.
    match fs::remove_file(&temp) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);

    let mut file = options.open(&temp)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::rename(&temp, path)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use gosentra_proto::enroll::EnrollError;
    use tempfile::TempDir;

    use super::*;

    fn store() -> (TempDir, PathBuf, KeyStore) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.keys");
        let keys = KeyStore::open(&path).unwrap();
        (dir, path, keys)
    }

    #[test]
    fn assigns_sequential_ids() {
        let (_dir, _path, keys) = store();
        let added: Vec<_> = ["web01", "web02", "web03"]
            .iter()
            .map(|name| keys.enroll(name).unwrap())
            .collect();

        let ids: Vec<_> = added.iter().map(|k| k.id.as_str()).collect();
        assert_eq!(ids, ["001", "002", "003"]);
        for k in &added {
            assert_eq!(k.ip, "any");
            assert_eq!(k.raw_key.len(), 64);
            assert!(k.raw_key.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert_ne!(added[0].raw_key, added[1].raw_key);
        assert_ne!(added[1].raw_key, added[2].raw_key);
        assert_ne!(added[0].raw_key, added[2].raw_key);
    }

    #[test]
    fn persists_across_reopen() {
        let (_dir, path, keys) = store();
        let added = keys.enroll("web01").unwrap();

        let reopened = KeyStore::open(&path).unwrap();
        assert_eq!(reopened.get("001"), Some(added.clone()));
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            added.to_client_keys_line() + "\n"
        );
    }

    #[test]
    fn reenroll_same_name_replaces_entry() {
        let (_dir, _path, keys) = store();
        let first = keys.enroll("web01").unwrap();
        let second = keys.enroll("web01").unwrap();

        assert_eq!(keys.list().len(), 1);
        assert_eq!(second.id, "002");
        assert_ne!(first.raw_key, second.raw_key);
        assert_eq!(keys.get("001"), None);
    }

    #[test]
    fn rejects_invalid_name() {
        let (_dir, path, keys) = store();
        assert!(matches!(
            keys.enroll("bad name"),
            Err(EnrollError::InvalidName(_))
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn open_rejects_malformed_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.keys");
        fs::write(&path, "001 web01 any abc\nbroken secretvalue\n").unwrap();

        let err = KeyStore::open(&path).err().expect("open must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(!err.to_string().contains("secretvalue"));
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, path, keys) = store();
        let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(), 0o600);
        keys.enroll("web01").unwrap();
        assert_eq!(mode(), 0o600);
    }

    #[test]
    fn concurrent_enrollments_get_distinct_ids() {
        const THREADS: usize = 16;
        let (_dir, path, keys) = store();
        let start = std::sync::Barrier::new(THREADS);

        let mut added: Vec<AgentKey> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..THREADS)
                .map(|n| {
                    let (keys, start) = (&keys, &start);
                    scope.spawn(move || {
                        start.wait();
                        keys.enroll(&format!("web{n:02}")).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        added.sort_by(|a, b| a.id.cmp(&b.id));
        let ids: Vec<_> = added.iter().map(|k| k.id.clone()).collect();
        let expected: Vec<_> = (1..=THREADS).map(|n| format!("{n:03}")).collect();
        assert_eq!(ids, expected);
        assert_eq!(keys.list(), added);
        assert_eq!(KeyStore::open(&path).unwrap().list(), added);
    }

    #[test]
    fn failed_persist_leaves_list_unchanged() {
        let (dir, _path, keys) = store();
        let first = keys.enroll("web01").unwrap();
        fs::remove_dir_all(dir.path()).unwrap();

        assert!(matches!(
            keys.enroll("web01"),
            Err(EnrollError::Internal(_))
        ));
        assert_eq!(keys.list(), [first]);
    }
}
