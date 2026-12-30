//! Dumps of agent messages, for checking the protocol against a real agent.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use crate::fsutil::{create_private, create_private_dir};

/// Messages dumped per agent id over the process lifetime.
const MAX_DUMPS: u32 = 20;

/// Writes the first messages of each agent to `<id>-<nnnn>.hex` files. Only the
/// owner can read them, because whoever has one can send the message again.
pub(crate) struct FrameDump {
    dir: PathBuf,
    /// Messages dumped so far, by agent id.
    counts: Mutex<HashMap<String, u32>>,
}

impl FrameDump {
    /// Also creates `dir`.
    pub(crate) fn new(dir: PathBuf) -> io::Result<FrameDump> {
        create_private_dir(&dir)?;
        Ok(FrameDump {
            dir,
            counts: Mutex::default(),
        })
    }

    /// Returns when the file is written. A failure is only logged.
    pub(crate) async fn store(&self, agent_id: &str, frame: &[u8]) {
        let number = {
            let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
            let count = counts.entry(agent_id.to_owned()).or_default();
            if *count == MAX_DUMPS {
                return;
            }
            *count += 1;
            *count
        };
        let path = self.dir.join(format!("{agent_id}-{number:04}.hex"));
        let text = hex::encode(frame);
        // Keeps the files of an earlier run.
        let write = move || create_private(&path)?.write_all(text.as_bytes());
        let written = tokio::task::spawn_blocking(write)
            .await
            .unwrap_or_else(|err| Err(io::Error::other(err)));
        if let Err(err) = written {
            tracing::warn!(?agent_id, number, error = ?err, "dumping a message failed");
        }
    }
}
