//! Opening and closing the database file.

use std::fs::{self, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

use sqlx::SqlitePool;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use time::OffsetDateTime;

use crate::StoreError;

static MIGRATOR: Migrator = sqlx::migrate!();

/// How long a statement waits for another process to release the write lock.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_READERS: u32 = 4;

/// Handle to the state database; clones share the same connections.
#[derive(Clone)]
pub struct Store {
    /// One connection, because SQLite allows only one writer at a time.
    pub(crate) writer: SqlitePool,
    pub(crate) reader: SqlitePool,
}

impl Store {
    /// Opens the database at `path`, creating it if needed, and migrates it.
    pub async fn open(path: &Path) -> Result<Store, StoreError> {
        create_private(path)?;
        let options = SqliteConnectOptions::new()
            .filename(path)
            .busy_timeout(BUSY_TIMEOUT);
        let writer = connect_writer(
            options
                .clone()
                .journal_mode(SqliteJournalMode::Wal)
                // Enrollments and counters must survive a power failure.
                .synchronous(SqliteSynchronous::Full),
        )
        .await?;

        // sqlx does not lock SQLite while migrating, and a second process may be
        // opening the same file. `run_direct` is `run` without the `Acquire` bound
        // that would keep this future from being `Send`.
        let mut tx = writer.begin_with("BEGIN IMMEDIATE").await?;
        MIGRATOR.run_direct(None, &mut *tx, false).await?;
        tx.commit().await?;

        let reader = SqlitePoolOptions::new()
            .max_connections(MAX_READERS)
            .connect_with(options.read_only(true))
            .await?;
        Ok(Store { writer, reader })
    }

    /// Closes all connections, waiting for running statements.
    pub async fn close(&self) {
        // The last connection merges the -wal file, which a reader cannot do.
        self.reader.close().await;
        self.writer.close().await;
    }
}

/// Connects the writer. SQLite ignores the busy timeout while it switches a new
/// file to WAL, so this waits here if another process is doing the same.
async fn connect_writer(options: SqliteConnectOptions) -> Result<SqlitePool, sqlx::Error> {
    const SQLITE_BUSY: &str = "5";
    let deadline = Instant::now() + BUSY_TIMEOUT;
    loop {
        let result = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options.clone())
            .await;
        match result {
            Err(sqlx::Error::Database(err))
                if err.code().as_deref() == Some(SQLITE_BUSY) && Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            result => return result,
        }
    }
}

/// Creates `path` with mode 0600, or gives an existing file that mode. SQLite
/// would create it readable for others; its -wal and -shm files copy the mode
/// of this file.
///
/// Never opens an existing file: closing it again would drop the locks that
/// SQLite holds on it in this process.
fn create_private(path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    match options.open(path) {
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            // Only the owner may change the mode, so a correct one is left alone.
            #[cfg(unix)]
            if fs::metadata(path)?.permissions().mode() & 0o777 != 0o600 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
            Ok(())
        }
        result => result.map(drop),
    }
}

/// Unix milliseconds, the form in which times are stored.
pub(crate) fn unix_millis(time: OffsetDateTime) -> i64 {
    // Years up to 9999 stay far below the limit of i64.
    (time.unix_timestamp_nanos() / 1_000_000) as i64
}

/// `None` if the time does not fit, which only a damaged database can cause.
pub(crate) fn from_unix_millis(millis: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{NOW, seal, store, token};

    #[cfg(unix)]
    #[tokio::test]
    async fn database_file_is_private() {
        let (_dir, path, store) = store().await;
        // A write, so that the -wal and -shm files exist as well.
        token(&store, None).await;

        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            let mode = fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{file:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn existing_database_file_becomes_private() {
        let (_dir, path, store) = store().await;
        store.close().await;
        // As after restoring a backup.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        Store::open(&path).await.unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn commits_survive_a_power_failure() {
        let (_dir, _path, store) = store().await;
        let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&store.writer)
            .await
            .unwrap();
        let synchronous: i64 = sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(&store.writer)
            .await
            .unwrap();
        // 2 is FULL; with NORMAL, WAL mode may lose the last commits.
        assert_eq!((journal_mode.as_str(), synchronous), ("wal", 2));
    }

    #[tokio::test]
    async fn state_survives_a_reopen() {
        let (_dir, path, store) = store().await;
        let text = token(&store, None).await;
        let key = store.enroll(&seal(), Some(&text), "web01", NOW).await;
        store.close().await;

        let reopened = Store::open(&path).await.unwrap();
        let agents = reopened.load_agents(&seal()).await.unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].key, key.unwrap());
    }

    #[tokio::test]
    async fn second_process_can_create_tokens() {
        let (_dir, path, server) = store().await;
        let cli = Store::open(&path).await.unwrap();

        let text = token(&cli, None).await;
        let key = server.enroll(&seal(), Some(&text), "web01", NOW).await;
        assert_eq!(key.unwrap().id, "001");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn simultaneous_first_opens_all_succeed() {
        let dir = tempfile::tempdir().unwrap();
        // The races are short, so one round would often miss them.
        for round in 0..30 {
            let path = dir.path().join(format!("{round}.db"));
            create_private(&path).unwrap();
            let opens: Vec<_> = (0..4)
                .map(|_| {
                    let path = path.clone();
                    tokio::spawn(async move { Store::open(&path).await })
                })
                .collect();
            for open in opens {
                open.await.unwrap().unwrap().close().await;
            }
        }
    }
}
