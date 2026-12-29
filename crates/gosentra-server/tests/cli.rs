//! Runs the real binary, the way an operator does.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use gosentra_store::{KeySeal, Store};
use tempfile::TempDir;
use time::OffsetDateTime;

/// A temporary directory, and a data directory in it that does not exist yet.
fn data_dir() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    (dir, data_dir)
}

fn gosentra<const N: usize>(data_dir: &Path, args: [&str; N]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gosentra"))
        .env_clear()
        .args(args)
        .arg("--data-dir")
        .arg(data_dir)
        .output()
        .unwrap()
}

/// Requires success and returns stdout and stderr.
fn succeed(output: Output) -> (String, String) {
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    (stdout, stderr)
}

/// Requires `code` and an empty stdout, and returns stderr.
fn fail(output: Output, code: i32) -> String {
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(code), "{stderr}");
    assert!(output.stdout.is_empty());
    stderr
}

fn seal(byte: &str) -> KeySeal {
    KeySeal::from_hex(&byte.repeat(32)).unwrap()
}

async fn open_store(data_dir: &Path) -> Store {
    Store::open(&data_dir.join("gosentra.db")).await.unwrap()
}

#[tokio::test]
async fn token_create_prints_only_the_token() {
    let (_dir, data_dir) = data_dir();
    let (stdout, stderr) = succeed(gosentra(&data_dir, ["token", "create"]));

    let token = stdout.strip_suffix('\n').unwrap();
    assert_eq!(token.len(), 32);
    assert!(token.bytes().all(|b| b.is_ascii_alphanumeric()));
    // What the operator should know goes elsewhere, and without the token.
    assert!(stderr.contains("valid once"), "{stderr}");
    assert!(!stderr.contains(token));

    let store = open_store(&data_dir).await;
    let now = OffsetDateTime::now_utc();
    let enrolled = store.enroll(&seal("a1"), Some(token), "web01", now).await;
    assert_eq!(enrolled.unwrap().id, "001");
}

#[tokio::test]
async fn token_create_follows_its_options() {
    let (_dir, data_dir) = data_dir();
    let args = ["token", "create", "--agent-name=web01", "--ttl-minutes=120"];
    let (stdout, stderr) = succeed(gosentra(&data_dir, args));
    let token = stdout.trim_end();
    assert!(stderr.contains("web01"), "{stderr}");

    let store = open_store(&data_dir).await;
    let seal = seal("a1");
    let now = OffsetDateTime::now_utc();
    let other_name = store.enroll(&seal, Some(token), "web02", now).await;
    assert!(other_name.is_err());
    let too_late = now + time::Duration::minutes(121);
    let expired = store.enroll(&seal, Some(token), "web01", too_late).await;
    assert!(expired.is_err());
    let in_time = now + time::Duration::minutes(119);
    let enrolled = store.enroll(&seal, Some(token), "web01", in_time).await;
    assert!(enrolled.is_ok());
}

#[test]
fn token_create_refuses_an_invalid_name() {
    let (_dir, data_dir) = data_dir();
    let output = gosentra(&data_dir, ["token", "create", "--agent-name=bad name"]);
    let stderr = fail(output, 1);
    assert!(stderr.contains("invalid agent name"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn data_dir_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let (_dir, data_dir) = data_dir();
    succeed(gosentra(&data_dir, ["token", "create"]));
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&data_dir), 0o700);
    assert_eq!(mode(&data_dir.join("gosentra.db")), 0o600);
}

#[tokio::test]
async fn agent_list_shows_enrolled_agents() {
    let (_dir, data_dir) = data_dir();
    let (stdout, _) = succeed(gosentra(&data_dir, ["agent", "list"]));
    assert_eq!(stdout, "");

    let store = open_store(&data_dir).await;
    let seal = seal("a1");
    let enrolled_at = OffsetDateTime::from_unix_timestamp(1_798_500_000).unwrap();
    for name in ["web01", "db-01.example.internal"] {
        let ttl = std::time::Duration::from_secs(60);
        let new = store.create_token(None, ttl, enrolled_at).await.unwrap();
        let enrolled = store.enroll(&seal, Some(&new.token), name, enrolled_at);
        enrolled.await.unwrap();
    }

    let (stdout, _) = succeed(gosentra(&data_dir, ["agent", "list"]));
    let rows: Vec<Vec<_>> = stdout
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    let time = "2026-12-28T23:20:00Z";
    assert_eq!(
        rows,
        [
            ["001", "web01", "enrolled", time],
            ["002", "db-01.example.internal", "enrolled", time]
        ]
    );
}

#[test]
fn serve_requires_a_master_key_file() {
    let (_dir, data_dir) = data_dir();
    let stderr = fail(gosentra(&data_dir, ["serve"]), 2);
    assert!(stderr.contains("--master-key-file"), "{stderr}");
    assert!(!data_dir.exists());
}

/// Agent keys sealed with a second key would be lost with either of the two.
#[tokio::test]
async fn serve_refuses_another_master_key() {
    let (dir, data_dir) = data_dir();
    succeed(gosentra(&data_dir, ["token", "create"]));
    let store = open_store(&data_dir).await;
    store.check_seal(&seal("a1")).await.unwrap();

    let key_file = dir.path().join("master.key");
    let other_key = "b2".repeat(32);
    fs::write(&key_file, format!("{other_key}\n")).unwrap();
    let args = [
        "serve",
        "--master-key-file",
        key_file.to_str().unwrap(),
        "--authd-addr=127.0.0.1:0",
        "--remoted-addr=127.0.0.1:0",
        "--spike-api-addr=127.0.0.1:0",
    ];
    let stderr = fail(gosentra(&data_dir, args), 1);
    assert!(
        stderr.contains("does not belong to this database"),
        "{stderr}"
    );
    assert!(stderr.contains("master.key"), "{stderr}");
    assert!(!stderr.contains(&other_key));
}
