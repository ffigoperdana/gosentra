//! Runs the real binary, the way an operator does.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use gosentra_proto::keys::AgentKey;
use gosentra_proto::secure::encode;
use gosentra_store::{KeySeal, Store};
use serde_json::Value;
use tempfile::TempDir;
use time::OffsetDateTime;

/// A temporary directory, and a data directory in it that does not exist yet.
fn data_dir() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    (dir, data_dir)
}

fn command(data_dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gosentra"));
    command
        .env_clear()
        .args(args)
        .arg("--data-dir")
        .arg(data_dir);
    command
}

fn gosentra<'a>(data_dir: &Path, args: impl AsRef<[&'a str]>) -> Output {
    command(data_dir, args.as_ref()).output().unwrap()
}

/// `gosentra serve` on free ports.
fn serve(data_dir: &Path, key_file: &Path) -> Command {
    let args = [
        "serve",
        "--master-key-file",
        key_file.to_str().unwrap(),
        "--authd-addr=127.0.0.1:0",
        "--remoted-addr=127.0.0.1:0",
        "--spike-api-addr=127.0.0.1:0",
    ];
    command(data_dir, &args)
}

/// A process that is killed if the test ends before it does.
struct Running(Child);

impl Running {
    fn wait_at_most(&mut self, limit: Duration) -> ExitStatus {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "still running after {limit:?}");
            sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // Both fail if the process has ended, which is fine.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

/// Enrolls an agent, its key sealed with `seal("a1")`.
async fn enroll(store: &Store, name: &str) -> AgentKey {
    let (seal, now) = (seal("a1"), OffsetDateTime::now_utc());
    let ttl = Duration::from_secs(60);
    let new = store.create_token(None, ttl, now).await.unwrap();
    let enrolled = store.enroll(&seal, Some(&new.token), name, now);
    enrolled.await.unwrap()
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
    succeed(gosentra(&data_dir, ["token", "create"]));
    let (stdout, _) = succeed(gosentra(&data_dir, ["agent", "list"]));
    assert_eq!(stdout, "");

    let store = open_store(&data_dir).await;
    let seal = seal("a1");
    let enrolled_at = OffsetDateTime::from_unix_timestamp(1_798_500_000).unwrap();
    for name in ["web01", "db-01.example.internal"] {
        let ttl = Duration::from_secs(60);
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

/// An empty database would only hide that the data directory is mistyped.
#[test]
fn agent_commands_do_not_create_a_database() {
    let (_dir, data_dir) = data_dir();
    let fails = || {
        for args in [&["agent", "list"][..], &["agent", "reset-counter", "web01"]] {
            let stderr = fail(gosentra(&data_dir, args), 1);
            assert!(stderr.contains("gosentra.db"), "{stderr}");
            assert!(stderr.contains("No such file"), "{stderr}");
        }
    };
    fails();
    assert!(!data_dir.exists());

    fs::create_dir(&data_dir).unwrap();
    fails();
    assert_eq!(fs::read_dir(&data_dir).unwrap().count(), 0);
}

#[tokio::test]
async fn agent_reset_counter_asks_the_server_for_a_reset() {
    let (_dir, data_dir) = data_dir();
    succeed(gosentra(&data_dir, ["token", "create"]));
    let store = open_store(&data_dir).await;
    let key = enroll(&store, "web01").await;

    let args = ["agent", "reset-counter", "web02"];
    let stderr = fail(gosentra(&data_dir, args), 1);
    assert!(stderr.contains("web02"), "{stderr}");
    assert!(!store.take_counter_reset(&key.id).await.unwrap());

    let args = ["agent", "reset-counter", "web01"];
    let (stdout, stderr) = succeed(gosentra(&data_dir, args));
    assert_eq!(stdout, "");
    assert!(stderr.contains("web01"), "{stderr}");
    assert!(store.take_counter_reset(&key.id).await.unwrap());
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
    let stderr = fail(serve(&data_dir, &key_file).output().unwrap(), 1);
    assert!(
        stderr.contains("does not belong to this database"),
        "{stderr}"
    );
    assert!(stderr.contains("master.key"), "{stderr}");
    assert!(!stderr.contains(&other_key));
}

#[tokio::test]
async fn serve_drains_the_agents_and_saves_their_counters_when_it_stops() {
    let (dir, data_dir) = data_dir();
    succeed(gosentra(&data_dir, ["token", "create"]));
    let store = open_store(&data_dir).await;
    store.check_seal(&seal("a1")).await.unwrap();
    let key = enroll(&store, "web01").await;

    let key_file = dir.path().join("master.key");
    fs::write(&key_file, "a1".repeat(32)).unwrap();
    let mut command = serve(&data_dir, &key_file);
    let mut server = Running(command.stderr(Stdio::piped()).spawn().unwrap());
    let mut log = BufReader::new(server.0.stderr.take().unwrap()).lines();
    let started = log.find(|line| line.as_ref().unwrap().contains("gosentra started"));
    let started: Value = serde_json::from_str(&started.unwrap().unwrap()).unwrap();
    let connect = |service: &str| {
        let addr = started["fields"][service].as_str().unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
    };

    let mut agent = connect("remoted");
    let send = |agent: &mut TcpStream, payload: &[u8], local| {
        let body = encode(payload, &key.derived(), (3, local), 1).unwrap();
        let msg = [&b"!001!"[..], &body].concat();
        agent.write_all(&(msg.len() as u32).to_le_bytes()).unwrap();
        agent.write_all(&msg).unwrap();
    };
    send(&mut agent, b"#!-agent startup {}", 42);
    agent.read_exact(&mut [0; 4]).expect("no ack");
    // Delays the end of the server until it gives up on the API.
    let mut api_client = connect("spike_api");
    api_client.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();

    let kill = format!("kill {}", server.0.id());
    let killed = Command::new("sh").args(["-c", &kill]).status().unwrap();
    assert!(killed.success());
    // An agent goes on until it notices that the server has closed.
    agent.read_to_end(&mut Vec::new()).unwrap();
    send(&mut agent, b"1:/a:the end", 43);
    drop(agent);
    assert!(server.wait_at_most(Duration::from_secs(10)).success());
    let agents = store.load_agents(&seal("a1")).await.unwrap();
    assert_eq!(agents[0].rx_seq, 30_043);
}
