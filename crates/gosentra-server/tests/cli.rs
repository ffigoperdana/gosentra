//! Runs the real binary, the way an operator does.

mod fake_vlogs;

use std::fs;
use std::io::{BufRead, BufReader, Lines, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, ExitStatus, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use gosentra_proto::keys::AgentKey;
use gosentra_proto::secure::encode;
use gosentra_store::{KeySeal, LiveAgent, Store};
use serde_json::Value;
use tempfile::TempDir;
use time::OffsetDateTime;

use crate::fake_vlogs::FakeVlogs;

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

/// SQLite does not say why, and most often it is a backup that root has restored.
#[test]
fn a_database_that_cannot_be_opened_tells_who_must_own_it() {
    let (_dir, data_dir) = data_dir();
    // Not even root can open this one.
    fs::create_dir_all(data_dir.join("gosentra.db")).unwrap();
    let stderr = fail(gosentra(&data_dir, ["token", "create"]), 1);
    assert!(stderr.contains("unable to open database file"), "{stderr}");
    // With the star it covers -wal and -shm, which stop the start just the same.
    let hint = format!("chown gosentra: {}/gosentra.db*)", data_dir.display());
    assert!(stderr.contains(&hint), "{stderr}");
}

#[tokio::test]
async fn agent_list_shows_status_and_last_contact() {
    let (_dir, data_dir) = data_dir();
    succeed(gosentra(&data_dir, ["token", "create"]));
    let (stdout, _) = succeed(gosentra(&data_dir, ["agent", "list"]));
    assert_eq!(stdout, "");

    let store = open_store(&data_dir).await;
    for name in ["web01", "db-01.example.internal", "web02"] {
        enroll(&store, name).await;
    }
    let live = |id: &str, last_seen_at| LiveAgent {
        id: id.into(),
        connected_at: last_seen_at,
        last_seen_at,
        peer_ip: [192, 0, 2, 10].into(),
        version: None,
        uname: None,
        agent_ip: None,
        merged_sum: None,
    };
    let seen_at = OffsetDateTime::from_unix_timestamp(1_798_500_000).unwrap();
    let later = seen_at + Duration::from_secs(60);
    for live in [live("001", seen_at), live("002", later)] {
        store.record_status(&[live], later).await.unwrap();
    }

    let (stdout, _) = succeed(gosentra(&data_dir, ["agent", "list"]));
    let rows: Vec<String> = stdout
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        rows,
        [
            "001 web01 disconnected last seen 2026-12-28T23:20:00Z",
            "002 db-01.example.internal active last seen 2026-12-28T23:21:00Z",
            "003 web02 never_connected",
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

#[test]
fn serve_names_the_option_that_is_wrong() {
    let (dir, data_dir) = data_dir();
    let key_file = dir.path().join("master.key");
    fs::write(&key_file, "a1".repeat(32)).unwrap();
    for (option, value, code) in [
        ("victoria-logs-url", "https://127.0.0.1:9428", 1),
        ("trusted-proxies", "192.0.2.300", 2),
        ("decoder-map", "/srv/a.log=nginx", 2),
        ("decoder-map", "/srv/[a=raw", 1),
        ("geoip-city-file", "/nowhere/city.mmdb", 1),
        ("geoip-asn-file", "/nowhere/asn.mmdb", 1),
    ] {
        let variable = format!("GOSENTRA_{}", option.to_uppercase().replace('-', "_"));
        let option = format!("--{option}");
        for command in [
            serve(&data_dir, &key_file).args([&option, value]),
            serve(&data_dir, &key_file).env(variable, value),
        ] {
            let stderr = fail(command.output().unwrap(), code);
            assert!(stderr.contains(&option), "{option}: {stderr}");
        }
    }
    assert!(!data_dir.exists());
}

/// A running `gosentra serve` and its enrolled agent `web01`.
struct Server {
    process: Running,
    /// What it logs from now on.
    log: Lines<BufReader<ChildStderr>>,
    /// The fields of its first log line, with the addresses.
    started: Value,
    store: Store,
    key: AgentKey,
    _dir: TempDir,
}

impl Server {
    async fn start(vlogs: &FakeVlogs) -> Server {
        let (dir, data_dir) = data_dir();
        succeed(gosentra(&data_dir, ["token", "create"]));
        let store = open_store(&data_dir).await;
        store.check_seal(&seal("a1")).await.unwrap();
        let key = enroll(&store, "web01").await;

        let key_file = dir.path().join("master.key");
        fs::write(&key_file, "a1".repeat(32)).unwrap();
        let mut command = serve(&data_dir, &key_file);
        let command = command.args(["--victoria-logs-url", &vlogs.url]);
        let mut process = Running(command.stderr(Stdio::piped()).spawn().unwrap());
        let mut log = BufReader::new(process.0.stderr.take().unwrap()).lines();
        let started = log.find(|line| line.as_ref().unwrap().contains("gosentra started"));
        let started: Value = serde_json::from_str(&started.unwrap().unwrap()).unwrap();
        Server {
            process,
            log,
            started: started["fields"].clone(),
            store,
            key,
            _dir: dir,
        }
    }

    fn connect(&self, service: &str) -> TcpStream {
        let addr = self.started[service].as_str().unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let limit = Some(Duration::from_secs(5));
        stream.set_read_timeout(limit).unwrap();
        stream
    }

    fn send(&self, agent: &mut TcpStream, payload: &[u8], counter: u16) {
        let body = encode(payload, &self.key.derived(), (3, counter), 1).unwrap();
        let msg = [&b"!001!"[..], &body].concat();
        agent.write_all(&(msg.len() as u32).to_le_bytes()).unwrap();
        agent.write_all(&msg).unwrap();
    }

    /// Whether `/metrics` has this line.
    fn has_metric(&self, line: &str) -> bool {
        let mut stream = self.connect("spike_api");
        let request = b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        stream.write_all(request).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer.lines().any(|found| found == line)
    }

    fn terminate(&self) {
        let kill = format!("kill {}", self.process.0.id());
        let killed = Command::new("sh").args(["-c", &kill]).status().unwrap();
        assert!(killed.success());
    }

    /// Waits for a successful end and returns the errors in the log.
    fn errors_until_end(&mut self, limit: Duration) -> Vec<Value> {
        assert!(self.process.wait_at_most(limit).success());
        let log = self.log.by_ref();
        log.map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
            .filter(|line| line["level"] == "ERROR")
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn serve_stores_what_the_agents_still_bring_when_it_stops() {
    let vlogs = FakeVlogs::start(Some(StatusCode::OK)).await;
    let mut server = Server::start(&vlogs).await;
    let mut agent = server.connect("remoted");
    server.send(&mut agent, b"#!-agent startup {}", 42);
    agent.read_exact(&mut [0; 4]).expect("no ack");
    // Must not hold up the shutdown.
    let mut unfinished = server.connect("spike_api");
    unfinished.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();

    server.terminate();
    // An agent goes on until it notices that the server has closed.
    agent.read_to_end(&mut Vec::new()).unwrap();
    server.send(&mut agent, b"1:/a:the end", 43);
    drop(agent);
    let errors = server.errors_until_end(Duration::from_secs(4));
    assert_eq!(errors, [Value::Null; 0]);

    let rows = vlogs.rows();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["_msg"], "the end");
    let agents = server.store.load_agents(&seal("a1")).await.unwrap();
    assert_eq!(agents[0].rx_seq, 30_043);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn serve_counts_what_it_cannot_store_when_it_stops() {
    // Takes requests but never answers.
    let vlogs = FakeVlogs::start(None).await;
    let mut server = Server::start(&vlogs).await;
    assert!(server.has_metric("gosentra_events_dropped_total{reason=\"shutdown\"} 0"));
    let mut agent = server.connect("remoted");
    for counter in 0..200 {
        server.send(&mut agent, b"1:/a:a line", counter);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !server.has_metric("gosentra_events_received_total{mq=\"1\"} 200") {
        assert!(Instant::now() < deadline, "not received");
        sleep(Duration::from_millis(20));
    }
    assert!(server.has_metric("gosentra_vlogs_up 0"));

    server.terminate();
    let errors = server.errors_until_end(Duration::from_millis(9_500));
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0]["fields"]["lines"], 200, "{errors:?}");
    // It was still connected at the signal.
    let agents = server.store.list_agents().await.unwrap();
    assert_eq!(agents[0].status, "disconnected");
}
