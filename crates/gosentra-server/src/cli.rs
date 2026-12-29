//! Command line: arguments, operator commands and secret files.

use std::error::Error;
use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::builder::BoolishValueParser;
use clap::{ArgAction, Args, Parser, Subcommand, value_parser};
use gosentra_ingest::QueueLimits;
use gosentra_store::{KeySeal, Store};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// A week: a token should not lie around unused for longer.
const MAX_TOKEN_MINUTES: u64 = 7 * 24 * 60;
/// Room in the event queue for one event of any size.
const MIN_QUEUE_BYTES: usize = 128 << 10;

/// GoSentra manager.
#[derive(Parser)]
#[command(name = "gosentra", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Serve agents until SIGTERM or Ctrl-C.
    Serve(ServeArgs),
    /// Manage enrollment tokens.
    #[command(subcommand)]
    Token(TokenCommand),
    /// Manage enrolled agents.
    #[command(subcommand)]
    Agent(AgentCommand),
}

#[derive(Subcommand)]
pub enum TokenCommand {
    /// Print a new token, with which one agent can enroll.
    Create(TokenCreateArgs),
}

#[derive(Subcommand)]
pub enum AgentCommand {
    /// Print id, name and enrollment time of each agent.
    List(DataDir),
    /// Let an agent connect again after it was restored from an old copy.
    ///
    /// The server takes an old message counter for a replayed message, and
    /// refuses it. After this command it accepts one from the agent, once. The
    /// permission ends when the agent connects without needing it.
    ResetCounter(ResetCounterArgs),
}

#[derive(Args)]
pub struct DataDir {
    /// Holds the database and the TLS certificate.
    #[arg(long, env = "GOSENTRA_DATA_DIR")]
    data_dir: PathBuf,
}

#[derive(Args)]
pub struct ServeArgs {
    #[command(flatten)]
    pub data: DataDir,

    /// File whose first line is the master key, 64 hex characters, which
    /// encrypts the agent keys in the database.
    #[arg(long, env = "GOSENTRA_MASTER_KEY_FILE")]
    pub master_key_file: PathBuf,

    /// Enrollment (authd) listen address.
    #[arg(long, env = "GOSENTRA_AUTHD_ADDR", default_value = "0.0.0.0:1515")]
    pub authd_addr: SocketAddr,

    /// Agent message (remoted) listen address.
    #[arg(long, env = "GOSENTRA_REMOTED_ADDR", default_value = "0.0.0.0:1514")]
    pub remoted_addr: SocketAddr,

    /// Spike HTTP API listen address. The API has no authentication.
    #[arg(
        long,
        env = "GOSENTRA_SPIKE_API_ADDR",
        default_value = "127.0.0.1:8440"
    )]
    pub spike_api_addr: SocketAddr,

    /// Seconds without a message after which an agent counts as disconnected.
    /// Agents send one every 20 seconds.
    #[arg(
        long,
        env = "GOSENTRA_AGENT_IDLE_TIMEOUT",
        value_name = "SECONDS",
        default_value_t = 120,
        value_parser = value_parser!(u64).range(1..)
    )]
    agent_idle_timeout: u64,

    /// Memory for events that wait to be processed. A single agent can take an
    /// eighth of it. While there is no room, agents have to wait.
    #[arg(
        long,
        env = "GOSENTRA_EVENT_QUEUE_BYTES",
        value_name = "BYTES",
        default_value_t = QueueLimits::default().bytes as u64,
        value_parser = value_parser!(u64).range(MIN_QUEUE_BYTES as u64..)
    )]
    event_queue_bytes: u64,

    /// Answer integrity checks with no_data, so agents send their full state.
    #[arg(
        long,
        env = "GOSENTRA_PROBE_RSYNC_NO_DATA",
        action = ArgAction::SetTrue,
        value_parser = BoolishValueParser::new()
    )]
    pub probe_rsync_no_data: bool,

    /// Write the first messages of each agent to this directory.
    #[arg(long, env = "GOSENTRA_DUMP_FRAMES_DIR")]
    pub dump_frames_dir: Option<PathBuf>,
}

#[derive(Args)]
pub struct TokenCreateArgs {
    #[command(flatten)]
    data: DataDir,

    /// Make the token valid for this agent name only. An agent that already has
    /// the name is replaced; without this option its name is refused.
    #[arg(long)]
    agent_name: Option<String>,

    /// How long the token is valid, at most a week.
    #[arg(
        long,
        default_value_t = 60,
        value_parser = value_parser!(u64).range(1..=MAX_TOKEN_MINUTES)
    )]
    ttl_minutes: u64,
}

#[derive(Args)]
pub struct ResetCounterArgs {
    #[command(flatten)]
    data: DataDir,

    /// Name of the agent.
    name: String,
}

impl ServeArgs {
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.agent_idle_timeout)
    }

    pub fn queue_limits(&self) -> QueueLimits {
        let bytes = usize::try_from(self.event_queue_bytes).unwrap_or(usize::MAX);
        QueueLimits {
            bytes,
            bytes_per_agent: (bytes / 8).max(MIN_QUEUE_BYTES),
        }
    }
}

impl DataDir {
    pub fn database(&self) -> PathBuf {
        self.data_dir.join("gosentra.db")
    }

    pub fn tls_dir(&self) -> PathBuf {
        self.data_dir.join("tls")
    }

    /// Opens the database, creating it and the directory if needed.
    pub async fn open_store(&self) -> Result<Store, Box<dyn Error>> {
        create_private_dir(&self.data_dir)?;
        let database = self.database();
        let store = Store::open(&database)
            .await
            .map_err(|err| format!("opening {}: {err}", database.display()))?;
        Ok(store)
    }

    /// Like [`DataDir::open_store`], but fails if there is no database, which
    /// shows that the data directory is mistyped.
    async fn open_existing_store(&self) -> Result<Store, Box<dyn Error>> {
        let database = self.database();
        fs::metadata(&database).map_err(|err| format!("opening {}: {err}", database.display()))?;
        self.open_store().await
    }
}

/// Prints the token alone to stdout, for use in scripts.
pub async fn create_token(args: TokenCreateArgs) -> Result<(), Box<dyn Error>> {
    let store = args.data.open_store().await?;
    let name = args.agent_name.as_deref();
    let ttl = Duration::from_secs(args.ttl_minutes * 60);
    let created = store
        .create_token(name, ttl, OffsetDateTime::now_utc())
        .await;
    store.close().await;
    let new = created?;

    let agent = match name {
        Some(name) => format!("agent {name}, replacing it if it exists"),
        None => "a new agent".to_owned(),
    };
    // The path shows a mistyped data directory, where the token is of no use.
    eprintln!(
        "Token for {agent}, valid once, until {} (database {}):",
        utc(new.expires_at)?,
        args.data.database().display()
    );
    writeln!(io::stdout(), "{}", new.token)?;
    Ok(())
}

pub async fn list_agents(data: DataDir) -> Result<(), Box<dyn Error>> {
    let store = data.open_existing_store().await?;
    let listed = store.list_agents().await;
    store.close().await;
    let agents = listed?;

    if agents.is_empty() {
        eprintln!("No agents in {}", data.database().display());
    }
    let mut out = io::stdout().lock();
    for agent in agents {
        let enrolled_at = utc(agent.enrolled_at)?;
        writeln!(
            out,
            "{:<4} {:<24} enrolled {enrolled_at}",
            agent.id, agent.name
        )?;
    }
    Ok(())
}

pub async fn reset_counter(args: ResetCounterArgs) -> Result<(), Box<dyn Error>> {
    let ResetCounterArgs { data, name } = args;
    let store = data.open_existing_store().await?;
    let requested = store.request_counter_reset(&name).await;
    store.close().await;

    let database = data.database();
    let database = database.display();
    if !requested? {
        return Err(format!("no agent is named {name:?} (database {database})").into());
    }
    eprintln!("Agent {name} may restart its message counter once (database {database})");
    Ok(())
}

fn utc(time: OffsetDateTime) -> Result<String, time::error::Format> {
    time.truncate_to_second().format(&Rfc3339)
}

/// Reads the master key from the first line of `path`.
pub fn read_master_key(path: &Path) -> Result<KeySeal, String> {
    let line = read_secret_line(path, "master key")?;
    KeySeal::from_hex(&line).map_err(|err| format!("the master key file {}: {err}", path.display()))
}

/// The trimmed first line of `path`, without the byte order mark that Windows
/// editors may put in front. `what` names the secret in errors, which never
/// quote the file's content.
fn read_secret_line(path: &Path, what: &str) -> Result<String, String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("reading the {what} file {}: {err}", path.display()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let secret = text.lines().next().unwrap_or_default().trim();
    if secret.is_empty() {
        return Err(format!(
            "the first line of the {what} file {} is empty",
            path.display()
        ));
    }
    Ok(secret.to_owned())
}

/// Creates `path` with mode 0700; an existing directory is left as it is.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|err| io::Error::new(err.kind(), format!("creating {}: {err}", path.display())))
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    /// What `read_master_key` answers for a file holding `content`.
    fn read(content: impl AsRef<[u8]>) -> Result<(), String> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("master.key");
        fs::write(&path, content).unwrap();
        read_master_key(&path).map(drop)
    }

    // What `Set-Content -Encoding utf8` writes on Windows PowerShell 5.1.
    #[test]
    fn master_key_file_accepts_bom_and_crlf() {
        let key = "a1".repeat(32);
        assert_eq!(read(format!("\u{feff}{key}\r\n")), Ok(()));
        assert_eq!(read(format!("  {key} \t\n")), Ok(()));
        assert_eq!(read(key), Ok(()));
    }

    #[test]
    fn only_the_first_line_is_the_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        fs::write(&path, "first\nsecond\n").unwrap();
        let secret = read_secret_line(&path, "test");
        assert_eq!(secret.as_deref(), Ok("first"));
    }

    #[test]
    fn master_key_errors_do_not_quote_the_file() {
        let too_long = format!("{}hunter2-secret\n", "a1".repeat(32));
        let cases: [(&[u8], &str); 7] = [
            (b"", "is empty"),
            ("\u{feff}".as_bytes(), "is empty"),
            ("\u{feff}\r\n".as_bytes(), "is empty"),
            (b"  \nhunter2-secret\n", "is empty"),
            (b"hunter2-secret\n", "64 hex characters"),
            (too_long.as_bytes(), "64 hex characters"),
            (b"hunter2-secret\xff\n", "UTF-8"),
        ];
        for (content, problem) in cases {
            let err = read(content).expect_err("not a master key");
            assert!(err.contains(problem), "{err}");
            assert!(err.contains("master.key"), "{err}");
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    #[test]
    fn missing_master_key_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_master_key(&dir.path().join("master.key")).expect_err("no file");
        assert!(err.starts_with("reading the master key file "), "{err}");
    }

    #[test]
    fn arguments_are_consistent() {
        Cli::command().debug_assert();
    }

    fn parse_serve(args: &[&str]) -> Result<ServeArgs, clap::Error> {
        let required = ["gosentra", "serve", "--data-dir=data"];
        let required = required.into_iter().chain(["--master-key-file=key"]);
        let cli = Cli::try_parse_from(required.chain(args.iter().copied()))?;
        match cli.command {
            Command::Serve(args) => Ok(args),
            _ => unreachable!("not the serve command"),
        }
    }

    #[test]
    fn an_agent_gets_an_eighth_of_the_queue_but_room_for_any_event() {
        let limits = |args: &[&str]| {
            let QueueLimits {
                bytes,
                bytes_per_agent,
            } = parse_serve(args).unwrap().queue_limits();
            (bytes, bytes_per_agent)
        };
        assert_eq!(limits(&[]), (33_554_432, 4_194_304));
        assert_eq!(
            limits(&["--event-queue-bytes=8388608"]),
            (8_388_608, 1_048_576)
        );
        assert_eq!(limits(&["--event-queue-bytes=131072"]), (131_072, 131_072));
        assert!(parse_serve(&["--event-queue-bytes=131071"]).is_err());
    }

    #[test]
    fn agent_idle_timeout_is_in_seconds() {
        let idle_timeout = |args: &[&str]| parse_serve(args).unwrap().idle_timeout();
        assert_eq!(idle_timeout(&[]), Duration::from_secs(120));
        let args = ["--agent-idle-timeout=30"];
        assert_eq!(idle_timeout(&args), Duration::from_secs(30));
        assert!(parse_serve(&["--agent-idle-timeout=0"]).is_err());
    }

    #[test]
    fn token_lifetime_is_between_a_minute_and_a_week() {
        let parse = |minutes: &str| {
            let args = ["gosentra", "token", "create", "--data-dir=data"];
            Cli::try_parse_from(args.into_iter().chain(["--ttl-minutes", minutes]))
        };
        for minutes in ["1", "60", "10080"] {
            assert!(parse(minutes).is_ok(), "{minutes}");
        }
        for minutes in ["0", "10081", "18446744073709551615", "-1", "an hour"] {
            assert!(parse(minutes).is_err(), "{minutes}");
        }
    }
}
