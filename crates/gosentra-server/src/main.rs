//! The `gosentra` manager: enrollment, agent messages and the spike API.

mod spike;

use std::error::Error;
use std::fs::{self, DirBuilder};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::builder::BoolishValueParser;
use clap::{ArgAction, Args, Parser, Subcommand};
use gosentra_ingest::{Authd, AuthdConfig, IngestEvent, KeyStore, Remoted, RemotedConfig};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;

use crate::spike::{MAX_COMPONENT_LEN, SpikeState, router};

/// Events that may wait to be processed.
const EVENT_BUFFER: usize = 20_000;
/// Time the servers get to stop. Short, because a half-sent API request would
/// otherwise delay the exit until `docker stop` kills the process.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// GoSentra manager.
#[derive(Parser)]
#[command(name = "gosentra", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve agents until SIGTERM or Ctrl-C.
    Serve(ServeArgs),
}

#[derive(Args)]
struct ServeArgs {
    /// Holds client.keys and the TLS certificate.
    #[arg(long, env = "GOSENTRA_DATA_DIR")]
    data_dir: PathBuf,

    /// Enrollment (authd) listen address.
    #[arg(long, env = "GOSENTRA_AUTHD_ADDR", default_value = "0.0.0.0:1515")]
    authd_addr: SocketAddr,

    /// Agent message (remoted) listen address.
    #[arg(long, env = "GOSENTRA_REMOTED_ADDR", default_value = "0.0.0.0:1514")]
    remoted_addr: SocketAddr,

    /// Spike HTTP API listen address. The API has no authentication.
    #[arg(
        long,
        env = "GOSENTRA_SPIKE_API_ADDR",
        default_value = "127.0.0.1:8440"
    )]
    spike_api_addr: SocketAddr,

    /// File whose first line is the enrollment password.
    #[arg(long, env = "GOSENTRA_ENROLL_PASSWORD_FILE")]
    enroll_password_file: Option<PathBuf>,

    /// Answer integrity checks with no_data, so agents send their full state.
    #[arg(
        long,
        env = "GOSENTRA_PROBE_RSYNC_NO_DATA",
        action = ArgAction::SetTrue,
        value_parser = BoolishValueParser::new()
    )]
    probe_rsync_no_data: bool,

    /// Write the first messages of each agent to this directory.
    #[arg(long, env = "GOSENTRA_DUMP_FRAMES_DIR")]
    dump_frames_dir: Option<PathBuf>,
}

fn main() -> ExitCode {
    let Command::Serve(args) = Cli::parse().command;

    let filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env_lossy();
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build();
    let result = match runtime {
        Ok(runtime) => runtime.block_on(serve(args)),
        Err(err) => Err(err.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "gosentra failed");
            ExitCode::FAILURE
        }
    }
}

/// Runs the servers until a shutdown signal. Fails if any of them cannot start
/// or ends by itself.
async fn serve(args: ServeArgs) -> Result<(), Box<dyn Error>> {
    // Installed first: as PID 1 the process would otherwise ignore SIGTERM.
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    let password = match &args.enroll_password_file {
        Some(path) => Some(read_password(path)?),
        None => {
            tracing::warn!(
                "no --enroll-password-file: enrollment is open to anyone who can reach authd"
            );
            None
        }
    };

    let tls_dir = args.data_dir.join("tls");
    create_private_dir(&args.data_dir)?;
    create_private_dir(&tls_dir)?;
    let keys_path = args.data_dir.join("client.keys");
    let keys = KeyStore::open(&keys_path)
        .map_err(|err| format!("opening {}: {err}", keys_path.display()))?;
    let keys = Arc::new(keys);

    let authd_cfg = AuthdConfig {
        addr: args.authd_addr,
        password,
        tls_dir,
    };
    let authd = Authd::bind(authd_cfg, keys.clone())
        .await
        .map_err(|err| format!("starting authd on {}: {err}", args.authd_addr))?;
    let remoted_cfg = RemotedConfig {
        addr: args.remoted_addr,
        probe_rsync_no_data: args.probe_rsync_no_data,
        event_buffer: EVENT_BUFFER,
        dump_frames_dir: args.dump_frames_dir,
    };
    let (remoted, events) = Remoted::bind(remoted_cfg, keys.clone())
        .await
        .map_err(|err| format!("starting remoted on {}: {err}", args.remoted_addr))?;
    let api = TcpListener::bind(args.spike_api_addr)
        .await
        .map_err(|err| format!("starting the spike api on {}: {err}", args.spike_api_addr))?;

    if !args.spike_api_addr.ip().is_loopback() {
        tracing::warn!(
            addr = %args.spike_api_addr,
            "the spike api is reachable from the network, has no authentication \
             and can run commands on agents"
        );
    }
    tracing::info!(
        authd = %authd.local_addr(),
        remoted = %remoted.local_addr(),
        spike_api = %api.local_addr()?,
        "gosentra started"
    );

    let state = SpikeState::new(remoted.handle(), keys);
    let shutdown = CancellationToken::new();
    let mut tasks = JoinSet::new();
    let app = router(state.clone());
    let stop = shutdown.clone().cancelled_owned();
    tasks.spawn(async move {
        let served = axum::serve(api, app).with_graceful_shutdown(stop).await;
        if let Err(err) = served {
            tracing::error!(error = ?err, "spike api failed");
        }
    });
    tasks.spawn(authd.run(shutdown.clone()));
    tasks.spawn(remoted.run(shutdown.clone()));
    tasks.spawn(forward_events(events, state));

    let ended_early = tokio::select! {
        () = shutdown_signal(&mut terminate, &mut interrupt) => None,
        ended = tasks.join_next() => ended,
    };
    shutdown.cancel();
    let drain = async { while tasks.join_next().await.is_some() {} };
    if timeout(SHUTDOWN_TIMEOUT, drain).await.is_err() {
        tracing::warn!("servers did not stop in time");
    }

    match ended_early {
        None => {
            tracing::info!("gosentra stopped");
            Ok(())
        }
        Some(Ok(())) => Err("a server task ended unexpectedly".into()),
        Some(Err(err)) => Err(format!("a server task failed: {err}").into()),
    }
}

async fn shutdown_signal(terminate: &mut Signal, interrupt: &mut Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    tracing::info!("shutting down");
}

/// Logs each event and hands it to the API state, until the server is gone.
async fn forward_events(mut events: mpsc::Receiver<IngestEvent>, state: SpikeState) {
    while let Some(event) = events.recv().await {
        log_event(&event);
        state.apply(event);
    }
}

/// Text from agents is logged in its escaped form. Message contents may hold
/// credentials, so they appear at `debug` only.
fn log_event(event: &IngestEvent) {
    match event {
        IngestEvent::Connected { agent_id, peer } => {
            tracing::info!(kind = "connected", ?agent_id, %peer, "event");
        }
        IngestEvent::Disconnected { agent_id } => {
            tracing::info!(kind = "disconnected", ?agent_id, "event");
        }
        IngestEvent::Keepalive { agent_id, info } => {
            tracing::info!(kind = "keepalive", ?agent_id, version = ?info.agent_version, "event");
        }
        IngestEvent::Event {
            agent_id,
            mq,
            location,
            message,
        } => {
            tracing::info!(
                kind = "event",
                ?agent_id,
                ?mq,
                ?location,
                size = message.len(),
                "event"
            );
            tracing::debug!(
                ?agent_id,
                payload = ?String::from_utf8_lossy(message),
                "event payload"
            );
        }
        IngestEvent::RsyncState {
            agent_id,
            component,
        } => {
            if component.len() <= MAX_COMPONENT_LEN {
                tracing::info!(kind = "rsync_state", ?agent_id, ?component, "event");
            } else {
                let component_len = component.len();
                tracing::info!(kind = "rsync_state", ?agent_id, component_len, "event");
            }
        }
    }
}

/// The trimmed first line of `path`, without the byte order mark that Windows
/// editors may put in front. Errors never quote the file's content.
fn read_password(path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|err| {
        format!(
            "reading the enrollment password file {}: {err}",
            path.display()
        )
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let password = text.lines().next().unwrap_or_default().trim();
    if password.is_empty() {
        return Err(format!(
            "the enrollment password file {} has no password on its first line",
            path.display()
        ));
    }
    Ok(password.to_owned())
}

/// Creates `path` with mode 0700; an existing directory is left as it is.
fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(path)
        .map_err(|err| io::Error::new(err.kind(), format!("creating {}: {err}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `read_password` answers for a file holding `content`.
    fn read(content: &str) -> Result<String, String> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enroll.pass");
        fs::write(&path, content).unwrap();
        read_password(&path)
    }

    // What `Set-Content -Encoding utf8` writes on Windows PowerShell 5.1.
    #[test]
    fn password_file_with_bom_and_crlf() {
        assert_eq!(read("\u{feff}test-pass\r\n").as_deref(), Ok("test-pass"));
    }

    #[test]
    fn only_the_first_line_is_the_password() {
        assert_eq!(read("test-pass\nsecond\n").as_deref(), Ok("test-pass"));
    }

    #[test]
    fn password_is_trimmed() {
        assert_eq!(read("  test-pass \t\n").as_deref(), Ok("test-pass"));
    }

    #[test]
    fn password_file_without_a_password_is_an_error() {
        for content in ["", "\u{feff}", "\u{feff}\r\n", "  \nhunter2-secret\n"] {
            let err = read(content).expect_err("no password on the first line");
            assert!(err.contains("has no password"), "{err}");
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    #[test]
    fn missing_password_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_password(&dir.path().join("enroll.pass")).expect_err("no file");
        assert!(
            err.starts_with("reading the enrollment password file "),
            "{err}"
        );
    }

    #[test]
    fn unreadable_content_is_not_quoted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enroll.pass");
        fs::write(&path, b"hunter2-secret\xff\n").unwrap();
        let err = read_password(&path).expect_err("not UTF-8");
        assert!(!err.contains("hunter2"), "{err}");
    }
}
