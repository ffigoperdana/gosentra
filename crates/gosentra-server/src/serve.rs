//! `gosentra serve`: runs the servers until a shutdown signal.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use gosentra_ingest::{AgentDirectory, Authd, AuthdConfig, IngestEvent, Remoted, RemotedConfig};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::cli::{ServeArgs, create_private_dir, read_master_key};
use crate::spike::{MAX_COMPONENT_LEN, SpikeState, router};

/// Events that may wait to be processed.
const EVENT_BUFFER: usize = 20_000;
/// Time the servers get to stop. Short, because a half-sent API request would
/// otherwise delay the exit until `docker stop` kills the process.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// How often the counters of received messages are saved. After a crash,
/// messages of this last while can be replayed.
const SAVE_COUNTERS_INTERVAL: Duration = Duration::from_secs(10);

/// Runs the servers until a shutdown signal. Fails if any of them cannot start
/// or ends by itself.
pub async fn serve(args: ServeArgs) -> Result<(), Box<dyn Error>> {
    // Installed first: as PID 1 the process would otherwise ignore SIGTERM.
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    let seal = read_master_key(&args.master_key_file)?;
    let store = args.data.open_store().await?;
    let agents = AgentDirectory::load(store.clone(), seal)
        .await
        .map_err(|err| {
            format!(
                "loading the agents from {} with the master key file {}: {err}",
                args.data.database().display(),
                args.master_key_file.display()
            )
        })?;
    let agents = Arc::new(agents);

    let tls_dir = args.data.tls_dir();
    create_private_dir(&tls_dir)?;
    let authd_cfg = AuthdConfig {
        addr: args.authd_addr,
        tls_dir,
    };
    let authd = Authd::bind(authd_cfg, agents.clone())
        .await
        .map_err(|err| format!("starting authd on {}: {err}", args.authd_addr))?;
    let remoted_cfg = RemotedConfig {
        addr: args.remoted_addr,
        probe_rsync_no_data: args.probe_rsync_no_data,
        event_buffer: EVENT_BUFFER,
        dump_frames_dir: args.dump_frames_dir,
    };
    let (remoted, events) = Remoted::bind(remoted_cfg, agents.clone())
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
        agents = agents.list().len(),
        "gosentra started"
    );

    let state = SpikeState::new(remoted.handle(), agents.clone());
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
    tasks.spawn(save_counters_regularly(agents.clone(), shutdown.clone()));

    let ended_early = tokio::select! {
        () = shutdown_signal(&mut terminate, &mut interrupt) => None,
        ended = tasks.join_next() => ended,
    };
    shutdown.cancel();
    let ended = async { while tasks.join_next().await.is_some() {} };
    if timeout(SHUTDOWN_TIMEOUT, ended).await.is_err() {
        tracing::warn!("servers did not stop in time");
    }
    // Not part of the wait above, which an unfinished API request can use up.
    let close = async {
        save_counters(&agents).await;
        // Also waits for an enrollment that is being saved.
        store.close().await;
    };
    if timeout(SHUTDOWN_TIMEOUT, close).await.is_err() {
        tracing::warn!("the database was not closed in time");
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

async fn save_counters_regularly(agents: Arc<AgentDirectory>, shutdown: CancellationToken) {
    let wait = || shutdown.run_until_cancelled(sleep(SAVE_COUNTERS_INTERVAL));
    while wait().await.is_some() {
        save_counters(&agents).await;
    }
}

/// A failure is only logged: the counters stay in memory for the next time.
async fn save_counters(agents: &AgentDirectory) {
    if let Err(err) = agents.save_counters().await {
        tracing::error!(error = ?err, "saving message counters failed");
    }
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
