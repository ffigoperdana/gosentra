//! `gosentra serve`: runs the servers until a shutdown signal.

use std::error::Error;
use std::future::{Future, IntoFuture};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use gosentra_ingest::{AgentDirectory, Authd, AuthdConfig, Remoted, RemotedConfig};
use gosentra_store::{BatchLimits, run_batcher};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinSet};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::cli::{ServeArgs, create_private_dir, read_master_key};
use crate::metrics;
use crate::pipeline::{Pipeline, WAITING_ROWS};
use crate::spike::{self, SpikeState};
use crate::status::{self, Status};

/// Time to stop: at most 5 seconds in which the agent sessions are drained, and
/// the rest to store what they have brought in.
const STOP_TIMEOUT: Duration = Duration::from_secs(6);
/// Time to count the lines that are not stored by then.
const COUNT_TIMEOUT: Duration = Duration::from_secs(1);
/// Time to save the state and close the database after that. All together stay
/// below the 10 seconds after which `docker stop` kills the process.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs the servers until a shutdown signal. Fails if any of them cannot start
/// or ends by itself.
pub async fn serve(args: ServeArgs) -> Result<(), Box<dyn Error>> {
    // Installed first: as PID 1 the process would otherwise ignore SIGTERM.
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    let vlogs = args.vlogs()?;
    let geoip = Arc::new(args.geoip()?);
    let (sources, proxies) = (args.sources()?, args.proxies());
    let recorder = metrics::install()?;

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
    let idle_timeout = args.idle_timeout();
    let remoted_cfg = RemotedConfig {
        addr: args.remoted_addr,
        probe_rsync_no_data: args.probe_rsync_no_data,
        queue: args.queue_limits(),
        idle_timeout,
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
    // The last run may have ended without a shutdown.
    status::save_nobody_connected(&store).await;
    tracing::info!(
        authd = %authd.local_addr(),
        remoted = %remoted.local_addr(),
        spike_api = %api.local_addr()?,
        agents = agents.list().len(),
        "gosentra started"
    );

    let handle = remoted.handle();
    let state = SpikeState::new(handle.clone(), agents.clone());
    let app = spike::router(state.clone()).merge(metrics::router(recorder, handle.clone()));
    let pipeline = Pipeline::new(sources, proxies, geoip.clone(), state);
    let status = Status {
        store: store.clone(),
        agents: agents.clone(),
        remoted: handle,
        idle_timeout,
        geoip,
    };
    let (row_sender, rows) = mpsc::channel(WAITING_ROWS);
    let (shutdown, give_up) = (CancellationToken::new(), CancellationToken::new());

    // The servers and the status end on `shutdown`. The pipeline and the batcher
    // follow as soon as nothing more can come, and on `give_up` at the latest.
    let mut tasks = JoinSet::new();
    tasks.spawn(drops_nothing(serve_api(api, app, shutdown.clone())));
    tasks.spawn(drops_nothing(authd.run(shutdown.clone())));
    tasks.spawn(drops_nothing(remoted.run(shutdown.clone())));
    tasks.spawn(drops_nothing(status.run(shutdown.clone())));
    tasks.spawn(pipeline.run(events, row_sender, give_up.clone()));
    let batcher = run_batcher(rows, vlogs, BatchLimits::default(), give_up.clone());
    tasks.spawn(async { batcher.await.unsent });

    let signal = shutdown_signal(&mut terminate, &mut interrupt);
    let ended = supervise(tasks, signal, shutdown, give_up).await;

    let close = async {
        status::save_nobody_connected(&store).await;
        status::save_counters(&agents).await;
        // Also waits for an enrollment that is being saved.
        store.close().await;
    };
    if timeout(CLOSE_TIMEOUT, close).await.is_err() {
        tracing::warn!("the database was not closed in time");
    }
    ended?;
    tracing::info!("gosentra stopped");
    Ok(())
}

async fn shutdown_signal(terminate: &mut Signal, interrupt: &mut Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    tracing::info!("shutting down");
}

/// Makes `task` one for [`supervise`].
async fn drops_nothing(task: impl Future<Output = ()>) -> u64 {
    task.await;
    0
}

/// Stops at once on `shutdown`: a request that is not finished, or a connection
/// that is kept open, must not use up the time that the agents need.
async fn serve_api(listener: TcpListener, app: Router, shutdown: CancellationToken) {
    let serving = axum::serve(listener, app).into_future();
    if let Some(Err(err)) = shutdown.run_until_cancelled(serving).await {
        tracing::error!(error = ?err, "spike api failed");
    }
}

/// Runs the `tasks` until `signal`, and then ends them. Each returns how many
/// log lines it had to drop at the end. Fails if a task panics or ends before
/// the signal.
///
/// Cancels `shutdown` first. If that does not end the tasks in time, it cancels
/// `give_up`, after which they only count what is left.
async fn supervise(
    mut tasks: JoinSet<u64>,
    signal: impl Future<Output = ()>,
    shutdown: CancellationToken,
    give_up: CancellationToken,
) -> Result<(), String> {
    let mut ended = Vec::new();
    tokio::select! {
        () = signal => {}
        Some(early) = tasks.join_next() => ended.push(early),
    }
    let mut failure = None;
    if !ended.is_empty() {
        tracing::error!("a server task ended by itself, shutting down");
        failure = Some("a server task ended unexpectedly".to_owned());
    }

    shutdown.cancel();
    if timeout(STOP_TIMEOUT, join_all(&mut tasks, &mut ended))
        .await
        .is_err()
    {
        give_up.cancel();
        let counted = timeout(COUNT_TIMEOUT, join_all(&mut tasks, &mut ended));
        if counted.await.is_err() {
            tracing::warn!(tasks = tasks.len(), "servers did not stop in time");
        }
    }

    let mut dropped = 0;
    for task in ended {
        match task {
            Ok(lines) => dropped += lines,
            Err(err) => failure = Some(format!("a server task failed: {err}")),
        }
    }
    if dropped > 0 {
        tracing::error!(
            lines = dropped,
            "log lines were dropped, VictoriaLogs did not store them before the shutdown"
        );
    }
    failure.map_or(Ok(()), Err)
}

/// Loses nothing if the call is dropped.
async fn join_all(tasks: &mut JoinSet<u64>, ended: &mut Vec<Result<u64, JoinError>>) {
    while let Some(task) = tasks.join_next().await {
        ended.push(task);
    }
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};

    use tokio::time::{Instant, sleep};

    use super::*;
    use crate::testutil::{capture_logs, logged};

    /// What `supervise` does with a set of tasks on a clock that jumps ahead
    /// whenever all of them wait.
    struct Run {
        tasks: JoinSet<u64>,
        shutdown: CancellationToken,
        give_up: CancellationToken,
        started: Instant,
    }

    impl Run {
        fn new() -> Run {
            capture_logs();
            Run {
                tasks: JoinSet::new(),
                shutdown: CancellationToken::new(),
                give_up: CancellationToken::new(),
                started: Instant::now(),
            }
        }

        async fn supervise(&mut self, signal: impl Future<Output = ()>) -> Result<(), String> {
            let tasks = std::mem::take(&mut self.tasks);
            let (shutdown, give_up) = (self.shutdown.clone(), self.give_up.clone());
            let ended = supervise(tasks, signal, shutdown, give_up).await;
            assert!(self.shutdown.is_cancelled());
            ended
        }

        /// Seconds since the start.
        fn elapsed(&self) -> f32 {
            self.started.elapsed().as_secs_f32()
        }
    }

    fn dropped() -> Vec<String> {
        logged("log lines were dropped")
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_given_up_if_the_tasks_end_in_time() {
        let mut run = Run::new();
        let shutdown = run.shutdown.clone();
        run.tasks.spawn(async move {
            shutdown.cancelled().await;
            sleep(Duration::from_millis(5_900)).await;
            0
        });
        let ended = run.supervise(sleep(Duration::from_secs(60))).await;
        assert_eq!(ended, Ok(()));
        assert!((65.9..66.0).contains(&run.elapsed()), "{}", run.elapsed());
        assert!(!run.give_up.is_cancelled());
        assert_eq!(dropped(), [""; 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_left_after_six_seconds_is_counted() {
        let mut run = Run::new();
        for lines in [40, 2] {
            let give_up = run.give_up.clone();
            run.tasks.spawn(async move {
                give_up.cancelled().await;
                sleep(Duration::from_millis(500)).await;
                lines
            });
        }
        assert_eq!(run.supervise(ready(())).await, Ok(()));
        assert!((6.5..6.6).contains(&run.elapsed()), "{}", run.elapsed());
        let dropped = dropped();
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert!(dropped[0].contains("ERROR"), "{dropped:?}");
        assert!(dropped[0].contains("lines=42"), "{dropped:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_does_not_end_is_left_behind() {
        let mut run = Run::new();
        run.tasks.spawn(pending());
        run.tasks.spawn(ready(7));
        // Both are there before the signal, so the one that ends does so early.
        assert!(run.supervise(pending()).await.is_err());
        assert!((7.0..7.1).contains(&run.elapsed()), "{}", run.elapsed());
        assert_eq!(logged("did not stop in time").len(), 1);
        assert!(dropped()[0].contains("lines=7"), "{:?}", dropped());
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_panics_ends_the_others() {
        for after_signal in [false, true] {
            let mut run = Run::new();
            let shutdown = run.shutdown.clone();
            run.tasks.spawn(async move {
                if after_signal {
                    shutdown.cancelled().await;
                }
                panic!("a bug");
            });
            let shutdown = run.shutdown.clone();
            run.tasks.spawn(async move {
                shutdown.cancelled().await;
                0
            });
            let signal = async {
                if !after_signal {
                    pending::<()>().await;
                }
            };
            let err = run.supervise(signal).await.unwrap_err();
            assert!(err.contains("panicked"), "{err}");
            assert!(run.elapsed() < 0.1, "{}", run.elapsed());
        }
    }
}
