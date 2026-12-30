//! `gosentra serve`: runs the servers until a shutdown signal.

use std::error::Error;
use std::future::{Future, IntoFuture};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use gosentra_ingest::{AgentDirectory, Authd, AuthdConfig, IngestEvent, Remoted, RemotedConfig};
use gosentra_store::{BatchLimits, VlogsClient, run_batcher};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc;
use tokio::task::{Id, JoinError, JoinSet};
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
    let mut tasks = Tasks::default();
    let shutdown = tasks.shutdown.clone();
    tasks.all.spawn(serve_api(api, app, shutdown.clone()));
    tasks.all.spawn(authd.run(shutdown.clone()));
    tasks.all.spawn(status.run(shutdown));
    tasks.spawn_lines(remoted, events, pipeline, vlogs);

    let signal = shutdown_signal(&mut terminate, &mut interrupt);
    let ended = supervise(tasks, signal).await;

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

/// Stops at once on `shutdown`: a request that is not finished, or a connection
/// that is kept open, must not use up the time that the agents need.
async fn serve_api(listener: TcpListener, app: Router, shutdown: CancellationToken) {
    let serving = axum::serve(listener, app).into_future();
    if let Some(Err(err)) = shutdown.run_until_cancelled(serving).await {
        tracing::error!(error = ?err, "spike api failed");
    }
}

/// What the server runs.
#[derive(Default)]
struct Tasks {
    all: JoinSet<()>,
    /// Those that hold log lines. If one panics, nobody counts its lines.
    with_lines: Vec<Id>,
    /// Ends the tasks. Those that hold lines first wait until no more can come.
    shutdown: CancellationToken,
    /// Makes them only count the lines that are left.
    give_up: CancellationToken,
    /// The log lines lost in the shutdown, as far as they are counted.
    lost: Arc<AtomicU64>,
}

impl Tasks {
    /// Runs all that the log lines pass on their way from the agents to
    /// VictoriaLogs.
    fn spawn_lines(
        &mut self,
        remoted: Remoted,
        events: mpsc::UnboundedReceiver<IngestEvent>,
        pipeline: Pipeline,
        vlogs: VlogsClient,
    ) {
        let (lost, remoted) = (self.lost.clone(), remoted.run(self.shutdown.clone()));
        let remoted = async move {
            lost.fetch_add(remoted.await, Ordering::Relaxed);
        };
        let (row_sender, rows) = mpsc::channel(WAITING_ROWS);
        let give_up = &self.give_up;
        // Counts while it goes on, as it may have the whole event queue to count.
        let pipeline = pipeline.run(events, row_sender, give_up.clone(), self.lost.clone());
        let batcher = run_batcher(rows, vlogs, BatchLimits::default(), give_up.clone());
        let lost = self.lost.clone();
        let batcher = async move {
            lost.fetch_add(batcher.await.unsent, Ordering::Relaxed);
        };
        self.with_lines = vec![
            self.all.spawn(remoted).id(),
            self.all.spawn(pipeline).id(),
            self.all.spawn(batcher).id(),
        ];
    }
}

/// Runs the `tasks` until `signal`, and then ends them. Reports the log lines
/// that they lose with that. Fails if a task panics or ends before the signal.
async fn supervise(mut tasks: Tasks, signal: impl Future<Output = ()>) -> Result<(), String> {
    let mut ended = Vec::new();
    tokio::select! {
        () = signal => {}
        Some(early) = tasks.all.join_next() => ended.push(early),
    }
    let ended_early = !ended.is_empty();
    if ended_early {
        tracing::error!("a server task ended by itself, shutting down");
    }

    tasks.shutdown.cancel();
    if timeout(STOP_TIMEOUT, join_all(&mut tasks.all, &mut ended))
        .await
        .is_err()
    {
        tasks.give_up.cancel();
        let counted = timeout(COUNT_TIMEOUT, join_all(&mut tasks.all, &mut ended));
        if counted.await.is_err() {
            tracing::warn!(
                tasks = tasks.all.len(),
                "servers did not stop in time, not all lines that they lost are counted"
            );
        }
    }

    let mut all_counted = tasks.all.is_empty();
    let mut failures = Vec::new();
    for err in ended.into_iter().filter_map(Result::err) {
        let mut failure = format!("a server task failed: {err}");
        if tasks.with_lines.contains(&err.id()) {
            all_counted = false;
            failure += ", queued lines were lost and are not counted";
        }
        failures.push(failure);
    }
    if ended_early && failures.is_empty() {
        failures.push("a server task ended unexpectedly".to_owned());
    }

    let lines = tasks.lost.load(Ordering::Relaxed);
    if lines > 0 && all_counted {
        tracing::error!(
            lines,
            "log lines were dropped, VictoriaLogs did not store them before the shutdown"
        );
    } else if lines > 0 {
        tracing::error!(
            lines,
            "at least {lines} log lines were dropped, VictoriaLogs did not store them before \
             the shutdown"
        );
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// Loses nothing if the call is dropped.
async fn join_all(tasks: &mut JoinSet<()>, ended: &mut Vec<Result<(), JoinError>>) {
    while let Some(task) = tasks.join_next().await {
        ended.push(task);
    }
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};

    use axum::http::StatusCode;
    use gosentra_decode::{GeoIp, SourceMap, TrustedProxies};
    use gosentra_ingest::QueueLimits;
    use tokio::time::{Instant, advance, sleep};

    use super::*;
    use crate::fake_vlogs::FakeVlogs;
    use crate::testutil::{
        Metrics, Server, capture_logs, freeze_clock, logged, real_sleep, until, within,
    };

    /// What `supervise` does with a set of tasks on a clock that jumps ahead
    /// whenever all of them wait.
    struct Run {
        tasks: Tasks,
        started: Instant,
    }

    impl Run {
        fn new() -> Run {
            capture_logs();
            Run {
                tasks: Tasks::default(),
                started: Instant::now(),
            }
        }

        async fn supervise(&mut self, signal: impl Future<Output = ()>) -> Result<(), String> {
            let tasks = std::mem::take(&mut self.tasks);
            let shutdown = tasks.shutdown.clone();
            let ended = supervise(tasks, signal).await;
            assert!(shutdown.is_cancelled());
            ended
        }

        /// Seconds since the start.
        fn elapsed(&self) -> f32 {
            self.started.elapsed().as_secs_f32()
        }
    }

    /// The only report of dropped lines.
    fn dropped() -> String {
        let mut dropped = logged("log lines were dropped");
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        dropped.remove(0)
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_given_up_if_the_tasks_end_in_time() {
        let mut run = Run::new();
        let (shutdown, give_up) = (run.tasks.shutdown.clone(), run.tasks.give_up.clone());
        run.tasks.all.spawn(async move {
            shutdown.cancelled().await;
            sleep(Duration::from_millis(5_900)).await;
        });
        let ended = run.supervise(sleep(Duration::from_secs(60))).await;
        assert_eq!(ended, Ok(()));
        assert!((65.9..66.0).contains(&run.elapsed()), "{}", run.elapsed());
        assert!(!give_up.is_cancelled());
        assert_eq!(logged("lines were dropped"), [""; 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_left_after_six_seconds_is_counted() {
        let mut run = Run::new();
        for lines in [40, 2] {
            let (give_up, lost) = (run.tasks.give_up.clone(), run.tasks.lost.clone());
            run.tasks.all.spawn(async move {
                give_up.cancelled().await;
                sleep(Duration::from_millis(500)).await;
                lost.fetch_add(lines, Ordering::Relaxed);
            });
        }
        assert_eq!(run.supervise(ready(())).await, Ok(()));
        assert!((6.5..6.6).contains(&run.elapsed()), "{}", run.elapsed());
        let dropped = dropped();
        assert!(dropped.contains("ERROR"), "{dropped}");
        assert!(dropped.contains("lines=42"), "{dropped}");
        assert!(!dropped.contains("at least"), "{dropped}");
    }

    /// It may have counted only some of its lines.
    #[tokio::test(start_paused = true)]
    async fn a_task_that_does_not_end_is_left_behind() {
        let mut run = Run::new();
        let lost = run.tasks.lost.clone();
        run.tasks.all.spawn(async move {
            lost.fetch_add(7, Ordering::Relaxed);
            pending().await
        });
        assert_eq!(run.supervise(ready(())).await, Ok(()));
        assert!((7.0..7.1).contains(&run.elapsed()), "{}", run.elapsed());
        assert_eq!(logged("did not stop in time").len(), 1);
        let dropped = dropped();
        assert!(dropped.contains("lines=7"), "{dropped}");
        assert!(dropped.contains("at least 7 log lines"), "{dropped}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_panics_ends_the_others() {
        for after_signal in [false, true] {
            let mut run = Run::new();
            let shutdown = run.tasks.shutdown.clone();
            run.tasks.all.spawn(async move {
                if after_signal {
                    shutdown.cancelled().await;
                }
                panic!("a bug");
            });
            let shutdown = run.tasks.shutdown.clone();
            run.tasks
                .all
                .spawn(async move { shutdown.cancelled().await });
            let signal = async {
                if !after_signal {
                    pending::<()>().await;
                }
            };
            let err = run.supervise(signal).await.unwrap_err();
            assert!(err.contains("panicked"), "{err}");
            assert!(!err.contains("lines"), "{err}");
            assert!(run.elapsed() < 0.1, "{}", run.elapsed());
        }
    }

    /// Only a failure makes systemd start the service again.
    #[tokio::test(start_paused = true)]
    async fn a_task_that_ends_before_the_signal_is_a_failure() {
        let mut run = Run::new();
        run.tasks.all.spawn(ready(()));
        let shutdown = run.tasks.shutdown.clone();
        run.tasks
            .all
            .spawn(async move { shutdown.cancelled().await });
        let err = run.supervise(pending()).await.unwrap_err();
        assert_eq!(err, "a server task ended unexpectedly");
        assert!(run.elapsed() < 0.1, "{}", run.elapsed());
        assert_eq!(logged("a server task ended by itself").len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_panic_that_loses_lines_says_so() {
        let mut run = Run::new();
        let lost = run.tasks.lost.clone();
        let with_lines = run.tasks.all.spawn(async { panic!("a bug") });
        run.tasks.with_lines.push(with_lines.id());
        let shutdown = run.tasks.shutdown.clone();
        run.tasks.all.spawn(async move {
            shutdown.cancelled().await;
            lost.fetch_add(3, Ordering::Relaxed);
            // Must not hide the other one.
            panic!("another bug");
        });
        let err = run.supervise(pending()).await.unwrap_err();
        assert!(err.contains("a bug"), "{err}");
        assert!(err.contains("another bug"), "{err}");
        let uncounted = "queued lines were lost and are not counted";
        assert_eq!(err.matches(uncounted).count(), 1, "{err}");
        assert!(dropped().contains("at least 3 log lines"), "{}", dropped());
    }

    /// The way from the agents to `vlogs`, as [`serve`] sets it up.
    async fn lines_to(vlogs: &FakeVlogs, queue: QueueLimits) -> (Tasks, Server) {
        let (server, remoted, events) = Server::bind(queue).await;
        let pipeline = Pipeline::new(
            SourceMap::new(&[]).unwrap(),
            TrustedProxies::new(Vec::new()),
            Arc::new(GeoIp::open(None, None).unwrap()),
            SpikeState::new(server.handle.clone(), server.agents.clone()),
        );
        let mut tasks = Tasks::default();
        let vlogs = VlogsClient::new(&vlogs.url).unwrap();
        tasks.spawn_lines(remoted, events, pipeline, vlogs);
        (tasks, server)
    }

    /// Stops `tasks`, with a clock that runs about 10 times as fast. Returns
    /// how long that took on this clock.
    async fn stop(tasks: Tasks) -> Duration {
        let started = Instant::now();
        let stopped = tokio::spawn(supervise(tasks, ready(())));
        while !stopped.is_finished() {
            advance(Duration::from_millis(10)).await;
            real_sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(stopped.await.unwrap(), Ok(()));
        started.elapsed()
    }

    /// The sum of all reasons.
    fn counted(metrics: &Metrics) -> u64 {
        let text = metrics.0.handle().render();
        let dropped = text
            .lines()
            .filter(|line| line.starts_with("gosentra_events_dropped_total{"));
        dropped
            .map(|line| line.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
            .sum()
    }

    #[tokio::test]
    async fn lines_lost_by_cut_sessions_are_in_the_total() {
        let metrics = Metrics::new();
        let _recorder = ::metrics::set_default_local_recorder(&metrics.0);
        let vlogs = FakeVlogs::start(None).await;
        // Room for 7 short lines.
        let queue = QueueLimits {
            bytes: 4096,
            bytes_per_agent: 4096,
        };
        let (tasks, server) = lines_to(&vlogs, queue).await;
        let mut busy = server.agent("web01").await;
        let mut waiting = server.agent("web02").await;
        let _clock = freeze_clock();
        let busy = tokio::spawn(async move {
            loop {
                for _ in 0..20 {
                    if busy.try_send("1:/srv/a.log:hello").await.is_err() {
                        return;
                    }
                }
                real_sleep(Duration::from_millis(1)).await;
            }
        });
        let handle = server.handle.clone();
        until(|| handle.queue_bytes() > 7 * 512).await;
        // It gets no room, so its line is neither queued nor acknowledged.
        waiting.send("1:/srv/a.log:hello").await;
        until(|| handle.sessions().len() == 2).await;

        let took = stop(tasks).await;
        assert!((6.0..7.0).contains(&took.as_secs_f32()), "{took:?}");
        within(busy).await.unwrap();
        assert_eq!(logged("cut before they were drained").len(), 1);
        let counted = counted(&metrics);
        // What was queued, the line of the waiting agent, and those that the
        // cut session had read.
        assert!(counted > 7 + 1 + 1, "{counted}");
        let dropped = dropped();
        assert!(
            dropped.ends_with(&format!(" lines={counted}")),
            "{counted}: {dropped}"
        );
        assert!(!dropped.contains("at least"), "{dropped}");
    }

    #[tokio::test]
    async fn a_line_lost_by_a_session_alone_is_in_the_total() {
        let metrics = Metrics::new();
        let _recorder = ::metrics::set_default_local_recorder(&metrics.0);
        let vlogs = FakeVlogs::start(Some(StatusCode::OK)).await;
        let (tasks, server) = lines_to(&vlogs, QueueLimits::default()).await;
        let mut first = server.agent("web01").await;
        let _clock = freeze_clock();
        first.send("1:/srv/a.log:stored").await;
        until(|| server.handle.queue_bytes() > 0).await;
        // Has to wait until the first connection is drained, which it is not
        // while the clock stands still.
        let mut second = server.connect_again(&first).await;
        second.send("1:/srv/a.log:lost").await;
        first.closed().await;

        let took = stop(tasks).await;
        assert!(took < Duration::from_secs(5), "{took:?}");
        let rows = vlogs.rows();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["_msg"], "stored");
        assert_eq!(counted(&metrics), 1);
        assert!(dropped().ends_with(" lines=1"), "{}", dropped());
    }
}
