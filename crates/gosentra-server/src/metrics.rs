//! What Prometheus reads at `/metrics`.

use std::fs;
use std::path::{Path, PathBuf};

use axum::Router;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::get;
use gosentra_ingest::RemotedHandle;
use metrics::{counter, describe_counter, describe_gauge, gauge};
use metrics_exporter_prometheus::{BuildError, PrometheusBuilder, PrometheusHandle};

use crate::pipeline;

/// The Prometheus text format.
const CONTENT: &str = "text/plain; version=0.0.4; charset=utf-8";

const QUEUE_BYTES: &str = "gosentra_queue_bytes";
const RESIDENT_BYTES: &str = "process_resident_memory_bytes";
const CGROUP_PEAK_BYTES: &str = "gosentra_cgroup_memory_peak_bytes";

/// Collects the metrics of the whole process from now on.
pub fn install() -> Result<PrometheusHandle, BuildError> {
    let handle = PrometheusBuilder::new().install_recorder()?;
    describe();
    Ok(handle)
}

fn describe() {
    for (name, meaning) in [
        (
            "gosentra_events_received_total",
            "Events from agents, by queue",
        ),
        (
            "gosentra_events_ignored_total",
            "Events of kinds that are not stored, by queue",
        ),
        (
            "gosentra_events_stored_total",
            "Log lines that VictoriaLogs stored, by source",
        ),
        ("gosentra_events_dropped_total", "Events lost, by reason"),
        (
            "gosentra_decode_failures_total",
            "Log lines stored without fields because their decoder could not read them",
        ),
        (
            "gosentra_src_ip_is_proxy_total",
            "Log lines that name a trusted proxy instead of the client",
        ),
        (
            "gosentra_messages_refused_total",
            "Messages from agents that were not accepted, by reason",
        ),
        (
            "gosentra_connections_refused_total",
            "Connections refused because there were too many, by listener",
        ),
        (
            "gosentra_vlogs_retries_total",
            "Batches sent to VictoriaLogs again",
        ),
    ] {
        describe_counter!(name, meaning);
    }
    for (name, meaning) in [
        (
            "gosentra_vlogs_up",
            "Whether VictoriaLogs answered the last request to store lines. Without lines there \
             is no request: it is 0 after the start until lines come in, and stays 1 if \
             VictoriaLogs stops while none do",
        ),
        ("gosentra_agents", "Enrolled agents, by status"),
        (
            QUEUE_BYTES,
            "Room taken by events that are not stored yet, of --event-queue-bytes",
        ),
        (RESIDENT_BYTES, "Memory that the process has in use"),
        (
            CGROUP_PEAK_BYTES,
            "Most memory that the cgroup of the process (its service or container) has used, \
             with the page cache",
        ),
    ] {
        describe_gauge!(name, meaning);
    }
    // Without a loss there would be no series, as if nobody counted.
    for reason in drop_reasons() {
        counter!("gosentra_events_dropped_total", "reason" => reason).increment(0);
    }
}

/// Every reason for which an event can be lost. Some are there more than once.
fn drop_reasons() -> impl Iterator<Item = &'static str> {
    gosentra_ingest::DROP_REASONS
        .into_iter()
        .chain([pipeline::DROP_REASON])
        .chain(gosentra_store::DROP_REASONS)
}

pub fn router(handle: PrometheusHandle, remoted: RemotedHandle) -> Router {
    Router::new()
        .route("/metrics", get(render))
        .with_state((handle, remoted))
}

async fn render(
    State((handle, remoted)): State<(PrometheusHandle, RemotedHandle)>,
) -> impl IntoResponse {
    gauge!(QUEUE_BYTES).set(remoted.queue_bytes() as f64);
    // None of these files is on a disk, so reading them does not block.
    let status = fs::read_to_string("/proc/self/status");
    if let Some(bytes) = status.ok().as_deref().and_then(resident_bytes) {
        gauge!(RESIDENT_BYTES).set(bytes as f64);
    }
    let cgroups = fs::read_to_string("/proc/self/cgroup");
    let peak_file = cgroups.ok().as_deref().and_then(peak_file);
    // Not there in the root of all cgroups.
    let peak = peak_file.and_then(|file| fs::read_to_string(file).ok());
    if let Some(bytes) = peak.and_then(|peak| peak.trim().parse::<u64>().ok()) {
        gauge!(CGROUP_PEAK_BYTES).set(bytes as f64);
    }
    ([(CONTENT_TYPE, CONTENT)], handle.render())
}

/// The file with the most memory that the cgroup of the process has used, by
/// the text of `/proc/self/cgroup`.
fn peak_file(cgroups: &str) -> Option<PathBuf> {
    let path = cgroups.lines().find_map(|line| line.strip_prefix("0::/"))?;
    // A cgroup outside of the visible ones.
    if path.split('/').any(|part| part == "..") {
        return None;
    }
    let cgroup = Path::new("/sys/fs/cgroup").join(path);
    Some(cgroup.join("memory.peak"))
}

/// The resident memory in the text of `/proc/self/status`.
fn resident_bytes(status: &str) -> Option<u64> {
    let mut lines = status.lines();
    let size = lines.find_map(|line| line.strip_prefix("VmRSS:"))?;
    let kib: u64 = size.trim().strip_suffix(" kB")?.parse().ok()?;
    kib.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;
    use crate::testutil::{Metrics, Server, value_of, within};

    async fn get(metrics: &Metrics, server: &Server) -> String {
        let router = router(metrics.0.handle(), server.handle.clone());
        let request = Request::get("/metrics").body(Body::empty()).unwrap();
        let response = router.oneshot(request).await.unwrap();
        let content_type = &response.headers()[CONTENT_TYPE];
        assert_eq!(content_type, "text/plain; version=0.0.4; charset=utf-8");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn metrics_include_memory() {
        let metrics = Metrics::new();
        let _recorder = metrics::set_default_local_recorder(&metrics.0);
        let (server, _events) = Server::start().await;
        let text = get(&metrics, &server).await;
        let resident = value_of(&text, "process_resident_memory_bytes").unwrap();
        // The unit is bytes.
        assert!(resident > 1_000_000.0, "{resident}");
        let peak = value_of(&text, "gosentra_cgroup_memory_peak_bytes");
        let cgroups = fs::read_to_string("/proc/self/cgroup").unwrap();
        let has_file = peak_file(&cgroups).is_some_and(|file| file.exists());
        assert_eq!(peak.is_some(), has_file);
        assert!(peak.is_none_or(|peak| peak > 1_000_000.0), "{peak:?}");
    }

    #[test]
    fn memory_peak_is_that_of_the_own_cgroup() {
        let file = |cgroups| peak_file(cgroups);
        // In a container.
        let root = Path::new("/sys/fs/cgroup/memory.peak");
        assert_eq!(file("0::/\n").as_deref(), Some(root));
        // Under systemd, where the root would include all other services.
        let service = "/sys/fs/cgroup/system.slice/gosentra.service/memory.peak";
        let service = Some(Path::new(service));
        let cgroup = "0::/system.slice/gosentra.service\n";
        assert_eq!(file(cgroup).as_deref(), service);
        // Next to controllers of the first version.
        let hybrid = format!("4:memory:/user.slice\n1:name=systemd:/a\n{cgroup}");
        assert_eq!(file(&hybrid).as_deref(), service);
        // The last one is outside of what the process can see.
        for unknown in ["", "4:memory:/user.slice\n", "0::\n", "0::/../other\n"] {
            assert_eq!(file(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn resident_memory_is_read_from_the_status() {
        let status = "Name:\tgosentra\nVmHWM:\t  300 kB\nVmRSS:\t  123456 kB\nThreads:\t3\n";
        assert_eq!(resident_bytes(status), Some(123_456 * 1024));
        for unknown in ["", "VmRSS:\n", "VmRSS:\t12 MB\n", "VmRSS:\tmany kB\n"] {
            assert_eq!(resident_bytes(unknown), None, "{unknown:?}");
        }
    }

    #[tokio::test]
    async fn queue_bytes_are_read_when_asked() {
        let metrics = Metrics::new();
        let _recorder = metrics::set_default_local_recorder(&metrics.0);
        let (server, mut events) = Server::start().await;
        let queue_bytes = |text: &str| value_of(text, "gosentra_queue_bytes");
        assert_eq!(queue_bytes(&get(&metrics, &server).await), Some(0.0));
        let mut agent = server.agent("web01").await;
        agent.send("1:/srv/a.log:hello").await;
        let event = within(events.recv()).await.unwrap();
        assert_eq!(queue_bytes(&get(&metrics, &server).await), Some(527.0));
        drop(event);
        assert_eq!(queue_bytes(&get(&metrics, &server).await), Some(0.0));
    }

    #[test]
    fn no_loss_is_shown_as_zero() {
        let metrics = Metrics::new();
        metrics::with_local_recorder(&metrics.0, describe);
        // One from each crate that counts.
        for reason in ["malformed", "rejected", "shutdown"] {
            let series = format!("gosentra_events_dropped_total{{reason=\"{reason}\"}}");
            assert_eq!(metrics.get(&series), Some(0.0), "{reason}");
        }
        let text = metrics.0.handle().render();
        let help = "# HELP gosentra_events_dropped_total ";
        assert!(text.contains(help), "{text}");
    }
}
