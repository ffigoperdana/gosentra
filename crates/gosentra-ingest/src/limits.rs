//! Limits on what peers can use up: connections of those that have not proven
//! who they are, and lines in the log.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// How many warnings of one kind are logged per [`LOG_PERIOD`].
const LOG_BURST: u32 = 10;
const LOG_PERIOD: Duration = Duration::from_secs(60);

/// Room for a limited number of connections, in total and per client address.
pub(crate) struct Slots {
    total: usize,
    per_ip: usize,
    taken: Arc<Mutex<Taken>>,
}

#[derive(Default)]
struct Taken {
    total: usize,
    /// Only addresses that hold a slot, so that it cannot grow beyond `total`.
    by_ip: HashMap<IpAddr, usize>,
}

/// Given back on drop.
pub(crate) struct Slot {
    taken: Arc<Mutex<Taken>>,
    ip: IpAddr,
}

impl Slots {
    pub(crate) fn new(total: usize, per_ip: usize) -> Slots {
        Slots {
            total,
            per_ip,
            taken: Arc::default(),
        }
    }

    /// `None` if `ip`, or all addresses together, hold as many as allowed.
    pub(crate) fn try_take(&self, ip: IpAddr) -> Option<Slot> {
        // A dual-stack listener sees IPv4 peers as IPv4-mapped IPv6 addresses.
        let ip = ip.to_canonical();
        let mut taken = lock(&self.taken);
        let held = taken.by_ip.get(&ip).copied().unwrap_or(0);
        if taken.total >= self.total || held >= self.per_ip {
            return None;
        }
        taken.total += 1;
        taken.by_ip.insert(ip, held + 1);
        Some(Slot {
            taken: self.taken.clone(),
            ip,
        })
    }

    /// How many addresses hold a slot.
    #[cfg(test)]
    fn addresses(&self) -> usize {
        lock(&self.taken).by_ip.len()
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut taken = lock(&self.taken);
        taken.total -= 1;
        if let Some(held) = taken.by_ip.get_mut(&self.ip) {
            *held -= 1;
            if *held == 0 {
                taken.by_ip.remove(&self.ip);
            }
        }
    }
}

/// Lets a caller log at most `burst` times in each period of `per`.
#[derive(Debug)]
pub struct LogLimiter {
    burst: u32,
    per: Duration,
    window: Mutex<Window>,
}

#[derive(Debug, Default)]
struct Window {
    /// `None` until the first call.
    start: Option<Instant>,
    used: u32,
    suppressed: u64,
}

/// With the limit that all log lines here have.
impl Default for LogLimiter {
    fn default() -> LogLimiter {
        LogLimiter::new(LOG_BURST, LOG_PERIOD)
    }
}

impl LogLimiter {
    pub fn new(burst: u32, per: Duration) -> LogLimiter {
        LogLimiter {
            burst,
            per,
            window: Mutex::default(),
        }
    }

    /// Returns how many calls have been refused since the last permit if the
    /// caller may log, and `None` if it must stay silent.
    pub fn allow(&self) -> Option<u64> {
        let now = Instant::now();
        let mut window = lock(&self.window);
        if window.start.is_none_or(|start| now - start >= self.per) {
            window.start = Some(now);
            window.used = 0;
        }
        if window.used < self.burst {
            window.used += 1;
            Some(std::mem::take(&mut window.suppressed))
        } else {
            window.suppressed += 1;
            None
        }
    }
}

/// The warnings and errors that peers can cause as often as they like, each kind
/// limited on its own.
#[derive(Default)]
pub(crate) struct LogLimits {
    pub(crate) bad_connection: LogLimiter,
    pub(crate) bad_message: LogLimiter,
    pub(crate) refused_enrollment: LogLimiter,
    pub(crate) refused_counter: LogLimiter,
    /// Not caused by one agent: if the state database fails, for example because
    /// the disk is full, it does so for each connection of all of them.
    pub(crate) store_failed: LogLimiter,
}

/// The lines about one agent that it, or whoever replays what it has sent, can
/// cause as often as it likes. Each agent has its own, so that a noisy one does
/// not hide the others.
#[derive(Debug, Default)]
pub(crate) struct AgentLogs {
    pub(crate) connected: LogLimiter,
    pub(crate) session_ended: LogLimiter,
    pub(crate) connection_failed: LogLimiter,
    pub(crate) rolled_back: LogLimiter,
    /// Something could not be sent to the agent, which ends the connection.
    pub(crate) send_failed: LogLimiter,
    pub(crate) skipped_replay: LogLimiter,
}

/// Reports a connection that got no slot. The caller closes it.
pub(crate) fn refuse_connection(listener: &'static str, peer: SocketAddr, log: &LogLimiter) {
    metrics::counter!("gosentra_connections_refused_total", "listener" => listener).increment(1);
    if let Some(suppressed) = log.allow() {
        tracing::warn!(%peer, listener, suppressed, "connection refused: too many without a key");
    }
}

/// Nothing can panic halfway through a change, so a poisoned lock is still
/// consistent.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use tokio::time::advance;

    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    #[test]
    fn slots_are_limited_per_ip_and_in_total() {
        let slots = Slots::new(3, 2);
        let _first = slots.try_take(ip(1)).unwrap();
        let _second = slots.try_take(ip(1)).unwrap();
        assert!(slots.try_take(ip(1)).is_none());
        let _third = slots.try_take(ip(2)).unwrap();
        assert!(slots.try_take(ip(3)).is_none());
    }

    #[test]
    fn slot_returns_on_drop() {
        let slots = Slots::new(1, 1);
        let slot = slots.try_take(ip(1)).unwrap();
        assert!(slots.try_take(ip(1)).is_none());
        drop(slot);
        assert_eq!(slots.addresses(), 0);
        assert!(slots.try_take(ip(1)).is_some());
    }

    #[test]
    fn mapped_ipv4_address_counts_as_the_ipv4_address() {
        let slots = Slots::new(2, 1);
        let mapped: Ipv6Addr = "::ffff:192.0.2.1".parse().unwrap();
        let _slot = slots.try_take(mapped.into()).unwrap();
        assert!(slots.try_take(ip(1)).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn log_limiter_counts_what_it_suppressed() {
        let limiter = LogLimiter::new(2, Duration::from_secs(60));
        let calls = [limiter.allow(), limiter.allow(), limiter.allow()];
        assert_eq!(calls, [Some(0), Some(0), None]);
        advance(Duration::from_secs(59)).await;
        assert_eq!(limiter.allow(), None);
        advance(Duration::from_secs(1)).await;
        assert_eq!(limiter.allow(), Some(2));
        assert_eq!(limiter.allow(), Some(0));
        assert_eq!(limiter.allow(), None);
    }
}
