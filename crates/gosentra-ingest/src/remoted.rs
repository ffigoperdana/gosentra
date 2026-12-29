//! Secure message (remoted) server: the listener and the registry of sessions.
//! `session.rs` describes the life of a connection.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use gosentra_proto::control::Keepalive;
use gosentra_proto::replay::{First, ReplayWindow, WINDOW};
use gosentra_proto::secure::MAX_PAYLOAD;
use thiserror::Error;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::directory::AgentDirectory;
use crate::dump::FrameDump;
use crate::limits::{LogLimits, Slots, refuse_connection};
use crate::queue::{EventQueue, IngestEvent, QueueLimits, QueueUsage};
use crate::session::{Outbound, Service, Session, SessionError};

/// Connections that have not proven to be from an agent, at once; further ones
/// are closed. Those that have need no limit, as there are at most two per agent.
const MAX_UNAUTHENTICATED: usize = 256;
/// How many of them may come from one address.
const MAX_PER_ADDRESS: usize = 16;
/// Pause after a failed `accept`, so running out of descriptors cannot spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
/// Time that all sessions together get to drain when the server stops.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(5);

pub struct RemotedConfig {
    pub addr: SocketAddr,
    /// Answers every global integrity check with `no_data`, which makes the
    /// agent send its full state.
    pub probe_rsync_no_data: bool,
    /// Reading from an agent pauses while its events find no room.
    pub queue: QueueLimits,
    /// A session ends when the server has waited this long for a message from
    /// the agent. A stock agent sends a keepalive every 20 seconds.
    pub idle_timeout: Duration,
    /// Where to write the first messages of each agent as hex files.
    pub dump_frames_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SendError {
    #[error("agent is not connected")]
    NotConnected,
    #[error("payload is too large")]
    TooLarge,
}

/// A connected agent. It may still be waiting for the reply to its first
/// message, or be gone while its last messages are read. In either case nothing
/// can be sent to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub agent_id: Arc<str>,
    pub peer: SocketAddr,
    /// When the connection turned out to be from the agent.
    pub connected_at: OffsetDateTime,
    /// When the newest message from the agent was read. It may have come over
    /// a newer connection, which waits for this one to be drained.
    pub last_seen_at: OffsetDateTime,
    /// What the agent last reported about itself on this connection.
    pub keepalive: Option<Keepalive>,
}

/// A bound secure message server.
pub struct Remoted {
    listener: TcpListener,
    local_addr: SocketAddr,
    service: Arc<Service>,
}

impl Remoted {
    /// Also creates `dump_frames_dir`. The receiver ends once [`Remoted::run`]
    /// has returned and all events are taken.
    pub async fn bind(
        cfg: RemotedConfig,
        agents: Arc<AgentDirectory>,
    ) -> io::Result<(Remoted, mpsc::UnboundedReceiver<IngestEvent>)> {
        let dump = cfg.dump_frames_dir.map(FrameDump::new).transpose()?;
        let listener = TcpListener::bind(cfg.addr).await?;
        let (queue, receiver) = EventQueue::new(cfg.queue);
        let remoted = Remoted {
            local_addr: listener.local_addr()?,
            listener,
            service: Arc::new(Service {
                agents,
                registry: Arc::default(),
                queue,
                idle_timeout: cfg.idle_timeout,
                probe_rsync_no_data: cfg.probe_rsync_no_data,
                dump,
                logs: LogLimits::default(),
                dropped: AtomicU64::new(0),
            }),
        };
        Ok((remoted, receiver))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn handle(&self) -> RemotedHandle {
        RemotedHandle {
            registry: self.service.registry.clone(),
            queue: self.service.queue.usage(),
        }
    }

    /// Serves agents until `shutdown` is cancelled. Then it drains the sessions
    /// for at most 5 seconds and ends those that are left.
    ///
    /// Returns how many events were lost since then and counted as dropped, for
    /// whatever reason. Nobody can read that from the metrics any more.
    pub async fn run(self, shutdown: CancellationToken) -> u64 {
        let slots = Slots::new(MAX_UNAUTHENTICATED, MAX_PER_ADDRESS);
        let connections = TaskTracker::new();
        // Of their own, so that no session stops before `lost_before` is read.
        let stopping = CancellationToken::new();
        let stop_sessions = stopping.clone().drop_guard();
        while let Some(accepted) = shutdown.run_until_cancelled(self.listener.accept()).await {
            match accepted {
                Ok((stream, peer)) => {
                    let Some(slot) = slots.try_take(peer.ip()) else {
                        refuse_connection("remoted", peer, &self.service.logs.bad_connection);
                        continue;
                    };
                    let service = self.service.clone();
                    let stopping = stopping.clone();
                    connections.spawn(async move {
                        if let Err(err) = service.serve(stream, peer, slot, &stopping).await {
                            err.log(peer, &service.logs);
                        }
                    });
                }
                Err(err) => {
                    tracing::warn!(error = ?err, "agent accept failed");
                    shutdown.run_until_cancelled(sleep(ACCEPT_RETRY)).await;
                }
            }
        }
        // Refuses new connections while the sessions are drained.
        drop(self.listener);

        let dropped = &self.service.dropped;
        let lost_before = dropped.load(Ordering::Relaxed);
        drop(stop_sessions);
        connections.close();
        if timeout(SHUTDOWN_DRAIN, connections.wait()).await.is_err() {
            let sessions = self.service.registry.cut_all();
            // Zero if only a connection without a session is still closing.
            if sessions > 0 {
                tracing::warn!(sessions, "agent sessions were cut before they were drained");
            }
            connections.wait().await;
        }
        dropped.load(Ordering::Relaxed) - lost_before
    }
}

/// Sends messages to connected agents, and tells which ones are connected and
/// how full the event queue is.
#[derive(Clone)]
pub struct RemotedHandle {
    registry: Arc<Registry>,
    queue: QueueUsage,
}

impl RemotedHandle {
    /// Queues `payload` for the agent. An agent that has stopped reading, so
    /// that too much is queued for it, is disconnected.
    pub fn send(&self, agent_id: &str, payload: Vec<u8>) -> Result<(), SendError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(SendError::TooLarge);
        }
        let session = self.registry.session(agent_id);
        let session = session.ok_or(SendError::NotConnected)?;
        if session.send(Outbound::Message(payload)) {
            Ok(())
        } else {
            Err(SendError::NotConnected)
        }
    }

    /// All connected agents, sorted by id as text.
    pub fn sessions(&self) -> Vec<SessionInfo> {
        self.registry.infos()
    }

    /// The part of [`QueueLimits::bytes`] that is taken.
    pub fn queue_bytes(&self) -> usize {
        self.queue.bytes()
    }
}

/// The connections of each agent that have proven to be from it. An agent that
/// has any is *live*.
#[derive(Default)]
pub(crate) struct Registry(Mutex<Connections>);

/// By agent id.
#[derive(Default)]
struct Connections {
    /// The sessions. One that is being drained stays until that is done, and
    /// until then no other can follow it.
    current: BTreeMap<Arc<str>, Arc<Session>>,
    /// The newest connection that waits to become the session.
    waiting: BTreeMap<Arc<str>, Waiting>,
}

struct Waiting {
    session: Arc<Session>,
    /// Whether its first message has been accepted. If not, that may be an old
    /// recording, and the connection waits for a counter reset to be found.
    is_accepted: bool,
    /// The counters of the first messages that came in while the current
    /// session was being drained. They are higher than those of the messages
    /// still to be read from it, which the agent's window would refuse after
    /// them. So they are only recorded there when its successor registers.
    unrecorded: BTreeSet<u64>,
}

/// What [`Registry::claim`] found out about the first message of a connection.
pub(crate) struct Claim {
    pub(crate) first: First,
    /// The highest counter received from the agent.
    pub(crate) peak: u64,
    /// Whether the agent had another connection.
    pub(crate) is_live: bool,
    /// The session that has to end first.
    pub(crate) older: Option<Arc<Session>>,
}

impl Registry {
    /// Never hold the guard across an await, nor while logging.
    fn lock(&self) -> MutexGuard<'_, Connections> {
        // Nothing can panic halfway through a change, so a poisoned lock is
        // still consistent.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes `session` the connection that waits to become the agent's session,
    /// and asks the older ones to end. `seq` is the counter of its first
    /// message. If that is refused while the agent is live, nothing changes. If
    /// it is refused otherwise, `session` waits while the caller looks for a
    /// requested counter reset.
    pub(crate) fn claim(&self, session: &Arc<Session>, seq: u64) -> Claim {
        let agent = &session.agent;
        let mut connections = self.lock();
        let Connections { current, waiting } = &mut *connections;
        let older = current.get(&agent.id).cloned();
        let newest = waiting.get(&agent.id);
        let is_live = older.is_some() || newest.is_some();
        let mut unrecorded = newest
            .map(|newest| newest.unrecorded.clone())
            .unwrap_or_default();

        // A copy, in which all first messages count.
        let mut window = *agent.window();
        for seq in &unrecorded {
            window.accept(*seq);
        }
        let first = window.accept_first(seq, is_live);
        let claim = Claim {
            first,
            peak: window.peak(),
            is_live,
            older,
        };
        if first == First::Refused && is_live {
            return claim;
        }

        if let Some(older) = &claim.older {
            older.stop.cancel();
            unrecorded.insert(seq);
            if unrecorded.len() as u64 > WINDOW {
                // Too old for the window by now.
                unrecorded.pop_first();
            }
        } else {
            // Nothing is left to be read, and a refusal has not changed it.
            *agent.window() = window;
            unrecorded.clear();
        }
        let newest = Waiting {
            session: session.clone(),
            is_accepted: first != First::Refused,
            unrecorded,
        };
        if let Some(replaced) = waiting.insert(agent.id.clone(), newest) {
            replaced.session.stop.cancel();
        }
        claim
    }

    /// Restarts the agent's counter at `seq`, for a `session` that waits after
    /// its first message was refused. Returns `false` if a newer connection has
    /// taken over, which did not need that.
    pub(crate) fn restart_counter(&self, session: &Arc<Session>, seq: u64) -> bool {
        let mut connections = self.lock();
        match connections.waiting.get_mut(&session.agent.id) {
            Some(newest) if Arc::ptr_eq(&newest.session, session) => {
                *session.agent.window() = ReplayWindow::starting_at(seq);
                newest.is_accepted = true;
                true
            }
            _ => false,
        }
    }

    /// Makes `session`, which has claimed its place with `seq`, the agent's
    /// session. The older one must have ended.
    pub(crate) fn register(&self, session: &Arc<Session>, seq: u64) -> Result<(), SessionError> {
        let agent = &session.agent;
        let mut connections = self.lock();
        if session.stop.is_cancelled() {
            return Err(SessionError::Stopped);
        }
        // It is the entry of `session`, or `stop` would be cancelled.
        let waiting = connections.waiting.remove(&agent.id);
        let mut window = agent.window();
        let mut is_new = true;
        for unrecorded in waiting.into_iter().flat_map(|waiting| waiting.unrecorded) {
            let is_accepted = window.accept(unrecorded);
            is_new &= is_accepted || unrecorded != seq;
        }
        if !is_new {
            return Err(SessionError::Replayed {
                agent_name: agent.name.clone(),
                seq,
                peak: window.peak(),
                is_live: true,
            });
        }
        let current = &mut connections.current;
        let older = current.insert(agent.id.clone(), session.clone());
        debug_assert!(older.is_none(), "the older session has not ended");
        Ok(())
    }

    /// Takes out `session`, wherever it is.
    pub(crate) fn remove(&self, session: &Arc<Session>) {
        let agent_id = &session.agent.id;
        let mut connections = self.lock();
        let Connections { current, waiting } = &mut *connections;
        let is_it = |found: &Arc<Session>| Arc::ptr_eq(found, session);
        if current.get(agent_id).is_some_and(is_it) {
            current.remove(agent_id);
        }
        let newest = waiting.get(agent_id).map(|newest| &newest.session);
        if newest.is_some_and(is_it) {
            waiting.remove(agent_id);
        }
    }

    fn session(&self, agent_id: &str) -> Option<Arc<Session>> {
        self.lock().current.get(agent_id).cloned()
    }

    pub(crate) fn infos(&self) -> Vec<SessionInfo> {
        let connections = self.lock();
        let Connections { current, waiting } = &*connections;
        let accepted = waiting.iter().filter(|(_, newest)| newest.is_accepted);
        let mut shown: BTreeMap<_, _> = accepted
            .map(|(agent_id, newest)| (agent_id, &newest.session))
            .collect();
        // An agent that has a session is shown with that.
        shown.extend(current);
        let infos = shown.into_values().map(|session| SessionInfo {
            agent_id: session.agent.id.clone(),
            peer: session.peer,
            connected_at: session.connected_at,
            last_seen_at: session.agent.last_seen_at().unwrap_or(session.connected_at),
            keepalive: session.keepalive(),
        });
        infos.collect()
    }

    /// Ends all sessions without draining them any further. Returns their
    /// number.
    fn cut_all(&self) -> usize {
        let connections = self.lock();
        for session in connections.current.values() {
            session.cut.cancel();
        }
        connections.current.len()
    }
}
