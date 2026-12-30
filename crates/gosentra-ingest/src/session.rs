//! The life of one agent connection.
//!
//! 1. *Unauthenticated*, until the first valid message, which binds the
//!    connection to the agent that it names.
//! 2. *Waiting*. An agent has one session at a time, so the older one is asked
//!    to end and drained first. Then the event queue must have room. Only now
//!    does the agent get the reply to its first message. A stock agent without
//!    it takes itself for offline. It then holds 1024 lines and loses, on its
//!    own side, what its log files get beyond that. A newer connection makes
//!    this one close.
//! 3. *Registered*: messages are read, checked, queued and answered. Unless the
//!    agent is sure to be there, an answer waits until nothing is left to read,
//!    because it could destroy what the agent has sent, see [`wait_until_read`].
//! 4. *Draining*, once a newer connection takes over, the server stops or
//!    writing fails. Nothing is answered any more and the connection is closed
//!    for writing, which makes the agent close it. What it has sent by then is
//!    still read and queued, because it will not send that again. There are
//!    limits, so that a peer that does not close cannot keep its successor out.
//!
//! Nothing is drained if the agent is revoked, sends something that cannot be
//! opened, or if the receiver of the events is gone. The events that this or a
//! limit throws away are counted as far as they have been read.

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use gosentra_proto::ProtoError;
use gosentra_proto::control::{
    ACK, AgentControl, DbsyncReply, Keepalive, dbsync_reply, parse_control,
};
use gosentra_proto::event::parse_event;
use gosentra_proto::frame::{split_frame, write_frame};
use gosentra_proto::replay::{First, sequence};
use gosentra_proto::rsync::{RsyncMsg, parse_rsync};
use gosentra_proto::secure::{decode, encode, split_agent_id};
use gosentra_store::StoreError;
use thiserror::Error;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::counter::TxCounter;
use crate::directory::{Agent, AgentDirectory};
use crate::dump::FrameDump;
use crate::limits::{LogLimits, Slot};
use crate::queue::{EventQueue, IngestEvent, LogEvent, QueueRoom};
use crate::remoted::{Claim, Registry};

const PING: &[u8] = b"#ping";
const PONG: &[u8] = b"#pong";
/// Queue identifier of synchronization messages.
const RSYNC_QUEUE: char = '5';

/// Time a connection has to send its first valid message.
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the writer looks whether everything from the agent is read.
const UNREAD_CHECK: Duration = Duration::from_millis(10);
/// An answer waits no longer than this for everything to be read, as long as the
/// agent is in contact. One that sends all the time would not get any otherwise.
const ANSWER_DELAY: Duration = Duration::from_secs(4);
/// How old the last ack may be for the agent to count as in contact. The agent
/// gives up when it could not send for 30 seconds, and it may have got stuck
/// while that ack waited. The next ack still is in time: a keepalive comes every
/// 20 seconds. (Without an ack, the agent gives up after 60 seconds.)
const IN_CONTACT: Duration = Duration::from_secs(30).saturating_sub(ANSWER_DELAY);
/// Bytes that may wait to be written to one agent.
const OUTBOUND_BYTES: usize = 1 << 20;
/// Counted for each of these messages on top of its payload.
const OUTBOUND_OVERHEAD: usize = 64;
/// Buffer space offered to each socket read.
const READ_CHUNK: usize = 8192;
/// A draining session ends when the agent has sent nothing for this long,
/// although it has not closed the connection.
const DRAIN_QUIET: Duration = Duration::from_secs(1);
/// It also ends after this many bytes, if the agent just goes on.
const DRAIN_BYTES: usize = 8 << 20;
/// Or after waiting this long for data altogether. Anything that arrives
/// restarts [`DRAIN_QUIET`], even a ping, which needs no key.
const DRAIN_WAIT: Duration = Duration::from_secs(10);

/// An event that does not parse.
const MALFORMED: &str = "malformed";
/// What else a lost event is counted under, see [`SessionError::drop_reason`].
const DRAIN_LIMIT: &str = "drain_limit";
const FAILED: &str = "failed";
const RECEIVER_GONE: &str = "receiver_gone";
const REVOKED: &str = "revoked";
const SHUTDOWN: &str = "shutdown";
const TRUNCATED: &str = "truncated";
const UNACKNOWLEDGED: &str = "unacknowledged";
const UNDECODABLE: &str = "undecodable";

/// Every `reason` that `gosentra_events_dropped_total` can have from here.
pub const DROP_REASONS: [&str; 9] = [
    DRAIN_LIMIT,
    FAILED,
    MALFORMED,
    RECEIVER_GONE,
    REVOKED,
    SHUTDOWN,
    TRUNCATED,
    UNACKNOWLEDGED,
    UNDECODABLE,
];

/// Why a connection ended, other than the agent closing it.
#[derive(Debug, Error)]
pub(crate) enum SessionError {
    #[error("connection failed")]
    Io(#[from] io::Error),
    #[error("no valid message in time")]
    Timeout,
    #[error("the agent has been silent for too long")]
    Idle,
    #[error("a newer connection takes over or the server stops")]
    Stopped,
    #[error("the agent is revoked")]
    Revoked,
    #[error("the server stops before the session is drained")]
    Cut,
    #[error("the agent goes on sending after the session has ended")]
    DrainLimit,
    #[error("the event receiver is gone")]
    ReceiverGone,
    /// A stock agent gives up a message, and with it the connection, if it
    /// cannot send all of it within 30 seconds.
    #[error("the connection ended within a message")]
    Truncated,
    #[error("invalid frame")]
    Frame(#[from] ProtoError),
    #[error("message without agent id")]
    MissingAgentId,
    #[error("unknown agent {0:?}")]
    UnknownAgent(String),
    #[error("agent id changed to {0:?}")]
    AgentIdChanged(String),
    #[error("undecodable message for agent {agent_id:?}")]
    Undecodable {
        agent_id: String,
        source: ProtoError,
    },
    #[error("message counter {seq} of agent {agent_name:?} is used up")]
    Replayed {
        agent_name: Arc<str>,
        seq: u64,
        /// The highest counter received from the agent.
        peak: u64,
        /// Whether another connection of the agent was live.
        is_live: bool,
    },
    #[error("the state database failed")]
    Store(#[from] StoreError),
}

impl SessionError {
    /// Counts a refused message and reports why the connection ended.
    pub(crate) fn log(&self, peer: SocketAddr, logs: &LogLimits) {
        if let Some(reason) = self.refusal_reason() {
            count_refused_message(reason);
        }
        // The error may quote the peer's bytes, so only its escaped form is logged.
        match self {
            // `Remoted::run` reports the sessions that it cuts.
            Self::Io(_) | Self::Timeout | Self::Stopped | Self::Cut | Self::ReceiverGone => {
                tracing::debug!(%peer, error = ?self, "agent connection ended");
            }
            Self::Idle | Self::Revoked => {
                tracing::info!(%peer, error = ?self, "closing agent connection");
            }
            Self::Replayed { is_live: true, .. } => {
                if let Some(suppressed) = logs.refused_counter.allow() {
                    tracing::warn!(
                        %peer,
                        error = ?self,
                        suppressed,
                        "closing agent connection: an old message while the agent is connected"
                    );
                }
            }
            Self::Replayed { is_live: false, .. } => {
                if let Some(suppressed) = logs.refused_counter.allow() {
                    tracing::warn!(
                        %peer,
                        error = ?self,
                        suppressed,
                        "closing agent connection: a replayed message, or the agent was \
                         restored from an old copy and needs `gosentra agent reset-counter`"
                    );
                }
            }
            Self::Store(_) => {
                if let Some(suppressed) = logs.store_failed.allow() {
                    tracing::error!(%peer, error = ?self, suppressed, "closing agent connection");
                }
            }
            _ => {
                let kind = if self.is_unopened_message() {
                    &logs.bad_message
                } else {
                    &logs.bad_connection
                };
                if let Some(suppressed) = kind.allow() {
                    tracing::warn!(%peer, error = ?self, suppressed, "closing agent connection");
                }
            }
        }
    }

    /// What to count the message under that made the server end the connection,
    /// if one did.
    fn refusal_reason(&self) -> Option<&'static str> {
        match self {
            Self::Replayed { .. } => Some("replayed"),
            Self::UnknownAgent(_) => Some("unknown_agent"),
            Self::Undecodable { .. } => Some("undecodable"),
            Self::Frame(_) | Self::MissingAgentId | Self::AgentIdChanged(_) => Some("bad_frame"),
            _ => None,
        }
    }

    /// What to count an event under that is lost with the connection.
    fn drop_reason(&self) -> &'static str {
        match self {
            Self::Stopped => UNACKNOWLEDGED,
            Self::Revoked => REVOKED,
            Self::Cut => SHUTDOWN,
            Self::ReceiverGone => RECEIVER_GONE,
            Self::DrainLimit => DRAIN_LIMIT,
            Self::Truncated => TRUNCATED,
            _ if self.is_unopened_message() => UNDECODABLE,
            _ => FAILED,
        }
    }

    /// Whether the connection ended because of a message that is not known to be
    /// from its agent.
    fn is_unopened_message(&self) -> bool {
        matches!(
            self,
            Self::Truncated
                | Self::Frame(_)
                | Self::MissingAgentId
                | Self::AgentIdChanged(_)
                | Self::Undecodable { .. }
        )
    }
}

/// Whether an event is lost with a message. One that does not parse counts.
fn is_event(payload: &[u8]) -> bool {
    if parse_control(payload).is_some() {
        return false;
    }
    match parse_event(payload) {
        Ok(event) if event.mq == RSYNC_QUEUE => {
            let message = parse_rsync(event.message);
            matches!(message, Ok(RsyncMsg::State { .. }) | Err(_))
        }
        _ => true,
    }
}

fn count_refused_message(reason: &'static str) {
    metrics::counter!("gosentra_messages_refused_total", "reason" => reason).increment(1);
}

/// What others need to know of a connection that is bound to an agent.
pub(crate) struct Session {
    pub(crate) agent: Arc<Agent>,
    pub(crate) peer: SocketAddr,
    /// When the first valid message was read.
    pub(crate) connected_at: OffsetDateTime,
    keepalive: Mutex<Option<Keepalive>>,
    outbound: mpsc::UnboundedSender<Queued>,
    outbound_room: Arc<Semaphore>,
    /// Asks the connection to end: it closes if it still waits, and is drained
    /// if it is registered.
    pub(crate) stop: CancellationToken,
    /// Ends the connection without draining it. Revoking the agent cancels it.
    pub(crate) cut: CancellationToken,
    /// Cancelled once the connection has left the registry.
    ended: CancellationToken,
}

/// Something for the writer task to send.
pub(crate) enum Outbound {
    Pong,
    /// A payload that still has to be encoded.
    Message(Vec<u8>),
}

/// An [`Outbound`] and the room it takes up until it is written.
struct Queued {
    item: Outbound,
    _room: OwnedSemaphorePermit,
}

impl Session {
    /// The receiver is for the writer task.
    fn new(
        agent: Arc<Agent>,
        peer: SocketAddr,
        shutdown: &CancellationToken,
    ) -> (Arc<Session>, mpsc::UnboundedReceiver<Queued>) {
        let (outbound, queued) = mpsc::unbounded_channel();
        let session = Session {
            peer,
            connected_at: OffsetDateTime::now_utc(),
            keepalive: Mutex::default(),
            outbound,
            outbound_room: Arc::new(Semaphore::new(OUTBOUND_BYTES)),
            stop: shutdown.child_token(),
            cut: agent.revoked.child_token(),
            ended: CancellationToken::new(),
            agent,
        };
        (Arc::new(session), queued)
    }

    /// What the agent last reported about itself on this connection.
    pub(crate) fn keepalive(&self) -> Option<Keepalive> {
        let keepalive = self.keepalive.lock();
        keepalive.unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn set_keepalive(&self, info: Keepalive) {
        let mut keepalive = self
            .keepalive
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *keepalive = Some(info);
    }

    /// Queues `item` for the writer. Returns `false` if the connection is about
    /// to end. That is also what happens to one whose agent reads too slowly.
    pub(crate) fn send(&self, item: Outbound) -> bool {
        if self.stop.is_cancelled() || self.cut.is_cancelled() {
            return false;
        }
        let len = match &item {
            Outbound::Pong => PONG.len(),
            Outbound::Message(payload) => payload.len(),
        };
        // The payload is at most 64 KiB.
        let cost = (len + OUTBOUND_OVERHEAD) as u32;
        let Ok(room) = self.outbound_room.clone().try_acquire_many_owned(cost) else {
            if let Some(suppressed) = self.agent.logs.send_failed.allow() {
                tracing::warn!(
                    agent_id = ?self.agent.id,
                    suppressed,
                    "agent does not read its messages, closing"
                );
            }
            self.stop.cancel();
            return false;
        };
        self.outbound.send(Queued { item, _room: room }).is_ok()
    }

    fn reply(&self, payload: impl Into<Vec<u8>>) {
        // Unanswered if the connection is about to end.
        self.send(Outbound::Message(payload.into()));
    }
}

/// Takes the connection out of the registry on drop, and only then lets the
/// next one go on. As a guard, it does so after a panic as well.
struct SessionGuard {
    registry: Arc<Registry>,
    session: Arc<Session>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        // The writer task ends with the connection.
        self.session.stop.cancel();
        self.registry.remove(&self.session);
        self.session.ended.cancel();
    }
}

/// A decrypted and verified message.
struct Message {
    agent: Arc<Agent>,
    /// Its counter, which the receiver still has to check.
    seq: u64,
    received_at: OffsetDateTime,
    payload: Vec<u8>,
}

/// What every connection needs.
pub(crate) struct Service {
    pub(crate) agents: Arc<AgentDirectory>,
    pub(crate) registry: Arc<Registry>,
    pub(crate) queue: EventQueue,
    pub(crate) idle_timeout: Duration,
    pub(crate) probe_rsync_no_data: bool,
    pub(crate) dump: Option<FrameDump>,
    pub(crate) logs: Arc<LogLimits>,
    /// All lost events that were counted.
    pub(crate) dropped: AtomicU64,
}

impl Service {
    fn count_dropped_event(&self, reason: &'static str) {
        debug_assert!(DROP_REASONS.contains(&reason), "{reason} is not listed");
        metrics::counter!("gosentra_events_dropped_total", "reason" => reason).increment(1);
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Handles one connection until it ends. `slot` is held until the first
    /// valid message.
    pub(crate) async fn serve(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        slot: Slot,
        shutdown: &CancellationToken,
    ) -> Result<(), SessionError> {
        let (reader, mut writer) = stream.into_split();
        let mut frames = FrameReader::new(reader);

        let first = timeout(AUTH_TIMEOUT, self.first_message(&mut frames, &mut writer));
        let first = match shutdown.run_until_cancelled(first).await {
            Some(Ok(first)) => first?,
            Some(Err(_)) => return Err(SessionError::Timeout),
            None => None,
        };
        let Some(first) = first else {
            return Ok(());
        };
        drop(slot);

        let (session, queued) = Session::new(first.agent.clone(), peer, shutdown);
        let guard = SessionGuard {
            registry: self.registry.clone(),
            session: session.clone(),
        };
        let counter = match self.admit(&session, &first).await {
            Ok(counter) => counter,
            Err(err) => {
                if matches!(err, SessionError::Replayed { .. }) {
                    return Err(err);
                }
                if is_event(&first.payload) {
                    self.count_dropped_event(err.drop_reason());
                }
                self.count_unhandled(&mut frames, &session.agent, &err)
                    .await;
                return Err(err);
            }
        };
        let agent = &session.agent;
        if let Some(suppressed) = agent.logs.connected.allow() {
            tracing::info!(%peer, agent_id = ?agent.id, suppressed, "agent connected");
        }
        let (agents, logs) = (self.agents.clone(), self.logs.clone());
        let writer = tokio::spawn(run_writer(writer, queued, agents, session.clone(), logs));
        // Not before the session is registered, because until then a replay of
        // its first message could still displace it.
        if counter == First::Accepted {
            self.withdraw_counter_reset(agent).await;
        }
        let mut result = self.read_messages(&mut frames, &session, first).await;

        session.stop.cancel();
        // The system reports an error only once. If the writer got it, the
        // connection seems to have ended normally.
        if let Ok(Some(err)) = writer.await
            && matches!(result, Ok(()) | Err(SessionError::Truncated))
        {
            result = Err(SessionError::Io(err));
        }
        if let Err(err) = &result {
            self.count_unhandled(&mut frames, agent, err).await;
        }
        // The connection is closed before its successor goes on.
        drop(frames);
        drop(guard);
        if let Err(SessionError::Io(err)) = &result
            && let Some(suppressed) = agent.logs.connection_failed.allow()
        {
            tracing::warn!(
                %peer,
                agent_id = ?agent.id,
                error = ?err,
                suppressed,
                "agent connection failed, events may be lost"
            );
        }
        if let Some(suppressed) = agent.logs.session_ended.allow() {
            tracing::info!(%peer, agent_id = ?agent.id, suppressed, "agent session ended");
        }
        result
    }

    /// Waits for the first valid message, answering pings meanwhile. Returns
    /// `None` if the peer closes the connection.
    async fn first_message(
        &self,
        frames: &mut FrameReader,
        writer: &mut OwnedWriteHalf,
    ) -> Result<Option<Message>, SessionError> {
        loop {
            while let Some(frame) = frames.take()? {
                if frame != PING {
                    return self.open(&frame, None).await.map(Some);
                }
                let mut pong = BytesMut::new();
                write_frame(PONG, &mut pong)?;
                writer.write_all(&pong).await?;
            }
            if frames.fill().await? == 0 {
                return Ok(None);
            }
        }
    }

    /// Checks the counter of the first message and makes `session` the one of
    /// its agent, as soon as the older one is drained and the queue has room.
    async fn admit(&self, session: &Arc<Session>, first: &Message) -> Result<First, SessionError> {
        let Message { agent, seq, .. } = first;
        let Claim {
            first: mut counter,
            peak,
            is_live,
            older,
        } = self.registry.claim(session, *seq);
        if counter == First::Refused && !is_live && self.reset_counter(session, *seq).await? {
            tracing::warn!(
                agent_name = ?agent.name,
                seq,
                peak,
                "message counter restarted, as requested"
            );
            counter = First::RolledBack;
        } else if counter == First::RolledBack
            && let Some(suppressed) = agent.logs.rolled_back.allow()
        {
            tracing::warn!(
                agent_name = ?agent.name,
                seq,
                peak,
                suppressed,
                "message counter went back while the agent was offline"
            );
        }
        if counter == First::Refused {
            return Err(SessionError::Replayed {
                agent_name: agent.name.clone(),
                seq: *seq,
                peak,
                is_live,
            });
        }
        agent.seen(first.received_at);

        if let Some(older) = older {
            self.wait_for(session, older.ended.cancelled()).await?;
        }
        let room = self.queue.wait_for_room(&agent.queue_share);
        self.wait_for(session, room).await?;
        self.registry.register(session, *seq)?;
        Ok(counter)
    }

    /// Restarts the counter of the agent at `seq` if an operator has asked for
    /// a reset. Returns `false` if not.
    async fn reset_counter(&self, session: &Arc<Session>, seq: u64) -> Result<bool, StoreError> {
        if !self.agents.take_counter_reset(&session.agent).await?
            || !self.registry.restart_counter(session, seq)
        {
            return Ok(false);
        }
        // Right away: the request is used up, so after a crash the agent would
        // be locked out again.
        self.agents.save_counters().await?;
        Ok(true)
    }

    /// Drops a requested counter reset that `agent` turned out not to need. It
    /// would otherwise wait for the next refused message, such as an old replay.
    async fn withdraw_counter_reset(&self, agent: &Agent) {
        match self.agents.take_counter_reset(agent).await {
            Ok(true) => tracing::warn!(
                agent_name = ?agent.name,
                "the requested counter reset was not needed and is withdrawn"
            ),
            Ok(false) => {}
            Err(err) => {
                if let Some(suppressed) = self.logs.store_failed.allow() {
                    tracing::error!(
                        agent_name = ?agent.name,
                        error = ?err,
                        suppressed,
                        "looking for a requested counter reset failed"
                    );
                }
            }
        }
    }

    /// Waits for `condition`, which `session` needs to be registered, unless it
    /// has to give up.
    async fn wait_for(
        &self,
        session: &Session,
        condition: impl Future<Output = ()>,
    ) -> Result<(), SessionError> {
        tokio::select! {
            biased;
            err = self.cut_off(session) => Err(err),
            () = session.stop.cancelled() => Err(SessionError::Stopped),
            () = condition => Ok(()),
        }
    }

    /// Waits until the messages of the agent are not wanted any more.
    async fn cut_off(&self, session: &Session) -> SessionError {
        tokio::select! {
            () = session.cut.cancelled() => {
                if session.agent.revoked.is_cancelled() {
                    SessionError::Revoked
                } else {
                    SessionError::Cut
                }
            }
            () = self.queue.closed() => SessionError::ReceiverGone,
        }
    }

    /// Handles `first` and everything after it until the agent closes the
    /// connection, or the session is drained.
    async fn read_messages(
        &self,
        frames: &mut FrameReader,
        session: &Session,
        first: Message,
    ) -> Result<(), SessionError> {
        let agent = &session.agent;
        self.handle(session, first).await?;
        // Only runs while the session waits for the agent, not for the queue.
        let mut idle_left = self.idle_timeout;
        let mut drain_left = DRAIN_WAIT;
        let mut drained = 0;
        loop {
            while let Some(frame) = frames.take()? {
                if frame == PING {
                    session.send(Outbound::Pong);
                    continue;
                }
                let message = self.open(&frame, Some(agent)).await?;
                if !agent.window().accept(message.seq) {
                    count_refused_message("replayed");
                    if let Some(suppressed) = agent.logs.skipped_replay.allow() {
                        let seq = message.seq;
                        let agent_id = &agent.id;
                        tracing::warn!(?agent_id, seq, suppressed, "replayed message skipped");
                    }
                    continue;
                }
                agent.seen(message.received_at);
                // A ping needs no key, so it does not count.
                idle_left = self.idle_timeout;
                self.handle(session, message).await?;
            }

            let is_draining = session.stop.is_cancelled();
            if drained >= DRAIN_BYTES || drain_left.is_zero() {
                return Err(SessionError::DrainLimit);
            }
            let patience = if is_draining {
                DRAIN_QUIET.min(drain_left)
            } else {
                idle_left
            };
            let waiting_since = Instant::now();
            let read = tokio::select! {
                biased;
                err = self.cut_off(session) => return Err(err),
                () = session.stop.cancelled(), if !is_draining => continue,
                read = timeout(patience, frames.fill()) => read,
            };
            let left = if is_draining {
                &mut drain_left
            } else {
                &mut idle_left
            };
            *left = left.saturating_sub(waiting_since.elapsed());
            match read {
                Ok(read) => match read? {
                    0 => return frames.finish(),
                    read if is_draining => drained += read,
                    _ => {}
                },
                Err(_) if !is_draining => return Err(SessionError::Idle),
                Err(_) if drain_left.is_zero() => return Err(SessionError::DrainLimit),
                Err(_) => return frames.finish(),
            }
        }
    }

    /// Counts the events that are thrown away because the connection ends with
    /// `err`, except the one that was being handled. Those that have not been
    /// read from the socket yet cannot be counted.
    async fn count_unhandled(
        &self,
        frames: &mut FrameReader,
        agent: &Arc<Agent>,
        err: &SessionError,
    ) {
        let reason = err.drop_reason();
        // A copy, because an older session of the agent may still be drained,
        // and because these messages have not been received properly.
        let mut window = *agent.window();
        while let Ok(Some(frame)) = frames.take() {
            if frame == PING {
                continue;
            }
            if let Ok(message) = self.open(&frame, Some(agent)).await
                && window.accept(message.seq)
                && is_event(&message.payload)
            {
                self.count_dropped_event(reason);
            }
        }
        if matches!(err, SessionError::DrainLimit | SessionError::Io(_))
            || err.is_unopened_message()
            || frames.finish().is_err()
        {
            // How many events were lost is not known, but that some may be has
            // to show.
            self.count_dropped_event(reason);
        }
    }

    /// Decrypts and verifies a message. If the connection is already bound to
    /// an agent, the message must carry the id of that agent.
    async fn open(
        &self,
        frame: &[u8],
        bound_to: Option<&Arc<Agent>>,
    ) -> Result<Message, SessionError> {
        let received_at = OffsetDateTime::now_utc();
        let (agent_id, body) = split_agent_id(frame)?;
        let agent_id = agent_id.ok_or(SessionError::MissingAgentId)?;
        let agent = match bound_to {
            Some(agent) if *agent.id == *agent_id => agent.clone(),
            Some(_) => return Err(SessionError::AgentIdChanged(agent_id.to_owned())),
            None => self
                .agents
                .get(agent_id)
                .ok_or_else(|| SessionError::UnknownAgent(agent_id.to_owned()))?,
        };
        let decoded = decode(body, &agent.key).map_err(|source| SessionError::Undecodable {
            agent_id: agent_id.to_owned(),
            source,
        })?;
        if let Some(dump) = &self.dump {
            dump.store(agent_id, frame).await;
        }
        Ok(Message {
            agent,
            seq: sequence(decoded.global, decoded.local),
            received_at,
            payload: decoded.payload,
        })
    }

    async fn handle(&self, session: &Session, message: Message) -> Result<(), SessionError> {
        let agent_id = &session.agent.id;
        match parse_control(&message.payload) {
            Some(AgentControl::Startup { version }) => {
                tracing::debug!(?agent_id, ?version, "agent started");
                session.reply(ACK);
            }
            Some(AgentControl::Keepalive(info)) => {
                tracing::debug!(?agent_id, version = ?info.agent_version, "keepalive");
                session.set_keepalive(info);
                session.reply(ACK);
            }
            Some(AgentControl::Shutdown) => {
                tracing::debug!(?agent_id, "agent is shutting down");
            }
            Some(AgentControl::RequestResponse { counter, .. }) => {
                tracing::debug!(?agent_id, ?counter, "request response ignored");
            }
            None => self.handle_event(session, message).await?,
        }
        Ok(())
    }

    /// Handles a payload that is not a control message. One that does not parse
    /// is skipped: the agent is authenticated, and closing the connection would
    /// only make it reconnect and send the same again.
    async fn handle_event(&self, session: &Session, message: Message) -> Result<(), SessionError> {
        let Agent { id, name, .. } = &*session.agent;
        let event = match parse_event(&message.payload) {
            Ok(event) => event,
            Err(err) => {
                self.count_dropped_event(MALFORMED);
                if let Some(suppressed) = self.logs.bad_message.allow() {
                    tracing::warn!(agent_id = ?id, error = ?err, suppressed, "event skipped");
                }
                return Ok(());
            }
        };
        if event.mq != RSYNC_QUEUE {
            let (location, text) = (event.location, event.message);
            let len = location.len() + text.len();
            let log = |room| {
                IngestEvent::Log(LogEvent {
                    agent_id: id.clone(),
                    agent_name: name.clone(),
                    mq: event.mq,
                    location,
                    message: text.to_vec(),
                    received_at: message.received_at,
                    room,
                })
            };
            return self.emit(session, len, log).await;
        }
        match parse_rsync(event.message) {
            Ok(RsyncMsg::State { component, .. }) => {
                let len = component.len();
                let row = |room| IngestEvent::RsyncState {
                    agent_id: id.clone(),
                    component,
                    room,
                };
                self.emit(session, len, row).await?;
            }
            Ok(RsyncMsg::IntegrityCheckGlobal {
                component,
                id,
                begin,
                end,
                ..
            }) if self.probe_rsync_no_data => {
                session.reply(dbsync_reply(
                    &component,
                    DbsyncReply::NoData,
                    &begin,
                    &end,
                    id,
                ));
            }
            // Silence tells the agent that it is in sync.
            Ok(_) => {}
            Err(err) => {
                self.count_dropped_event(MALFORMED);
                if let Some(suppressed) = self.logs.bad_message.allow() {
                    tracing::warn!(agent_id = ?id, error = ?err, suppressed, "rsync message skipped");
                }
            }
        }
        Ok(())
    }

    /// Queues an event with `len` bytes of text, waiting until it has room.
    async fn emit(
        &self,
        session: &Session,
        len: usize,
        event: impl FnOnce(QueueRoom) -> IngestEvent,
    ) -> Result<(), SessionError> {
        let room = tokio::select! {
            biased;
            err = self.cut_off(session) => Err(err),
            room = self.queue.room(&session.agent.queue_share, len) => Ok(room),
        };
        let queued = room.and_then(|room| {
            let is_queued = self.queue.send(event(room));
            is_queued.then_some(()).ok_or(SessionError::ReceiverGone)
        });
        queued.inspect_err(|err| self.count_dropped_event(err.drop_reason()))
    }
}

/// Splits what arrives on a socket into frames.
struct FrameReader {
    stream: OwnedReadHalf,
    buf: BytesMut,
}

impl FrameReader {
    fn new(stream: OwnedReadHalf) -> FrameReader {
        FrameReader {
            stream,
            buf: BytesMut::new(),
        }
    }

    /// The next frame of those that have been read completely.
    fn take(&mut self) -> Result<Option<Bytes>, ProtoError> {
        split_frame(&mut self.buf)
    }

    /// Checks that nothing is left once no more data comes.
    fn finish(&self) -> Result<(), SessionError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(SessionError::Truncated)
        }
    }

    /// Waits for more data and returns its size, which is 0 once the peer has
    /// closed. Loses nothing if the call is dropped.
    async fn fill(&mut self) -> io::Result<usize> {
        self.buf.reserve(READ_CHUNK);
        self.stream.read_buf(&mut self.buf).await
    }
}

/// Writes queued messages until the session ends, and ends it if writing is no
/// longer possible. Then closes the connection for writing, which dropping
/// `stream` does. Returns the error if events may be lost with the connection.
async fn run_writer(
    stream: OwnedWriteHalf,
    queued: mpsc::UnboundedReceiver<Queued>,
    agents: Arc<AgentDirectory>,
    session: Arc<Session>,
    logs: Arc<LogLimits>,
) -> Option<io::Error> {
    let _stop_on_exit = session.stop.clone().drop_guard();
    let agent = &session.agent;
    let written = write_messages(stream, queued, &agents, agent);
    match session.stop.run_until_cancelled(written).await {
        // Not a loss. Either the end of what the agent sent had arrived before it
        // refused an answer, or the session has got the error itself.
        Some(Err(SessionError::Io(err))) if err.kind() == ErrorKind::BrokenPipe => {}
        Some(Err(SessionError::Io(err))) => return Some(err),
        Some(Err(SessionError::Store(err))) => {
            if let Some(suppressed) = logs.store_failed.allow() {
                let agent_id = &agent.id;
                tracing::error!(?agent_id, error = ?err, suppressed, "closing agent connection");
            }
        }
        Some(Err(err)) => {
            if let Some(suppressed) = agent.logs.send_failed.allow() {
                let agent_id = &agent.id;
                tracing::warn!(?agent_id, error = ?err, suppressed, "closing agent connection");
            }
        }
        Some(Ok(())) | None => {}
    }
    None
}

async fn write_messages(
    mut stream: OwnedWriteHalf,
    mut queued: mpsc::UnboundedReceiver<Queued>,
    agents: &AgentDirectory,
    agent: &Agent,
) -> Result<(), SessionError> {
    let mut counter = TxCounter::new(agents, agent);
    let mut out = BytesMut::new();
    // The agent has just connected.
    let mut last_ack = Instant::now();
    while let Some(first) = queued.recv().await {
        wait_until_read(stream.as_ref(), last_ack).await?;
        let mut next = Some(first);
        while let Some(Queued { item, _room }) = next {
            out.clear();
            let is_ack = matches!(&item, Outbound::Message(payload) if payload == ACK.as_bytes());
            match item {
                Outbound::Pong => write_frame(PONG, &mut out)?,
                // Encoded here, so that the counters rise in the order of sending.
                Outbound::Message(payload) => {
                    let counter = counter.next().await?;
                    let msg = encode(&payload, &agent.key, counter, rand::random())?;
                    write_frame(&msg, &mut out)?;
                }
            }
            stream.write_all(&out).await?;
            if is_ack {
                last_ack = Instant::now();
            }
            next = queued.try_recv().ok();
        }
    }
    Ok(())
}

/// Waits until the session has read everything that the agent has sent, or for
/// [`ANSWER_DELAY`] if the agent is [`IN_CONTACT`] then.
///
/// An agent that got no answer for too long has closed the connection, which
/// shows only after its last byte. Its system still delivers what it had no
/// room for here, but answers a write with a reset and throws the rest away.
///
/// This can still happen to an agent in contact: if it is stopped, or if it got
/// stuck long before the keepalive of the last ack was read.
async fn wait_until_read(stream: &TcpStream, last_ack: Instant) -> io::Result<()> {
    let waiting_since = Instant::now();
    let mut checks = 0;
    // Twice, because more may be on its way once there is room again.
    while checks < 2 {
        // Before each check, so that nothing comes unnoticed after the last one.
        sleep(UNREAD_CHECK).await;
        // The timeout takes 1 to 2 ms, enough for the agent's system to learn of
        // the room and to fill it. If the round trip takes longer, this can miss
        // something, but the first version is for private networks.
        let Ok(unread) = timeout(Duration::ZERO, stream.peek(&mut [0])).await else {
            checks += 1;
            continue;
        };
        unread?;
        checks = 0;
        if waiting_since.elapsed() >= ANSWER_DELAY && last_ack.elapsed() <= IN_CONTACT {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use gosentra_proto::secure::MAX_PAYLOAD;
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    use super::*;
    use crate::directory::tests::{directory, token};

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// A directory with the agent `001`. The `TempDir` must outlive it.
    async fn enrolled() -> (TempDir, Arc<AgentDirectory>, Arc<Agent>) {
        let (dir, store, agents) = directory().await;
        let token = token(&store, None).await;
        agents.enroll(Some(&token), "web01").await.unwrap();
        let agent = agents.get("001").unwrap();
        (dir, Arc::new(agents), agent)
    }

    fn guarded(registry: &Arc<Registry>, agent: &Arc<Agent>) -> (Arc<Session>, SessionGuard) {
        let (session, _) = Session::new(agent.clone(), peer(1), &CancellationToken::new());
        let guard = SessionGuard {
            registry: registry.clone(),
            session: session.clone(),
        };
        (session, guard)
    }

    #[tokio::test]
    async fn dropping_the_guard_unregisters() {
        let (_dir, _agents, agent) = enrolled().await;
        let registry = Arc::<Registry>::default();
        let (first, first_guard) = guarded(&registry, &agent);
        assert!(registry.claim(&first, 1).older.is_none());
        registry.register(&first, 1).unwrap();
        let (second, second_guard) = guarded(&registry, &agent);
        let older = registry.claim(&second, 2).older.unwrap();
        assert!(first.stop.is_cancelled() && !older.ended.is_cancelled());

        // As when handling a message panics.
        let panicked = tokio::spawn(async move {
            let _guard = first_guard;
            panic!("expected by the test");
        });
        assert!(panicked.await.unwrap_err().is_panic());
        assert!(older.ended.is_cancelled());
        registry.register(&second, 2).unwrap();

        drop(second_guard);
        let (third, _third_guard) = guarded(&registry, &agent);
        assert!(!registry.claim(&third, 3).is_live);
    }

    /// As when somebody sends a copy of a message over a connection of his own,
    /// before the server has read the original.
    #[tokio::test]
    async fn first_message_that_the_drained_session_brings_too_is_refused() {
        let (_dir, _agents, agent) = enrolled().await;
        let registry = Arc::<Registry>::default();
        let (first, first_guard) = guarded(&registry, &agent);
        registry.claim(&first, 1);
        registry.register(&first, 1).unwrap();
        let (second, _second_guard) = guarded(&registry, &agent);
        assert_eq!(registry.claim(&second, 2).first, First::Accepted);

        assert!(agent.window().accept(2));
        drop(first_guard);
        let registered = registry.register(&second, 2);
        assert!(matches!(registered, Err(SessionError::Replayed { .. })));
    }

    /// A counter reset is asked for in the database, and the agent can connect
    /// meanwhile without needing it.
    #[tokio::test]
    async fn counter_is_not_reset_after_a_newer_connection() {
        let (_dir, _agents, agent) = enrolled().await;
        assert!(agent.window().accept(50_000));
        let registry = Arc::<Registry>::default();
        let (replay, _replay_guard) = guarded(&registry, &agent);
        assert_eq!(registry.claim(&replay, 7).first, First::Refused);
        let (session, _guard) = guarded(&registry, &agent);
        assert_eq!(registry.claim(&session, 50_001).first, First::Accepted);

        assert!(!registry.restart_counter(&replay, 7));
        assert_eq!(agent.window().highest(), 50_001);
        assert!(replay.stop.is_cancelled() && !session.stop.is_cancelled());
    }

    /// Until then it may be anybody with an old recording.
    #[tokio::test]
    async fn waiting_connection_is_listed_once_its_counter_is_accepted() {
        let (_dir, _agents, agent) = enrolled().await;
        assert!(agent.window().accept(50_000));
        let registry = Arc::<Registry>::default();
        let (session, _guard) = guarded(&registry, &agent);
        assert_eq!(registry.claim(&session, 7).first, First::Refused);
        assert!(registry.infos().is_empty());

        assert!(registry.restart_counter(&session, 7));
        assert_eq!(registry.infos().len(), 1);
    }

    #[tokio::test]
    async fn message_that_cannot_be_encoded_ends_the_session() {
        let (_dir, agents, agent) = enrolled().await;
        let listener = TcpListener::bind(peer(0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(addr).await.unwrap();
        let (_reader, writer) = listener.accept().await.unwrap().0.into_split();
        let (session, queued) = Session::new(agent.clone(), peer(1), &CancellationToken::new());
        assert!(session.send(Outbound::Message(vec![b'a'; MAX_PAYLOAD + 1])));

        while agent.logs.send_failed.allow().is_some() {}
        let writer = run_writer(writer, queued, agents, session.clone(), Arc::default());
        timeout(Duration::from_secs(5), writer).await.unwrap();
        assert!(session.stop.is_cancelled());
        // The warning about it was held back, after the call above that was.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(agent.logs.send_failed.allow(), Some(2));
    }
}
