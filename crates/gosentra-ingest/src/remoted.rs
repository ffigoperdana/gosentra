//! Secure message (remoted) server: agent connections and sessions.
//!
//! A connection becomes a session with its first valid message, and stays bound
//! to the agent id of that message. An agent has one session at a time: a newer
//! connection replaces the older one.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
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
use gosentra_proto::secure::{MAX_PAYLOAD, decode, encode, split_agent_id};
use gosentra_store::StoreError;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::counter::TxCounter;
use crate::directory::{Agent, AgentDirectory};

const PING: &[u8] = b"#ping";
const PONG: &[u8] = b"#pong";
/// Queue identifier of synchronization messages.
const RSYNC_QUEUE: char = '5';

/// Connections served at once; further ones wait in the listen backlog.
const MAX_CONNECTIONS: u32 = 256;
/// Time a connection has to send its first valid message.
const AUTH_TIMEOUT: Duration = Duration::from_secs(30);
/// Messages that may wait to be written to one agent.
const OUTBOUND_QUEUE: usize = 256;
/// Buffer space offered to each socket read.
const READ_CHUNK: usize = 8192;
/// Messages dumped per agent id over the process lifetime.
const MAX_DUMPS: u32 = 20;
/// Pause after a failed `accept`, so running out of descriptors cannot spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

pub struct RemotedConfig {
    pub addr: SocketAddr,
    /// Answers every global integrity check with `no_data`, which makes the
    /// agent send its full state.
    pub probe_rsync_no_data: bool,
    /// Capacity of the event channel, at least 1; 20 000 by default. Reading
    /// from agents pauses while the channel is full.
    pub event_buffer: usize,
    /// Where to write the first messages of each agent as hex files.
    pub dump_frames_dir: Option<PathBuf>,
}

/// What agents report, in order per agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestEvent {
    /// Also sent when a new connection replaces a live one, in which case there
    /// is no `Disconnected` for the old one.
    Connected {
        agent_id: String,
        peer: SocketAddr,
    },
    Disconnected {
        agent_id: String,
    },
    Keepalive {
        agent_id: String,
        info: Keepalive,
    },
    Event {
        agent_id: String,
        mq: char,
        location: String,
        message: Vec<u8>,
    },
    RsyncState {
        agent_id: String,
        component: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SendError {
    #[error("agent is not connected")]
    NotConnected,
    #[error("payload is too large")]
    TooLarge,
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
    ) -> io::Result<(Remoted, mpsc::Receiver<IngestEvent>)> {
        if let Some(dir) = &cfg.dump_frames_dir {
            fs::create_dir_all(dir)?;
        }
        let listener = TcpListener::bind(cfg.addr).await?;
        let (events, receiver) = mpsc::channel(cfg.event_buffer);
        let remoted = Remoted {
            local_addr: listener.local_addr()?,
            listener,
            service: Arc::new(Service {
                agents,
                registry: Arc::default(),
                events,
                probe_rsync_no_data: cfg.probe_rsync_no_data,
                dump: cfg.dump_frames_dir.map(FrameDump::new),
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
        }
    }

    /// Serves agents until `shutdown` is cancelled, then ends every session.
    pub async fn run(self, shutdown: CancellationToken) {
        let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS as usize));
        loop {
            let next = async {
                let permit = limit.clone().acquire_owned().await;
                (permit, self.listener.accept().await)
            };
            let Some((permit, accepted)) = shutdown.run_until_cancelled(next).await else {
                break;
            };
            match accepted {
                Ok((stream, peer)) => {
                    let service = self.service.clone();
                    let shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) = service.serve(stream, peer, &shutdown).await {
                            err.log(peer);
                        }
                    });
                }
                Err(err) => {
                    tracing::warn!(error = ?err, "agent accept failed");
                    shutdown.run_until_cancelled(sleep(ACCEPT_RETRY)).await;
                }
            }
        }
        // Each connection holds one permit until its task is done.
        let _ = limit.acquire_many(MAX_CONNECTIONS).await;
        let mut sessions = self.service.registry.lock();
        debug_assert!(sessions.waiting.is_empty(), "stale waiting connection");
        sessions.current.clear();
    }
}

/// Sends messages to connected agents.
#[derive(Clone)]
pub struct RemotedHandle {
    registry: Arc<Registry>,
}

impl RemotedHandle {
    /// Queues `payload` for the agent. An agent that has stopped reading, so
    /// that its queue is full, is disconnected.
    pub fn send(&self, agent_id: &str, payload: Vec<u8>) -> Result<(), SendError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(SendError::TooLarge);
        }
        let sessions = self.registry.lock();
        let session = sessions
            .current
            .get(agent_id)
            // A closing session no longer writes what is queued.
            .filter(|session| !session.close.is_cancelled())
            .ok_or(SendError::NotConnected)?;
        session
            .outbound
            .try_send(Outbound::Message(payload))
            .map_err(|err| {
                if matches!(err, TrySendError::Full(_)) {
                    tracing::warn!(?agent_id, "agent does not read its messages, closing");
                    session.close.cancel();
                }
                SendError::NotConnected
            })
    }

    /// The ids of all connected agents, sorted as text.
    pub fn connected(&self) -> Vec<String> {
        self.registry.lock().current.keys().cloned().collect()
    }
}

#[derive(Default)]
struct Registry(Mutex<Sessions>);

/// Sessions by agent id.
#[derive(Default)]
struct Sessions {
    /// The registered ones, reported as `Connected`.
    current: BTreeMap<String, Session>,
    /// The newest one per agent that waits for room to report `Connected`.
    /// [`Service::register`] adds and removes it.
    waiting: BTreeMap<String, Session>,
}

impl Registry {
    /// Never hold the guard across an await.
    fn lock(&self) -> MutexGuard<'_, Sessions> {
        // Nothing can panic halfway through a change, so a poisoned lock is
        // still consistent.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the agent has a session, or one that waits to register.
    fn is_live(&self, agent_id: &str) -> bool {
        let sessions = self.lock();
        sessions.current.contains_key(agent_id) || sessions.waiting.contains_key(agent_id)
    }
}

#[derive(Clone)]
struct Session {
    outbound: mpsc::Sender<Outbound>,
    /// Ends the session, whatever it is waiting for. Revoking the agent cancels
    /// it as well.
    close: CancellationToken,
    /// Set when a newer connection of the same agent takes over.
    superseded: CancellationToken,
}

impl Session {
    fn is(&self, other: &Session) -> bool {
        self.outbound.same_channel(&other.outbound)
    }

    fn supersede(&self) {
        // In this order: once closed, the session looks at `superseded`.
        self.superseded.cancel();
        self.close.cancel();
    }

    /// Queues `item` for the writer, waiting while the queue is full.
    async fn queue(&self, item: Outbound) -> Result<(), SessionError> {
        self.outbound
            .send(item)
            .await
            .map_err(|_| SessionError::Closed)
    }

    async fn reply(&self, payload: impl Into<Vec<u8>>) -> Result<(), SessionError> {
        self.queue(Outbound::Message(payload.into())).await
    }
}

/// Something for the writer task to send.
enum Outbound {
    Pong,
    /// A payload that still has to be encoded.
    Message(Vec<u8>),
}

/// Why a connection ended, other than the agent closing it.
#[derive(Debug, Error)]
enum SessionError {
    #[error("connection failed")]
    Io(#[from] io::Error),
    #[error("no valid message in time")]
    Timeout,
    #[error("the event receiver or the writer is gone")]
    Closed,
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
    fn log(&self, peer: SocketAddr) {
        // The error may quote the peer's bytes, so only its escaped form is logged.
        match self {
            Self::Io(_) | Self::Timeout | Self::Closed => {
                tracing::debug!(%peer, error = ?self, "agent connection ended");
            }
            Self::Replayed { is_live: true, .. } => tracing::warn!(
                %peer,
                error = ?self,
                "closing agent connection: an old message while the agent is connected"
            ),
            Self::Replayed { is_live: false, .. } => tracing::warn!(
                %peer,
                error = ?self,
                "closing agent connection: a replayed message, or the agent was restored from \
                 an old copy and needs `gosentra agent reset-counter`"
            ),
            Self::Store(_) => tracing::error!(%peer, error = ?self, "closing agent connection"),
            _ => tracing::warn!(%peer, error = ?self, "closing agent connection"),
        }
    }
}

/// A decrypted and verified message.
struct Message {
    agent: Arc<Agent>,
    /// Its counter, which the receiver still has to check.
    seq: u64,
    payload: Vec<u8>,
}

/// What every connection needs.
struct Service {
    agents: Arc<AgentDirectory>,
    registry: Arc<Registry>,
    events: mpsc::Sender<IngestEvent>,
    probe_rsync_no_data: bool,
    dump: Option<FrameDump>,
}

impl Service {
    /// Handles one connection until it ends.
    async fn serve(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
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
        let Some((Message { agent, payload, .. }, counter)) = first else {
            return Ok(());
        };
        let agent_id = &*agent.id;

        let (outbound, queue) = mpsc::channel(OUTBOUND_QUEUE);
        let session = Session {
            outbound,
            close: agent.revoked.child_token(),
            superseded: CancellationToken::new(),
        };
        if !self.register(agent_id, &session, peer, shutdown).await {
            // Dropped first for the same reason as below.
            drop((frames, writer, queue));
            self.unregister(agent_id, &session, shutdown).await;
            return Ok(());
        }
        let writer = run_writer(
            writer,
            queue,
            self.agents.clone(),
            agent.clone(),
            session.close.clone(),
        );
        let writer = tokio::spawn(writer);
        // A guard, so that the writer also stops if handling a message panics.
        let close_on_exit = session.close.clone().drop_guard();
        let messages = async {
            // Not before the session is registered, because until then a replay
            // of its first message could still displace it.
            if counter == First::Accepted {
                self.withdraw_counter_reset(&agent).await;
            }
            self.handle_messages(&mut frames, &session, &agent, payload)
                .await
        };
        let messages = session.close.run_until_cancelled(messages);
        let result = shutdown.run_until_cancelled(messages).await.flatten();

        // Both halves are dropped first, so that the connection closes at once
        // even if reporting the disconnect has to wait.
        drop(close_on_exit);
        let _ = writer.await;
        drop(frames);
        self.unregister(agent_id, &session, shutdown).await;
        tracing::info!(%peer, ?agent_id, "agent session ended");
        result.unwrap_or(Ok(()))
    }

    /// Waits for the first valid message, answering pings meanwhile. Returns it
    /// with what became of its counter, or `None` if the peer closes the
    /// connection.
    async fn first_message(
        &self,
        frames: &mut FrameReader,
        writer: &mut OwnedWriteHalf,
    ) -> Result<Option<(Message, First)>, SessionError> {
        while let Some(frame) = frames.next().await? {
            if frame != PING {
                let message = self.open(&frame, None).await?;
                let counter = self.accept_first(&message).await?;
                return Ok(Some((message, counter)));
            }
            let mut pong = BytesMut::new();
            write_frame(PONG, &mut pong)?;
            writer.write_all(&pong).await?;
        }
        Ok(None)
    }

    /// Handles `first` and everything after it until the peer closes.
    async fn handle_messages(
        &self,
        frames: &mut FrameReader,
        session: &Session,
        agent: &Arc<Agent>,
        first: Vec<u8>,
    ) -> Result<(), SessionError> {
        self.handle(session, &agent.id, &first).await?;
        while let Some(frame) = frames.next().await? {
            if frame == PING {
                session.queue(Outbound::Pong).await?;
            } else {
                let message = self.open(&frame, Some(agent)).await?;
                if agent.window().accept(message.seq) {
                    self.handle(session, &agent.id, &message.payload).await?;
                } else {
                    count_replayed();
                    tracing::warn!(agent_id = ?agent.id, seq = message.seq, "replayed message skipped");
                }
            }
        }
        Ok(())
    }

    /// Checks the counter of the first message of a connection. One that would
    /// be refused restarts the counter if an operator has asked for a reset, but
    /// not next to a live agent, where it is most likely a replay.
    async fn accept_first(&self, message: &Message) -> Result<First, SessionError> {
        let Message { agent, seq, .. } = message;
        let is_live = self.registry.is_live(&agent.id);
        let (first, peak) = {
            let mut window = agent.window();
            (window.accept_first(*seq, is_live), window.peak())
        };
        match first {
            First::Accepted => {}
            First::RolledBack => tracing::warn!(
                agent_name = ?agent.name,
                seq,
                peak,
                "message counter went back while the agent was offline"
            ),
            First::Refused if !is_live && self.agents.reset_counter(agent, *seq).await? => {
                tracing::warn!(
                    agent_name = ?agent.name,
                    seq,
                    peak,
                    "message counter restarted, as requested"
                );
                return Ok(First::RolledBack);
            }
            First::Refused => {
                count_replayed();
                return Err(SessionError::Replayed {
                    agent_name: agent.name.clone(),
                    seq: *seq,
                    peak,
                    is_live,
                });
            }
        }
        Ok(first)
    }

    /// Drops a requested counter reset that `agent` turned out not to need. It
    /// would otherwise wait for the next refused message, such as an old replay.
    async fn withdraw_counter_reset(&self, agent: &Agent) {
        match self.agents.withdraw_counter_reset(agent).await {
            Ok(true) => tracing::warn!(
                agent_name = ?agent.name,
                "the requested counter reset was not needed and is withdrawn"
            ),
            Ok(false) => {}
            Err(err) => tracing::error!(
                agent_name = ?agent.name,
                error = ?err,
                "looking for a requested counter reset failed"
            ),
        }
    }

    /// Decrypts and verifies a message. If the connection is already bound to
    /// an agent, the message must carry the id of that agent.
    async fn open(
        &self,
        frame: &[u8],
        bound_to: Option<&Arc<Agent>>,
    ) -> Result<Message, SessionError> {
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
            payload: decoded.payload,
        })
    }

    /// Makes `session` the agent's current one, closing any older one. Returns
    /// `false` if a newer connection takes over first, the agent is revoked or
    /// the server is stopping. Either way [`Service::unregister`] must follow:
    /// a closed older session leaves its entry to this one.
    ///
    /// Here and in [`Service::unregister`], room in the event channel is
    /// reserved first. The registry change and the event are then one step
    /// under the registry lock, so events arrive in the order of the changes.
    async fn register(
        &self,
        agent_id: &str,
        session: &Session,
        peer: SocketAddr,
        shutdown: &CancellationToken,
    ) -> bool {
        {
            // Older connections close right away, however long the wait below
            // takes. The entry of a current one is overwritten afterwards.
            let mut sessions = self.registry.lock();
            if let Some(current) = sessions.current.get(agent_id) {
                current.supersede();
            }
            let older = sessions
                .waiting
                .insert(agent_id.to_owned(), session.clone());
            if let Some(older) = older {
                older.supersede();
            }
        }
        let room = session.close.run_until_cancelled(self.events.reserve());
        let room = shutdown.run_until_cancelled(room).await.flatten();

        let mut sessions = self.registry.lock();
        let is_newest = sessions
            .waiting
            .get(agent_id)
            .is_some_and(|waiting| waiting.is(session));
        if !is_newest {
            return false;
        }
        sessions.waiting.remove(agent_id);
        let Some(Ok(room)) = room else {
            if let Some(older) = sessions.current.get_mut(agent_id) {
                *older = session.clone();
            }
            return false;
        };
        sessions
            .current
            .insert(agent_id.to_owned(), session.clone());
        room.send(IngestEvent::Connected {
            agent_id: agent_id.to_owned(),
            peer,
        });
        tracing::info!(%peer, ?agent_id, "agent connected");
        true
    }

    /// Removes `session` and reports the disconnect, unless another session has
    /// taken over.
    async fn unregister(&self, agent_id: &str, session: &Session, shutdown: &CancellationToken) {
        let room = tokio::select! {
            biased;
            () = session.superseded.cancelled() => return,
            room = self.events.reserve() => room.ok(),
            () = shutdown.cancelled() => None,
        };
        let mut sessions = self.registry.lock();
        let is_current = sessions
            .current
            .get(agent_id)
            .is_some_and(|current| current.is(session));
        if is_current {
            sessions.current.remove(agent_id);
            if let Some(room) = room {
                room.send(IngestEvent::Disconnected {
                    agent_id: agent_id.to_owned(),
                });
            }
        }
    }

    async fn handle(
        &self,
        session: &Session,
        agent_id: &str,
        payload: &[u8],
    ) -> Result<(), SessionError> {
        match parse_control(payload) {
            Some(AgentControl::Startup { version }) => {
                tracing::debug!(?agent_id, ?version, "agent started");
                session.reply(ACK).await
            }
            Some(AgentControl::Keepalive(info)) => {
                session.reply(ACK).await?;
                self.emit(IngestEvent::Keepalive {
                    agent_id: agent_id.to_owned(),
                    info,
                })
                .await
            }
            Some(AgentControl::Shutdown) => {
                tracing::debug!(?agent_id, "agent is shutting down");
                Ok(())
            }
            Some(AgentControl::RequestResponse { counter, .. }) => {
                tracing::debug!(?agent_id, ?counter, "request response ignored");
                Ok(())
            }
            None => self.handle_event(session, agent_id, payload).await,
        }
    }

    /// Handles a payload that is not a control message. One that does not parse
    /// is skipped: the agent is authenticated, and closing the connection would
    /// only make it reconnect and send the same again.
    async fn handle_event(
        &self,
        session: &Session,
        agent_id: &str,
        payload: &[u8],
    ) -> Result<(), SessionError> {
        let event = match parse_event(payload) {
            Ok(event) => event,
            Err(err) => {
                tracing::warn!(?agent_id, error = ?err, "event skipped");
                return Ok(());
            }
        };
        if event.mq != RSYNC_QUEUE {
            return self
                .emit(IngestEvent::Event {
                    agent_id: agent_id.to_owned(),
                    mq: event.mq,
                    location: event.location,
                    message: event.message.to_vec(),
                })
                .await;
        }
        match parse_rsync(event.message) {
            Ok(RsyncMsg::State { component, .. }) => {
                self.emit(IngestEvent::RsyncState {
                    agent_id: agent_id.to_owned(),
                    component,
                })
                .await
            }
            Ok(RsyncMsg::IntegrityCheckGlobal {
                component,
                id,
                begin,
                end,
                ..
            }) if self.probe_rsync_no_data => {
                let no_data = dbsync_reply(&component, DbsyncReply::NoData, &begin, &end, id);
                session.reply(no_data).await
            }
            // Silence tells the agent that it is in sync.
            Ok(_) => Ok(()),
            Err(err) => {
                tracing::warn!(?agent_id, error = ?err, "rsync message skipped");
                Ok(())
            }
        }
    }

    /// Hands over an event, waiting while the channel is full.
    async fn emit(&self, event: IngestEvent) -> Result<(), SessionError> {
        self.events
            .send(event)
            .await
            .map_err(|_| SessionError::Closed)
    }
}

fn count_replayed() {
    metrics::counter!("gosentra_messages_refused_total", "reason" => "replayed").increment(1);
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

    /// The next frame, or `None` once the peer has closed.
    async fn next(&mut self) -> Result<Option<Bytes>, SessionError> {
        loop {
            if let Some(frame) = split_frame(&mut self.buf)? {
                return Ok(Some(frame));
            }
            self.buf.reserve(READ_CHUNK);
            if self.stream.read_buf(&mut self.buf).await? == 0 {
                return Ok(None);
            }
        }
    }
}

/// Writes queued messages until `close` is cancelled, and cancels it if writing
/// is no longer possible.
async fn run_writer(
    stream: OwnedWriteHalf,
    queue: mpsc::Receiver<Outbound>,
    agents: Arc<AgentDirectory>,
    agent: Arc<Agent>,
    close: CancellationToken,
) {
    let _close_on_exit = close.clone().drop_guard();
    let written = close.run_until_cancelled(write_messages(stream, queue, &agents, &agent));
    match written.await {
        Some(Err(SessionError::Io(err))) => {
            tracing::debug!(error = ?err, "writing to agent failed");
        }
        Some(Err(SessionError::Store(err))) => {
            tracing::error!(agent_id = ?agent.id, error = ?err, "closing agent connection");
        }
        Some(Err(err)) => {
            tracing::warn!(agent_id = ?agent.id, error = ?err, "closing agent connection");
        }
        Some(Ok(())) | None => {}
    }
}

async fn write_messages(
    mut stream: OwnedWriteHalf,
    mut queue: mpsc::Receiver<Outbound>,
    agents: &AgentDirectory,
    agent: &Agent,
) -> Result<(), SessionError> {
    let mut counter = TxCounter::new(agents, agent);
    let mut out = BytesMut::new();
    while let Some(item) = queue.recv().await {
        out.clear();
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
    }
    Ok(())
}

/// Writes the first messages of each agent to `<id>-<nnnn>.hex` files.
struct FrameDump {
    dir: PathBuf,
    /// Messages dumped so far, by agent id.
    counts: Mutex<HashMap<String, u32>>,
}

impl FrameDump {
    fn new(dir: PathBuf) -> FrameDump {
        FrameDump {
            dir,
            counts: Mutex::default(),
        }
    }

    /// Returns when the file is written. A failure is only logged.
    async fn store(&self, agent_id: &str, frame: &[u8]) {
        let number = {
            let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
            let count = counts.entry(agent_id.to_owned()).or_default();
            if *count == MAX_DUMPS {
                return;
            }
            *count += 1;
            *count
        };
        let path = self.dir.join(format!("{agent_id}-{number:04}.hex"));
        let text = hex::encode(frame);
        // `create_new` keeps the files of an earlier run.
        let write = move || File::create_new(path)?.write_all(text.as_bytes());
        let written = tokio::task::spawn_blocking(write)
            .await
            .unwrap_or_else(|err| Err(io::Error::other(err)));
        if let Err(err) = written {
            tracing::warn!(?agent_id, number, error = ?err, "dumping a message failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use tempfile::TempDir;

    use super::*;
    use crate::directory::tests::{directory, token};

    const ID: &str = "001";

    /// A service with room for one event. The `TempDir` must outlive it.
    async fn service() -> (TempDir, Service, mpsc::Receiver<IngestEvent>) {
        let (dir, _store, agents) = directory().await;
        let (events, receiver) = mpsc::channel(1);
        let service = Service {
            agents: Arc::new(agents),
            registry: Arc::default(),
            events,
            probe_rsync_no_data: false,
            dump: None,
        };
        (dir, service, receiver)
    }

    fn session() -> Session {
        Session {
            outbound: mpsc::channel(1).0,
            close: CancellationToken::new(),
            superseded: CancellationToken::new(),
        }
    }

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn connected(port: u16) -> IngestEvent {
        IngestEvent::Connected {
            agent_id: ID.to_owned(),
            peer: peer(port),
        }
    }

    #[tokio::test]
    async fn message_that_cannot_be_encoded_closes_the_session() {
        let (_dir, store, agents) = directory().await;
        let token = token(&store, None).await;
        let key = agents.enroll(Some(&token), "web01").await.unwrap();
        let listener = TcpListener::bind(peer(0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(addr).await.unwrap();
        let (_reader, writer) = listener.accept().await.unwrap().0.into_split();
        // The sender stays alive, so only the failure can end the writer.
        let (outbound, queue) = mpsc::channel(1);
        let oversized = Outbound::Message(vec![b'a'; MAX_PAYLOAD + 1]);
        assert!(outbound.try_send(oversized).is_ok());
        let close = CancellationToken::new();

        let agent = agents.get(&key.id).unwrap();
        let writer = run_writer(writer, queue, Arc::new(agents), agent, close.clone());

        timeout(Duration::from_secs(5), writer).await.unwrap();
        assert!(close.is_cancelled());
    }

    /// Polls by hand to replace a session after it got room in the event
    /// channel, but before it could use that room.
    #[tokio::test]
    async fn replaced_waiting_session_emits_nothing() {
        let (_dir, service, mut receiver) = service().await;
        let (first, second, third) = (session(), session(), session());
        let shutdown = CancellationToken::new();
        let mut first = pin!(service.register(ID, &first, peer(1), &shutdown));
        let mut second = pin!(service.register(ID, &second, peer(2), &shutdown));
        let mut third = pin!(service.register(ID, &third, peer(3), &shutdown));
        let mut cx = Context::from_waker(Waker::noop());

        assert_eq!(first.as_mut().poll(&mut cx), Poll::Ready(true));
        assert_eq!(second.as_mut().poll(&mut cx), Poll::Pending);
        // Gives the room to the second session, which has queued for it.
        assert_eq!(receiver.try_recv(), Ok(connected(1)));
        assert_eq!(third.as_mut().poll(&mut cx), Poll::Pending);

        assert_eq!(second.as_mut().poll(&mut cx), Poll::Ready(false));
        assert_eq!(third.as_mut().poll(&mut cx), Poll::Ready(true));
        assert_eq!(receiver.try_recv(), Ok(connected(3)));
        assert!(receiver.try_recv().is_err());
        assert!(service.registry.lock().waiting.is_empty());
    }

    /// The agent is revoked while its second session waits to register. The
    /// third one was authenticated before that, but comes to register later.
    #[tokio::test]
    async fn disconnect_is_reported_once_after_several_revoked_sessions() {
        let (_dir, service, mut receiver) = service().await;
        let (first, second, third) = (session(), session(), session());
        let shutdown = CancellationToken::new();
        let mut cx = Context::from_waker(Waker::noop());

        assert!(service.register(ID, &first, peer(1), &shutdown).await);
        let mut register = pin!(service.register(ID, &second, peer(2), &shutdown));
        assert_eq!(register.as_mut().poll(&mut cx), Poll::Pending);
        let mut first_end = pin!(service.unregister(ID, &first, &shutdown));
        assert_eq!(first_end.as_mut().poll(&mut cx), Poll::Ready(()));

        second.close.cancel();
        third.close.cancel();
        assert_eq!(register.as_mut().poll(&mut cx), Poll::Ready(false));
        let mut second_end = pin!(service.unregister(ID, &second, &shutdown));
        assert_eq!(second_end.as_mut().poll(&mut cx), Poll::Pending);
        assert!(!service.register(ID, &third, peer(3), &shutdown).await);
        assert_eq!(second_end.as_mut().poll(&mut cx), Poll::Ready(()));
        let mut third_end = pin!(service.unregister(ID, &third, &shutdown));
        assert_eq!(third_end.as_mut().poll(&mut cx), Poll::Pending);

        assert_eq!(receiver.try_recv(), Ok(connected(1)));
        assert_eq!(third_end.as_mut().poll(&mut cx), Poll::Ready(()));
        let disconnected = IngestEvent::Disconnected {
            agent_id: ID.to_owned(),
        };
        assert_eq!(receiver.try_recv(), Ok(disconnected));
        assert!(receiver.try_recv().is_err());
        let sessions = service.registry.lock();
        assert!(sessions.current.is_empty() && sessions.waiting.is_empty());
    }
}
