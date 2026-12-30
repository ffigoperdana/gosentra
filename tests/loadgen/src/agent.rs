//! One agent and its connection to the server.
//!
//! It connects, sends keepalives and gives up a connection like a stock agent,
//! see sections 3 and 7 of `docs/protocol/wazuh-4.14.md`. It differs in that it
//! never loses a line of its own, so that every line that is missing in the end
//! is one that the server has lost:
//!
//! - It keeps all lines that it cannot send yet. A stock agent keeps 1024 while
//!   it is offline and drops the others. [`Report::largest_backlog`] tells
//!   whether it could have come to that, up to 500 lines per second.
//! - It sends a line again if the connection ended while it was sending it.
//! - It sends as fast as it can. A stock agent sends at most 500 events per
//!   second by default, so with more lines than that it drops some even if the
//!   server keeps up. The backlog does not show this.

use std::collections::VecDeque;
use std::time::Duration;
use std::{fmt, io};

use bytes::BytesMut;
use gosentra_proto::control::ACK;
use gosentra_proto::frame::{split_frame, write_frame};
use gosentra_proto::keys::{AgentKey, DerivedKey};
use gosentra_proto::secure::{Counters, decode, encode};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::select;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

use crate::lines::line;
use crate::pace::Schedule;

/// How often a stock agent sends a keepalive.
const KEEPALIVE_PERIOD: Duration = Duration::from_secs(20);
/// It gives up a connection after this time without any ack.
const ACK_TIMEOUT: Duration = Duration::from_secs(60);
/// And also if it cannot send a message within this time.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Between two attempts to connect.
const CONNECT_PAUSE: Duration = Duration::from_secs(10);
/// How long the server may take at the end to read everything and to close.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

const STARTUP: &str = r#"#!-agent startup {"version":"v4.14.12"}"#;
const SHUTDOWN: &str = "#!-agent shutdown ";

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disconnect {
    NoAck,
    Blocked,
    Closed,
    Failed(io::ErrorKind),
    Unreadable,
    NotClosed,
}

impl fmt::Display for Disconnect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAck => write!(f, "no ack for {ACK_TIMEOUT:?}"),
            Self::Blocked => write!(f, "could not send for {SEND_TIMEOUT:?}"),
            Self::Closed => f.write_str("closed by the server"),
            Self::Failed(kind) => write!(f, "connection failed: {kind}"),
            Self::Unreadable => f.write_str("unreadable message from the server"),
            Self::NotClosed => write!(f, "not closed by the server for {CLOSE_TIMEOUT:?}"),
        }
    }
}

impl From<io::Error> for Disconnect {
    fn from(err: io::Error) -> Disconnect {
        Disconnect::Failed(err.kind())
    }
}

/// What an agent has done.
#[derive(Debug, Default)]
pub struct Report {
    pub sent: u64,
    /// Lines that were still to be sent at the end.
    pub unsent: u64,
    /// The text of the lines that were sent.
    pub bytes: u64,
    /// When the last line was sent, counted from the start.
    pub took: Duration,
    pub keepalives: u64,
    /// Keepalives without an ack.
    pub unanswered: u64,
    /// Attempts to connect that failed.
    pub refused: u64,
    pub disconnects: Vec<Disconnect>,
    pub longest_ack_wait: Duration,
    /// The longest time that it took to hand over one message to the system.
    pub longest_send: Duration,
    /// How late a line was at most.
    pub longest_delay: Duration,
    /// The most lines that were due at the same time and not sent yet.
    pub largest_backlog: u64,
}

/// A connection on which the server has acknowledged the startup.
pub struct Connection<S> {
    reader: Reader<S>,
    writer: WriteHalf<S>,
    acks: watch::Sender<Acks>,
    keepalive_at: Instant,
}

/// The acks of one connection.
#[derive(Debug)]
struct Acks {
    /// When the newest one came.
    last: Instant,
    /// When each message was sent that has none yet, the oldest first.
    awaited: VecDeque<Instant>,
    longest_wait: Duration,
}

impl Acks {
    fn arrived(&mut self) {
        self.last = Instant::now();
        if let Some(sent_at) = self.awaited.pop_front() {
            self.longest_wait = self.longest_wait.max(sent_at.elapsed());
        }
    }

    /// Also counts the waits that nothing has ended.
    fn longest_wait(&self) -> Duration {
        let oldest = self.awaited.front().map(Instant::elapsed);
        self.longest_wait.max(oldest.unwrap_or_default())
    }
}

/// Reads what the server sends.
struct Reader<S> {
    stream: ReadHalf<S>,
    buf: BytesMut,
}

impl<S: AsyncRead> Reader<S> {
    /// The next message. Loses nothing if the call is dropped.
    async fn next(&mut self, key: &DerivedKey) -> Result<Vec<u8>, Disconnect> {
        loop {
            let frame = split_frame(&mut self.buf).map_err(|_| Disconnect::Unreadable)?;
            if let Some(frame) = frame {
                let message = decode(&frame, key).map_err(|_| Disconnect::Unreadable)?;
                return Ok(message.payload);
            }
            if self.stream.read_buf(&mut self.buf).await? == 0 {
                return Err(Disconnect::Closed);
            }
        }
    }

    /// Notes the acks until the connection ends.
    async fn read_acks(&mut self, key: &DerivedKey, acks: &watch::Sender<Acks>) -> Disconnect {
        loop {
            match self.next(key).await {
                Ok(message) if message == ACK.as_bytes() => acks.send_modify(Acks::arrived),
                Ok(_) => {}
                Err(reason) => return reason,
            }
        }
    }
}

/// Returns once there has been no ack for too long.
async fn miss_ack(acks: &watch::Sender<Acks>) {
    loop {
        let deadline = acks.borrow().last + ACK_TIMEOUT;
        if Instant::now() >= deadline {
            return;
        }
        sleep_until(deadline).await;
    }
}

/// Returns once no message waits for its ack.
async fn all_acked(acks: &mut watch::Receiver<Acks>) {
    // Only fails without a sender, whose owner is also the one who waits.
    let _ = acks.wait_for(|acks| acks.awaited.is_empty()).await;
}

/// Writes messages and keeps the counters, which go on after a reconnect.
struct Sender {
    id: String,
    name: String,
    key: DerivedKey,
    counters: Counters,
    /// When the message was begun that is being sent.
    sending_since: Option<Instant>,
    report: Report,
}

impl Sender {
    async fn send(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        payload: &[u8],
    ) -> Result<(), Disconnect> {
        let mut message = format!("!{}!", self.id).into_bytes();
        let sealed = encode(payload, &self.key, self.counters.next(), rand::random());
        message.extend(sealed.expect("no message here is too large"));
        let mut frame = BytesMut::new();
        write_frame(&message, &mut frame).expect("no message here is too large");

        self.sending_since = Some(Instant::now());
        let written = timeout(SEND_TIMEOUT, stream.write_all(&frame)).await;
        self.end_send();
        Ok(written.map_err(|_| Disconnect::Blocked)??)
    }

    /// Notes how long the last message took, whether or not it was sent.
    fn end_send(&mut self) {
        if let Some(since) = self.sending_since.take() {
            self.report.longest_send = self.report.longest_send.max(since.elapsed());
        }
    }

    /// To be called before lines count as sent: the backlog only grows until then.
    fn note_backlog(&mut self, schedule: &Schedule) {
        let waiting = schedule.waiting(Instant::now());
        self.report.largest_backlog = self.report.largest_backlog.max(waiting);
    }

    /// Sends the keepalives and the lines, each at its time. Returns once all
    /// lines are sent and everything is acknowledged.
    async fn send_all(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        schedule: &mut Schedule,
        acks: &watch::Sender<Acks>,
        keepalive_at: &mut Instant,
    ) -> Result<(), Disconnect> {
        let mut acked = acks.subscribe();
        let keepalive = format!(
            "#!-Linux |{} |6.1.0-18-amd64 |#1 SMP Debian 6.1.76-1 |x86_64 \
             [Debian GNU/Linux|debian: 12 (bookworm)] - Wazuh v4.14.12\nx merged.mg\n\
             #\"_agent_ip\":192.0.2.10\n",
            self.name
        );
        loop {
            let next = schedule.next();
            let due_at = next.map_or_else(Instant::now, |line| line.at);
            select! {
                biased;
                // First, because a line can always be due.
                () = sleep_until(*keepalive_at) => {
                    let now = Instant::now();
                    *keepalive_at = now + KEEPALIVE_PERIOD;
                    acks.send_modify(|acks| acks.awaited.push_back(now));
                    self.report.keepalives += 1;
                    self.send(stream, keepalive.as_bytes()).await?;
                }
                () = sleep_until(due_at), if next.is_some() => {
                    let Some(due) = next else { continue };
                    let line = line(due.number, OffsetDateTime::now_utc() - due.at.elapsed());
                    let payload = format!("1:{}:{}", line.location, line.text);
                    self.send(stream, payload.as_bytes()).await?;
                    self.note_backlog(schedule);
                    schedule.sent();
                    self.report.sent += 1;
                    self.report.bytes += line.text.len() as u64;
                    self.report.took = schedule.start().elapsed();
                    self.report.longest_delay = self.report.longest_delay.max(due.at.elapsed());
                }
                () = all_acked(&mut acked), if next.is_none() => return Ok(()),
            }
        }
    }
}

pub struct Agent {
    /// A second one, for the messages from the server.
    key: DerivedKey,
    sender: Sender,
    has_connected: bool,
}

impl Agent {
    pub fn new(key: AgentKey) -> Agent {
        Agent {
            key: key.derived(),
            sender: Sender {
                key: key.derived(),
                id: key.id,
                name: key.name,
                counters: Counters {
                    global: 0,
                    local: 0,
                },
                sending_since: None,
                report: Report::default(),
            },
            has_connected: false,
        }
    }

    /// Connects with `open` and waits until the server has acknowledged the
    /// startup. If that fails, it tries again after a pause.
    pub async fn connect<S, F>(&mut self, open: impl Fn() -> F) -> Connection<S>
    where
        S: AsyncRead + AsyncWrite,
        F: Future<Output = io::Result<S>>,
    {
        loop {
            match self.try_connect(open()).await {
                Ok(connection) => return connection,
                Err(reason) => {
                    self.sender.report.refused += 1;
                    eprintln!("{}: not connected: {reason}", self.sender.name);
                    sleep(CONNECT_PAUSE).await;
                }
            }
        }
    }

    async fn try_connect<S>(
        &mut self,
        stream: impl Future<Output = io::Result<S>>,
    ) -> Result<Connection<S>, Disconnect>
    where
        S: AsyncRead + AsyncWrite,
    {
        let (stream, mut writer) = split(stream.await?);
        let buf = BytesMut::new();
        let mut reader = Reader { stream, buf };
        let sent_at = Instant::now();
        self.sender.send(&mut writer, STARTUP.as_bytes()).await?;
        let acked = async {
            while reader.next(&self.key).await? != ACK.as_bytes() {}
            Ok(())
        };
        let acked = timeout_at(sent_at + ACK_TIMEOUT, acked).await;
        let report = &mut self.sender.report;
        report.longest_ack_wait = report.longest_ack_wait.max(sent_at.elapsed());
        acked.unwrap_or(Err(Disconnect::NoAck))?;

        let last = Instant::now();
        // A stock agent waits only on its first connection.
        let wait = if self.has_connected {
            Duration::ZERO
        } else {
            KEEPALIVE_PERIOD
        };
        self.has_connected = true;
        Ok(Connection {
            reader,
            writer,
            acks: watch::Sender::new(Acks {
                last,
                awaited: VecDeque::new(),
                longest_wait: Duration::ZERO,
            }),
            keepalive_at: last + wait,
        })
    }

    /// Sends all lines, over as many connections as that takes, and ends the
    /// last one in order. Can be dropped before.
    pub async fn run<S, F>(
        &mut self,
        open: impl Fn() -> F,
        mut connection: Connection<S>,
        schedule: &mut Schedule,
    ) where
        S: AsyncRead + AsyncWrite,
        F: Future<Output = io::Result<S>>,
    {
        while let Err(reason) = self.serve(&mut connection, schedule).await {
            self.report_disconnect(reason, schedule);
            drop(connection);
            connection = self.connect(&open).await;
        }
        if let Err(reason) = self.close(connection).await {
            self.report_disconnect(reason, schedule);
        }
    }

    fn report_disconnect(&mut self, reason: Disconnect, schedule: &Schedule) {
        let at = schedule.start().elapsed().as_secs_f64();
        eprintln!(
            "{}: disconnected after {at:.1}s: {reason}",
            self.sender.name
        );
        self.sender.report.disconnects.push(reason);
    }

    /// Sends what is left of `schedule` as long as the connection lasts.
    async fn serve<S>(
        &mut self,
        connection: &mut Connection<S>,
        schedule: &mut Schedule,
    ) -> Result<(), Disconnect>
    where
        S: AsyncRead + AsyncWrite,
    {
        let Connection {
            reader,
            writer,
            acks,
            keepalive_at,
        } = connection;
        // In one task, as far as they do not have to wait for each other: a
        // stock agent also receives while it cannot send.
        let result = select! {
            biased;
            reason = reader.read_acks(&self.key, acks) => Err(reason),
            () = miss_ack(acks) => Err(Disconnect::NoAck),
            result = self.sender.send_all(writer, schedule, acks, keepalive_at) => result,
        };
        self.sender.end_send();
        let report = &mut self.sender.report;
        let acks = acks.borrow();
        report.longest_ack_wait = report.longest_ack_wait.max(acks.longest_wait());
        report.unanswered += acks.awaited.len() as u64;
        result
    }

    /// Ends the connection and waits until the server has read everything. With
    /// an ack that is not read, closing could destroy lines on their way.
    async fn close<S>(&mut self, connection: Connection<S>) -> Result<(), Disconnect>
    where
        S: AsyncRead + AsyncWrite,
    {
        let Connection {
            mut reader,
            mut writer,
            ..
        } = connection;
        self.sender.send(&mut writer, SHUTDOWN.as_bytes()).await?;
        writer.shutdown().await?;
        let closed = async {
            loop {
                match reader.next(&self.key).await {
                    Ok(_) => {}
                    Err(Disconnect::Closed) => return Ok(()),
                    Err(reason) => return Err(reason),
                }
            }
        };
        let closed = timeout(CLOSE_TIMEOUT, closed).await;
        closed.unwrap_or(Err(Disconnect::NotClosed))
    }

    /// What the agent has done, `schedule` being what is left.
    pub fn into_report(mut self, schedule: &Schedule) -> Report {
        self.sender.end_send();
        self.sender.note_backlog(schedule);
        self.sender.report.unsent = schedule.left();
        self.sender.report
    }
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use bytes::BytesMut;
    use gosentra_proto::control::{ACK, AgentControl, parse_control};
    use gosentra_proto::event::parse_event;
    use gosentra_proto::frame::{split_frame, write_frame};
    use gosentra_proto::secure::{decode, encode, split_agent_id};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
    use tokio::task::JoinHandle;
    use tokio::time::{Instant, timeout};

    use super::*;
    use crate::pace::Load;

    /// More than a connection ever holds in these tests.
    const ROOMY: usize = 1 << 20;

    fn key() -> AgentKey {
        AgentKey {
            id: "001".to_owned(),
            name: "load-001".to_owned(),
            ip: "any".to_owned(),
            raw_key: "a1".repeat(32),
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Received {
        Startup,
        Keepalive,
        Shutdown,
        Line(u64),
    }

    /// The server's end of a connection.
    struct Peer {
        stream: DuplexStream,
        buf: BytesMut,
        answers: u32,
    }

    impl Peer {
        /// The next message, or `None` once the agent has closed. Answers it
        /// like a server does.
        async fn recv(&mut self) -> Option<Received> {
            let received = self.recv_silently().await?;
            if matches!(received, Received::Startup | Received::Keepalive) {
                self.answer().await;
            }
            Some(received)
        }

        async fn answer(&mut self) {
            self.answers += 1;
            let ack = encode(ACK.as_bytes(), &key().derived(), (self.answers, 1), 7).unwrap();
            let mut frame = BytesMut::new();
            write_frame(&ack, &mut frame).unwrap();
            self.stream.write_all(&frame).await.unwrap();
        }

        async fn recv_silently(&mut self) -> Option<Received> {
            let frame = loop {
                if let Some(frame) = split_frame(&mut self.buf).unwrap() {
                    break frame;
                }
                if self.stream.read_buf(&mut self.buf).await.unwrap() == 0 {
                    return None;
                }
            };
            let (id, body) = split_agent_id(&frame).unwrap();
            assert_eq!(id, Some("001"));
            let payload = decode(body, &key().derived()).unwrap().payload;
            Some(match parse_control(&payload) {
                Some(AgentControl::Startup { version }) => {
                    assert_eq!(version.as_deref(), Some("v4.14.12"));
                    Received::Startup
                }
                Some(AgentControl::Keepalive(info)) => {
                    assert_eq!(info.agent_version.as_deref(), Some("v4.14.12"));
                    Received::Keepalive
                }
                Some(AgentControl::Shutdown) => Received::Shutdown,
                Some(other) => panic!("{other:?}"),
                None => {
                    let event = parse_event(&payload).unwrap();
                    assert_eq!(event.mq, '1');
                    assert!(event.location.starts_with('/'));
                    let text = event.message_lossy().into_owned();
                    let (_, number) = text.split_once("/load-").unwrap();
                    Received::Line(number.split_once('/').unwrap().0.parse().unwrap())
                }
            })
        }

        /// The numbers of all lines until the agent closes.
        async fn lines(&mut self) -> Vec<u64> {
            let mut numbers = Vec::new();
            while let Some(received) = self.recv().await {
                if let Received::Line(number) = received {
                    numbers.push(number);
                }
            }
            numbers
        }
    }

    /// Runs an agent for at most `limit`. Returns its connections, each of which
    /// holds `room` bytes that are not read.
    fn start(
        rate: u32,
        seconds: u32,
        room: usize,
        limit: Duration,
    ) -> (JoinHandle<Report>, UnboundedReceiver<Peer>) {
        let (peers, connections) = unbounded_channel();
        let open = move || {
            let (stream, theirs) = duplex(room);
            let peer = Peer {
                stream: theirs,
                buf: BytesMut::new(),
                answers: 0,
            };
            let accepted = peers.send(peer).map(|()| stream);
            ready(accepted.map_err(|_| io::ErrorKind::ConnectionRefused.into()))
        };
        let load = Load {
            agents: 1,
            rate,
            seconds,
        };
        let running = tokio::spawn(async move {
            let mut agent = Agent::new(key());
            let connection = agent.connect(&open).await;
            let mut schedule = load.schedule(0, Instant::now());
            let _ = timeout(limit, agent.run(&open, connection, &mut schedule)).await;
            agent.into_report(&schedule)
        });
        (running, connections)
    }

    const NO_LIMIT: Duration = Duration::from_secs(100_000);

    /// Within a few milliseconds, which is how exact a timer is.
    #[track_caller]
    fn assert_seconds(time: Duration, seconds: u64) {
        let expected = Duration::from_secs(seconds);
        let tolerance = Duration::from_millis(20);
        assert!(
            time.abs_diff(expected) <= tolerance,
            "{time:?}, not {seconds} s"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lines_and_keepalives_are_sent_on_time() {
        let (running, mut connections) = start(1, 50, ROOMY, NO_LIMIT);
        let mut peer = connections.recv().await.unwrap();
        assert_eq!(peer.recv().await, Some(Received::Startup));
        let started = Instant::now();
        let mut numbers = Vec::new();
        let mut keepalives = 0;
        loop {
            match peer.recv().await.unwrap() {
                Received::Line(number) => {
                    assert_seconds(started.elapsed(), number - 1);
                    numbers.push(number);
                }
                Received::Keepalive => {
                    keepalives += 1;
                    assert_seconds(started.elapsed(), 20 * keepalives);
                }
                last => {
                    assert_eq!(last, Received::Shutdown);
                    break;
                }
            }
        }
        // It closes in order, or lines on their way could be lost.
        assert_eq!(peer.recv().await, None);
        assert_eq!(numbers, (1..=50).collect::<Vec<_>>());
        drop(peer);

        let report = running.await.unwrap();
        assert_eq!((report.sent, report.unsent), (50, 0));
        assert_eq!((report.keepalives, report.unanswered), (2, 0));
        assert_eq!(report.disconnects, []);
        assert_seconds(report.longest_ack_wait, 0);
        assert_seconds(report.longest_delay, 0);
        assert_eq!(report.largest_backlog, 1);
        assert!(report.bytes > 50 * 100, "{}", report.bytes);
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_ack_is_waited_for_at_the_end() {
        let (running, mut connections) = start(1, 21, ROOMY, NO_LIMIT);
        let mut peer = connections.recv().await.unwrap();
        while peer.recv_silently().await != Some(Received::Line(21)) {
            if peer.answers == 0 {
                peer.answer().await;
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        peer.answer().await;
        assert_eq!(peer.recv().await, Some(Received::Shutdown));
        drop(peer);
        let report = running.await.unwrap();
        assert_eq!((report.keepalives, report.unanswered), (1, 0));
        assert_seconds(report.longest_ack_wait, 5);
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_after_60_seconds_without_an_ack() {
        let (running, mut connections) = start(2, 90, ROOMY, NO_LIMIT);
        let mut silent = connections.recv().await.unwrap();
        assert_eq!(silent.recv().await, Some(Received::Startup));
        let started = Instant::now();
        let mut numbers = Vec::new();
        while let Some(received) = silent.recv_silently().await {
            if let Received::Line(number) = received {
                numbers.push(number);
            }
        }
        assert_seconds(started.elapsed(), 60);

        let mut peer = connections.recv().await.unwrap();
        assert_eq!(peer.recv().await, Some(Received::Startup));
        // Not 20 seconds later, as on the first connection.
        assert_eq!(peer.recv().await, Some(Received::Keepalive));
        assert_seconds(started.elapsed(), 60);
        numbers.extend(peer.lines().await);
        assert_eq!(numbers, (1..=180).collect::<Vec<_>>());
        drop(peer);

        let report = running.await.unwrap();
        assert_eq!(report.sent, 180);
        assert_eq!(report.disconnects, [Disconnect::NoAck]);
        assert_eq!(report.unanswered, 2);
        assert_seconds(report.longest_ack_wait, 40);
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_after_30_seconds_of_blocked_sending_and_keeps_the_line() {
        let (running, mut connections) = start(10, 60, 4096, NO_LIMIT);
        let mut stuck = connections.recv().await.unwrap();
        assert_eq!(stuck.recv().await, Some(Received::Startup));
        let started = Instant::now();
        let mut peer = connections.recv().await.unwrap();
        // It has got stuck within the first 2 seconds.
        assert!((30..33).contains(&started.elapsed().as_secs()));
        let after = tokio::spawn(async move { peer.lines().await });
        let mut numbers = stuck.lines().await;
        assert!(!numbers.is_empty());
        numbers.extend(after.await.unwrap());
        assert_eq!(numbers, (1..=600).collect::<Vec<_>>());

        let report = running.await.unwrap();
        assert_eq!(report.sent, 600);
        assert_eq!(report.disconnects, [Disconnect::Blocked]);
        assert_seconds(report.longest_send, 30);
        // The one that got stuck, and what came in 30 seconds.
        assert_eq!(report.largest_backlog, 301);
    }

    #[tokio::test(start_paused = true)]
    async fn tries_again_to_connect_and_sends_what_has_come_meanwhile() {
        let (running, mut connections) = start(10, 30, ROOMY, NO_LIMIT);
        // As if there were too many connections from this address.
        drop(connections.recv().await.unwrap());
        let mut first = connections.recv().await.unwrap();
        let mut numbers = Vec::new();
        while numbers.len() < 50 {
            if let Received::Line(number) = first.recv().await.unwrap() {
                numbers.push(number);
            }
        }
        drop(first);
        drop(connections.recv().await.unwrap());
        let mut second = connections.recv().await.unwrap();
        numbers.extend(second.lines().await);
        drop(second);
        assert_eq!(numbers, (1..=300).collect::<Vec<_>>());

        let report = running.await.unwrap();
        assert_eq!((report.sent, report.unsent), (300, 0));
        assert_eq!(report.refused, 2);
        assert_eq!(report.disconnects, [Disconnect::Closed]);
        // The pause, but the next line was only due 0.1 seconds later.
        let late = report.longest_delay.as_millis();
        assert!((9_880..9_920).contains(&late), "{late}");
        assert_eq!(report.largest_backlog, 100);
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_not_sent_in_time_is_reported() {
        let (running, mut connections) = start(10, 10, 4096, Duration::from_secs(20));
        let mut stuck = connections.recv().await.unwrap();
        assert_eq!(stuck.recv().await, Some(Received::Startup));
        let report = running.await.unwrap();
        assert!(report.sent > 0 && report.unsent > 0, "{report:?}");
        assert_eq!(report.sent + report.unsent, 100);
        // All of them are due by then.
        assert_eq!(report.largest_backlog, report.unsent);
        // It was still blocked.
        let blocked = report.longest_send.as_secs();
        assert!((17..20).contains(&blocked), "{blocked}");
        assert_eq!(stuck.lines().await.len() as u64, report.sent);
    }
}
