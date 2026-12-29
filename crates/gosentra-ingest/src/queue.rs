//! The queue of events from the agents, bounded by the bytes it holds.
//!
//! The channel itself has no bound. Instead, every event carries the room that
//! it takes up, which returns when the event is dropped. So the bound lasts
//! until the event is dealt with, not only until it is taken from the channel.

use std::sync::{Arc, OnceLock};

use gosentra_proto::secure::MAX_MSG;
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

/// Counted for each event on top of its text.
const EVENT_OVERHEAD: usize = 512;

/// How much the event queue may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueLimits {
    pub bytes: usize,
    /// The part of `bytes` that one agent can take.
    pub bytes_per_agent: usize,
}

impl Default for QueueLimits {
    fn default() -> QueueLimits {
        QueueLimits {
            bytes: 32 << 20,
            bytes_per_agent: 4 << 20,
        }
    }
}

/// The room that an event takes up in the queue, returned on drop.
#[derive(Debug)]
pub struct QueueRoom {
    _agent: OwnedSemaphorePermit,
    _total: OwnedSemaphorePermit,
}

/// What agents report, in order per agent.
#[derive(Debug)]
pub enum IngestEvent {
    Log(LogEvent),
    /// One row of the state that an agent synchronizes.
    RsyncState {
        agent_id: Arc<str>,
        component: String,
        room: QueueRoom,
    },
}

/// A message from one of the agent's modules, mostly a log line.
#[derive(Debug)]
pub struct LogEvent {
    pub agent_id: Arc<str>,
    pub agent_name: Arc<str>,
    /// Queue identifier, e.g. `1` for logcollector.
    pub mq: char,
    pub location: String,
    /// The raw message bytes, which need not be UTF-8.
    pub message: Vec<u8>,
    /// When the server read the message.
    pub received_at: OffsetDateTime,
    pub room: QueueRoom,
}

/// What one agent can take of the queue, over all its connections. The queue
/// sets the size on first use.
#[derive(Debug, Default)]
pub(crate) struct AgentShare(OnceLock<Arc<Semaphore>>);

/// The sending side of the queue.
pub(crate) struct EventQueue {
    events: mpsc::UnboundedSender<IngestEvent>,
    total: Arc<Semaphore>,
    /// What `total` started with.
    size: usize,
    share: usize,
}

/// Tells how full the queue is, without keeping it open.
#[derive(Clone)]
pub(crate) struct QueueUsage {
    total: Arc<Semaphore>,
    size: usize,
}

impl QueueUsage {
    /// The room that is taken, also by events that have left the channel but
    /// are not dealt with yet.
    pub(crate) fn bytes(&self) -> usize {
        self.size - self.total.available_permits()
    }
}

impl EventQueue {
    pub(crate) fn new(limits: QueueLimits) -> (EventQueue, mpsc::UnboundedReceiver<IngestEvent>) {
        let (events, receiver) = mpsc::unbounded_channel();
        let total = limits.bytes.min(Semaphore::MAX_PERMITS);
        let queue = EventQueue {
            events,
            total: Arc::new(Semaphore::new(total)),
            size: total,
            // Otherwise an event could wait for more room than there is.
            share: limits.bytes_per_agent.min(total),
        };
        (queue, receiver)
    }

    pub(crate) fn usage(&self) -> QueueUsage {
        QueueUsage {
            total: self.total.clone(),
            size: self.size,
        }
    }

    /// Waits for room for an event with `len` bytes of text. One that is larger
    /// than the agent's share takes all of it.
    ///
    /// The share comes first, so that an agent that has used it up does not
    /// hold on to room that others could take.
    pub(crate) async fn room(&self, agent: &AgentShare, len: usize) -> QueueRoom {
        let cost = (len + EVENT_OVERHEAD).min(self.share);
        let cost = u32::try_from(cost).unwrap_or(u32::MAX);
        let share = agent.0.get_or_init(|| Arc::new(Semaphore::new(self.share)));
        QueueRoom {
            _agent: take(share, cost).await,
            _total: take(&self.total, cost).await,
        }
    }

    /// Waits until the agent could queue an event of the largest size, without
    /// keeping the room.
    pub(crate) async fn wait_for_room(&self, agent: &AgentShare) {
        drop(self.room(agent, MAX_MSG).await);
    }

    /// Returns `false` if the receiver is gone.
    pub(crate) fn send(&self, event: IngestEvent) -> bool {
        self.events.send(event).is_ok()
    }

    /// Waits until the receiver is gone.
    pub(crate) async fn closed(&self) {
        self.events.closed().await;
    }
}

async fn take(semaphore: &Arc<Semaphore>, permits: u32) -> OwnedSemaphorePermit {
    let taken = semaphore.clone().acquire_many_owned(permits).await;
    taken.expect("the semaphores of the queue are never closed")
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    fn queue(bytes: usize, bytes_per_agent: usize) -> EventQueue {
        EventQueue::new(QueueLimits {
            bytes,
            bytes_per_agent,
        })
        .0
    }

    /// Room for `len` bytes of text, or `None` if there is none for now.
    async fn try_room(queue: &EventQueue, agent: &AgentShare, len: usize) -> Option<QueueRoom> {
        let room = queue.room(agent, len);
        timeout(Duration::from_millis(100), room).await.ok()
    }

    #[tokio::test]
    async fn room_returns_when_dropped() {
        let queue = queue(1024, 1024);
        let agent = AgentShare::default();
        let first = try_room(&queue, &agent, 100).await.unwrap();
        // 612 of 1024 bytes are taken, and 512 more for each event.
        assert!(try_room(&queue, &agent, 0).await.is_none());
        drop(first);
        assert!(try_room(&queue, &agent, 512).await.is_some());
    }

    #[tokio::test]
    async fn usage_shows_the_room_that_is_taken() {
        let queue = queue(8 << 10, 1 << 10);
        let usage = queue.usage();
        assert_eq!(usage.bytes(), 0);
        let (first, second) = (AgentShare::default(), AgentShare::default());
        let small = try_room(&queue, &first, 100).await.unwrap();
        // Takes no more than its agent can.
        let large = try_room(&queue, &second, 5000).await.unwrap();
        assert_eq!(usage.bytes(), 612 + 1024);
        drop(small);
        assert_eq!(usage.bytes(), 1024);
        drop(large);
        assert_eq!(usage.bytes(), 0);
    }

    #[tokio::test]
    async fn one_agent_cannot_take_all_room() {
        let queue = queue(8 << 10, 1 << 10);
        let (stuck, other) = (AgentShare::default(), AgentShare::default());
        let _rooms = [
            try_room(&queue, &stuck, 0).await.unwrap(),
            try_room(&queue, &stuck, 0).await.unwrap(),
        ];
        assert!(try_room(&queue, &stuck, 0).await.is_none());
        assert!(try_room(&queue, &other, 512).await.is_some());
    }

    #[tokio::test]
    async fn agent_waiting_for_its_share_leaves_the_total_to_others() {
        let queue = queue(1536, 1024);
        let (stuck, other) = (AgentShare::default(), AgentShare::default());
        let _room = try_room(&queue, &stuck, 512).await.unwrap();
        let mut waiting = pin!(queue.room(&stuck, 0));
        let waited = timeout(Duration::from_millis(100), waiting.as_mut()).await;
        assert!(waited.is_err());
        assert!(try_room(&queue, &other, 0).await.is_some());
    }

    #[tokio::test]
    async fn agents_share_the_total() {
        let queue = queue(1024, 1024);
        let (first, second) = (AgentShare::default(), AgentShare::default());
        let room = try_room(&queue, &first, 512).await.unwrap();
        assert!(try_room(&queue, &second, 0).await.is_none());
        drop(room);
        assert!(try_room(&queue, &second, 0).await.is_some());
    }

    /// Whatever the limits are, it must not wait for ever.
    #[tokio::test]
    async fn event_larger_than_the_limits_gets_room() {
        for (bytes, bytes_per_agent) in [(8192, 1024), (1024, 8192), (usize::MAX, usize::MAX)] {
            let queue = queue(bytes, bytes_per_agent);
            let agent = AgentShare::default();
            let room = try_room(&queue, &agent, 100_000).await;
            assert!(room.is_some(), "{bytes}, {bytes_per_agent}");
        }
    }
}
