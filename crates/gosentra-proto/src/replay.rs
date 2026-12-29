//! Which message counters of an agent have been seen, to refuse replays.

/// Numbers tracked: the highest one and the 63 below it.
pub const WINDOW: u64 = 64;
/// How far the counter of an agent that is not connected may go back. An agent
/// does not sync its counter to disk, so a power loss rewinds it.
pub const ROLLBACK: u64 = 20_000;

/// Orders counter pairs: the local counter stays below 10 000.
pub fn sequence(global: u32, local: u16) -> u64 {
    u64::from(global) * 10_000 + u64::from(local)
}

/// The highest sequence number accepted and which of those just below it were.
#[derive(Debug, Clone, Copy)]
pub struct ReplayWindow {
    highest: u64,
    /// The highest number ever accepted; a rollback does not lower it.
    peak: u64,
    /// Bit `n` is set when `highest - n` has been seen.
    seen: u64,
}

/// What [`ReplayWindow::accept_first`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum First {
    Accepted,
    /// Accepted although the counter went back; the window restarted there.
    RolledBack,
    Refused,
}

impl ReplayWindow {
    /// A window in which everything up to `highest` counts as seen.
    pub fn starting_at(highest: u64) -> ReplayWindow {
        ReplayWindow {
            highest,
            peak: highest,
            seen: u64::MAX,
        }
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }

    /// The value to persist: [`ReplayWindow::starting_at`] it after a restart.
    pub fn peak(&self) -> u64 {
        self.peak
    }

    /// Records `seq` in the middle of a session. Returns `false` if it has been
    /// seen or is too old to tell.
    pub fn accept(&mut self, seq: u64) -> bool {
        if seq > self.highest {
            let ahead = seq - self.highest;
            let kept = if ahead < WINDOW {
                self.seen << ahead
            } else {
                0
            };
            self.seen = kept | 1;
            self.highest = seq;
            self.peak = self.peak.max(seq);
            return true;
        }
        let behind = self.highest - seq;
        if behind >= WINDOW || self.seen & (1 << behind) != 0 {
            return false;
        }
        self.seen |= 1 << behind;
        true
    }

    /// Like [`ReplayWindow::accept`], for the first message of a connection. If
    /// no other connection of the agent is live, a counter at most [`ROLLBACK`]
    /// below the peak is taken as well. Measured from the peak, so that
    /// rollbacks cannot be chained.
    ///
    /// Numbers between the rolled-back counter and the peak are accepted again
    /// after a rollback, so a recording within [`ROLLBACK`] of the peak can be
    /// replayed on each reconnect while the agent is offline.
    pub fn accept_first(&mut self, seq: u64, agent_is_live: bool) -> First {
        if self.accept(seq) {
            First::Accepted
        } else if !agent_is_live && self.peak - seq <= ROLLBACK {
            let peak = self.peak;
            *self = ReplayWindow {
                peak,
                ..ReplayWindow::starting_at(seq)
            };
            First::RolledBack
        } else {
            First::Refused
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn sequence_orders_counters() {
        assert!(sequence(0, 9997) < sequence(1, 1));
    }

    #[test]
    fn accepts_swapped_messages_once() {
        let mut w = ReplayWindow::starting_at(100);
        assert!(w.accept(102) && w.accept(101));
        assert!(!w.accept(101) && !w.accept(102) && !w.accept(100));
    }

    #[test]
    fn window_has_64_places() {
        let mut w = ReplayWindow::starting_at(0);
        assert!(w.accept(1000));
        assert!(!w.accept(936));
        assert!(w.accept(937));
    }

    #[test]
    fn first_message_after_power_loss() {
        let mut w = ReplayWindow::starting_at(50_000);
        assert_eq!(w.accept_first(30_000, true), First::Refused);
        assert_eq!(w.accept_first(29_999, false), First::Refused);
        assert_eq!(w.accept_first(30_000, false), First::RolledBack);
        assert_eq!(w.highest(), 30_000);
        assert_eq!(w.accept_first(30_001, true), First::Accepted);
    }

    #[test]
    fn refusal_leaves_the_window_unchanged() {
        let mut w = ReplayWindow::starting_at(50_000);
        assert!(w.accept(50_002));
        assert_eq!(w.accept_first(50_002, true), First::Refused);
        assert_eq!(w.accept_first(1, false), First::Refused);
        assert_eq!(w.highest(), 50_002);
        assert!(!w.accept(50_002));
        assert!(w.accept(50_001));
    }

    #[test]
    fn rollback_restarts_the_window() {
        let mut w = ReplayWindow::starting_at(50_000);
        assert_eq!(w.accept_first(40_000, false), First::RolledBack);
        assert!(!w.accept(40_000) && !w.accept(39_999));
        assert!(w.accept(40_001));
    }

    #[test]
    fn rollbacks_cannot_be_chained() {
        let mut w = ReplayWindow::starting_at(50_000);
        assert_eq!(w.peak(), 50_000);
        assert_eq!(w.accept_first(30_000, false), First::RolledBack);
        assert_eq!(w.accept_first(29_999, false), First::Refused);
        assert_eq!((w.highest(), w.peak()), (30_000, 50_000));
        assert!(w.accept(30_001));
        assert_eq!(w.peak(), 50_000);
        assert!(w.accept(50_001));
        assert_eq!(w.peak(), 50_001);

        // What a restarted manager rebuilds from the persisted peak.
        let mut rebuilt = ReplayWindow::starting_at(w.peak());
        assert_eq!(rebuilt.accept_first(45_000, false), First::RolledBack);
    }

    proptest! {
        // Steps are relative to the highest number so far: most fall around
        // the window, some jump far ahead.
        #[test]
        fn accept_agrees_with_a_model(
            start in 0u64..200,
            steps in proptest::collection::vec(
                prop_oneof![8 => -80i64..80, 1 => 80..=i64::MAX],
                0..200,
            ),
        ) {
            let mut window = ReplayWindow::starting_at(start);
            let mut seen = HashSet::new();
            let mut highest = start;
            for step in steps {
                let seq = highest.saturating_add_signed(step);
                let expected = seq > start
                    && highest.saturating_sub(seq) < WINDOW
                    && !seen.contains(&seq);
                prop_assert_eq!(window.accept(seq), expected, "seq {}", seq);
                if expected {
                    seen.insert(seq);
                    highest = highest.max(seq);
                }
                prop_assert_eq!(window.highest(), highest);
            }
        }
    }
}
