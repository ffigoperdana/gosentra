//! When which line is due.

use std::time::Duration;

use tokio::time::Instant;

/// The part of the asked rate that has to be reached.
const KEPT: f64 = 0.99;

/// What all agents together send.
#[derive(Debug, Clone, Copy)]
pub struct Load {
    pub agents: u32,
    /// Lines per second.
    pub rate: u32,
    pub seconds: u32,
}

impl Load {
    pub fn lines(self) -> u64 {
        u64::from(self.rate) * u64::from(self.seconds)
    }

    /// The lines of one agent, the first of which is number 0.
    pub fn schedule(self, agent: u32, start: Instant) -> Schedule {
        Schedule {
            load: self,
            start,
            next: u64::from(agent) + 1,
        }
    }

    /// Lines per second, if the last of `sent` lines was sent `took` after the
    /// start.
    pub fn rate_reached(self, sent: u64, took: Duration) -> f64 {
        let asked = Duration::from_secs(self.seconds.into());
        sent as f64 / asked.max(took).as_secs_f64()
    }

    /// Whether this is the load that was asked for.
    pub fn is_kept(self, sent: u64, took: Duration) -> bool {
        sent == self.lines() && self.rate_reached(sent, took) >= KEPT * f64::from(self.rate)
    }
}

/// A line that is to be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Due {
    /// No other line of any agent has it. The first line is number 1.
    pub number: u64,
    pub at: Instant,
}

/// The lines that an agent has not sent yet. Each time is counted from the
/// start, so a delay does not make the following lines later.
#[derive(Debug)]
pub struct Schedule {
    load: Load,
    start: Instant,
    next: u64,
}

impl Schedule {
    pub fn start(&self) -> Instant {
        self.start
    }

    /// The next line, the same one until [`Schedule::sent`] is called.
    pub fn next(&self) -> Option<Due> {
        let number = self.next;
        let nanos = u128::from(number - 1) * 1_000_000_000 / u128::from(self.load.rate);
        (number <= self.load.lines()).then(|| Due {
            number,
            at: self.start + Duration::from_nanos(nanos as u64),
        })
    }

    /// Goes on to the line after the next one.
    pub fn sent(&mut self) {
        self.next += u64::from(self.load.agents);
    }

    /// How many lines are due at this time and not sent.
    pub fn waiting(&self, now: Instant) -> u64 {
        let Some(elapsed) = now.checked_duration_since(self.start) else {
            return 0;
        };
        // The other way round than in `next`, which rounds down.
        let last = (elapsed.as_nanos() + 1) * u128::from(self.load.rate);
        self.up_to(last.div_ceil(1_000_000_000) as u64)
    }

    /// How many lines are left.
    pub fn left(&self) -> u64 {
        self.up_to(self.load.lines())
    }

    /// How many lines are left up to this number.
    fn up_to(&self, last: u64) -> u64 {
        let after = (last.min(self.load.lines()) + 1).saturating_sub(self.next);
        after.div_ceil(u64::from(self.load.agents))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(agents: u32, rate: u32, seconds: u32) -> Load {
        Load {
            agents,
            rate,
            seconds,
        }
    }

    fn all_due(mut schedule: Schedule) -> Vec<Due> {
        let mut all = Vec::new();
        while let Some(due) = schedule.next() {
            assert_eq!(schedule.next(), Some(due));
            all.push(due);
            schedule.sent();
        }
        all
    }

    #[test]
    fn agents_share_all_lines() {
        let start = Instant::now();
        // Neither the rate nor the total is a multiple of the agents.
        let load = load(7, 100, 3);
        let schedules = (0..7).map(|agent| load.schedule(agent, start));
        let mut all: Vec<_> = schedules.flat_map(all_due).collect();
        all.sort_by_key(|due| due.number);
        let numbers: Vec<_> = all.iter().map(|due| due.number).collect();
        assert_eq!(numbers, (1..=300).collect::<Vec<_>>());
        assert_eq!(load.lines(), 300);
        for due in all {
            assert_eq!(
                due.at,
                start + Duration::from_millis(10) * (due.number as u32 - 1)
            );
        }
    }

    #[test]
    fn what_is_left_goes_down_to_zero() {
        let mut schedule = load(2, 5, 1).schedule(1, Instant::now());
        for left in [2, 1] {
            assert_eq!(schedule.left(), left);
            schedule.sent();
        }
        assert_eq!(schedule.left(), 0);
        assert_eq!(schedule.next(), None);
        // More agents than lines.
        assert_eq!(load(3, 1, 1).schedule(2, Instant::now()).left(), 0);
    }

    #[test]
    fn waiting_lines_are_those_that_are_due() {
        let start = Instant::now();
        // Its lines are due every 23.3 milliseconds, the first after 20.
        let mut schedule = load(7, 300, 1).schedule(6, start);
        let all = all_due(load(7, 300, 1).schedule(6, start));
        for sent in 0..=all.len() {
            for millis in 0..1100 {
                let now = start + Duration::from_millis(millis);
                let due = all.iter().filter(|due| due.at <= now).count();
                let waiting = due.saturating_sub(sent) as u64;
                assert_eq!(schedule.waiting(now), waiting, "{sent} sent, {millis} ms");
            }
            schedule.sent();
        }
        // To the nanosecond, although the time of a line is rounded.
        let schedule = load(1, 3, 1).schedule(0, start);
        let second = all_due(load(1, 3, 1).schedule(0, start))[1].at;
        assert_eq!(schedule.waiting(second - Duration::from_nanos(1)), 1);
        assert_eq!(schedule.waiting(second), 2);
    }

    #[test]
    fn a_generator_that_falls_behind_has_not_kept_the_rate() {
        let load = load(50, 500, 600);
        for (sent, took, reached, is_kept) in [
            // The last line is due just before the end.
            (300_000, 599.998, 500.0, true),
            (300_000, 606.0, 495.05, true),
            (300_000, 607.0, 494.23, false),
            (299_999, 600.0, 500.0, false),
            (0, 0.0, 0.0, false),
        ] {
            let took = Duration::from_secs_f64(took);
            let rate = load.rate_reached(sent, took);
            assert!((rate - reached).abs() < 0.01, "{rate}");
            assert_eq!(load.is_kept(sent, took), is_kept, "{sent} in {took:?}");
        }
    }
}
