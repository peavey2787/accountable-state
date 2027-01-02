//! Which close attempt an epoch is at: attempts follow from how long it has waited for batches.
//!
//! The attempt number is one byte on the wire, and an epoch may wait for hours (a player alone
//! until the others reconnect), so attempts must not run out. The first ones last
//! `close_after_ticks`; once the epoch has waited [`STRETCH`] times that, each lasts a fixed share
//! of the wait so far. An epoch that waited long is then closed within a small fraction of that
//! wait once enough signers are back, and the numbers last for more than a year of play at one
//! attempt per second.

/// A late attempt lasts one part in this many of the wait before it.
const STRETCH: u64 = 16;

/// Every attempt with the wait at which it starts.
fn starts(close_after: u64) -> impl Iterator<Item = (u8, u64)> {
    (0..=u8::MAX).scan(0u64, move |waited, attempt| {
        *waited = waited.saturating_add(close_after.max(*waited / STRETCH));
        Some((attempt, *waited))
    })
}

/// How long the epoch being collected has waited for batches.
#[derive(Clone, Copy, Debug)]
pub(super) struct Waiting {
    /// Counted from this tick,
    since: u64,
    /// on top of this much: the wait before, as another node or an earlier process counted it.
    before: u64,
}
impl Waiting {
    pub(super) fn from_now(now: u64) -> Self {
        Self {
            since: now,
            before: 0,
        }
    }
    /// The wait of an epoch whose attempt `attempt` starts now.
    pub(super) fn at_attempt(attempt: u8, close_after: u64, now: u64) -> Self {
        let before = starts(close_after).find(|(a, _)| *a == attempt);
        Self {
            since: now,
            before: before.map_or(0, |(_, wait)| wait),
        }
    }
    /// The attempt it is at; `None` before the first one.
    pub(super) fn attempt(&self, close_after: u64, now: u64) -> Option<u8> {
        let waited = self.before.saturating_add(now.saturating_sub(self.since));
        starts(close_after)
            .take_while(|(_, wait)| *wait <= waited)
            .last()
            .map(|(attempt, _)| attempt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AFTER: u64 = 60;

    #[test]
    fn attempts_start_one_interval_apart_at_first() {
        let w = Waiting::from_now(1_000);
        assert_eq!(w.attempt(AFTER, 1_059), None);
        assert_eq!(w.attempt(AFTER, 1_060), Some(0));
        assert_eq!(w.attempt(AFTER, 1_119), Some(0));
        assert_eq!(w.attempt(AFTER, 1_000 + 16 * AFTER), Some(15));
    }

    #[test]
    fn a_long_wait_makes_attempts_longer_but_by_a_fixed_share_only() {
        let all: Vec<_> = starts(AFTER).collect();
        assert_eq!(all.len(), 256);
        for pair in all.windows(2) {
            let (wait, length) = (pair[0].1, pair[1].1 - pair[0].1);
            assert_eq!(length, AFTER.max(wait / STRETCH));
        }
        let year = 365 * 24 * 3_600 * 60;
        assert!(all[255].1 > year, "{}", all[255].1);
    }

    #[test]
    fn a_wait_taken_over_from_another_node_counts_on_from_its_attempt() {
        for attempt in [0, 1, 40, 255] {
            let w = Waiting::at_attempt(attempt, AFTER, 7);
            assert_eq!(w.attempt(AFTER, 7), Some(attempt));
            assert_eq!(w.attempt(AFTER, 6 + AFTER), Some(attempt));
        }
        let w = Waiting::at_attempt(1, AFTER, 7);
        assert_eq!(w.attempt(AFTER, 7 + AFTER), Some(2));
    }

    #[test]
    fn an_endless_wait_stays_at_the_last_attempt() {
        assert_eq!(Waiting::from_now(0).attempt(AFTER, u64::MAX), Some(255));
        assert_eq!(Waiting::from_now(0).attempt(u64::MAX, u64::MAX), Some(255));
    }
}
