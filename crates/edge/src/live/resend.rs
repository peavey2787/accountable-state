//! When to send a message again that got no answer: after a while, then after twice as long, and so
//! on. At a fixed gap, a receiver or link slower than that gap would get copies faster than it
//! handles them, and whatever comes next would wait behind an ever-growing backlog.

/// The wait for one answer.
#[derive(Clone, Copy, Debug)]
struct Wait {
    since: u64,
    lasted: u64,
    /// The tick to send again at.
    again_at: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Resend {
    /// `None` until the wait has begun.
    wait: Option<Wait>,
    gap: u64,
    least: u64,
    most: u64,
    /// How long the last answer took.
    took: u64,
}
impl Resend {
    /// The first gap is `least` ticks; no gap is longer than `most` (or `least`, if that is more),
    /// unless the last answer took longer: a receiver that slow would get ever more copies.
    pub(crate) fn new(least: u64, most: u64) -> Self {
        Self {
            wait: None,
            gap: least,
            least,
            most: most.max(least),
            took: 0,
        }
    }
    /// Whether to send again now. Ask every tick: the wait begins with the first question.
    pub(crate) fn due(&mut self, now: u64) -> bool {
        let wait = self.wait.get_or_insert(Wait {
            since: now,
            lasted: 0,
            again_at: now + self.gap,
        });
        wait.lasted = now.saturating_sub(wait.since);
        if now < wait.again_at {
            return false;
        }
        self.gap = (self.gap * 2).min(self.most.max(self.took));
        wait.again_at = now + self.gap;
        true
    }
    /// Nothing is unanswered: the next wait has not begun.
    pub(crate) fn restart(&mut self) {
        self.wait = None;
    }
    /// An answer came. Later gaps are shorter again, but only by half: the next answer is likely
    /// to take as long as this one did.
    pub(crate) fn answered(&mut self) {
        self.took = self.wait.map_or(0, |w| w.lasted);
        self.gap = (self.gap / 2).max(self.least);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ticks at which something first asked about at tick 100 is sent again, up to `end`.
    fn resends(r: &mut Resend, end: u64) -> Vec<u64> {
        (100..=end).filter(|now| r.due(*now)).collect()
    }

    #[test]
    fn the_gap_doubles_up_to_the_longest() {
        let mut r = Resend::new(10, 40);
        assert_eq!(resends(&mut r, 250), vec![110, 130, 170, 210, 250]);
    }

    #[test]
    fn the_longest_gap_is_never_below_the_first() {
        let mut r = Resend::new(10, 2);
        assert_eq!(resends(&mut r, 130), vec![110, 120, 130]);
    }

    #[test]
    fn a_gap_may_be_as_long_as_the_last_answer_took() {
        let mut r = Resend::new(10, 40);
        assert_eq!(resends(&mut r, 220), vec![110, 130, 170, 210]);
        r.answered();
        r.restart();
        assert_eq!(resends(&mut r, 600), vec![120, 160, 240, 360, 480, 600]);
        r.restart();
        assert!(!r.due(1_000));
        r.answered();
        r.restart();
        let gaps = resends(&mut r, 400);
        assert_eq!(gaps[1] - gaps[0], 40, "a quick answer ends that");
    }

    #[test]
    fn an_answer_halves_the_gap_and_a_new_wait_begins_when_asked() {
        let mut r = Resend::new(10, 640);
        assert_eq!(resends(&mut r, 170), vec![110, 130, 170]);
        r.answered();
        r.restart();
        assert!(!r.due(500));
        assert!(!r.due(539));
        assert!(r.due(540), "40 ticks after the wait began, not 80 or 10");
        (0..9).for_each(|_| r.answered());
        r.restart();
        assert!(!r.due(900));
        assert!(r.due(910), "never shorter than the first gap");
    }
}
