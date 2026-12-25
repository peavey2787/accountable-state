//! Closing an epoch without its silent participants.
//!
//! When an epoch waits too long, the coordinator of the current attempt (rotating through the
//! signers) chooses which batches it contains. An honest node never signs two checkpoints for one
//! epoch, so a close must never choose a set other than one that may still certify. It is a vote
//! in the manner of Paxos, checked in `spec/CloseVote.tla`:
//!
//! 1. The coordinator proposes ([`PipeMsg::CloseProposal`]) and answers itself.
//! 2. A node answers a proposal no older than one it already answered. If it signed nothing, it
//!    promises never to sign the epoch from its own collection and never to adopt an older close;
//!    otherwise it reports the set it signed and its rank: 0 for its own full collection, `a + 1`
//!    for the close of attempt `a`.
//! 3. Once the answering nodes block every other set (the signers outside them cannot satisfy the
//!    certification policy), the coordinator closes with the highest-ranked reported set, or with
//!    the batches present when nobody reported one, unless it has since answered a later
//!    proposal itself.
//!
//! The promise is recorded durably before the answer leaves (see `accountable-state`'s release
//! hook), so a restarted process keeps it. So is the set behind each checkpoint this node signs: a
//! restarted process signs that epoch again from the same set and reports it, where one that
//! forgot it would promise anew and could sign a second set. When the coordinator's own answer
//! already blocks every other set (unanimity), it closes at once.
use super::collect::held_inputs;
use super::config::{PipeEvent, Suspicion, SuspicionKind};
use super::{Pipeline, Stage};
use crate::live::msg::{Close, CloseAck, Outgoing, PipeMsg, Signed, SignedEpoch};
use crate::StateMachine;
use gv_codec::SignedEventBatch;
use gv_core::ParticipantId;

/// How often an unanswered proposal is sent again.
const REPROPOSE_EVERY_TICKS: u64 = 10;

/// This node's part in closing one epoch; stale once the epoch is over.
#[derive(Default)]
pub(super) struct CloseRound {
    /// Start of the epoch this round is about.
    epoch: u64,
    /// Highest attempt this node answered: it signs the epoch only from a close no older.
    promised: Option<u8>,
    /// The attempt this node coordinates.
    coordinating: Option<u8>,
    /// When its proposal was last sent.
    sent_at: Option<u64>,
    /// Answers to the coordinated attempt (this node's own included).
    answers: Vec<(ParticipantId, Signed)>,
}
impl CloseRound {
    /// The round for the epoch starting at `ws`, started afresh when the epoch moved on.
    fn at(&mut self, ws: u64) -> &mut Self {
        if self.epoch != ws {
            *self = Self {
                epoch: ws,
                ..Self::default()
            };
        }
        self
    }
    fn promised_at(&self, ws: u64) -> Option<u8> {
        self.promised.filter(|_| self.epoch == ws)
    }
    fn coordinating_at(&self, ws: u64) -> Option<u8> {
        self.coordinating.filter(|_| self.epoch == ws)
    }
    fn answered(&self) -> Vec<ParticipantId> {
        self.answers.iter().map(|(who, _)| *who).collect()
    }
    /// The reported set of the highest rank, if any node reported one.
    fn highest_report(&self) -> Option<&Close> {
        self.answers
            .iter()
            .filter_map(|(_, s)| Some((s.rank()?, s.set()?)))
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, set)| set)
    }
}

impl<R: StateMachine + Clone> Pipeline<R> {
    /// The oldest close attempt this node may still adopt for the current epoch, if it promised.
    fn promise(&self) -> Option<u8> {
        let ws = self.ws();
        let restored = self
            .promise_floor
            .filter(|(epoch, _)| *epoch == ws)
            .map(|(_, attempt)| attempt);
        self.collect.close.promised_at(ws).max(restored)
    }
    /// Whether this node promised to sign the current epoch only from a close.
    pub(super) fn promised_close(&self) -> bool {
        self.promise().is_some()
    }
    /// An earlier process of this identity answered the close proposal of `attempt` for the epoch
    /// starting at `epoch_start`: keep that promise.
    pub fn keep_close_promise(&mut self, epoch_start: u64, attempt: u8) {
        self.promise_floor = Some((epoch_start, attempt));
    }
    /// An earlier process of this identity signed the checkpoint of `epoch`'s epoch over its set:
    /// once that epoch comes up, sign the same set again (and report it to a close vote), never
    /// another.
    pub fn restore_signed_epoch(&mut self, epoch: SignedEpoch) {
        self.restorable_epoch = Some(epoch);
    }
    /// Sign the restored epoch now if it is the one being collected; forget it once it is past.
    pub(super) fn restore_signed_due(&mut self) {
        let ws = self.ws();
        let collecting = matches!(self.stage, Stage::Collect);
        let Some(epoch) = self
            .restorable_epoch
            .take_if(|e| collecting && e.epoch_start() <= ws)
        else {
            return;
        };
        // An epoch already behind the verified tick was certified without this set.
        if epoch.epoch_start() < ws {
            return;
        }
        if let Some(inputs) = self.admit_set(&epoch.set) {
            let close = epoch.closed.then_some(epoch.set);
            self.begin_epoch(inputs, epoch.sealed, close, self.clock);
        }
    }

    fn close_attempt(&self, now: u64) -> Option<u8> {
        let after = self.cfg.close_after_ticks.filter(|a| *a > 0)?;
        let waited = now.checked_sub(self.collect.first_seen?)?;
        let steps = waited / after;
        u8::try_from(steps.checked_sub(1)?).ok()
    }
    /// The signer whose turn it is to decide the epoch's batch set.
    fn coordinator(&self, attempt: u8) -> Option<ParticipantId> {
        let roster = &self.session.roster;
        let signers: Vec<usize> = self
            .session
            .ordering
            .order(roster, self.ws())
            .into_iter()
            .filter(|s| roster.get(*s).is_some_and(|p| p.role.signs()))
            .collect();
        let slot = signers.get(usize::from(attempt) % signers.len().max(1))?;
        roster.get(*slot).map(|p| p.id)
    }
    fn report_silent(&mut self) {
        let ws = self.ws();
        let silent: Vec<ParticipantId> = self
            .submitter_slots()
            .into_iter()
            .filter(|s| self.collect.slot_is_empty(*s))
            .filter_map(|s| self.session.roster.get(s).map(|p| p.id))
            .filter(|id| *id != self.me && !self.collect.reported_silent.contains(id))
            .collect();
        for id in silent {
            self.collect.reported_silent.push(id);
            self.events.push_back(PipeEvent::Suspicion(Suspicion {
                kind: SuspicionKind::Unresponsive,
                subject: id,
                tick: ws,
            }));
        }
    }
    /// True when no set signed only by nodes outside `answered` can satisfy the policy.
    fn answers_block(&self, answered: &[ParticipantId]) -> bool {
        let roster = &self.session.roster;
        let others: Vec<usize> = roster
            .signers()
            .into_iter()
            .filter(|s| roster.get(*s).is_some_and(|p| !answered.contains(&p.id)))
            .collect();
        !self.session.certification.satisfied(roster, &others)
    }

    pub(super) fn maybe_close(&mut self, now: u64) {
        if !matches!(self.stage, Stage::Collect) {
            return;
        }
        let Some(attempt) = self.close_attempt(now) else {
            return;
        };
        self.report_silent();
        if self.coordinator(attempt) != Some(self.me) || self.promise() > Some(attempt) {
            return;
        }
        self.propose(attempt, now);
        self.close_if_blocked(now);
    }
    fn propose(&mut self, attempt: u8, now: u64) {
        let me = self.me;
        let round = self.collect.close.at(self.ws());
        round.promised = round.promised.max(Some(attempt));
        if round.coordinating != Some(attempt) {
            round.coordinating = Some(attempt);
            round.sent_at = None;
            round.answers = vec![(me, Signed::Nothing)];
        }
        let due = round
            .sent_at
            .is_none_or(|sent| now >= sent + REPROPOSE_EVERY_TICKS);
        if !due || self.answers_block(&self.collect.close.answered()) {
            return;
        }
        self.collect.close.sent_at = Some(now);
        let epoch_start = self.ws();
        self.enqueue(Outgoing::all(PipeMsg::CloseProposal {
            epoch_start,
            attempt,
        }));
    }
    /// Close once the answers rule out every other set: with the highest-ranked reported set, or
    /// with the batches present now.
    fn close_if_blocked(&mut self, now: u64) {
        let ws = self.ws();
        let Some(attempt) = self.collect.close.coordinating_at(ws) else {
            return;
        };
        let superseded = self.promise() > Some(attempt);
        if superseded || !self.answers_block(&self.collect.close.answered()) {
            return;
        }
        let chosen = match self.collect.close.highest_report() {
            Some(set) => Some((set.tick_count, set.batches.clone())),
            None => self.present_set(),
        };
        let Some((tick_count, batches)) = chosen else {
            return;
        };
        self.issue_close(
            Close {
                epoch_start: ws,
                tick_count,
                attempt,
                batches,
            },
            now,
        );
    }
    /// The window most submitters have signed (the longest among equals), with their batches.
    fn present_set(&self) -> Option<(u32, Vec<SignedEventBatch>)> {
        let ws = self.ws();
        let slots = self.submitter_slots();
        let ends: Vec<Vec<u64>> = slots
            .iter()
            .map(|s| self.collect.ends(*s).collect())
            .collect();
        let end = best_window(&ends, ws)?;
        let batches = slots
            .iter()
            .filter_map(|s| self.collect.get(*s, end).cloned())
            .collect();
        Some((u32::try_from(end - ws).ok()?, batches))
    }
    fn issue_close(&mut self, close: Close, now: u64) {
        if self.adopt_close(&close, now) {
            self.enqueue(Outgoing::all(PipeMsg::Close(close)));
        }
    }

    pub(super) fn on_close_proposal(
        &mut self,
        from: ParticipantId,
        epoch_start: u64,
        attempt: u8,
        now: u64,
    ) {
        if epoch_start != self.ws() {
            return;
        }
        if self.coordinator(attempt) != Some(from) {
            self.fault("close proposal from a node that is not its coordinator");
            return;
        }
        let signed = match &self.stage {
            Stage::Collect => {
                // Not overdue by this node's own clock yet (answered when sent again), or older
                // than a proposal it already answered. The attempt itself may be ahead of this
                // node's count: epoch clocks start at different moments on different nodes, and
                // safety rests on the promise, not on timing.
                let overdue = self.close_attempt(now).is_some();
                if !overdue || self.promise() > Some(attempt) {
                    return;
                }
                let round = self.collect.close.at(epoch_start);
                round.promised = round.promised.max(Some(attempt));
                Signed::Nothing
            }
            // Sealed batches travel only as reveals: a sealed epoch never closes this way.
            Stage::Certify(c) if !c.is_sealed() => c.signed_epoch().into_signed(),
            Stage::Certify(_) => return,
        };
        self.enqueue(Outgoing::to(
            from,
            PipeMsg::CloseAck(CloseAck {
                epoch_start,
                attempt,
                signed,
            }),
        ));
    }
    pub(super) fn on_close_ack(&mut self, from: ParticipantId, ack: CloseAck, now: u64) {
        let current = matches!(self.stage, Stage::Collect)
            && ack.epoch_start == self.ws()
            && self.collect.close.coordinating_at(ack.epoch_start) == Some(ack.attempt);
        if !current {
            return;
        }
        let round = &mut self.collect.close;
        if round.answers.iter().all(|(who, _)| *who != from) {
            round.answers.push((from, ack.signed));
        }
        self.close_if_blocked(now);
    }
    pub(super) fn on_close(&mut self, from: ParticipantId, close: Close, now: u64) {
        // A close for an epoch this node has already signed or finished is a re-sent copy, or a
        // set this node did not sign; either way certification (or sync) settles it. A close
        // older than the proposal this node answered is one it promised not to adopt.
        let adoptable = matches!(self.stage, Stage::Collect)
            && close.epoch_start == self.ws()
            && self.promise() <= Some(close.attempt);
        if !adoptable {
            return;
        }
        if self.coordinator(close.attempt) != Some(from) {
            self.fault("close rejected");
            return;
        }
        self.adopt_close(&close, now);
    }
    /// Admit exactly the coordinator's batch set. Every batch is its author's own signed
    /// statement, so a coordinator can only choose which submitters are present.
    fn adopt_close(&mut self, close: &Close, now: u64) -> bool {
        let Some(inputs) = self.admit_set(close) else {
            return false;
        };
        self.begin_epoch(inputs, false, Some(close.clone()), now);
        true
    }
    /// The epoch's inputs from exactly the batches of `set`, which replace whatever this node
    /// collected; the application learns any of them it has not seen.
    fn admit_set(&mut self, set: &Close) -> Option<Vec<Option<SignedEventBatch>>> {
        let inputs = self.close_inputs(set)?;
        for b in set
            .batches
            .iter()
            .filter(|b| b.record.participant != self.me)
        {
            self.auditor.observe_batch(b);
            if self
                .collect
                .get_by_participant(&self.session.roster, b)
                .is_none()
            {
                self.events.push_back(PipeEvent::RemoteInputs {
                    participant: b.record.participant,
                    from_tick: set.epoch_start,
                    inputs: held_inputs(b),
                });
            }
        }
        self.collect.reset_epoch();
        Some(inputs)
    }
    fn close_inputs(&mut self, close: &Close) -> Option<Vec<Option<SignedEventBatch>>> {
        let slots = self.submitter_slots();
        let mut inputs: Vec<Option<SignedEventBatch>> = vec![None; self.session.roster.len()];
        for b in &close.batches {
            let slot = self.session.roster.index_of(&b.record.participant);
            let fits = b.verify().is_ok()
                && b.record.match_id == self.session.match_id
                && b.record.start_tick == close.epoch_start
                && b.record.tick_count == close.tick_count
                && self.replica.next_batch_head(b.record.participant)
                    == Some(b.record.previous_batch_hash);
            match slot.filter(|s| fits && slots.contains(s) && inputs[*s].is_none()) {
                Some(s) => inputs[s] = Some(b.clone()),
                None => {
                    self.fault("close carries an unusable batch");
                    return None;
                }
            }
        }
        if inputs.iter().all(Option::is_none) {
            self.fault("empty close");
            return None;
        }
        Some(inputs)
    }
}

/// The end of the window, starting at `ws`, that the most submitters signed (`ends` lists each
/// submitter's signed window ends); the longest among equals. Authors sign windows of different
/// lengths for one epoch: a restarted process can only send again the window an earlier process
/// signed, while the others moved on to a longer one, so no single end need be common to all.
fn best_window(ends: &[Vec<u64>], ws: u64) -> Option<u64> {
    let covering = |end: u64| ends.iter().filter(|e| e.contains(&end)).count();
    ends.iter()
        .flatten()
        .copied()
        .filter(|end| *end > ws)
        .max_by_key(|end| (covering(*end), *end))
}

#[cfg(test)]
mod tests {
    use super::best_window;

    #[test]
    fn the_close_takes_the_window_most_submitters_signed() {
        // Window ends seen in crash soaks, where no end was common to every submitter.
        assert_eq!(
            best_window(&[vec![480], vec![380], vec![480, 380]], 280),
            Some(480)
        );
        assert_eq!(
            best_window(&[vec![100], vec![120], vec![100]], 60),
            Some(100)
        );
        assert_eq!(best_window(&[vec![], vec![920], vec![940]], 860), Some(940));
        assert_eq!(
            best_window(&[vec![880, 840], vec![840], vec![880]], 820),
            Some(880)
        );
    }

    #[test]
    fn no_window_without_a_batch_past_the_epoch_start() {
        assert_eq!(best_window(&[vec![], vec![]], 40), None);
        assert_eq!(best_window(&[vec![40]], 40), None);
    }
}
