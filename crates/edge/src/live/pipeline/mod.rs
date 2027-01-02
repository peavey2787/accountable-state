//! Asynchronous cryptographic finality for the real-time simulation.
//!
//! Gameplay never waits for this. Public play needs no commit-reveal: inputs are streamed in the
//! clear, and each submitter later signs the exact input batch it played for an epoch
//! (`collect`). Every signer replays the admitted set independently, signs the checkpoint, and
//! the session's certification policy decides when enough matching signatures exist
//! (`certify`); a disagreement yields portable fraud evidence. Commit-lock-reveal is optional
//! and only for sealed windows, where one participant really does hold secret information the
//! others must not see yet (`sealed`).
mod answers;
mod attempts;
mod certify;
mod close;
mod collect;
mod config;
mod resume;
mod sealed;

pub use config::{
    OwnInputs, PeerEvent, PipeEvent, PipelineConfig, SealError, SealPolicy, Suspicion,
    SuspicionKind, Violation, ViolationKind,
};

use super::auditor::{AuditEvent, Auditor};
use super::gate::Cover;
use super::msg::{Outgoing, PipeMsg, SignedEpoch};
use crate::audit::Evidence;
use crate::{MatchReplica, SignedCheckpoint, StateMachine};
use answers::ReplicaAnswers;
use certify::Stage;
use collect::Collect;
use gv_codec::SignedEventBatch;
use gv_core::{MatchId, ParticipantId, Session};
use gv_sig::SigningKey;
use sealed::Sealed;
use std::collections::VecDeque;

/// An outbound message and what a head held by a witness quorum must cover before it may leave
/// (see [`Auditor::enable_witness_quorum`]).
struct Stamped {
    out: Outgoing,
    needs: Cover,
}

pub struct Pipeline<R: StateMachine + Clone> {
    key: SigningKey,
    me: ParticipantId,
    session: Session,
    rules: R,
    replica: MatchReplica<R>,
    cfg: PipelineConfig,
    collect: Collect,
    stage: Stage,
    early_ckpt: Vec<SignedCheckpoint>,
    cheat_pending: bool,
    sealed: Sealed,
    outbox: VecDeque<Stamped>,
    /// The latest tick this node is known to have reached.
    clock: u64,
    events: VecDeque<PipeEvent>,
    reported_inputs: Vec<(u64, ParticipantId)>,
    auditor: Auditor,
    epoch_done: bool,
    last_peer_checkpoint: Option<SignedCheckpoint>,
    resume: resume::ResumeState,
    /// Ticks below this were signed by an earlier process of this identity.
    signed_floor: u64,
    /// The own inputs of every batch an earlier process signed up to this tick are still known.
    recalled_through: u64,
    /// When the verified head last moved.
    advanced_at: u64,
    /// My signed batches from the verified tick on, by this process or an earlier one.
    signed_batches: Vec<SignedEventBatch>,
    /// Epoch (and close attempt) an earlier process of this identity promised to sign only from
    /// a close of that attempt or later.
    promise_floor: Option<(u64, u8)>,
    /// The set behind the newest checkpoint this node signed.
    signed_epoch: Option<SignedEpoch>,
    /// The set behind an earlier process's newest checkpoint, signed again as its epoch comes up.
    restorable_epoch: Option<SignedEpoch>,
}

impl<R: StateMachine + Clone> Pipeline<R> {
    /// `None` unless `key` belongs to a roster member that signs checkpoints and the
    /// configuration is within the protocol's limits.
    pub fn new(key: SigningKey, replica: MatchReplica<R>, cfg: PipelineConfig) -> Option<Self> {
        let me = key.id();
        let session = replica.session.clone();
        let signs = session.roster.find(&me).is_some_and(|p| p.role.signs());
        let limit = crate::checkpoint::MAX_EPOCH_TICKS;
        let sane = cfg.epoch_ticks > 0
            && cfg.epoch_ticks <= limit
            && cfg.max_window >= cfg.epoch_ticks
            && cfg.max_window <= limit
            && cfg.idle_input.len() <= gv_codec::MAX_HELD_WIDTH;
        if !signs || !sane {
            return None;
        }
        let rules = replica.rules.clone();
        let restored = replica.next_tick() > 0;
        let auditor = Auditor::new(
            key.clone(),
            &session.roster,
            session.match_id,
            rules.ruleset_hash(),
        )?;
        let clock = replica.next_tick();
        Some(Self {
            key,
            me,
            collect: Collect::new(session.roster.len()),
            session,
            rules,
            replica: replica.live(),
            cfg,
            stage: Stage::Collect,
            early_ckpt: Vec::new(),
            cheat_pending: false,
            sealed: Sealed::default(),
            outbox: VecDeque::new(),
            clock,
            events: VecDeque::new(),
            reported_inputs: Vec::new(),
            auditor,
            epoch_done: false,
            last_peer_checkpoint: None,
            resume: resume::ResumeState::new(restored),
            signed_floor: 0,
            recalled_through: 0,
            advanced_at: 0,
            signed_batches: Vec::new(),
            promise_floor: None,
            signed_epoch: None,
            restorable_epoch: None,
        })
    }
    /// The durable per-storage open counter: a larger one supersedes an older process of the
    /// same identity. Set once, right after construction.
    pub fn set_incarnation(&mut self, incarnation: u64) {
        self.resume.incarnation = incarnation;
    }
    /// Never sign a batch for a window that starts below `tick`: an earlier process already
    /// released signed inputs there, and signing other inputs for the same ticks is equivocation.
    pub fn forbid_signing_below(&mut self, tick: u64) {
        self.signed_floor = self.signed_floor.max(tick);
    }
    /// The host still knows the inputs of every batch an earlier process of this identity signed
    /// up to `tick` (its own-input history holds them): signing those ticks again repeats the same
    /// inputs, which contradicts nothing. Witnesses may report a later tick than this (the
    /// storage was lost or rolled back); below that one nothing is signed.
    pub fn recall_signed_through(&mut self, tick: u64) {
        self.recalled_through = self.recalled_through.max(tick);
    }
    /// My signed batches still waiting to leave. The host records them durably before the head
    /// that covers them reaches a witness, so a restarted process can still send them.
    pub fn unreleased_batches(&self) -> impl Iterator<Item = &SignedEventBatch> {
        self.outbox.iter().filter_map(|s| match &s.out.msg {
            PipeMsg::Batch(b) if b.record.participant == self.me => Some(b),
            _ => None,
        })
    }
    pub fn verified_tick(&self) -> u64 {
        self.replica.next_tick()
    }
    pub fn verified_state(&self) -> &[u8] {
        self.replica.state()
    }
    pub fn replica(&self) -> &MatchReplica<R> {
        &self.replica
    }
    pub fn session(&self) -> &Session {
        &self.session
    }
    /// Keep only the newest `PipelineConfig::sync_history_epochs` accepted epochs in memory
    /// (see [`MatchReplica::prune_accepted`]); the durable record is the receipt archive.
    pub fn prune_history(&mut self) {
        self.replica.prune_accepted(self.cfg.sync_history_epochs);
    }
    /// Next message to send. Nothing leaves before the write-ahead barrier: every log entry and
    /// signed head this participant has produced is durable first (`Auditor::make_durable`).
    /// A failing store withholds messages (fail closed) and is retried; play is unaffected.
    /// In witnessed mode a signed message also waits for the quorum-committed head that covers it
    /// (the release gate); messages that sign nothing new pass it.
    pub fn poll_outbox(&mut self) -> Option<Outgoing> {
        if self.outbox.is_empty() || !self.auditor.make_durable() {
            return None;
        }
        let i = self
            .outbox
            .iter()
            .position(|s| self.auditor.release_covers(&s.needs))?;
        self.outbox.remove(i).map(|s| s.out)
    }
    /// Queue a message behind the release gate until a head covers what was signed so far: every
    /// batch and checkpoint is in the log that the head commits. Sending one again therefore asks
    /// nothing of the witnesses, however slow they are.
    fn enqueue(&mut self, out: Outgoing) {
        self.enqueue_from(0, out);
    }
    /// Queue a message made just now that the log does not hold: one of a sealed window.
    fn enqueue_unlogged(&mut self, out: Outgoing) {
        self.enqueue_from(self.clock, out);
    }
    /// Queue a message first made at tick `tick`. For one that the log does not hold, only a head
    /// committed from then on shows that no newer process of this identity had taken over.
    fn enqueue_from(&mut self, tick: u64, out: Outgoing) {
        let needs = self.auditor.want_cover(tick);
        self.outbox.push_back(Stamped { out, needs });
    }
    /// Queue a message that carries no signature of this node that the log should hold: no head
    /// has to cover it.
    fn enqueue_free(&mut self, out: Outgoing) {
        let needs = Cover::default();
        self.outbox.push_back(Stamped { out, needs });
    }
    pub fn poll_event(&mut self) -> Option<PipeEvent> {
        self.events.pop_front()
    }
    pub fn last_peer_checkpoint(&self) -> Option<&SignedCheckpoint> {
        self.last_peer_checkpoint.as_ref()
    }
    /// The batch set behind the newest checkpoint this node signed. The host records it durably
    /// before that checkpoint leaves and hands it to a restarted process
    /// ([`Self::restore_signed_epoch`]).
    pub fn signed_epoch(&self) -> Option<&SignedEpoch> {
        self.signed_epoch.as_ref()
    }
    pub fn match_id(&self) -> MatchId {
        self.session.match_id
    }
    pub fn auditor(&self) -> &Auditor {
        &self.auditor
    }
    pub fn auditor_mut(&mut self) -> &mut Auditor {
        &mut self.auditor
    }
    /// The next signed checkpoint claim will be false (test/demo of fraud proofs).
    pub fn inject_cheat(&mut self) {
        self.cheat_pending = true;
    }
    fn fault(&mut self, msg: impl Into<String>) {
        self.events.push_back(PipeEvent::Fault(msg.into()));
    }

    // ---- entry points -----------------------------------------------------------

    /// Call after every simulated tick (`now` = number of ticks simulated).
    pub fn tick(&mut self, now: u64, own: OwnInputs<'_>) {
        self.clock = self.clock.max(now);
        self.restore_signed_due();
        self.restore_due();
        self.propose_or_respond(now, own);
        self.drive_sealed(now, own);
        self.drain_future(now, own);
        self.maybe_close(now);
        self.resend_unsettled(now);
        self.expire_grace(now);
        self.repeat_challenges(now);
        self.repeat_sync(now);
        if std::mem::take(&mut self.epoch_done) {
            self.advanced_at = now;
            self.auditor.on_epoch(now);
        }
        self.auditor.tick(now);
        self.pump_audit();
    }
    fn pump_audit(&mut self) {
        while let Some(m) = self.auditor.poll_msg() {
            self.enqueue_free(m);
        }
        while let Some(e) = self.auditor.poll_event() {
            if let AuditEvent::ProvenEquivocation {
                accused, evidence, ..
            } = &e
            {
                let (kind, tick) = Evidence::decode(evidence)
                    .map_or((ViolationKind::LogEquivocation, self.ws()), |proof| {
                        equivocation(&proof, self.ws())
                    });
                self.events.push_back(PipeEvent::Violation(Violation {
                    kind,
                    accused: *accused,
                    tick,
                    evidence: evidence.clone(),
                }));
            }
            self.events.push_back(PipeEvent::Audit(e));
        }
    }
    /// A message from `from`, whose identity the transport has authenticated.
    pub fn on_message(&mut self, from: ParticipantId, msg: PipeMsg, now: u64, own: OwnInputs<'_>) {
        self.clock = self.clock.max(now);
        self.restore_signed_due();
        match msg {
            PipeMsg::Batch(b) => {
                self.note_peer_at(from, b.record.start_tick, now);
                self.accept_batch(b, now, own);
            }
            PipeMsg::Checkpoint(c) => {
                self.note_peer_at(from, c.claim.epoch_start, now);
                self.on_checkpoint(c, now);
            }
            // A peer closing a later epoch is ahead, even when it has no batch of its own to
            // send there (a restarted process never signs the window its predecessor signed).
            PipeMsg::Close(c) => {
                self.note_peer_at(from, c.epoch_start, now);
                self.on_close(from, c, now);
            }
            PipeMsg::CloseProposal {
                epoch_start,
                attempt,
            } => {
                self.note_peer_at(from, epoch_start, now);
                self.on_close_proposal(from, epoch_start, attempt, now);
            }
            PipeMsg::CloseAck(c) => {
                self.note_peer_at(from, c.epoch_start, now);
                self.on_close_ack(from, c, now);
            }
            PipeMsg::Seal(s) => self.on_seal(from, s, now),
            PipeMsg::Resume(r) => self.on_resume(from, r),
            sealed @ (PipeMsg::Commit(_) | PipeMsg::Lock { .. } | PipeMsg::Reveal(_)) => {
                self.on_sealed_msg(from, sealed);
            }
            audit @ (PipeMsg::Auth(_)
            | PipeMsg::Challenge(_)
            | PipeMsg::Response(_)
            | PipeMsg::Evidence(_)
            | PipeMsg::AnchorReq
            | PipeMsg::Anchor(_)
            | PipeMsg::Quorum(_)) => {
                let src = ReplicaAnswers {
                    replica: &self.replica,
                    rules: &self.rules,
                    session: &self.session,
                    sealed: &self.sealed,
                    me: self.me,
                };
                self.auditor.on_msg(from, audit, now, &src);
            }
        }
        self.tick(now, own);
    }
}

/// What a proof of equivocation shows, and the tick it is reported at. Two input batches that
/// disagree are an input equivocation at the first tick they disagree on; contradicting heads,
/// forked histories and conflicting checkpoints are a forked history, reported at the window
/// being played when it was proven.
fn equivocation(proof: &Evidence, now: u64) -> (ViolationKind, u64) {
    match proof {
        Evidence::ConflictingBatches(a, b) => {
            let tick = a.record.first_disagreement(&b.record).ok().flatten();
            (
                ViolationKind::Equivocation,
                tick.unwrap_or(a.record.start_tick),
            )
        }
        Evidence::Certified { inner, .. } => equivocation(inner, now),
        _ => (ViolationKind::LogEquivocation, now),
    }
}
