//! The release gate: nothing this participant signs leaves the process until a witness quorum
//! has stored a head that covers it (see [`crate::quorum`]).
//!
//! The gate also drives crash recovery. After a (re)start the registrar reads a quorum of
//! witness promises; fewer than a quorum leaves the participant in the explicit blocked state
//! (`recovering`), with no timeout that could resume it.
use super::resend::Resend;
use crate::audit::Authenticator;
use crate::quorum::{
    Ballot, Certificate, Claim, Event, Gatherer, Phase, QuorumMsg, Registrar, WitnessSet,
};
use gv_core::{MatchId, ParticipantId};
use gv_sig::SigningKey;
use std::collections::VecDeque;

/// An unanswered register message is sent again after this many ticks. A recovering participant
/// keeps that pace: it cannot play before enough witnesses are back, and its one request ends with
/// their answer.
const RETRANSMIT_AFTER: u64 = 30;
/// Claims follow one another for the whole match. Their gaps double up to this, or to the time the
/// last one took if that is more, so slow witnesses do not get ever more copies.
const MAX_CLAIM_GAP: u64 = 8 * RETRANSMIT_AFTER;

/// What the auditor must do after feeding the gate.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// A quorum of promises arrived: reconcile the local log with the adopted claim.
    Recovered(Option<Claim>),
    /// A head was committed; release the authenticator it carried.
    Released(Box<Authenticator>),
    /// A newer incarnation of this participant exists.
    Fenced(Ballot),
}

/// Where this participant stood when something was queued, or when a head was proposed: the head
/// covers what was queued no later than that on every count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Cover {
    /// Its clock (0 for a message that may leave under an older head).
    pub(crate) tick: u64,
    /// The length of its audit log.
    pub(crate) seq: u64,
    /// The end of the last batch it signed (a sealed one is in no log entry).
    pub(crate) signed_through: u64,
}

impl Cover {
    fn includes(&self, other: &Self) -> bool {
        self.tick >= other.tick
            && self.seq >= other.seq
            && self.signed_through >= other.signed_through
    }
    fn join(self, other: Self) -> Self {
        Self {
            tick: self.tick.max(other.tick),
            seq: self.seq.max(other.seq),
            signed_through: self.signed_through.max(other.signed_through),
        }
    }
}

pub(crate) struct Gate {
    reg: Registrar,
    pub(crate) gatherer: Gatherer,
    /// What the committed heads cover.
    cover: Cover,
    committed: Option<Certificate>,
    /// The head awaiting a quorum, and what it covers once it has one.
    in_flight: Option<(Authenticator, Cover)>,
    /// Newest cover an outbound item is waiting on.
    wanted: Cover,
    /// An earlier incarnation's claim says it signed batches up to this tick.
    floor: u64,
    resend: Resend,
    out: VecDeque<(Option<ParticipantId>, QuorumMsg)>,
}

impl Gate {
    pub(crate) fn new(key: SigningKey, match_id: MatchId, set: WitnessSet) -> Option<Self> {
        let nonce = u64::from_le_bytes(gv_sig::random_32().ok()?[..8].try_into().ok()?);
        let ballot = Ballot { counter: 1, nonce };
        let gatherer = Gatherer::new(set.clone());
        let mut g = Self {
            reg: Registrar::new(key, match_id, set, ballot),
            gatherer,
            cover: Cover::default(),
            committed: None,
            in_flight: None,
            wanted: Cover::default(),
            floor: 0,
            resend: Resend::new(RETRANSMIT_AFTER, RETRANSMIT_AFTER),
            out: VecDeque::new(),
        };
        g.drain();
        Some(g)
    }

    pub(crate) fn witnesses(&self) -> &WitnessSet {
        self.reg.witnesses()
    }
    pub(crate) fn phase(&self) -> Phase {
        self.reg.phase()
    }
    /// Recovery has not yet read a quorum: signing is blocked, not timed out.
    pub(crate) fn recovering(&self) -> bool {
        matches!(self.reg.phase(), Phase::Recovering | Phase::Recovered)
    }
    pub(crate) fn floor(&self) -> u64 {
        self.floor
    }
    /// Is everything queued at `at` covered by a committed head?
    pub(crate) fn covers(&self, at: &Cover) -> bool {
        self.cover.includes(at)
    }
    pub(crate) fn committed(&self) -> Option<&Certificate> {
        self.committed.as_ref()
    }
    pub(crate) fn want(&mut self, at: Cover) {
        self.wanted = self.wanted.join(at);
    }
    /// Is a new head needed (something waits that no committed or in-flight head covers)?
    pub(crate) fn needs_claim(&self) -> bool {
        self.reg.phase() == Phase::Active && self.in_flight.is_none() && !self.covers(&self.wanted)
    }
    /// Commit the head `auth`, signed where this participant stands now. What an earlier
    /// incarnation signed stays part of every later claim.
    pub(crate) fn propose(&mut self, auth: Authenticator, now: Cover) {
        let through_tick = now.signed_through.max(self.floor);
        if self.reg.propose(auth.clone(), through_tick).is_some() {
            self.in_flight = Some((auth, now));
        }
        self.drain();
    }
    pub(crate) fn poll_out(&mut self) -> Option<(Option<ParticipantId>, QuorumMsg)> {
        self.out.pop_front()
    }
    pub(crate) fn queue(&mut self, to: Option<ParticipantId>, m: QuorumMsg) {
        self.out.push_back((to, m));
    }

    /// Reconciliation finished; the participant may commit heads.
    pub(crate) fn activate(&mut self, floor: u64) -> bool {
        self.floor = floor;
        self.resend = Resend::new(RETRANSMIT_AFTER, MAX_CLAIM_GAP);
        self.reg.activate()
    }

    pub(crate) fn retransmit(&mut self, now: u64) {
        let lookups = self.gatherer.requests();
        if !self.recovering() && self.in_flight.is_none() && lookups.is_empty() {
            self.resend.restart();
            return;
        }
        if !self.resend.due(now) {
            return;
        }
        self.reg.retransmit();
        for m in lookups {
            self.out.push_back((None, m));
        }
        self.drain();
    }

    pub(crate) fn on_msg(&mut self, m: QuorumMsg) -> Vec<Step> {
        match m {
            QuorumMsg::Promise(p) => self.reg.on_promise(p),
            QuorumMsg::Receipt(r) => self.reg.on_receipt(r),
            QuorumMsg::Nack(n) => self.reg.on_nack(n),
            _ => {}
        }
        self.drain();
        self.steps()
    }

    fn drain(&mut self) {
        while let Some(o) = self.reg.poll_out() {
            self.out.push_back(o);
        }
    }

    fn steps(&mut self) -> Vec<Step> {
        let mut steps = Vec::new();
        while let Some(e) = self.reg.poll_event() {
            self.resend.answered();
            match e {
                Event::Recovered(c) => steps.push(Step::Recovered(c)),
                Event::Certified(cert) => steps.extend(self.commit(*cert)),
                Event::Fenced(b) => steps.push(Step::Fenced(b)),
            }
        }
        steps
    }

    fn commit(&mut self, cert: Certificate) -> Option<Step> {
        let ours = self.in_flight.take_if(|(a, _)| *a == cert.claim.auth);
        self.committed = Some(cert);
        ours.map(|(auth, covered)| {
            self.cover = self.cover.join(covered);
            Step::Released(Box::new(auth))
        })
    }
}
