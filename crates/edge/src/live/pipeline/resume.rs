//! Reconnection of one participant: authenticated resume, incarnation fencing, and catch-up from
//! certified epochs. Nothing here is trusted: a proof is a fresh signature over the verifier's
//! nonce, and every epoch served is re-verified and replayed by `apply_certified`.
//! A silent peer is only ever a suspicion; the grace period just tells the application when to
//! apply its deterministic exclusion policy.
use super::config::{PeerEvent, PipeEvent};
use super::{Pipeline, Stage};
use crate::live::msg::{Outgoing, PipeMsg};
use crate::live::resume::{ResumeMsg, SignedProof, MAX_EPOCHS_PER_MSG};
use crate::{CertifiedEpoch, StateMachine};
use gv_core::ParticipantId;
use std::cmp::Ordering;
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct ResumeState {
    pub(super) incarnation: u64,
    session_id: [u8; 16],
    challenged: BTreeMap<ParticipantId, [u8; 16]>,
    proven: BTreeMap<ParticipantId, SignedProof>,
    down_since: BTreeMap<ParticipantId, u64>,
    /// When each peer was last asked for epochs, to pace repeated requests.
    asked_at: BTreeMap<ParticipantId, u64>,
    /// When each peer stuck behind this node was last sent the epochs it lacks.
    helped_at: BTreeMap<ParticipantId, u64>,
    /// When the outstanding challenge to each peer was (re)sent, to pace repeats.
    challenged_at: BTreeMap<ParticipantId, u64>,
    /// This node started from a restored chain or fetched epochs from a peer: it asks its proven
    /// peers until one shows it holds nothing newer, then reports `PeerEvent::CaughtUp`.
    catching_up: bool,
}

/// Ticks between sync requests (and unasked sync replies) to the same peer.
const RESYNC_EVERY_TICKS: u64 = 20;

/// Whether `peer` was last dealt with at least [`RESYNC_EVERY_TICKS`] ago.
fn paced(last: &BTreeMap<ParticipantId, u64>, peer: &ParticipantId, now: u64) -> bool {
    last.get(peer).is_none_or(|t| now >= t + RESYNC_EVERY_TICKS)
}

fn nonce() -> [u8; 16] {
    gv_sig::random_32().map_or([0; 16], |r| r[..16].try_into().unwrap_or([0; 16]))
}

impl ResumeState {
    /// `catching_up` for a node that starts from a restored chain rather than from genesis.
    pub(super) fn new(catching_up: bool) -> Self {
        Self {
            session_id: nonce(),
            catching_up,
            ..Self::default()
        }
    }
}

impl<R: StateMachine + Clone> Pipeline<R> {
    /// The link to `peer` is up (first connection or reconnection): demand a fresh proof of key
    /// possession. Idempotent; a new call replaces the outstanding nonce.
    pub fn peer_up(&mut self, peer: ParticipantId) {
        if peer == self.me || self.session.roster.find(&peer).is_none() {
            return;
        }
        let n = nonce();
        self.resume.challenged.insert(peer, n);
        self.resume.down_since.remove(&peer);
        self.send(peer, ResumeMsg::Challenge { nonce: n });
    }

    /// The link to `peer` dropped at `now`. Starts the grace period and forgets the proof, so
    /// the peer must prove itself again.
    pub fn peer_down(&mut self, peer: ParticipantId, now: u64) {
        self.resume.proven.remove(&peer);
        self.resume.challenged.remove(&peer);
        self.resume.challenged_at.remove(&peer);
        self.resume.down_since.entry(peer).or_insert(now);
        self.events
            .push_back(PipeEvent::Peer(PeerEvent::Down { peer }));
    }

    pub fn is_proven(&self, peer: &ParticipantId) -> bool {
        self.resume.proven.contains_key(peer)
    }

    /// A challenge or its proof can be lost like any message, and a peer that never proves
    /// itself is never synced with: send the same challenge again until it is answered. The
    /// nonce is kept, because a proof can take longer than the repeat interval to arrive, and
    /// a proof of a nonce that had been replaced would never count.
    pub(super) fn repeat_challenges(&mut self, now: u64) {
        let due: Vec<_> = self
            .resume
            .challenged
            .iter()
            .filter(|(p, _)| {
                let at = *self.resume.challenged_at.entry(**p).or_insert(now);
                now >= at + RESYNC_EVERY_TICKS
            })
            .map(|(p, n)| (*p, *n))
            .collect();
        for (peer, nonce) in due {
            self.send(peer, ResumeMsg::Challenge { nonce });
            self.resume.challenged_at.insert(peer, now);
        }
    }

    /// Peers whose grace period ran out are reported once; the application applies its policy
    /// (continue / exclude / forfeit). Not proof of anything.
    pub(super) fn expire_grace(&mut self, now: u64) {
        let grace = self.cfg.peer_grace_ticks;
        let expired: Vec<_> = self
            .resume
            .down_since
            .iter()
            .filter(|(_, since)| now.saturating_sub(**since) >= grace)
            .map(|(p, s)| (*p, *s))
            .collect();
        for (peer, since) in expired {
            self.resume.down_since.remove(&peer);
            self.events
                .push_back(PipeEvent::Peer(PeerEvent::GraceExpired { peer, since }));
        }
    }

    fn send(&mut self, peer: ParticipantId, msg: ResumeMsg) {
        self.enqueue_free(Outgoing::to(peer, PipeMsg::Resume(msg)));
    }

    /// `from` is working on the epoch starting at `their_tick`. Beyond my verified head: fetch what
    /// I am missing (rate-limited per peer; the peer's answer is verified like any other). Behind
    /// it: see [`Self::help_peer_behind`].
    pub(super) fn note_peer_at(&mut self, from: ParticipantId, their_tick: u64, now: u64) {
        match their_tick.cmp(&self.ws()) {
            Ordering::Greater if self.sync_due(&from, now) && self.is_proven(&from) => {
                self.ask_sync(from, now);
            }
            Ordering::Less => self.help_peer_behind(from, their_tick, now),
            _ => {}
        }
    }

    /// A peer still works on an epoch I finished: the signature it waits for was lost. It asks for
    /// the epoch itself once it hears from me about a later one, so the epochs are sent unasked
    /// only when I have nothing later to say: my own head has not moved for a while either.
    fn help_peer_behind(&mut self, peer: ParticipantId, their_tick: u64, now: u64) {
        let settled = now >= self.advanced_at + RESYNC_EVERY_TICKS;
        if settled && paced(&self.resume.helped_at, &peer, now) {
            self.resume.helped_at.insert(peer, now);
            self.serve_epochs(peer, their_tick);
        }
    }

    /// A node catching up asks every proven peer again, paced, until one shows it holds nothing
    /// newer: a reply can be lost, and a node that reached the head by certifying with the group
    /// has no epochs left to fetch.
    pub(super) fn repeat_sync(&mut self, now: u64) {
        if !self.resume.catching_up {
            return;
        }
        let due: Vec<_> = self
            .resume
            .proven
            .keys()
            .filter(|p| self.sync_due(p, now))
            .copied()
            .collect();
        for peer in due {
            self.ask_sync(peer, now);
        }
    }

    fn sync_due(&self, peer: &ParticipantId, now: u64) -> bool {
        paced(&self.resume.asked_at, peer, now)
    }

    fn ask_sync(&mut self, peer: ParticipantId, now: u64) {
        self.resume.asked_at.insert(peer, now);
        let tip = self.ws();
        self.send(peer, ResumeMsg::Sync { tip });
    }

    pub(super) fn on_resume(&mut self, from: ParticipantId, msg: ResumeMsg) {
        match msg {
            ResumeMsg::Challenge { nonce } => self.answer_challenge(from, nonce),
            ResumeMsg::Proof(p) => self.on_proof(from, p),
            ResumeMsg::Sync { tip } => self.serve_epochs(from, tip),
            ResumeMsg::Epochs { epochs, tip } => self.apply_epochs(from, &epochs, tip),
            ResumeMsg::Superseded => self
                .events
                .push_back(PipeEvent::Peer(PeerEvent::Superseded { peer: from })),
        }
    }

    fn answer_challenge(&mut self, from: ParticipantId, nonce: [u8; 16]) {
        let tip = self.ws();
        let proof = SignedProof::sign(
            self.session.match_id,
            self.resume.incarnation,
            self.resume.session_id,
            tip,
            nonce,
            &self.key,
        );
        self.send(from, ResumeMsg::Proof(proof));
        self.ask_sync(from, self.clock);
    }

    fn on_proof(&mut self, from: ParticipantId, p: SignedProof) {
        let fresh = self.resume.challenged.get(&from) == Some(&p.nonce);
        if !fresh || p.participant != from || p.match_id != self.session.match_id {
            return; // unsolicited, replayed or for another match: ignore
        }
        self.resume.challenged.remove(&from);
        self.resume.challenged_at.remove(&from);
        if self
            .resume
            .proven
            .get(&from)
            .is_some_and(|old| !p.outranks(old))
        {
            self.send(from, ResumeMsg::Superseded);
            return;
        }
        let incarnation = p.incarnation;
        self.resume.proven.insert(from, p);
        self.events.push_back(PipeEvent::Peer(PeerEvent::Resumed {
            peer: from,
            incarnation,
        }));
    }

    fn serve_epochs(&mut self, from: ParticipantId, tip: u64) {
        if !self.resume.proven.contains_key(&from) {
            return; // only an authenticated, current incarnation is served
        }
        let epochs: Vec<CertifiedEpoch> = self
            .replica
            .accepted()
            .iter()
            .filter(|e| e.checkpoint.epoch_start >= tip)
            .map_while(|e| CertifiedEpoch::from_accepted(e, &self.session).ok())
            .take(MAX_EPOCHS_PER_MSG)
            .collect();
        let mine = self.ws();
        self.send(from, ResumeMsg::Epochs { epochs, tip: mine });
    }

    fn apply_epochs(&mut self, from: ParticipantId, epochs: &[CertifiedEpoch], tip: u64) {
        if !self.resume.proven.contains_key(&from) {
            return;
        }
        let before = self.ws();
        self.adopt_epochs(epochs);
        let reached = self.ws();
        if reached > before {
            self.realign(before, reached);
            self.resume.catching_up = true;
        }
        if tip <= reached {
            self.caught_up(reached);
        } else if reached > before {
            self.ask_sync(from, self.clock);
        }
    }

    /// Apply, in order, the epochs that continue the chain head.
    fn adopt_epochs(&mut self, epochs: &[CertifiedEpoch]) {
        let before = self.ws();
        for cert in epochs {
            if cert.evidence.accused.claim.epoch_start != self.ws() {
                continue; // already have it, or a gap this peer cannot fill
            }
            // Only an epoch that continues the head replaces the in-flight one: a late or
            // duplicated reply that brings nothing new must not drop the epoch being certified.
            if self.ws() == before {
                self.replica.discard_pending();
            }
            if let Err(e) = self.replica.apply_certified(cert) {
                self.fault(format!("synced epoch rejected: {e:?}"));
                break;
            }
        }
    }

    /// A peer holds no certified epoch beyond `tick`: a node that was catching up is current.
    fn caught_up(&mut self, tick: u64) {
        if std::mem::take(&mut self.resume.catching_up) {
            self.events
                .push_back(PipeEvent::Peer(PeerEvent::CaughtUp { tick }));
        }
    }

    /// The chain head moved by sync: drop the in-flight epoch (it was for the old head) and tell
    /// the application, which jumps its verified state forward.
    fn realign(&mut self, from_tick: u64, to_tick: u64) {
        self.collect.reset_epoch();
        self.early_ckpt.clear();
        self.stage = Stage::Collect;
        self.events.push_back(PipeEvent::Finalized {
            start: from_tick,
            end: to_tick,
            checkpoint: self.replica.previous_checkpoint(),
            state: self.replica.state().to_vec(),
            disputed: false,
            sealed: false,
        });
        self.epoch_done = true;
        self.restore_signed_due();
    }
}
