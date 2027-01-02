//! A witness for the in-process network. It serves one request at a time, in the order they came,
//! so what the players ask of it adds up.
use super::auditor::Auditor;
use crate::quorum::{CellStore, QuorumMsg, RegisterWitness, WitnessSet};
use gv_core::{MatchId, ParticipantId};
use gv_sig::SigningKey;
use std::collections::VecDeque;
use std::io;

/// This witness never restarts, so it has nothing to load.
struct Unsaved;
impl CellStore for Unsaved {
    fn load(&self, _: &MatchId, _: &ParticipantId) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn save(&mut self, _: &MatchId, _: &ParticipantId, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct SlowWitness {
    register: RegisterWitness<Unsaved>,
    match_id: MatchId,
    /// Ticks one request takes.
    service: u64,
    /// `(done_at, peer, request)`, oldest first.
    queue: VecDeque<(u64, usize, QuorumMsg)>,
    /// Requests so far.
    pub asked: usize,
}
impl SlowWitness {
    pub fn new(match_id: MatchId, service: u64) -> Self {
        Self {
            register: RegisterWitness::new(SigningKey::from_seed([200; 32]), Unsaved),
            match_id,
            service,
            queue: VecDeque::new(),
            asked: 0,
        }
    }
    pub fn id(&self) -> ParticipantId {
        self.register.id()
    }
    pub fn set(&self) -> WitnessSet {
        WitnessSet::new(&[self.id()]).expect("one witness")
    }
    pub fn ask(&mut self, now: u64, peer: usize, request: QuorumMsg) {
        self.asked += 1;
        let free_at = self.queue.back().map_or(now, |(done, ..)| now.max(*done));
        self.queue
            .push_back((free_at + self.service, peer, request));
    }
    /// Requests still to be served.
    pub fn backlog(&self) -> usize {
        self.queue.len()
    }
    /// The next request finished by `now`: who asked, and the answers.
    pub fn answer(&mut self, now: u64) -> Option<(usize, Vec<QuorumMsg>)> {
        self.queue.front().filter(|(done, ..)| *done <= now)?;
        let (_, peer, request) = self.queue.pop_front()?;
        Some((peer, self.register.handle(self.match_id, &request)))
    }
    /// A new process of a participant reads back what this witness holds: from then on the
    /// witness refuses every older process of that participant.
    pub fn recover(&mut self, newer: &mut Auditor) {
        assert!(newer.enable_witness_quorum(self.set()));
        while let Some((_, request)) = newer.poll_quorum() {
            for answer in self.register.handle(self.match_id, &request) {
                newer.on_quorum(self.id(), answer);
            }
        }
        assert!(!newer.recovery_blocked());
    }
}
