//! Conflict detection only pairs what the evidence ledger would accept: a resent or re-signed
//! copy of a batch, a batch that agrees with another wherever they overlap, and two checkpoints
//! over different windows raise no accusation (and cost no signature checks); real
//! equivocation is still proven.
use super::auditor::{AuditEvent, Auditor};
use crate::{Checkpoint, SignedCheckpoint};
use gv_codec::{EventBatch, EventBody, SignedEventBatch};
use gv_core::Roster;
use gv_sig::SigningKey;

const M: [u8; 32] = [7; 32];
const R: [u8; 32] = [9; 32];

fn auditor(me: &SigningKey, peer: &SigningKey) -> Auditor {
    let roster = Roster::players(&[me.id(), peer.id()]).unwrap();
    Auditor::new(me.clone(), &roster, M, R).unwrap()
}

fn batch(k: &SigningKey, controls: u16) -> SignedEventBatch {
    spanning(k, 20, controls)
}

fn spanning(k: &SigningKey, tick_count: u32, controls: u16) -> SignedEventBatch {
    let record = EventBatch {
        match_id: M,
        participant: k.id(),
        previous_batch_hash: [0; 32],
        start_tick: 20,
        tick_count,
        body: EventBody::Held {
            initial: controls.to_le_bytes().to_vec(),
            changes: Vec::new(),
        },
    };
    SignedEventBatch::sign(record, k).unwrap()
}

fn events(a: &mut Auditor) -> Vec<AuditEvent> {
    std::iter::from_fn(|| a.poll_event()).collect()
}

#[test]
fn resent_and_resigned_copies_of_a_batch_raise_nothing() {
    let (me, peer) = (
        SigningKey::from_seed([1; 32]),
        SigningKey::from_seed([2; 32]),
    );
    let mut a = auditor(&me, &peer);
    let first = batch(&peer, 4);
    for _ in 0..3 {
        a.observe_batch(&first);
        a.observe_batch(&batch(&peer, 4));
    }
    assert_eq!(a.stats().rejected_evidence, 0);
    assert!(events(&mut a).is_empty());
}

#[test]
fn a_longer_batch_that_agrees_on_the_overlap_raises_nothing() {
    let (me, peer) = (
        SigningKey::from_seed([1; 32]),
        SigningKey::from_seed([2; 32]),
    );
    let mut a = auditor(&me, &peer);
    a.observe_batch(&spanning(&peer, 20, 4));
    a.observe_batch(&spanning(&peer, 200, 4));
    assert_eq!(a.stats().rejected_evidence, 0);
    assert!(events(&mut a).is_empty());
}

#[test]
fn two_different_batches_for_the_same_ticks_are_still_proven() {
    let (me, peer) = (
        SigningKey::from_seed([1; 32]),
        SigningKey::from_seed([2; 32]),
    );
    let mut a = auditor(&me, &peer);
    a.observe_batch(&batch(&peer, 4));
    a.observe_batch(&batch(&peer, 8));
    assert!(events(&mut a).iter().any(
        |e| matches!(e, AuditEvent::ProvenEquivocation { accused, .. } if *accused == peer.id())
    ));
}

fn checkpoint(k: &SigningKey, epoch_length: u32, next: u8) -> SignedCheckpoint {
    let claim = Checkpoint {
        match_id: M,
        session: [3; 32],
        ruleset: R,
        epoch_start: 0,
        epoch_length,
        previous_checkpoint: [0; 32],
        previous_state: [1; 32],
        input_root: [2; 32],
        next_state: [next; 32],
    };
    SignedCheckpoint::sign(claim, k)
}

#[test]
fn checkpoints_over_different_windows_from_one_start_raise_nothing() {
    let (me, peer) = (
        SigningKey::from_seed([1; 32]),
        SigningKey::from_seed([2; 32]),
    );
    let mut a = auditor(&me, &peer);
    a.observe_checkpoint(&checkpoint(&peer, 20, 5));
    a.observe_checkpoint(&checkpoint(&peer, 60, 6));
    assert_eq!(a.stats().rejected_evidence, 0);
    assert!(events(&mut a).is_empty());
}

#[test]
fn two_claims_for_the_same_window_are_still_proven() {
    let (me, peer) = (
        SigningKey::from_seed([1; 32]),
        SigningKey::from_seed([2; 32]),
    );
    let mut a = auditor(&me, &peer);
    a.observe_checkpoint(&checkpoint(&peer, 20, 5));
    a.observe_checkpoint(&checkpoint(&peer, 20, 6));
    assert!(events(&mut a).iter().any(
        |e| matches!(e, AuditEvent::ProvenEquivocation { accused, .. } if *accused == peer.id())
    ));
}
