//! Reconnection on the in-process network: a peer that was away proves itself and catches up
//! from certified epochs; replayed, forged and duplicate claims are refused.
use super::msg::{Dest, PipeMsg, SignedEpoch};
use super::netsim::{busy, config, net_with, Net, MATCH};
use super::pipeline::{PeerEvent, PipeEvent, PipelineConfig};
use super::resume::{ResumeMsg, SignedProof};
use super::Pipeline;
use crate::fixtures::Cast;
use crate::testkit::GridRules;
use crate::CertifiedEpoch;
use gv_core::Certification;

fn trio_config() -> PipelineConfig {
    let mut cfg = config();
    cfg.close_after_ticks = Some(60);
    cfg
}

fn trio() -> Net {
    let cast = Cast::with_policy(3, MATCH, Certification::Threshold { min: 2 });
    net_with(
        cast,
        vec![busy(1, 900), busy(2, 900), busy(3, 900)],
        trio_config(),
        2,
    )
}

/// A new process for peer `i` from an archive of the epochs peer `from` certified that end at or
/// before `through`.
fn archived(n: &Net, i: usize, from: usize, through: u64) -> Pipeline<GridRules> {
    let mut replica = n.cast.replica().live();
    let saved = n.peers[from]
        .pipe
        .replica()
        .accepted()
        .iter()
        .filter(|e| e.checkpoint.epoch_start + u64::from(e.checkpoint.epoch_length) <= through);
    for e in saved {
        let cert = CertifiedEpoch::from_accepted(e, &n.cast.session).expect("certified");
        replica.apply_certified(&cert).expect("restores");
    }
    let mut pipe = Pipeline::new(n.cast.keys[i].clone(), replica, trio_config()).expect("pipeline");
    pipe.auditor_mut().use_ephemeral_store_for_tests();
    pipe
}

/// Peer `i` restarts as a new process from an archive of everything peer `from` certified.
fn restart_from(n: &mut Net, i: usize, from: usize) {
    n.peers[i].pipe = archived(n, i, from, u64::MAX);
}

/// Peer `i`'s process dies and a new one starts from its own storage: the epochs it saved (those
/// ending by `saved_through`) and its write-ahead audit log (held in memory by the test store, so
/// it is handed over).
fn crash(n: &mut Net, i: usize, saved_through: u64) {
    let mut pipe = archived(n, i, i, saved_through);
    std::mem::swap(pipe.auditor_mut(), n.peers[i].pipe.auditor_mut());
    n.peers[i].pipe = pipe;
}

fn reconnect(n: &mut Net, i: usize) {
    let ids: Vec<_> = n.cast.keys.iter().map(gv_sig::SigningKey::id).collect();
    for j in (0..ids.len()).filter(|j| *j != i) {
        n.peers[i].pipe.peer_up(ids[j]);
        n.peers[j].pipe.peer_up(ids[i]);
    }
}

fn peer_events(n: &Net, i: usize) -> Vec<PeerEvent> {
    n.peers[i]
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            PipeEvent::Peer(p) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

fn caught_up(n: &Net, i: usize) -> bool {
    peer_events(n, i)
        .iter()
        .any(|e| matches!(e, PeerEvent::CaughtUp { .. }))
}

#[test]
fn an_absent_peer_resumes_and_catches_up_from_certified_epochs() {
    let mut n = trio();
    n.offline[2] = true;
    n.run(300);
    let ahead = n.peers[0].pipe.verified_tick();
    assert!(ahead >= 100, "play went on without the absent peer");
    assert_eq!(n.peers[2].pipe.verified_tick(), 0);
    n.offline[2] = false;
    reconnect(&mut n, 2);
    n.run(120);
    assert!(
        n.peers[2].pipe.verified_tick() >= ahead,
        "peer 2 reached {} of {ahead}",
        n.peers[2].pipe.verified_tick()
    );
    assert!(caught_up(&n, 2));
    assert!(n.violations(0).is_empty() && n.violations(2).is_empty());
}

#[test]
fn a_process_restarted_at_the_head_still_reports_that_it_caught_up() {
    // Its archive already holds everything the group certified, so there is nothing to fetch:
    // a peer's reply holding nothing newer is what tells it that it is current.
    let mut n = trio();
    n.offline[2] = true;
    n.run(300);
    restart_from(&mut n, 2, 0);
    let restored = n.peers[2].pipe.verified_tick();
    assert!(restored >= 100, "the archive holds the group's play");
    n.offline[2] = false;
    reconnect(&mut n, 2);
    n.run(120);
    assert!(caught_up(&n, 2), "{:?}", peer_events(&n, 2));
    assert!(
        n.peers[2].pipe.verified_tick() > restored,
        "it plays on with the group"
    );
    assert!(n.violations(0).is_empty() && n.violations(2).is_empty());
}

#[test]
fn a_restarted_process_asks_again_until_a_peer_shows_it_holds_nothing_newer() {
    // A reply can be lost, and a process that reached the head by certifying with the group
    // has no epochs left to fetch: it keeps asking until a reply says it is current.
    let mut n = trio();
    n.offline[2] = true;
    n.run(300);
    restart_from(&mut n, 2, 0);
    let tip = n.peers[2].pipe.verified_tick();
    // Only the restarted process runs; the test plays peer 1, and every reply it sends is lost.
    n.offline = vec![true, true, false];
    let peer = n.cast.keys[1].id();
    n.peers[2].pipe.peer_up(peer);
    let nonce = challenge_nonce(&mut n, 2);
    let proof = SignedProof::sign(MATCH, 1, [4; 16], tip, nonce, &n.cast.keys[1]);
    n.inject(2, 1, PipeMsg::Resume(ResumeMsg::Proof(proof)));
    n.run(45);
    let asked = n.peers[2]
        .sent
        .iter()
        .filter(|(_, o)| {
            matches!(o.to, Dest::Peer(p) if p == peer)
                && matches!(o.msg, PipeMsg::Resume(ResumeMsg::Sync { .. }))
        })
        .count();
    assert!(asked >= 2, "asked {asked} times");
    assert!(!caught_up(&n, 2), "no reply has arrived");
    n.inject(
        2,
        1,
        PipeMsg::Resume(ResumeMsg::Epochs {
            epochs: vec![],
            tip,
        }),
    );
    assert!(caught_up(&n, 2), "{:?}", peer_events(&n, 2));
}

#[test]
fn a_lost_challenge_or_proof_is_asked_again_and_the_peer_still_catches_up() {
    // Every challenge and proof sent while reconnecting is lost. Without a repeat the returning
    // peer is never proven, so nobody serves it epochs and it never catches up.
    let mut n = trio();
    n.offline[2] = true;
    n.run(300);
    let ahead = n.peers[0].pipe.verified_tick();
    n.offline[2] = false;
    let until = n.now + 10;
    n.drop = Box::new(move |_, now, o| {
        now < until
            && matches!(
                o.msg,
                PipeMsg::Resume(ResumeMsg::Challenge { .. } | ResumeMsg::Proof(_))
            )
    });
    reconnect(&mut n, 2);
    n.run(200);
    assert!(
        n.peers[2].pipe.verified_tick() >= ahead,
        "peer 2 reached {} of {ahead}",
        n.peers[2].pipe.verified_tick()
    );
    assert!(n.violations(0).is_empty() && n.violations(2).is_empty());
}

#[test]
fn a_proof_slower_than_the_challenge_repeat_still_proves_the_peer() {
    // Under load a proof can arrive after the challenge was repeated. If every repeat carried a
    // new nonce, each proof would answer a replaced one and the peer would never be proven.
    let mut n = trio();
    n.run(40);
    let ids: Vec<_> = n.cast.keys.iter().map(gv_sig::SigningKey::id).collect();
    n.peers[0].pipe.peer_up(ids[1]);
    let asked = challenge_nonce(&mut n, 0);
    n.drop = Box::new(|_, _, o| matches!(o.msg, PipeMsg::Resume(_)));
    let before = n.peers[0].sent.len();
    n.run(45);
    let repeats: Vec<_> = n.peers[0].sent[before..]
        .iter()
        .filter_map(|(_, o)| match o.msg {
            PipeMsg::Resume(ResumeMsg::Challenge { nonce }) if o.to == Dest::Peer(ids[1]) => {
                Some(nonce)
            }
            _ => None,
        })
        .collect();
    assert!(repeats.len() >= 2, "the challenge was repeated");
    assert!(
        repeats.iter().all(|r| *r == asked),
        "repeats keep the nonce"
    );
    let late = SignedProof::sign(MATCH, 1, [1; 16], 0, asked, &n.cast.keys[1]);
    n.inject(0, 1, PipeMsg::Resume(ResumeMsg::Proof(late)));
    assert!(n.peers[0].pipe.is_proven(&ids[1]), "the late proof counts");
}

#[test]
fn an_unsolicited_or_replayed_proof_is_ignored() {
    let mut n = trio();
    n.run(40);
    let ids: Vec<_> = n.cast.keys.iter().map(gv_sig::SigningKey::id).collect();
    let stale = SignedProof::sign(MATCH, 9, [1; 16], 0, [3; 16], &n.cast.keys[1]);
    n.inject(0, 1, PipeMsg::Resume(ResumeMsg::Proof(stale)));
    assert!(
        !n.peers[0].pipe.is_proven(&ids[1]),
        "no challenge was issued"
    );
    n.peers[0].pipe.peer_up(ids[1]);
    let again = SignedProof::sign(MATCH, 9, [1; 16], 0, [3; 16], &n.cast.keys[1]);
    n.inject(0, 1, PipeMsg::Resume(ResumeMsg::Proof(again)));
    assert!(!n.peers[0].pipe.is_proven(&ids[1]), "wrong nonce");
}

#[test]
fn a_sync_request_is_served_only_to_a_proven_peer() {
    let mut n = trio();
    n.run(200);
    let before = n.peers[0].sent.len();
    n.inject(0, 1, PipeMsg::Resume(ResumeMsg::Sync { tip: 0 }));
    n.run(1);
    let served = n.peers[0].sent[before..].iter().any(|(_, o)| {
        matches!(&o.msg, PipeMsg::Resume(ResumeMsg::Epochs { .. })) && matches!(o.to, Dest::Peer(_))
    });
    assert!(!served, "unproven peers get no state");
}

#[test]
fn the_newer_incarnation_wins_and_the_older_is_told_it_was_superseded() {
    let mut n = trio();
    n.run(40);
    let ids: Vec<_> = n.cast.keys.iter().map(gv_sig::SigningKey::id).collect();
    for (inc, sid) in [(5u64, [9u8; 16]), (4, [1; 16])] {
        n.peers[0].pipe.peer_up(ids[1]);
        let nonce = challenge_nonce(&mut n, 0);
        let p = SignedProof::sign(MATCH, inc, sid, 0, nonce, &n.cast.keys[1]);
        n.inject(0, 1, PipeMsg::Resume(ResumeMsg::Proof(p)));
    }
    let resumed: Vec<_> = peer_events(&n, 0)
        .into_iter()
        .filter_map(|e| match e {
            PeerEvent::Resumed { incarnation, .. } => Some(incarnation),
            _ => None,
        })
        .collect();
    assert_eq!(resumed, vec![5], "the older claim never replaces the newer");
}

#[test]
fn simultaneous_equal_incarnations_resolve_the_same_way_on_both_sides() {
    let a = SignedProof::sign(MATCH, 3, [1; 16], 0, [0; 16], &Cast::new(1, MATCH).keys[0]);
    let b = SignedProof::sign(MATCH, 3, [2; 16], 0, [0; 16], &Cast::new(1, MATCH).keys[0]);
    assert!(a.outranks(&b) && !b.outranks(&a));
}

#[test]
fn a_grace_period_expiry_is_reported_but_never_a_violation() {
    let mut n = trio();
    let id = n.cast.keys[2].id();
    n.run(10);
    n.peers[0].pipe.peer_down(id, n.now);
    n.run(2000);
    assert!(peer_events(&n, 0)
        .iter()
        .any(|e| matches!(e, PeerEvent::GraceExpired { peer, .. } if *peer == id)));
    assert!(n.violations(0).is_empty());
}

#[test]
fn a_sync_reply_that_brings_nothing_new_keeps_the_epoch_being_certified() {
    let mut n = trio();
    n.run(40);
    let ids: Vec<_> = n.cast.keys.iter().map(gv_sig::SigningKey::id).collect();
    n.peers[0].pipe.peer_up(ids[1]);
    let nonce = challenge_nonce(&mut n, 0);
    let p = SignedProof::sign(MATCH, 5, [9; 16], 0, nonce, &n.cast.keys[1]);
    n.inject(0, 1, PipeMsg::Resume(ResumeMsg::Proof(p)));
    // A late or duplicated reply that adds no epoch arrives at every tick, mid-certification.
    for _ in 0..200 {
        let tip = n.peers[0].pipe.verified_tick();
        n.inject(
            0,
            1,
            PipeMsg::Resume(ResumeMsg::Epochs {
                epochs: vec![],
                tip,
            }),
        );
        n.run(1);
    }
    let faults: Vec<_> = n.peers[0]
        .events
        .iter()
        .filter(|(_, e)| matches!(e, PipeEvent::Fault(_)))
        .collect();
    assert!(faults.is_empty(), "{faults:?}");
    assert!(n.peers[0].pipe.verified_tick() >= 150, "play went on");
    assert!(n.violations(0).is_empty());
}

/// The nonce of the challenge peer `i` just queued (the test plays the remote side).
fn challenge_nonce(n: &mut Net, i: usize) -> [u8; 16] {
    std::iter::from_fn(|| n.peers[i].pipe.poll_outbox())
        .filter_map(|o| match o.msg {
            PipeMsg::Resume(ResumeMsg::Challenge { nonce }) => Some(nonce),
            _ => None,
        })
        .last()
        .expect("a challenge was sent")
}

/// Peer 2's batch for the epoch at 40 reaches only peer 0, then peer 2 dies. Peer 0 signs the full
/// set and crashes before the epoch certifies, having saved the epochs that end by
/// `saved_through`; peer 1 still lacks peer 2's batch. A new process that forgot the set would
/// promise to a close and sign one without peer 2: a second checkpoint for the epoch, which peer 1
/// proves as equivocation. Restored from the record its host keeps, it signs the full set again
/// once it reaches the epoch and reports it, so the close carries that set.
fn crash_after_signing(saved_through: u64) {
    let mut n = trio();
    n.drop = Box::new(|from, _, o| {
        from == 2
            && match &o.msg {
                PipeMsg::Batch(b) => b.record.start_tick >= 40,
                PipeMsg::Checkpoint(c) => c.claim.epoch_start >= 40,
                _ => false,
            }
    });
    let batch_of_2 = |n: &Net| {
        n.peers[2].sent.iter().find_map(|(_, o)| match &o.msg {
            PipeMsg::Batch(b) if b.record.start_tick == 40 => Some(o.msg.clone()),
            _ => None,
        })
    };
    while batch_of_2(&n).is_none() {
        n.run(1);
    }
    n.offline[2] = true;
    n.inject(0, 2, batch_of_2(&n).expect("peer 2 signed its batch"));
    let checkpoint_of_0 = |n: &Net| {
        n.peers[0]
            .sent
            .iter()
            .any(|(_, o)| matches!(&o.msg, PipeMsg::Checkpoint(c) if c.claim.epoch_start == 40))
    };
    while !checkpoint_of_0(&n) {
        n.run(1);
    }
    n.run(5);
    assert_eq!(
        n.peers[1].pipe.verified_tick(),
        40,
        "peer 1 cannot certify it"
    );
    // The record as the host stores it and reads it back.
    let stored = n.peers[0]
        .pipe
        .signed_epoch()
        .expect("peer 0 signed")
        .encode();
    let record = SignedEpoch::decode(&stored.expect("encodes")).expect("decodes");
    assert_eq!(record.epoch_start(), 40);
    crash(&mut n, 0, saved_through);
    assert_eq!(n.peers[0].pipe.verified_tick(), saved_through.min(40));
    n.peers[0].pipe.restore_signed_epoch(record);
    reconnect(&mut n, 0);
    n.run(600);
    for i in 0..2 {
        assert!(
            n.violations(i).is_empty(),
            "peer {i}: {:?}",
            n.violations(i)
        );
        assert!(
            n.peers[i].pipe.verified_tick() >= 300,
            "peer {i} stalled at {}",
            n.peers[i].pipe.verified_tick()
        );
    }
    assert!(
        n.finalized(1).contains(&(40, 60, false)),
        "the full set certified: {:?}",
        n.finalized(1)
    );
}

#[test]
fn a_process_that_crashed_after_signing_signs_the_same_set_again_and_reports_it() {
    crash_after_signing(40);
}

#[test]
fn a_process_restored_behind_its_signed_epoch_signs_that_set_once_sync_reaches_it() {
    crash_after_signing(20);
}
