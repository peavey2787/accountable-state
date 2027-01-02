//! Certification goes on when a message is lost and the node that missed it has nothing of its own
//! to send (an idle player signs no batch until a peer asks for one, and a player whose storage
//! was lost may sign none for the ticks it signed before), however long an epoch has waited, and
//! whenever in the match a process restarts.
use super::msg::PipeMsg;
use super::netsim::{busy, config, net, net_with, trio, trio_playing, Net, MATCH};
use super::PipeEvent;
use crate::fixtures::{batch, Cast, EPOCH};
use gv_codec::SignedEventBatch;
use gv_core::Certification;

const IDLE: Vec<u16> = Vec::new();

fn assert_reached(n: &Net, peers: &[usize], tick: u64) {
    for &i in peers {
        let (at, violations) = (n.peers[i].pipe.verified_tick(), n.violations(i));
        assert!(violations.is_empty(), "peer {i}: {violations:?}");
        assert!(at >= tick, "peer {i} stalled at {at}");
    }
}

#[test]
fn an_epoch_closes_although_the_only_batch_was_lost_on_its_way_to_an_idle_player() {
    let mut n = trio_playing([busy(1, 900), IDLE, IDLE], 60);
    n.offline[2] = true;
    n.drop = Box::new(|from, now, o| from == 0 && now < 60 && matches!(o.msg, PipeMsg::Batch(_)));
    n.run(900);
    assert_reached(&n, &[0, 1], 300);
}

#[test]
fn an_epoch_closes_over_the_batch_of_a_player_that_died_after_reaching_one_peer() {
    let mut n = trio_playing([IDLE, IDLE, IDLE], 60);
    n.offline[2] = true;
    for idle in &mut n.peers[..2] {
        idle.pipe.forbid_signing_below(u64::MAX);
    }
    let key = &n.cast.keys[2];
    let head = n.peers[0].pipe.replica().next_batch_head(key.id());
    let last_words = batch(key, n.cast.session.match_id, 0, head.expect("player"), 1, 1);
    n.inject(0, 2, PipeMsg::Batch(last_words));
    n.run(900);
    assert_reached(&n, &[0, 1], u64::from(EPOCH));
}

#[test]
fn a_peer_waiting_for_an_epoch_an_idle_player_finished_is_brought_up_to_date() {
    // Peer 1 certified with peer 0's checkpoint, but its own never arrived: peer 0 waits for it,
    // and peer 1, idle and already past that epoch, sends nothing that would show it is ahead.
    let mut n = trio_playing([busy(1, 900), IDLE, IDLE], 60);
    n.offline[2] = true;
    n.reconnect(0);
    n.drop =
        Box::new(|from, now, o| from == 1 && now < 150 && matches!(o.msg, PipeMsg::Checkpoint(_)));
    n.run_until(150, |n| {
        n.peers[1].pipe.verified_tick() > n.peers[0].pipe.verified_tick()
    });
    n.run(750);
    assert_reached(&n, &[0, 1], 300);
}

/// The batch peer `i` sent last, if its epoch is still open there.
fn open_batch(n: &Net, i: usize) -> Option<SignedEventBatch> {
    let sent = n.peers[i].sent.iter().rev();
    let last = sent.filter_map(|(_, o)| match &o.msg {
        PipeMsg::Batch(b) if b.record.participant == n.cast.keys[i].id() => Some(b.clone()),
        _ => None,
    });
    let ws = n.peers[i].pipe.verified_tick();
    last.take(1).find(|b| b.record.start_tick == ws)
}

/// The attempts peer `i` proposed to close an epoch at.
fn proposed(n: &Net, i: usize) -> Vec<u8> {
    let sent = n.peers[i].sent.iter();
    sent.filter_map(|(_, o)| match o.msg {
        PipeMsg::CloseProposal { attempt, .. } => Some(attempt),
        _ => None,
    })
    .collect()
}

/// Ticks between close attempts in the tests about long waits: 256 attempts, all that the
/// one-byte attempt number can count, would last 5,120 ticks at a constant length.
const QUICK_CLOSE: u64 = 20;

#[test]
fn an_epoch_still_closes_after_one_player_waited_alone_for_a_long_time() {
    let mut n = trio_playing([busy(1, 900), IDLE, IDLE], QUICK_CLOSE);
    n.offline = vec![false, true, true];
    n.run(6_000);
    assert_eq!(n.peers[0].pipe.verified_tick(), 0, "nobody to certify with");
    n.offline[1] = false;
    n.run(1_500);
    assert_reached(&n, &[0, 1], 3_600);
}

#[test]
fn a_process_restarted_late_in_a_long_match_closes_the_epoch_it_had_signed_a_batch_for() {
    let late = [vec![0; 5_400], busy(1, 900)].concat();
    let mut n = trio_playing([late, IDLE, IDLE], QUICK_CLOSE);
    n.offline[2] = true;
    n.run(5_450);
    n.run_until(300, |n| open_batch(n, 0).is_some());
    let restored = open_batch(&n, 0).expect("its epoch is open");
    let stopped_at = restored.record.start_tick;
    // The new process resumes at the last tick the old one signed.
    let resumed_at = stopped_at + u64::from(restored.record.tick_count);
    n.skew[0] = n.now - resumed_at;
    let mut next = n.archived(0, 0, u64::MAX);
    std::mem::swap(next.auditor_mut(), n.peers[0].pipe.auditor_mut()); // it reads the log back
    n.peers[0].pipe = next;
    n.peers[0].pipe.forbid_signing_below(resumed_at);
    n.peers[0].pipe.restore_own_batches(vec![restored]);
    n.peers[0].events.clear();
    n.reconnect(0);
    n.run(QUICK_CLOSE - 1);
    let suspects = |(_, e): &(u64, PipeEvent)| matches!(e, PipeEvent::Suspicion(_));
    assert!(
        !n.peers[0].events.iter().any(suspects),
        "they get their time"
    );
    n.run(200);
    assert_reached(&n, &[0, 1], stopped_at + 1);
}

#[test]
fn an_epoch_closes_although_the_player_that_had_waited_longest_dies_during_the_vote() {
    // Peer 0 has counted many attempts when the others come back. They answer one of them, and
    // it dies before it can close: they must not have to count all the way up by themselves.
    let mut n = trio_playing([busy(1, 900), IDLE, IDLE], 60);
    for idle in &mut n.peers[1..] {
        idle.pipe.forbid_signing_below(u64::MAX);
    }
    n.offline = vec![false, true, true];
    n.run(3_000);
    n.offline = vec![false; 3];
    let answered = |n: &Net| {
        let sent = n.peers[1].sent.iter();
        sent.filter(|(_, o)| matches!(o.msg, PipeMsg::CloseAck(_)))
            .count()
    };
    n.run_until(600, |n| answered(n) > 0);
    assert_eq!(n.peers[1].pipe.verified_tick(), 0);
    n.offline[0] = true;
    n.run(900);
    assert_reached(&n, &[1, 2], 1);
}

#[test]
fn a_restarted_coordinator_never_coordinates_an_attempt_twice() {
    // Its earlier process may have closed the epoch at the attempt it promised: closing it at the
    // same attempt again could choose another set of the same rank.
    let mut n = trio_playing([busy(1, 900), IDLE, IDLE], 60);
    n.offline = vec![false, true, true];
    n.run_until(600, |n| !proposed(n, 0).is_empty());
    let spent = proposed(&n, 0)[0];
    let batch = open_batch(&n, 0).expect("its epoch is open");
    n.peers[0].sent.clear();
    n.peers[0].pipe = n.archived(0, 0, u64::MAX);
    n.peers[0].pipe.restore_own_batches(vec![batch]);
    n.peers[0].pipe.keep_close_promise(0, spent);
    n.run(400);
    let again = proposed(&n, 0);
    assert!(!again.is_empty(), "it coordinates later attempts");
    assert!(again.iter().all(|a| *a > spent), "{spent}: {again:?}");
}

/// Two players who must both sign; an epoch is closed after `QUICK_CLOSE` ticks.
fn duel() -> Net {
    let mut cfg = config();
    cfg.close_after_ticks = Some(QUICK_CLOSE);
    net(vec![busy(1, 900), busy(2, 900)], cfg, 2)
}

#[test]
fn a_window_is_never_signed_twice() {
    // Peer 0's clock lags: the other's batch reaches it before it has played those ticks, and it
    // owes the answer. Two signatures of one batch are two batches with different digests: players
    // that hold different ones never agree on the epoch.
    let mut n = duel();
    n.skew = vec![30, 0];
    n.run(600);
    assert_reached(&n, &[0, 1], 300);
    for p in &n.peers {
        let mut signed: Vec<&SignedEventBatch> = Vec::new();
        for (_, o) in &p.sent {
            if let PipeMsg::Batch(b) = &o.msg {
                let same = signed.iter().find(|x| x.record == b.record);
                assert!(same.is_none_or(|x| x.digest() == b.digest()));
                signed.push(b);
            }
        }
    }
}

#[test]
fn a_1v1_certifies_on_after_a_disconnect_that_lost_what_one_of_them_signed() {
    // Peer 1 has both batches and signs the full epoch, but nothing it sends arrives for a while.
    // Peer 0 cannot certify without it, and must not settle on another set before asking it.
    let mut n = duel();
    n.drop = Box::new(|from, now, _| from == 1 && (100..400).contains(&now));
    n.run(900);
    assert_reached(&n, &[0, 1], 600);
}

#[test]
fn an_epoch_closes_over_the_set_a_slower_signer_already_signed() {
    // Peer 1 signed the full set; the others lack its batch. Peer 0 asks, peer 2 answers first and
    // leaves for good: only peers 0 and 1 are left to certify, over the one set peer 1 signed. Both
    // answers may take long to come.
    for (first, second) in [(0, 90), (130, 140)] {
        let mut n = trio_playing([busy(1, 900), busy(2, 900), busy(3, 900)], 60);
        n.reconnect(0);
        n.drop = Box::new(move |from, now, o| {
            let signed = matches!(o.msg, PipeMsg::Batch(_) | PipeMsg::Checkpoint(_));
            let answer = matches!(o.msg, PipeMsg::CloseAck(_));
            from == 1 && (signed && now < 200 || answer && now < second)
                || from == 2 && answer && now < first
        });
        n.run_until(200, |n| {
            let mut sent = n.peers[0].sent.iter();
            sent.any(|(_, o)| matches!(o.msg, PipeMsg::Close(_)))
        });
        n.offline[2] = true;
        n.run(900);
        assert_reached(&n, &[0, 1], 300);
    }
}

#[test]
fn sending_an_epoch_again_asks_nothing_of_the_witnesses() {
    // Peer 0 waits alone: it offers to close the epoch again and again, and signs nothing new.
    let mut n = trio().witnessed(1);
    n.offline = vec![false, true, true];
    n.run(200);
    let asked = n.witness.as_ref().expect("witness").asked;
    n.peers[0].sent.clear();
    n.run(600);
    assert!(proposed(&n, 0).len() > 3);
    assert_eq!(n.witness.as_ref().expect("witness").asked, asked);
}

#[test]
fn answering_a_proposal_again_asks_nothing_of_the_witnesses() {
    // Peer 0 signed nothing for the epoch, or already the full set.
    for signed in [false, true] {
        let mut n = trio().witnessed(1);
        if signed {
            n.drop = Box::new(|_, _, o| matches!(o.msg, PipeMsg::Checkpoint(_)));
            n.run_until(100, |n| n.peers[0].pipe.signed_epoch().is_some());
        }
        n.offline = vec![false, true, true];
        n.run(200);
        let offer = PipeMsg::CloseProposal {
            epoch_start: 0,
            attempt: 10,
        };
        n.inject(0, 1, offer.clone());
        n.run(20);
        assert_eq!(answered(&n, 0), 1);
        let asked = n.witness.as_ref().expect("witness").asked;
        for _ in 0..20 {
            n.inject(0, 1, offer.clone());
            n.run(3);
        }
        assert_eq!(answered(&n, 0), 21);
        assert_eq!(n.witness.as_ref().expect("witness").asked, asked);
    }
}

#[test]
fn an_epoch_closes_although_the_witnesses_are_slow() {
    // The slower one takes longer per request than the players first wait for an answer.
    for service in [12, 40] {
        let scripts = [busy(1, 4_000), busy(2, 4_000), busy(3, 4_000)];
        let mut n = trio_playing(scripts, 60).witnessed(service);
        n.run(100);
        n.offline[2] = true;
        n.run(2_000);
        assert_reached(&n, &[0, 1], 600);
        n.run(1_000);
        assert_reached(&n, &[0, 1], 1_500);
    }
}

#[test]
fn close_attempts_shorter_than_the_witnesses_take_do_not_void_each_other() {
    let mut cfg = config();
    cfg.close_after_ticks = Some(20);
    let cast = Cast::with_policy(3, MATCH, Certification::Unanimous);
    let scripts = (1..4).map(|seed| busy(seed, 4_000)).collect();
    let mut n = net_with(cast, scripts, cfg, 2).witnessed(20);
    n.skew = vec![8, 38, 7];
    (0..3).for_each(|i| n.reconnect(i));
    n.run(2_400);
    assert_reached(&n, &[0, 1, 2], 600);
}

#[test]
fn witnesses_slower_than_the_longest_resend_gap_keep_up() {
    // One request of each player takes this witness longer than the longest gap between copies.
    let cast = Cast::with_policy(3, MATCH, Certification::Unanimous);
    let scripts = (1..4).map(|seed| busy(seed, 20_000)).collect();
    let mut n = net_with(cast, scripts, config(), 2).witnessed(90);
    (0..3).for_each(|i| n.reconnect(i));
    let mut backlog = Vec::new();
    for _ in 0..6 {
        n.run(3_000);
        backlog.push(n.witness.as_ref().expect("witness").backlog());
    }
    assert!(backlog[5] <= 6, "{backlog:?}");
    assert_reached(&n, &[0, 1, 2], 10_000);
}

#[test]
fn an_epoch_closes_soon_after_the_witnesses_were_away_for_long() {
    let scripts = [busy(1, 7_000), busy(2, 7_000), busy(3, 7_000)];
    let mut n = trio_playing(scripts, 60).witnessed(1);
    (0..3).for_each(|i| n.reconnect(i));
    n.run(500);
    let witness = n.witness.take();
    n.run(5_000);
    n.witness = witness;
    n.offline[2] = true;
    n.run(1_000);
    assert_reached(&n, &[0, 1], 5_500);
}

#[test]
fn a_coordinator_that_proposes_forever_and_never_closes_holds_nobody_up() {
    let mut n = trio_playing([busy(1, 1_500), busy(2, 1_500), IDLE], 60).witnessed(12);
    n.offline[2] = true;
    for _ in 0..240 {
        n.run(5);
        for to in [0, 1] {
            let epoch_start = n.peers[to].pipe.verified_tick();
            let attempt = 2;
            let proposal = PipeMsg::CloseProposal {
                epoch_start,
                attempt,
            };
            n.inject(to, 2, proposal);
        }
    }
    assert_reached(&n, &[0, 1], 600);
}

/// What peer `i` told the coordinators of close votes, one entry per answer sent.
fn answered(n: &Net, i: usize) -> usize {
    let sent = n.peers[i].sent.iter();
    sent.filter(|(_, o)| matches!(o.msg, PipeMsg::CloseAck(_)))
        .count()
}

/// Peers 1 and 2 each offer peer 0 to close the epoch at tick 0, at every one of six attempts.
fn offer_to_close(n: &mut Net) {
    for attempt in 10..16 {
        for from in [1, 2] {
            n.inject(
                0,
                from,
                PipeMsg::CloseProposal {
                    epoch_start: 0,
                    attempt,
                },
            );
        }
    }
}

#[test]
fn a_replaced_process_answers_no_vote() {
    // An answer says what its sender signed. Once a newer process of that player has taken over,
    // the older one cannot know: the newer one may have signed the epoch.
    for replaced in [false, true] {
        let mut n = trio().witnessed(1);
        n.offline = vec![false, true, true];
        n.run(200);
        if replaced {
            let mut newer = n.archived(0, 0, u64::MAX);
            let witness = n.witness.as_mut().expect("witness");
            witness.recover(newer.auditor_mut());
        }
        offer_to_close(&mut n);
        n.run(50);
        assert_eq!(answered(&n, 0) == 0, replaced);
    }
}
