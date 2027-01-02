//! Random schedules on the in-process network: messages are lost, players crash and restart from
//! what they had saved, or are away for a while, alone or two at once. Then the network heals, and
//! every player still there must certify on, with nobody accused. Some play with a slow witness.
//!
//! `GV_CHAOS_RUNS` schedules per kind of session (default 2) from `GV_CHAOS_SEED` on. A failure
//! names its seed; setting that seed with one run repeats the schedule.
use super::msg::{PipeMsg, Signed};
use super::netsim::{busy, config, net_with, Net, MATCH};
use crate::fixtures::Cast;
use gv_codec::SignedEventBatch;
use gv_core::Certification;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// Signed batches a restarted process still has (as many as `accountable-state` records).
const RECORDED: usize = 16;
/// How long the healed network runs, and how far past the healing it must have certified by then.
const HEALED_TICKS: u64 = 1_500;
const MUST_REACH: u64 = 300;

struct Dice(u64);
impl Dice {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % sides
    }
    fn pick(&mut self, n: usize) -> usize {
        usize::try_from(self.roll(n as u64)).expect("index")
    }
}

/// The batches peer `i` signed, oldest first, as far back as a process records them.
fn recorded(n: &Net, i: usize) -> Vec<SignedEventBatch> {
    let me = n.cast.keys[i].id();
    let mut batches: Vec<SignedEventBatch> = Vec::new();
    for (_, out) in &n.peers[i].sent {
        if let PipeMsg::Batch(b) = &out.msg {
            if b.record.participant == me && batches.iter().all(|x| x.record != b.record) {
                batches.push(b.clone());
            }
        }
    }
    batches.split_off(batches.len().saturating_sub(RECORDED))
}

/// The latest close promise peer `i` made.
fn promised(n: &Net, i: usize) -> Option<(u64, u8)> {
    let sent = n.peers[i].sent.iter();
    sent.filter_map(|(_, out)| match &out.msg {
        PipeMsg::CloseProposal {
            epoch_start,
            attempt,
        } => Some((*epoch_start, *attempt)),
        PipeMsg::CloseAck(a) if matches!(a.signed, Signed::Nothing) => {
            Some((a.epoch_start, a.attempt))
        }
        _ => None,
    })
    .max()
}

/// Peer `i`'s process dies; the next one has its audit log, its records, and an archive that may
/// lack the last `lag` ticks. Unless it `recalls` what it played, it may not sign those ticks.
fn restart(n: &mut Net, i: usize, incarnation: u64, lag: u64, recalls: bool) {
    let old = &n.peers[i].pipe;
    let (signed_epoch, saved) = (
        old.signed_epoch().cloned(),
        old.verified_tick().saturating_sub(lag),
    );
    let batches = recorded(n, i);
    let through = batches
        .iter()
        .map(|b| b.record.start_tick + u64::from(b.record.tick_count))
        .max()
        .unwrap_or(0);
    let mut pipe = n.archived(i, i, saved);
    std::mem::swap(pipe.auditor_mut(), n.peers[i].pipe.auditor_mut());
    pipe.set_incarnation(incarnation);
    if let Some((epoch, attempt)) = promised(n, i) {
        pipe.keep_close_promise(epoch, attempt);
    }
    if let Some(epoch) = signed_epoch {
        pipe.restore_signed_epoch(epoch);
    }
    if recalls {
        pipe.recall_signed_through(through);
    } else {
        pipe.forbid_signing_below(through);
    }
    pipe.restore_own_batches(batches);
    n.peers[i].pipe = pipe;
}

/// `who` are gone for up to `longest` ticks.
fn away(n: &mut Net, who: &[usize], dice: &mut Dice, longest: u64) {
    who.iter().for_each(|i| n.offline[*i] = true);
    n.run(dice.roll(longest));
    who.iter().for_each(|i| n.offline[*i] = false);
}

fn trouble(n: &mut Net, dice: &mut Dice, incarnation: u64) {
    let i = dice.pick(n.peers.len());
    let who = match dice.roll(3) {
        0 => vec![i],
        1 => vec![i, (i + 1) % n.peers.len()],
        _ => {
            away(n, &[i], dice, 300);
            let (lag, recalls) = (dice.roll(3) * 20, dice.roll(4) > 0);
            restart(n, i, incarnation, lag, recalls);
            n.reconnect(i);
            return;
        }
    };
    away(n, &who, dice, 800);
    who.iter().for_each(|i| n.reconnect(*i));
}

fn network(policy: Certification, players: u8, dice: &mut Dice, loss: &Rc<Cell<u64>>) -> Net {
    let idle = dice.pick(usize::from(players));
    let scripts = (0..usize::from(players))
        .map(|i| match i < idle {
            true => Vec::new(),
            false => busy(dice.roll(1 << 20), 6_000),
        })
        .collect();
    let mut cfg = config();
    cfg.close_after_ticks = Some([10, 20, 60][dice.pick(3)]);
    let mut n = net_with(Cast::with_policy(players, MATCH, policy), scripts, cfg, 2);
    n.skew = (0..players).map(|_| dice.roll(40)).collect();
    if let Some(service) = [None, Some(1), Some(5), Some(12)][dice.pick(4)] {
        n = n.witnessed(service);
    }
    let (loss, dice) = (loss.clone(), RefCell::new(Dice::new(dice.roll(1 << 40))));
    n.drop = Box::new(move |_, _, _| dice.borrow_mut().roll(100) < loss.get());
    n
}

/// The one state that waits for an absent signer (docs/42-REMAINING-GAPS.md): the two still there
/// signed different sets for the epoch both are at, and nobody signs an epoch twice.
fn left_with_different_sets(n: &Net) -> bool {
    let here = n.peers.iter().zip(&n.offline).filter(|(_, gone)| !**gone);
    let signed: Vec<_> = here
        .filter_map(|(p, _)| p.pipe.signed_epoch().zip(Some(p.pipe.verified_tick())))
        .filter(|(epoch, at)| epoch.epoch_start() == *at)
        .map(|(epoch, at)| {
            let batches = epoch.set.batches.iter().map(SignedEventBatch::digest);
            (at, epoch.set.tick_count, batches.collect::<Vec<_>>())
        })
        .collect();
    n.offline.contains(&true)
        && matches!(&signed[..], [a, b] if a.0 == b.0 && (a.1, &a.2) != (b.1, &b.2))
}

/// Player `i` certified on after the network healed, and accuses nobody.
fn fine(n: &Net, i: usize, healed: u64) -> Result<(), String> {
    let at = n.peers[i].pipe.verified_tick();
    if at < healed + MUST_REACH {
        return Err(format!("player {i} is at {at}, healed at {healed}"));
    }
    match n.violations(i).first() {
        Some(v) => Err(format!("player {i} accuses an honest one: {:?}", v.kind)),
        None => Ok(()),
    }
}

/// One schedule: what is wrong after it, if anything.
fn schedule(policy: Certification, players: u8, seed: u64) -> Result<(), String> {
    let mut dice = Dice::new(seed);
    let loss = Rc::new(Cell::new(dice.roll(25)));
    let mut n = network(policy, players, &mut dice, &loss);
    let everyone = 0..usize::from(players);
    everyone.clone().for_each(|i| n.reconnect(i));
    for incarnation in 1..4 + dice.roll(6) {
        n.run(20 + dice.roll(250));
        trouble(&mut n, &mut dice, incarnation);
    }
    loss.set(0);
    everyone.clone().for_each(|i| n.reconnect(i));
    if policy != Certification::Unanimous {
        n.offline[dice.pick(usize::from(players))] = true;
    }
    let healed = n.now;
    for p in &mut n.peers {
        p.script.resize(usize::try_from(healed).expect("ticks"), 0);
        p.script.extend(busy(seed, 2_000));
    }
    n.run(HEALED_TICKS);
    if left_with_different_sets(&n) {
        n.offline.fill(false);
        everyone.clone().for_each(|i| n.reconnect(i));
        n.run(HEALED_TICKS);
    }
    everyone
        .filter(|i| !n.offline[*i])
        .try_for_each(|i| fine(&n, i, healed))
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().expect("a number"))
}

fn certifies_on(policy: Certification, players: u8) {
    let first = number("GV_CHAOS_SEED", 1);
    let failed: Vec<String> = (first..first + number("GV_CHAOS_RUNS", 2))
        .filter_map(|seed| {
            let wrong = schedule(policy, players, seed).err()?;
            Some(format!("GV_CHAOS_SEED={seed}: {wrong}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn two_of_three_certify_on_after_any_trouble() {
    certifies_on(Certification::Threshold { min: 2 }, 3);
}

#[test]
fn a_unanimous_group_certifies_on_after_any_trouble() {
    certifies_on(Certification::Unanimous, 3);
}

#[test]
fn a_1v1_certifies_on_after_any_trouble() {
    certifies_on(Certification::Unanimous, 2);
}
