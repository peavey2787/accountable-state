//! What this participant has ever released: the tick up to which it signed input batches, the
//! batches themselves (the most recent ones), the last epoch it promised to sign only from a
//! close (a close vote; see `gv_edge`'s pipeline `close` module), and the batch set behind its
//! newest checkpoint. A batch is recorded durably before it leaves, and before a witness hears of
//! the head that covers it, so a restarted process resumes after it: re-signing a tick it already
//! signed, with different inputs, would be equivocation by an honest player. The recorded batches
//! are sent again on restart (the same bytes), so an epoch still certifies when every process of a
//! match died in the middle of it. They also tell a restarted process what it played: when an
//! epoch ended inside one of them, it signs the rest again with those same inputs.
//! Likewise a restarted process signs the epoch of its newest checkpoint again from the recorded
//! set, never from another.
use crate::config::DurableStorage;
use crate::io::OpenError;
use gv_codec::SignedEventBatch;
use gv_core::ParticipantId;
use gv_edge::audit::fsync::replace_file;
use gv_edge::live::{PipeMsg, Signed, SignedEpoch};
use std::io;
use std::path::{Path, PathBuf};

const SUFFIX: &str = ".signed-through";
const PROMISE_SUFFIX: &str = ".close-promise";
const EPOCH_SUFFIX: &str = ".signed-epoch";
const MARK: usize = 8;
const LENGTH: usize = 4;
/// How many released batches are kept: enough to replay several epochs when a match is resumed
/// from an earlier shared point.
const RETAINED: usize = 16;

pub(crate) struct Watermark {
    path: PathBuf,
    through: u64,
    batches: Vec<SignedEventBatch>,
    promise_path: PathBuf,
    /// Epoch start and close attempt of the last promise.
    promised: Option<(u64, u8)>,
    epoch_path: PathBuf,
    /// The recorded set behind the newest released checkpoint, as stored.
    epoch: Option<Vec<u8>>,
}

fn end_of(b: &SignedEventBatch) -> u64 {
    b.record.start_tick + u64::from(b.record.tick_count)
}

/// What `b` says its author held on `tick`.
fn held_on(b: &SignedEventBatch, tick: u64) -> Option<Vec<u8>> {
    let offset = u32::try_from(tick.checked_sub(b.record.start_tick)?).ok()?;
    let inside = offset < b.record.tick_count;
    let held = b.record.held_at(offset).ok().flatten();
    held.filter(|_| inside).map(<[u8]>::to_vec)
}

fn encode(through: u64, batches: &[SignedEventBatch]) -> io::Result<Vec<u8>> {
    let mut out = through.to_le_bytes().to_vec();
    for b in batches {
        let bytes = b.encode().map_err(|e| io::Error::other(format!("{e:?}")))?;
        let len = u32::try_from(bytes.len()).map_err(io::Error::other)?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

fn decode(bytes: &[u8]) -> Option<(u64, Vec<SignedEventBatch>)> {
    let (mark, mut rest) = bytes.split_at_checked(MARK)?;
    let through = u64::from_le_bytes(mark.try_into().ok()?);
    let mut batches = Vec::new();
    while !rest.is_empty() {
        let (len, tail) = rest.split_at_checked(LENGTH)?;
        let len = usize::try_from(u32::from_le_bytes(len.try_into().ok()?)).ok()?;
        let (body, tail) = tail.split_at_checked(len)?;
        batches.push(SignedEventBatch::decode(body).ok()?);
        rest = tail;
    }
    Some((through, batches))
}

/// The file at `path`, `None` when it does not exist (nothing of its kind was released).
fn read_record(path: &Path) -> Result<Option<Vec<u8>>, OpenError> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(storage_error(path, &e.to_string())),
    }
}

fn storage_error(path: &Path, error: &str) -> OpenError {
    OpenError::Storage {
        file: path.display().to_string(),
        error: error.into(),
    }
}

fn decode_promise(bytes: &[u8]) -> Option<(u64, u8)> {
    let (epoch, attempt) = bytes.split_at_checked(MARK)?;
    let [attempt] = attempt else {
        return None;
    };
    Some((u64::from_le_bytes(epoch.try_into().ok()?), *attempt))
}

impl Watermark {
    /// A missing file means nothing was ever released; a corrupt one is an error (guessing low
    /// could re-sign a released tick).
    pub(crate) fn open(storage: &DurableStorage) -> Result<Self, OpenError> {
        let path = storage.file(SUFFIX);
        let (through, batches) = match read_record(&path)? {
            Some(b) => {
                decode(&b).ok_or_else(|| storage_error(&path, "corrupt signed-through mark"))?
            }
            None => (0, Vec::new()),
        };
        let promise_path = storage.file(PROMISE_SUFFIX);
        let promised = read_record(&promise_path)?
            .map(|b| {
                decode_promise(&b)
                    .ok_or_else(|| storage_error(&promise_path, "corrupt close promise"))
            })
            .transpose()?;
        let epoch_path = storage.file(EPOCH_SUFFIX);
        let epoch = read_record(&epoch_path)?;
        if epoch
            .as_deref()
            .is_some_and(|b| SignedEpoch::decode(b).is_err())
        {
            return Err(storage_error(&epoch_path, "corrupt signed epoch"));
        }
        Ok(Self {
            path,
            through,
            batches,
            promise_path,
            promised,
            epoch_path,
            epoch,
        })
    }

    /// The batch set behind the newest checkpoint this participant released.
    pub(crate) fn signed_epoch(&self) -> Option<SignedEpoch> {
        self.epoch
            .as_deref()
            .and_then(|b| SignedEpoch::decode(b).ok())
    }

    /// The last epoch (and close attempt) this participant promised to sign only from a close.
    pub(crate) fn promised(&self) -> Option<(u64, u8)> {
        self.promised
    }

    pub(crate) fn through(&self) -> u64 {
        self.through
    }

    /// What I played on each tick from `from` to the last one I signed, as the recorded batches
    /// tell it; `None` when they do not cover every one of those ticks.
    pub(crate) fn played_since(&self, from: u64) -> Option<Vec<Vec<u8>>> {
        (from..self.through)
            .map(|tick| self.batches.iter().find_map(|b| held_on(b, tick)))
            .collect()
    }

    /// The most recent released batches, oldest first.
    pub(crate) fn retained(&self) -> &[SignedEventBatch] {
        &self.batches
    }

    /// Record, durably, that `msg` is about to be released: my own batches, my close promises
    /// and, for my own checkpoint, `signed`, the set behind my newest one (the message does not
    /// carry it). An error means the message must not leave: it could not be remembered.
    pub(crate) fn before_release(
        &mut self,
        msg: &PipeMsg,
        me: &ParticipantId,
        signed: Option<&SignedEpoch>,
    ) -> io::Result<()> {
        match msg {
            PipeMsg::Batch(b) if b.record.participant == *me => self.release_batch(b),
            PipeMsg::Checkpoint(c) if c.signer == *me => {
                signed.map_or(Ok(()), |s| self.release_epoch(s))
            }
            PipeMsg::CloseProposal {
                epoch_start,
                attempt,
            } => self.release_promise((*epoch_start, *attempt)),
            PipeMsg::CloseAck(a) if matches!(a.signed, Signed::Nothing) => {
                self.release_promise((a.epoch_start, a.attempt))
            }
            _ => Ok(()),
        }
    }
    fn release_epoch(&mut self, signed: &SignedEpoch) -> io::Result<()> {
        let bytes = signed
            .encode()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        if self.epoch.as_ref() == Some(&bytes) {
            return Ok(());
        }
        replace_file(&self.epoch_path, &bytes)?;
        self.epoch = Some(bytes);
        Ok(())
    }
    fn release_promise(&mut self, promise: (u64, u8)) -> io::Result<()> {
        if self.promised >= Some(promise) {
            return Ok(());
        }
        let mut bytes = promise.0.to_le_bytes().to_vec();
        bytes.push(promise.1);
        replace_file(&self.promise_path, &bytes)?;
        self.promised = Some(promise);
        Ok(())
    }
    /// Record my signed batch `b` durably, unless it already is.
    pub(crate) fn release_batch(&mut self, b: &SignedEventBatch) -> io::Result<()> {
        if self.batches.iter().any(|x| x.record == b.record) {
            return Ok(());
        }
        let mut batches = self.batches.clone();
        batches.push(b.clone());
        let surplus = batches.len().saturating_sub(RETAINED);
        batches.drain(..surplus);
        let through = self.through.max(end_of(b));
        replace_file(&self.path, &encode(through, &batches)?)?;
        self.through = through;
        self.batches = batches;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gv_codec::{EventBatch, EventBody, SignedEventBatch};
    use gv_edge::{Checkpoint, SignedCheckpoint};
    use gv_sig::SigningKey;

    impl Watermark {
        fn release(&mut self, msg: &PipeMsg, me: &ParticipantId) -> io::Result<()> {
            self.before_release(msg, me, None)
        }
    }

    fn batch(key: &SigningKey, start: u64) -> PipeMsg {
        let signed = SignedEventBatch::sign(
            EventBatch {
                match_id: [1; 32],
                participant: key.id(),
                previous_batch_hash: [0; 32],
                start_tick: start,
                tick_count: 20,
                body: EventBody::Held {
                    initial: vec![0, 0],
                    changes: vec![],
                },
            },
            key,
        )
        .unwrap();
        PipeMsg::Batch(signed)
    }

    #[test]
    fn my_released_batches_are_remembered_across_opens_and_only_they_count() {
        let dir = std::env::temp_dir().join(format!("gv-wm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let storage = DurableStorage::at(dir.join("node"));
        let (me, other) = (
            SigningKey::from_seed([1; 32]),
            SigningKey::from_seed([2; 32]),
        );

        let mut w = Watermark::open(&storage).unwrap();
        assert_eq!(w.through(), 0);
        w.release(&batch(&me, 0), &me.id()).unwrap();
        assert_eq!(w.through(), 20);
        w.release(&batch(&other, 100), &me.id()).unwrap();
        assert_eq!(w.through(), 20, "someone else's batch is not mine");
        w.release(&batch(&me, 0), &me.id()).unwrap();
        assert_eq!(w.through(), 20, "a resent batch does not move it");
        w.release(&PipeMsg::AnchorReq, &me.id()).unwrap();
        w.release(&batch(&me, 20), &me.id()).unwrap();
        assert_eq!(w.through(), 40);

        assert_eq!(Watermark::open(&storage).unwrap().through(), 40);
        std::fs::write(storage.file(SUFFIX), b"xx").unwrap();
        assert!(Watermark::open(&storage).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_close_promise_is_remembered_across_opens_but_a_signed_set_is_no_promise() {
        let dir = std::env::temp_dir().join(format!("gv-wm-promise-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let storage = DurableStorage::at(dir.join("node"));
        let me = SigningKey::from_seed([1; 32]);
        let ack = |epoch_start, attempt, signed| {
            PipeMsg::CloseAck(gv_edge::live::CloseAck {
                epoch_start,
                attempt,
                signed,
            })
        };
        let PipeMsg::Batch(mine) = batch(&me, 60) else {
            unreachable!()
        };
        let set = gv_edge::live::Close {
            epoch_start: 60,
            tick_count: 20,
            attempt: 0,
            batches: vec![mine],
        };

        let mut w = Watermark::open(&storage).unwrap();
        assert_eq!(w.promised(), None);
        w.release(&ack(60, 1, Signed::Collected(set)), &me.id())
            .unwrap();
        assert_eq!(
            w.promised(),
            None,
            "reporting a signed set promises nothing"
        );
        w.release(&ack(40, 1, Signed::Nothing), &me.id()).unwrap();
        let proposal = |epoch_start, attempt| PipeMsg::CloseProposal {
            epoch_start,
            attempt,
        };
        w.release(&proposal(40, 0), &me.id()).unwrap();
        w.release(&proposal(20, 3), &me.id()).unwrap();
        assert_eq!(
            w.promised(),
            Some((40, 1)),
            "an older promise does not replace it"
        );
        w.release(&proposal(40, 2), &me.id()).unwrap();
        assert_eq!(w.promised(), Some((40, 2)));

        assert_eq!(Watermark::open(&storage).unwrap().promised(), Some((40, 2)));
        std::fs::write(storage.file(PROMISE_SUFFIX), b"xx").unwrap();
        assert!(Watermark::open(&storage).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn checkpoint(key: &SigningKey, start: u64) -> PipeMsg {
        let claim = Checkpoint {
            match_id: [1; 32],
            session: [2; 32],
            ruleset: [3; 32],
            epoch_start: start,
            epoch_length: 20,
            previous_checkpoint: [4; 32],
            previous_state: [5; 32],
            input_root: [6; 32],
            next_state: [7; 32],
        };
        PipeMsg::Checkpoint(SignedCheckpoint::sign(claim, key))
    }

    /// The set behind a checkpoint for the window at `start`, from the close of attempt 2, in
    /// its stored layout: the sealed and closed flags, then the close.
    fn signed_epoch(key: &SigningKey, start: u64) -> SignedEpoch {
        let PipeMsg::Batch(b) = batch(key, start) else {
            unreachable!()
        };
        let body = b.encode().unwrap();
        let mut bytes = vec![0, 1];
        bytes.extend_from_slice(&start.to_le_bytes());
        bytes.extend_from_slice(&20u32.to_le_bytes());
        bytes.push(2);
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(&body);
        SignedEpoch::decode(&bytes).unwrap()
    }

    #[test]
    fn the_set_behind_my_newest_checkpoint_is_remembered_across_opens() {
        let dir = std::env::temp_dir().join(format!("gv-wm-epoch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let storage = DurableStorage::at(dir.join("node"));
        let (me, other) = (
            SigningKey::from_seed([1; 32]),
            SigningKey::from_seed([2; 32]),
        );
        let start = |w: &Watermark| w.signed_epoch().map(|e| e.epoch_start());

        let mut w = Watermark::open(&storage).unwrap();
        assert_eq!(start(&w), None);
        let at_40 = signed_epoch(&me, 40);
        w.before_release(&checkpoint(&other, 40), &me.id(), Some(&at_40))
            .unwrap();
        assert_eq!(start(&w), None, "someone else's checkpoint is not mine");
        w.before_release(&batch(&me, 40), &me.id(), Some(&at_40))
            .unwrap();
        assert_eq!(start(&w), None, "only my checkpoint records the set");
        w.before_release(&checkpoint(&me, 40), &me.id(), Some(&at_40))
            .unwrap();
        assert_eq!(start(&w), Some(40));
        let at_60 = signed_epoch(&me, 60);
        w.before_release(&checkpoint(&me, 60), &me.id(), Some(&at_60))
            .unwrap();
        assert_eq!(start(&w), Some(60), "the newest one replaces it");

        let reopened = Watermark::open(&storage).unwrap().signed_epoch().unwrap();
        assert_eq!(reopened.encode(), at_60.encode());
        std::fs::write(storage.file(EPOCH_SUFFIX), [0, 7]).unwrap();
        assert!(Watermark::open(&storage).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_recorded_batches_tell_what_was_played_unless_a_tick_is_missing() {
        let dir = std::env::temp_dir().join(format!("gv-wm-played-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let storage = DurableStorage::at(dir.join("node"));
        let me = SigningKey::from_seed([1; 32]);
        let mut w = Watermark::open(&storage).unwrap();
        assert_eq!(w.played_since(0), Some(vec![]), "nothing was ever signed");
        w.release(&batch(&me, 20), &me.id()).unwrap();
        w.release(&batch(&me, 40), &me.id()).unwrap();
        assert_eq!(w.played_since(30), Some(vec![vec![0, 0]; 30]));
        assert_eq!(w.played_since(60), Some(vec![]));
        assert_eq!(w.played_since(80), Some(vec![]));
        assert_eq!(w.played_since(19), None, "tick 19 is in no batch");
        w.release(&batch(&me, 80), &me.id()).unwrap();
        assert_eq!(w.played_since(30), None, "ticks 60 to 79 are in no batch");
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn ends(w: &Watermark) -> Vec<u64> {
        w.retained().iter().map(end_of).collect()
    }

    #[test]
    fn released_batches_are_kept_in_order_and_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("gv-wm-keep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let storage = DurableStorage::at(dir.join("node"));
        let me = SigningKey::from_seed([1; 32]);
        let mut w = Watermark::open(&storage).unwrap();
        w.release(&batch(&me, 0), &me.id()).unwrap();
        w.release(&batch(&me, 0), &me.id()).unwrap();
        assert_eq!(ends(&w), vec![20], "a resent batch is stored once");
        w.release(&batch(&me, 20), &me.id()).unwrap();
        assert_eq!(ends(&w), vec![20, 40]);
        assert_eq!(ends(&Watermark::open(&storage).unwrap()), vec![20, 40]);

        for n in 2..(RETAINED as u64 + 3) {
            w.release(&batch(&me, n * 20), &me.id()).unwrap();
        }
        assert_eq!(
            w.retained().len(),
            RETAINED,
            "only the most recent are kept"
        );
        assert_eq!(w.through(), (RETAINED as u64 + 3) * 20);
        assert_eq!(w.retained().last().map(end_of), Some(w.through()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_truncated_batch_record_is_a_corrupt_mark() {
        let dir = std::env::temp_dir().join(format!("gv-wm-trunc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let storage = DurableStorage::at(dir.join("node"));
        let me = SigningKey::from_seed([1; 32]);
        let mut w = Watermark::open(&storage).unwrap();
        w.release(&batch(&me, 0), &me.id()).unwrap();
        let mut bytes = std::fs::read(storage.file(SUFFIX)).unwrap();
        bytes.pop();
        std::fs::write(storage.file(SUFFIX), &bytes).unwrap();
        assert!(Watermark::open(&storage).is_err());
        std::fs::write(storage.file(SUFFIX), 20u64.to_le_bytes()).unwrap();
        assert_eq!(
            Watermark::open(&storage).unwrap().through(),
            20,
            "an old mark-only file opens"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_batch_whose_release_cannot_be_recorded_is_refused_and_nothing_moves() {
        let dir = std::env::temp_dir().join(format!("gv-wm-full-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let storage = DurableStorage::at(dir.join("node"));
        let me = SigningKey::from_seed([1; 32]);
        let mut w = Watermark::open(&storage).unwrap();
        w.release(&batch(&me, 0), &me.id()).unwrap();

        // A directory where the mark belongs makes the write fail, as a full or failing disk does.
        let mark = storage.file(SUFFIX);
        std::fs::remove_file(&mark).unwrap();
        std::fs::create_dir(&mark).unwrap();
        assert!(w.release(&batch(&me, 20), &me.id()).is_err());
        assert_eq!(
            w.through(),
            20,
            "an unrecorded batch is not counted as released"
        );

        std::fs::remove_dir(&mark).unwrap();
        w.release(&batch(&me, 20), &me.id()).unwrap();
        assert_eq!(Watermark::open(&storage).unwrap().through(), 40);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
