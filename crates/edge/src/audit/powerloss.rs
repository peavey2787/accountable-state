//! Power-loss model for crash testing.
//!
//! A process crash (kill -9, [`failpoint::Action::Abort`](super::failpoint::Action)) keeps every
//! completed `write`: the operating system still holds it. A power cut keeps only what reached
//! stable storage. File data survives only once the file is synced. A new or renamed directory
//! entry survives only once its directory is synced.
//!
//! While a `powerloss` failpoint is armed, the durable-write primitives ([`super::fsync`] and
//! [`super::store::RecordFile`]) report to this ledger what is durable. When the failpoint fires,
//! [`lose_unsynced`] puts every tracked path back to that state (deleting files whose entry never
//! became durable), and the process then aborts. Unarmed, every hook is a no-op.
use std::cell::Cell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// What a power cut leaves at one path.
#[derive(Clone, Debug, Default)]
struct Entry {
    /// Contents a power cut leaves (`None`: the path does not exist afterwards).
    durable: Option<Vec<u8>>,
    /// Synced contents whose directory entry is not durable yet (a new file or a rename target).
    pending: Option<Vec<u8>>,
}

thread_local! {
    /// Tracking for the current thread only (tests arm failpoints per thread, too).
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
}

fn ledger() -> &'static Mutex<HashMap<PathBuf, Entry>> {
    static L: OnceLock<Mutex<HashMap<PathBuf, Entry>>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(HashMap::new()))
}

fn with_ledger<T>(f: impl FnOnce(&mut HashMap<PathBuf, Entry>) -> T) -> T {
    f(&mut ledger().lock().unwrap_or_else(|e| e.into_inner()))
}

/// Start tracking this thread's writes (a `powerloss` failpoint was armed for it). Files that
/// already exist count as durable. `GV_FAILPOINT=…:powerloss` tracks the whole process instead.
pub fn activate() {
    ACTIVE.with(|a| a.set(true));
}

/// Stop tracking this thread and forget everything (tests).
pub fn deactivate() {
    ACTIVE.with(|a| a.set(false));
    with_ledger(HashMap::clear);
}

fn active() -> bool {
    ACTIVE.with(Cell::get) || super::failpoint::powerloss_armed_by_env()
}

/// One spelling per file, so a directory sync finds the files it covers.
fn key(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn entry<'a>(map: &'a mut HashMap<PathBuf, Entry>, path: &Path) -> &'a mut Entry {
    map.entry(key(path)).or_insert_with(|| Entry {
        durable: std::fs::read(path).ok(),
        pending: None,
    })
}

/// `path` is about to be created or written (tracks its state from before the first write).
pub fn touch(path: &Path) {
    if active() {
        with_ledger(|m| {
            entry(m, path);
        });
    }
}

/// `path`'s data was synced: it survives if its directory entry does.
pub fn synced(path: &Path) {
    if !active() {
        return;
    }
    let now = std::fs::read(path).ok();
    with_ledger(|m| {
        let e = entry(m, path);
        if e.durable.is_some() && e.pending.is_none() {
            e.durable = now;
        } else {
            e.pending = now;
        }
    });
}

/// `from` was renamed to `to`: the new name holds `from`'s synced data once the directory is synced.
pub fn renamed(from: &Path, to: &Path) {
    if !active() {
        return;
    }
    with_ledger(|m| {
        let moved = {
            let e = entry(m, from);
            e.pending.take().or_else(|| e.durable.clone())
        };
        entry(m, to).pending = moved;
    });
}

/// `dir` was synced: every pending entry in it is now durable, and renamed-away names are gone.
pub fn dir_synced(dir: &Path) {
    if !active() {
        return;
    }
    let dir = key(dir);
    with_ledger(|m| {
        for (path, e) in m.iter_mut() {
            if path.parent() != Some(dir.as_path()) {
                continue;
            }
            if let Some(data) = e.pending.take() {
                e.durable = Some(data);
            } else if !path.exists() {
                e.durable = None;
            } else if e.durable.is_none() {
                // The entry is durable now, its unsynced data is not.
                e.durable = Some(Vec::new());
            }
        }
    });
}

/// The power cut: put every tracked path back to what stable storage holds. Each path changes
/// in one step, so a process killed partway through the cut leaves every file either as it was
/// (its unsynced data happened to reach the disk) or as the cut leaves it: states a real power
/// cut can produce. Rewriting a file in place could leave it torn, which no real cut does to a
/// file that is only ever replaced whole.
pub fn lose_unsynced() {
    with_ledger(|m| {
        for (path, e) in m.iter() {
            let _ = match &e.durable {
                Some(data) => put_back(path, data),
                None => std::fs::remove_file(path).or(Ok(())),
            };
        }
    });
}

fn put_back(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut sibling = path.as_os_str().to_owned();
    sibling.push(".powercut");
    let sibling = PathBuf::from(sibling);
    std::fs::write(&sibling, data)?;
    std::fs::rename(&sibling, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::fsync::{replace_file, sync_parent_dir};
    use crate::audit::store::RecordFile;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("gv-powerloss-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    // One test owns the process-wide ledger, so the cases cannot interfere in parallel.
    #[test]
    fn a_power_cut_keeps_exactly_what_was_synced_and_whose_entry_was_synced() {
        activate();
        let d = dir("model");

        // An atomic replace survives completely; its temporary file does not.
        let state = d.join("state");
        replace_file(&state, b"one").unwrap();
        replace_file(&state, b"two").unwrap();
        lose_unsynced();
        assert_eq!(std::fs::read(&state).unwrap(), b"two");
        assert!(!d.join("state.pending").exists());

        // Appended records survive only up to the last sync, and a new file only once its
        // directory was synced.
        let log = d.join("log");
        let (mut f, _) = RecordFile::open(&log).unwrap();
        f.append_group(&[b"a".to_vec()], false).unwrap();
        f.sync().unwrap();
        lose_unsynced();
        assert!(!log.exists(), "a new file without a directory sync is lost");

        let (mut f, _) = RecordFile::open(&log).unwrap();
        f.append_group(&[b"a".to_vec()], false).unwrap();
        f.sync().unwrap();
        sync_parent_dir(&log).unwrap();
        f.append_group(&[b"b".to_vec()], false).unwrap();
        lose_unsynced();
        let (_, records) = RecordFile::open(&log).unwrap();
        assert_eq!(records, vec![b"a".to_vec()], "the unsynced record is lost");

        // A rename without a directory sync is lost: the old contents stay.
        let next = d.join("log.next");
        std::fs::write(&next, b"replacement").unwrap();
        synced(&next);
        crate::audit::fsync::rename(&next, &log).unwrap();
        lose_unsynced();
        let (_, records) = RecordFile::open(&log).unwrap();
        assert_eq!(records, vec![b"a".to_vec()]);

        // The cut swaps a file whole instead of rewriting it in place: a reader that opened it
        // before still reads every byte it had, so a kill during the cut cannot tear it.
        let whole = d.join("whole");
        replace_file(&whole, b"synced").unwrap();
        std::fs::write(&whole, b"written, never synced").unwrap();
        let mut before = std::fs::File::open(&whole).unwrap();
        lose_unsynced();
        let mut seen = Vec::new();
        std::io::Read::read_to_end(&mut before, &mut seen).unwrap();
        assert_eq!(seen, b"written, never synced");
        assert_eq!(std::fs::read(&whole).unwrap(), b"synced");
        drop(before);

        deactivate();
        std::fs::remove_dir_all(&d).unwrap();
    }
}
