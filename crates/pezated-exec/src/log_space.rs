// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Room for the audit log.
//!
//! pezate keeps room for its audit log. The executor reads the free space
//! of the file system that holds its audit log directory (statvfs(3): the
//! blocks free to unprivileged users times the fragment size) and
//! compares it with the floor ([`floor`]): the larger of [`FLOOR_MIN`]
//! and [`FLOOR_PERCENT`] percent of the file system's size, always more
//! than one log file ([`pezate_auditlog::MAX_FILE`]). When it reads it is
//! given below.
//!
//! Below the floor the state is low ([`LOG_SPACE_LOW`]):
//!
//! - `approve`, `approve_dangerous`, `resume` and `check` are refused with
//!   the code `log_space_low` (a `request_refused` line, thinned like the
//!   other refused requests), and nothing starts;
//! - an approved procedure does not start; it stays approved;
//! - everything else still answers: `status`, `list`, `show`,
//!   `show_second`, `hand_off`, `reject`, `pause`, `show_rollback`, the
//!   signed `rollback`, `show_keep`, `keep`, the planner's `submit` and
//!   the auditor's requests, and a procedure already waiting for its
//!   second health check still gets it (and its rollback when it fails).
//!
//! The auditor's result may still approve a procedure automatically while
//! the state is low; it starts only once the state has ended, and the
//! policy is checked again when it starts.
//!
//! The state ends only when the free space is at least the floor plus
//! [`RECOVER_GAP`] (one log file), so that a reading close to the floor
//! does not turn it on and off.
//!
//! The executor never deletes audit files. A person frees space on that
//! file system, for example by moving rotated audit files away, the
//! oldest first (`audit.jsonl`, then `audit.1.jsonl` and so on, without
//! gaps), never the current file or the newest rotated one, and keeping
//! them: without them `pezate audit` reports the chain as incomplete
//! (`front_missing`). Once there is room again, the refusals end by
//! themselves.
//!
//! The space is read again at most once per [`RECHECK`], before each
//! request and before each look for a procedure to start; the idle
//! executor also reads it at least every [`IDLE_READ_SECS`] seconds while
//! the state is not low, so that a low state is found without a request,
//! and at least every [`LOW_WAIT_SECS`] seconds while it is low, so that
//! `status` follows. A reading that fails keeps the last state; the first
//! failure after a reading that worked (or at start) writes one
//! `log_space_unreadable` line (`code`), and the next ones write nothing
//! until a reading works again.
//!
//! Each crossing writes one audit line: `log_space_low` when the state
//! turns low, and `log_space_recovered` when it ends (`free_bytes`,
//! `floor_bytes`). A notification of kind `log_space_low` follows a
//! `log_space_low` line, at most once per [`NOTE_EVERY`]; a crossing
//! within that time writes its line and sends none.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The code of the state and of the refusals while the free space of the
/// audit log's file system is below the floor.
pub const LOG_SPACE_LOW: &str = pezate_ipc::LOG_SPACE_LOW;

/// The fixed detail of a refusal with [`LOG_SPACE_LOW`].
pub const LOG_SPACE_LOW_DETAIL: &str = "the file system of /var/log/pezate-exec is low on free space, so nothing new starts; free space on that file system, for example by moving rotated audit files out, oldest first (audit.jsonl, then audit.1.jsonl, ...), never the current or newest rotated one, and keeping them; see pezate(1)";

/// The smallest floor: 256 MiB. Four times the largest audit log file
/// ([`pezate_auditlog::MAX_FILE`], 64 MiB), so that a full file and the
/// lines of a rollback still fit. Not configurable.
pub const FLOOR_MIN: u64 = 256 * 1024 * 1024;

/// The floor as a share of the file system's size, in percent: on a large
/// file system, 2 percent of its size when that is more than
/// [`FLOOR_MIN`]. Not configurable.
pub const FLOOR_PERCENT: u64 = 2;

// The floor always leaves room for more than one whole log file.
const _: () = assert!(FLOOR_MIN > pezate_auditlog::MAX_FILE);

/// The free space is read again at most this often.
pub const RECHECK: Duration = Duration::from_secs(1);

/// While the state is low, the idle executor reads the free space again
/// at least this often (seconds), so that `status` follows a person
/// freeing space without a request.
pub const LOW_WAIT_SECS: u64 = 10;

/// While the state is not low, the idle executor reads the free space
/// again at least this often (seconds), so that a low state is found
/// without a request.
pub const IDLE_READ_SECS: u64 = 60;

/// The state ends only when the free space is at least the floor plus
/// this many bytes: one log file ([`pezate_auditlog::MAX_FILE`], 64 MiB).
pub const RECOVER_GAP: u64 = pezate_auditlog::MAX_FILE;

/// At most one notification of kind `log_space_low` per this time.
pub const NOTE_EVERY: Duration = Duration::from_secs(3600);

/// One reading of a file system: bytes free to unprivileged users and its
/// size, both in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// Bytes free to unprivileged users (`f_bavail` times `f_frsize`).
    pub free: u64,
    /// The file system's size (`f_blocks` times `f_frsize`).
    pub size: u64,
}

/// How the free space of the file system holding a directory is read: the
/// real one is [`statvfs_reading`]; tests give their own numbers.
pub type ReadSpace = fn(&Path) -> Result<Reading, &'static str>;

/// The floor for a file system of `size` bytes: the larger of
/// [`FLOOR_MIN`] and [`FLOOR_PERCENT`] percent of `size`.
pub fn floor(size: u64) -> u64 {
    let share = u128::from(size) * u128::from(FLOOR_PERCENT) / 100;
    u64::try_from(share).unwrap_or(u64::MAX).max(FLOOR_MIN)
}

/// Whether `r` is below the floor.
pub fn is_low(r: Reading) -> bool {
    r.free < floor(r.size)
}

/// Whether `r` ends a low state: at least the floor plus [`RECOVER_GAP`].
pub fn is_back(r: Reading) -> bool {
    r.free >= floor(r.size).saturating_add(RECOVER_GAP)
}

/// The fixed code of a failed reading: [`BAD_STATVFS`] when statvfs(3)
/// gave a fragment size of zero, [`STATVFS_FAILED`] for anything else.
pub fn unreadable_code(c: &str) -> &'static str {
    if c == BAD_STATVFS {
        BAD_STATVFS
    } else {
        STATVFS_FAILED
    }
}

/// statvfs(3) failed.
pub const STATVFS_FAILED: &str = "statvfs_failed";
/// statvfs(3) gave a fragment size of zero.
pub const BAD_STATVFS: &str = "bad_statvfs";

/// The free space of the file system holding `dir`, from statvfs(3), as
/// the snapshot free-space check reads it.
pub fn statvfs_reading(dir: &Path) -> Result<Reading, &'static str> {
    let st = rustix::fs::statvfs(dir).map_err(|_| STATVFS_FAILED)?;
    if st.f_frsize == 0 {
        return Err(BAD_STATVFS);
    }
    // An overflow means far more than any floor.
    Ok(Reading {
        free: st.f_bavail.saturating_mul(st.f_frsize),
        size: st.f_blocks.saturating_mul(st.f_frsize),
    })
}

/// What [`Watch::look`] found that is written to the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Crossing {
    /// The free space went below the floor. `notify`: whether a
    /// notification follows (at most one per [`NOTE_EVERY`]).
    Low {
        /// The reading.
        reading: Reading,
        /// Whether a notification follows.
        notify: bool,
    },
    /// The free space is at least the floor plus [`RECOVER_GAP`] again.
    Recovered(Reading),
    /// The first failed reading after one that worked (or at start), with
    /// its fixed code ([`unreadable_code`]). The state stays as it was.
    Unreadable(&'static str),
}

/// The free space of the audit log's file system as last read.
#[derive(Debug, Clone)]
pub struct Watch {
    dir: PathBuf,
    read: ReadSpace,
    every: Duration,
    read_at: Option<Instant>,
    /// The last reading while the state is low; `None` while it is not.
    low: Option<Reading>,
    /// Whether the last reading failed (its line was written).
    unreadable: bool,
    /// When the last notification was made.
    noted_at: Option<Instant>,
}

impl Watch {
    /// A watch of the file system holding `dir`, read with `read` at most
    /// once per `every`. Not low until a reading says so.
    pub fn new(dir: PathBuf, read: ReadSpace, every: Duration) -> Watch {
        Watch {
            dir,
            read,
            every,
            read_at: None,
            low: None,
            unreadable: false,
            noted_at: None,
        }
    }

    /// Read again when due (at `now`), and say what is to be written: a
    /// crossing of the floor, or the first failed reading. A failed
    /// reading keeps the state.
    pub fn look(&mut self, now: Instant) -> Option<Crossing> {
        if let Some(at) = self.read_at {
            if now.saturating_duration_since(at) < self.every {
                return None;
            }
        }
        self.read_at = Some(now);
        let r = match (self.read)(&self.dir) {
            Ok(r) => {
                self.unreadable = false;
                r
            }
            Err(_) if self.unreadable => return None,
            Err(c) => {
                self.unreadable = true;
                return Some(Crossing::Unreadable(unreadable_code(c)));
            }
        };
        match self.low {
            None if is_low(r) => {
                let notify = self
                    .noted_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= NOTE_EVERY);
                if notify {
                    self.noted_at = Some(now);
                }
                self.low = Some(r);
                Some(Crossing::Low { reading: r, notify })
            }
            None => None,
            Some(_) if is_back(r) => {
                self.low = None;
                Some(Crossing::Recovered(r))
            }
            Some(_) => {
                self.low = Some(r);
                None
            }
        }
    }

    /// The last reading while the state is low; `None` while it is not.
    pub fn low(&self) -> Option<Reading> {
        self.low
    }

    /// How long (seconds, rounded up) the idle executor may wait at `now`
    /// before it reads again: until [`LOW_WAIT_SECS`] while low, or
    /// [`IDLE_READ_SECS`] otherwise, have passed since the last reading.
    /// Zero before the first reading.
    pub fn wait_secs(&self, now: Instant) -> u64 {
        let every = if self.low.is_some() {
            LOW_WAIT_SECS
        } else {
            IDLE_READ_SECS
        };
        let Some(at) = self.read_at else {
            return 0;
        };
        let left = Duration::from_secs(every).saturating_sub(now.saturating_duration_since(at));
        left.as_secs() + u64::from(left.subsec_nanos() > 0)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    #[test]
    fn the_floor_of_a_small_file_system_is_the_minimum() {
        assert_eq!(floor(0), FLOOR_MIN);
        assert_eq!(floor(2 * GIB), 256 * MIB);
        // 2 percent of 12.5 GiB is exactly 256 MiB.
        assert_eq!(floor(12 * GIB + 512 * MIB), 256 * MIB);
        assert!(floor(0) > pezate_auditlog::MAX_FILE);
    }

    #[test]
    fn the_floor_of_a_large_file_system_is_two_percent() {
        assert_eq!(floor(100 * GIB), 2 * GIB);
        assert_eq!(floor(1024 * GIB), 1024 * GIB / 50);
        // No overflow at the top.
        assert_eq!(floor(u64::MAX), u64::MAX / 50);
    }

    #[test]
    fn low_is_below_the_floor_only() {
        let size = 10 * GIB;
        assert!(is_low(Reading {
            free: 256 * MIB - 1,
            size
        }));
        assert!(!is_low(Reading {
            free: 256 * MIB,
            size
        }));
        assert!(is_low(Reading {
            free: GIB,
            size: 100 * GIB
        }));
    }

    /// The free space each test gives, by its directory; 0 fails.
    static FREE: std::sync::Mutex<std::collections::BTreeMap<PathBuf, u64>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());

    fn fake(dir: &Path) -> Result<Reading, &'static str> {
        match FREE.lock().unwrap().get(dir).copied().unwrap_or(0) {
            0 => Err("statvfs_failed"),
            free => Ok(Reading {
                free,
                size: 10 * GIB,
            }),
        }
    }

    /// A watch of its own directory `tag`, read at most once a second,
    /// and the setter of the free space it reads.
    fn watch(tag: &str) -> (Watch, impl Fn(u64)) {
        let dir = PathBuf::from(format!("/x/{tag}"));
        let set = {
            let dir = dir.clone();
            move |free| {
                FREE.lock().unwrap().insert(dir.clone(), free);
            }
        };
        (Watch::new(dir, fake, Duration::from_secs(1)), set)
    }

    fn at(free: u64) -> Reading {
        Reading {
            free,
            size: 10 * GIB,
        }
    }

    fn low(free: u64, notify: bool) -> Option<Crossing> {
        Some(Crossing::Low {
            reading: at(free),
            notify,
        })
    }

    #[test]
    fn a_watch_tells_each_crossing_once_and_reads_at_most_once_per_interval() {
        let (mut w, set) = watch("cross");
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        set(GIB);
        assert_eq!(w.look(s(0)), None);
        set(100 * MIB);
        // Not read again within the interval.
        assert_eq!(w.look(s(0)), None);
        assert_eq!(w.low(), None);
        assert_eq!(w.look(s(1)), low(100 * MIB, true));
        assert_eq!(w.look(s(2)), None);
        assert_eq!(w.low(), Some(at(100 * MIB)));
        // A failed reading keeps the state; its first one is told.
        set(0);
        assert_eq!(w.look(s(3)), Some(Crossing::Unreadable(STATVFS_FAILED)));
        assert_eq!(w.low(), Some(at(100 * MIB)));
        set(GIB);
        assert_eq!(w.look(s(4)), Some(Crossing::Recovered(at(GIB))));
        assert_eq!(w.look(s(5)), None);
        assert_eq!(w.low(), None);
    }

    #[test]
    fn a_reading_close_to_the_floor_does_not_turn_the_state_on_and_off() {
        let (mut w, set) = watch("hover");
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        let fl = floor(10 * GIB);
        set(fl);
        assert_eq!(w.look(s(0)), None);
        set(fl - 1);
        assert_eq!(w.look(s(1)), low(fl - 1, true));
        // Back and forth around the floor: no more crossings.
        for (i, free) in [fl, fl - 1, fl + 1, fl - MIB, fl + MIB]
            .into_iter()
            .enumerate()
        {
            set(free);
            assert_eq!(w.look(s(2 + i as u64)), None, "{free}");
            assert_eq!(w.low(), Some(at(free)));
        }
    }

    #[test]
    fn the_state_ends_only_one_log_file_above_the_floor() {
        let (mut w, set) = watch("gap");
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        let fl = floor(10 * GIB);
        set(LOW);
        assert_eq!(w.look(s(0)), low(LOW, true));
        set(fl + RECOVER_GAP - 1);
        assert_eq!(w.look(s(1)), None);
        assert!(w.low().is_some());
        set(fl + RECOVER_GAP);
        assert_eq!(
            w.look(s(2)),
            Some(Crossing::Recovered(at(fl + RECOVER_GAP)))
        );
        assert_eq!(w.low(), None);
        assert!(is_back(at(fl + RECOVER_GAP)));
        assert!(!is_back(at(fl + RECOVER_GAP - 1)));
        assert_eq!(RECOVER_GAP, 64 * MIB);
    }

    const LOW: u64 = 100 * MIB;

    #[test]
    fn at_most_one_notification_per_hour() {
        let (mut w, set) = watch("note");
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        set(LOW);
        assert_eq!(w.look(s(0)), low(LOW, true));
        set(GIB);
        assert!(matches!(w.look(s(10)), Some(Crossing::Recovered(_))));
        // A second crossing within the hour: told, with no notification.
        set(LOW);
        assert_eq!(w.look(s(20)), low(LOW, false));
        set(GIB);
        assert!(matches!(w.look(s(30)), Some(Crossing::Recovered(_))));
        // An hour after the last notification: a new one.
        set(LOW);
        assert_eq!(w.look(s(NOTE_EVERY.as_secs())), low(LOW, true));
        set(GIB);
        assert!(matches!(
            w.look(s(NOTE_EVERY.as_secs() + 10)),
            Some(Crossing::Recovered(_))
        ));
        set(LOW);
        assert_eq!(w.look(s(NOTE_EVERY.as_secs() + 20)), low(LOW, false));
    }

    #[test]
    fn a_failed_reading_is_told_once_until_a_reading_works_again() {
        let (mut w, set) = watch("fail");
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        // At start.
        assert_eq!(w.look(s(0)), Some(Crossing::Unreadable(STATVFS_FAILED)));
        assert_eq!(w.look(s(1)), None);
        assert_eq!(w.look(s(2)), None);
        assert_eq!(w.low(), None);
        set(GIB);
        assert_eq!(w.look(s(3)), None);
        set(0);
        assert_eq!(w.look(s(4)), Some(Crossing::Unreadable(STATVFS_FAILED)));
        assert_eq!(w.look(s(5)), None);
        // Low, then failing: still low, told once.
        set(LOW);
        assert_eq!(w.look(s(6)), low(LOW, true));
        set(0);
        assert_eq!(w.look(s(7)), Some(Crossing::Unreadable(STATVFS_FAILED)));
        assert_eq!(w.look(s(8)), None);
        assert_eq!(w.low(), Some(at(LOW)));
        // The codes are fixed.
        assert_eq!(unreadable_code("bad_statvfs"), BAD_STATVFS);
        assert_eq!(unreadable_code("anything"), STATVFS_FAILED);
    }

    #[test]
    fn the_idle_executor_reads_every_minute_while_not_low() {
        let (mut w, set) = watch("idle");
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        assert_eq!(w.wait_secs(t0), 0);
        set(GIB);
        assert_eq!(w.look(t0), None);
        assert_eq!(w.wait_secs(t0), IDLE_READ_SECS);
        assert_eq!(w.wait_secs(ms(1_500)), IDLE_READ_SECS - 1);
        assert_eq!(w.wait_secs(ms(59_999)), 1);
        assert_eq!(w.wait_secs(ms(60_000)), 0);
        // Due: the next look reads, and finds the low state.
        set(LOW);
        assert_eq!(w.look(ms(60_000)), low(LOW, true));
        assert_eq!(w.wait_secs(ms(60_000)), LOW_WAIT_SECS);
        assert_eq!(w.wait_secs(ms(75_000)), 0);
        assert_eq!(IDLE_READ_SECS, 60);
    }

    #[test]
    fn the_real_reading_of_a_directory_is_plausible() {
        let r = statvfs_reading(&std::env::temp_dir()).unwrap();
        assert!(r.size > 0);
        assert!(r.free <= r.size);
        assert_eq!(
            statvfs_reading(Path::new("/nonexistent-pezate-dir")).unwrap_err(),
            "statvfs_failed"
        );
    }
}
