// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The thinning of refusal lines: at most one line per key in a window,
//! the refusals in between counted and added to the next line as
//! `suppressed`.
//!
//! This is the design of the `check` refusal counters
//! ([`crate::check_now::Gate`]), which uses it with the key (uid, code,
//! timer) and its window [`crate::check_now::INTERVAL`]. The connection
//! limits ([`crate::conn`]) and the other `request_refused` lines use it
//! too, each with its own key and window.
//!
//! A refusal asks [`Notes::due`]: `Some` when its line is due, with the
//! counts it adds ([`Due`]), `None` when it is only counted. The caller
//! then says whether the line was written ([`Notes::written`]: its window
//! starts, its counts are cleared) or not ([`Notes::lost`]: it is counted
//! with the others, and the next refusal is due). The counters live in
//! memory only, are measured on a monotonic clock given by the caller,
//! and are bounded (`max`). When the table is full, only counters with
//! nothing left to tell (their window over and no count) make room. A
//! refusal that still finds no counter shares one overflow window with
//! every other such refusal, whatever its key: at most one of them is
//! written per window, and the others, like one that could not be
//! written, are counted for their group (a small fixed set, such as the
//! code): the next line written in that group, for any key, adds them as
//! [`Due::untracked`] (`suppressed_untracked`). So that a group whose
//! refusal is never repeated is still told, every line written, of any
//! group, also carries the counts held for the other groups
//! ([`Notes::carried`], `suppressed_untracked_by_code`): at most
//! [`MAX_CARRIED`] of them, in the order of the groups, the rest held for
//! the next line. A held count is so told by the next line written in the
//! table, whatever its key, not only by the next line of its own group.
//!
//! So the lines are bounded whatever the keys: at most `max + 1` lines
//! per window (one per counter kept, and one for all the keys without a
//! counter). A key with many values (a plan hash, a uid) can fill the
//! table, but a full table no longer means a line for every refusal: it
//! only folds more refusals into the group counts. The overflow window is
//! one for the whole table, not one per group, so that the bound does not
//! depend on how many groups there are; a group whose refusal waits for
//! it is still told, in its own next line.
//!
//! What the counts can and cannot tell:
//!
//! - Folded: only the refusals counted for a group (not written, or
//!   inside the overflow window, with no counter for their key while the
//!   table was full). Their key (for
//!   `request_refused`: the uid, op and plan hash) is not kept; the line
//!   that carries them is another key's of the same group. A key's own
//!   `suppressed` counts that key alone.
//! - Held: a key's count is told only by its next line, written when
//!   that key is refused again after its window. Until then it stays in
//!   memory and is never evicted (only counters with no count make
//!   room); if the key is never refused again, it is never written. A
//!   group's count is held only until the next line written in the
//!   table (more than [`MAX_CARRIED`] other groups held: the lines after
//!   it), so it waits for another refusal, of any key, not for its own.
//! - Lost: the counters live in memory only, so a stop or a crash of
//!   the executor drops every count not yet written. With [`Notes::once`]
//!   (a line whose write is not checked, the journal on stderr) a line
//!   that did not reach its reader is taken as written, and the count it
//!   carried goes with it.
//! - Each count saturates at `u64::MAX`.
//!
//! Otherwise every refusal is either in a line written or in a count
//! still held.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Most groups other than its own whose held untracked counts one line
/// carries ([`Notes::carried`]); the others stay held for the next line.
/// It bounds the line whatever the groups are (for `request_refused`, the
/// codes, a fixed set of words).
pub const MAX_CARRIED: usize = 32;

/// The refusals of one key not written in its window.
#[derive(Debug, Clone, Copy)]
struct Noted {
    /// When the last line was written; `None` when none was (the next
    /// refusal is written).
    since: Option<Instant>,
    suppressed: u64,
}

/// A refusal line that is due: the counts it adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Due {
    /// The refusals of this key not written since its last line
    /// (`suppressed`).
    pub suppressed: u64,
    /// The refusals of this key's group that had no counter, the table
    /// being full (`suppressed_untracked`).
    pub untracked: u64,
}

/// The counters of refusals for one kind of line, keyed by `K`, with
/// untracked counts per group `G`.
#[derive(Debug, Clone)]
pub struct Notes<K, G> {
    window: Duration,
    max: usize,
    group: fn(&K) -> G,
    noted: BTreeMap<K, Noted>,
    untracked: BTreeMap<G, u64>,
    /// When the last line of a key with no counter (the table full) was
    /// written: one window shared by all such keys.
    overflow: Option<Instant>,
}

impl<K: Ord + Copy, G: Ord + Copy> Notes<K, G> {
    /// At most one line per key in `window`, at most `max` keys kept;
    /// `group` names the group of a key for its untracked count.
    pub fn new(window: Duration, max: usize, group: fn(&K) -> G) -> Notes<K, G> {
        Notes {
            window,
            max,
            group,
            noted: BTreeMap::new(),
            untracked: BTreeMap::new(),
            overflow: None,
        }
    }

    fn within(window: Duration, since: Option<Instant>, now: Instant) -> bool {
        since.is_some_and(|t| now.saturating_duration_since(t) < window)
    }

    /// A refusal of `key` at `now`: `Some` when its line is due, with the
    /// counts it adds; `None` when it is only counted (for its key, or,
    /// with no counter and the table full, for its group while the
    /// overflow window is open). Nothing else is settled until
    /// [`Notes::written`] or [`Notes::lost`].
    pub fn due(&mut self, key: K, now: Instant) -> Option<Due> {
        let window = self.window;
        let group = (self.group)(&key);
        let untracked = self.untracked.get(&group).copied().unwrap_or(0);
        if let Some(n) = self.noted.get_mut(&key) {
            if Self::within(window, n.since, now) {
                n.suppressed = n.suppressed.saturating_add(1);
                return None;
            }
            return Some(Due {
                suppressed: n.suppressed,
                untracked,
            });
        }
        if !self.room(now) && Self::within(window, self.overflow, now) {
            let n = self.untracked.entry(group).or_insert(0);
            *n = n.saturating_add(1);
            return None;
        }
        Some(Due {
            suppressed: 0,
            untracked,
        })
    }

    /// Whether a new key can get a counter at `now`: when the table is
    /// full, the counters with nothing left to tell are dropped first.
    fn room(&mut self, now: Instant) -> bool {
        if self.noted.len() >= self.max {
            let window = self.window;
            self.noted
                .retain(|_, n| n.suppressed > 0 || Self::within(window, n.since, now));
        }
        self.noted.len() < self.max
    }

    /// The untracked counts held for groups other than `key`'s: the line
    /// due for `key` carries them (`suppressed_untracked_by_code`), so
    /// that a group that is never refused again is still told. At most
    /// [`MAX_CARRIED`], in the order of the groups; the others stay held
    /// for the next line. Asked between [`Notes::due`] and
    /// [`Notes::written`] or [`Notes::lost`] with nothing in between:
    /// [`Notes::written`] clears these same counts, [`Notes::lost`] keeps
    /// them.
    pub fn carried(&self, key: &K) -> Vec<(G, u64)> {
        let own = (self.group)(key);
        self.untracked
            .iter()
            .filter(|&(g, &n)| *g != own && n > 0)
            .take(MAX_CARRIED)
            .map(|(g, n)| (*g, *n))
            .collect()
    }

    /// The due line was written at `now`: its window starts, its counts
    /// are cleared (also the group's untracked count and those of the
    /// other groups it carried, [`Notes::carried`]).
    pub fn written(&mut self, key: K, now: Instant) {
        for (g, _) in self.carried(&key) {
            self.untracked.remove(&g);
        }
        self.untracked.remove(&(self.group)(&key));
        // A refusal written with no counter (the table full) opens the
        // overflow window for every key without one.
        let kept = self.put(
            key,
            now,
            Noted {
                since: Some(now),
                suppressed: 0,
            },
        );
        if !kept {
            self.overflow = Some(now);
        }
    }

    /// The due line could not be written: it is counted with the others
    /// not written, and the next refusal is due. With no room for its
    /// counter, it is counted for its group ([`Due::untracked`]).
    pub fn lost(&mut self, key: K, now: Instant) {
        let suppressed = self
            .noted
            .get(&key)
            .map_or(0, |n| n.suppressed)
            .saturating_add(1);
        let kept = self.put(
            key,
            now,
            Noted {
                since: None,
                suppressed,
            },
        );
        if !kept {
            let n = self.untracked.entry((self.group)(&key)).or_insert(0);
            *n = n.saturating_add(1);
        }
    }

    /// [`Notes::due`] and [`Notes::carried`], and the line taken as
    /// written when due: for a line whose write is not checked (the
    /// journal on stderr).
    pub fn once(&mut self, key: K, now: Instant) -> Option<(Due, Vec<(G, u64)>)> {
        let d = self.due(key, now)?;
        let c = self.carried(&key);
        self.written(key, now);
        Some((d, c))
    }

    /// Keep `n` under `key`; whether it was kept. When the table is full,
    /// only counters with nothing left to tell (their window over, no
    /// count) make room: a count is never dropped.
    fn put(&mut self, key: K, now: Instant, n: Noted) -> bool {
        if self.noted.contains_key(&key) || self.room(now) {
            self.noted.insert(key, n);
            true
        } else {
            false
        }
    }

    /// Whether `key`'s window is open at `now`.
    #[cfg(test)]
    pub fn open(&self, key: K, now: Instant) -> bool {
        self.noted
            .get(&key)
            .is_some_and(|n| Self::within(self.window, n.since, now))
    }

    /// Move every time kept back by `d`, as if that much had passed.
    #[cfg(test)]
    pub fn backdate(&mut self, d: Duration) {
        let back = |t: Instant| t.checked_sub(d).unwrap_or(t);
        for n in self.noted.values_mut() {
            n.since = n.since.map(back);
        }
        self.overflow = self.overflow.map(back);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const W: Duration = Duration::from_secs(60);

    fn whole(k: &u32) -> u32 {
        *k
    }

    fn one(_: &u32) {}

    fn fresh(suppressed: u64) -> Option<Due> {
        Some(Due {
            suppressed,
            untracked: 0,
        })
    }

    #[test]
    fn one_line_per_key_in_the_window_then_the_count() {
        let mut n: Notes<(u32, &'static str), &'static str> = Notes::new(W, 8, |k| k.1);
        let t0 = Instant::now();
        assert_eq!(n.once((5, "a"), t0).map(|l| l.0), fresh(0));
        for _ in 0..4 {
            assert_eq!(n.once((5, "a"), t0).map(|l| l.0), None);
        }
        // Another key has its own counter.
        assert_eq!(n.once((6, "a"), t0).map(|l| l.0), fresh(0));
        assert_eq!(n.once((5, "b"), t0).map(|l| l.0), fresh(0));
        assert!(n.open((5, "a"), t0 + W - Duration::from_millis(1)));
        assert_eq!(
            n.once((5, "a"), t0 + W - Duration::from_millis(1))
                .map(|l| l.0),
            None
        );
        assert_eq!(n.once((5, "a"), t0 + W).map(|l| l.0), fresh(5));
        assert_eq!(n.once((5, "a"), t0 + W).map(|l| l.0), None);
    }

    #[test]
    fn a_lost_line_is_counted_and_the_next_is_due() {
        let mut n: Notes<u32, u32> = Notes::new(W, 8, whole);
        let t0 = Instant::now();
        assert_eq!(n.due(1, t0), fresh(0));
        n.lost(1, t0);
        assert_eq!(n.due(1, t0), fresh(1));
        n.written(1, t0);
        assert_eq!(n.due(1, t0), None);
    }

    #[test]
    fn the_counters_are_bounded_and_no_count_is_lost() {
        let mut n: Notes<u32, ()> = Notes::new(W, 3, one);
        let t0 = Instant::now();
        for k in 0..3 {
            assert_eq!(n.once(k, t0).map(|l| l.0), fresh(0));
        }
        // Full, every window open: a new key is not kept. One line is
        // written for it, then the shared overflow window is open, and
        // the refusals of every key without a counter are counted for
        // their group.
        assert_eq!(n.once(9, t0).map(|l| l.0), fresh(0));
        assert_eq!(n.once(9, t0).map(|l| l.0), None);
        assert_eq!(n.once(8, t0).map(|l| l.0), None);
        assert_eq!(n.once(0, t0).map(|l| l.0), None);
        // Past the windows, a counter with a count (key 0) still stays;
        // the others make room, and the next line of the group carries
        // the refusals counted while the table was full.
        let later = t0 + W;
        assert_eq!(
            n.once(7, later).map(|l| l.0),
            Some(Due {
                suppressed: 0,
                untracked: 2
            })
        );
        assert_eq!(n.once(0, later).map(|l| l.0), fresh(1));
    }

    #[test]
    fn a_lost_line_with_no_counter_is_counted_for_its_group() {
        let mut n: Notes<u32, ()> = Notes::new(W, 3, one);
        let t0 = Instant::now();
        // Every counter holds a count: none can make room.
        for k in 0..3 {
            assert_eq!(n.due(k, t0), fresh(0));
            n.lost(k, t0);
        }
        // Lost with no counter: counted for its group, and the next
        // refusal without a counter is due again (no window opened).
        assert_eq!(n.due(9, t0), fresh(0));
        n.lost(9, t0);
        assert_eq!(
            n.due(8, t0),
            Some(Due {
                suppressed: 0,
                untracked: 1
            })
        );
        // Written: it carried the count, and opens the overflow window.
        n.written(8, t0);
        assert_eq!(n.due(7, t0), None);
        // A key with a counter carries the group's count in its next line.
        assert_eq!(
            n.due(0, t0),
            Some(Due {
                suppressed: 1,
                untracked: 1
            })
        );
    }

    /// However many keys there are, a full table writes at most one line
    /// per counter and one for all the keys without a counter in each
    /// window: `max + 1`. Every refusal is in a line or a count.
    #[test]
    fn a_full_table_writes_at_most_max_plus_one_lines_per_window() {
        let max = 4usize;
        let mut n: Notes<u32, &'static str> =
            Notes::new(W, max, |k| if k % 2 == 0 { "even" } else { "odd" });
        let t0 = Instant::now();
        let mut lines = 0u64;
        let mut told = 0u64;
        // Ten thousand refusals, each of another key (another plan hash),
        // within one window.
        for k in 0..10_000u32 {
            if let Some((d, c)) = n.once(k, t0) {
                lines += 1;
                told += 1 + d.suppressed + d.untracked + c.iter().map(|x| x.1).sum::<u64>();
            }
        }
        assert_eq!(lines, u64::try_from(max).unwrap() + 1);
        // The next window: again at most max + 1 lines, and the first one
        // carries the counts of the window before, of every group.
        let t1 = t0 + W;
        let mut lines = 0u64;
        for k in 10_000..20_000u32 {
            if let Some((d, c)) = n.once(k, t1) {
                lines += 1;
                told += 1 + d.suppressed + d.untracked + c.iter().map(|x| x.1).sum::<u64>();
            }
        }
        assert!(lines <= u64::try_from(max).unwrap() + 1, "{lines}");
        // Whatever was not told yet is still held for its group.
        let held: u64 = n.untracked.values().sum();
        assert_eq!(told + held, 20_000);
    }

    /// A flood of group A with one refusal of group B inside, the table
    /// full, B never refused again: B's count is on the next line written,
    /// though it is A's, and nothing stays held.
    #[test]
    fn a_group_never_refused_again_is_told_by_the_next_line_of_another() {
        let mut n: Notes<(u32, &'static str), &'static str> = Notes::new(W, 2, |k| k.1);
        let t0 = Instant::now();
        assert!(n.once((1, "a"), t0).is_some());
        assert!(n.once((2, "a"), t0).is_some());
        // Full: one line for the keys without a counter, then the overflow
        // window is open.
        assert_eq!(n.once((100, "a"), t0), Some((fresh(0).unwrap(), vec![])));
        for uid in 101..600 {
            assert_eq!(n.once((uid, "a"), t0), None);
            if uid == 300 {
                assert_eq!(n.once((7, "b"), t0), None);
            }
        }
        // The next window: A's next line carries A's count and B's.
        assert_eq!(
            n.once((1000, "a"), t0 + W),
            Some((
                Due {
                    suppressed: 0,
                    untracked: 499
                },
                vec![("b", 1)]
            ))
        );
        assert!(n.untracked.is_empty());
        // Told once: the next line carries nothing.
        assert_eq!(
            n.once((1001, "a"), t0 + W),
            Some((fresh(0).unwrap(), vec![]))
        );
    }

    #[test]
    fn a_lost_line_keeps_what_it_would_have_carried() {
        let mut n: Notes<u32, u32> = Notes::new(W, 1, |k| k % 10);
        let t0 = Instant::now();
        assert!(n.once(0, t0).is_some());
        assert!(n.once(1, t0).is_some());
        assert_eq!(n.once(2, t0), None);
        let t1 = t0 + W;
        assert_eq!(n.due(13, t1), fresh(0));
        assert_eq!(n.carried(&13), vec![(2, 1)]);
        n.lost(13, t1);
        // Still held (the lost line is counted under its own key).
        assert_eq!(
            n.due(4, t1),
            Some(Due {
                suppressed: 0,
                untracked: 0
            })
        );
        assert_eq!(n.carried(&4), vec![(2, 1)]);
        n.written(4, t1);
        assert!(n.untracked.is_empty());
    }

    /// However many groups hold a count, a line carries at most
    /// [`MAX_CARRIED`] of them; the others are carried by the next lines,
    /// none dropped.
    #[test]
    fn a_line_carries_at_most_max_carried_groups() {
        let groups = u32::try_from(MAX_CARRIED).unwrap() * 2 + 5;
        let mut n: Notes<u32, u32> = Notes::new(W, 1, whole);
        let t0 = Instant::now();
        assert!(n.once(u32::MAX, t0).is_some());
        // The table full: the first refusal without a counter is written
        // and opens the overflow window; each one after it is held for its
        // own group.
        assert!(n.once(0, t0).is_some());
        for g in 1..=groups {
            assert_eq!(n.once(g, t0), None);
        }
        let mut told = 0u64;
        let mut lines = 0;
        let mut t = t0 + W;
        while !n.untracked.is_empty() {
            let (d, c) = n.once(u32::MAX - 1 - lines, t).unwrap();
            assert!(c.len() <= MAX_CARRIED, "{}", c.len());
            told += d.untracked + c.iter().map(|x| x.1).sum::<u64>();
            lines += 1;
            t += W;
        }
        assert_eq!(told, u64::from(groups));
        assert_eq!(lines, 3);
    }

    #[test]
    fn backdate_moves_the_windows() {
        let mut n: Notes<u32, u32> = Notes::new(W, 3, whole);
        let t0 = Instant::now();
        assert_eq!(n.once(1, t0).map(|l| l.0), fresh(0));
        assert_eq!(n.once(1, t0).map(|l| l.0), None);
        n.backdate(W);
        assert_eq!(n.once(1, t0).map(|l| l.0), fresh(1));
    }
}
