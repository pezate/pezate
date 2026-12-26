// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Ended procedures leave the saved state.
//!
//! A procedure that has ended (`done`, `rejected`, `expired`, `invalid`,
//! `rolled_back`, `superseded`: [`ended`]) is kept in the saved state for
//! [`KEEP_ENDED_SECS`] after it was first saved ended, and at most
//! [`MAX_ENDED_KEPT`] of them are kept, the oldest removed first. Every
//! other state (`pending`, `awaiting_second`, `approved`, `running`,
//! `verifying`, `rolling_back`, `awaiting_reboot`, `needs_attention`) is
//! never removed. The audit log keeps everything: the daemon logs each
//! procedure that leaves the state (`plan_removed`), as it logs every
//! other change between two saves.
//!
//! Some ended procedures are kept whatever their age, because something
//! still reads them:
//!
//! - a `done` procedure a person may still roll back: no newer procedure
//!   was applied ([`Executor::newer_plan_applied`]);
//! - for each warning that a `rolled_back` procedure gives in `status`
//!   (the units not running or still starting after the rollback, and the
//!   approvers' keys that the rollback may have brought back), the newest
//!   procedure that gives it, so `status` warns exactly as before.
//!
//! The check that no newer procedure was applied before a manual rollback
//! must not change when a newer one is removed: the highest apply number
//! among the removed procedures that check counts is kept on its own
//! ([`Applied`]), and the check reads it.
//!
//! The count limits keep their own times (`applies_started`,
//! `rollbacks_started`, the manual rollbacks, the automatic rollbacks in a
//! row) and never read the procedures, so removing one does not change
//! them.
//!
//! A removed procedure's id may be submitted again. Nothing is approved
//! with an old signature: an approval is over the record the last `show`
//! issued for the procedure stored now, with a new approval id, and the
//! approval ids used keep their own list until void. A procedure with the
//! same bytes as a removed one starts over as `pending` and needs a new
//! approval by a person.
//!
//! The procedures also have a room in the saved state
//! ([`crate::MAX_STATE_FOR_PLANS`]), measured when a procedure to approve
//! is accepted ([`Executor::prune_to_room`]). While the procedures with
//! the new one exceed it, the ended ones that may leave by the rules
//! above leave too, the oldest first, until they fit; the ones something
//! still reads and those that have not ended never do. When they still
//! do not fit, the new procedure is refused
//! ([`crate::PLANS_STATE_TOO_LARGE`]) and nothing leaves.
//!
//! The removal runs only where the list of procedures grows (a procedure
//! accepted) and at a start, right before the state is saved, never while
//! a procedure is being worked on. The time a procedure ended is noted at
//! every save.
//!
//! Only a procedure saved ended in the state saved last (or read at the
//! start), in the same state, may leave, by any of the rules above: one
//! that ends in a save (for example at a start, when the restore ends it)
//! stays in that save, so the daemon logs its change, and may leave at a
//! later one. The scripts stored for a removed procedure
//! ([`crate::Host::store_scripts`]) are removed once a state without it
//! is saved ([`crate::Host::remove_scripts`]); a failure there leaves the
//! file behind and never fails the save. The expired and rejected
//! hand-offs that leave when a new one is stored lose theirs the same
//! way.

use std::collections::{BTreeMap, BTreeSet};

use pezate_ipc::State;

use crate::{
    clock_secs, escaped_len, may_have_run, no, Entry, Executor, Host, Refused, DAY_SECS,
    PLANS_STATE_TOO_LARGE,
};

/// How long an ended procedure is kept after it was first saved ended:
/// 7 days.
pub const KEEP_ENDED_SECS: i64 = 7 * DAY_SECS;

/// Most ended procedures kept, besides those something still reads.
pub const MAX_ENDED_KEPT: usize = 64;

/// Whether a procedure in state `s` has ended: nothing will run, roll back
/// or wait for anyone in it, except the manual rollback of a `done` one,
/// which [`Executor::prune_ended`] keeps while it may happen.
pub(crate) fn ended(s: State) -> bool {
    matches!(
        s,
        State::Done
            | State::Rejected
            | State::Expired
            | State::Invalid
            | State::RolledBack
            | State::Superseded
    )
}

/// The ended procedures among `plans`, by id, with their state.
pub(crate) fn ended_ids(plans: &[Entry]) -> BTreeMap<String, State> {
    plans
        .iter()
        .filter(|e| ended(e.state))
        .map(|e| (e.proc.plan_id.clone(), e.state))
        .collect()
}

/// What a removed procedure leaves for the order check of a manual
/// rollback: its apply number when it counts as a newer apply, `0` when
/// it may have run without a number (it counts only against a procedure
/// without one), `None` when it never counts (it never ran, or it ran and
/// was rolled back, which leaves the machine at its snapshot).
pub(crate) type Applied = Option<u64>;

fn counted(e: &Entry) -> Applied {
    match e.applied_seq {
        Some(_) if e.state == State::RolledBack => None,
        Some(q) => Some(q),
        None if may_have_run(e.state) => Some(0),
        None => None,
    }
}

impl<H: Host> Executor<H> {
    /// Note when each procedure ended, from the executor's clock: the
    /// first save in an ended state sets it, leaving one clears it. Not
    /// set while the clock cannot be read.
    pub(crate) fn note_ended(&mut self) {
        let now = self.now();
        let readable = clock_secs(&now).is_some();
        for e in &mut self.plans {
            if !ended(e.state) {
                e.ended_at = None;
            } else if e.ended_at.is_none() && readable {
                e.ended_at = Some(now.clone());
            }
        }
    }

    /// After a save: note which procedures it holds ended (the only
    /// ones that may leave at the next pruning), then remove the stored
    /// scripts of the procedures and hand-offs removed before it, unless
    /// a procedure or a hand-off in the state saved has the same id. A failure to
    /// remove them is ignored: the save stands.
    pub(crate) fn note_saved(&mut self) {
        self.saved_ended = ended_ids(&self.plans);
        for id in std::mem::take(&mut self.pruned_ids) {
            let held = self.plans.iter().any(|e| e.proc.plan_id == id)
                || self.hand_offs.iter().any(|h| h.plan_id == id);
            if !held {
                let _ = self.host.remove_scripts(&id);
            }
        }
    }

    /// Remove the ended procedures past [`KEEP_ENDED_SECS`], then the
    /// oldest past [`MAX_ENDED_KEPT`], except those something still reads
    /// (see the module documentation). Saved by the caller.
    pub(crate) fn prune_ended(&mut self) {
        self.note_ended();
        let now = clock_secs(&self.now());
        let candidates = self.candidates();
        let old = |t: Option<i64>| match (t, now) {
            // An end later than now (the clock was set back) is not old.
            (Some(t), Some(n)) => n - t >= KEEP_ENDED_SECS,
            _ => false,
        };
        let young: Vec<usize> = candidates
            .iter()
            .filter(|(t, _)| !old(*t))
            .map(|&(_, i)| i)
            .collect();
        let mut removed: BTreeSet<usize> = candidates
            .iter()
            .filter(|(t, _)| old(*t))
            .map(|&(_, i)| i)
            .collect();
        let extra = young.len().saturating_sub(MAX_ENDED_KEPT);
        removed.extend(young.iter().take(extra));
        self.remove(&removed);
    }

    /// Fit the procedures in `room` bytes, measured as the saved state is
    /// for [`crate::MAX_STATE_FOR_HAND_OFF`] (the length of their JSON as
    /// escaped in the daemon's state file): while they exceed it, the
    /// oldest ended procedure that may leave ([`Executor::prune_ended`]'s
    /// candidates) leaves. Refused with [`PLANS_STATE_TOO_LARGE`], and
    /// nothing removed, when even without all of them they do not fit.
    /// Saved by the caller.
    pub(crate) fn prune_to_room(&mut self, room: usize) -> Result<(), Refused> {
        let sizes = self
            .plans
            .iter()
            .map(|e| {
                serde_json::to_vec(e)
                    .ok()
                    .and_then(|b| escaped_len(&b))
                    .ok_or_else(|| no("serialize"))
            })
            .collect::<Result<Vec<usize>, Refused>>()?;
        // `[`, the entries joined by `,`, `]`; none of these is escaped.
        let total = |sum: usize, n: usize| sum + n.saturating_sub(1) + 2;
        let mut sum: usize = sizes.iter().sum();
        let mut n = sizes.len();
        let mut removed = BTreeSet::new();
        for (_, i) in self.candidates() {
            if total(sum, n) <= room {
                break;
            }
            sum -= sizes[i];
            n -= 1;
            removed.insert(i);
        }
        if total(sum, n) > room {
            return Err(no(PLANS_STATE_TOO_LARGE));
        }
        self.remove(&removed);
        // The same measure over the whole list, as it is saved.
        let fits = serde_json::to_vec(&self.plans)
            .ok()
            .and_then(|b| escaped_len(&b))
            .is_some_and(|len| len <= room);
        if fits {
            Ok(())
        } else {
            Err(no(PLANS_STATE_TOO_LARGE))
        }
    }

    /// The ended procedures that may leave, oldest first, with the time
    /// they ended. One whose end could not be timed (the clock could not
    /// be read then) sorts first and never ages.
    fn candidates(&self) -> Vec<(Option<i64>, usize)> {
        let kept = self.still_read();
        let mut candidates: Vec<(Option<i64>, usize)> = self
            .plans
            .iter()
            .enumerate()
            // Never one that ended after the last save: the daemon logs
            // its change with that save, before it may leave.
            .filter(|(i, e)| {
                ended(e.state)
                    && self.saved_ended.get(&e.proc.plan_id) == Some(&e.state)
                    && !kept.contains(i)
            })
            .map(|(i, e)| (e.ended_at.as_deref().and_then(pezate_ipc::utc::parse), i))
            .collect();
        candidates.sort_by_key(|&(t, i)| (t.unwrap_or(i64::MIN), i));
        candidates
    }

    /// Remove the procedures at `removed`, keeping what the order check
    /// of a manual rollback reads ([`Applied`]).
    fn remove(&mut self, removed: &BTreeSet<usize>) {
        if removed.is_empty() {
            return;
        }
        for &i in removed {
            let Some(e) = self.plans.get(i) else {
                continue;
            };
            if let Some(q) = counted(e) {
                self.pruned_applied = Some(self.pruned_applied.map_or(q, |p| p.max(q)));
            }
            self.pruned_ids.push(e.proc.plan_id.clone());
        }
        let mut i = 0;
        self.plans.retain(|_| {
            let keep = !removed.contains(&i);
            i += 1;
            keep
        });
    }

    /// The indices of the ended procedures something still reads.
    fn still_read(&self) -> BTreeSet<usize> {
        let mut kept = BTreeSet::new();
        for (i, e) in self.plans.iter().enumerate() {
            if e.state == State::Done && !self.newer_plan_applied(&e.proc.plan_id) {
                kept.insert(i);
            }
        }
        // The newest of each warning `status` gives for a rolled-back
        // procedure ([`Executor::warnings`]).
        let mut down = false;
        let mut starting = false;
        let mut keys: BTreeSet<&str> = BTreeSet::new();
        for (i, e) in self.plans.iter().enumerate().rev() {
            if e.state != State::RolledBack {
                continue;
            }
            if !down && !e.units_not_running.is_empty() {
                down = true;
                kept.insert(i);
            }
            if !starting && !e.units_starting.is_empty() {
                starting = true;
                kept.insert(i);
            }
            if e.signers_changed {
                if let Some(h) = e.signers_at_snapshot.as_deref() {
                    if keys.insert(h) {
                        kept.insert(i);
                    }
                }
            }
        }
        kept
    }
}
