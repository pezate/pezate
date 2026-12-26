// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Result codes, their exit status and their group.
//!
//! Every code has its own exit status, so the executor (and a person
//! reading `systemctl status`) can tell them apart without reading any
//! output. Only [`DONE`] and [`ALREADY_DONE`] exit 0. The numbers are
//! fixed by the tests: never reuse or move one.
//!
//! The groups say what the executor does with a code:
//! see [`Group`].

/// Every hold step ran (or had nothing to do) and the plan is recorded as
/// done.
pub const DONE: &str = "done";
/// The plan was done by an earlier run: nothing was done.
pub const ALREADY_DONE: &str = "already_done";

/// Written just before the first `apt-mark` call; if it is still there,
/// the helper stopped part way.
pub const HOLD_STARTED: &str = "hold_started";
/// An earlier run of the same plan may have changed something
/// (its result says so): nothing is done again.
pub const OUTCOME_UNKNOWN: &str = "outcome_unknown";
/// The copy of the approval is there because an earlier run of the same
/// plan reached the calls and then failed before anything was changed
/// (`apt_mark_failed`): the approval was spent by that run. A person
/// makes a new plan; the copy stays, so one approval runs once.
pub const APPROVAL_SPENT_AFTER_FAILURE: &str = "approval_spent_after_failure";
/// Another program (apt, dpkg, an unattended upgrade) holds one of
/// dpkg's locks just before the copy of the approval would be left: the
/// run stops before any change and before the approval is spent, so the
/// same plan can run again once that program has finished.
pub const DPKG_BUSY: &str = "dpkg_busy";
/// The record would no longer fit its limits after this plan (more than
/// [`crate::ledger::MAX_HELD`] names): refused before any call, so the
/// record can always be written after a change. A person releases holds
/// first.
pub const LEDGER_FULL: &str = "ledger_full";

/// What the executor does with a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// Done: go on to the next step.
    Success,
    /// Refused before anything was changed, for a reason of the machine
    /// (busy, a missing file, dpkg busy, apt-mark failed at the first
    /// name). The
    /// step fails on the usual path; nothing is retried automatically.
    BeforeChange,
    /// Refused before anything was changed, for a reason a person decides
    /// on (a hold pezate did not make, an unknown package, an approval
    /// that ran out or was spent by a failed run, a full record). Not a
    /// sign of compromise.
    PersonRefusal,
    /// Refused before anything was changed, for something the executor
    /// should have refused itself: the executor or the input directory
    /// may have been tampered with. The audit log marks it.
    CheckBypassed,
    /// Refused before anything was changed: one of the helper's own
    /// stores cannot be trusted. A person looks; the helper repairs
    /// nothing.
    StoreUnhealthy,
    /// Something may have changed: `needs_attention`. A person compares
    /// `apt-mark showhold` with the record.
    MayHaveChanged,
}

/// Every code with its exit status and group.
pub const CODES: &[(&str, u8, Group)] = &[
    (DONE, 0, Group::Success),
    (ALREADY_DONE, 0, Group::Success),
    // Before any change, retryable by a new start.
    ("not_root", 10, Group::BeforeChange),
    ("clock_invalid", 11, Group::BeforeChange),
    ("accounts_invalid", 12, Group::BeforeChange),
    ("result_dir_invalid", 13, Group::BeforeChange),
    ("busy", 14, Group::BeforeChange),
    ("config_invalid", 15, Group::BeforeChange),
    ("host_id_missing", 16, Group::BeforeChange),
    ("input_unreadable", 17, Group::BeforeChange),
    // 18 was `signers_unreadable` before it moved to the store group
    // (65); it is not reused.
    ("status_unreadable", 19, Group::BeforeChange),
    ("snapshot_missing", 20, Group::BeforeChange),
    ("apt_mark_failed", 21, Group::BeforeChange),
    (DPKG_BUSY, 22, Group::BeforeChange),
    // Before any change, for a person.
    ("hold_not_ours", 30, Group::PersonRefusal),
    ("package_unknown", 31, Group::PersonRefusal),
    ("approval_expired", 32, Group::PersonRefusal),
    (APPROVAL_SPENT_AFTER_FAILURE, 33, Group::PersonRefusal),
    (LEDGER_FULL, 34, Group::PersonRefusal),
    // Before any change: the executor's checks were passed by.
    ("bad_plan_id", 40, Group::CheckBypassed),
    ("signature_invalid", 41, Group::CheckBypassed),
    ("record_invalid", 42, Group::CheckBypassed),
    ("plan_not_canonical", 43, Group::CheckBypassed),
    ("plan_invalid", 44, Group::CheckBypassed),
    ("plan_hash_mismatch", 45, Group::CheckBypassed),
    ("wrong_plan", 46, Group::CheckBypassed),
    ("wrong_host", 47, Group::CheckBypassed),
    ("approval_rolled_back", 48, Group::CheckBypassed),
    ("approval_used", 49, Group::CheckBypassed),
    ("no_hold_steps", 50, Group::CheckBypassed),
    ("too_many_hold_steps", 51, Group::CheckBypassed),
    ("hold_steps_not_leading", 52, Group::CheckBypassed),
    ("hold_step_conflict", 53, Group::CheckBypassed),
    ("snapshot_not_ours", 54, Group::CheckBypassed),
    // Before any change: a store of the helper is not sound.
    ("hold_store_misplaced", 60, Group::StoreUnhealthy),
    ("ledger_invalid", 61, Group::StoreUnhealthy),
    ("used_store_invalid", 62, Group::StoreUnhealthy),
    ("tombstone_unreadable", 63, Group::StoreUnhealthy),
    ("result_invalid", 64, Group::StoreUnhealthy),
    // The approvers' keys named by the configuration: root's store.
    ("signers_unreadable", 65, Group::StoreUnhealthy),
    // Something may have changed.
    (HOLD_STARTED, 70, Group::MayHaveChanged),
    ("apt_mark_failed_partial", 71, Group::MayHaveChanged),
    ("apt_mark_timeout", 72, Group::MayHaveChanged),
    ("hold_unverified", 73, Group::MayHaveChanged),
    (OUTCOME_UNKNOWN, 74, Group::MayHaveChanged),
    ("ledger_write_failed", 75, Group::MayHaveChanged),
    ("result_write_failed", 76, Group::MayHaveChanged),
];

/// The code of the table equal to `code`, as a `'static` string.
pub fn known(code: &str) -> Option<&'static str> {
    CODES
        .iter()
        .find(|(c, _, _)| *c == code)
        .map(|(c, _, _)| *c)
}

/// The exit status for `code`; 1 for a code not in [`CODES`].
pub fn exit_code(code: &str) -> u8 {
    CODES
        .iter()
        .find(|(c, _, _)| *c == code)
        .map_or(1, |(_, n, _)| *n)
}

/// The group of `code`; [`Group::MayHaveChanged`] for a code not in
/// [`CODES`] (the safe side).
pub fn group(code: &str) -> Group {
    CODES
        .iter()
        .find(|(c, _, _)| *c == code)
        .map_or(Group::MayHaveChanged, |(_, _, g)| *g)
}

/// Whether `code` is one of the two successes.
pub fn is_success(code: &str) -> bool {
    group(code) == Group::Success
}
