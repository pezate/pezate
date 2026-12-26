// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The ledger of the root helper: which snapshot it took for which
//! plan, what was asked of it, and whether root has to look before
//! anything else is taken. Only the helper and its patrol write it; it
//! lives outside the root LV, so a restore does not roll it back.
//!
//! One row at most is alive. Finished rows are kept, newest first, up
//! to [`MAX_DONE_ROWS`]. The owner of a snapshot is the UUID in a row;
//! a name or tag that looks like ours proves nothing.
//!
//! Two marks stop new snapshots until root runs the resolve command:
//! the block ([`Block`]) at the head of the ledger, and the hold
//! ([`Hold`]) on a row whose plan needs attention. Nothing here removes
//! either except [`Ledger::resolve`], and neither can be written from
//! outside this module: the two fields are private. A held row that ends because its
//! snapshot was lost leaves the block behind in place of its hold, so
//! filling or removing the snapshot does not open the way for the next
//! one.

use serde::{Deserialize, Serialize};

use pezate_plan_model::{is_plan_id, is_sha256};

use crate::codes::{
    BLOCK_REASONS, LVM_ATTENTION_EXPIRED, LVM_ATTENTION_HELD, LVM_AUTO_ROLLBACK,
    LVM_AUTO_ROLLBACK_NOT_ENABLED, LVM_BLOCKED_NEEDS_ROOT, LVM_HELD_SNAPSHOT_LOST,
    LVM_MERGE_FINISH_FAILED, LVM_MERGE_IN_PROGRESS, LVM_POLICY_APPROVAL, LVM_SNAPSHOT_BUSY,
    LVM_SNAPSHOT_EXPIRED, LVM_SNAPSHOT_INVALID, POLICY_APPROVAL_NOT_SUPPORTED,
};
use crate::cow::{MAX_COW, MIN_COW};
use crate::finish::MAX_FINISH_ATTEMPTS;
use crate::landing::SnapshotSeen;
use crate::names::{is_lvm_uuid, is_snapshot_name};

/// Format name of the ledger file.
pub const LEDGER_FORMAT: &str = "pezate-lvm-ledger/1";
/// Largest ledger file read or written, in bytes.
pub const MAX_LEDGER_BYTES: usize = 256 * 1024;
/// Most finished rows kept.
pub const MAX_DONE_ROWS: usize = 16;
/// Most units in a baseline.
pub const MAX_UNITS: usize = 64;
/// Most package names in a baseline.
pub const MAX_PACKAGES: usize = 256;
/// Longest window for an automatic rollback, in seconds.
pub const MAX_WINDOW_SECS: u64 = 7200;

/// Seconds in a day.
pub const DAY_SECS: u64 = 86_400;
/// How long a snapshot is kept when nothing is configured.
pub const DEFAULT_KEEP_SECS: u64 = DAY_SECS;
/// Shortest keep time that can be configured.
pub const MIN_KEEP_SECS: u64 = 3600;
/// Longest keep time that can be configured.
pub const MAX_KEEP_SECS: u64 = 7 * DAY_SECS;
/// After this long a snapshot whose merge was not requested is
/// removed, held or not. Not configurable.
pub const HARD_LIMIT_SECS: u64 = 7 * DAY_SECS;
/// The longest the clock may move ahead between two looks of the
/// patrol at a row before the retention rule stops trusting it for
/// that round.
pub const MAX_LOOK_GAP_SECS: u64 = DAY_SECS;
/// How often the notice about a held row is repeated.
pub const NOTICE_EVERY_SECS: u64 = DAY_SECS;

/// Why a ledger was refused or an operation on it was not done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerError {
    /// More than [`MAX_LEDGER_BYTES`].
    TooLarge,
    /// Not the JSON object of this format.
    Malformed,
    /// The named field has a value of an unexpected form, or does not
    /// fit the state of its row.
    BadValue(&'static str),
    /// The state of a row cannot change that way.
    BadTransition,
    /// The operation needs a live row and there is none, or it is in
    /// another state.
    NoSuchRow,
    /// A new row was offered while one is alive.
    RowAlive,
}

impl LedgerError {
    /// The helper's code for every one of these.
    pub fn code(self) -> &'static str {
        crate::codes::LEDGER_INVALID
    }
}

/// The state of a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowState {
    /// About to take the snapshot.
    Intent,
    /// The snapshot is taken.
    Taken,
    /// About to request the merge.
    MergeIntent,
    /// The merge is requested and waits for the next activation.
    MergeRequested,
    /// The system booted into the restored content; the merge runs or
    /// waits to be finished.
    Merging,
    /// The merge is finished. Final.
    Merged,
    /// The snapshot was removed without a merge request. Final.
    Dropped,
    /// The snapshot became invalid without a merge request. Final.
    Lost,
    /// Taking failed, the merge failed, or the restore did not land.
    /// Final.
    Failed,
}

impl RowState {
    /// Every state.
    pub const ALL: [RowState; 9] = [
        RowState::Intent,
        RowState::Taken,
        RowState::MergeIntent,
        RowState::MergeRequested,
        RowState::Merging,
        RowState::Merged,
        RowState::Dropped,
        RowState::Lost,
        RowState::Failed,
    ];

    /// A row in this state is the live row; the others are finished.
    pub fn is_live(self) -> bool {
        matches!(
            self,
            RowState::Intent
                | RowState::Taken
                | RowState::MergeIntent
                | RowState::MergeRequested
                | RowState::Merging
        )
    }

    /// A merge was requested and not finished: no snapshot of the same
    /// origin can be taken, and a valid one must never be removed.
    pub fn is_merge_pending(self) -> bool {
        matches!(
            self,
            RowState::MergeIntent | RowState::MergeRequested | RowState::Merging
        )
    }

    /// May a row in this state move to `next`.
    ///
    /// - `intent` to `taken`; to `failed` when taking failed and no
    ///   snapshot was made; to `dropped` when an orphan was removed;
    /// - `taken` to `merge_intent`; to `dropped` when its time ran out
    ///   or a new snapshot replaces it; to `lost` when it overflowed;
    /// - `merge_intent` to `merge_requested`; back to `taken` when the
    ///   request failed and nothing waits to merge;
    /// - `merge_requested` to `merging` or straight to `merged` when
    ///   the system landed; to `failed` when it did not;
    /// - `merging` to `merged`; to `failed` when the snapshot became
    ///   invalid part way.
    pub fn can_become(self, next: RowState) -> bool {
        use RowState::*;
        matches!(
            (self, next),
            (Intent, Taken | Failed | Dropped)
                | (Taken, MergeIntent | Dropped | Lost)
                | (MergeIntent, MergeRequested | Taken)
                | (MergeRequested, Merging | Merged | Failed)
                | (Merging, Merged | Failed)
        )
    }
}

/// Who asked for the merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Requester {
    /// A person, with a signed rollback record.
    Human,
    /// The executor, on facts the helper read itself. Refused while
    /// [`LVM_AUTO_ROLLBACK`] is false, in a request and in a stored
    /// row alike.
    Auto,
}

/// What kind of approval a take is asked on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKind {
    /// An approval record signed by a person.
    Human,
    /// An approval a policy gave without a person's signature.
    Policy,
}

/// Why a take is refused for the kind of its approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalRefusal {
    /// Approvals given by a policy are not taken on.
    PolicyNotSupported,
}

impl ApprovalRefusal {
    /// The helper's code.
    pub fn code(self) -> &'static str {
        match self {
            ApprovalRefusal::PolicyNotSupported => POLICY_APPROVAL_NOT_SUPPORTED,
        }
    }
}

/// May a snapshot be taken on an approval of this kind. Asked before
/// the ledger is looked at ([`Ledger::take_gate`]): only an approval a
/// person signed, while [`LVM_POLICY_APPROVAL`] is false.
pub fn take_allowed(kind: ApprovalKind) -> Result<(), ApprovalRefusal> {
    match kind {
        ApprovalKind::Human => Ok(()),
        ApprovalKind::Policy if LVM_POLICY_APPROVAL => Ok(()),
        ApprovalKind::Policy => Err(ApprovalRefusal::PolicyNotSupported),
    }
}

/// The merge request of a row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeRequest {
    /// When, seconds since the epoch.
    pub at: u64,
    /// The boot in which it was requested.
    pub boot_id: String,
    /// Who asked.
    pub by: Requester,
    /// The code of the ground it was accepted on.
    pub basis: String,
    /// The id of the rollback record, for a person's request.
    pub rollback_id: Option<String>,
    /// When the patrol last gave notice that the restore has not
    /// taken effect in a later boot
    /// ([`Ledger::note_not_landed_notice`]).
    pub last_notice: Option<u64>,
}

/// How a hold came to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldBy {
    /// The helper refused or failed a merge request for the row.
    Helper,
    /// The executor asked to keep the snapshot of a plan that needs
    /// attention.
    KeepRequest,
}

/// The mark that keeps the snapshot of a plan that needs attention
/// past the keep time, until root resolves it or the hard limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    /// When it was set, seconds since the epoch.
    pub at: u64,
    /// How it came to be.
    pub by: HoldBy,
    /// When the patrol last gave notice of it.
    pub last_notice: Option<u64>,
}

/// How one run of the finishing command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishResult {
    /// The run was begun and its end is not recorded.
    Begun,
    /// The snapshot is gone and the origin no longer merges.
    Done,
    /// The command ended well but the snapshot still merges.
    StillMerging,
    /// The command ended with a failure status.
    CommandFailed,
    /// The command ran into its time limit.
    TimedOut,
    /// The snapshot was invalid when read again.
    Invalidated,
}

/// One recorded run of the finishing command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinishNote {
    /// When, seconds since the epoch.
    pub at: u64,
    /// How it ended.
    pub result: FinishResult,
}

/// The finishing runs of a row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finish {
    /// How many runs were begun, at most
    /// [`MAX_FINISH_ATTEMPTS`].
    pub attempts: u32,
    /// The last run.
    pub last: Option<FinishNote>,
}

/// A unit the procedure names and whether it was active when the
/// snapshot was taken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitBaseline {
    /// The unit name.
    pub name: String,
    /// It was active.
    pub active: bool,
}

/// What the helper read when it took the snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    /// The units the procedure names.
    pub units: Vec<UnitBaseline>,
    /// Sum of the procedure's step limits and health check waits, in
    /// seconds, at most [`MAX_WINDOW_SECS`].
    pub window_secs: u64,
    /// The packages of the procedure.
    pub packages: Vec<String>,
}

/// One snapshot and its plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// The plan.
    pub plan_id: String,
    /// The id of the approval record the snapshot was taken on.
    pub approval_id: String,
    /// The hash of the approved procedure.
    pub plan_hash: String,
    /// The state.
    pub state: RowState,
    /// The name given to the snapshot. For display and for finding an
    /// orphan; never proof of ownership.
    pub snap_name: String,
    /// The UUID of the snapshot, once it was read back.
    pub snap_uuid: Option<String>,
    /// The UUID of the root LV.
    pub origin_uuid: String,
    /// The UUID of the volume group.
    pub vg_uuid: String,
    /// The size asked for the snapshot, in bytes: the result of
    /// [`crate::cow::cow_size`] as it was handed to `lvcreate`. Not the
    /// `lv_size` read back afterwards, which the tools may have rounded
    /// and which a later resize changes; that one is read from the
    /// report when it is needed and never stored here.
    pub cow_bytes: u64,
    /// When the row was opened, seconds since the epoch. The keep time
    /// counts from here and from nothing else.
    pub taken_at: u64,
    /// The boot in which it was taken.
    pub taken_boot_id: String,
    /// What the clock showed when the patrol last looked at the row
    /// ([`Ledger::note_seen`]); [`Row::taken_at`] until it has.
    pub seen_at: u64,
    /// The mark written before the snapshot: what the restored root
    /// shows.
    pub mark_before: String,
    /// The mark written after it: what the root shows otherwise.
    pub mark_after: String,
    /// The hash of the listing of `/boot` when the snapshot was taken.
    pub boot_hash: Option<String>,
    /// What else was read then.
    pub baseline: Baseline,
    /// The sum of the swap files on the root LV then, in bytes.
    pub swap_bytes: u64,
    /// The merge request.
    pub merge: Option<MergeRequest>,
    /// Boots seen since the merge was requested.
    pub reboots: u32,
    /// The usage last seen, in hundredths of a percent.
    pub last_percent: Option<u32>,
    /// The hold. Set by [`Ledger::hold`] and lifted by
    /// [`Ledger::resolve`] alone; read with [`Row::hold`].
    hold: Option<Hold>,
    /// The finishing runs.
    pub finish: Finish,
    /// Taking failed with no snapshot made: the approval may be used
    /// again.
    pub approval_unused: bool,
    /// When the row was finished.
    pub ended_at: Option<u64>,
}

/// What the helper knows when it opens a row, before the snapshot is
/// made. [`Row::intent`] makes the row from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRow {
    /// The plan.
    pub plan_id: String,
    /// The id of the approval record.
    pub approval_id: String,
    /// The hash of the approved procedure.
    pub plan_hash: String,
    /// The name the snapshot will get.
    pub snap_name: String,
    /// The UUID of the root LV.
    pub origin_uuid: String,
    /// The UUID of the volume group.
    pub vg_uuid: String,
    /// The size asked for the snapshot, in bytes.
    pub cow_bytes: u64,
    /// Now, seconds since the epoch.
    pub taken_at: u64,
    /// The boot id now.
    pub taken_boot_id: String,
    /// The mark written before the snapshot.
    pub mark_before: String,
    /// The mark written after it.
    pub mark_after: String,
    /// The hash of the listing of `/boot`.
    pub boot_hash: Option<String>,
    /// What else was read.
    pub baseline: Baseline,
    /// The sum of the swap files on the root LV, in bytes.
    pub swap_bytes: u64,
}

/// The mark that stops every new snapshot and merge request until root
/// has looked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    /// One of [`BLOCK_REASONS`].
    pub reason: String,
    /// The plan it was set for.
    pub plan_id: String,
    /// When, seconds since the epoch.
    pub at: u64,
}

/// The ledger file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    /// [`LEDGER_FORMAT`].
    pub format: String,
    /// The block, if set. Set by [`Ledger::block`] and by the methods
    /// that end a row or a finishing run, lifted by [`Ledger::resolve`]
    /// alone; read with [`Ledger::blocked`].
    blocked: Option<Block>,
    /// The live row, if any.
    pub live: Option<Row>,
    /// Finished rows, newest first.
    pub done: Vec<Row>,
}

/// What a new take must do about the ledger before it goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeGate {
    /// No live row.
    Clear,
    /// A `taken` row without a hold: remove its snapshot first
    /// ([`crate::remove::remove_decision`]), then close the row as
    /// `dropped`.
    ReplaceOld,
    /// An `intent` row: settle the orphan first. If its snapshot
    /// cannot be shown to be ours and unmerged, refuse with
    /// [`crate::codes::LVM_ORPHAN_UNRESOLVED`].
    SettleOrphan,
}

/// Why a new take is refused by the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeRefusal {
    /// The ledger is blocked.
    Blocked,
    /// The live row is held.
    AttentionHeld,
    /// The live row has a merge requested that waits for a reboot.
    SnapshotBusy,
    /// The system has booted into the restored content and the merge
    /// runs or waits to be finished: the live row is `merging`, or the
    /// report shows the root LV as merging
    /// ([`crate::landing::take_report_gate`]). It ends by itself or
    /// with the patrol's next round; the take may be asked again.
    MergeRunning,
    /// The root LV of the anchor is not in the report as a visible LV
    /// of the anchor's volume group.
    RootNotFound,
}

impl TakeRefusal {
    /// The helper's code.
    pub fn code(self) -> &'static str {
        match self {
            TakeRefusal::Blocked | TakeRefusal::AttentionHeld => LVM_BLOCKED_NEEDS_ROOT,
            TakeRefusal::SnapshotBusy => LVM_SNAPSHOT_BUSY,
            TakeRefusal::MergeRunning => LVM_MERGE_IN_PROGRESS,
            TakeRefusal::RootNotFound => crate::codes::LVM_ANCHOR_MISMATCH,
        }
    }

    /// Does the same request pass later with nobody doing anything.
    /// Only while a merge runs; a block and a hold wait for root, a
    /// requested merge for a reboot.
    pub fn retryable(self) -> bool {
        self == TakeRefusal::MergeRunning
    }

    /// The detail code, when there is one.
    pub fn detail(self) -> Option<&'static str> {
        match self {
            TakeRefusal::AttentionHeld => Some(LVM_ATTENTION_HELD),
            _ => None,
        }
    }
}

/// Why a merge request is refused by the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeRefusal {
    /// The request carries no signature of a person and
    /// [`LVM_AUTO_ROLLBACK`] is false.
    AutoNotEnabled,
    /// The ledger is blocked.
    Blocked,
    /// The plan's row is not the live row, which is the newest.
    NotLatest,
    /// The merge was already requested for this row.
    AlreadyRequested,
    /// The live row has no snapshot taken yet.
    NotTaken,
    /// The snapshot is older than [`HARD_LIMIT_SECS`].
    Expired,
}

impl MergeRefusal {
    /// The helper's code.
    pub fn code(self) -> &'static str {
        match self {
            MergeRefusal::AutoNotEnabled => LVM_AUTO_ROLLBACK_NOT_ENABLED,
            MergeRefusal::Blocked => LVM_BLOCKED_NEEDS_ROOT,
            MergeRefusal::NotLatest | MergeRefusal::NotTaken => crate::codes::NOT_LATEST,
            MergeRefusal::AlreadyRequested => crate::codes::ALREADY_ROLLED_BACK,
            MergeRefusal::Expired => crate::codes::EXPIRED,
        }
    }
}

/// Why a hold was not set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldRefusal {
    /// No live row.
    NoLiveRow,
    /// The live row, which is the newest, is for another plan.
    OtherPlan,
    /// The live row is not in the state `taken`.
    NotTaken,
}

/// Why the patrol removes a snapshot whose merge was not requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// The keep time ran out.
    Expired,
    /// The snapshot is invalid.
    Invalid,
    /// The snapshot is gone: the row is closed and nothing is removed.
    Gone,
    /// A held row reached [`HARD_LIMIT_SECS`]; this goes to the audit
    /// record.
    AttentionExpired,
}

impl DropReason {
    /// The state the row is closed with.
    pub fn end_state(self) -> RowState {
        match self {
            DropReason::Invalid | DropReason::Gone => RowState::Lost,
            DropReason::Expired | DropReason::AttentionExpired => RowState::Dropped,
        }
    }

    /// The detail code under `restore_point_dropped`.
    pub fn detail(self) -> &'static str {
        match self {
            DropReason::Expired => LVM_SNAPSHOT_EXPIRED,
            DropReason::Invalid | DropReason::Gone => LVM_SNAPSHOT_INVALID,
            DropReason::AttentionExpired => LVM_ATTENTION_EXPIRED,
        }
    }

    /// Is there a snapshot to remove before the row is closed. Not
    /// when it is gone already.
    pub fn removes_snapshot(self) -> bool {
        self != DropReason::Gone
    }
}

/// What the patrol does with the live row's snapshot by the retention
/// rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sweep {
    /// Keep it.
    Keep,
    /// Keep it and give notice with
    /// [`crate::codes::LVM_CLOCK_SUSPECT`]: the clock cannot be
    /// trusted in this round ([`Row::clock_suspect`]).
    ClockSuspect,
    /// Keep it because of the hold; give the daily notice if due.
    KeepHeld {
        /// A day or more passed since the last notice, or none was
        /// given.
        notice_due: bool,
    },
    /// Close the row, after removing the snapshot if
    /// [`DropReason::removes_snapshot`] says there is one. The command
    /// for that comes from [`crate::remove::remove_decision`] alone.
    Drop(DropReason),
    /// Not a `taken` row. The retention rule never removes the
    /// snapshot of a row with a merge requested, and leaves an `intent`
    /// row to the orphan rule.
    NotTaken,
}

/// What follows a recorded finishing run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishNext {
    /// The row was closed as `merged`.
    Merged,
    /// Nothing changed; look again in the next round.
    Retry,
    /// The runs are used up: the ledger is now blocked with
    /// [`LVM_MERGE_FINISH_FAILED`]. The row stays `merging` and the
    /// snapshot is not removed: the content is already restored.
    Blocked,
    /// The snapshot became invalid: the landing table's failed-merge
    /// line applies.
    MergeFailed,
}

/// What root resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The block that was lifted.
    pub block: Option<Block>,
    /// The hold that was lifted from the live row.
    pub hold: Option<Hold>,
    /// The live row has a merge pending. What root did by hand may
    /// have changed the volumes under it, so the landing check
    /// ([`crate::landing`]) runs before anything else is decided on
    /// this row: before a finishing run and before the next patrol
    /// round removes or takes anything.
    pub landing_check_first: bool,
}

/// The keep time to use for a configured value: within
/// [`MIN_KEEP_SECS`] and [`MAX_KEEP_SECS`], [`DEFAULT_KEEP_SECS`] when
/// nothing is configured.
pub fn keep_secs(configured: Option<u64>) -> u64 {
    configured
        .unwrap_or(DEFAULT_KEEP_SECS)
        .clamp(MIN_KEEP_SECS, MAX_KEEP_SECS)
}

/// Is `s` a boot id: 32 lowercase hex digits.
pub fn is_boot_id(s: &str) -> bool {
    s.len() == 32 && is_lower_hex(s)
}

/// Is `s` a mark: 32 lowercase hex digits from 16 random bytes.
pub fn is_mark(s: &str) -> bool {
    s.len() == 32 && is_lower_hex(s)
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Is `s` usable as the id of an approval or rollback record in the
/// ledger: 1 to 128 letters, digits, `.`, `_`, `:` or `-`.
pub fn is_record_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

/// A reason code: lowercase letters, digits and underscores.
fn is_code(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// A unit name as stored: printable ASCII without spaces.
fn is_unit_text(s: &str) -> bool {
    (1..=255).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic())
}

/// A package name as stored: Debian Policy 5.6.1, with an optional
/// architecture qualifier.
fn is_package_text(s: &str) -> bool {
    (2..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.' | b':')
        })
}

fn need(ok: bool, field: &'static str) -> Result<(), LedgerError> {
    if ok {
        Ok(())
    } else {
        Err(LedgerError::BadValue(field))
    }
}

impl Row {
    /// A row in the state `intent`, for [`Ledger::open`]: no snapshot
    /// UUID, no merge request, no hold, nothing finished.
    pub fn intent(new: NewRow) -> Row {
        Row {
            plan_id: new.plan_id,
            approval_id: new.approval_id,
            plan_hash: new.plan_hash,
            state: RowState::Intent,
            snap_name: new.snap_name,
            snap_uuid: None,
            origin_uuid: new.origin_uuid,
            vg_uuid: new.vg_uuid,
            cow_bytes: new.cow_bytes,
            taken_at: new.taken_at,
            taken_boot_id: new.taken_boot_id,
            seen_at: new.taken_at,
            mark_before: new.mark_before,
            mark_after: new.mark_after,
            boot_hash: new.boot_hash,
            baseline: new.baseline,
            swap_bytes: new.swap_bytes,
            merge: None,
            reboots: 0,
            last_percent: None,
            hold: None,
            finish: Finish::default(),
            approval_unused: false,
            ended_at: None,
        }
    }

    /// The hold, if set.
    pub fn hold(&self) -> Option<&Hold> {
        self.hold.as_ref()
    }

    /// Checks the forms of the fields and that they fit the state.
    pub fn validate(&self) -> Result<(), LedgerError> {
        use RowState::*;
        let st = self.state;
        need(is_plan_id(&self.plan_id), "plan_id")?;
        need(is_record_id(&self.approval_id), "approval_id")?;
        need(is_sha256(&self.plan_hash), "plan_hash")?;
        need(is_snapshot_name(&self.snap_name), "snap_name")?;
        need(
            match &self.snap_uuid {
                Some(u) => is_lvm_uuid(u) && *u != self.origin_uuid && st != Intent,
                None => matches!(st, Intent | Failed | Dropped),
            },
            "snap_uuid",
        )?;
        need(is_lvm_uuid(&self.origin_uuid), "origin_uuid")?;
        need(is_lvm_uuid(&self.vg_uuid), "vg_uuid")?;
        need((MIN_COW..=MAX_COW).contains(&self.cow_bytes), "cow_bytes")?;
        need(is_boot_id(&self.taken_boot_id), "taken_boot_id")?;
        need(is_mark(&self.mark_before), "mark_before")?;
        need(
            is_mark(&self.mark_after) && self.mark_after != self.mark_before,
            "mark_after",
        )?;
        need(self.boot_hash.as_deref().is_none_or(is_sha256), "boot_hash")?;
        need(
            self.baseline.units.len() <= MAX_UNITS
                && self.baseline.units.iter().all(|u| is_unit_text(&u.name)),
            "baseline.units",
        )?;
        need(
            self.baseline.window_secs <= MAX_WINDOW_SECS,
            "baseline.window_secs",
        )?;
        need(
            self.baseline.packages.len() <= MAX_PACKAGES
                && self.baseline.packages.iter().all(|p| is_package_text(p)),
            "baseline.packages",
        )?;
        need(
            match &self.merge {
                Some(m) => {
                    matches!(st, MergeRequested | Merging | Merged | Failed)
                        && self.snap_uuid.is_some()
                        && m.at >= self.taken_at
                        && is_boot_id(&m.boot_id)
                        && is_code(&m.basis)
                        && m.last_notice.is_none_or(|n| n >= m.at)
                        && match m.by {
                            Requester::Human => m.rollback_id.as_deref().is_some_and(is_record_id),
                            Requester::Auto => LVM_AUTO_ROLLBACK && m.rollback_id.is_none(),
                        }
                }
                None => !matches!(st, MergeRequested | Merging | Merged),
            },
            "merge",
        )?;
        need(self.merge.is_some() || self.reboots == 0, "reboots")?;
        need(
            self.last_percent.is_none_or(|p| p <= 10_000),
            "last_percent",
        )?;
        need(
            match &self.hold {
                Some(h) => {
                    self.snap_uuid.is_some()
                        && h.at >= self.taken_at
                        && h.last_notice.is_none_or(|n| n >= h.at)
                }
                None => true,
            },
            "hold",
        )?;
        need(
            self.finish.attempts <= MAX_FINISH_ATTEMPTS
                && (self.finish.attempts > 0) == self.finish.last.is_some()
                && (self.finish.attempts == 0 || matches!(st, Merging | Merged | Failed)),
            "finish",
        )?;
        need(
            !self.approval_unused
                || (st == Failed && self.snap_uuid.is_none() && self.merge.is_none()),
            "approval_unused",
        )?;
        need(
            match self.ended_at {
                Some(e) => !st.is_live() && e >= self.taken_at,
                None => st.is_live(),
            },
            "ended_at",
        )
    }

    /// Moves the row to `next` if [`RowState::can_become`] allows it.
    fn become_state(&mut self, next: RowState) -> Result<(), LedgerError> {
        if !self.state.can_become(next) {
            return Err(LedgerError::BadTransition);
        }
        self.state = next;
        Ok(())
    }

    /// Can the clock not be trusted for the age of this row: `now` is
    /// before the row was opened or before the patrol last looked, or
    /// more than [`MAX_LOOK_GAP_SECS`] after the last look. The last
    /// is also what a machine that was off for longer looks like; the
    /// caller records the look ([`Ledger::note_seen`]) and the next
    /// round decides by age again, so a drop is put off by one round
    /// and not made on a clock that leapt.
    pub fn clock_suspect(&self, now: u64) -> bool {
        now < self.taken_at || now < self.seen_at || now - self.seen_at > MAX_LOOK_GAP_SECS
    }

    /// What the retention rule says about this row at `now` (seconds
    /// since the epoch), with the keep time from [`keep_secs`].
    /// `snapshot` is what the report shows of the row's snapshot
    /// ([`crate::landing::observe`]); a report that could not be
    /// matched to the row counts as [`SnapshotSeen::Unknown`].
    ///
    /// - invalid: removed at any age, held or not;
    /// - gone: the row is closed, nothing is removed;
    /// - unknown: kept, whatever its age. That the tools cannot tell is
    ///   never taken as invalid or gone, and the snapshot is not removed
    ///   on a clock alone while nothing can be read of it;
    /// - valid: the keep time, the hold and the hard limit decide,
    ///   unless the clock is suspect; then it is kept for this round.
    ///
    /// The age counts from [`Row::taken_at`] alone; nothing the
    /// executor says moves it.
    pub fn sweep(&self, now: u64, keep: u64, snapshot: SnapshotSeen) -> Sweep {
        if self.state != RowState::Taken {
            return Sweep::NotTaken;
        }
        let held = |h: &Hold| Sweep::KeepHeld {
            notice_due: h
                .last_notice
                .is_none_or(|n| now.saturating_sub(n) >= NOTICE_EVERY_SECS),
        };
        match snapshot {
            SnapshotSeen::Invalid => return Sweep::Drop(DropReason::Invalid),
            SnapshotSeen::Gone => return Sweep::Drop(DropReason::Gone),
            SnapshotSeen::Unknown => return self.hold.as_ref().map_or(Sweep::Keep, held),
            SnapshotSeen::Valid => {}
        }
        if self.clock_suspect(now) {
            return Sweep::ClockSuspect;
        }
        let age = now.saturating_sub(self.taken_at);
        match &self.hold {
            Some(_) if age >= HARD_LIMIT_SECS => Sweep::Drop(DropReason::AttentionExpired),
            Some(h) => held(h),
            None if age >= keep.clamp(MIN_KEEP_SECS, MAX_KEEP_SECS) || age >= HARD_LIMIT_SECS => {
                Sweep::Drop(DropReason::Expired)
            }
            None => Sweep::Keep,
        }
    }
}

impl Default for Ledger {
    fn default() -> Self {
        Ledger::new()
    }
}

impl Ledger {
    /// An empty ledger.
    pub fn new() -> Ledger {
        Ledger {
            format: LEDGER_FORMAT.to_owned(),
            blocked: None,
            live: None,
            done: Vec::new(),
        }
    }

    /// The block, if set.
    pub fn blocked(&self) -> Option<&Block> {
        self.blocked.as_ref()
    }

    /// Checks the whole ledger: the format name, the block, the live
    /// row in a live state, the finished rows in final states, at most
    /// [`MAX_DONE_ROWS`] of them.
    pub fn validate(&self) -> Result<(), LedgerError> {
        need(self.format == LEDGER_FORMAT, "format")?;
        if let Some(b) = &self.blocked {
            need(
                BLOCK_REASONS.contains(&b.reason.as_str()) && is_plan_id(&b.plan_id),
                "blocked",
            )?;
        }
        if let Some(row) = &self.live {
            need(row.state.is_live(), "live")?;
            row.validate()?;
        }
        need(self.done.len() <= MAX_DONE_ROWS, "done")?;
        for row in &self.done {
            need(!row.state.is_live(), "done")?;
            row.validate()?;
        }
        Ok(())
    }

    /// The bytes of the ledger file.
    pub fn to_bytes(&self) -> Result<Vec<u8>, LedgerError> {
        self.validate()?;
        let mut out = serde_json::to_vec(self).map_err(|_| LedgerError::Malformed)?;
        out.push(b'\n');
        if out.len() > MAX_LEDGER_BYTES {
            return Err(LedgerError::TooLarge);
        }
        Ok(out)
    }

    /// Opens a row in the state `intent`. There must be no live row.
    pub fn open(&mut self, row: Row) -> Result<(), LedgerError> {
        if self.live.is_some() {
            return Err(LedgerError::RowAlive);
        }
        if row.state != RowState::Intent {
            return Err(LedgerError::BadTransition);
        }
        row.validate()?;
        self.live = Some(row);
        Ok(())
    }

    /// Moves the live row to another live state.
    pub fn advance(&mut self, next: RowState) -> Result<(), LedgerError> {
        if !next.is_live() {
            return Err(LedgerError::BadTransition);
        }
        self.live
            .as_mut()
            .ok_or(LedgerError::NoSuchRow)?
            .become_state(next)
    }

    /// Finishes the live row in the final state `end` at `now` and
    /// files it as the newest finished row; the oldest beyond
    /// [`MAX_DONE_ROWS`] fall off.
    ///
    /// A held row that ends as `lost` (its snapshot became invalid or
    /// vanished before root looked) blocks the ledger with
    /// [`LVM_HELD_SNAPSHOT_LOST`], unless a block is already set: what
    /// the hold stopped stays stopped until [`Ledger::resolve`]. A held
    /// row that ends as `dropped` at the hard limit does not.
    pub fn close(&mut self, end: RowState, now: u64) -> Result<(), LedgerError> {
        if end.is_live() {
            return Err(LedgerError::BadTransition);
        }
        let row = self.live.as_mut().ok_or(LedgerError::NoSuchRow)?;
        row.become_state(end)?;
        row.ended_at = Some(now.max(row.taken_at));
        if row.hold.is_some() && end == RowState::Lost && self.blocked.is_none() {
            self.blocked = Some(Block {
                reason: LVM_HELD_SNAPSHOT_LOST.to_owned(),
                plan_id: row.plan_id.clone(),
                at: now.max(row.taken_at),
            });
        }
        if let Some(row) = self.live.take() {
            self.done.insert(0, row);
            self.done.truncate(MAX_DONE_ROWS);
        }
        Ok(())
    }

    /// Was a snapshot already taken on this approval. The live row and
    /// the finished rows count, so an approval is spent even when the
    /// helper died before it filed its copy; a row closed as failed
    /// with no snapshot made does not count.
    pub fn approval_seen(&self, approval_id: &str) -> bool {
        self.live
            .iter()
            .chain(&self.done)
            .any(|r| r.approval_id == approval_id && !r.approval_unused)
    }

    /// What a new take must do first, or why the ledger refuses it.
    /// The block comes first, then a hold, then a pending merge. What
    /// the report shows is asked next
    /// ([`crate::landing::take_report_gate`]).
    pub fn take_gate(&self) -> Result<TakeGate, TakeRefusal> {
        if self.blocked.is_some() {
            return Err(TakeRefusal::Blocked);
        }
        let Some(row) = &self.live else {
            return Ok(TakeGate::Clear);
        };
        if row.hold.is_some() {
            return Err(TakeRefusal::AttentionHeld);
        }
        match row.state {
            RowState::Intent => Ok(TakeGate::SettleOrphan),
            RowState::Taken => Ok(TakeGate::ReplaceOld),
            RowState::Merging => Err(TakeRefusal::MergeRunning),
            _ => Err(TakeRefusal::SnapshotBusy),
        }
    }

    /// May a merge be requested for this plan at `now`, as far as the
    /// ledger says: not blocked, the plan's row is the live row in the
    /// state `taken`, and it is not older than [`HARD_LIMIT_SECS`]. A
    /// hold does not stand in the way: it keeps the snapshot, it does
    /// not stop a person's rollback.
    ///
    /// `by` is who asks. A request without a person's signature is
    /// refused before anything else is looked at while
    /// [`LVM_AUTO_ROLLBACK`] is false. That a request said to be a
    /// person's carries a good signature is for the caller to check.
    pub fn merge_gate(&self, plan_id: &str, by: Requester, now: u64) -> Result<&Row, MergeRefusal> {
        if by == Requester::Auto && !LVM_AUTO_ROLLBACK {
            return Err(MergeRefusal::AutoNotEnabled);
        }
        if self.blocked.is_some() {
            return Err(MergeRefusal::Blocked);
        }
        let row = self
            .live
            .as_ref()
            .filter(|r| r.plan_id == plan_id)
            .ok_or(MergeRefusal::NotLatest)?;
        match row.state {
            RowState::Taken => {}
            RowState::Intent => return Err(MergeRefusal::NotTaken),
            _ => return Err(MergeRefusal::AlreadyRequested),
        }
        if now.saturating_sub(row.taken_at) > HARD_LIMIT_SECS {
            return Err(MergeRefusal::Expired);
        }
        Ok(row)
    }

    /// Blocks the ledger. A block already set is kept as it is. False
    /// when nothing changed.
    pub fn block(&mut self, reason: &str, plan_id: &str, at: u64) -> Result<bool, LedgerError> {
        need(
            BLOCK_REASONS.contains(&reason) && is_plan_id(plan_id),
            "blocked",
        )?;
        if self.blocked.is_some() {
            return Ok(false);
        }
        self.blocked = Some(Block {
            reason: reason.to_owned(),
            plan_id: plan_id.to_owned(),
            at,
        });
        Ok(true)
    }

    /// Sets the hold on the live row, which is the newest, if it is for
    /// this plan and in the state `taken`. A hold already set is kept
    /// as it is, time included: asking again extends nothing. False
    /// when nothing changed.
    pub fn hold(&mut self, plan_id: &str, by: HoldBy, at: u64) -> Result<bool, HoldRefusal> {
        let row = self.live.as_mut().ok_or(HoldRefusal::NoLiveRow)?;
        if row.plan_id != plan_id {
            return Err(HoldRefusal::OtherPlan);
        }
        if row.state != RowState::Taken {
            return Err(HoldRefusal::NotTaken);
        }
        if row.hold.is_some() {
            return Ok(false);
        }
        row.hold = Some(Hold {
            at: at.max(row.taken_at),
            by,
            last_notice: None,
        });
        Ok(true)
    }

    /// Records what the clock shows now that the patrol has looked at
    /// the live row, after [`Row::sweep`] was asked. Also a time
    /// before the last look is recorded: once a wrong clock is set
    /// right, the round after that goes by age again.
    pub fn note_seen(&mut self, now: u64) {
        if let Some(row) = self.live.as_mut() {
            row.seen_at = now;
        }
    }

    /// Records that the daily notice about the held live row was given.
    pub fn note_notice(&mut self, now: u64) {
        if let Some(h) = self.live.as_mut().and_then(|r| r.hold.as_mut()) {
            h.last_notice = Some(now.max(h.at));
        }
    }

    /// Is the notice due that the requested restore has still not
    /// taken effect: the live row is `merge_requested`, and no such
    /// notice was given or a day or more passed since the last one.
    /// Asked when the landing check answered not landed in another
    /// boot than the one of the request
    /// ([`crate::landing::LandingEffect::daily_notice`]); the notice
    /// repeats daily for as long as that stays so.
    pub fn not_landed_notice_due(&self, now: u64) -> bool {
        self.live
            .as_ref()
            .filter(|r| r.state == RowState::MergeRequested)
            .and_then(|r| r.merge.as_ref())
            .is_some_and(|m| {
                m.last_notice
                    .is_none_or(|n| now.saturating_sub(n) >= NOTICE_EVERY_SECS)
            })
    }

    /// Records that the notice of [`Ledger::not_landed_notice_due`]
    /// was given.
    pub fn note_not_landed_notice(&mut self, now: u64) {
        if let Some(m) = self
            .live
            .as_mut()
            .filter(|r| r.state == RowState::MergeRequested)
            .and_then(|r| r.merge.as_mut())
        {
            m.last_notice = Some(now.max(m.at));
        }
    }

    /// Root looked: lifts the block and the hold of the live row. The
    /// only way either goes away while its row is alive. Changes no
    /// row state and removes nothing. When the live row has a merge
    /// pending the answer says so: the landing check comes next.
    pub fn resolve(&mut self) -> Resolved {
        Resolved {
            block: self.blocked.take(),
            hold: self.live.as_mut().and_then(|r| r.hold.take()),
            landing_check_first: self
                .live
                .as_ref()
                .is_some_and(|r| r.state.is_merge_pending()),
        }
    }

    /// Records that a finishing run is about to start, before the
    /// command runs, and gives its number. Refused when the ledger is
    /// blocked, the live row is not `merging`, or the runs are used up.
    pub fn begin_finish(&mut self, now: u64) -> Result<u32, LedgerError> {
        if self.blocked.is_some() {
            return Err(LedgerError::NoSuchRow);
        }
        let row = self
            .live
            .as_mut()
            .filter(|r| r.state == RowState::Merging && r.finish.attempts < MAX_FINISH_ATTEMPTS)
            .ok_or(LedgerError::NoSuchRow)?;
        row.finish.attempts += 1;
        row.finish.last = Some(FinishNote {
            at: now,
            result: FinishResult::Begun,
        });
        Ok(row.finish.attempts)
    }

    /// Blocks the ledger when the finishing runs of the live `merging`
    /// row are used up and it is not blocked yet (the helper may have
    /// died between a run and its record). True when it set the block.
    pub fn block_if_finish_used_up(&mut self, now: u64) -> Result<bool, LedgerError> {
        let Some(row) = self
            .live
            .as_ref()
            .filter(|r| r.state == RowState::Merging && r.finish.attempts >= MAX_FINISH_ATTEMPTS)
        else {
            return Ok(false);
        };
        let plan_id = row.plan_id.clone();
        self.block(LVM_MERGE_FINISH_FAILED, &plan_id, now)
    }

    /// Records how the finishing run begun last ended, and what
    /// follows.
    pub fn end_finish(
        &mut self,
        now: u64,
        result: FinishResult,
    ) -> Result<FinishNext, LedgerError> {
        let row = self
            .live
            .as_mut()
            .filter(|r| r.state == RowState::Merging)
            .ok_or(LedgerError::NoSuchRow)?;
        match &mut row.finish.last {
            Some(note) if note.result == FinishResult::Begun && result != FinishResult::Begun => {
                *note = FinishNote { at: now, result };
            }
            _ => return Err(LedgerError::BadTransition),
        }
        let used_up = row.finish.attempts >= MAX_FINISH_ATTEMPTS;
        let plan_id = row.plan_id.clone();
        match result {
            FinishResult::Done => {
                self.close(RowState::Merged, now)?;
                Ok(FinishNext::Merged)
            }
            FinishResult::Invalidated => Ok(FinishNext::MergeFailed),
            _ if used_up => {
                self.block(LVM_MERGE_FINISH_FAILED, &plan_id, now)?;
                Ok(FinishNext::Blocked)
            }
            _ => Ok(FinishNext::Retry),
        }
    }
}

/// Reads the bytes of the ledger file. Only JSON objects with every key
/// present are taken: a structure written as an array is refused, and
/// so is a missing key, also where the value may be `null`. A ledger
/// that lost its `blocked` or `hold` key must not read as one that
/// never had a block or a hold.
pub fn parse_ledger(bytes: &[u8]) -> Result<Ledger, LedgerError> {
    if bytes.len() > MAX_LEDGER_BYTES {
        return Err(LedgerError::TooLarge);
    }
    let ledger: Ledger = serde_json::from_slice(bytes).map_err(|_| LedgerError::Malformed)?;
    if !crate::same_json(&ledger, bytes) {
        return Err(LedgerError::Malformed);
    }
    ledger.validate()?;
    Ok(ledger)
}

#[cfg(test)]
#[path = "ledger_tests.rs"]
mod tests;
