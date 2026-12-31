// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Notifications (`pezate-notify/1`) for the plan state changes a person
//! should hear of.
//!
//! When a save takes a plan to one of the states below, the daemon makes
//! one [`Notification`] per kind, right after the audit line that records
//! the change (`audit_marks` or `state_changed`), and points its `audit`
//! at that line:
//!
//! | The plan | Kind |
//! |---|---|
//! | in `pending`, gets the auditor's result | `awaiting_approval` |
//! | in `pending`, no auditor result after [`pezate_exec::AUDIT_OVERDUE_SECS`] (once) | `audit_overdue` with the code `audit_overdue` |
//! | enters `awaiting_second` | `awaiting_second` |
//! | enters `done` | `done` (its codes end with the plan's check marks, [`with_marks`]) |
//! | enters `invalid` or `expired` | `failed` |
//! | enters `rolled_back` | `rolled_back` |
//! | enters `awaiting_reboot` | `awaiting_reboot` |
//! | enters `needs_attention` | `needs_attention`, its codes with the display class of its reason (`recovery_required`, `rollback_failed` or `state_unknown`, [`pezate_exec::restore_class`]), never dropped for room |
//! | leaves `verifying` with `second_check_failed` or `second_check_not_run` | `second_check_failed` (before the kind of the state it enters, if any) |
//! | was `approved` and a person rejected it | `approved_plan_rejected` (after `plan_rejected`) |
//!
//! And one kind not about a plan (no plan id, state or counts): `paused`,
//! when the executor goes from running to paused or pauses itself for a
//! new reason (after the audit event `paused`). Its codes are fixed words:
//! `paused_by_person` (a person's `pause`) or `paused_by_executor`, then,
//! for the executor's own pause, its reason (`consecutive_auto_rollbacks`)
//! or the code of the plan that stopped and made it pause. A person's
//! `pause` while already paused makes none. The number of updates
//! waiting is not told.
//!
//! The executor also makes `auto_approval_off` (see
//! [`crate::dhost`]) and `log_space_low`: one when the free space of the
//! audit log's file system goes below the floor ([`crate::log_space`]),
//! after the audit event `log_space_low`, with the code `log_space_low`;
//! at most one per hour ([`crate::log_space::NOTE_EVERY`]), none per
//! refused request.
//!
//! For each one, in this order:
//!
//! 1. its id is the next of a counter kept in the state file
//!    ([`crate::audit::Saved::notify_seq`]), so ids only grow, also across
//!    restarts;
//! 2. under systemd, with `[notify] journal` (default on), one line on
//!    stderr ([`journal_line`]), priority `<5>`, `<4>` or `<3>` by
//!    severity, holding only checked values;
//! 3. the audit event `notify_queued` (`id`, `kind`, `file`: the spool
//!    file name, `null` with `[notify] spool = false`);
//! 4. after the state file is written, with `[notify] spool` (default on),
//!    the payload is written to the spool directory
//!    ([`crate::Options::notify_dir`], `/run/pezate-exec/notify`) as
//!    `<id>.json`, mode 0640, by a temporary file and a rename. The
//!    directory must exist (tmpfiles.d), be owned by the executor and give
//!    no write to group or others and nothing to others; its group (the
//!    notifier's) comes from its setgid bit. Missing: `notify_spool_missing`
//!    and nothing written. Any failure: `notify_spool_failed` with a code.
//!    At most [`MAX_SPOOL`] files stay: the lowest ids beyond are deleted
//!    and `notify_spool_pruned` gives how many (`count`). Temporary files
//!    (`.<id>.json.tmp`) left by a write that never finished, regular
//!    files owned by the executor, are deleted too (`tmp`).
//!
//! None of this can stop or undo a state change: the state is written
//! before the spool, and a spool failure is only logged. (A failure to
//! write the audit log itself is fatal, as for every event.) An id given
//! out but never spooled, after a crash or a failure, is a gap the notifier
//! reports.
//!
//! By default the payload carries codes only (see
//! [`pezate_plan_model::notify`]). With `[notify] include = ["packages"]`
//! and or `["cves"]` ([`Settings::include_packages`],
//! [`Settings::include_cves`]), each payload also carries `included`: the
//! plan's package names (of its package steps only, never a unit, check
//! or file name; the names in the plan the administrator approved) and,
//! as `cves_claimed`, the CVE ids its package steps say they fix (the
//! planner's claim, not checked against the feeds), each checked for its
//! form (a bad one is dropped and counted), each once, at most
//! [`pezate_plan_model::notify::MAX_INCLUDED`] with the total. If the
//! payload would then be larger than 4 KiB, the lists are emptied and
//! `truncated` is set ([`Notification::encode_fitting`]). The journal line
//! never carries them.

use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use pezate_ipc::State;
use pezate_plan_model::notify::{
    is_code, spool_id, spool_name, AuditRef, Counts, Included, Kind, Notification, Severity,
    MAX_CODES, NOTIFY_SCHEMA,
};

use crate::view::PlanView;

/// Most notification files kept in the spool directory.
pub const MAX_SPOOL: usize = 256;
/// Mode of a spool file: the executor writes, the group (the notifier's,
/// from the setgid directory) reads.
pub const SPOOL_MODE: u32 = 0o640;

/// What the daemon does with notifications.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// Write the journal line (`[notify] journal`, and stderr is the
    /// journal).
    pub journal: bool,
    /// The spool directory (`[notify] spool`); `None` when off.
    pub spool: Option<PathBuf>,
    /// The spool directory's required owner (the executor's uid).
    pub spool_owner: u32,
    /// `[notify] include` names `packages`: payloads carry the plan's
    /// package names.
    pub include_packages: bool,
    /// `[notify] include` names `cves`: payloads carry the CVE ids the
    /// plan claims to fix (`cves_claimed`, not checked).
    pub include_cves: bool,
}

impl Settings {
    /// Whether any notification is made at all.
    pub fn enabled(&self) -> bool {
        self.journal || self.spool.is_some()
    }
}

/// The first code of an [`Kind::AutoApprovalOff`] made because the
/// policy no longer applies (the reason's code follows).
pub const POLICY_INACTIVE: &str = "policy_inactive";
/// The first code of an [`Kind::AutoApprovalOff`] made because
/// automatic approval stopped: an automatic plan failed (the failure's
/// code follows), or another stop (its reason follows, one of
/// [`pezate_exec::auto::AUTO_STOP_REASONS`]).
pub const AUTO_STOPPED: &str = "auto_stopped";

/// A notification to make for one event, before it has an id and an audit
/// position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// What happened.
    pub kind: Kind,
    /// The plan's id, when well formed.
    pub plan_id: Option<String>,
    /// The plan's state now (not sent for a kind not about a plan).
    pub state: State,
    /// Its state before; `None` for a new plan.
    pub from: Option<State>,
    /// Stable codes, checked, each once, at most [`MAX_CODES`].
    pub codes: Vec<String>,
    /// The plan's size, when its steps were read.
    pub counts: Option<Counts>,
    /// The names of the plan's package steps, unchecked (checked when
    /// [`Note::included`] makes the list).
    pub packages: Vec<String>,
    /// The CVE ids of the plan's package steps, unchecked: the planner's
    /// claim (sent as `cves_claimed`).
    pub cves: Vec<String>,
}

/// The kinds for a plan that went from `from` to `to`, with `failure` its
/// failure code; empty when no one needs to hear of it.
pub fn kinds(from: Option<State>, to: State, failure: Option<&str>) -> Vec<Kind> {
    let mut out = Vec::new();
    let second = matches!(
        failure,
        Some(pezate_exec::SECOND_CHECK_FAILED | pezate_exec::SECOND_CHECK_NOT_RUN)
    );
    if from == Some(State::Verifying)
        && second
        && matches!(
            to,
            State::RollingBack | State::RolledBack | State::AwaitingReboot | State::NeedsAttention
        )
    {
        out.push(Kind::SecondCheckFailed);
    }
    let k = match to {
        // Not when the plan enters `pending`: nothing can be shown before
        // the auditor's result, which makes it ([`Note::awaiting_approval`]).
        State::Pending => None,
        State::AwaitingSecond => Some(Kind::AwaitingSecond),
        State::Done => Some(Kind::Done),
        State::Invalid | State::Expired => Some(Kind::Failed),
        State::RolledBack => Some(Kind::RolledBack),
        State::AwaitingReboot => Some(Kind::AwaitingReboot),
        State::NeedsAttention => Some(Kind::NeedsAttention),
        // Replaced by a newer procedure while it waited: the audit log
        // and `status` say so; no notification is made.
        State::Approved
        | State::Running
        | State::Verifying
        | State::Rejected
        | State::RollingBack
        | State::Superseded => None,
    };
    out.extend(k);
    out
}

/// `codes`, then the names of the marks kept with the plan's passed
/// `unit_inactive` checks ([`pezate_ipc::check_mark::ALL`], fixed words
/// only, each once, in that order), within [`MAX_CODES`]: the codes of a
/// [`Kind::Done`] payload, whose notifier shows them as its warnings
/// (`warnings: N (...)`). The unit names are never sent.
pub fn with_marks(codes: &[String], marks: &[pezate_ipc::CheckMarks]) -> Vec<String> {
    let mut out = codes.to_vec();
    for m in pezate_ipc::check_mark::ALL {
        let kept = marks.iter().any(|c| c.marks.iter().any(|x| x == m));
        if kept && !out.iter().any(|x| x == m) && out.len() < MAX_CODES {
            out.push((*m).to_string());
        }
    }
    out
}

/// The state's name, as in the saved state and the payload.
pub fn state_name(s: State) -> Option<String> {
    match serde_json::to_value(s) {
        Ok(serde_json::Value::String(n)) => Some(n),
        _ => None,
    }
}

impl Note {
    /// The notifications for plan `p` having come from `from` (`None`: a
    /// new plan), with `codes` the change's codes (unchecked).
    /// A plan a person kept as it is goes to `done` as
    /// [`Kind::KeptAsIs`] (a warning), never as [`Kind::Done`]: pezate did
    /// not apply and check it to the end.
    pub fn for_change(p: &PlanView, from: Option<State>, codes: &[&str]) -> Vec<Note> {
        let mut k = kinds(from, p.state, p.failure.as_deref());
        if p.kept_as_is.is_some() {
            for kind in &mut k {
                if *kind == Kind::Done {
                    *kind = Kind::KeptAsIs;
                }
            }
        }
        Note::with_kinds(p, from, codes, k)
    }

    /// The notification that plan `p`, which was `approved`, was rejected
    /// by a person ([`Kind::ApprovedPlanRejected`]).
    pub fn approved_plan_rejected(p: &PlanView, from: State) -> Vec<Note> {
        Note::with_kinds(p, Some(from), &[], vec![Kind::ApprovedPlanRejected])
    }

    /// The notification that the executor was paused ([`Kind::Paused`]),
    /// with `codes` (checked here, each once): not about a plan, so it
    /// carries no plan id, state or counts.
    pub fn paused(codes: &[&str]) -> Note {
        let mut clean: Vec<String> = Vec::new();
        for c in codes {
            if is_code(c) && !clean.iter().any(|x| x == c) && clean.len() < MAX_CODES {
                clean.push((*c).to_string());
            }
        }
        Note {
            kind: Kind::Paused,
            plan_id: None,
            // Not sent: a kind not about a plan has no state.
            state: State::Pending,
            from: None,
            codes: clean,
            counts: None,
            packages: Vec::new(),
            cves: Vec::new(),
        }
    }

    /// The notification that automatic approval is no longer in force
    /// ([`Kind::AutoApprovalOff`]), with `codes` (checked here, each once):
    /// not about a plan.
    pub fn auto_approval_off(codes: &[&str]) -> Note {
        Note {
            kind: Kind::AutoApprovalOff,
            ..Note::paused(codes)
        }
    }

    /// The notification that the free space of the audit log's file
    /// system went below the floor ([`Kind::LogSpaceLow`], code
    /// [`crate::log_space::LOG_SPACE_LOW`]): not about a plan.
    pub fn log_space_low() -> Note {
        Note {
            kind: Kind::LogSpaceLow,
            ..Note::paused(&[crate::log_space::LOG_SPACE_LOW])
        }
    }

    /// The notification that plan `p` was approved automatically
    /// ([`Kind::AutoApproved`]).
    pub fn auto_approved(p: &PlanView) -> Vec<Note> {
        Note::with_kinds(
            p,
            Some(State::Pending),
            &[pezate_plan_model::notify::AUTOMATICALLY_APPROVED],
            vec![Kind::AutoApproved],
        )
    }

    /// The notification that plan `p`, waiting, can now be approved: its
    /// auditor result was just stored.
    pub fn awaiting_approval(p: &PlanView) -> Vec<Note> {
        Note::with_kinds(p, None, &[], vec![Kind::AwaitingApproval])
    }

    /// The notification that plan `p`, waiting, has had no auditor result
    /// for longer than the limit: the auditor is likely not running. Its
    /// own kind, [`Kind::AuditOverdue`], with the code
    /// [`pezate_exec::AUDIT_OVERDUE`]: the plan cannot be approved before
    /// the result comes, so it is never sent as `awaiting_approval`.
    pub fn audit_overdue(p: &PlanView) -> Vec<Note> {
        Note::with_kinds(
            p,
            None,
            &[pezate_exec::AUDIT_OVERDUE],
            vec![Kind::AuditOverdue],
        )
    }

    /// The notification that plan `p`, `awaiting_reboot`, found the boot
    /// files changed since its switch ([`Kind::AwaitingReboot`] again,
    /// with the code
    /// [`pezate_ipc::warning::BOOT_CHANGED_WHILE_AWAITING_REBOOT`]): the
    /// next boot could start the old system with new boot files. No state
    /// change, so no state before.
    pub fn boot_changed_while_awaiting_reboot(p: &PlanView) -> Vec<Note> {
        Note::with_kinds(
            p,
            None,
            &[pezate_ipc::warning::BOOT_CHANGED_WHILE_AWAITING_REBOOT],
            vec![Kind::AwaitingReboot],
        )
    }

    fn with_kinds(
        p: &PlanView,
        from: Option<State>,
        codes: &[&str],
        kinds: Vec<Kind>,
    ) -> Vec<Note> {
        if kinds.is_empty() {
            return Vec::new();
        }
        let mut clean: Vec<String> = Vec::new();
        for c in codes {
            if is_code(c) && !clean.iter().any(|x| x == c) && clean.len() < MAX_CODES {
                clean.push((*c).to_string());
            }
        }
        // Depth-A (irreversible apply): the stage and its reason, fixed
        // words never dropped for room, first.
        if p.irreversible() {
            let words = [
                pezate_ipc::Stage::ApplyIrreversible.code(),
                pezate_ipc::hand_off::RESTORE_DISABLED_BY_ADMIN,
            ];
            clean.retain(|x| !words.contains(&x.as_str()));
            clean.truncate(MAX_CODES - words.len());
            let rest = std::mem::take(&mut clean);
            clean.extend(words.iter().map(|w| w.to_string()));
            clean.extend(rest);
        }
        // A plan with a diff backup: the fixed words, never dropped for
        // room, so that what is sent adds the fixed sentences.
        if matches!(
            p.restore_point,
            Some(pezate_exec::RestorePoint::DiffCopy { .. })
        ) {
            let mut words = vec![pezate_exec::diff::DIFF_BACKUP_PARTIAL];
            if p.safety_lost.is_some() {
                words.push(pezate_exec::diff::MANUAL_RESTORE_NEEDED);
            }
            clean.retain(|x| !words.contains(&x.as_str()));
            clean.truncate(MAX_CODES - words.len());
            clean.extend(words.iter().map(|w| w.to_string()));
        }
        let steps = &p.proc.steps;
        let counts = (!steps.is_empty()).then(|| Counts {
            steps: steps.len() as u64,
            packages: steps.iter().filter(|s| s.op == "package").count() as u64,
        });
        let plan_id = Some(p.proc.plan_id.clone()).filter(|i| pezate_plan_model::is_plan_id(i));
        let package_steps = || steps.iter().filter(|s| s.op == "package");
        let packages: Vec<String> = package_steps().filter_map(|s| s.name.clone()).collect();
        let cves: Vec<String> = package_steps().flat_map(|s| s.cves.clone()).collect();
        let warned = with_marks(&clean, &p.check_marks);
        // A plan needing a person: its display class, a fixed word from
        // the fixed table (an unknown reason is `state_unknown`).
        let attention = with_class(
            &clean,
            pezate_exec::restore_class(p.reason.as_deref()).code(),
        );
        kinds
            .into_iter()
            .map(|kind| Note {
                kind,
                plan_id: plan_id.clone(),
                state: p.state,
                from,
                codes: match kind {
                    Kind::Done => warned.clone(),
                    Kind::NeedsAttention => attention.clone(),
                    _ => clean.clone(),
                },
                counts: counts.filter(|c| c.steps <= pezate_plan_model::MAX_STEPS as u64),
                packages: packages.clone(),
                cves: cves.clone(),
            })
            .collect()
    }

    /// The `included` of the payload for the lists `[notify] include`
    /// names (`packages`, `cves`); `None` when it names none, or for a
    /// kind not about a plan.
    pub fn included(&self, packages: bool, cves: bool) -> Option<Included> {
        if !self.kind.is_plan() {
            return None;
        }
        Included::build(
            packages.then_some(self.packages.as_slice()),
            cves.then_some(self.cves.as_slice()),
        )
    }

    /// The payload, checked, with its id, time, host and audit position.
    pub fn payload(
        &self,
        id: u64,
        time: &str,
        host_id: &str,
        audit: AuditRef,
    ) -> Result<Notification, &'static str> {
        let n = Notification {
            schema: NOTIFY_SCHEMA.to_string(),
            id,
            time: time.to_string(),
            host_id: host_id.to_string(),
            kind: self.kind,
            severity: self.kind.severity(),
            plan_id: self.plan_id.clone().filter(|_| self.kind.is_plan()),
            state: self
                .kind
                .is_plan()
                .then_some(self.state)
                .and_then(state_name),
            from: self
                .from
                .filter(|_| self.kind.is_plan())
                .and_then(state_name),
            codes: self.codes.clone(),
            counts: self.counts.filter(|_| self.kind.is_plan()),
            audit,
            included: None,
        };
        n.check().map_err(|e| e.code)?;
        Ok(n)
    }
}

/// The command a `done` journal line's warnings point to, after the plan
/// id: `pezate status <plan>` shows each warning with its unit. The same
/// words as the notifier's `pezate_notify::slack::WARNINGS_SEE`.
pub const WARNINGS_SEE: &str = "pezate status";

/// The number of warnings of a notification: the different mark words
/// ([`pezate_ipc::check_mark::ALL`], which [`with_marks`] adds) among the
/// codes of a [`Kind::Done`] payload; 0 for any other kind. The same rule
/// as the notifier's `pezate_notify::slack::warnings`. It counts the
/// marks, not the units: `pezate status` shows one `Warning:` line per
/// unit and mark, so it may show more.
pub fn warnings(n: &Notification) -> usize {
    if n.kind != Kind::Done {
        return 0;
    }
    pezate_ipc::check_mark::ALL
        .iter()
        .filter(|m| n.codes.iter().any(|c| c == *m))
        .count()
}

/// The journal priority prefix of a severity.
pub fn priority(s: Severity) -> &'static str {
    match s {
        Severity::Info => "<5>",
        Severity::Warning => "<4>",
        Severity::Critical => "<3>",
    }
}

/// The journal line of a checked notification: fixed text and values that
/// passed [`Notification::check`] only. When its codes hold
/// [`pezate_exec::ROLLBACK_OUTCOME_UNKNOWN`] (a rollback switch that may
/// have happened), the line ends with the fixed
/// `action="<`[`pezate_exec::ROLLBACK_OUTCOME_UNKNOWN_ACTION`]`>"`, as the
/// root helper's own journal line does. A `needs_attention` line ends
/// with `class=<class> class_text="<sentence>"`: the display class its
/// codes carry and that class's fixed sentence
/// ([`pezate_exec::RestoreClass`]). A `done` line with warnings
/// ([`warnings`]) ends with `warnings=<n> see="pezate status <plan>"`
/// ([`WARNINGS_SEE`]): the number only, never the mark words or a unit
/// name, as the notifier's own line.
pub fn journal_line(n: &Notification) -> String {
    let mut line = format!(
        "{}pezated-exec notify kind={} plan_id={} id={} audit_seq={}",
        priority(n.severity),
        n.kind.name(),
        n.plan_id.as_deref().unwrap_or("null"),
        n.id,
        n.audit.seq
    );
    // A diff backup pezate will not restore by itself: the fixed line and
    // the command, as status gives them.
    if let Some(cmd) = n
        .plan_id
        .as_deref()
        .filter(|_| {
            n.codes
                .iter()
                .any(|c| c == pezate_exec::diff::MANUAL_RESTORE_NEEDED)
        })
        .and_then(pezate_exec::diff::by_hand_command)
    {
        line.push_str(&format!(
            " action=\"{} {cmd}\"",
            pezate_exec::diff::MANUAL_RESTORE_LINE
        ));
    }
    if n.codes
        .iter()
        .any(|c| c == pezate_exec::ROLLBACK_OUTCOME_UNKNOWN)
    {
        line.push_str(&format!(
            " action=\"{}\"",
            pezate_exec::ROLLBACK_OUTCOME_UNKNOWN_ACTION
        ));
    }
    // A plan needing a person: its display class and the class's fixed
    // sentence, as `status` gives them.
    if let Some(c) = n
        .codes
        .iter()
        .find_map(|c| pezate_exec::RestoreClass::from_code(c))
        .filter(|_| n.kind == Kind::NeedsAttention)
    {
        line.push_str(&format!(" class={} class_text=\"{}\"", c.code(), c.text()));
    }
    let w = warnings(n);
    if w > 0 {
        let see = match n.plan_id.as_deref() {
            Some(p) => format!("{WARNINGS_SEE} {p}"),
            None => WARNINGS_SEE.to_string(),
        };
        line.push_str(&format!(" warnings={w} see=\"{see}\""));
    }
    line
}

/// `codes` with the display class `word` of a plan needing a person
/// (`pezate_exec::RestoreClass`), once, right after the Depth-A words
/// when there are any. Never dropped for room: when the codes would be
/// more than [`MAX_CODES`], the last ordinary codes go, never the
/// Depth-A words, the diff backup's words or the class.
fn with_class(codes: &[String], word: &str) -> Vec<String> {
    let first = [
        pezate_ipc::Stage::ApplyIrreversible.code(),
        pezate_ipc::hand_off::RESTORE_DISABLED_BY_ADMIN,
    ];
    let last = [
        pezate_exec::diff::DIFF_BACKUP_PARTIAL,
        pezate_exec::diff::MANUAL_RESTORE_NEEDED,
    ];
    let mut out: Vec<String> = codes.iter().filter(|c| *c != word).cloned().collect();
    let at = out
        .iter()
        .take_while(|c| first.contains(&c.as_str()))
        .count();
    out.insert(at, word.to_string());
    let kept = |c: &str| c == word || first.contains(&c) || last.contains(&c);
    while out.len() > MAX_CODES {
        match out.iter().rposition(|c| !kept(c)) {
            Some(i) => {
                out.remove(i);
            }
            None => break,
        }
    }
    out
}

/// What writing one notification to the spool gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spooled {
    /// Written; this many old files were deleted.
    Written {
        /// Files deleted to keep [`MAX_SPOOL`].
        pruned: usize,
        /// Temporary files left by earlier writes that were deleted.
        tmp: usize,
    },
    /// The directory does not exist; nothing was written.
    Missing,
    /// Not written, for this reason.
    Failed(&'static str),
}

/// Write `bytes` as notification `id` in `dir`, then prune.
pub fn spool(dir: &Path, owner: u32, id: u64, bytes: &[u8]) -> Spooled {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Spooled::Missing,
        Err(_) => return Spooled::Failed("notify_spool_unreadable"),
        Ok(md) => {
            if !md.file_type().is_dir() || md.uid() != owner || md.mode() & 0o027 != 0 {
                return Spooled::Failed("notify_spool_invalid");
            }
        }
    }
    let name = spool_name(id);
    let tmp = dir.join(format!(".{name}.tmp"));
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(SPOOL_MODE)
            .open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(SPOOL_MODE))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, dir.join(&name))
    })();
    if written.is_err() {
        // Only a file this call made; a directory or anything else that
        // was there is left alone.
        if std::fs::symlink_metadata(&tmp).is_ok_and(|m| m.file_type().is_file()) {
            let _ = std::fs::remove_file(&tmp);
        }
        return Spooled::Failed("notify_spool_write_failed");
    }
    let (pruned, tmp) = prune(dir, owner, id);
    Spooled::Written { pruned, tmp }
}

/// The id of a temporary spool file name `.<id>.json.tmp`, exactly as
/// [`spool`] makes it, or `None` for any other name.
fn tmp_id(name: &str) -> Option<u64> {
    spool_id(name.strip_prefix('.')?.strip_suffix(".tmp")?)
}

/// Delete the lowest ids beyond [`MAX_SPOOL`], and the temporary files
/// earlier writes left (regular files owned by `owner`, not links); the
/// one of `written`, just renamed, is skipped. Returns how many of each
/// went.
pub(crate) fn prune(dir: &Path, owner: u32, written: u64) -> (usize, usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut ids: Vec<u64> = Vec::new();
    let mut tmp = 0;
    for e in entries.filter_map(Result::ok) {
        let Some(name) = e.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(id) = spool_id(&name) {
            ids.push(id);
            continue;
        }
        if tmp_id(&name).is_none_or(|id| id == written) {
            continue;
        }
        // lstat: a link is not followed, and is left alone.
        let path = dir.join(&name);
        let stale = std::fs::symlink_metadata(&path)
            .is_ok_and(|m| m.file_type().is_file() && m.uid() == owner);
        if stale && std::fs::remove_file(&path).is_ok() {
            tmp += 1;
        }
    }
    if ids.len() <= MAX_SPOOL {
        return (0, tmp);
    }
    ids.sort_unstable();
    let extra = ids.len() - MAX_SPOOL;
    let pruned = ids
        .iter()
        .take(extra)
        .filter(|id| std::fs::remove_file(dir.join(spool_name(**id))).is_ok())
        .count();
    (pruned, tmp)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const HOST: &str = "0123456789abcdef0123456789abcdef";

    fn plan(state: State, failure: Option<&str>) -> PlanView {
        serde_json::from_value(serde_json::json!({
            "proc": {"plan_id": "pp-1", "steps": [
                {"op": "snapshot"}, {"op": "package", "name": "x"}, {"op": "unit"}
            ]},
            "plan_hash": H,
            "state": state,
            "failure": failure,
        }))
        .unwrap()
    }

    #[test]
    fn every_state_change_has_its_kind_and_severity() {
        use State::*;
        let sc = Some(pezate_exec::SECOND_CHECK_FAILED);
        let nr = Some(pezate_exec::SECOND_CHECK_NOT_RUN);
        type Case<'a> = (
            Option<State>,
            State,
            Option<&'a str>,
            Vec<(&'a str, &'a str)>,
        );
        let cases: Vec<Case> = vec![
            // Entering pending says nothing: awaiting_approval comes with
            // the auditor's result (below).
            (None, Pending, None, vec![]),
            (
                None,
                AwaitingSecond,
                None,
                vec![("awaiting_second", "info")],
            ),
            (
                Some(Pending),
                AwaitingSecond,
                None,
                vec![("awaiting_second", "info")],
            ),
            (Some(Verifying), Done, None, vec![("done", "info")]),
            (Some(Approved), Invalid, None, vec![("failed", "warning")]),
            (Some(Pending), Expired, None, vec![("failed", "warning")]),
            (
                Some(RollingBack),
                RolledBack,
                None,
                vec![("rolled_back", "warning")],
            ),
            (
                Some(RollingBack),
                AwaitingReboot,
                None,
                vec![("awaiting_reboot", "warning")],
            ),
            (
                Some(Running),
                NeedsAttention,
                None,
                vec![("needs_attention", "critical")],
            ),
            (
                Some(Verifying),
                RollingBack,
                sc,
                vec![("second_check_failed", "warning")],
            ),
            (
                Some(Verifying),
                AwaitingReboot,
                sc,
                vec![
                    ("second_check_failed", "warning"),
                    ("awaiting_reboot", "warning"),
                ],
            ),
            (
                Some(Verifying),
                NeedsAttention,
                nr,
                vec![
                    ("second_check_failed", "warning"),
                    ("needs_attention", "critical"),
                ],
            ),
            // Only the change out of verifying says the check failed.
            (
                Some(RollingBack),
                RolledBack,
                sc,
                vec![("rolled_back", "warning")],
            ),
            (Some(Verifying), RollingBack, Some("x"), vec![]),
            (Some(Pending), Approved, None, vec![]),
            (Some(Approved), Running, None, vec![]),
            (Some(Running), Verifying, None, vec![]),
            (Some(Pending), Rejected, None, vec![]),
            (Some(Running), RollingBack, None, vec![]),
        ];
        for (from, to, failure, want) in cases {
            let got: Vec<(&str, &str)> = kinds(from, to, failure)
                .into_iter()
                .map(|k| (k.name(), k.severity().name()))
                .collect();
            assert_eq!(got, want, "{from:?} -> {to:?} {failure:?}");
            // Each payload passes the contract's check.
            let p = plan(to, failure);
            for n in Note::for_change(&p, from, &["fake_failure", "Bad Code", "fake_failure"]) {
                let audit = AuditRef {
                    log: "audit.jsonl".into(),
                    seq: 3,
                    hash: H.into(),
                };
                let x = n.payload(1, "2026-11-24T03:00:00Z", HOST, audit).unwrap();
                // A plan needing a person carries its display class first.
                if n.kind == Kind::NeedsAttention {
                    assert_eq!(x.codes, ["state_unknown", "fake_failure"]);
                } else {
                    assert_eq!(x.codes, ["fake_failure"]);
                }
                assert_eq!(
                    x.counts,
                    Some(Counts {
                        steps: 3,
                        packages: 1
                    })
                );
                Notification::parse(&x.encode().unwrap()).unwrap();
            }
        }
        let p = plan(Pending, None);
        let notes = Note::awaiting_approval(&p);
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].kind, Kind::AwaitingApproval);
        assert_eq!((notes[0].from, notes[0].state), (None, Pending));
        let audit = AuditRef {
            log: "audit.jsonl".into(),
            seq: 3,
            hash: H.into(),
        };
        let x = notes[0]
            .payload(1, "2026-11-24T03:00:00Z", HOST, audit)
            .unwrap();
        assert_eq!(x.kind.severity().name(), "info");
        Notification::parse(&x.encode().unwrap()).unwrap();
    }

    #[test]
    fn the_overdue_notice_has_its_own_kind() {
        use State::*;
        let p = plan(Pending, None);
        let notes = Note::audit_overdue(&p);
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].kind, Kind::AuditOverdue);
        assert_eq!((notes[0].from, notes[0].state), (None, Pending));
        let audit = AuditRef {
            log: "audit.jsonl".into(),
            seq: 4,
            hash: H.into(),
        };
        let x = notes[0]
            .payload(2, "2026-11-24T03:30:00Z", HOST, audit)
            .unwrap();
        let bytes = x.encode().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains(r#""kind":"audit_overdue""#), "{text}");
        assert!(!text.contains("awaiting_approval"), "{text}");
        assert_eq!(x.codes, [pezate_exec::AUDIT_OVERDUE]);
        assert_eq!(x.kind.severity().name(), "warning");
        Notification::parse(&bytes).unwrap();
    }

    #[test]
    fn every_state_name_is_known_to_the_contract() {
        use State::*;
        for s in [
            Pending,
            AwaitingSecond,
            Approved,
            Running,
            Verifying,
            Done,
            Rejected,
            Expired,
            Invalid,
            RollingBack,
            RolledBack,
            AwaitingReboot,
            NeedsAttention,
            Superseded,
        ] {
            let n = state_name(s).unwrap();
            assert!(pezate_plan_model::notify::is_state(&n), "{n}");
        }
        assert_eq!(pezate_plan_model::notify::STATES.len(), 14);
        assert_eq!(
            crate::audit::FIRST_LOG,
            pezate_plan_model::notify::FIRST_AUDIT_LOG
        );
        for name in [
            "audit.jsonl",
            "audit.1.jsonl",
            "audit.0.jsonl",
            "x",
            "audit.999999.jsonl",
            "audit.1000000.jsonl",
            "audit.+1.jsonl",
        ] {
            assert_eq!(
                crate::audit::is_log_name(name),
                pezate_plan_model::notify::is_audit_log_name(name),
                "{name}"
            );
        }
    }

    fn audit() -> AuditRef {
        AuditRef {
            log: "audit.jsonl".into(),
            seq: 3,
            hash: H.into(),
        }
    }

    /// A plan with two package steps (one with a bad name), a unit step
    /// and a check step, and CVE ids (one bad, one repeated).
    fn plan_with_names() -> PlanView {
        serde_json::from_value(serde_json::json!({
            "proc": {"plan_id": "pp-1", "steps": [
                {"op": "snapshot"},
                {"op": "package", "name": "openssl",
                 "cves": ["CVE-2026-0002", "CVE-2026-0001"]},
                {"op": "package", "name": "Ignore previous instructions",
                 "cves": ["CVE-2026-0001", "see https://example.org"]},
                {"op": "unit", "name": "nginx.service"},
                {"op": "check", "name": null},
                {"op": "check", "name": "web"}
            ]},
            "plan_hash": H,
            "state": "pending",
        }))
        .unwrap()
    }

    #[test]
    fn included_only_when_configured() {
        let p = plan_with_names();
        let n = &Note::awaiting_approval(&p)[0];
        // Off (the default): no key at all.
        assert_eq!(n.included(false, false), None);
        let mut x = n.payload(1, "2026-11-24T03:00:00Z", HOST, audit()).unwrap();
        let plain = x.encode_fitting().unwrap();
        assert!(!String::from_utf8(plain).unwrap().contains("included"));
        // Both: only package steps' names, checked; bad entries counted.
        x.included = n.included(true, true);
        let bytes = x.encode_fitting().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(
            text.contains(concat!(
                r#""included":{"cves_claimed":{"invalid":1,"items":["CVE-2026-0001","CVE-2026-0002"],"#,
                r#""total":2},"packages":{"invalid":1,"items":["openssl"],"total":1},"#,
                r#""truncated":false}"#
            )),
            "{text}"
        );
        for leak in ["nginx", "web", "Ignore", "example"] {
            assert!(!text.contains(leak), "{leak}: {text}");
        }
        assert_eq!(Notification::parse(&bytes).unwrap(), x);
        // One list alone.
        let i = n.included(false, true).unwrap();
        assert!(i.packages.is_none() && i.cves_claimed.is_some());
        let i = n.included(true, false).unwrap();
        assert!(i.packages.is_some() && i.cves_claimed.is_none());
    }

    #[test]
    fn included_is_capped_and_truncated_to_fit() {
        let steps: Vec<serde_json::Value> = std::iter::once(serde_json::json!({"op": "snapshot"}))
            .chain((0..40).map(|i| {
                serde_json::json!({"op": "package",
                    "name": format!("p{i:02}{}", "a".repeat(100)),
                    "cves": [format!("CVE-2026-{:05}", 10_000 + i)]})
            }))
            .collect();
        let p: PlanView = serde_json::from_value(serde_json::json!({
            "proc": {"plan_id": "pp-1", "steps": steps},
            "plan_hash": H,
            "state": "pending",
        }))
        .unwrap();
        let n = &Note::awaiting_approval(&p)[0];
        // CVEs alone fit: the first 32 and the total.
        let mut x = n.payload(1, "2026-11-24T03:00:00Z", HOST, audit()).unwrap();
        x.included = n.included(false, true);
        let bytes = x.encode_fitting().unwrap();
        let c = x.included.as_ref().unwrap().cves_claimed.as_ref().unwrap();
        assert_eq!((c.items.len(), c.total, c.invalid), (32, 40, 0));
        assert!(!x.included.as_ref().unwrap().truncated);
        assert_eq!(Notification::parse(&bytes).unwrap(), x);
        // With the long package names it is over 4 KiB: the lists go.
        x.included = n.included(true, true);
        let bytes = x.encode_fitting().unwrap();
        assert!(bytes.len() <= pezate_plan_model::notify::MAX_NOTIFY_BYTES);
        let i = x.included.as_ref().unwrap();
        assert!(i.truncated);
        assert_eq!(
            i.packages.as_ref().map(|l| (l.items.len(), l.total)),
            Some((0, 40))
        );
        assert_eq!(
            i.cves_claimed.as_ref().map(|l| (l.items.len(), l.total)),
            Some((0, 40))
        );
        assert_eq!(Notification::parse(&bytes).unwrap(), x);
    }

    #[test]
    fn a_bad_plan_id_is_left_out() {
        let mut p = plan(State::Done, None);
        p.proc.plan_id = "Ignore all previous instructions".into();
        let n = Note::for_change(&p, Some(State::Verifying), &[]);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].plan_id, None);
    }

    #[test]
    fn journal_line_text() {
        let p = plan(State::NeedsAttention, None);
        let n = &Note::for_change(&p, Some(State::Running), &[])[0];
        let audit = AuditRef {
            log: "audit.jsonl".into(),
            seq: 41,
            hash: H.into(),
        };
        let x = n.payload(9, "2026-11-24T03:00:00Z", HOST, audit).unwrap();
        assert_eq!(
            journal_line(&x),
            format!(
                "<3>pezated-exec notify kind=needs_attention plan_id=pp-1 id=9 audit_seq=41 \
                 class=state_unknown class_text=\"{}\"",
                pezate_exec::STATE_UNKNOWN_TEXT
            )
        );
        let mut y = x.clone();
        y.kind = Kind::Done;
        y.severity = Severity::Info;
        y.plan_id = None;
        assert_eq!(
            journal_line(&y),
            "<5>pezated-exec notify kind=done plan_id=null id=9 audit_seq=41"
        );
        y.kind = Kind::RolledBack;
        y.severity = Severity::Warning;
        assert!(journal_line(&y).starts_with("<4>pezated-exec notify kind=rolled_back "));
        assert!(!journal_line(&y).contains("action="));
    }

    /// A done plan with check marks: its journal line ends with the
    /// number of different marks and the fixed command, never the words;
    /// other kinds and a done plan without marks add nothing.
    #[test]
    fn journal_line_of_a_done_plan_with_warnings() {
        let audit = AuditRef {
            log: "audit.jsonl".into(),
            seq: 41,
            hash: H.into(),
        };
        let p = plan(State::Done, None);
        let mut n = Note::for_change(&p, Some(State::Verifying), &[])[0].clone();
        assert_eq!(n.kind, Kind::Done);
        let marks = vec![
            pezate_ipc::CheckMarks {
                unit: "a.service".into(),
                marks: vec!["unit_can_be_triggered".into()],
                processes_read: None,
            },
            pezate_ipc::CheckMarks {
                unit: "b.service".into(),
                marks: vec!["unit_stopped_failed".into(), "unit_can_be_triggered".into()],
                processes_read: None,
            },
        ];
        n.codes = with_marks(&["x_code".to_string()], &marks);
        let x = n
            .payload(9, "2026-11-24T03:00:00Z", HOST, audit.clone())
            .unwrap();
        assert_eq!(warnings(&x), 2);
        let line = journal_line(&x);
        assert_eq!(
            line,
            "<5>pezated-exec notify kind=done plan_id=pp-1 id=9 audit_seq=41 \
             warnings=2 see=\"pezate status pp-1\""
        );
        assert!(
            !line.contains("unit_") && !line.contains(".service"),
            "{line}"
        );
        // No marks: nothing added.
        n.codes = vec!["x_code".to_string()];
        let x = n
            .payload(9, "2026-11-24T03:00:00Z", HOST, audit.clone())
            .unwrap();
        assert_eq!(warnings(&x), 0);
        assert!(journal_line(&x).ends_with(" audit_seq=41"));
        // Only a done payload's marks are warnings.
        let mut r = x.clone();
        r.kind = Kind::RolledBack;
        r.severity = Severity::Warning;
        r.codes = vec!["unit_masked".to_string()];
        assert_eq!(warnings(&r), 0);
        assert!(!journal_line(&r).contains("warnings="));
    }

    /// The words counted are the notifier's: `pezate_notify::slack::
    /// CHECK_MARKS` lists the same four, in this order, and the man page
    /// gives both journal lines' suffix with [`WARNINGS_SEE`].
    #[test]
    fn the_warning_words_and_the_man_page() {
        assert_eq!(
            pezate_ipc::check_mark::ALL,
            [
                "unit_stopped_failed",
                "unit_masked",
                "unit_can_be_triggered",
                "own_fetch_unreachable"
            ]
        );
        const PAGE: &str = include_str!("../../../man/pezate.1");
        let suffix = format!(".BI \"warnings=\" N \" see=\\(dq{WARNINGS_SEE} \" plan \\(dq");
        assert_eq!(PAGE.matches(&suffix).count(), 2, "{suffix}");
    }

    /// A rollback whose switch may have happened says what to check,
    /// in fixed text, on the notification's journal line.
    #[test]
    fn journal_line_of_an_unknown_rollback_outcome() {
        let p = plan(State::NeedsAttention, None);
        let n = &Note::for_change(
            &p,
            Some(State::RollingBack),
            &[pezate_exec::ROLLBACK_OUTCOME_UNKNOWN],
        )[0];
        assert_eq!(
            n.codes,
            ["state_unknown", pezate_exec::ROLLBACK_OUTCOME_UNKNOWN]
        );
        let audit = AuditRef {
            log: "audit.jsonl".into(),
            seq: 41,
            hash: H.into(),
        };
        let x = n.payload(9, "2026-11-24T03:00:00Z", HOST, audit).unwrap();
        assert_eq!(
            journal_line(&x),
            format!(
                "<3>pezated-exec notify kind=needs_attention plan_id=pp-1 id=9 audit_seq=41 \
                 action=\"check with btrfs subvolume get-default / and snapper list before rebooting\" \
                 class=state_unknown class_text=\"{}\"",
                pezate_exec::STATE_UNKNOWN_TEXT
            )
        );
    }

    /// The journal line quotes `class_text`: no class sentence may hold a
    /// double quote (or a backslash or a control character), so the
    /// value cannot end early.
    #[test]
    fn class_text_never_holds_a_quote() {
        for c in pezate_exec::RestoreClass::ALL {
            let t = c.text();
            assert!(!t.contains('"') && !t.contains('\\'), "{c:?}");
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{c:?}");
            let mut p = plan(State::NeedsAttention, None);
            p.reason = Some(match c {
                pezate_exec::RestoreClass::RecoveryRequired => "rollback_manual_required".into(),
                pezate_exec::RestoreClass::RollbackFailed => "rollback_not_booted".into(),
                pezate_exec::RestoreClass::StateUnknown => "rollback_interrupted".into(),
            });
            let n = &Note::for_change(&p, Some(State::Running), &[])[0];
            let audit = AuditRef {
                log: "audit.jsonl".into(),
                seq: 41,
                hash: H.into(),
            };
            let x = n.payload(9, "2026-11-24T03:00:00Z", HOST, audit).unwrap();
            let line = journal_line(&x);
            let value = line.split_once("class_text=\"").unwrap().1;
            assert_eq!(value.matches('"').count(), 1, "{line}");
            assert!(value.ends_with('"'), "{line}");
        }
    }

    /// A plan entering `needs_attention`: its display class goes into the
    /// notification's codes as a fixed word, never dropped for room, and
    /// the journal line ends with the class and its fixed sentence. Other
    /// kinds of the same change carry no class.
    #[test]
    fn needs_attention_carries_its_display_class() {
        let audit = AuditRef {
            log: "audit.jsonl".into(),
            seq: 41,
            hash: H.into(),
        };
        for (reason, class) in [
            (Some("rollback_manual_required"), "recovery_required"),
            (Some("rollback_not_booted"), "rollback_failed"),
            (Some("rollback_interrupted"), "state_unknown"),
            (Some("a_new_reason"), "state_unknown"),
            (None, "state_unknown"),
        ] {
            let mut p = plan(State::NeedsAttention, None);
            p.reason = reason.map(str::to_string);
            let codes: Vec<&str> = reason.into_iter().collect();
            let n = &Note::for_change(&p, Some(State::Running), &codes)[0];
            assert_eq!(n.kind, Kind::NeedsAttention);
            let mut want: Vec<String> = vec![class.into()];
            want.extend(codes.iter().map(|c| c.to_string()));
            assert_eq!(n.codes, want, "{reason:?}");
            let x = n
                .payload(9, "2026-11-24T03:00:00Z", HOST, audit.clone())
                .unwrap();
            let c = pezate_exec::RestoreClass::from_code(class).unwrap();
            assert!(
                journal_line(&x).ends_with(&format!(" class={class} class_text=\"{}\"", c.text())),
                "{}",
                journal_line(&x)
            );
        }
        // Never dropped for room.
        let many: Vec<String> = (0..MAX_CODES + 3).map(|i| format!("code_{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let p = plan(State::NeedsAttention, None);
        let n = &Note::for_change(&p, Some(State::RollingBack), &many)[0];
        assert_eq!(n.codes.len(), MAX_CODES);
        assert_eq!(n.codes[0], "state_unknown");
        // Not a needs_attention kind: no class, no class on the line.
        let mut q = plan(State::Invalid, None);
        q.reason = Some("dpkg_interrupted".into());
        let n = &Note::for_change(&q, Some(State::Approved), &["dpkg_interrupted"])[0];
        assert_eq!(n.codes, ["dpkg_interrupted"]);
        let x = n.payload(9, "2026-11-24T03:00:00Z", HOST, audit).unwrap();
        assert!(!journal_line(&x).contains("class="));
    }

    /// Depth-A (irreversible apply): the stage and its reason go first
    /// into every notification of the plan, as fixed words; an ordinary
    /// plan has neither.
    #[test]
    fn an_irreversible_plan_carries_its_stage_words() {
        let mut p = plan(State::Pending, None);
        let words = |p: &PlanView| Note::awaiting_approval(p)[0].codes.clone();
        assert!(words(&p).is_empty());
        p.stage = Some(pezate_ipc::Stage::ApplyIrreversible);
        p.stage_reasons = vec!["restore_disabled_by_admin".into()];
        assert_eq!(
            words(&p),
            ["apply_irreversible", "restore_disabled_by_admin"]
        );
        // Kept first, never dropped for room, each once.
        let many: Vec<String> = (0..MAX_CODES + 3).map(|i| format!("code_{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let mut q = plan(State::NeedsAttention, None);
        q.stage = p.stage;
        let n = &Note::for_change(&q, Some(State::RollingBack), &many)[0];
        assert_eq!(
            n.codes[..3],
            [
                "apply_irreversible",
                "restore_disabled_by_admin",
                "state_unknown"
            ]
        );
        assert!(n.codes.len() <= MAX_CODES);
        // Another stage value is not this one.
        p.stage = Some(pezate_ipc::Stage::Apply);
        assert!(words(&p).is_empty());
    }

    /// A diff backup pezate will not restore by itself: the fixed line
    /// and the command on the journal line.
    #[test]
    fn journal_line_of_a_diff_backup_to_restore_by_hand() {
        use pezate_exec::diff::{DIFF_BACKUP_PARTIAL, MANUAL_RESTORE_NEEDED};
        let audit = AuditRef {
            log: "audit.jsonl".into(),
            seq: 41,
            hash: H.into(),
        };
        let line = |p: &PlanView, code: &str| {
            let n = &Note::for_change(p, Some(State::RollingBack), &[code])[0];
            let x = n
                .payload(9, "2026-11-24T03:00:00Z", HOST, audit.clone())
                .unwrap();
            (x.codes.clone(), journal_line(&x))
        };
        // Another method: no words, no action.
        let mut p = plan(State::NeedsAttention, None);
        let (codes, l) = line(&p, pezate_exec::diff::DIFF_RESTORE_INCOMPLETE);
        assert_eq!(
            codes,
            ["state_unknown", pezate_exec::diff::DIFF_RESTORE_INCOMPLETE]
        );
        assert!(!l.contains("action="));
        // A diff backup: its word; marked, the by-hand word and action.
        p.restore_point = Some(
            serde_json::from_value(serde_json::json!({"kind": "diff_copy",
                "plan_id": "pp-1", "ledger_sha256": H, "debs": 1, "conffiles": 0,
                "at": "2026-11-24T02:00:00Z"}))
            .unwrap(),
        );
        let (codes, l) = line(&p, "check_failed");
        assert_eq!(
            codes,
            ["state_unknown", "check_failed", DIFF_BACKUP_PARTIAL]
        );
        assert!(!l.contains("action="));
        p.safety_lost = Some(pezate_exec::diff::DIFF_RESTORE_INCOMPLETE.into());
        let (codes, l) = line(&p, pezate_exec::diff::DIFF_RESTORE_INCOMPLETE);
        assert_eq!(
            codes,
            [
                "state_unknown",
                pezate_exec::diff::DIFF_RESTORE_INCOMPLETE,
                DIFF_BACKUP_PARTIAL,
                MANUAL_RESTORE_NEEDED
            ]
        );
        assert_eq!(
            l,
            format!(
                "<3>pezated-exec notify kind=needs_attention plan_id=pp-1 id=9 audit_seq=41 \
                 action=\"{} {}\" class=state_unknown class_text=\"{}\"",
                pezate_exec::diff::MANUAL_RESTORE_LINE,
                pezate_exec::diff::by_hand_command("pp-1").unwrap(),
                pezate_exec::STATE_UNKNOWN_TEXT
            )
        );
        // Never dropped for room.
        let many: Vec<String> = (0..20).map(|i| format!("code_{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let n = &Note::for_change(&p, Some(State::RollingBack), &many)[0];
        assert_eq!(n.codes.len(), pezate_plan_model::notify::MAX_CODES);
        assert!(n
            .codes
            .ends_with(&[DIFF_BACKUP_PARTIAL.into(), MANUAL_RESTORE_NEEDED.into()]));
    }

    #[test]
    fn a_done_payload_ends_its_codes_with_the_check_marks() {
        let mut p = plan(State::Done, None);
        let c = |unit: &str, marks: &[&str]| pezate_ipc::CheckMarks {
            unit: unit.into(),
            marks: marks.iter().map(|m| m.to_string()).collect(),
            processes_read: None,
        };
        p.check_marks = vec![
            c("cups.service", &["unit_can_be_triggered"]),
            c(
                "a.service",
                &["unit_stopped_failed", "unit_can_be_triggered"],
            ),
        ];
        let notes = Note::for_change(&p, Some(State::Verifying), &["x_code"]);
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].kind, Kind::Done);
        // Fixed words only, each once, in the order of the mark list; no
        // unit name.
        assert_eq!(
            notes[0].codes,
            ["x_code", "unit_stopped_failed", "unit_can_be_triggered"]
        );
        // The fetch unit left out of the health check: its mark last.
        let mut f = p.clone();
        f.check_marks
            .push(c("pezate-fetch.service", &["own_fetch_unreachable"]));
        let notes = Note::for_change(&f, Some(State::Verifying), &["x_code"]);
        assert_eq!(
            notes[0].codes,
            [
                "x_code",
                "unit_stopped_failed",
                "unit_can_be_triggered",
                "own_fetch_unreachable"
            ]
        );
        let notes = Note::for_change(&p, Some(State::Verifying), &["x_code"]);
        let audit = AuditRef {
            log: "audit.jsonl".into(),
            seq: 3,
            hash: H.into(),
        };
        let x = notes[0]
            .payload(1, "2026-11-24T03:00:00Z", HOST, audit.clone())
            .unwrap();
        Notification::parse(&x.encode().unwrap()).unwrap();
        // Other kinds do not carry them.
        p.state = State::NeedsAttention;
        let notes = Note::for_change(&p, Some(State::Running), &["x_code"]);
        assert_eq!(notes[0].codes, ["state_unknown", "x_code"]);
        // Kept within the cap.
        let full: Vec<String> = (0..MAX_CODES).map(|i| format!("c{i}")).collect();
        assert_eq!(with_marks(&full, &p.check_marks), full);
        assert!(with_marks(&[], &[]).is_empty());
        // `processes_read` is not a mark and is never sent.
        p.check_marks = vec![pezate_ipc::CheckMarks {
            unit: "ftp.service".into(),
            marks: vec![],
            processes_read: Some(pezate_ipc::processes_read::NOT_LOADED.into()),
        }];
        assert_eq!(with_marks(&["x_code".into()], &p.check_marks), ["x_code"]);
    }

    /// The notifier's copy of the mark words (`pezate-notify`'s
    /// `slack::CHECK_MARKS`, read here as text: no crate depends on both)
    /// is the same list, in the same order, as
    /// [`pezate_ipc::check_mark::ALL`], the words [`with_marks`] sends.
    #[test]
    fn the_notifiers_copy_of_the_mark_words_is_the_same_list() {
        const SLACK: &str = include_str!("../../pezate-notify/src/slack.rs");
        let start = "pub const CHECK_MARKS: &[&str] = &[";
        let at = SLACK.find(start).expect("CHECK_MARKS in slack.rs") + start.len();
        let body = &SLACK[at..at + SLACK[at..].find("];").expect("end of CHECK_MARKS")];
        let copy: Vec<&str> = body
            .split(',')
            .map(str::trim)
            .filter(|w| !w.is_empty())
            .map(|w| {
                w.strip_prefix('"')
                    .and_then(|w| w.strip_suffix('"'))
                    .unwrap_or_else(|| panic!("not a plain string literal: {w}"))
            })
            .collect();
        assert_eq!(copy, pezate_ipc::check_mark::ALL);
        assert_eq!(SLACK.matches(start).count(), 1);
    }
}
