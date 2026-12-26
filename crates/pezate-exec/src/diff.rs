// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's side of the `diff-backup` restore method (see "The diff
//! backup" in the crate documentation): what it measures and shows before
//! approval, the checks just before and just after the apply, and how it
//! reads the root helper's results. Nothing here decides for the helper:
//! the helper checks every rule again, as root, and refuses on its own.

use std::collections::BTreeSet;

use pezate_approval::record::{DiffCover, DIFF_SCOPE_PARTIAL};
pub use pezate_plan_input::diff::classify::{self, Facts};
pub use pezate_plan_input::diff::codes::{self, Group};
pub use pezate_plan_input::diff::result::{self, RestoreResult, SaveResult};
pub use pezate_plan_input::diff::{
    by_hand_command, notice_sha256, notice_sha256_for, notice_text, DIFF_BACKUP_PARTIAL,
    DPKG_STOPPED_LINE, HELPER, MANUAL_RESTORE_LINE, MANUAL_RESTORE_NEEDED, NOTICE,
    RESTORE_UNIT_PREFIX, ROLLED_BACK, SAVE_UNIT_PREFIX, SNAPSHOT_AVAILABLE_NOTICE,
};
use pezate_plan_model::{Procedure, Step};

use crate::{Packages, Resolution, State};

/// A procedure that holds a diff copy, as `status` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffSeen {
    /// The procedure.
    pub plan_id: String,
    /// Its state.
    pub state: State,
    /// When the copy was taken, from the executor's clock.
    pub copied_at: String,
    /// The mark's detail, when marked: pezate will not restore it; a
    /// person runs [`by_hand_command`].
    pub safety_lost: Option<String>,
    /// The `drift:` lines kept with it.
    pub drift: Vec<String>,
}

/// Whether `seen` is one a person restores by hand: marked, and not
/// rolled back.
pub fn manual_restore_needed(seen: &DiffSeen) -> bool {
    seen.safety_lost.is_some() && seen.state != State::RolledBack
}

/// The day (UTC) until which the copy taken at `copied_at` can be
/// restored: its time plus the helper's fixed seven days.
pub fn kept_until(copied_at: &str) -> Option<String> {
    let t = pezate_ipc::utc::parse(copied_at)?;
    let end = pezate_plan_model::time::utc(u64::try_from(t).ok()? + RETAIN_SECS);
    end.get(..10).map(str::to_string)
}

/// How long the helper restores a copy, fixed in it (one constant for
/// both).
pub use pezate_plan_input::diff::RETAIN_SECS;

/// V1 and V2 on a `diff-backup` host not declared `PL0`: the method is
/// for `PL0` hosts only. V1 makes the procedure a hand-off with it.
pub const DIFF_BACKUP_NOT_PL0: &str = "diff_backup_not_pl0";

/// V1 on a `diff-backup` host: a step the copy does not cover (a `file`
/// step: only conffiles of the upgraded packages are copied). The
/// procedure is a hand-off.
pub const DIFF_STEP_NOT_SAVED: &str = "diff_step_not_saved";

/// V1 on a `diff-backup` host: the host's resolution pulls in a package
/// that is not installed yet, which a package step does not name. Its
/// files cannot be read before it is installed. The cause of the reason
/// `new_package_unverified`, with the package's name and version in the
/// hand-off's list of new packages; the copy does not hold it either
/// (`diff_added_removed`). The procedure is a hand-off.
pub const NEW_PACKAGE_ON_DIFF_BACKUP_HOST: &str = "new_package_on_diff_backup_host";

/// V2: what the copy would hold (the packages, their conffiles, the fixed
/// sentence) is no longer what the stage-1 record names. Nothing ran.
pub const DIFF_COVER_CHANGED: &str = "diff_cover_changed";

/// Step 0: the helper saved, but not as many `.deb` files or conffiles as
/// the stage-1 record names. The copy is closed and nothing is applied.
pub const DIFF_SAVE_MISMATCH: &str = "diff_save_mismatch";

/// Just before the apply, a package of the copy is no longer at the
/// version it was copied at (something else changed it in between).
/// Nothing is applied and nothing is marked: the procedure ends, its
/// approval used up; a new procedure is needed.
pub const DIFF_STATE_MOVED_BEFORE_APPLY: &str = "diff_state_moved_before_apply";

/// After the apply, the packages that changed are not exactly those of
/// the copy at their new versions. Marked: the restore is never started
/// by pezate; a person restores by hand.
pub const DIFF_APPLY_MISMATCH: &str = "diff_apply_mismatch";

/// A restore stopped in the middle, was killed, or its end could not be
/// confirmed. Marked as [`DIFF_APPLY_MISMATCH`].
pub const DIFF_RESTORE_INCOMPLETE: &str = codes::DIFF_RESTORE_INCOMPLETE;

/// A restore was due, but the host is no longer declared `PL0`. Not
/// started; a person restores by hand.
pub const DIFF_BACKUP_LEVEL_RAISED: &str = "diff_backup_level_raised";

/// A restore was due, but the configured backend is no longer
/// `diff-backup`. Not started; a person restores by hand.
pub const DIFF_BACKUP_BACKEND_CHANGED: &str = "diff_backup_backend_changed";

/// The helper's restore found dpkg's front-end lock held. Nothing changed.
pub const DIFF_RESTORE_BUSY: &str = "diff_restore_busy";

/// The mark of a procedure whose host is not known to be where a restore
/// would bring it (`restore_safety_lost`), with its detail.
pub const RESTORE_SAFETY_LOST: &str = "restore_safety_lost";

/// The most `drift:` lines kept with a procedure.
pub const MAX_DRIFT: usize = 32;

/// What the host says of one package of the resolution, for what is shown
/// before approval: its source and fields (deb-control(5)) in dpkg's
/// status, and how many conffiles its installed version has.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageFacts {
    /// The binary package.
    pub name: String,
    /// Its architecture.
    pub arch: String,
    /// The source package (the binary name when the field is absent).
    pub source: String,
    /// `Essential: yes`.
    pub essential: bool,
    /// `Protected: yes`.
    pub protected: bool,
    /// `Priority`.
    pub priority: Option<String>,
    /// Entries of its conffiles list.
    pub conffiles: u32,
}

/// The files the helper's save reads for one procedure, as the executor
/// holds them: the canonical procedure, the stage-1 record and its
/// signature, and the resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveInput {
    /// The procedure's id (the unit's instance).
    pub plan_id: String,
    /// `procedure.json`.
    pub procedure: Vec<u8>,
    /// `stage1.json`.
    pub stage1: Vec<u8>,
    /// `stage1.sig`.
    pub stage1_sig: Vec<u8>,
    /// `resolution.json`.
    pub resolution: Vec<u8>,
}

/// The words of a procedure the method does not cover, as far as the
/// executor can see them before approval, one by one in the order of
/// [`codes::NOT_COVERED`]: added or removed packages, then each package's
/// fixed rules ([`classify::words`]) with its facts. A package of the
/// resolution without facts counts as [`codes::DIFF_PREVIOUS_DEB_MISSING`]
/// (nothing to copy can be shown for it). What the helper alone can tell
/// (a previous `.deb` that matches no signed index, the store's room, a
/// conffile it cannot copy) is not here: the helper refuses those.
pub fn not_covered(res: &Resolution, facts: &[PackageFacts]) -> Vec<&'static str> {
    let mut words = Vec::new();
    for c in &res.changes {
        let upgrade = c.from.as_deref().is_some_and(|f| !f.is_empty()) && c.to.is_some();
        if !upgrade {
            classify::add(&mut words, codes::DIFF_ADDED_REMOVED);
            continue;
        }
        match facts.iter().find(|f| f.name == c.name && f.arch == c.arch) {
            Some(f) => {
                let source = if f.source.is_empty() {
                    f.name.clone()
                } else {
                    f.source.clone()
                };
                let facts = Facts {
                    source,
                    essential: f.essential,
                    protected: f.protected,
                    priority: f.priority.clone(),
                };
                for w in classify::words(&c.name, &facts) {
                    classify::add(&mut words, w);
                }
            }
            None => classify::add(&mut words, codes::DIFF_PREVIOUS_DEB_MISSING),
        }
    }
    words
}

/// The steps of `proc` the copy does not cover: everything but the
/// snapshot step, package upgrades, unit actions and checks.
pub fn steps_not_saved(proc: &Procedure) -> bool {
    proc.steps.iter().any(|s| {
        !matches!(
            s,
            Step::Snapshot {} | Step::Package(_) | Step::Unit(_) | Step::Check(_)
        )
    })
}

/// What [`crate::Host::diff_probe`] found on a host that can take a
/// diff backup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Probe {
    /// A snapshot method is available on the host (`/` is btrfs): the
    /// diff backup was chosen in the configuration over it, and the
    /// approved sentence adds [`SNAPSHOT_AVAILABLE_NOTICE`]. Never a
    /// refusal: only the configuration chooses the method.
    pub snapshot_available: bool,
}

/// What the stage-1 record names of the copy: the partial scope, the
/// digest of the sentence shown ([`notice_text`] for
/// `snapshot_available`), the packages of the resolution and their
/// conffiles. `Err` with the words of [`not_covered`] when any applies.
pub fn cover(
    res: &Resolution,
    facts: &[PackageFacts],
    snapshot_available: bool,
) -> Result<DiffCover, Vec<&'static str>> {
    let words = not_covered(res, facts);
    if !words.is_empty() {
        return Err(words);
    }
    let names: BTreeSet<(&str, &str)> = res
        .changes
        .iter()
        .map(|c| (c.name.as_str(), c.arch.as_str()))
        .collect();
    let conffiles = facts
        .iter()
        .filter(|f| names.contains(&(f.name.as_str(), f.arch.as_str())))
        .fold(0u32, |n, f| n.saturating_add(f.conffiles));
    Ok(DiffCover {
        scope: DIFF_SCOPE_PARTIAL.to_string(),
        notice_sha256: notice_sha256_for(snapshot_available),
        packages: u32::try_from(res.changes.len()).unwrap_or(u32::MAX),
        conffiles,
        snapshot_available,
    })
}

/// The packages of `res` not installed at their version `from` (before
/// the apply) or `to` (after it), as `drift: <name>:<arch> <want>-><now>`
/// lines (`-` for not installed or not one version), at most
/// [`MAX_DRIFT`].
pub fn drift(res: &Resolution, pkgs: &Packages, after: bool) -> Vec<String> {
    let mut out = Vec::new();
    for c in &res.changes {
        let want = if after {
            c.to.as_deref()
        } else {
            c.from.as_deref()
        };
        let now = pkgs.version(&c.name).ok().flatten();
        if (want.is_none() || now != want) && out.len() < MAX_DRIFT {
            out.push(format!(
                "drift: {}:{} {}->{}",
                c.name,
                c.arch,
                want.unwrap_or("-"),
                now.unwrap_or("-")
            ));
        }
    }
    out
}

/// Whether any package of `res` is now at its new version and not its
/// previous one: something else installed (part of) the very update. The
/// helper's restore could not tell that from an applied copy and would
/// take it back, so the copy is not closed through it (it expires).
pub fn drifted_to_new(res: &Resolution, pkgs: &Packages) -> bool {
    res.changes.iter().any(|c| {
        let now = pkgs.version(&c.name).ok().flatten();
        now.is_some() && now == c.to.as_deref() && now != c.from.as_deref()
    })
}

/// A package of the copy and the version it had before the apply: every
/// change of the resolution, the plan's own and those pulled in.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Previous {
    /// The package.
    pub name: String,
    /// Its architecture.
    pub arch: String,
    /// Its version before the apply.
    pub version: String,
}

/// The [`Previous`] of every change of `res` that had a version before.
pub fn previous(res: &Resolution) -> Vec<Previous> {
    res.changes
        .iter()
        .filter_map(|c| {
            c.from.as_ref().map(|f| Previous {
                name: c.name.clone(),
                arch: c.arch.clone(),
                version: f.clone(),
            })
        })
        .collect()
}

/// Whether every package of the copy (`prev`, the whole resolution) is at
/// its previous version in `pkgs`: the landing of a restore. A package
/// now installed for several architectures at different versions cannot
/// be told apart by name and does not count as landed (the closing
/// side); an empty list never lands.
pub fn landed(prev: &[Previous], pkgs: &Packages) -> bool {
    !prev.is_empty()
        && prev
            .iter()
            .all(|p| pkgs.version(&p.name).ok().flatten() == Some(p.version.as_str()))
}

/// The procedure's state and reason for the helper's restore result `r`:
/// `Ok` for a success (to be landed), `Err((code, marked))` otherwise,
/// `marked` when the host may have been changed.
pub fn restore_outcome(r: &RestoreResult) -> Result<(), (&'static str, bool)> {
    let code = codes::CODES
        .iter()
        .find(|(c, _, _)| *c == r.code)
        .map_or(DIFF_RESTORE_INCOMPLETE, |(c, _, _)| *c);
    match codes::group(code) {
        Group::Success if r.verified || code == codes::NOTHING_CHANGED => Ok(()),
        Group::Success | Group::MaybeChanged => Err((DIFF_RESTORE_INCOMPLETE, true)),
        Group::BeforeChange if code == "busy" => Err((DIFF_RESTORE_BUSY, false)),
        Group::Refused | Group::NotCovered | Group::BeforeChange => Err((code, false)),
        Group::CheckBypassed | Group::StoreUnhealthy => Err((code, true)),
    }
}

/// The code a save result `r` stops a run with, when it does: the first
/// word of a plan the helper does not cover, else its code. `Ok` for a
/// copy whose counts are those of `cover`.
pub fn save_outcome(r: &SaveResult, cover: &DiffCover) -> Result<(), &'static str> {
    let code = codes::CODES
        .iter()
        .find(|(c, _, _)| *c == r.code)
        .map_or("diff_save_failed", |(c, _, _)| *c);
    match codes::group(code) {
        Group::Success if code == codes::SAVED => {
            if r.debs == cover.packages && r.conffiles == cover.conffiles {
                Ok(())
            } else {
                Err(DIFF_SAVE_MISMATCH)
            }
        }
        Group::NotCovered => Err(r
            .words
            .first()
            .and_then(|w| codes::NOT_COVERED.iter().find(|c| *c == w).copied())
            .unwrap_or(code)),
        _ => Err(code),
    }
}
