// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fixed texts of a hand-off (Depth-B, Prepared for you to run: for
//! a person to run, outside pezate's checks).
//!
//! The head of `run.sh` and the start of the hand-off screen are made of
//! these constants only, in the order of [`head_lines`], with values that
//! the caller has checked (`pezate_ipc::hand_off::is_header_value`). No
//! text a planner or a model wrote is ever in them. Every constant is one
//! line of printable ASCII, so that each becomes one comment line in a
//! file.

/// The stage's public name, first.
pub const TITLE: &str = "Depth-B: Prepared for you to run - outside pezate's checks";
/// What pezate does not do for it.
pub const NOT_RUN: &str = "pezate does not run this procedure and makes no restore point for it, so pezate's checks and rollback do not cover it.";
/// Who planned it.
pub const PLANNED_BY_AI: &str = "It was planned with the AI model you configured and may be wrong; read every line before you run it.";
/// What pezate does not know.
pub const NOT_KNOWN: &str = "pezate does not know whether or when you run it.";
/// When it was made and until when pezate treats it as current: the text
/// before the creation time.
pub const PREPARED_AT: &str = "Prepared from the state of this host at";
/// Between the creation time and the expiry.
pub const OUT_OF_DATE_AFTER: &str = "UTC. pezate treats this procedure as out of date after";
/// After the expiry.
pub const PLAN_AGAIN: &str = "UTC; ask pezate to plan again instead of running it after that.";
/// No warranty.
pub const AS_IS: &str = "pezate, which produced this procedure, is provided \"AS IS\", without warranties of any kind, under the Apache License 2.0; see sections 7 and 8 of the license. No warranty is given for this procedure either.";
/// No auditor's result (always in this version).
pub const NO_AUDITOR: &str = "No auditor has reviewed this procedure.";
/// The preview band: the same sentence as the head of `pezate status`,
/// the README and the getting-started guide.
pub const PREVIEW: &str = crate::heading::STATUS_PREVIEW;
/// Before the reasons.
pub const WHY: &str = "Why pezate does not apply it:";
/// How to check the files, in a file (no folder name).
pub const CHECK_FILES: &str = "From this folder, check the files with: sha256sum -c SHA256SUMS (this shows only that the files have not changed since pezate wrote them, not that the procedure does what you want)";
/// How to run it, in a file (no folder name).
pub const RUN_IT: &str =
    "After you have read run.sh, run it as root from this folder with: sudo bash ./run.sh";
/// The plan's identity, for the audit log: the texts around the values.
pub const PLAN_FOR_HOST: (&str, &str, &str) = ("Plan", "for host", "; SHA-256 of the procedure:");

/// The reason `outside_restore_scope`, followed by the places.
pub const OUTSIDE_RESTORE_SCOPE: &str =
    "It writes to places that a rollback on this host does not restore:";
/// The reason `outside_restore_scope` when the executor listed no
/// places: on a host with the diff backup, what the copy does not hold
/// is a package or a step, not a place. Followed by the executor's codes
/// of [`OUTSIDE_RESTORE_SCOPE_NO_PLACE_CAUSES`] in brackets.
pub const OUTSIDE_RESTORE_SCOPE_NO_PLACES: &str = "It makes changes that a rollback on this host does not restore, which can be packages it adds or removes, upgrades of some packages, or steps other than package upgrades, unit actions and checks";
/// The executor's causes of `outside_restore_scope` that come with no
/// place, in the order they are named after
/// [`OUTSIDE_RESTORE_SCOPE_NO_PLACES`]: a step the diff backup does not
/// hold, then the package changes it does not cover.
pub const OUTSIDE_RESTORE_SCOPE_NO_PLACE_CAUSES: &[&str] = &[
    "diff_step_not_saved",
    "diff_added_removed",
    "diff_kernel_boot",
    "diff_data_package",
    "diff_core_package",
    "diff_previous_deb_missing",
];
/// The reason `executor_cannot_write`, followed by the files.
pub const EXECUTOR_CANNOT_WRITE: &str = "pezate's rollback would cover these files, but pezate does not write them itself in this version: it cannot write at least one of them and has no root helper yet, so it hands the steps to you:";
/// The reason `restore_point_unavailable`, followed by how to fix it.
pub const RESTORE_POINT_UNAVAILABLE: &str =
    "pezate cannot make a restore point that takes effect on this host.";
/// Right after the title when the procedure installs packages not
/// installed yet, followed by each one's name and version as the
/// executor measured them: read before anything else.
pub const NEW_PACKAGES_FIRST: &str = "Read this first: running it installs these packages, which are not installed on this host yet; pezate has not checked their contents, and cannot before they are installed:";
/// The reason `new_package_unverified`, followed by the packages.
pub const NEW_PACKAGE_UNVERIFIED: &str = "It installs packages that are not installed on this host yet; pezate cannot check what they do before they are installed:";
/// The reason `level_b_not_run`.
pub const LEVEL_B_NOT_RUN: &str = "pezate does not run Level-B (script) steps.";
/// The reason `protection_level`.
pub const PROTECTION_LEVEL: &str =
    "This host is declared Protect-3; pezate does not apply changes on it.";
/// The reason `off_host_effect`.
pub const OFF_HOST_EFFECT: &str = "It has effects outside this machine (for example firmware or keys registered elsewhere), which a rollback cannot undo.";
/// The reason `writable_by_others`.
pub const WRITABLE_BY_OTHERS: &str =
    "It runs or loads files that users other than root can change.";

/// Each reason code and its sentence.
pub const REASONS: &[(&str, &str)] = &[
    ("outside_restore_scope", OUTSIDE_RESTORE_SCOPE),
    ("executor_cannot_write", EXECUTOR_CANNOT_WRITE),
    ("restore_point_unavailable", RESTORE_POINT_UNAVAILABLE),
    ("new_package_unverified", NEW_PACKAGE_UNVERIFIED),
    ("level_b_not_run", LEVEL_B_NOT_RUN),
    ("protection_level", PROTECTION_LEVEL),
    ("off_host_effect", OFF_HOST_EFFECT),
    ("writable_by_others", WRITABLE_BY_OTHERS),
];

/// The sentence of a reason code; `None` for a code not listed.
pub fn reason(code: &str) -> Option<&'static str> {
    REASONS.iter().find(|(c, _)| *c == code).map(|(_, t)| *t)
}

/// How to fix what keeps pezate from making a restore point, by the
/// executor's cause: the same sentences `status` gives.
pub fn fix(cause: &str) -> Option<&'static str> {
    match cause {
        "next_update_pins" => Some(crate::heading::ROLLED_BACK_FIX),
        "rollback_ineffective_subvol_pinned" | "rollback_boot_config_unknown" => {
            Some(crate::heading::BOOT_CONFIG_NOT_SUPPORTED)
        }
        "btrfs_not_found" => Some(crate::heading::BTRFS_NOT_FOUND_HINT),
        "snapshot_not_permitted" => Some(crate::heading::SNAPSHOT_NOT_PERMITTED_HINT),
        _ => None,
    }
}

/// Before the fixed code of what pezate's boot check found, under the
/// reason it led to: the detail, then its cause in parentheses.
pub const FOUND: &str = "What pezate's check found (a code):";

/// The executor's causes of `restore_point_unavailable` that are named,
/// as codes, under that reason and in the planner's note
/// ([`RESTORE_POINT_HANDED_OFF`]), in the order they are named: the
/// causes [`fix`] has a sentence for. Any other cause is left out.
pub const RESTORE_POINT_CAUSES: &[&str] = &[
    "btrfs_not_found",
    "snapshot_not_permitted",
    "rollback_ineffective_subvol_pinned",
    "rollback_boot_config_unknown",
    "next_update_pins",
];
/// Under `restore_point_unavailable`, after how to fix each cause: before
/// the codes of [`RESTORE_POINT_CAUSES`] among the causes.
pub const RESTORE_POINT_CAUSE: &str = "Why pezate cannot make one (codes):";

/// The executor's causes of `outside_restore_scope` named in the
/// planner's note ([`OUTSIDE_SCOPE_HANDED_OFF`]), in the order they are
/// named: a file outside the snapshot, a boot part outside it, then
/// those of [`OUTSIDE_RESTORE_SCOPE_NO_PLACE_CAUSES`].
pub const OUTSIDE_SCOPE_CAUSES: &[&str] = &[
    "outside_snapshot",
    "boot_outside_snapshot",
    "diff_step_not_saved",
    "diff_added_removed",
    "diff_kernel_boot",
    "diff_data_package",
    "diff_core_package",
    "diff_previous_deb_missing",
];

/// What the planner prints after the executor stored a plan as a
/// hand-off because a rollback would not restore all it changes (its
/// reason `outside_restore_scope`), before the codes in brackets and
/// [`OUTSIDE_SCOPE_NEXT`].
pub const OUTSIDE_SCOPE_HANDED_OFF: &str = "pezate did not apply this plan and handed it off for you to run (Depth-B): it makes changes that a rollback on this host does not restore";
/// After [`OUTSIDE_SCOPE_HANDED_OFF`] and its codes, following `; `.
pub const OUTSIDE_SCOPE_NEXT: &str = "write it out with pezate hand-off to see them";
/// What the planner prints after the executor stored a plan as a
/// hand-off because it cannot make a restore point that takes effect
/// (its reason `restore_point_unavailable`), before the codes in
/// brackets and [`RESTORE_POINT_NEXT`].
pub const RESTORE_POINT_HANDED_OFF: &str = "pezate did not apply this plan and handed it off for you to run (Depth-B): pezate cannot make a restore point that takes effect on this host";
/// After [`RESTORE_POINT_HANDED_OFF`] and its codes, following `; `.
pub const RESTORE_POINT_NEXT: &str = "pezate show gives how to fix it";

/// The codes of the closed list `list` that are among `causes`, in
/// `list`'s order: nothing from the answer but the presence of a code.
fn named<S: AsRef<str>>(list: &[&'static str], causes: &[S]) -> Vec<&'static str> {
    list.iter()
        .copied()
        .filter(|c| causes.iter().any(|x| x.as_ref() == *c))
        .collect()
}

/// `<line> (<codes>); <next>.`, or `<line>; <next>.` when there is no
/// code: the codes right after the reason they explain.
fn with_codes(line: &str, codes: &[&str], next: &str) -> String {
    if codes.is_empty() {
        format!("{line}; {next}.")
    } else {
        format!("{line} ({}); {next}.", codes.join(", "))
    }
}

/// The fixed lines the planner prints after the executor stored a plan
/// as a hand-off, in the order of its reason codes: for
/// `outside_restore_scope` [`OUTSIDE_SCOPE_HANDED_OFF`] with the causes
/// of [`OUTSIDE_SCOPE_CAUSES`], for `restore_point_unavailable`
/// [`RESTORE_POINT_HANDED_OFF`] with those of [`RESTORE_POINT_CAUSES`]
/// (each in brackets, in its list's order; no brackets when none is
/// among `causes`), and for `new_package_unverified` the line of
/// [`crate::heading::hand_off_notes`]; nothing for the other reasons.
/// Nothing from the answer but the presence of a code of a closed list.
pub fn planner_notes(reasons: &[&str], causes: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for r in reasons {
        match *r {
            "outside_restore_scope" => out.push(with_codes(
                OUTSIDE_SCOPE_HANDED_OFF,
                &named(OUTSIDE_SCOPE_CAUSES, causes),
                OUTSIDE_SCOPE_NEXT,
            )),
            "restore_point_unavailable" => out.push(with_codes(
                RESTORE_POINT_HANDED_OFF,
                &named(RESTORE_POINT_CAUSES, causes),
                RESTORE_POINT_NEXT,
            )),
            "new_package_unverified" => out.extend(crate::heading::hand_off_notes(
                &["new_package_unverified"],
                causes,
            )),
            _ => {}
        }
    }
    out
}

/// First line of `pezate show` for a hand-off, which the executor
/// refuses to show (`hand_off_not_approvable`).
pub const SHOW_STAGE: &str = "Depth-B (Prepared for you to run), a hand-off: pezate does not apply this procedure; show, approve and rollback refuse it.";
/// In `pezate show` for a hand-off: `Hand-off <plan_id>`.
pub const SHOW_HAND_OFF: &str = "Hand-off";
/// In `pezate show` when the executor's status does not list the
/// hand-off (it may have expired or been rejected in between).
pub const SHOW_REASONS_UNKNOWN: &str =
    "The reasons are not known: the executor's status did not list this hand-off.";
/// In `pezate show` for a hand-off, before ` <plan_id>`.
pub const SHOW_VIEW: &str = "To see its summary: pezate status";
/// In `pezate show` for a hand-off, before ` <plan_id> --out <dir>`.
pub const SHOW_FETCH: &str = "To write it out as files to read and run by hand: pezate hand-off";
/// After the plan id in the line of [`SHOW_FETCH`].
pub const SHOW_FETCH_OUT: &str = "--out <dir>";

/// Whether `s` is a code as the executor writes them: 1 to 64 bytes of
/// `[a-z0-9_]`.
fn is_code(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The heading of `reference.txt`, which holds what the planner wrote.
pub const REFERENCE: &str = "Reference only. pezate's AI wrote this text; it can contain mistakes or misleading statements. It is not what runs.";

/// Under [`REFERENCE`] in `reference.txt`: what the prefix of each line
/// of the planner's text means.
pub const REFERENCE_NOTE: &str =
    "Each line below starts with | ; it is the AI's text, escaped, not pezate's.";

/// Before each line of the planner's text in `reference.txt`, after it is
/// escaped, so that no line of it can look like one of pezate's own. An
/// empty line is the prefix without its trailing space.
pub const REFERENCE_PREFIX: &str = "| ";

/// The strong mark for a script that only does what pezate's own steps
/// do (package updates and unit restarts).
pub const SCRIPT_DOES_STANDARD_STEPS: &str = "This script only does what pezate's own steps do (package updates and unit restarts). Such changes are normally planned as steps that go through pezate's checks and for which pezate makes a restore point; a script that does them instead may mean that the AI was misled. Read it with care, or ask pezate to plan again.";

/// The texts the written files and the screen of `pezate hand-off` use
/// besides the head. The ones placed in single quotes in `run.sh` hold no
/// single quote (a test checks it).
pub mod files {
    /// After the step number, when a step stops `run.sh`.
    pub const STEP_FAILED: &str = "failed; the steps after it were not run. pezate does not know what the steps before it changed and cannot roll them back.";
    /// After the step number, when a step's file differs from the sha256
    /// that `run.sh` holds.
    pub const STEP_CHANGED: &str =
        "was not run: its file is not the one pezate wrote. Nothing after it was run either.";
    /// When `run.sh` is not started by a path that names its folder.
    pub const RUN_BY_PATH: &str =
        "Start this file by a path that ends in /run.sh, for example: sudo bash ./run.sh";
    /// When every step ran.
    pub const ALL_STEPS_RAN: &str =
        "Every step ran. pezate does not know what they changed; check this host yourself.";
    /// A snapshot step, in `run.sh`: pezate makes none.
    pub const NO_SNAPSHOT: &str = "The procedure starts with a snapshot step; pezate makes no snapshot for a procedure it hands off.";
    /// A check step, in its file: what pezate would have checked.
    pub const CHECK_BY_HAND: &str = "pezate would check here, after the steps before it, that the following holds. Nothing in this file checks it; check it yourself:";
    /// A `unit_active` check.
    pub const CHECK_UNIT_ACTIVE: &str = "this unit is active:";
    /// A `unit_inactive` check.
    pub const CHECK_UNIT_INACTIVE: &str =
        "this unit is stopped (inactive or failed, with no process left in it):";
    /// A `port` check.
    pub const CHECK_PORT: &str = "something listens on this local TCP port:";
    /// A `config_test` check.
    pub const CHECK_PROFILE: &str =
        "this health-check profile in /etc/pezate/healthcheck.d/ passes:";
    /// A package step that installs a package not installed yet.
    pub const PACKAGE_INSTALL: &str = "Installs a package that is not installed on this host yet. apt-get shows what it will change, and -o APT::Get::Assume-Yes=false keeps its configuration from answering yes for you. When it asks and you do not answer yes, it changes nothing.";
    /// A package step that upgrades an installed package.
    pub const PACKAGE_UPGRADE: &str = "Upgrades an installed package. apt-get shows what it will change, and -o APT::Get::Assume-Yes=false keeps its configuration from answering yes for you. When it asks and you do not answer yes, it changes nothing.";
    /// The screen: the folder written.
    pub const WRITTEN_TO: &str = "Written to:";

    // The file steps (`step-N.sh` and `undo-N.sh`). Each text below that
    // a file holds in single quotes has no single quote (a test checks
    // it).

    /// In `run.sh` and in each file step's files: what pezate does not do.
    pub const NOT_JUDGED: &str =
        "pezate does not judge what the content means. Read the difference and decide.";
    /// In `run.sh`, after [`NOT_JUDGED`]: when the extended attributes
    /// were looked at.
    pub const XATTRS_MEASURED: &str = "Extended attributes were measured when the plan was submitted. Attributes added after that are not checked and are not copied to the new file.";
    /// The first line of a step file that replaces a file.
    pub const FILE_REPLACE: &str = "Replaces one file. It stops, changing nothing, at the first check that fails; it shows the difference and writes only after you type yes. The previous file stays beside it under another name, for the undo file of this step.";
    /// The first line of a step file that creates a file.
    pub const FILE_CREATE: &str = "Creates one new file, owned by root with mode 0644. It stops, changing nothing, at the first check that fails; it shows the content and writes only after you type yes.";
    /// The first line of the undo file of a replacing step.
    pub const UNDO_REPLACE: &str = "Puts back the file that the step file of the same number replaced, only while the file is still the one pezate wrote. run.sh does not run this file.";
    /// The first line of the undo file of a creating step.
    pub const UNDO_CREATE: &str = "Removes the file that the step file of the same number created, only while it is still the one pezate wrote. run.sh does not run this file.";
    /// In `run.sh`, before the kept previous files.
    pub const KEPT_FILES: &str = "The file steps kept each previous file beside it under this name; once you decide not to put a file back, remove its kept copy:";
    /// `diff` is not there.
    pub const DIFF_MISSING: &str =
        "diff is not installed, so the difference cannot be shown; nothing was changed.";
    /// The folder cannot be entered.
    pub const NO_FOLDER: &str = "Cannot enter the folder of the file; nothing was changed.";
    /// A link on the way to the folder.
    pub const LINK_ON_WAY: &str =
        "The path to the file has a symbolic link on the way; nothing was changed.";
    /// The folder's owner or mode cannot be read.
    pub const FOLDER_UNREADABLE: &str =
        "Cannot read the owner and mode of the folder; nothing was changed.";
    /// The folder is not root's.
    pub const FOLDER_NOT_ROOT: &str =
        "The folder of the file is not owned by root; nothing was changed.";
    /// Group or others can write the folder.
    pub const FOLDER_WRITABLE: &str =
        "Users other than root can write the folder of the file; nothing was changed.";
    /// The folder has an ACL or an SELinux label.
    pub const FOLDER_ACL: &str = "The folder of the file has an ACL or an SELinux label, which this version does not handle; nothing was changed.";
    /// The file is a link.
    pub const TARGET_LINK: &str = "The file is a symbolic link; nothing was changed.";
    /// A temporary name of an earlier try is there.
    pub const LEFTOVER_TMP: &str = "A temporary file of an earlier try is there; nothing was changed. Look at it and remove it first.";
    /// A kept name of an earlier try is there.
    pub const LEFTOVER_KEEP: &str = "A kept previous file of an earlier try is there; nothing was changed. Look at it, put it back or remove it first.";
    /// The file is not a regular file.
    pub const NOT_REGULAR: &str = "The file is not a regular file; nothing was changed.";
    /// The file changed since the procedure was made.
    pub const BEFORE_DIFFERS: &str =
        "The file changed since pezate planned this; nothing was changed.";
    /// The file's owner or mode cannot be read.
    pub const FILE_UNREADABLE: &str =
        "Cannot read the owner and mode of the file; nothing was changed.";
    /// The file is executable or has a setuid, setgid or sticky bit.
    pub const EXEC_MODE: &str =
        "The file is executable or has a special mode bit; nothing was changed.";
    /// The file has an ACL or an SELinux label.
    pub const FILE_ACL: &str = "The file has an ACL or an SELinux label, which this version does not handle; nothing was changed.";
    /// Something is where a new file goes.
    pub const EXISTS_ALREADY: &str = "Something is there already; nothing was changed.";
    /// The data file of the step is a link or not a regular file.
    pub const DATA_NOT_REGULAR: &str =
        "The data file of this step is not a regular file; nothing was changed.";
    /// The data file's size cannot be read.
    pub const DATA_UNREADABLE: &str =
        "Cannot read the size of the data file of this step; nothing was changed.";
    /// The data file is not the planned size.
    pub const DATA_SIZE: &str =
        "The data file of this step is not the planned size; nothing was changed.";
    /// The temporary copy could not be made.
    pub const COPY_FAILED: &str = "Could not write the temporary copy; nothing was changed.";
    /// The temporary copy is not the planned content.
    pub const COPY_DIFFERS: &str = "The copy is not the planned content; nothing was changed.";
    /// The difference could not be shown.
    pub const SHOW_FAILED: &str = "Could not show the difference; nothing was changed.";
    /// The new content could not be shown.
    pub const SHOW_CONTENT_FAILED: &str = "Could not show the content; nothing was changed.";
    /// Before the new content's hash, replacing.
    pub const NEW_CONTENT_SHA256: &str = "New content SHA-256:";
    /// Before the new content's hash, creating.
    pub const NEW_FILE_SHA256: &str = "New file. SHA-256:";
    /// The question.
    pub const ASK: &str = "Write this file? Type yes:";
    /// Not answered yes.
    pub const NOT_WRITTEN: &str = "Not written; nothing was changed.";
    /// The copy's owner or mode could not be set.
    pub const SET_FAILED: &str =
        "Could not set the owner and mode of the copy; nothing was changed.";
    /// The previous file could not be kept.
    pub const KEEP_FAILED: &str = "Could not keep the previous file; nothing was changed.";
    /// The copy could not be put in place: before the kept name.
    pub const MV_FAILED: &str =
        "Not put in place; the file is unchanged, and the same file is also kept as";
    /// After the kept name.
    pub const MV_FAILED_END: &str = "which the undo file of this step removes.";
    /// Something appeared where the new file goes.
    pub const APPEARED: &str = "Something appeared there; nothing was changed.";
    /// The temporary name could not be removed after a new file was put in place.
    pub const RM_TMP_FAILED: &str =
        "The file is in place, but its temporary name could not be removed; remove it by hand.";
    /// The file in place is not the planned content: before the undo file's name.
    pub const PLACED_DIFFERS: &str = "The file in place is not the planned content; to undo the step, run from the folder of run.sh:";
    /// Replaced: before the kept name.
    pub const WRITTEN_KEPT: &str = "Written. The previous file is kept as";
    /// After the kept name, before the undo file's name.
    pub const WRITTEN_KEPT_END: &str = "; to put it back, run from the folder of run.sh:";
    /// Created: before the undo file's name.
    pub const WRITTEN_NEW: &str = "Written. To remove it again, run from the folder of run.sh:";
    /// The undo file: the file is not the one pezate wrote.
    pub const UNDO_CHANGED: &str = "The file is not the one pezate wrote: it was changed since, or never written; nothing was changed.";
    /// The undo file: the kept previous file is missing or not a regular file.
    pub const UNDO_KEEP_MISSING: &str =
        "The kept previous file is not there as a regular file; nothing was changed.";
    /// The undo file: the kept file is not the previous file.
    pub const UNDO_KEEP_DIFFERS: &str =
        "The kept file is not the previous file pezate checked; nothing was changed.";
    /// The undo file: the kept file could not be put back.
    pub const UNDO_MV_FAILED: &str = "Could not put the previous file back; nothing was changed.";
    /// The undo file: the file in place after putting it back is not the previous file.
    pub const UNDO_PLACED_DIFFERS: &str =
        "The file in place is not the previous file; check it by hand.";
    /// The undo file: put back.
    pub const UNDO_PUT_BACK: &str = "The previous file is back in place.";
    /// The undo file: the step stopped before replacing; the kept name goes.
    pub const UNDO_NEVER_REPLACED: &str = "The file was never replaced; its kept copy was removed.";
    /// The undo file: the kept name could not be removed.
    pub const UNDO_RM_KEEP_FAILED: &str =
        "Could not remove the kept copy; nothing else was changed.";
    /// The undo file: no file to remove.
    pub const UNDO_NOTHING: &str = "There is no regular file to remove; nothing was changed.";
    /// The undo file: the new file could not be removed.
    pub const UNDO_RM_FAILED: &str = "Could not remove the file; nothing was changed.";
    /// The undo file: removed.
    pub const UNDO_REMOVED: &str = "The file pezate wrote was removed.";

    /// Every text a step or undo file holds in single quotes.
    pub const FILE_STEP_QUOTED: &[&str] = &[
        DIFF_MISSING,
        NO_FOLDER,
        LINK_ON_WAY,
        FOLDER_UNREADABLE,
        FOLDER_NOT_ROOT,
        FOLDER_WRITABLE,
        FOLDER_ACL,
        TARGET_LINK,
        LEFTOVER_TMP,
        LEFTOVER_KEEP,
        NOT_REGULAR,
        BEFORE_DIFFERS,
        FILE_UNREADABLE,
        EXEC_MODE,
        FILE_ACL,
        EXISTS_ALREADY,
        DATA_NOT_REGULAR,
        DATA_UNREADABLE,
        DATA_SIZE,
        COPY_FAILED,
        COPY_DIFFERS,
        SHOW_FAILED,
        SHOW_CONTENT_FAILED,
        NEW_CONTENT_SHA256,
        NEW_FILE_SHA256,
        ASK,
        NOT_WRITTEN,
        SET_FAILED,
        KEEP_FAILED,
        MV_FAILED,
        MV_FAILED_END,
        APPEARED,
        RM_TMP_FAILED,
        PLACED_DIFFERS,
        WRITTEN_KEPT,
        WRITTEN_KEPT_END,
        WRITTEN_NEW,
        KEPT_FILES,
        UNDO_CHANGED,
        UNDO_KEEP_MISSING,
        UNDO_KEEP_DIFFERS,
        UNDO_MV_FAILED,
        UNDO_PLACED_DIFFERS,
        UNDO_PUT_BACK,
        UNDO_NEVER_REPLACED,
        UNDO_RM_KEEP_FAILED,
        UNDO_NOTHING,
        UNDO_RM_FAILED,
        UNDO_REMOVED,
    ];
    /// The screen: the hash of `run.sh`.
    pub const RUN_SH_SHA256: &str = "SHA-256 of run.sh:";
}

/// What the head of a hand-off shows: values already checked.
#[derive(Debug, Clone, Default)]
pub struct Head<'a> {
    /// The plan id.
    pub plan_id: &'a str,
    /// The host id.
    pub host_id: &'a str,
    /// The procedure's hash, `sha256:<hex>`.
    pub plan_hash: &'a str,
    /// When it was made, `YYYY-MM-DDTHH:MM:SSZ`.
    pub created_at: &'a str,
    /// Its expiry, `YYYY-MM-DDTHH:MM:SSZ`.
    pub expires_at: &'a str,
    /// The reason codes.
    pub reasons: &'a [String],
    /// The executor's causes.
    pub causes: &'a [String],
    /// The fixed details of some causes: `(cause, detail)`, codes only.
    pub details: &'a [(String, String)],
    /// The places outside the restore scope.
    pub outside_scope: &'a [String],
    /// The files the executor cannot write itself: the file steps' paths
    /// that are not outside the restore scope.
    pub helper_paths: &'a [String],
    /// The new packages: name and version.
    pub new_packages: &'a [(String, String)],
}

/// Under `restore_point_unavailable`: how to fix each cause, once, then
/// the causes of [`RESTORE_POINT_CAUSES`] after [`RESTORE_POINT_CAUSE`],
/// then the fixed details of those causes, as codes; anything else is
/// left out.
fn restore_point_lines(causes: &[String], details: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = Vec::new();
    for f in causes.iter().filter_map(|c| fix(c)) {
        // The pinned-subvolume code and `next_update_pins` come
        // together: the rolled-back host's line only.
        if f == crate::heading::BOOT_CONFIG_NOT_SUPPORTED
            && causes.iter().any(|c| c == "next_update_pins")
        {
            continue;
        }
        if !seen.contains(&f) {
            seen.push(f);
            out.push(format!("    {f}"));
        }
    }
    let codes = named(RESTORE_POINT_CAUSES, causes);
    if !codes.is_empty() {
        out.push(format!("    {RESTORE_POINT_CAUSE} {}", codes.join(", ")));
    }
    for (c, d) in details {
        if fix(c).is_some() && causes.contains(c) && is_code(c) && is_code(d) {
            out.push(format!("    {FOUND} {d} ({c})"));
        }
    }
    out
}

/// The lines of `pezate show` for a hand-off, which the executor
/// refuses to show: the stage, what pezate does not do, the reasons
/// with their fixed sentences, and the commands to see it and write it
/// out. `plan_id` is checked by the caller; `reasons` is `None` when
/// the executor's status did not list the hand-off. Each reason is
/// `- <code>: <sentence>` (the sentence without its closing colon: the
/// lists under it are in the written-out files); a value that is not a
/// code is given as `unknown`.
pub fn show_lines(
    plan_id: &str,
    reasons: Option<&[&str]>,
    causes: &[String],
    details: &[(String, String)],
) -> Vec<String> {
    let mut out = vec![
        SHOW_STAGE.to_string(),
        TITLE.to_string(),
        NOT_RUN.to_string(),
        format!("{SHOW_HAND_OFF} {plan_id}"),
    ];
    match reasons {
        Some(reasons) => {
            out.push(WHY.to_string());
            for code in reasons {
                let code = if is_code(code) { *code } else { "unknown" };
                match reason(code) {
                    Some(t) => out.push(format!("- {code}: {}", t.strip_suffix(':').unwrap_or(t))),
                    None => out.push(format!("- {code}")),
                }
                if code == "restore_point_unavailable" {
                    out.extend(restore_point_lines(causes, details));
                }
            }
        }
        None => out.push(SHOW_REASONS_UNKNOWN.to_string()),
    }
    out.push(format!("{SHOW_VIEW} {plan_id}"));
    out.push(format!("{SHOW_FETCH} {plan_id} {SHOW_FETCH_OUT}"));
    out
}

/// A time of the executor's form as the head writes it: `YYYY-MM-DD
/// HH:MM:SS`, followed by "UTC" in the text.
fn when(t: &str) -> String {
    t.trim_end_matches('Z').replacen('T', " ", 1)
}

/// The line of `outside_restore_scope` when the executor listed no
/// places: [`OUTSIDE_RESTORE_SCOPE_NO_PLACES`], then the codes of
/// [`OUTSIDE_RESTORE_SCOPE_NO_PLACE_CAUSES`] among `causes`, in that
/// list's order, in brackets (none when there is none).
pub fn outside_scope_no_places(causes: &[String]) -> String {
    let found: Vec<&str> = OUTSIDE_RESTORE_SCOPE_NO_PLACE_CAUSES
        .iter()
        .copied()
        .filter(|c| causes.iter().any(|x| x == c))
        .collect();
    if found.is_empty() {
        format!("{OUTSIDE_RESTORE_SCOPE_NO_PLACES}.")
    } else {
        format!("{OUTSIDE_RESTORE_SCOPE_NO_PLACES} ({}).", found.join(", "))
    }
}

/// The lines of the head, in order, without the comment marks. A reason
/// code without a sentence is given as itself (a code: `[a-z0-9_]`).
/// When there are new packages, [`NEW_PACKAGES_FIRST`] and the packages
/// come right after the title, and again under their reason.
pub fn head_lines(h: &Head<'_>) -> Vec<String> {
    let mut out = vec![TITLE.to_string()];
    // The new packages before anything else, by the executor's list:
    // a fixed sentence and the measured names and versions only.
    if !h.new_packages.is_empty() {
        out.push(NEW_PACKAGES_FIRST.to_string());
        out.extend(h.new_packages.iter().map(|(n, v)| format!("    {n} {v}")));
    }
    out.extend([
        NOT_RUN.to_string(),
        PLANNED_BY_AI.to_string(),
        NOT_KNOWN.to_string(),
        format!(
            "{PREPARED_AT} {} {OUT_OF_DATE_AFTER} {} {PLAN_AGAIN}",
            when(h.created_at),
            when(h.expires_at)
        ),
        AS_IS.to_string(),
        NO_AUDITOR.to_string(),
        PREVIEW.to_string(),
        WHY.to_string(),
    ]);
    for code in h.reasons {
        // No place to list: the fixed sentence with the codes, never the
        // heading with nothing under it.
        if code == "outside_restore_scope" && h.outside_scope.is_empty() {
            out.push(format!("- {}", outside_scope_no_places(h.causes)));
            continue;
        }
        out.push(format!("- {}", reason(code).unwrap_or(code)));
        match code.as_str() {
            "outside_restore_scope" => {
                out.extend(h.outside_scope.iter().map(|p| format!("    {p}")));
            }
            "executor_cannot_write" => {
                out.extend(h.helper_paths.iter().map(|p| format!("    {p}")));
            }
            "new_package_unverified" => {
                out.extend(h.new_packages.iter().map(|(n, v)| format!("    {n} {v}")));
            }
            "restore_point_unavailable" => {
                out.extend(restore_point_lines(h.causes, h.details));
            }
            _ => {}
        }
    }
    out.push(CHECK_FILES.to_string());
    out.push(RUN_IT.to_string());
    let (a, b, c) = PLAN_FOR_HOST;
    out.push(format!(
        "{a} {} {b} {}{c} {}",
        h.plan_id, h.host_id, h.plan_hash
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[&str] = &[
        SHOW_STAGE,
        SHOW_HAND_OFF,
        SHOW_REASONS_UNKNOWN,
        SHOW_VIEW,
        SHOW_FETCH,
        SHOW_FETCH_OUT,
        TITLE,
        NOT_RUN,
        PLANNED_BY_AI,
        NOT_KNOWN,
        PREPARED_AT,
        OUT_OF_DATE_AFTER,
        PLAN_AGAIN,
        AS_IS,
        NO_AUDITOR,
        PREVIEW,
        WHY,
        OUTSIDE_RESTORE_SCOPE_NO_PLACES,
        NEW_PACKAGES_FIRST,
        CHECK_FILES,
        RUN_IT,
        FOUND,
        RESTORE_POINT_CAUSE,
        OUTSIDE_SCOPE_HANDED_OFF,
        OUTSIDE_SCOPE_NEXT,
        RESTORE_POINT_HANDED_OFF,
        RESTORE_POINT_NEXT,
        REFERENCE,
        REFERENCE_NOTE,
        REFERENCE_PREFIX,
        SCRIPT_DOES_STANDARD_STEPS,
        files::STEP_FAILED,
        files::ALL_STEPS_RAN,
        files::NO_SNAPSHOT,
        files::CHECK_BY_HAND,
        files::CHECK_UNIT_ACTIVE,
        files::CHECK_UNIT_INACTIVE,
        files::CHECK_PORT,
        files::CHECK_PROFILE,
        files::STEP_CHANGED,
        files::RUN_BY_PATH,
        files::PACKAGE_INSTALL,
        files::PACKAGE_UPGRADE,
        files::WRITTEN_TO,
        files::RUN_SH_SHA256,
        files::NOT_JUDGED,
        files::XATTRS_MEASURED,
        files::FILE_REPLACE,
        files::FILE_CREATE,
        files::UNDO_REPLACE,
        files::UNDO_CREATE,
    ];

    #[test]
    fn the_check_of_the_files_promises_nothing_about_the_procedure() {
        assert!(CHECK_FILES.ends_with(
            "have not changed since pezate wrote them, not that the procedure does what you want)"
        ));
        assert!(!CHECK_FILES.contains("safe"));
    }

    #[test]
    fn the_texts_quoted_in_run_sh_hold_no_single_quote() {
        for t in [
            files::STEP_FAILED,
            files::STEP_CHANGED,
            files::RUN_BY_PATH,
            files::ALL_STEPS_RAN,
        ]
        .iter()
        .chain(files::FILE_STEP_QUOTED)
        {
            assert!(!t.contains('\''), "{t}");
            // Nor anything the shell would read inside single quotes as
            // other than itself: none can, but a backslash or a newline
            // would still read oddly in a file.
            assert!(!t.contains('\\') && !t.contains('\n'), "{t}");
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn the_files_the_executor_cannot_write_are_listed_under_their_reason() {
        let reasons = vec!["executor_cannot_write".to_string()];
        let causes = vec!["file_step_needs_helper".to_string()];
        let paths = vec!["/etc/app/app.conf".to_string()];
        let lines = head_lines(&Head {
            plan_id: "pp-1",
            host_id: "0123",
            plan_hash: "sha256:00",
            created_at: "2026-11-21T03:00:00Z",
            expires_at: "2026-11-22T03:00:00Z",
            reasons: &reasons,
            causes: &causes,
            helper_paths: &paths,
            ..Head::default()
        });
        let why = lines.iter().position(|l| l == WHY).unwrap();
        assert_eq!(
            &lines[why + 1..why + 3],
            [
                format!("- {EXECUTOR_CANNOT_WRITE}"),
                "    /etc/app/app.conf".to_string(),
            ]
        );
        assert_eq!(lines[why + 3], CHECK_FILES);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn no_places_outside_the_restore_scope_gives_the_sentence_and_the_codes() {
        let reasons = vec!["outside_restore_scope".to_string()];
        let causes = vec![
            "diff_kernel_boot".to_string(),
            "new_package_on_diff_backup_host".to_string(),
            "diff_added_removed".to_string(),
        ];
        let lines = head_lines(&Head {
            plan_id: "pp-1",
            host_id: "0123",
            plan_hash: "sha256:00",
            created_at: "2026-11-21T03:00:00Z",
            expires_at: "2026-11-22T03:00:00Z",
            reasons: &reasons,
            causes: &causes,
            ..Head::default()
        });
        let why = lines.iter().position(|l| l == WHY).unwrap();
        assert_eq!(
            lines[why + 1],
            format!("- {OUTSIDE_RESTORE_SCOPE_NO_PLACES} (diff_added_removed, diff_kernel_boot).")
        );
        assert_eq!(lines[why + 2], CHECK_FILES);
        assert!(!lines.iter().any(|l| l.contains(OUTSIDE_RESTORE_SCOPE)));
        // No code of the list: the sentence alone.
        assert_eq!(
            outside_scope_no_places(&["outside_snapshot".to_string()]),
            format!("{OUTSIDE_RESTORE_SCOPE_NO_PLACES}.")
        );
        assert_eq!(
            outside_scope_no_places(&["diff_added_removed".to_string()]),
            "It makes changes that a rollback on this host does not restore, which can be packages it adds or removes, upgrades of some packages, or steps other than package upgrades, unit actions and checks (diff_added_removed)."
        );
        for c in OUTSIDE_RESTORE_SCOPE_NO_PLACE_CAUSES {
            assert!(is_code(c), "{c}");
        }
    }

    #[test]
    fn places_outside_the_restore_scope_are_listed_under_the_heading() {
        let reasons = vec!["outside_restore_scope".to_string()];
        let causes = vec![
            "outside_snapshot".to_string(),
            "diff_added_removed".to_string(),
        ];
        let places = vec!["/srv/app/start.sh".to_string()];
        let lines = head_lines(&Head {
            plan_id: "pp-1",
            host_id: "0123",
            plan_hash: "sha256:00",
            created_at: "2026-11-21T03:00:00Z",
            expires_at: "2026-11-22T03:00:00Z",
            reasons: &reasons,
            causes: &causes,
            outside_scope: &places,
            ..Head::default()
        });
        let why = lines.iter().position(|l| l == WHY).unwrap_or(0);
        assert_eq!(
            &lines[why + 1..why + 3],
            [
                format!("- {OUTSIDE_RESTORE_SCOPE}"),
                "    /srv/app/start.sh".to_string(),
            ]
        );
    }

    #[test]
    fn the_fixed_texts_are_one_line_of_plain_ascii_and_promise_nothing() {
        let reasons = REASONS.iter().map(|(_, t)| *t);
        let quoted = files::FILE_STEP_QUOTED.iter().copied();
        for t in ALL.iter().copied().chain(reasons).chain(quoted) {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
            let lower = t.to_ascii_lowercase();
            for word in ["safe to", "verified", "tested", "approved"] {
                assert!(!lower.contains(word), "{word}: {t}");
            }
        }
    }

    #[test]
    fn the_planner_notes_name_the_causes_of_closed_lists_only() {
        assert_eq!(
            planner_notes(
                &[
                    "restore_point_unavailable",
                    "level_b_not_run",
                    "outside_restore_scope",
                    "new_package_unverified",
                ],
                &[
                    "diff_added_removed",
                    "next_update_pins",
                    "Not a code",
                    "outside_snapshot",
                    "rollback_ineffective_subvol_pinned",
                    "new_package_on_diff_backup_host",
                    "diff_cover_changed",
                ],
            ),
            [
                format!(
                    "{RESTORE_POINT_HANDED_OFF} (rollback_ineffective_subvol_pinned, next_update_pins); {RESTORE_POINT_NEXT}."
                ),
                format!(
                    "{OUTSIDE_SCOPE_HANDED_OFF} (outside_snapshot, diff_added_removed); {OUTSIDE_SCOPE_NEXT}."
                ),
                format!(
                    "{} (new_package_on_diff_backup_host).",
                    crate::heading::NEW_PACKAGE_HANDED_OFF
                ),
            ]
        );
        // No cause of the list: the sentence alone.
        assert_eq!(
            planner_notes(&["restore_point_unavailable"], &["diff_store_mode"]),
            [format!("{RESTORE_POINT_HANDED_OFF}; {RESTORE_POINT_NEXT}.")]
        );
        assert!(planner_notes(&["level_b_not_run", "protection_level"], &[]).is_empty());
        // Each cause named under restore_point_unavailable has a fix,
        // and the diff backup's no-place causes are all named.
        for c in RESTORE_POINT_CAUSES {
            assert!(fix(c).is_some(), "{c}");
        }
        for c in OUTSIDE_RESTORE_SCOPE_NO_PLACE_CAUSES {
            assert!(OUTSIDE_SCOPE_CAUSES.contains(c), "{c}");
        }
        for t in [OUTSIDE_SCOPE_HANDED_OFF, RESTORE_POINT_HANDED_OFF] {
            assert!(!t.contains("will not apply"), "{t}");
        }
    }

    #[test]
    fn every_reason_code_of_the_executor_has_a_sentence() {
        for code in [
            "outside_restore_scope",
            "executor_cannot_write",
            "restore_point_unavailable",
            "new_package_unverified",
            "level_b_not_run",
            "protection_level",
            "off_host_effect",
            "writable_by_others",
        ] {
            assert!(reason(code).is_some(), "{code}");
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn the_head_is_in_order_with_the_reasons_and_their_lines() {
        let reasons = vec![
            "outside_restore_scope".to_string(),
            "restore_point_unavailable".to_string(),
        ];
        let causes = vec![
            "boot_outside_snapshot".to_string(),
            "rollback_ineffective_subvol_pinned".to_string(),
            "next_update_pins".to_string(),
        ];
        let outside = vec!["kernel".to_string(), "/srv/app.conf".to_string()];
        let lines = head_lines(&Head {
            plan_id: "pp-1",
            host_id: "0123",
            plan_hash: "sha256:00",
            created_at: "2026-11-21T03:00:00Z",
            expires_at: "2026-11-22T03:00:00Z",
            reasons: &reasons,
            causes: &causes,
            details: &[],
            outside_scope: &outside,
            helper_paths: &[],
            new_packages: &[],
        });
        assert_eq!(lines[0], TITLE);
        assert_eq!(
            lines[4],
            "Prepared from the state of this host at 2026-11-21 03:00:00 UTC. pezate treats this procedure as out of date after 2026-11-22 03:00:00 UTC; ask pezate to plan again instead of running it after that."
        );
        let why = lines.iter().position(|l| l == WHY).unwrap();
        assert_eq!(
            &lines[why + 1..why + 7],
            [
                format!("- {OUTSIDE_RESTORE_SCOPE}"),
                "    kernel".to_string(),
                "    /srv/app.conf".to_string(),
                format!("- {RESTORE_POINT_UNAVAILABLE}"),
                format!("    {}", crate::heading::ROLLED_BACK_FIX),
                format!(
                    "    {RESTORE_POINT_CAUSE} rollback_ineffective_subvol_pinned, next_update_pins"
                ),
            ]
        );
        assert_eq!(lines[why + 7], CHECK_FILES);
        assert_eq!(
            lines.last().unwrap(),
            "Plan pp-1 for host 0123; SHA-256 of the procedure: sha256:00"
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn new_packages_are_listed_right_after_the_title() {
        let reasons = vec!["new_package_unverified".to_string()];
        let causes = vec!["new_package_on_boot_eligible_host".to_string()];
        let new = vec![
            ("libnew1".to_string(), "1.0-1".to_string()),
            ("libnew2".to_string(), "2.0-1".to_string()),
        ];
        let lines = head_lines(&Head {
            plan_id: "pp-1",
            host_id: "0123",
            plan_hash: "sha256:00",
            created_at: "2026-11-21T03:00:00Z",
            expires_at: "2026-11-22T03:00:00Z",
            reasons: &reasons,
            causes: &causes,
            new_packages: &new,
            ..Head::default()
        });
        assert_eq!(
            &lines[..5],
            [
                TITLE.to_string(),
                NEW_PACKAGES_FIRST.to_string(),
                "    libnew1 1.0-1".to_string(),
                "    libnew2 2.0-1".to_string(),
                NOT_RUN.to_string(),
            ]
        );
        // And under its reason, as before.
        let why = lines.iter().position(|l| l == WHY).unwrap();
        assert_eq!(
            &lines[why + 1..why + 4],
            [
                format!("- {NEW_PACKAGE_UNVERIFIED}"),
                "    libnew1 1.0-1".to_string(),
                "    libnew2 2.0-1".to_string(),
            ]
        );
        // Without new packages, the head starts as before.
        let lines = head_lines(&Head {
            reasons: &reasons,
            ..Head::default()
        });
        assert_eq!(&lines[..2], [TITLE.to_string(), NOT_RUN.to_string()]);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn the_details_of_a_boot_finding_are_given_as_codes_under_their_reason() {
        let reasons = vec!["restore_point_unavailable".to_string()];
        let causes = vec!["rollback_boot_config_unknown".to_string()];
        let details = vec![
            (
                "rollback_boot_config_unknown".to_string(),
                "swapfile_in_root".to_string(),
            ),
            // Not a code, and a cause the hand-off does not have: left out.
            (
                "rollback_boot_config_unknown".to_string(),
                "/swap file".to_string(),
            ),
            (
                "rollback_ineffective_subvol_pinned".to_string(),
                "cmdline".to_string(),
            ),
        ];
        let lines = head_lines(&Head {
            plan_id: "pp-1",
            host_id: "0123",
            plan_hash: "sha256:00",
            created_at: "2026-11-21T03:00:00Z",
            expires_at: "2026-11-22T03:00:00Z",
            reasons: &reasons,
            causes: &causes,
            details: &details,
            ..Head::default()
        });
        let why = lines.iter().position(|l| l == WHY).unwrap();
        assert_eq!(
            &lines[why + 1..why + 5],
            [
                format!("- {RESTORE_POINT_UNAVAILABLE}"),
                format!("    {}", crate::heading::BOOT_CONFIG_NOT_SUPPORTED),
                "    Why pezate cannot make one (codes): rollback_boot_config_unknown"
                    .to_string(),
                "    What pezate's check found (a code): swapfile_in_root (rollback_boot_config_unknown)"
                    .to_string(),
            ]
        );
        assert_eq!(lines[why + 5], CHECK_FILES);
    }

    #[test]
    fn show_of_a_hand_off_gives_the_stage_the_reasons_and_the_commands() {
        let causes = vec!["btrfs_not_found".to_string()];
        let details = vec![("btrfs_not_found".to_string(), "missing".to_string())];
        let lines = show_lines(
            "pp-1",
            Some(&[
                "restore_point_unavailable",
                "outside_restore_scope",
                "Bad code",
            ]),
            &causes,
            &details,
        );
        assert_eq!(
            lines,
            [
                "Depth-B (Prepared for you to run), a hand-off: pezate does not apply this procedure; show, approve and rollback refuse it.",
                "Depth-B: Prepared for you to run - outside pezate's checks",
                "pezate does not run this procedure and makes no restore point for it, so pezate's checks and rollback do not cover it.",
                "Hand-off pp-1",
                "Why pezate does not apply it:",
                "- restore_point_unavailable: pezate cannot make a restore point that takes effect on this host.",
                "    btrfs-progs is not installed, so pezate cannot roll back. Install it: apt install btrfs-progs",
                "    Why pezate cannot make one (codes): btrfs_not_found",
                "    What pezate's check found (a code): missing (btrfs_not_found)",
                "- outside_restore_scope: It writes to places that a rollback on this host does not restore",
                "- unknown",
                "To see its summary: pezate status pp-1",
                "To write it out as files to read and run by hand: pezate hand-off pp-1 --out <dir>",
            ]
        );
        for l in &lines {
            assert!(l.bytes().all(|b| (0x20..0x7f).contains(&b)), "{l}");
        }
    }

    #[test]
    fn show_of_a_hand_off_not_listed_still_gives_the_commands() {
        assert_eq!(
            show_lines("pp-2", None, &[], &[]),
            [
                SHOW_STAGE,
                TITLE,
                NOT_RUN,
                "Hand-off pp-2",
                "The reasons are not known: the executor's status did not list this hand-off.",
                "To see its summary: pezate status pp-2",
                "To write it out as files to read and run by hand: pezate hand-off pp-2 --out <dir>",
            ]
        );
    }
}
