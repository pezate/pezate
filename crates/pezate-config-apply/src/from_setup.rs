// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-config-apply --from-setup`: the root end of the first-time
//! setup.
//!
//! `pezate-setup-root` executes this tool as root with the bundle
//! `pezate-setup-bundle/1` on fd 0 (a pipe), the frame
//! `pezate-setup-launcher/1` on fd 3, an environment that holds only
//! `PATH`, `TERM`, [`LOCK_FD_ENV`], when sudo(8) named a person
//! `SUDO_UID`, when the draw-only role is handed over
//! [`DRAW_SIZE_ENV`], and the setup lock inherited.
//! The operator approves the change on the terminal (`/dev/tty`); nothing
//! the setup's unprivileged parts or the AI wrote decides what is shown
//! or asked.
//!
//! The order:
//!
//! 1. refuses unless the effective uid is 0; sets `RLIMIT_CORE` to 0 and
//!    the dumpable attribute to 0 (prctl(2); execve(2) set it back to 1),
//!    as the bundle may hold the API key (`harden_failed`);
//! 2. takes the setup lock ([`lock`]; `setup_busy`, `lock_unsafe`) and,
//!    when it was inherited, moves it to a descriptor of its own that is
//!    close-on-exec, so that usermod(8) and gpasswd(1), which still
//!    inherit fd 3 and the inherited descriptor, cannot keep it;
//! 3. prints [`LEFTOVER_TEMP_LINE`] with the path of each temporary
//!    file (`.<name>.tmp-<pid>`) a killed run left in `/etc/pezate`,
//!    `/etc/pezate/ai.d` or, for the rules file, the polkit rules
//!    directory, and leaves them there; then
//!    refuses when the setup marker (`/etc/pezate/polkit-applied`, the
//!    record of the hand-written apply) exists, printing
//!    [`ALREADY_DONE_LINE`] (`setup_already_done`);
//! 4. reads fd 0 to its end, at most [`BUNDLE_MAX`] bytes
//!    (`bundle_too_large`), and parses the bundle strictly
//!    ([`parse_bundle`]; `bundle_invalid`; a `config_toml` with any byte
//!    but printable ASCII and the newline is `bundle_invalid` with the
//!    detail `config_toml_bytes`, so that nothing is written that the
//!    diff cannot show). This is the only code that reads the bundle;
//!    after it, only the functions of the hand-written apply run. Then
//!    it reads the launcher's frame `pezate-setup-launcher/1` on fd 3
//!    (`launcher_invalid`; none when there is no fd 3), the only source
//!    of the approval key and the person ([`crate::approver`]): the key
//!    and the group are never taken from fd 0;
//! 5. reads the current `/etc/pezate/pezate.toml` as the hand-written
//!    apply reads it (a missing file is allowed) and refuses unless the
//!    bundle's `base_sha256` is its hash, or [`BASE_NONE`] when there is
//!    no file (`config_changed_since_setup`);
//! 6. parses the current file and the proposed `config_toml` with the
//!    hand-written apply's parse (`config_invalid` for the current file,
//!    `setup_config_invalid` for the proposed one), refuses the proposed
//!    `[ai]` table unless `pezate_config::ai::check` accepts it
//!    (`setup_ai_refused`: a refusal here, where the hand-written apply
//!    only warns), then renders the `pezate.toml` it will write from the
//!    parsed values with the setup's own fixed layout ([`render_config`]):
//!    only the values are written, nothing else of the bundle's text
//!    (no comment, spacing or order of its own), and the rendered text
//!    must read back as exactly the values the diff below shows
//!    (`setup_config_invalid` with [`RENDER_DIFFERS`]);
//! 7. builds the structural diff (`pezate_config_diff::diff`) and refuses
//!    a change of any key the setup never changes ([`SETUP_FIXED`];
//!    `setup_field_not_allowed` with the key as the detail; with no
//!    current file, against the built-in defaults). The protection level
//!    is the one key the person chooses in the setup's dialogue
//!    ([`SETUP_PERSON_CHOSEN`]): it is taken only when the current file
//!    declares none and the level is one that [`level_offer`] gives for
//!    what root reads itself (statfs(2) of `/`, and `/usr/bin/snapper`
//!    checked as a program root may run, [`SetupSystem::snapper_installed`]);
//!    otherwise `protection_level_not_offered`, or `setup_field_not_allowed`
//!    when a level is declared already ([`check_person_chosen`]). It
//!    refuses more than [`pezate_config_diff::MAX_MARKED_LINES`] lines
//!    asked one at a time ([`asked_count`]: the marked lines and the
//!    protection level's; `too_many_marks`). With a person on fd 3, it first checks them
//!    again against `/etc/passwd`
//!    and `SUDO_UID` (`approver_refused`), parses the key with
//!    `pezate_approval::Signer::parse` (`launcher_invalid`), refuses a
//!    `signers.d/<name>.pub` that holds another key (`signer_exists`;
//!    a file holding the same key, under any name, is shown as already
//!    registered and nothing is written for it) and a `signers.d` that
//!    would hold more than [`approver::MAX_SIGNERS`] files with the new
//!    one (`signers_invalid`), and looks the person up
//!    in `pezate-admin` (`admin_group_missing`). The `[APPROVER]` line
//!    (name and fingerprint) and the `[GROUP]` line count among the
//!    marked lines;
//! 8. checks the AI key file's place (`ai_key_file_mode`,
//!    `ai_key_dir_missing`, `ai_key_not_placed`) and keeps a copy of a
//!    key placed now, in memory, to put it back if a later write fails;
//! 9. runs every check and the generation of the hand-written apply for
//!    the proposed configuration (health-check profiles, the webhook's
//!    files, the template, every target), and reads the polkit rules in
//!    place now as the `rules_read` step of item 11 reads them (no link,
//!    owner, not writable by group or others, at most 1 MiB; a missing
//!    file is fine), so that a rules file the restore could not write
//!    back is refused with that step's code before anything is asked;
//! 10. on `/dev/tty` (`no_terminal`, `terminal_unwritable`): first, on a
//!     host declared `PL0` whose `/` is not btrfs and whose proposed file
//!     keeps `snapper`, the setup's own proposal of `snapshot.backend =
//!     "diff-backup"` ([`diff_backup_offer`], made and checked by this
//!     code before anything is asked, never taken from the bundle): its
//!     `[LOWER]` line with [`DIFF_BACKUP_OFFER_RISK`], asked on its own
//!     ([`ask_offer`]; `y` adds it to the diff below, any other answer
//!     keeps the method). Then it shows the
//!     diff (or [`UNCHANGED_LINE`] for an empty one), whether the key
//!     is placed or replaces one, and the protection level with whether
//!     pezate applies changes at it ([`level_lines`]), asks `y` for each
//!     marked line, one at a time, whatever its mark, and for the
//!     protection level's line, marked or not, then `y` for the whole change (or
//!     [`UNCHANGED_PROMPT`]). Typed-ahead input is dropped before each
//!     question (`tcflush(TCIFLUSH)`), and the last question drops again
//!     what is typed in the first [`QUIET_BEFORE_READ`] after it is on
//!     the screen. Any other answer, a line the end of input cuts before
//!     its newline, or the end of input, writes nothing (`declined`).
//!     Before the screen, the files this run writes are taken as one
//!     value, and so is everything under `/etc/pezate` with the polkit
//!     rules in place ([`review`]); both are made again in item 11.
//!     When the launcher left a draw-only role running
//!     ([`SetupSystem::draw_role`], [`draw_role`]: `--draw-fd`) and there
//!     is no proposal of the setup's own to ask, the screen is not shown
//!     by this program: it goes to the role as one review with that
//!     value as its check value, read only, exactly one answer is read,
//!     the role is stopped, and root prints its own last check (four
//!     lines, then every line the line form asks on its own, each with
//!     its mark and why it is asked) and asks once, where only `y` or
//!     `yes` writes ([`review`], which names every refusal). A role that
//!     was handed over and is not used is stopped first, and one line
//!     says the screen goes on as text ([`DRAW_FALLBACK_LINE`]);
//! 11. turns off `ISIG` on the terminal, checks the base hash and the
//!     marker again, reads the polkit rules again, and refuses unless
//!     the files to write and everything under `/etc/pezate` with those
//!     rules are what they were before the screen
//!     (`config_changed_since_setup` with the detail `since_review`;
//!     in the record, under the step `rules_read`); then writes, each
//!     atomically: the AI key
//!     `ai.d/api-key` (root:root 0600, checked after the write; put back
//!     as it was if a later step fails), `signers.d/<name>.pub` (root
//!     0644; `signers.d` made 0755 if missing, and taken away again,
//!     when empty, if a later step fails; never over a file, and with no
//!     temporary name in `signers.d`: [`fsio::write_new`]),
//!     `pezate.toml.before-setup` (the
//!     current file, if there was one) and `pezate.toml` (the rendered
//!     text of item 6; both only when the diff is not empty or there was
//!     no file), the person added to
//!     `pezate-admin` (usermod(8), then `/etc/group` read again; taken
//!     out again with gpasswd(1) if a later step fails), the snapper step
//!     ([`crate::setup_snapper`]: the configuration `root` created when
//!     missing, kept if a later step fails; `pezate-exec` added to
//!     `ALLOW_USERS`, set back if a later step fails; `snapper_failed`),
//!     each a marked line `[SNAPPER]` asked on the screen, then the
//!     executor restarted ([`crate::setup_restart`]: `systemctl restart
//!     pezated-exec.service`, then `systemctl is-active` until it is
//!     active, at most 10 seconds; a marked line `[RESTART]`; a failure
//!     undoes nothing and the setup goes on), then the hand-written
//!     apply's files (the polkit rules and the marker, also for an empty
//!     diff, so that the setup is finished). The restart comes before the
//!     marker, so that no executor running the older configuration ever
//!     finds the marker and accepts an approval. The polkit rules are read
//!     again before the first write (`rules_read`), as they may have
//!     changed since item 9. A file counts as written only once its
//!     rename over the target succeeded: a write that fails before its
//!     rename (the temporary file, if created, is removed) left the
//!     target as it was. If any of these steps fails, every file written
//!     so far is put back, in the reverse order and still with `ISIG` off
//!     (see `write_all` and `restore`): the marker removed, the previous
//!     polkit rules written back (or removed), `pezate.toml` written back
//!     from `pezate.toml.before-setup` (or removed on a fresh install),
//!     then the key; a step that failed before its rename is not put
//!     back. Then one of these is printed: [`NOTHING_WRITTEN_LINE`] when
//!     no rename happened (turning `ISIG` off, the checks again, reading
//!     the polkit rules, or the first write failing before its rename,
//!     such as the key's), [`RESTORED_COPY_KEPT_LINE`] when every file
//!     was put back and this run wrote the copy, [`RESTORED_LINE`] when
//!     every file was put back and it did not, or [`RESTORE_FAILED_LINE`]
//!     with the files that may be left and what to do by hand:
//!     [`RESTORE_BY_HAND`] only when this run wrote the copy
//!     `pezate.toml.before-setup` (so the copy is the file this run
//!     replaced), [`CONFIG_KEPT_BY_HAND`] when there was a `pezate.toml`
//!     but this run did not change it, [`REMOVE_BY_HAND`] on a fresh
//!     install, and then [`key_not_restored_line`] when the AI key file
//!     is among the files left. One [`AUDIT_FAILED_EVENT`] record
//!     ([`failure_record`]) is
//!     sent; when the system log does not take it,
//!     [`AUDIT_FAILED_NOT_SENT_LINE`] is printed after the lines above.
//!     The exit status is the failing step's code either way. Then turns
//!     `ISIG` back on;
//! 12. sends one line to the system log ([`audit_record`]): the event,
//!     the hashes of the old and new configuration, the number of changes
//!     and of marked changes of each kind, the names of the changed keys,
//!     each lowered key with its fixed word before and after, `SUDO_UID`,
//!     the approver's name and key fingerprint, whether the key was added
//!     and who was added to `pezate-admin`, whether an AI key was
//!     written, and the protection level with whether pezate applies
//!     changes at it; never a text value, the AI key or a public key. The line
//!     goes to `/dev/log`, where any local process can write the same
//!     tag: it is a record, not a proof;
//! 13. prints what was written, asks systemd once to start the first
//!     download without waiting for it
//!     ([`crate::setup_restart::start_first_fetch`]: `systemctl start
//!     --no-block pezate-fetch.service`; when that fails, one line and
//!     the same result), and prints the final screen:
//!     [`FINAL_SCREEN_GROUP`] when this run added the person to
//!     `pezate-admin` (they log in again), else [`FINAL_SCREEN`]; both
//!     end with the line on the first download. Nothing is printed on
//!     automatic approval (the setup never signs a policy; `pezate help`
//!     names `sudo pezate-config-apply --auto-policy`). When
//!     the restart failed, it prints the warnings, then
//!     [`crate::setup_restart::RESTART_FAILED_LINE`] instead of the final
//!     screen, and refuses with `executor_restart_failed` (nothing is
//!     undone; the record says `executor_restarted=failed`).
//!
//! The key is never printed, logged or put in an error; its bytes and the
//! bundle's are overwritten with zeros when dropped (best effort: a
//! string with JSON escapes passes through the JSON reader's own buffer).
//!
//! Behaviour taken from the manual pages only: flock(2), open(2),
//! fstat(2), fstatat(2), statfs(2), termios(3), prctl(2), setrlimit(2),
//! proc_locks(5), syslog(3) (the priority prefix of a message to
//! `/dev/log`), random(4), readlink(2), getdents(2) through readdir(3). snapper is looked at as a file ([`real::program_ok`])
//! and run only by the snapper step after the group
//! ([`crate::setup_snapper`], which names the manual pages it follows);
//! systemctl only by the restart ([`crate::setup_restart`], likewise).

// The system traits answer `Err(())` on purpose: each failure maps to
// one fixed refusal code and nothing else is shown (no errno text, and
// never anything of the bundle).
#![allow(clippy::result_unit_err)]

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;

use pezate_config::level_offer::{level_offer, LevelFacts, LevelOffer};
use pezate_config::{Declaration, ProtectionLevel};
use pezate_config_diff::{Change, Current, Diff, Mark, MAX_MARKED_LINES};
use serde::Deserialize;

use crate::approver::{self, ApproverPlan, GroupPlan, SignerPlan};
use crate::auto_policy;
use crate::setup_snapper::{self, SnapperPlan};
use crate::{
    check_config_mode, fsio, host_warnings, open_dir_or, parse_config, prepare, read_config_file,
    snapshot_warnings, write_prepared_counted, Error, Options, Paths, System, Warning,
};

pub mod review;

pub mod draw_role;

/// The snapper program whose presence offers Protect-1
/// ([`SetupSystem::snapper_installed`]); the executor's path.
pub const SNAPPER_PROGRAM: &str = "/usr/bin/snapper";

/// The option that selects this mode. Only alone.
pub const SETUP_OPTION: &str = "--from-setup";

/// The bundle's format name.
pub const BUNDLE_SCHEMA: &str = "pezate-setup-bundle/1";

/// The largest bundle read from fd 0.
pub const BUNDLE_MAX: usize = 64 * 1024;

/// `base_sha256` when there was no `pezate.toml` to start from.
pub const BASE_NONE: &str = "none";

/// The longest AI key, in bytes.
pub const KEY_MAX: usize = 512;

/// The variable that carries the number of the inherited lock descriptor
/// (`pezate-setup-root`'s `LOCK_FD_ENV`).
pub const LOCK_FD_ENV: &str = "PEZATE_SETUP_LOCK_FD";
/// The terminal's size before the draw-only role was started, as
/// `<columns>x<rows>` (`pezate-setup-root`'s `DRAW_SIZE_ENV`): root's
/// last check after the role counts with no more than it
/// ([`review::final_check`]).
pub const DRAW_SIZE_ENV: &str = "PEZATE_SETUP_DRAW_SIZE";

/// The value of [`DRAW_SIZE_ENV`]: two decimal numbers from 1 to 9999
/// joined by `x`; `None` for anything else.
pub fn draw_size(value: Option<&std::ffi::OsStr>) -> Option<(usize, usize)> {
    let s = value?.to_str()?;
    let (c, r) = s.split_once('x')?;
    let num = |t: &str| {
        (!t.is_empty() && t.len() <= 4 && t.bytes().all(|b| b.is_ascii_digit()))
            .then(|| t.parse::<usize>().ok())
            .flatten()
            .filter(|n| *n > 0)
    };
    Some((num(c)?, num(r)?))
}

/// The line printed when the setup marker exists: the same text as
/// `pezate-setup-root` and the `pezate` entry point.
pub const ALREADY_DONE_LINE: &str = "pezate: a configuration already exists; to change it, \
     edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply";

/// Shown instead of the diff when the proposed file acts exactly as the
/// current one.
pub const UNCHANGED_LINE: &str = "The configuration is unchanged.";

/// Asked for an empty diff.
pub const UNCHANGED_PROMPT: &str =
    "Finish the setup with this configuration (place the AI key, if any, \
     make the system changes above, apply the polkit rules and restart the executor)? \
     [Y/n]: ";

/// The name of the step of the approval screen, in its heading
/// ([`review_heading`]).
pub const STEP_REVIEW: &str = "Review and save";

/// The heading of the approval screen, its first line:
/// `== Review and save ==`. The marks are not translated; the name is
/// ([`crate::setup_texts::shown`]).
pub fn review_heading() -> String {
    format!("== {STEP_REVIEW} ==")
}

/// The first paragraph of the approval screen, under
/// [`review_heading`].
pub const SCREEN_HEADER: &str = "pezate setup: review the change to /etc/pezate/pezate.toml.";

/// Shown under the diff when the bundle holds a key.
pub const KEY_LINE: &str = "AI key: will be placed (not shown)";

/// Shown under the diff when the bundle's key replaces the one placed.
pub const KEY_REPLACE_LINE: &str = "AI key: will replace the key placed now (neither is shown)";

/// Asked after each marked line. Each of these questions ([`ask`]):
/// Enter alone or `y` approves, `n`, `N` or `no` writes nothing,
/// anything else asks again.
pub const MARK_PROMPT: &str = "Approve this marked change? [Y/n]: ";

/// Asked after the protection level's line, marked or not.
pub const LEVEL_PROMPT: &str = "Approve this protection level? [Y/n]: ";

/// Asked after the marked lines.
pub const WHOLE_PROMPT: &str = "Write this configuration, make the system changes above and \
     restart the executor? [Y/n]: ";

/// How many answers that are neither yes nor no one question takes
/// before it writes nothing.
pub const ASK_AGAIN_MAX: usize = 3;

/// How long the last question (the whole change) waits once it is on the
/// screen before it reads: what is typed in that time is dropped, so the
/// second Enter of a double Enter at the question before cannot answer
/// it.
pub const QUIET_BEFORE_READ: std::time::Duration = std::time::Duration::from_millis(300);

/// Printed when an answer is not yes.
pub const DECLINED_LINE: &str = "Nothing was written.";
/// Printed before the first question of the root screen in line form
/// when the launcher handed over a draw-only role that is not used (it
/// did not pass the checks, the review could not be built, or the
/// setup's own proposal is asked first). The launcher's own line for the
/// same case (`pezate_setup_root::draw::FALLBACK_LINE`; a test holds
/// them equal).
pub const DRAW_FALLBACK_LINE: &str =
    "The full-screen view did not start. The setup continues here as text.";

/// Printed on stderr last, after the refused line, when the run stopped
/// before it began to write its first file ([`nothing_saved_lines`]): the
/// same text as `pezate-setup-root`'s line after its own stops (a test
/// keeps the two the same).
pub const NOTHING_SAVED_LINE: &str = "pezate did not change anything in /etc/pezate during this \
     setup, so there is nothing to remove or undo. Run pezate again to start over.";

/// Printed right after [`NOTHING_SAVED_LINE`]: where the way to configure
/// by hand is described. The same text as `pezate-setup-root`'s line (a
/// test keeps the two the same).
pub const HAND_LINE: &str = "To configure pezate by hand instead, see pezate help.";

/// Printed after [`NOTHING_SAVED_LINE`] when the launcher's frame named an
/// approver: the launcher hands off only after the approval key step, so
/// the person's key is there. The same text as `pezate-setup-root`'s line
/// (a test keeps the two the same).
pub const KEY_KEPT_LINE: &str = "Your approval key stays in ~/.config/pezate; the next \
     run checks it and asks for its passphrase.";

/// How far [`run_from_setup`] went, for [`nothing_saved_lines`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Progress {
    /// Set right before the first file write begins; never set back.
    pub began: bool,
    /// The launcher's frame on fd 3 named an approver (its key step ran).
    pub approver: bool,
    /// The language of the bundle, once read (English before): the
    /// lines after the run are shown in it ([`crate::setup_texts`]).
    pub lang: pezate_i18n::Lang,
}

/// The lines that follow this end of [`run_from_setup`] on stderr: only
/// for a refusal (the decline among them) before the first write began,
/// [`NOTHING_SAVED_LINE`], [`HAND_LINE`], then [`KEY_KEPT_LINE`] when
/// there was an approver. None for `setup_already_done` (an earlier
/// setup was saved), after a write began (whatever the result) or for a
/// success.
pub fn nothing_saved_lines(
    result: &Result<SetupReport, Error>,
    progress: Progress,
) -> Vec<&'static str> {
    match result {
        Err(e) if !progress.began && e.code != "setup_already_done" => {
            let mut lines = vec![NOTHING_SAVED_LINE, HAND_LINE];
            if progress.approver {
                lines.push(KEY_KEPT_LINE);
            }
            lines
        }
        _ => Vec::new(),
    }
}

/// Printed last, after the files written and the executor restarted,
/// when this run added the person to `pezate-admin`: the one thing left
/// is to log in again, for the group to take effect; then what happens
/// next, the first download and how to see its progress.
pub const FINAL_SCREEN_GROUP: &[&str] = &[
    "pezate setup is complete. Log in again for the group pezate-admin to take effect.",
    "pezate now downloads vulnerability information for the first time. This usually takes 2 to 3 hours (about 2.5 hours in our tests); most of this time is spent downloading data, and pezate asks the AI only when there is something to plan from. To see the progress, run pezate status.",
];

/// Printed last instead of [`FINAL_SCREEN_GROUP`] when this run added no
/// one to the group (the person was a member already, or there was no
/// person): nothing is left to do, and the same line on the first
/// download.
pub const FINAL_SCREEN: &[&str] = &["pezate setup is complete.", FINAL_SCREEN_GROUP[1]];

/// After `wrote <path of the key file>`: never its bytes.
pub const KEY_WRITTEN_SUFFIX: &str = " (mode 0600; the key is not shown)";

/// The warning when the system log did not take the record.
pub const AUDIT_NOT_SENT: &str = "setup_record_not_sent";

/// The sentence after [`AUDIT_NOT_SENT`].
pub const SETUP_WARNINGS: &[(&str, &str)] = &[(
    AUDIT_NOT_SENT,
    "the record of this setup could not be sent to the system log (/dev/log); the files were written",
)];

/// Printed (to stdout, after the failure lines) when the system log did
/// not take the [`AUDIT_FAILED_EVENT`] record of a failed write: the same
/// code as [`AUDIT_NOT_SENT`], in the form `pezate-config-apply:
/// warning: <code>: <sentence>` of the warning after a success. The exit
/// status stays the failing step's.
pub const AUDIT_FAILED_NOT_SENT_LINE: &str = "pezate-config-apply: warning: \
     setup_record_not_sent: the record of this failed setup could not be sent to the \
     system log (/dev/log)";

/// The event name of the record.
pub const AUDIT_EVENT: &str = "setup_applied";

/// The codes only `--from-setup` gives, and their exit statuses. It also
/// gives codes of [`crate::CODES`] where they fit (`usage` 2, `not_root`
/// and `clock_invalid` 3, `config_not_found` and `config_invalid` 4, the
/// health-check, webhook and template codes 4 and 5, the file codes 6,
/// `io` and `permission` 7). Statuses 9 to 15 and 32 are new; none
/// overlaps `--auto-policy`'s (16 to 19 and 33 to 35),
/// `pezate-setup-root`'s (20 to 31, 36 and 37) or the `pezate` entry
/// point's.
pub const SETUP_CODES: &[(&str, u8)] = &[
    // The proposed configuration is refused by the same parse as a
    // hand-written file (the detail and field are the parser's).
    ("setup_config_invalid", 4),
    // pezate_config::ai::check refuses the proposed [ai] (a refusal
    // here, not a warning as by hand).
    ("setup_ai_refused", 4),
    // An endpoint is set, the bundle has no key and none is placed.
    ("ai_key_not_placed", 4),
    // The proposal changes a key the setup never changes (the detail is
    // the key).
    ("setup_field_not_allowed", 4),
    // The proposal declares a protection level that root's own reading
    // of this server does not allow, or one that is not valid (the
    // detail is the level's code).
    ("protection_level_not_offered", 4),
    // The key file or ai.d has another type, owner, group or mode, before
    // or after the write.
    ("ai_key_file_mode", 6),
    ("ai_key_dir_missing", 6),
    ("harden_failed", 7),
    ("bundle_invalid", 9),
    ("bundle_too_large", 9),
    ("setup_busy", 10),
    ("lock_unsafe", 10),
    ("setup_already_done", 11),
    ("config_changed_since_setup", 12),
    ("too_many_marks", 13),
    ("declined", 14),
    ("no_terminal", 15),
    ("terminal_unwritable", 15),
    // The frame on fd 3 (pezate-setup-launcher/1) is not the format, or
    // its key is not one allowed signer key.
    ("launcher_invalid", 9),
    // The person of fd 3 is refused again here (the detail says why).
    ("approver_refused", 4),
    // signers.d/<name>.pub holds another key: never replaced.
    ("signer_exists", 6),
    // signers.d cannot be read as the executor reads it.
    ("signers_invalid", 6),
    // approval.signers is not the default directory.
    ("signers_not_default", 4),
    // There is no group pezate-admin.
    ("admin_group_missing", 4),
    // usermod failed, or the person is not in the group afterwards.
    ("group_add_failed", 7),
    // snapper failed, or ALLOW_USERS does not read back as set.
    ("snapper_failed", 7),
    // systemctl restart failed, or the executor was not active in time;
    // everything was written and nothing is undone.
    (crate::setup_restart::RESTART_FAILED, 32),
];

/// The line after a `--from-setup` refusal, if there is more to say.
pub fn setup_hint(code: &str) -> Option<&'static str> {
    match code {
        "too_many_marks" => Some(
            "the change has more than 20 marked lines; nothing was written. Run the setup \
             again and choose fewer changes, or edit /etc/pezate/pezate.toml by hand and \
             run: sudo pezate-config-apply",
        ),
        "config_changed_since_setup" => Some(
            "/etc/pezate/pezate.toml changed while the setup ran; nothing was written. \
             Run the setup again",
        ),
        "setup_busy" => Some("another setup is running; nothing was written"),
        "signer_exists" => Some(
            "/etc/pezate/signers.d already has a file of this name with another key; it is \
             never replaced and nothing was written. Move it away, or register the key by \
             hand, then run the setup again",
        ),
        "approver_refused" | "admin_group_missing" | "signers_invalid" | "signers_not_default" => {
            Some(
                "nothing was written. To add the approval key and the group by hand, see \
                 \"2. Allow yourself to approve\" in the getting-started guide",
            )
        }
        "declined" => Some("nothing was written"),
        "protection_level_not_offered" => Some(PROTECTION_LEVEL_NOT_OFFERED_HINT),
        "setup_config_invalid" | "setup_ai_refused" | "bundle_invalid" | "bundle_too_large" => {
            Some(
                "the setup's proposal was refused; nothing was written. To configure by \
                 hand, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply",
            )
        }
        _ => None,
    }
}

/// The fixed paths of this mode besides [`Paths`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupPaths {
    /// The setup lock (`pezate-setup-root`'s).
    pub lock: String,
    /// The copy of the current file, in `Paths::config_dir`.
    pub before_setup_name: String,
    /// The account database, for the person of fd 3.
    pub passwd: String,
    /// The approvers' directory, in `Paths::config_dir` (the default of
    /// `approval.signers`, which the setup never changes).
    pub signers_name: String,
    /// snapper's configuration directory, read for the snapper step
    /// ([`crate::setup_snapper`]).
    pub snapper_configs: String,
}

impl SetupPaths {
    /// The installed locations.
    pub fn production() -> SetupPaths {
        SetupPaths {
            lock: "/run/pezate-setup.lock".to_string(),
            before_setup_name: "pezate.toml.before-setup".to_string(),
            passwd: "/etc/passwd".to_string(),
            signers_name: "signers.d".to_string(),
            snapper_configs: "/etc/snapper/configs".to_string(),
        }
    }
}

/// The terminal the operator answers on.
pub trait Terminal {
    /// Write all of `s`. `Err` when it could not.
    fn write_str(&mut self, s: &str) -> Result<(), ()>;
    /// One line, without its end. `Ok(None)` at the end of input.
    fn read_line(&mut self) -> Result<Option<String>, ()>;
    /// Drop the input typed but not read yet (`tcflush(TCIFLUSH)`).
    fn flush_input(&mut self) -> Result<(), ()>;
    /// Wait until what was written has reached the terminal
    /// (`tcdrain(3)`): the question is on the screen before its answer
    /// is read.
    fn flush_output(&mut self) -> Result<(), ()>;
    /// Wait `d`, so that input typed meanwhile is dropped by the next
    /// [`Terminal::flush_input`]. The tests' fake does not wait.
    fn wait(&mut self, d: std::time::Duration);
    /// Whether it is a terminal (isatty(3)). A question that Enter alone
    /// answers with yes is read from a terminal only.
    fn is_terminal(&mut self) -> bool;
    /// Turn the terminal's signal characters off (`false`: `ISIG`
    /// cleared, so Ctrl-C and Ctrl-\ send nothing) or back to what they
    /// were (`true`).
    fn set_signals(&mut self, on: bool) -> Result<(), ()>;
    /// The terminal's width in columns (`TIOCGWINSZ`); `None` when it
    /// cannot tell. Only the wrapping of the screen's sentences depends
    /// on it ([`crate::setup_texts::Translated`]).
    fn columns(&mut self) -> Option<usize> {
        None
    }
    /// The width the screen's sentences are wrapped to
    /// ([`pezate_i18n::wrap_width`] of [`Terminal::columns`]).
    fn wrap_width(&mut self) -> usize {
        pezate_i18n::wrap_width(self.columns())
    }
    /// The terminal's height in rows (`TIOCGWINSZ`); `None` when it
    /// cannot tell. Only the paging of root's last check depends on it
    /// ([`review::final_check`]).
    fn rows(&mut self) -> Option<usize> {
        None
    }
    /// `s` as [`Terminal::write_str`] would put it on the screen (in
    /// the language and wrapped, for [`crate::setup_texts::Translated`]),
    /// so that its lines can be counted before they are written.
    fn rendered(&mut self, s: &str) -> String {
        s.to_string()
    }
}

/// What `--from-setup` needs from the system besides [`System`].
pub trait SetupSystem: System {
    /// This value as a plain [`System`]. Written out by each impl
    /// because trait upcasting needs Rust 1.86 and the MSRV is older.
    fn as_system(&self) -> &dyn System;
    /// `RLIMIT_CORE` 0 and not dumpable.
    fn harden(&self) -> Result<(), ()>;
    /// The value of [`LOCK_FD_ENV`], if set.
    fn lock_fd_env(&self) -> Option<std::ffi::OsString>;
    /// The value of `SUDO_UID`, if set. The setup writes it to the record
    /// ([`sudo_uid_word`]) and checks it against the person of fd 3;
    /// `--auto-policy` signs as the person it names ([`auto_policy`]).
    /// With [`SetupSystem::lock_fd_env`] and
    /// [`SetupSystem::draw_size_env`], the only variables read.
    fn sudo_uid_env(&self) -> Option<std::ffi::OsString> {
        None
    }
    /// The value of [`DRAW_SIZE_ENV`], if set; read only when a role
    /// was handed over.
    fn draw_size_env(&self) -> Option<std::ffi::OsString> {
        None
    }
    /// Open the terminal (`/dev/tty`).
    fn terminal(&self) -> Result<Box<dyn Terminal>, ()>;
    /// 32 random bytes for this run ([`review::Nonce`]), from the
    /// kernel's generator. `Err` when they cannot be had; the default,
    /// so that a system which gives none writes nothing.
    fn review_nonce(&self) -> Result<[u8; 32], ()> {
        Err(())
    }
    /// The draw-only role the launcher left running, once; `Ok(None)`
    /// when there is none, the default. Then the root screen is shown by
    /// this program itself, in line form. `Ok(None)` also when the
    /// launcher handed one over that did not pass the checks and was
    /// stopped (the terminal was put back and [`DRAW_FALLBACK_LINE`] is
    /// printed). `Err` when one was handed over and could not be taken
    /// or stopped: nothing is asked and nothing is written.
    fn draw_role(&self) -> Result<Option<Box<dyn review::DrawRole>>, ()> {
        Ok(None)
    }
    /// Whether [`SetupSystem::draw_role`] stopped a role that was handed
    /// over and did not pass the checks.
    fn draw_fell_back(&self) -> bool {
        false
    }
    /// Send one record line to the system log.
    fn audit(&self, line: &str) -> Result<(), ()>;
    /// The process id, as `/proc/locks` shows it.
    fn pid(&self) -> u32 {
        std::process::id()
    }
    /// Whether a snapshot method is available on this host (`/` is
    /// btrfs), for the sentence shown with `snapshot.backend =
    /// "diff-backup"`. `false` when it cannot be told.
    fn snapshot_available(&self) -> bool {
        false
    }
    /// Whether snapper is installed: [`SNAPPER_PROGRAM`] is a program
    /// root may run ([`real::program_ok`]: a regular file of root, not
    /// writable by group or others, executable, in a directory of root
    /// that group and others cannot write, reached with no link). Read by
    /// root itself, for [`level_offer`]; `false` when it cannot be told.
    fn snapper_installed(&self) -> bool {
        false
    }
    /// The frame on fd 3 (`pezate-setup-launcher/1`), read to its end,
    /// at most [`approver::LAUNCHER_MAX`] + 1 bytes; `Ok(None)` when
    /// there is no fd 3. `Err` when fd 3 is not a pipe or cannot be read.
    /// fd 3 is looked at as it was when the process started, before it
    /// opened or duplicated anything (a descriptor made later at the
    /// number 3 is not the launcher's).
    fn launcher_input(&self) -> Result<Option<Vec<u8>>, ()> {
        Ok(None)
    }
    /// Run [`approver::USERMOD`] with [`approver::usermod_args`], after
    /// checking it again as a program root may run ([`real::program_ok`]);
    /// no shell, a cleared environment ([`real::run_checked`]); `Ok` when
    /// it exited 0.
    fn add_to_group(&self, _name: &str) -> Result<(), ()> {
        Err(())
    }
    /// Run [`approver::GPASSWD`] with [`approver::gpasswd_args`] (to put
    /// the group back after a later failure), after checking it again as
    /// a program root may run ([`real::run_checked`]); `Ok` when it
    /// exited 0.
    fn remove_from_group(&self, _name: &str) -> Result<(), ()> {
        Err(())
    }
    /// Run [`SNAPPER_PROGRAM`] with `args` (built by
    /// [`crate::setup_snapper`] from constants and values root read),
    /// after checking it again as a program root may run
    /// ([`real::program_ok`]); no shell, an environment of `PATH` only,
    /// no input ([`real::run_checked`]). `Ok` when it exited 0.
    fn snapper_run(&self, _args: &[&str]) -> Result<(), ()> {
        Err(())
    }
    /// Run [`crate::setup_restart::SYSTEMCTL`] with `args` (constants of
    /// [`crate::setup_restart`]), after checking it again as a program
    /// root may run ([`real::program_ok`]); no shell, an environment of
    /// `PATH` only, no input ([`real::run_checked`]). `Ok` when it exited 0.
    /// The setup runs it to restart the executor and, at the end of a
    /// setup that succeeded, to start the first download.
    fn systemctl_run(&self, _args: &[&str]) -> Result<(), ()> {
        Err(())
    }
    /// Wait one second between two looks at whether the executor is
    /// active.
    fn pause(&self) {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    /// The executor's host id ([`auto_policy::real::host_id`];
    /// `--auto-policy` only).
    fn host_id(&self) -> Result<String, ()> {
        Err(())
    }
    /// A new random policy id, 32 lower-case hex digits
    /// ([`auto_policy::real::random_id`]; `--auto-policy` only).
    fn random_id(&self) -> Result<String, ()> {
        Err(())
    }
    /// Sign the request's bytes as the person, with one run of
    /// ssh-keygen ([`auto_policy::real::sign`]; `--auto-policy` only):
    /// the armoured signature it printed, or how it ended.
    /// `pezate_approval::signing::sign_with_retries` decides whether it
    /// is called again with the same request.
    fn sign_policy(
        &self,
        _req: &auto_policy::SignRequest<'_>,
    ) -> pezate_approval::signing::Attempt {
        pezate_approval::signing::Attempt::Stopped
    }
    /// Whether the request's key opens with the empty passphrase, asked
    /// of ssh-keygen as the person, with the same request as
    /// [`SetupSystem::sign_policy`] ([`auto_policy::real::passphrase`];
    /// `--auto-policy` only). `Err` when it could not tell: then nothing
    /// is signed.
    fn key_passphrase(
        &self,
        _req: &auto_policy::SignRequest<'_>,
    ) -> Result<auto_policy::Passphrase, ()> {
        Err(())
    }
}

/// Bytes that may hold the key, overwritten with zeros when dropped.
pub struct Secret(Vec<u8>);

impl Secret {
    /// The bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The size of the allocation, for the tests.
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// Overwrite the whole allocation with zeros, also the part past the
    /// length that a shortened buffer still holds (no reallocation: the
    /// length is brought back to the capacity it already has).
    fn wipe(&mut self) {
        let cap = self.0.capacity();
        self.0.resize(cap, 0);
        for b in self.0.iter_mut() {
            *b = 0;
        }
        std::hint::black_box(&mut self.0);
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Never shows the bytes.
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(not shown)")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Secret, D::Error> {
        // into_bytes keeps the one allocation: no copy is left behind.
        Ok(Secret(String::deserialize(d)?.into_bytes()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBundle {
    base_sha256: String,
    config_toml: String,
    #[serde(default)]
    ai_key: Option<Secret>,
    language: String,
}

/// A parsed bundle.
#[derive(Debug)]
pub struct Bundle {
    /// `base_sha256`: [`BASE_NONE`] or `sha256:` and 64 lower-case hex
    /// digits.
    pub base_sha256: String,
    /// The proposed `pezate.toml`, not yet parsed. Only its values are
    /// used: the file written is rendered from them ([`render_config`]).
    pub config_toml: String,
    /// The AI key: 1 to [`KEY_MAX`] printable ASCII bytes, no space.
    pub ai_key: Option<Secret>,
    /// The language, one of the closed list.
    pub language: pezate_config::Language,
}

fn is_sha256(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

/// The detail of `bundle_invalid` for a `config_toml` with a byte other
/// than printable ASCII (0x20 to 0x7e) and the newline.
pub const CONFIG_TOML_BYTES: &str = "config_toml_bytes";

/// Parse the bundle: one JSON object with exactly the keys
/// `base_sha256`, `config_toml`, `language` and, optionally, `ai_key`
/// (unknown and repeated keys are refused). `bundle_invalid` otherwise,
/// with no detail (the bytes may hold the key), except
/// [`CONFIG_TOML_BYTES`].
pub fn parse_bundle(bytes: &[u8]) -> Result<Bundle, Error> {
    let bad = || Error::new("bundle_invalid");
    if bytes.len() > BUNDLE_MAX {
        return Err(Error::new("bundle_too_large"));
    }
    let raw: RawBundle = serde_json::from_slice(bytes).map_err(|_| bad())?;
    if raw.base_sha256 != BASE_NONE && !is_sha256(&raw.base_sha256) {
        return Err(bad());
    }
    if !raw
        .config_toml
        .bytes()
        .all(|c| c == b'\n' || (0x20..=0x7e).contains(&c))
    {
        return Err(Error {
            code: "bundle_invalid",
            detail: Some(CONFIG_TOML_BYTES),
            field: None,
            profile: None,
        });
    }
    let language = pezate_config::Language::from_tag(&raw.language).ok_or_else(bad)?;
    if let Some(k) = &raw.ai_key {
        let b = k.bytes();
        if b.is_empty() || b.len() > KEY_MAX || !b.iter().all(|c| (0x21..=0x7e).contains(c)) {
            return Err(bad());
        }
    }
    Ok(Bundle {
        base_sha256: raw.base_sha256,
        config_toml: raw.config_toml,
        ai_key: raw.ai_key,
        language,
    })
}

/// Read `input` to its end, at most [`BUNDLE_MAX`] bytes, into one buffer
/// allocated once and wiped when dropped.
pub fn read_bundle(input: &mut dyn Read) -> Result<Secret, Error> {
    let mut buf = Secret(vec![0; BUNDLE_MAX + 1]);
    let mut n = 0;
    loop {
        if n == buf.0.len() {
            return Err(Error::new("bundle_too_large"));
        }
        match input.read(&mut buf.0[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Error::new("io")),
        }
    }
    if n > BUNDLE_MAX {
        return Err(Error::new("bundle_too_large"));
    }
    let mut out = Secret(vec![0; n]);
    out.0.copy_from_slice(&buf.0[..n]);
    Ok(out)
}

/// The setup lock (see `pezate-setup-root`'s documentation, "The lock
/// across the hand-off").
pub mod lock {
    use std::ffi::OsStr;
    use std::os::fd::OwnedFd;

    use rustix::fs::{self as rfs, FileType, FlockOperation, Mode, OFlags, ResolveFlags};
    use rustix::io::Errno;

    use crate::{fsio, Error};

    /// Held for the life of the process.
    #[derive(Debug)]
    pub struct SetupLock {
        _own: OwnedFd,
        moved: bool,
    }

    impl SetupLock {
        /// Whether the lock was moved from the inherited descriptor to
        /// this process's own (see [`take`]).
        pub fn moved(&self) -> bool {
            self.moved
        }
    }

    /// Move the lock that the inherited descriptor `n` holds (on the
    /// same file as `own`, `st`) to `own`, which is close-on-exec: a
    /// duplicate of `n` is taken with pidfd_getfd(2) from this process
    /// itself (ptrace(2): a process may always act on its own thread
    /// group), checked to be the same file, and unlocked (flock(2): the
    /// lock belongs to the open file description, so `LOCK_UN` on a
    /// duplicate releases it), and then `own` takes the lock with
    /// `LOCK_EX | LOCK_NB`. So no program this tool runs (usermod(8),
    /// gpasswd(1)) can keep the lock by keeping the inherited descriptor
    /// open, which the workspace (no `unsafe`) cannot close or mark
    /// close-on-exec by its number.
    ///
    /// `Ok(false)`: the kernel does not allow pidfd_getfd(2) here; nothing
    /// was changed and the inherited descriptor still holds the lock.
    /// `setup_busy`: another process took the lock in the moment between
    /// the unlock and the lock; nothing has been written yet.
    fn move_lock(n: u32, own: &OwnedFd, st: &rfs::Stat) -> Result<bool, Error> {
        use rustix::process::{getpid, pidfd_getfd, pidfd_open, PidfdFlags, PidfdGetfdFlags};
        let Ok(raw) = i32::try_from(n) else {
            return Ok(false);
        };
        let Ok(me) = pidfd_open(getpid(), PidfdFlags::empty()) else {
            return Ok(false);
        };
        let Ok(dup) = pidfd_getfd(&me, raw, PidfdGetfdFlags::empty()) else {
            return Ok(false);
        };
        let same = rfs::fstat(&dup).map_err(|_| Error::new("lock_unsafe"))?;
        if same.st_dev != st.st_dev || same.st_ino != st.st_ino {
            return Err(Error::new("lock_unsafe"));
        }
        rfs::flock(&dup, FlockOperation::Unlock).map_err(|_| Error::new("lock_unsafe"))?;
        drop(dup);
        match rfs::flock(own, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(true),
            Err(Errno::WOULDBLOCK) => Err(Error::new("setup_busy")),
            Err(_) => Err(Error::new("lock_unsafe")),
        }
    }

    /// Whether `locks` (the text of `/proc/locks`, proc_locks(5)) shows a
    /// `FLOCK` `WRITE` lock held by `pid` on the file `major:minor:ino`
    /// (major and minor in hexadecimal, the inode in decimal). Lines of
    /// waiters (`->`) are not holders.
    pub fn held_by(locks: &str, major: u32, minor: u32, ino: u64, pid: u32) -> bool {
        locks.lines().any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 6 || f[1] != "FLOCK" || f[3] != "WRITE" {
                return false;
            }
            let id: Vec<&str> = f[5].split(':').collect();
            id.len() == 3
                && f[4].parse::<u32>().ok() == Some(pid)
                && u32::from_str_radix(id[0], 16).ok() == Some(major)
                && u32::from_str_radix(id[1], 16).ok() == Some(minor)
                && id[2].parse::<u64>().ok() == Some(ino)
        })
    }

    fn fd_number(v: &OsStr) -> Option<u32> {
        let s = v.to_str()?;
        if s.is_empty() || s.len() > 9 || !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok().filter(|n| *n > 2)
    }

    /// Take the setup lock at `path` (an absolute path, its directory
    /// owned by `owner` and not writable by group or others).
    ///
    /// The file is opened with no link (`O_NOFOLLOW`, no link in any
    /// component), created 0600 if missing, and must be a regular file of
    /// `owner` that group and others cannot use (`lock_unsafe`).
    ///
    /// When `env` (the value of [`super::LOCK_FD_ENV`]) is set, it must be
    /// a descriptor number above 2 whose file (`/proc/self/fd/<n>`) has
    /// the `st_dev` and `st_ino` of this open (`lock_unsafe`). The
    /// workspace forbids `unsafe`, so the inherited descriptor cannot be
    /// used by its number to call flock(2) on it; instead this open takes
    /// `LOCK_EX | LOCK_NB`. If that succeeds, nothing else held the lock.
    /// If it answers `EWOULDBLOCK`, the lock counts as this process's
    /// only when a descriptor named by `env` was checked and
    /// `/proc/locks` shows the exclusive BSD lock on this file held by
    /// `pid` (this process: `pezate-setup-root` took it before it
    /// executed this program, and the pid does not change across
    /// execve(2)); otherwise `setup_busy`. The number is never trusted on
    /// its own. The lock is then moved to this open, which is
    /// close-on-exec ([`move_lock`]), where the kernel allows it.
    pub fn take(
        path: &str,
        owner: u32,
        env: Option<&OsStr>,
        pid: u32,
        proc_locks: &str,
    ) -> Result<SetupLock, Error> {
        let unsafe_lock = || Error::new("lock_unsafe");
        let (dir, name) = path.rsplit_once('/').ok_or_else(unsafe_lock)?;
        let dir = if dir.is_empty() { "/" } else { dir };
        let dir = fsio::open_dir(dir, owner).map_err(|_| unsafe_lock())?;
        if !fsio::is_name(name) {
            return Err(unsafe_lock());
        }
        let below = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH;
        let fd = pezate_safe_open::openat2(
            &dir,
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NOCTTY,
            Mode::from_raw_mode(0o600),
            below,
        )
        .map_err(|_| unsafe_lock())?;
        let st = rfs::fstat(&fd).map_err(|_| unsafe_lock())?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != owner
            || st.st_mode & 0o077 != 0
        {
            return Err(unsafe_lock());
        }
        let inherited = match env {
            None => None,
            Some(v) => {
                let n = fd_number(v).ok_or_else(unsafe_lock)?;
                let other =
                    rfs::stat(format!("/proc/self/fd/{n}").as_str()).map_err(|_| unsafe_lock())?;
                if other.st_dev != st.st_dev || other.st_ino != st.st_ino {
                    return Err(unsafe_lock());
                }
                Some(n)
            }
        };
        match rfs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(SetupLock {
                _own: fd,
                moved: false,
            }),
            Err(Errno::WOULDBLOCK) => {
                let (major, minor) = (rfs::major(st.st_dev), rfs::minor(st.st_dev));
                let held =
                    |n: &u32| held_by(proc_locks, major, minor, st.st_ino, pid).then_some(*n);
                if let Some(n) = inherited.as_ref().and_then(held) {
                    let moved = pid == std::process::id() && move_lock(n, &fd, &st)?;
                    Ok(SetupLock { _own: fd, moved })
                } else {
                    Err(Error::new("setup_busy"))
                }
            }
            Err(_) => Err(unsafe_lock()),
        }
    }
}

/// How many marked changes of each kind, in the order of [`Mark::ALL`].
pub fn mark_counts(d: &Diff) -> [(Mark, usize); 5] {
    Mark::ALL.map(|m| (m, d.changes.iter().filter(|c| c.mark == Some(m)).count()))
}

/// The record sent to the system log after the write: the event, the
/// old and new configuration's hashes (`none` for no old file), the
/// number of changes and of marked changes per kind, the names of the
/// changed keys (fixed names of [`pezate_config_diff::KEYS`], joined by
/// `,`; `-` for none), each [`Mark::Lower`] change with its value before
/// and after ([`lowered_fields`]), the uid sudo(8) names ([`sudo_uid_word`]),
/// whether a key was written, and the protection level written
/// ([`level_words`]), as after a restart of the executor that succeeded.
/// Of the configuration's values only
/// fixed words, numbers and booleans, never a text value, and never the
/// key.
pub fn audit_record(
    base: &str,
    new: &str,
    d: &Diff,
    sudo_uid: Option<&OsStr>,
    key_written: bool,
    level: Declaration,
) -> String {
    audit_record_with(
        base,
        new,
        d,
        sudo_uid,
        key_written,
        None,
        (false, false),
        true,
        level,
    )
}

/// The record's last words: ` protection_level=<code>` (one of
/// `pezate_config::protection_level`'s codes: `PL0` to `PL3`,
/// `not_declared`, `invalid`) and ` applies_changes=yes|no`, whether
/// pezate applies changes at that level, as the screen says it.
pub fn level_words(level: Declaration) -> String {
    format!(
        " protection_level={} applies_changes={}",
        level.code(),
        if level.applies() { "yes" } else { "no" }
    )
}

/// [`audit_record`] with the approval key and the group
/// ([`approver::record_words`]: the person's name, the key's
/// fingerprint, whether the key was added and who was added to
/// `pezate-admin`; never the key itself), before `ai_key_written`, and
/// whether the snapper configuration was created and the executor's
/// user added to `ALLOW_USERS` ([`setup_snapper::record_words`]), and
/// whether the executor was restarted
/// ([`crate::setup_restart::record_words`]), before the protection level.
#[allow(clippy::too_many_arguments)]
pub fn audit_record_with(
    base: &str,
    new: &str,
    d: &Diff,
    sudo_uid: Option<&OsStr>,
    key_written: bool,
    approver: Option<&ApproverPlan>,
    (snapper_created, allow_added): (bool, bool),
    restarted: bool,
    level: Declaration,
) -> String {
    let mut s = format!(
        "{AUDIT_EVENT} base={base} config={new} changes={}",
        d.changes.len()
    );
    for (m, n) in mark_counts(d) {
        let _ = write!(s, " {}={n}", m.code().to_ascii_lowercase());
    }
    let _ = write!(s, " fields={}", changed_fields(d));
    let _ = write!(s, " lowered={}", lowered_fields(d));
    let _ = write!(s, " sudo_uid={}", sudo_uid_word(sudo_uid));
    s.push_str(&approver::record_words(approver, true));
    let _ = write!(
        s,
        " ai_key_written={}",
        if key_written { "yes" } else { "no" }
    );
    s.push_str(&setup_snapper::record_words(snapper_created, allow_added));
    s.push_str(&crate::setup_restart::record_words(restarted));
    s.push_str(&level_words(level));
    s
}

/// The one line of the text form for `c` (escaped as the whole diff is).
fn change_line(c: &Change) -> String {
    let one = Diff {
        current: Current::Present,
        changes: vec![c.clone()],
    };
    level_named_line(one.to_text().lines().next().unwrap_or_default())
}

/// The diff as the root screen shows it: [`Diff::to_text`], with the
/// protection level named on its line ([`level_named_line`]).
fn diff_text(d: &Diff) -> String {
    d.to_text()
        .split_inclusive('\n')
        .map(|l| match l.strip_suffix('\n') {
            Some(l) => format!("{}\n", level_named_line(l)),
            None => level_named_line(l),
        })
        .collect()
}

/// `line` of the diff; on the line of `host.protection_level` each
/// level, a fixed word of the configuration (`PL0` to `PL3`), is named
/// as the screens name it, with the word of the file after it:
/// `Protect-0 (PL0 in the file)`. So whoever opens the file later finds
/// the word they were shown. Any other line is kept as it is.
pub(crate) fn level_named_line(line: &str) -> String {
    let mut words = line.split(' ');
    let (Some(_sign), Some("host.protection_level")) = (words.next(), words.next()) else {
        return line.to_string();
    };
    line.split(' ')
        .map(|w| match w.strip_prefix("PL") {
            Some(n @ ("0" | "1" | "2" | "3")) => format!("Protect-{n} ({w} in the file)"),
            _ => w.to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Printed before the first question of the root screen: what the `m`
/// of `[n/m]` counts. `{a}` are the lines of the diff asked one at a
/// time, `{b}` the changes of this server outside `pezate.toml` (the
/// approval key, the group, snapper and the restart), both counted from
/// what this process holds.
pub const COUNT_LINE: &str = "pezate now asks about {total} lines, one at a time: {a} from the \
     list above and {b} changes to this server outside pezate.toml.";

/// [`COUNT_LINE`] with its numbers.
pub fn count_line(alone: usize, outside: usize) -> String {
    COUNT_LINE
        .replace("{total}", &(alone + outside).to_string())
        .replace("{a}", &alone.to_string())
        .replace("{b}", &outside.to_string())
}

/// What a successful `--from-setup` run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupReport {
    /// Nothing changed and nothing was written.
    pub no_change: bool,
    /// The paths written, in order.
    pub written: Vec<String>,
    /// Whether the key file was written.
    pub key_written: bool,
    /// The record sent to the system log, if anything was written.
    pub record: Option<String>,
    /// Warnings: `[host]` and `[snapshot]` of the new file, and
    /// [`AUDIT_NOT_SENT`].
    pub warnings: Vec<Warning>,
}

impl SetupReport {
    /// Always 0 for a run that succeeded.
    pub fn exit_code(&self) -> u8 {
        0
    }
}

fn base_of(current: Option<&[u8]>) -> String {
    current.map_or_else(|| BASE_NONE.to_string(), pezate_plan_model::hash_bytes)
}

/// The current file's bytes, checked as the hand-written apply checks
/// them; `None` when there is no file.
fn current_bytes(config_dir: &OwnedFd, paths: &Paths) -> Result<Option<Vec<u8>>, Error> {
    match read_config_file(config_dir, paths)? {
        None => Ok(None),
        Some((bytes, mode)) => {
            check_config_mode(mode)?;
            Ok(Some(bytes))
        }
    }
}

fn check_base(config_dir: &OwnedFd, paths: &Paths, base: &str) -> Result<Option<Vec<u8>>, Error> {
    let cur = current_bytes(config_dir, paths)?;
    if base_of(cur.as_deref()) != base {
        return Err(Error::new("config_changed_since_setup"));
    }
    Ok(cur)
}

fn check_marker(config_dir: &OwnedFd, paths: &Paths) -> Result<bool, Error> {
    use rustix::fs::{statat, AtFlags};
    match statat(
        config_dir,
        paths.applied_name.as_str(),
        AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(_) => Err(Error::new("io")),
    }
}

/// The key's directory below `config_dir`, opened with no link, of
/// `owner:group`, mode exactly 0700 (`ai_key_dir_missing`,
/// `ai_key_file_mode`).
fn key_dir(paths: &Paths) -> Result<OwnedFd, Error> {
    let path = format!(
        "{}/{}",
        paths.config_dir.trim_end_matches('/'),
        pezate_config::ai_key_file::AI_KEY_DIR
    );
    let dir = fsio::open_dir(&path, paths.owner).map_err(|e| match e.code {
        "not_found" => Error::new("ai_key_dir_missing"),
        _ => Error::new("ai_key_file_mode"),
    })?;
    let st = rustix::fs::fstat(&dir).map_err(|_| Error::new("ai_key_file_mode"))?;
    if st.st_gid != paths.group
        || st.st_mode & 0o7777 != pezate_config::ai_key_file::AI_KEY_DIR_MODE
    {
        return Err(Error::new("ai_key_file_mode"));
    }
    fsio::check_target(&dir, pezate_config::ai_key_file::AI_KEY_FILE)
        .map_err(|_| Error::new("ai_key_file_mode"))?;
    Ok(dir)
}

/// After the write: the file is a regular file of `owner:group` with mode
/// exactly 0600, and `pezate_config::ai_key_file::check` (what the
/// planner's status reads) says it is placed; otherwise
/// `ai_key_file_mode`.
fn check_key_written(dir: &OwnedFd, paths: &Paths) -> Result<(), Error> {
    use rustix::fs::{statat, AtFlags, FileType};
    let bad = || Error::new("ai_key_file_mode");
    let st = statat(
        dir,
        pezate_config::ai_key_file::AI_KEY_FILE,
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|_| bad())?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != paths.owner
        || st.st_gid != paths.group
        || st.st_mode & 0o7777 != fsio::KEY_FILE_MODE
    {
        return Err(bad());
    }
    match pezate_config::ai_key_file::check(&paths.config_dir, paths.owner, paths.group) {
        pezate_config::ai_key_file::KeyFile::Placed => Ok(()),
        _ => Err(bad()),
    }
}

/// An answer to a question of the root screen: `Some(true)` for Enter
/// alone or `y`, `Some(false)` for `n`, `N` or `no`, `None` for anything
/// else (`Y`, `yes` and yes in another language included).
pub fn yes_no(answer: &str) -> Option<bool> {
    match answer {
        "" | "y" => Some(true),
        "n" | "N" | "no" => Some(false),
        _ => None,
    }
}

/// Ask `prompt` until the answer is yes or no ([`yes_no`]), at most
/// [`ASK_AGAIN_MAX`] times. Typed-ahead input is dropped before each
/// time, so that only what is typed after the question can answer it (a
/// stray Enter typed while waiting is not a yes). The end of input, a
/// read error, a terminal that is not one and too many other answers
/// write nothing (`declined`, or `terminal_unwritable` for an error):
/// none of them counts as yes. With `quiet`, it also drops what is typed
/// in the first [`QUIET_BEFORE_READ`] after the question is on the
/// screen.
fn ask(term: &mut dyn Terminal, prompt: &str, quiet: bool) -> Result<(), Error> {
    let unwritable = || Error::new("terminal_unwritable");
    for _ in 0..ASK_AGAIN_MAX {
        if !term.is_terminal() {
            break;
        }
        term.flush_input().map_err(|()| unwritable())?;
        term.write_str(prompt).map_err(|()| unwritable())?;
        term.flush_output().map_err(|()| unwritable())?;
        if quiet {
            term.wait(QUIET_BEFORE_READ);
            term.flush_input().map_err(|()| unwritable())?;
        }
        let Some(answer) = term.read_line().map_err(|()| unwritable())? else {
            break;
        };
        match yes_no(&answer) {
            Some(true) => return Ok(()),
            Some(false) => break,
            None => {}
        }
    }
    let _ = term.write_str(&format!("{DECLINED_LINE}\n"));
    Err(Error::new("declined"))
}

/// What happens to the AI key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPlan {
    /// The bundle holds no key; the key file is left as it is.
    Keep,
    /// The bundle's key is placed; there is none now.
    Place,
    /// The bundle's key replaces the one placed now.
    Replace,
}

/// Show the diff and ask: `y` for each marked line, then `y` for the
/// whole change. An empty diff shows [`UNCHANGED_LINE`] and asks only
/// [`UNCHANGED_PROMPT`].
/// The diff backup's fixed notice, the same text as the executor's
/// approval screens show (`pezate_plan_input::diff::NOTICE`; the tests
/// hold them equal, and this program does not link that crate).
pub const DIFF_NOTICE: &str = "Diff backup (experimental): pezate saves the configuration files and the previous packages that this procedure changes. Other files changed by package scripts, data and other state are not saved, so a rollback may not put the system back completely.";
/// The sentence added when a snapshot method is available
/// (`pezate_plan_input::diff::SNAPSHOT_AVAILABLE_NOTICE`).
pub const DIFF_SNAPSHOT_AVAILABLE: &str = "A snapshot method is available on this host, but the administrator chose the diff backup in the configuration. The diff backup cannot restore everything, and it does not undo changes made by hand.";

/// [`DIFF_NOTICE`], with [`DIFF_SNAPSHOT_AVAILABLE`] when a snapshot
/// method is available (as `pezate_plan_input::diff::notice_text`).
pub fn diff_notice(snapshot_available: bool) -> String {
    if snapshot_available {
        format!("{DIFF_NOTICE} {DIFF_SNAPSHOT_AVAILABLE}")
    } else {
        DIFF_NOTICE.to_string()
    }
}

/// The first line of the setup's own proposal of the diff backup
/// ([`diff_backup_offer`]), before the proposed line.
pub const DIFF_BACKUP_OFFER_HEADER: &str = "pezate setup proposes one more change of its own: / on this host is not btrfs, so snapper cannot take restore points here, and this host is declared Protect-0.";

/// The fixed sentence of the diff backup's risk, under the proposed line
/// and under the same line among the marked changes.
pub const DIFF_BACKUP_OFFER_RISK: &str = "The diff backup (experimental) takes no snapshot. It saves only the earlier versions of the packages an update upgrades, and their conffiles, and reinstalls them on rollback. Nothing else is saved, so a rollback cannot undo every change, and the rollback itself can fail. Steps it cannot cover are handed over for you to run. If the earlier versions cannot be saved after you approve, pezate stops before it changes any package and does not apply the update.";

/// Asked after the proposal. `y` adds it; any other answer keeps the
/// method as it is; the end of input writes nothing.
pub const DIFF_BACKUP_OFFER_PROMPT: &str =
    "Add this change? Type y to add it, n to keep snapshot.backend as it is [y/N]: ";

/// Printed when the proposal was not added.
pub const DIFF_BACKUP_OFFER_KEPT_LINE: &str =
    "snapshot.backend is kept as it is; the proposal was not added.";

/// The line of `snapshot.backend` that a machine-written file holds,
/// and the line that replaces it.
const BACKEND_SNAPPER_LINE: &str = "backend = \"snapper\"";
const BACKEND_DIFF_LINE: &str = "backend = \"diff-backup\"";

/// The setup's own proposal of `snapshot.backend = "diff-backup"`: the
/// proposed file `text` with that one change and its configuration, or
/// `None`. Made by this code alone, from facts root reads itself, never
/// from anything the bundle asks: the bundle cannot change
/// `snapshot.backend` at all ([`SETUP_FIXED`]). Only when every one
/// holds:
///
/// - the proposed configuration keeps `snapper` (the default), so no
///   other method chosen by hand is replaced;
/// - it declares the host `PL0` (in this run or already in the current
///   file, which the proposed one carries over);
/// - no snapshot method is available ([`SetupSystem::snapshot_available`]
///   is `false`: `/` is not btrfs), the same look as for the diff
///   backup's notice;
/// - the change can be made in the text and read back as exactly
///   `proposed` with only the method changed. The `backend = "snapper"`
///   line of the `[snapshot]` table is replaced; without one, the line is
///   put right after the `[snapshot]` header, or a `[snapshot]` table is
///   added at the end. Any other shape gives `None`.
pub fn diff_backup_offer(
    proposed: &pezate_config::Config,
    text: &str,
    snapshot_available: bool,
) -> Option<(String, pezate_config::Config)> {
    use pezate_config::{Declaration, ProtectionLevel, SnapshotBackend};
    if snapshot_available
        || proposed.snapshot.backend != SnapshotBackend::Snapper
        || proposed.host.protection_level != Declaration::Declared(ProtectionLevel::Pl0)
    {
        return None;
    }
    let mut lines: Vec<&str> = text.split('\n').collect();
    let mut in_snapshot = false;
    let mut header = None;
    let mut replace = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with('[') {
            in_snapshot = t == "[snapshot]";
            if in_snapshot {
                header = Some(i);
            }
        } else if in_snapshot && t == BACKEND_SNAPPER_LINE {
            replace = Some(i);
        }
    }
    let mut out = match (replace, header) {
        (Some(i), _) => {
            lines[i] = BACKEND_DIFF_LINE;
            lines.join("\n")
        }
        (None, Some(h)) => {
            lines.insert(h + 1, BACKEND_DIFF_LINE);
            lines.join("\n")
        }
        (None, None) => {
            let mut s = text.to_string();
            if !s.is_empty() && !s.ends_with('\n') {
                s.push('\n');
            }
            s.push_str("[snapshot]\n");
            s.push_str(BACKEND_DIFF_LINE);
            s
        }
    };
    if !out.ends_with('\n') {
        out.push('\n');
    }
    let read = parse_config(out.as_bytes()).ok()?;
    let mut expected = proposed.clone();
    expected.snapshot.backend = SnapshotBackend::DiffBackup;
    (read == expected).then_some((out, read))
}

/// Show the setup's own proposal (`line`, the change's line as the diff
/// shows it) and ask. `Ok(true)` for `y`, `Ok(false)` for another answer
/// (the method is kept); the end of input is `declined`, as for every
/// other question.
pub fn ask_offer(term: &mut dyn Terminal, line: &str) -> Result<bool, Error> {
    let unwritable = || Error::new("terminal_unwritable");
    // The first screen of the step when the offer is made: its heading
    // comes first ([`approve_with`] then does not show it again).
    let heading = review_heading();
    let screen = format!(
        "{heading}\n\n{DIFF_BACKUP_OFFER_HEADER}\n\n{line}\n    {DIFF_BACKUP_OFFER_RISK}\n\n{DIFF_BACKUP_OFFER_PROMPT}"
    );
    term.flush_input().map_err(|()| unwritable())?;
    term.write_str(&screen).map_err(|()| unwritable())?;
    term.flush_output().map_err(|()| unwritable())?;
    match term.read_line().map_err(|()| unwritable())? {
        Some(a) if a == "y" => {
            term.write_str("\n").map_err(|()| unwritable())?;
            Ok(true)
        }
        Some(_) => {
            term.write_str(&format!("{DIFF_BACKUP_OFFER_KEPT_LINE}\n\n"))
                .map_err(|()| unwritable())?;
            Ok(false)
        }
        None => {
            let _ = term.write_str(&format!("{DECLINED_LINE}\n"));
            Err(Error::new("declined"))
        }
    }
}

/// `restore` is the fixed notice of the diff backup when the
/// configuration sets `snapshot.backend = "diff-backup"`, shown as it is
/// after the changes. A change of `snapshot.backend` (only ever the
/// setup's own proposal, [`diff_backup_offer`]) is shown among the marked
/// lines with [`DIFF_BACKUP_OFFER_RISK`].
pub fn approve(
    term: &mut dyn Terminal,
    d: &Diff,
    key: KeyPlan,
    restore: Option<&str>,
) -> Result<(), Error> {
    approve_with(term, d, key, restore, &Extras::default())
}

/// The lines of the approval key and the group on the root screen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extras {
    /// Shown under the diff, not asked (a key or a member already in
    /// place, or the way to do both by hand).
    pub info: Vec<String>,
    /// Asked one at a time after the diff's marked lines, each with its
    /// notes (one line each): `[APPROVER]` (with the fingerprint), then
    /// `[GROUP]`.
    /// `[SNAPPER]` lines follow `[GROUP]`.
    pub marked: Vec<(String, Vec<String>)>,
    /// The protection level's lines ([`level_lines`]), shown under the
    /// AI key's line whatever the change; none for [`approve`].
    pub level: Vec<String>,
    /// The note under the protection level's line where it is asked
    /// ([`level_note`]).
    pub level_note: Option<String>,
    /// The step's heading ([`review_heading`]) is on the screen already,
    /// above the offer ([`ask_offer`]): it is not shown again.
    pub heading_shown: bool,
}

/// The extras for `plan` (`None`: the frame had no person).
pub fn extras(plan: Option<&ApproverPlan>) -> Extras {
    let mut e = Extras::default();
    let Some(p) = plan else {
        e.info.push(approver::BY_HAND_LINE.to_string());
        return e;
    };
    match &p.signer {
        SignerPlan::Place => e.marked.push((
            approver::approver_line(p),
            vec![
                approver::APPROVER_NOTE.to_string(),
                approver::APPROVER_FINGERPRINT_NOTE.to_string(),
                approver::APPROVER_PASSPHRASE_NOTE.to_string(),
            ],
        )),
        SignerPlan::Already(file) => e.info.push(approver::approver_already_line(p, file)),
    }
    match p.group {
        GroupPlan::Add => e.marked.push((
            approver::group_line(p),
            vec![approver::GROUP_NOTE.to_string()],
        )),
        GroupPlan::Already => e.info.push(approver::group_already_line(p)),
    }
    e
}

/// Whether the line of `c` is asked on its own: every marked line, and
/// the protection level's line whatever its mark (a level the person
/// chose that lowers nothing, such as `PL2` where none was declared, is
/// asked too).
pub fn asked_alone(c: &Change) -> bool {
    c.mark.is_some() || SETUP_PERSON_CHOSEN.contains(&c.key)
}

/// How many lines of `d` are asked on its own ([`asked_alone`]), to
/// compare with [`MAX_MARKED_LINES`] (with the extra marked lines).
pub fn asked_count(d: &Diff) -> usize {
    d.changes.iter().filter(|c| asked_alone(c)).count()
}

/// [`approve`] with the approval key's and the group's lines: the info
/// lines under the diff, and each marked line asked with its own `y`
/// after the diff's marked lines (counted with them), before the whole
/// change. Any other answer writes nothing.
pub fn approve_with(
    term: &mut dyn Terminal,
    d: &Diff,
    key: KeyPlan,
    restore: Option<&str>,
    extra: &Extras,
) -> Result<(), Error> {
    let unwritable = || Error::new("terminal_unwritable");
    // The heading (unless the offer showed it), the first paragraph,
    // the diff, then the lines under it as one more paragraph; an empty
    // line between each.
    let mut screen = if extra.heading_shown {
        String::new()
    } else {
        format!("{}\n\n", review_heading())
    };
    screen.push_str(SCREEN_HEADER);
    screen.push_str("\n\n");
    if d.is_empty() {
        screen.push_str(UNCHANGED_LINE);
        screen.push('\n');
    } else {
        screen.push_str(&diff_text(d));
    }
    let mut under: Vec<&str> = Vec::new();
    match key {
        KeyPlan::Keep => {}
        KeyPlan::Place => under.push(KEY_LINE),
        KeyPlan::Replace => under.push(KEY_REPLACE_LINE),
    }
    under.extend(extra.level.iter().map(String::as_str));
    under.extend(restore);
    under.extend(extra.info.iter().map(String::as_str));
    if !under.is_empty() {
        screen.push('\n');
    }
    for line in under {
        screen.push_str(line);
        screen.push('\n');
    }
    term.write_str(&screen).map_err(|()| unwritable())?;
    let alone = asked_count(d);
    let total = alone + extra.marked.len();
    if total > 0 {
        let s = format!("\n{}\n", count_line(alone, extra.marked.len()));
        term.write_str(&s).map_err(|()| unwritable())?;
    }
    for (i, c) in d.changes.iter().filter(|c| asked_alone(c)).enumerate() {
        let mut s = format!("\n[{}/{total}] {}\n", i + 1, change_line(c));
        if let Some(n) = c.note() {
            s.push_str("    ");
            s.push_str(n);
            s.push('\n');
        }
        if c.key == "snapshot.backend" {
            s.push_str("    ");
            s.push_str(DIFF_BACKUP_OFFER_RISK);
            s.push('\n');
        }
        let chosen = SETUP_PERSON_CHOSEN.contains(&c.key);
        if let (true, Some(n)) = (chosen, extra.level_note.as_deref()) {
            s.push_str("    ");
            s.push_str(n);
            s.push('\n');
        }
        // An empty line between the line and its question.
        s.push('\n');
        term.write_str(&s).map_err(|()| unwritable())?;
        ask(term, if chosen { LEVEL_PROMPT } else { MARK_PROMPT }, false)?;
    }
    for (i, (line, notes)) in extra.marked.iter().enumerate() {
        let n = alone + i + 1;
        let mut s = format!("\n[{n}/{total}] {line}\n");
        for note in notes {
            s.push_str("    ");
            s.push_str(note);
            s.push('\n');
        }
        s.push('\n');
        term.write_str(&s).map_err(|()| unwritable())?;
        ask(term, MARK_PROMPT, false)?;
    }
    term.write_str("\n").map_err(|()| unwritable())?;
    ask(
        term,
        if d.is_empty() {
            UNCHANGED_PROMPT
        } else {
            WHOLE_PROMPT
        },
        true,
    )
}

fn setup_invalid(e: Error) -> Error {
    Error {
        code: "setup_config_invalid",
        ..e
    }
}

/// The detail of `setup_config_invalid` when the checked configuration
/// cannot be rendered in the setup's layout as the same values (see
/// [`render_config`]).
pub const RENDER_DIFFERS: &str = "render_differs";

/// The text of `pezate.toml` that the setup writes for `cfg`: rendered
/// from the values by the setup's own fixed writer
/// (`pezate_setup_proposal::write_toml`, the same writer the front uses,
/// so a normal run gives the same bytes on both sides), never taken from
/// the bundle. Only the values reach the file: the comments, spacing and
/// order of the bundle's text are not carried over. The text is read
/// back with the hand-written apply's parse and must give exactly `cfg`,
/// the configuration the diff on the terminal is built from; otherwise
/// `setup_config_invalid` with [`RENDER_DIFFERS`] (and the field, when
/// the writer names one).
pub fn render_config(cfg: &pezate_config::Config) -> Result<String, Error> {
    let differs = |field| Error {
        code: "setup_config_invalid",
        detail: Some(RENDER_DIFFERS),
        field,
        profile: None,
    };
    let text = pezate_setup_proposal::write_toml(cfg).map_err(|e| differs(e.field))?;
    let read = parse_config(text.as_bytes()).map_err(|_| differs(None))?;
    if read != *cfg {
        return Err(differs(None));
    }
    Ok(text)
}

/// The keys the setup never changes. For each, the proposed file must
/// act as the current one (with no current file, as the built-in
/// defaults), as the structural diff tells it; otherwise
/// `setup_field_not_allowed` with the key as the detail. They are the
/// keys the setup's proposal may not carry, whoever wrote the bundle: who
/// may approve and the approval mode, the file paths allowed, the Level-B
/// sources, the snapshot backend, the scanned paths, the AI settings the
/// operator is not asked for (the auditor model, the CA file, the
/// timeout, the retries), every notification setting and the
/// repositories. Every one of them refuses the whole file when its value
/// does not parse, so the parsed values that [`check_fixed_sections`]
/// compares tell every text apart; a key whose parse keeps a value it
/// does not accept needs its raw text compared too (as
/// [`check_person_chosen`] does for the protection level). The other keys
/// of [`pezate_config_diff::KEYS`] are in [`SETUP_MAY_CHANGE`] and
/// [`SETUP_PERSON_CHOSEN`]; a test keeps the three lists a partition of
/// them.
pub const SETUP_FIXED: &[&str] = &[
    "approval.mode",
    "approval.signers",
    "allow.file_paths",
    "level_b.sources",
    "snapshot.backend",
    "ai.auditor_model",
    "ai.ca_file",
    "ai.timeout_sec",
    "ai.retries",
    "scan.paths",
    "notify.email",
    "notify.journal",
    "notify.spool",
    "notify.webhook",
    "notify.webhook_url_file",
    "notify.webhook_key_file",
    "notify.allowed_hosts",
    "notify.allow_private",
    "notify.timeout_sec",
    "notify.retries",
    "notify.max_per_hour",
    "notify.format",
    "notify.include",
    "repositories.official",
    "repositories.custom_packages",
];

/// The keys the person chooses in the setup's dialogue, never the AI
/// model: only the protection level. Taken only on the terms of
/// [`check_person_chosen`], and asked on the root screen with its own
/// `y` whatever its mark ([`asked_alone`]).
pub const SETUP_PERSON_CHOSEN: &[&str] = &["host.protection_level"];

/// The keys a setup may change: what the proposal may suggest, and what
/// the operator types or chooses (the AI endpoint, model and language).
/// `approval.second_signer` only towards
/// `other` (a change marked [`Mark::Lower`] is refused).
///
/// The bundle does not say who proposed a change, and nothing here
/// depends on it: `allow.packages_all_security = true`, which the
/// setup's front adds itself after the AI's changes and asks with its
/// own question, is taken as the same change proposed by the AI is, a
/// line marked [`Mark::Widen`] with
/// [`pezate_config_diff::NOTE_ALL_SECURITY`], asked on its own. It
/// widens what may be applied, by hand or by automatic approval: the
/// executor runs an upgrade step of an approved plan when the package
/// allow list permits it, and this setting makes the list permit the
/// security upgrade of any package.
pub const SETUP_MAY_CHANGE: &[&str] = &[
    "approval.second_signer",
    "allow.packages",
    "allow.packages_all_security",
    "allow.units",
    "allow.sshd_options",
    "allow.sysctl_keys",
    "allow.modules_block",
    "level_b.enabled",
    "snapshot.config",
    "snapshot.retain_days",
    "rollback.mode",
    "healthcheck.second_check_after",
    "healthcheck.profiles",
    "healthcheck.net_profiles",
    "healthcheck.settle",
    "healthcheck.ignore_ports",
    "healthcheck.ignore_units",
    "ai.provider",
    "ai.endpoint",
    "ai.model",
    "ai.language",
    "ai.language_name",
];

/// Refuse a diff that changes a key of [`SETUP_FIXED`], a key in
/// none of the lists, or weakens `approval.second_signer`. The keys of
/// [`SETUP_PERSON_CHOSEN`] are left to [`check_person_chosen`].
pub fn check_fixed_fields(d: &Diff) -> Result<(), Error> {
    for c in &d.changes {
        let weakened = c.key == "approval.second_signer" && c.mark == Some(Mark::Lower);
        let listed = SETUP_MAY_CHANGE.contains(&c.key) || SETUP_PERSON_CHOSEN.contains(&c.key);
        if weakened || SETUP_FIXED.contains(&c.key) || !listed {
            return Err(Error {
                code: "setup_field_not_allowed",
                detail: Some(c.key),
                field: None,
                profile: None,
            });
        }
    }
    Ok(())
}

/// The parts of the configuration [`check_fixed_sections`] compares
/// whole, in order: every table or field that holds a key of
/// [`SETUP_FIXED`]. The tables `scan`, `notify` and `repositories` hold
/// only fixed keys and are compared as whole values, so a field added to
/// them later is fixed as well; the other tables also hold keys the setup
/// may change, so only their fixed fields are compared.
pub const SETUP_FIXED_SECTIONS: &[&str] = &[
    "approval.mode",
    "approval.signers",
    "allow.file_paths",
    "level_b.sources",
    "snapshot.backend",
    "ai.auditor_model",
    "ai.ca_file",
    "ai.timeout_sec",
    "ai.retries",
    "scan",
    "notify",
    "repositories",
];

/// Refuse a proposal whose fixed parts ([`SETUP_FIXED_SECTIONS`]) are not
/// equal to the current configuration's (with no current file, to the
/// built-in defaults): `setup_field_not_allowed` with the part's name as
/// the detail.
///
/// This does not use the structural diff: it compares the parsed values
/// themselves, so that a field the diff does not show (one added to the
/// configuration but not to the diff) is still refused rather than
/// written with no line on the screen. [`check_fixed_fields`] runs first
/// and names the key whenever the diff shows it.
pub fn check_fixed_sections(
    current: Option<&pezate_config::Config>,
    proposed: &pezate_config::Config,
) -> Result<(), Error> {
    let defaults;
    let b = match current {
        Some(c) => c,
        None => {
            defaults = pezate_config::parse(b"").map_err(|e| Error {
                code: "config_invalid",
                detail: Some(e.code),
                field: e.field,
                profile: None,
            })?;
            &defaults
        }
    };
    let p = proposed;
    // The lists are compared as sets, as the diff compares them: an order
    // the diff does not show is not refused either. Everything else of a
    // whole table is compared as it is, including any field added later.
    let scan = |s: &pezate_config::Scan| {
        let mut s = s.clone();
        s.paths = set_of(&s.paths);
        s
    };
    let notify = |n: &pezate_config::Notify| {
        let mut n = n.clone();
        n.allowed_hosts = set_of(&n.allowed_hosts);
        n.include = set_of(&n.include);
        n
    };
    let repositories = |r: &pezate_config::Repositories| {
        let mut r = r.clone();
        r.official = r.official.as_deref().map(set_of);
        r
    };
    // One entry per name of SETUP_FIXED_SECTIONS, in the same order; the
    // length is checked by the type.
    let same: [bool; SETUP_FIXED_SECTIONS.len()] = [
        b.approval.mode == p.approval.mode,
        b.approval.signers == p.approval.signers,
        set_of(&b.allow.file_paths) == set_of(&p.allow.file_paths),
        b.level_b.sources == p.level_b.sources,
        b.snapshot.backend == p.snapshot.backend,
        b.ai.auditor_model == p.ai.auditor_model,
        b.ai.ca_file == p.ai.ca_file,
        b.ai.timeout_sec == p.ai.timeout_sec,
        b.ai.retries == p.ai.retries,
        scan(&b.scan) == scan(&p.scan),
        notify(&b.notify) == notify(&p.notify),
        repositories(&b.repositories) == repositories(&p.repositories),
    ];
    match SETUP_FIXED_SECTIONS.iter().zip(same).find(|(_, s)| !s) {
        Some((name, _)) => Err(Error {
            code: "setup_field_not_allowed",
            detail: Some(name),
            field: None,
            profile: None,
        }),
        None => Ok(()),
    }
}

/// Printed after `protection_level_not_offered`.
pub const PROTECTION_LEVEL_NOT_OFFERED_HINT: &str =
    "nothing was written. The setup offers Protect-1 only where / is btrfs and \
     snapper is installed (/usr/bin/snapper), as root found this server. Run the \
     setup again and choose one of the levels it offers";

/// The protection level of the proposal, a key of [`SETUP_PERSON_CHOSEN`]
/// (the person chose it in the setup's dialogue). `offer` is
/// [`level_offer`] of the facts root read itself. Kept as it is (the
/// parsed values equal and, when the current value is not valid, its raw
/// text too): accepted. Otherwise:
///
/// - the current file declares a level (a valid one, or a line whose value
///   is not valid): the setup does not change it, `setup_field_not_allowed`
///   with the key as the detail (the same when a level is taken out);
/// - none is declared (no line, or no file) and the proposal declares a
///   value that is not one of the four names, or a level `offer` does not
///   give: `protection_level_not_offered` with the proposed level's code
///   (`invalid`, `PL1`, ...) as the detail;
/// - none is declared and `offer` gives the proposed level: accepted.
///
/// Nothing is asked before this check.
pub fn check_person_chosen(
    current: Option<&pezate_config::Config>,
    current_raw: Option<&[u8]>,
    proposed: &pezate_config::Config,
    proposed_raw: &[u8],
    offer: &LevelOffer,
) -> Result<(), Error> {
    const KEY: &str = "host.protection_level";
    let before = current.map_or(Declaration::NotDeclared, |c| c.host.protection_level);
    let after = proposed.host.protection_level;
    let refused = |code: &'static str, detail: &'static str| Error {
        code,
        detail: Some(detail),
        field: None,
        profile: None,
    };
    if before == after {
        // Two values that are not valid parse the same: their raw texts
        // must be the same too, so that the bundle cannot rewrite one.
        if before == Declaration::Invalid {
            let raw = |r: &[u8]| raw_value(r, KEY).ok_or(refused("setup_field_not_allowed", KEY));
            let was = match current_raw {
                Some(r) => raw(r)?,
                None => None,
            };
            if was != raw(proposed_raw)? {
                return Err(refused("setup_field_not_allowed", KEY));
            }
        }
        return Ok(());
    }
    if before != Declaration::NotDeclared {
        return Err(refused("setup_field_not_allowed", KEY));
    }
    match after {
        Declaration::Declared(level) if offer.allows(level) => Ok(()),
        other => Err(refused("protection_level_not_offered", other.code())),
    }
}

/// The description of `level` for people, with whether pezate applies
/// changes at it in this version, in plain words: the second line of
/// [`level_lines`] and the note of its asked line.
pub fn level_note(level: ProtectionLevel) -> String {
    let what = match level {
        ProtectionLevel::Pl0 => "a test machine, where a problem affects nobody.",
        ProtectionLevel::Pl1 => "your own machine, where a problem affects only you.",
        ProtectionLevel::Pl2 => "other people depend on this server.",
        ProtectionLevel::Pl3 => "critical or regulated.",
    };
    format!(
        "{}: {what} {}",
        level.public_name(),
        applies_sentence(level)
    )
}

/// Whether pezate applies changes at `level` in this version, as one
/// sentence.
fn applies_sentence(level: ProtectionLevel) -> &'static str {
    if level.in_preview() {
        LEVEL_APPLIES
    } else {
        LEVEL_DOES_NOT_APPLY
    }
}

/// The sentence for a level at which pezate applies changes.
pub const LEVEL_APPLIES: &str = "pezate applies changes here.";

/// The sentence for a level at which it does not.
pub const LEVEL_DOES_NOT_APPLY: &str =
    "pezate does not apply changes here in this version: it collects advisories and reports only.";

/// The protection level's lines on the root screen, shown whatever the
/// change and whatever its mark: the level the configuration will hold
/// (`after`) and where it comes from (`before`, the current file's), then
/// the level's description with whether pezate applies changes at it.
/// Fixed text only: nothing of the bundle but the level's closed code.
pub fn level_lines(before: Declaration, after: Declaration) -> Vec<String> {
    match after {
        Declaration::Declared(l) => {
            let from = if before == after {
                "declared in /etc/pezate/pezate.toml; the setup keeps it"
            } else {
                "chosen by you in this setup; pezate cannot tell how important this server is"
            };
            vec![
                format!("Protection level: {} ({from}).", l.public_name()),
                format!("    {}", level_note(l)),
            ]
        }
        Declaration::NotDeclared => vec![
            "Protection level: not declared, so pezate treats this server as Protect-2."
                .to_string(),
            format!("    {LEVEL_NOT_DECLARED_NOTE}"),
        ],
        Declaration::Invalid => vec![
            "Protection level: the line in /etc/pezate/pezate.toml is not one of \"PL0\", \
             \"PL1\", \"PL2\" or \"PL3\", so pezate treats this server as Protect-2."
                .to_string(),
            format!("    {LEVEL_NOT_DECLARED_NOTE}"),
        ],
    }
}

/// The second line of [`level_lines`] when no valid level is declared.
pub const LEVEL_NOT_DECLARED_NOTE: &str =
    "pezate does not apply changes on this server until Protect-0 or Protect-1 is declared.";

/// The raw TOML value at the dotted `key` of `raw` (`Some(None)` when it
/// is absent), or `None` when `raw` cannot be read as a TOML table or a
/// table on the way is not a table.
fn raw_value(raw: &[u8], key: &str) -> Option<Option<toml::Value>> {
    let text = std::str::from_utf8(raw).ok()?;
    let table: toml::Table = toml::from_str(text).ok()?;
    let mut parts = key.split('.');
    let mut at = table.get(parts.next()?);
    for part in parts {
        at = match at {
            None => return Some(None),
            Some(toml::Value::Table(t)) => t.get(part),
            Some(_) => return None,
        };
    }
    Some(at.cloned())
}

/// The entries of a list in order and once each: the list as a set.
fn set_of<T: Ord + Clone>(list: &[T]) -> Vec<T> {
    let mut v = list.to_vec();
    v.sort();
    v.dedup();
    v
}

/// The largest key file read back before it is replaced.
const PREVIOUS_KEY_MAX: usize = 64 * 1024;

/// Read the key file in place now into one buffer of
/// [`PREVIOUS_KEY_MAX`] + 1 bytes allocated before the read and never
/// grown, held in a [`Secret`] (wiped when dropped, on an error as
/// well), so that no reallocation leaves a copy of the key behind.
pub(crate) fn read_previous_key(dir: &OwnedFd, owner: u32) -> Result<Secret, Error> {
    let mut key = Secret(vec![0; PREVIOUS_KEY_MAX + 1]);
    let (n, _) = fsio::read_file_into(
        dir,
        pezate_config::ai_key_file::AI_KEY_FILE,
        owner,
        &mut key.0,
    )?;
    // Shortening keeps the allocation; the wipe covers all of it.
    key.0.truncate(n);
    Ok(key)
}

/// The largest polkit rules file read back before it is replaced.
const PREVIOUS_RULES_MAX: usize = 1024 * 1024;

/// The event name of the record of a failed write.
pub const AUDIT_FAILED_EVENT: &str = "setup_failed";

/// Printed when a step after the final `y` failed before any file was
/// written (see [`Restored::Nothing`]).
pub const NOTHING_WRITTEN_LINE: &str =
    "pezate setup: stopped before writing anything; no file was changed";

/// Printed when a write after the final `y` failed and every file was put
/// back as it was, and this run did not write the copy
/// `pezate.toml.before-setup` (a fresh install, an unchanged
/// configuration, or a failure before the copy).
pub const RESTORED_LINE: &str =
    "pezate setup: a write failed; every file was put back as it was before the setup";

/// Printed instead of [`RESTORED_LINE`] when every file was put back and
/// this run wrote the copy `pezate.toml.before-setup` (which is kept).
pub const RESTORED_COPY_KEPT_LINE: &str = "pezate setup: a write failed; every file was put \
     back as it was before the setup (the copy pezate.toml.before-setup is kept)";

/// Printed when a write after the final `y` failed and a file could not
/// be put back; the files that may be left follow, one per line.
pub const RESTORE_FAILED_LINE: &str = "pezate setup: a write failed and the files could not \
     all be put back; these files may be left as the setup wrote them:";

/// Printed after the list when this run wrote the copy
/// `pezate.toml.before-setup` (there was a configuration before the setup
/// and this run replaced it, or was about to): the commands that put it
/// back by hand.
pub const RESTORE_BY_HAND: &[&str] = &[
    "To put the configuration back by hand, run:",
    "  sudo cp /etc/pezate/pezate.toml.before-setup /etc/pezate/pezate.toml",
    "then run: sudo pezate-config-apply",
];

/// Printed after the list when there was a configuration before the
/// setup but this run did not write the copy `pezate.toml.before-setup`,
/// so it did not change `pezate.toml` either (an existing copy is from an
/// earlier run, and is not named).
pub const CONFIG_KEPT_BY_HAND: &[&str] = &[
    "/etc/pezate/pezate.toml was not changed by this run: remove the files listed above",
    "by hand (sudo rm <file>), then run the setup again.",
];

/// Printed after the list when there was no configuration before the
/// setup.
pub const REMOVE_BY_HAND: &[&str] = &[
    "There was no /etc/pezate/pezate.toml before the setup: remove the files listed above",
    "by hand (sudo rm <file>), then run the setup again.",
];

/// The start of the line printed last when this run replaced the AI key
/// file and could not put it back; [`key_not_restored_line`] adds the
/// installed key file and [`KEY_NOT_RESTORED_END`].
pub const KEY_NOT_RESTORED_START: &str = "the AI key was not put back to the previous one: run \
     the setup again, or remove ";

/// The end of [`key_not_restored_line`].
pub const KEY_NOT_RESTORED_END: &str = " by hand";

/// The line printed last, after the by-hand advice, when this run
/// replaced the AI key file and could not put it back: it names the
/// installed key file, `pezate_config::ai_key_file::AI_KEY_PATH`.
pub fn key_not_restored_line() -> String {
    format!(
        "{KEY_NOT_RESTORED_START}{}{KEY_NOT_RESTORED_END}",
        pezate_config::ai_key_file::AI_KEY_PATH
    )
}

/// One step after the final `y`, by its fixed name (the `step=` of the
/// [`AUDIT_FAILED_EVENT`] record).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Turning `ISIG` off.
    Signals,
    /// The base hash and the marker checked again.
    BaseCheck,
    /// The polkit rules file read, to put it back if a later step fails.
    RulesRead,
    /// The AI key file written.
    Key,
    /// The AI key file checked after the write.
    KeyCheck,
    /// `signers.d` made by this run (never a failing step of its own:
    /// it is part of [`Step::Signer`]; listed among the replaced steps
    /// from the moment it exists, so that it is taken away again).
    SignersDir,
    /// The approver's public key written to `signers.d`.
    Signer,
    /// `pezate.toml.before-setup` written.
    BeforeSetup,
    /// The base hash checked again before `pezate.toml`.
    BaseRecheck,
    /// `pezate.toml` written.
    Config,
    /// The person added to `pezate-admin`.
    Group,
    /// The snapper configuration `root` created, with its timeline off
    /// (never put back: it is kept).
    SnapperCreate,
    /// The executor's user added to `ALLOW_USERS`.
    SnapperAllow,
    /// The polkit rules written.
    Rules,
    /// The setup marker (the applied record) written.
    Marker,
}

impl Step {
    /// The fixed name.
    pub fn name(self) -> &'static str {
        match self {
            Step::Signals => "signals",
            Step::BaseCheck => "base_check",
            Step::RulesRead => "rules_read",
            Step::Key => "key",
            Step::KeyCheck => "key_check",
            Step::SignersDir => "signers_dir",
            Step::Signer => "signer",
            Step::BeforeSetup => "before_setup",
            Step::BaseRecheck => "base_recheck",
            Step::Config => "config",
            Step::Group => "group",
            Step::SnapperCreate => "snapper_create",
            Step::SnapperAllow => "snapper_allow",
            Step::Rules => "rules",
            Step::Marker => "marker",
        }
    }
}

/// How far the files were put back after a failed write. The values of
/// `restored=` are a closed list: `none`, `yes`, `no`, `partial`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restored {
    /// Nothing was written: no rename over a target happened before the
    /// failure (turning `ISIG` off, `base_check`, `rules_read`, the first
    /// write failing before its rename, or `base_recheck` with no key and
    /// no copy written), so there was nothing to put back. A temporary
    /// file created and removed by a failed write does not count.
    Nothing,
    /// Something was written, and every file is as it was.
    Yes,
    /// The first file to put back could not be: nothing was put back.
    No,
    /// Some files were put back, then one could not be.
    Partial,
}

impl Restored {
    /// The value of `restored=`.
    pub fn name(self) -> &'static str {
        match self {
            Restored::Nothing => "none",
            Restored::Yes => "yes",
            Restored::No => "no",
            Restored::Partial => "partial",
        }
    }
}

/// Each [`Mark::Lower`] change as `key:before>after`, in the diff's
/// order, joined by `,`; `-` for none. A value is its fixed word, number
/// or `true`/`false`; a text value (a path, a unit name) is `text`, never
/// its content; no value is `-`.
pub fn lowered_fields(d: &Diff) -> String {
    use pezate_config_diff::Value;
    fn word(v: Option<&Value>) -> String {
        match v {
            None => "-".to_string(),
            Some(Value::Word(w)) => (*w).to_string(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(Value::Text(_)) => "text".to_string(),
        }
    }
    let out: Vec<String> = d
        .changes
        .iter()
        .filter(|c| c.mark == Some(Mark::Lower))
        .map(|c| {
            format!(
                "{}:{}>{}",
                c.key,
                word(c.before.as_ref()),
                word(c.after.as_ref())
            )
        })
        .collect();
    if out.is_empty() {
        "-".to_string()
    } else {
        out.join(",")
    }
}

/// `SUDO_UID` (set by sudo(8)) for the record: the decimal uid when it
/// is one (1 to 10 digits, at most `u32::MAX`), `-` when unset, `invalid`
/// otherwise. Never the variable's text as it is.
pub fn sudo_uid_word(v: Option<&OsStr>) -> String {
    let Some(v) = v else {
        return "-".to_string();
    };
    match v.to_str() {
        Some(t) if (1..=10).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit()) => t
            .parse::<u32>()
            .map_or_else(|_| "invalid".to_string(), |n| n.to_string()),
        _ => "invalid".to_string(),
    }
}

/// The fixed names of the changed keys, joined by `,`; `-` for none.
fn changed_fields(d: &Diff) -> String {
    let mut fields: Vec<&str> = Vec::new();
    for c in &d.changes {
        if !fields.contains(&c.key) {
            fields.push(c.key);
        }
    }
    if fields.is_empty() {
        "-".to_string()
    } else {
        fields.join(",")
    }
}

/// The record sent to the system log after a failure after the final
/// `y`: the event, the step that failed, its code, how far the files were
/// put back, the hashes of the old and new configuration (as in
/// [`audit_record`]) and the names of the changed keys. Fixed names and
/// hashes only.
pub fn failure_record(
    step: Step,
    code: &str,
    restored: Restored,
    base: &str,
    new: &str,
    d: &Diff,
) -> String {
    format!(
        "{AUDIT_FAILED_EVENT} step={} code={code} restored={} base={base} config={new} fields={}",
        step.name(),
        restored.name(),
        changed_fields(d)
    )
}

/// Put the previous key back (or remove the new one when there was
/// none).
fn restore_key(
    dir: &OwnedFd,
    previous: Option<&Secret>,
    paths: &Paths,
    sys: &dyn SetupSystem,
) -> Result<(), Error> {
    let name = pezate_config::ai_key_file::AI_KEY_FILE;
    match previous {
        Some(p) => fsio::write_atomic_mode(
            dir,
            name,
            p.bytes(),
            paths.owner,
            paths.group,
            fsio::KEY_FILE_MODE,
            &mut || sys.before_rename(name),
        ),
        None => remove(dir, name),
    }
}

/// Remove `name` in `dir` (unlinkat(2) removes a link itself, never what
/// it points to); a missing file is fine.
fn remove(dir: &OwnedFd, name: &str) -> Result<(), Error> {
    match rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(_) => Err(Error::new("io")),
    }
}

/// What the write steps need.
struct Writes<'a> {
    paths: &'a Paths,
    spaths: &'a SetupPaths,
    sys: &'a dyn SetupSystem,
    config_dir: &'a OwnedFd,
    base: &'a str,
    key: Option<(&'a Secret, &'a OwnedFd)>,
    /// Write pezate.toml (and the copy of the current one).
    config: Option<&'a [u8]>,
    prepared: &'a crate::Prepared,
    /// The approval key and the group, when the frame had a person.
    approver: Option<&'a ApproverPlan>,
    /// The snapper step, when there is one.
    snapper: Option<&'a SnapperPlan>,
    /// What was shown, checked again before the first write
    /// ([`review::Reviewed::recheck`]).
    review: Option<&'a review::Reviewed>,
}

/// A failure after the final `y`.
#[derive(Debug)]
pub struct Failure {
    /// The error of the step; its code gives the exit status.
    pub error: Error,
    /// The step that failed.
    pub step: Step,
    /// How far the files were put back.
    pub restored: Restored,
    /// The files that may be left as the setup wrote them (empty unless
    /// `restored` is [`Restored::No`] or [`Restored::Partial`]).
    pub left: Vec<String>,
    /// This run wrote the copy `pezate.toml.before-setup` (the write
    /// returned success): only then is the copy the file this run
    /// replaced, and only then is copying it back the advice.
    pub copy_written: bool,
    /// This run replaced the AI key file and could not put it back (the
    /// key file is among `left`): [`key_not_restored_line`] is printed.
    pub key_left: bool,
    /// Printed last, when there are any: [`setup_snapper::kept_line`]
    /// when this run created the snapper configuration (it is kept), then
    /// the commands to run by hand for what snapper could not do or undo.
    pub notes: Option<Box<[String]>>,
}

/// What the restore knows of the state before the writes.
struct Before<'a> {
    /// The current `pezate.toml` existed (it is copied to
    /// `pezate.toml.before-setup` before it is replaced).
    had_config: bool,
    /// The previous key, if one was placed.
    previous_key: Option<&'a Secret>,
    /// The previous polkit rules, if there were any.
    previous_rules: Option<Vec<u8>>,
    /// This run wrote `pezate.toml.before-setup`.
    copy_written: bool,
    /// The device and inode of the `signers.d` this run made (taken at
    /// once after mkdirat(2)): the rollback removes only that directory.
    signers_made: Option<(u64, u64)>,
    /// The snapper configuration this run created (or that exists after a
    /// creation that failed): kept.
    snapper_created: Option<String>,
    /// The configuration and its `ALLOW_USERS` before this run set it.
    allow_previous: Option<(String, Vec<String>)>,
    /// `ALLOW_USERS` was set and read back.
    allow_added: bool,
    /// The executor was restarted and is active (never undone).
    restarted: bool,
    /// Commands to run by hand ([`Failure::notes`]).
    by_hand: Vec<String>,
}

/// What the write steps did besides the files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Done {
    written: Vec<String>,
    snapper_created: bool,
    allow_added: bool,
    restarted: bool,
}

/// The write steps, in order:
///
/// 1. `base_check`: the base hash and the marker checked again;
/// 2. `rules_read`: the current polkit rules read (to put them back);
/// 3. `key`: the AI key written (when the bundle holds one);
/// 4. `key_check`: the key file checked;
/// 5. `signer`: the approver's public key written to `signers.d` (made
///    first when missing; see [`fsio::write_new`]);
/// 6. `before_setup`: the copy of the current `pezate.toml` (when it is
///    replaced and there is one);
/// 7. `base_recheck`: the base hash checked again;
/// 8. `config`: `pezate.toml` written;
/// 9. `group`: the person added to `pezate-admin`, then `snapper_create`
///    and `snapper_allow`, the snapper step ([`snapper_steps`]); then the
///    executor restarted ([`crate::setup_restart::restart`]; not a step
///    that fails: its result goes to [`Done`]);
/// 10. `rules`: the polkit rules written;
/// 11. `marker`: the setup marker written.
///
/// Returns the paths written. When a step fails, every file whose rename
/// happened (including the one of the failing step, when it failed after
/// its rename, at the directory's `fsync`) is put back by [`restore`], in
/// the reverse order; the checks, the copy itself, and a step that failed
/// before its rename have nothing to put back.
fn write_all(
    w: &Writes<'_>,
    previous: Option<&Secret>,
    out: &mut dyn Write,
) -> Result<Done, Failure> {
    let mut reached: Vec<Step> = Vec::new();
    let mut replaced: Vec<Step> = Vec::new();
    let mut before = Before {
        had_config: false,
        previous_key: previous,
        previous_rules: None,
        copy_written: false,
        signers_made: None,
        snapper_created: None,
        allow_previous: None,
        allow_added: false,
        restarted: false,
        by_hand: Vec::new(),
    };
    let mut written = Vec::new();
    match write_steps(
        w,
        &mut reached,
        &mut replaced,
        &mut before,
        &mut written,
        out,
    ) {
        Ok(()) => Ok(Done {
            written,
            snapper_created: before.snapper_created.is_some(),
            allow_added: before.allow_added,
            restarted: before.restarted,
        }),
        Err(error) => {
            let step = reached.last().copied().unwrap_or(Step::BaseCheck);
            let mut undone = restore(w, &replaced, &before);
            let mut notes: Vec<String> = before
                .snapper_created
                .take()
                .map(|c| setup_snapper::kept_line(&c))
                .into_iter()
                .collect();
            notes.append(&mut before.by_hand);
            notes.append(&mut undone.by_hand);
            Err(Failure {
                error,
                step,
                restored: undone.restored,
                left: undone.left,
                copy_written: before.copy_written,
                key_left: undone.key_left,
                notes: (!notes.is_empty()).then(|| notes.into_boxed_slice()),
            })
        }
    }
}

fn write_steps(
    w: &Writes<'_>,
    reached: &mut Vec<Step>,
    replaced: &mut Vec<Step>,
    before: &mut Before<'_>,
    written: &mut Vec<String>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let paths = w.paths;
    let join = |name: &str| format!("{}/{name}", paths.config_dir.trim_end_matches('/'));

    // Checked again just before the first write.
    reached.push(Step::BaseCheck);
    let current_raw = check_base(w.config_dir, paths, w.base)?;
    if check_marker(w.config_dir, paths)? {
        return Err(Error::new("setup_already_done"));
    }
    before.had_config = current_raw.is_some();

    reached.push(Step::RulesRead);
    before.previous_rules = previous_rules(w.prepared, paths)?;
    // The files to write, everything under the configuration directory
    // and the rules just read must be what they were when the change
    // was shown; otherwise nothing is written.
    if let Some(r) = w.review {
        r.recheck(w, current_raw.as_deref(), before.previous_rules.as_deref())?;
    }

    if let Some((key, dir)) = w.key {
        let name = pezate_config::ai_key_file::AI_KEY_FILE;
        reached.push(Step::Key);
        write_tracked(
            Step::Key,
            replaced,
            dir,
            name,
            key.bytes(),
            paths,
            fsio::KEY_FILE_MODE,
            w.sys,
        )?;
        reached.push(Step::KeyCheck);
        check_key_written(dir, paths)?;
        let path = join(&format!(
            "{}/{name}",
            pezate_config::ai_key_file::AI_KEY_DIR
        ));
        let _ = writeln!(out, "wrote {path}{KEY_WRITTEN_SUFFIX}");
        written.push(path);
    }

    if let Some(p) = w.approver.filter(|p| p.signer == SignerPlan::Place) {
        reached.push(Step::Signer);
        let file = approver::signer_file(&p.person.name);
        let (dir, made) = signers_dir(w)?;
        if let Some(id) = made {
            // Taken away again (when still that one and empty) whatever
            // fails from here on.
            before.signers_made = Some(id);
            replaced.push(Step::SignersDir);
        }
        // Never replaced: a file of this name that appeared since the
        // check is refused here, and again by the link itself.
        match rustix::fs::statat(&dir, file.as_str(), rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {}
            _ => return Err(Error::new("signer_exists")),
        }
        // No temporary name in signers.d: the executor reads every name
        // there, also one that starts with a dot.
        let mut named = false;
        let result = fsio::write_new(
            &dir,
            w.config_dir,
            &file,
            p.line.as_bytes(),
            paths.owner,
            paths.group,
            fsio::FILE_MODE,
            &mut || w.sys.before_rename(&file),
            &mut named,
        );
        if named {
            replaced.push(Step::Signer);
        }
        result.map_err(|e| match e.code {
            "target_exists" => Error::new("signer_exists"),
            _ => e,
        })?;
        let path = join(&format!("{}/{file}", w.spaths.signers_name));
        let _ = writeln!(out, "wrote {path}");
        written.push(path);
    }

    if let Some(bytes) = w.config {
        if let Some(cur) = current_raw.as_deref() {
            let name = w.spaths.before_setup_name.as_str();
            reached.push(Step::BeforeSetup);
            let result = write_tracked(
                Step::BeforeSetup,
                replaced,
                w.config_dir,
                name,
                cur,
                paths,
                fsio::FILE_MODE,
                w.sys,
            );
            // The copy holds the current file once its rename happened,
            // even if the directory's fsync then failed.
            before.copy_written = replaced.contains(&Step::BeforeSetup);
            result?;
            let _ = writeln!(out, "wrote {}", join(name));
            written.push(join(name));
        }
        reached.push(Step::BaseRecheck);
        check_base(w.config_dir, paths, w.base)?;
        let name = paths.config_name.as_str();
        reached.push(Step::Config);
        write_tracked(
            Step::Config,
            replaced,
            w.config_dir,
            name,
            bytes,
            paths,
            fsio::FILE_MODE,
            w.sys,
        )?;
        let _ = writeln!(out, "wrote {}", join(name));
        written.push(join(name));
    }

    if let Some(p) = w.approver.filter(|p| p.group == GroupPlan::Add) {
        reached.push(Step::Group);
        let added = w.sys.add_to_group(&p.person.name);
        // Counted as changed whatever usermod answered: it may have
        // written /etc/group before it failed, and taking the person out
        // again is harmless.
        replaced.push(Step::Group);
        added.map_err(|()| Error::new("group_add_failed"))?;
        let group = read_abs(&w.paths.group_file, w.paths.owner)?;
        let group = String::from_utf8(group).map_err(|_| Error::new("group_add_failed"))?;
        if approver::group_plan(&group, &p.person)? != GroupPlan::Already {
            return Err(Error::new("group_add_failed"));
        }
        let _ = writeln!(
            out,
            "added {} to the group {}",
            p.person.name,
            approver::ADMIN_GROUP
        );
    }

    if let Some(plan) = w.snapper {
        snapper_steps(w, plan, reached, replaced, before, out)?;
    }

    // Before the marker: the executor that ran before the setup never
    // finds it, and the one that finds it loaded the files above. A
    // failure undoes nothing; it is told at the end.
    before.restarted = crate::setup_restart::restart(w.sys, out);

    reached.push(Step::Rules);
    let mut done = 0;
    let result = write_prepared_counted(
        w.prepared,
        w.config_dir,
        paths,
        w.sys.as_system(),
        out,
        &mut done,
    );
    // `done` counts the files of the hand-written apply whose rename
    // happened: the rules first, then the marker. The marker's step is
    // reached once the rules are written.
    if done >= 1 {
        replaced.push(Step::Rules);
        reached.push(Step::Marker);
    }
    if done >= 2 {
        replaced.push(Step::Marker);
    }
    result?;
    written.extend(w.prepared.outputs.iter().map(|o| o.path.clone()));
    Ok(())
}

/// The snapper step after the group ([`setup_snapper`]): when `plan`
/// creates, `snapper -c root create-config /`, then `snapper -c root
/// set-config TIMELINE_CREATE=no` (one key per call; only on the
/// configuration this run created), and the new file read; then
/// `ALLOW_USERS` read again (it must still be as shown, or as created),
/// `snapper -c <name> set-config ALLOW_USERS=<previous> pezate-exec`, and
/// the file read back (every previous name and the executor's user must
/// be there). Any failure is `snapper_failed`. A configuration this run
/// created is kept whatever fails later; `ALLOW_USERS` is set back by
/// [`restore`].
fn snapper_steps(
    w: &Writes<'_>,
    plan: &SnapperPlan,
    reached: &mut Vec<Step>,
    replaced: &mut Vec<Step>,
    before: &mut Before<'_>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    use setup_snapper::{AllowForm, EXEC_USER};
    let failed = || Error::new("snapper_failed");
    let owner = w.paths.owner;
    let read = |name: &str| -> Result<Vec<String>, Error> {
        let r = setup_snapper::read_named(w.spaths, owner, name).map_err(|_| failed())?;
        match (r.for_root, r.allow) {
            (true, AllowForm::List(users)) => Ok(users),
            _ => Err(failed()),
        }
    };
    let config = plan.config.as_str();
    let previous = if plan.create {
        reached.push(Step::SnapperCreate);
        let created = w.sys.snapper_run(&setup_snapper::create_args());
        // Kept whatever it answered, when it is there: snapper may have
        // made it before it failed, and the next run uses it.
        if created.is_ok() || setup_snapper::exists_now(w.spaths, owner, setup_snapper::CREATE_NAME)
        {
            before.snapper_created = Some(setup_snapper::CREATE_NAME.to_string());
        }
        created.map_err(|()| failed())?;
        let _ = writeln!(out, "{}", setup_snapper::CREATED_LINE);
        if w.sys.snapper_run(&setup_snapper::timeline_args()).is_err() {
            before
                .by_hand
                .push(setup_snapper::TIMELINE_BY_HAND.to_string());
            return Err(failed());
        }
        read(setup_snapper::CREATE_NAME)?
    } else {
        // Still as shown on the screen.
        let now = read(config)?;
        if now != plan.previous {
            return Err(failed());
        }
        now
    };
    reached.push(Step::SnapperAllow);
    if previous.iter().any(|u| u == EXEC_USER) {
        // The new configuration lists it already.
        let _ = writeln!(out, "{}", setup_snapper::already_line(config));
        return Ok(());
    }
    let mut users = previous.clone();
    users.push(EXEC_USER.to_string());
    let value = setup_snapper::allow_value(&users);
    before.allow_previous = Some((config.to_string(), previous.clone()));
    // Counted as changed whatever snapper answered: setting the list
    // back is harmless.
    replaced.push(Step::SnapperAllow);
    w.sys
        .snapper_run(&setup_snapper::allow_args(config, &value))
        .map_err(|()| failed())?;
    let after = read(config)?;
    if !users.iter().all(|u| after.contains(u)) {
        return Err(failed());
    }
    before.allow_added = true;
    let _ = writeln!(out, "{}", setup_snapper::added_line(config));
    Ok(())
}

/// Set `ALLOW_USERS` of `config` back to `previous` and read it back.
fn restore_allow(w: &Writes<'_>, config: &str, previous: &[String]) -> Result<(), Error> {
    let failed = || Error::new("snapper_failed");
    let value = setup_snapper::allow_value(previous);
    w.sys
        .snapper_run(&setup_snapper::allow_args(config, &value))
        .map_err(|()| failed())?;
    match setup_snapper::read_named(w.spaths, w.paths.owner, config) {
        Ok(r) if r.allow == setup_snapper::AllowForm::List(previous.to_vec()) => Ok(()),
        _ => Err(failed()),
    }
}

/// The polkit rules in place now, read to put them back if a later step
/// fails: no link, owned by the owner, not writable by group or others,
/// at most [`PREVIOUS_RULES_MAX`] bytes; `None` when there is no file.
/// Read once before the first question (a rules file that cannot be put
/// back is refused before the operator answers) and again as the
/// `rules_read` step, since the file can change in between.
fn previous_rules(prepared: &crate::Prepared, paths: &Paths) -> Result<Option<Vec<u8>>, Error> {
    match fsio::read_file(
        &prepared.rules_dir,
        &paths.rules_name,
        paths.owner,
        PREVIOUS_RULES_MAX,
    ) {
        Ok((bytes, _)) => Ok(Some(bytes)),
        Err(e) if e.code == "not_found" => Ok(None),
        Err(e) => Err(e),
    }
}

/// One atomic write of a step: `step` is added to `replaced` once the
/// rename over the target succeeded, whatever the result. A failure
/// before the rename (the temporary file, if created, is removed) leaves
/// the target as it was, so the step has nothing to put back.
#[allow(clippy::too_many_arguments)]
fn write_tracked(
    step: Step,
    replaced: &mut Vec<Step>,
    dir: &OwnedFd,
    name: &str,
    bytes: &[u8],
    paths: &Paths,
    mode: u32,
    sys: &dyn SetupSystem,
) -> Result<(), Error> {
    let mut renamed = false;
    let result = fsio::write_atomic_renamed(
        dir,
        name,
        bytes,
        paths.owner,
        paths.group,
        mode,
        &mut || sys.before_rename(name),
        &mut renamed,
    );
    if renamed {
        replaced.push(step);
    }
    result
}

/// Put back what the steps in `replaced` wrote, in the reverse order of
/// writing: the marker (removed: it did not exist before), the polkit
/// rules (the previous ones written back, or removed when there were
/// none), the person taken out of `pezate-admin` again (gpasswd(1), only
/// when this run added them), `pezate.toml` (written back from
/// `pezate.toml.before-setup`, read again with no link and checked
/// against the base hash, or removed when there was no file before), the
/// approver's public key (removed), `signers.d` (removed when this run
/// made it, as soon as it existed, and only when it is still that
/// directory, by device and inode, and empty), then the AI key
/// (the previous one written back, or removed). The copy `pezate.toml.before-setup` is
/// kept. Every write goes through the same no-follow atomic rename as
/// the steps. Stops at the first step that cannot be put back; returns
/// how far it got and the files that may be left.
///
/// `replaced` holds only the steps whose rename over the target
/// succeeded: a step that failed before its rename left its target as it
/// was, and is not put back (putting back a file never replaced could
/// only fail, or write what is there already). When `replaced` is empty
/// (nothing was replaced: the failure came before the first rename,
/// even if a temporary file was created and removed), returns
/// [`Restored::Nothing`].
fn restore(w: &Writes<'_>, replaced: &[Step], before: &Before<'_>) -> Undone {
    if replaced.is_empty() {
        return Undone {
            restored: Restored::Nothing,
            left: Vec::new(),
            key_left: false,
            by_hand: Vec::new(),
        };
    }
    let paths = w.paths;
    let in_config = |name: &str| format!("{}/{name}", paths.config_dir.trim_end_matches('/'));
    let rules_path = format!(
        "{}/{}",
        paths.rules_dir.trim_end_matches('/'),
        paths.rules_name
    );
    let key_path = in_config(&format!(
        "{}/{}",
        pezate_config::ai_key_file::AI_KEY_DIR,
        pezate_config::ai_key_file::AI_KEY_FILE
    ));
    // The steps with a file to put back, last written first.
    let undo: Vec<Step> = replaced
        .iter()
        .rev()
        .copied()
        .filter(|s| {
            matches!(
                s,
                Step::Marker
                    | Step::Rules
                    | Step::SnapperAllow
                    | Step::Group
                    | Step::Config
                    | Step::Signer
                    | Step::SignersDir
                    | Step::Key
            )
        })
        .collect();
    let person = w
        .approver
        .map(|p| p.person.name.clone())
        .unwrap_or_default();
    let signer_path = in_config(&format!(
        "{}/{}",
        w.spaths.signers_name,
        approver::signer_file(&person)
    ));
    let path_of = |s: Step| match s {
        Step::Marker => in_config(&paths.applied_name),
        Step::Rules => rules_path.clone(),
        Step::Config => in_config(&paths.config_name),
        Step::Signer => signer_path.clone(),
        Step::SignersDir => in_config(&w.spaths.signers_name),
        Step::Group => format!("{} (member {person})", approver::ADMIN_GROUP),
        Step::SnapperAllow => format!(
            "{}/{} (ALLOW_USERS)",
            w.spaths.snapper_configs.trim_end_matches('/'),
            before
                .allow_previous
                .as_ref()
                .map_or("", |(c, _)| c.as_str())
        ),
        _ => key_path.clone(),
    };
    for (i, s) in undo.iter().enumerate() {
        let ok = match s {
            Step::Marker => remove(w.config_dir, &paths.applied_name),
            Step::Rules => match &before.previous_rules {
                Some(bytes) => {
                    let name = paths.rules_name.as_str();
                    fsio::write_atomic(
                        &w.prepared.rules_dir,
                        name,
                        bytes,
                        paths.owner,
                        paths.group,
                        &mut || w.sys.before_rename(name),
                    )
                }
                None => remove(&w.prepared.rules_dir, &paths.rules_name),
            },
            Step::Config => restore_config(w, before.had_config),
            Step::Group => w
                .sys
                .remove_from_group(&person)
                .map_err(|()| Error::new("group_add_failed")),
            Step::SnapperAllow => match &before.allow_previous {
                Some((config, previous)) => restore_allow(w, config, previous),
                None => Err(Error::new("snapper_failed")),
            },
            Step::Signer => restore_signer(w, &person),
            // Only the directory this run made, by device and inode, and
            // only when empty: one put in its place since is left alone.
            Step::SignersDir => match before.signers_made {
                Some(id) => remove_made_dir(w.config_dir, &w.spaths.signers_name, Some(id)),
                None => Err(Error::new("io")),
            },
            _ => match w.key {
                Some((_, dir)) => restore_key(dir, before.previous_key, paths, w.sys),
                None => Ok(()),
            },
        };
        if ok.is_err() {
            let restored = if i == 0 {
                Restored::No
            } else {
                Restored::Partial
            };
            let by_hand = match (
                &before.allow_previous,
                undo[i..].contains(&Step::SnapperAllow),
            ) {
                (Some((config, previous)), true) => {
                    vec![setup_snapper::allow_by_hand(config, previous)]
                }
                _ => Vec::new(),
            };
            return Undone {
                restored,
                left: undo[i..].iter().map(|s| path_of(*s)).collect(),
                key_left: undo[i..].contains(&Step::Key),
                by_hand,
            };
        }
    }
    Undone {
        restored: Restored::Yes,
        left: Vec::new(),
        key_left: false,
        by_hand: Vec::new(),
    }
}

/// What [`restore`] did.
struct Undone {
    restored: Restored,
    left: Vec<String>,
    /// The key file was replaced by this run and is among `left`.
    key_left: bool,
    /// The commands to put back by hand what could not be.
    by_hand: Vec<String>,
}

/// The approvers' directory below `config_dir`, made (root, 0755) when
/// missing; with its device and inode when this run made it. Opened with
/// no link, owned by the owner, not writable by group or others. When
/// this run made it and a later step fails (here or in any step after
/// it, through [`Step::SignersDir`] in [`restore`]), it is removed again
/// ([`remove_made_dir`]).
fn signers_dir(w: &Writes<'_>) -> Result<(OwnedFd, Option<(u64, u64)>), Error> {
    let name = w.spaths.signers_name.as_str();
    if !fsio::is_name(name) {
        return Err(Error::new("bad_path"));
    }
    let made = match rustix::fs::mkdirat(w.config_dir, name, rustix::fs::Mode::from_raw_mode(0o755))
    {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(_) => return Err(Error::new("io")),
    };
    // The directory this run made, by device and inode, taken at once:
    // only that one is removed again.
    let made_id = if made {
        dir_id(w.config_dir, name)
    } else {
        None
    };
    let opened = (|| {
        let path = format!("{}/{name}", w.paths.config_dir.trim_end_matches('/'));
        let dir = fsio::open_dir(&path, w.paths.owner)?;
        if made {
            // Whatever the umask: the CLI reads the keys as the person.
            rustix::fs::fchmod(&dir, rustix::fs::Mode::from_raw_mode(0o755))
                .map_err(|_| Error::new("io"))?;
        }
        Ok(dir)
    })();
    match opened {
        // A made directory whose id could not be taken is never removed:
        // it cannot be told from one put in its place.
        Ok(dir) => Ok((dir, made_id)),
        Err(e) => {
            if made {
                let _ = remove_made_dir(w.config_dir, name, made_id);
            }
            Err(e)
        }
    }
}

/// The device and inode of the directory `name` in `parent`
/// (`fstatat(..., AT_SYMLINK_NOFOLLOW)`), or `None` when it is not a
/// directory or cannot be looked at.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn dir_id(parent: &OwnedFd, name: &str) -> Option<(u64, u64)> {
    let st = rustix::fs::statat(parent, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).ok()?;
    // st_dev's and st_ino's widths differ between architectures.
    (rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory)
        .then_some((st.st_dev as u64, st.st_ino as u64))
}

/// Remove the directory `name` in `parent` that this run made, when it
/// is still that one (`made`, by device and inode) and empty (rmdir(2),
/// through `unlinkat(AT_REMOVEDIR)`, removes only an empty directory and
/// never follows a link). Anything else (not made by this run, gone, or
/// another directory or file put in its place) is left as it is and is
/// `Ok`: it is not this run's. `Err` only when it is still this run's
/// directory and could not be removed (not empty, for one).
pub(crate) fn remove_made_dir(
    parent: &OwnedFd,
    name: &str,
    made: Option<(u64, u64)>,
) -> Result<(), Error> {
    if made.is_some() && dir_id(parent, name) == made {
        rustix::fs::unlinkat(parent, name, rustix::fs::AtFlags::REMOVEDIR)
            .map_err(|_| Error::new("io"))?;
    }
    Ok(())
}

/// Remove the public key this run wrote (and nothing else in
/// `signers.d`; the directory itself, when this run made it, is
/// [`Step::SignersDir`], removed after it and only when empty).
fn restore_signer(w: &Writes<'_>, person: &str) -> Result<(), Error> {
    let path = format!(
        "{}/{}",
        w.paths.config_dir.trim_end_matches('/'),
        w.spaths.signers_name
    );
    let dir = fsio::open_dir(&path, w.paths.owner)?;
    remove(&dir, &approver::signer_file(person))
}

/// Read the file at the absolute `path` as the inputs are read (no link
/// in any component, owned by `owner`, not writable by group or others).
fn read_abs(path: &str, owner: u32) -> Result<Vec<u8>, Error> {
    let (dir, name) = path.rsplit_once('/').ok_or(Error::new("bad_path"))?;
    let dir = fsio::open_dir(if dir.is_empty() { "/" } else { dir }, owner)?;
    Ok(fsio::read_file(&dir, name, owner, approver::ACCOUNTS_MAX)?.0)
}

/// Check the person and the key of the frame on fd 3 and look at
/// `signers.d` and `/etc/group` (see [`crate::approver`]). Nothing is
/// written.
fn approver_plan(
    offer: &approver::Offer,
    proposed: &pezate_config::Config,
    paths: &Paths,
    spaths: &SetupPaths,
    sudo_uid: Option<&OsStr>,
) -> Result<ApproverPlan, Error> {
    // The executor reads approval.signers; the setup never changes it,
    // and writes only to the default directory.
    let defaults = pezate_config::parse(b"").map_err(|_| Error::new("signers_not_default"))?;
    if proposed.approval.signers.trim_end_matches('/')
        != defaults.approval.signers.trim_end_matches('/')
        || defaults.approval.signers.trim_end_matches('/')
            != format!("/etc/pezate/{}", spaths.signers_name)
    {
        return Err(Error::new("signers_not_default"));
    }
    let passwd =
        read_abs(&spaths.passwd, paths.owner).map_err(|_| Error::new("approver_refused"))?;
    let passwd = String::from_utf8(passwd).map_err(|_| Error::new("approver_refused"))?;
    let person = approver::check_person(&passwd, &offer.name, sudo_uid)?;
    let (signer, line) = approver::parse_key(offer)?;
    let fingerprint = signer.fingerprint();
    let dir_path = format!(
        "{}/{}",
        paths.config_dir.trim_end_matches('/'),
        spaths.signers_name
    );
    let dir = match fsio::open_dir(&dir_path, paths.owner) {
        Ok(d) => Some(d),
        Err(e) if e.code == "not_found" => None,
        Err(_) => return Err(Error::new("signers_invalid")),
    };
    let signer_plan = approver::signer_plan(dir.as_ref(), &person.name, &signer, paths.owner)?;
    let group =
        read_abs(&paths.group_file, paths.owner).map_err(|_| Error::new("admin_group_missing"))?;
    let group = String::from_utf8(group).map_err(|_| Error::new("admin_group_missing"))?;
    let group = approver::group_plan(&group, &person)?;
    Ok(ApproverPlan {
        person,
        fingerprint,
        line,
        signer: signer_plan,
        group,
    })
}

/// `pezate.toml` as it was: written back from the copy taken in this run,
/// or removed when there was no file before.
fn restore_config(w: &Writes<'_>, had_config: bool) -> Result<(), Error> {
    let paths = w.paths;
    let name = paths.config_name.as_str();
    if !had_config {
        return remove(w.config_dir, name);
    }
    let (copy, _) = fsio::read_file(
        w.config_dir,
        &w.spaths.before_setup_name,
        paths.owner,
        pezate_config::MAX_BYTES,
    )?;
    if pezate_plan_model::hash_bytes(&copy) != w.base {
        return Err(Error::new("io"));
    }
    fsio::write_atomic(
        w.config_dir,
        name,
        &copy,
        paths.owner,
        paths.group,
        &mut || w.sys.before_rename(name),
    )
}

/// Tell what a failure after the final `y` left: [`NOTHING_WRITTEN_LINE`],
/// [`RESTORED_COPY_KEPT_LINE`] or [`RESTORED_LINE`] (by whether this run
/// wrote the copy), or [`RESTORE_FAILED_LINE`], the files, and what to
/// do by hand ([`RESTORE_BY_HAND`] only when this run wrote the copy,
/// else [`CONFIG_KEPT_BY_HAND`] or [`REMOVE_BY_HAND`]), then
/// [`key_not_restored_line`] when the key file is among the files left.
fn print_failure(f: &Failure, had_config: bool, out: &mut dyn Write) {
    print_failure_files(f, had_config, out);
    for line in f.notes.iter().flat_map(|n| n.iter()) {
        let _ = writeln!(out, "{line}");
    }
}

fn print_failure_files(f: &Failure, had_config: bool, out: &mut dyn Write) {
    match f.restored {
        Restored::Nothing => {
            let _ = writeln!(out, "{NOTHING_WRITTEN_LINE}");
            return;
        }
        Restored::Yes => {
            let line = if f.copy_written {
                RESTORED_COPY_KEPT_LINE
            } else {
                RESTORED_LINE
            };
            let _ = writeln!(out, "{line}");
            return;
        }
        Restored::No | Restored::Partial => {}
    }
    let _ = writeln!(out, "{RESTORE_FAILED_LINE}");
    for p in &f.left {
        let _ = writeln!(out, "  {p}");
    }
    let lines = if f.copy_written {
        RESTORE_BY_HAND
    } else if had_config {
        CONFIG_KEPT_BY_HAND
    } else {
        REMOVE_BY_HAND
    };
    for l in lines {
        let _ = writeln!(out, "{l}");
    }
    if f.key_left {
        let _ = writeln!(out, "{}", key_not_restored_line());
    }
}

/// Printed before the path of each temporary file a killed run left
/// behind (`.<name>.tmp-<pid>`, see [`report_leftover_temps`]).
pub const LEFTOVER_TEMP_LINE: &str =
    "pezate setup: a temporary file left by an interrupted run was not removed: ";

/// Report, one [`LEFTOVER_TEMP_LINE`] each, the temporary files of a
/// write that a run killed before its rename or its cleanup left behind
/// ([`fsio::leftover_temps`]): in the configuration directory (where
/// `pezate.toml`, its copy, the marker and the approver's key moved in
/// are written), in `ai.d` (the AI key) and, for the rules file's name
/// only, in the polkit rules directory (other packages write there).
/// They are reported and left as they are: the file may be a half
/// written copy that the operator wants to read (or one holding the AI
/// key, which is 0600), and removing files this run did not make is not
/// its business. A directory that cannot be opened here is skipped; the
/// run refuses it later with its own code.
fn report_leftover_temps(paths: &Paths, config_dir: &OwnedFd, out: &mut dyn Write) {
    let cdir = paths.config_dir.trim_end_matches('/');
    let rdir = paths.rules_dir.trim_end_matches('/');
    let key_dir = format!("{cdir}/{}", pezate_config::ai_key_file::AI_KEY_DIR);
    let mut found: Vec<String> = fsio::leftover_temps(config_dir, None)
        .into_iter()
        .map(|n| format!("{cdir}/{n}"))
        .collect();
    if let Ok(d) = fsio::open_dir(&key_dir, paths.owner) {
        found.extend(
            fsio::leftover_temps(&d, None)
                .into_iter()
                .map(|n| format!("{key_dir}/{n}")),
        );
    }
    if let Ok((d, _)) = crate::rules_dir::open(paths) {
        found.extend(
            fsio::leftover_temps(&d, Some(&paths.rules_name))
                .into_iter()
                .map(|n| format!("{rdir}/{n}")),
        );
    }
    for p in found {
        let _ = writeln!(out, "{LEFTOVER_TEMP_LINE}{p}");
    }
}

/// Run `--from-setup` (see the module documentation). `input` is fd 0,
/// `proc_locks` reads `/proc/locks` when the lock is found taken, `out`
/// is stdout. `progress` records how far it went
/// ([`nothing_saved_lines`]).
pub fn run_from_setup(
    paths: &Paths,
    spaths: &SetupPaths,
    sys: &dyn SetupSystem,
    input: &mut dyn Read,
    proc_locks: &mut dyn FnMut() -> String,
    out: &mut dyn Write,
    progress: &mut Progress,
) -> Result<SetupReport, Error> {
    let held = std::cell::Cell::new(false);
    let mut role = match sys.euid() {
        0 => sys.draw_role().map_err(|()| Error {
            code: "terminal_unwritable",
            detail: Some(review::ROLE_NOT_STOPPED),
            field: None,
            profile: None,
        })?,
        _ => None,
    };
    if role.is_none() {
        // No draw-only role: the root screen in line form, as before.
        return run_with_role(
            paths, spaths, sys, input, proc_locks, out, progress, &mut role, &held,
        );
    }
    // A draw-only role may hold the terminal: what root prints is kept
    // until the role was stopped, and the role is stopped whatever
    // happens, before this returns and before the caller prints why.
    held.set(true);
    let mut gate = review::Held::new(out, &held);
    let result = run_with_role(
        paths, spaths, sys, input, proc_locks, &mut gate, progress, &mut role, &held,
    );
    // A role still running here means the run ended before the review
    // was sent (nothing is written while a role runs). Its stop is
    // tried; the run's own result stands either way.
    if let Some(r) = role.take() {
        let _ = review::stop_role(r, &held);
    }
    held.set(false);
    let _ = gate.release();
    result
}

/// [`run_from_setup`] with the draw-only role, if any, in `role`; it is
/// taken out and stopped before root asks anything on the terminal and
/// before anything is written. `held` is whether root's lines are kept
/// back ([`review::Held`]).
#[allow(clippy::too_many_arguments)]
fn run_with_role(
    paths: &Paths,
    spaths: &SetupPaths,
    sys: &dyn SetupSystem,
    input: &mut dyn Read,
    proc_locks: &mut dyn FnMut() -> String,
    out: &mut dyn Write,
    progress: &mut Progress,
    role: &mut Option<Box<dyn review::DrawRole>>,
    held: &std::cell::Cell<bool>,
) -> Result<SetupReport, Error> {
    if sys.euid() != 0 {
        return Err(Error::new("not_root"));
    }
    sys.harden().map_err(|()| Error::new("harden_failed"))?;
    let now = sys.now().ok_or(Error::new("clock_invalid"))?;
    let env = sys.lock_fd_env();
    let locks = if env.is_some() {
        proc_locks()
    } else {
        String::new()
    };
    let _lock = lock::take(
        &spaths.lock,
        paths.owner,
        env.as_deref().map(OsStr::new),
        sys.pid(),
        &locks,
    )?;

    let config_dir = open_dir_or(&paths.config_dir, paths.owner, "config_not_found")?;
    report_leftover_temps(paths, &config_dir, out);
    if check_marker(&config_dir, paths)? {
        let _ = writeln!(out, "{ALREADY_DONE_LINE}");
        return Err(Error::new("setup_already_done"));
    }

    // The only code that reads the bundle.
    let raw = read_bundle(input)?;
    let bundle = parse_bundle(raw.bytes())?;
    drop(raw);
    // From here on, the fixed lines are shown in the bundle's language
    // (one of the closed list): whole lines only, on stdout and on the
    // terminal. What is read and the answers accepted do not change.
    let lang = crate::setup_texts::lang_of(bundle.language);
    progress.lang = lang;
    let mut lines = crate::setup_texts::Lines::new(out, lang);
    let out: &mut dyn Write = &mut lines;
    // The launcher's own frame, on fd 3: the only code that reads it.
    let launcher = sys.launcher_input().map_err(|()| Error {
        code: "launcher_invalid",
        detail: Some("unreadable"),
        field: None,
        profile: None,
    })?;
    let offer = approver::parse_launcher(launcher.as_deref())?;
    drop(launcher);
    progress.approver = offer.is_some();

    // From here on, the hand-written apply's functions only.
    let current_raw = check_base(&config_dir, paths, &bundle.base_sha256)?;
    let current = current_raw.as_deref().map(parse_config).transpose()?;
    let proposed_bytes = bundle.config_toml.as_bytes();
    let proposed = parse_config(proposed_bytes).map_err(setup_invalid)?;
    let d = pezate_config_diff::diff(current.as_ref(), &proposed).map_err(|e| Error {
        code: "config_invalid",
        detail: Some(e.code),
        field: e.field,
        profile: None,
    })?;
    check_fixed_fields(&d)?;
    check_fixed_sections(current.as_ref(), &proposed)?;
    // The facts root reads itself, never the bundle's or the inspector's:
    // statfs(2) of `/` and the snapper program.
    let snapshot_available = sys.snapshot_available();
    let snapper_installed = sys.snapper_installed();
    let facts = LevelFacts {
        root_is_btrfs: snapshot_available,
        snapper_installed,
    };
    check_person_chosen(
        current.as_ref(),
        current_raw.as_deref(),
        &proposed,
        proposed_bytes,
        &level_offer(facts),
    )?;
    let endpoint = pezate_config::ai::check(&proposed.ai).map_err(|e| Error {
        code: "setup_ai_refused",
        detail: Some(e.code),
        field: e.field,
        profile: None,
    })?;
    if proposed.ai.language != bundle.language.tag() {
        return Err(Error::new("bundle_invalid"));
    }
    // The file written is rendered from the values just checked, in the
    // setup's own layout; the bundle's text is not written.
    let rendered = render_config(&proposed)?;
    let sudo_uid = sys.sudo_uid_env();
    let approver_plan = match &offer {
        None => None,
        Some(o) => Some(approver_plan(
            o,
            &proposed,
            paths,
            spaths,
            sudo_uid.as_deref(),
        )?),
    };
    let mut extra = extras(approver_plan.as_ref());
    // The snapper step, from what root reads itself. The diff backup
    // offer below is made only where `/` is not btrfs, where there is no
    // snapper step, so the offer cannot change this.
    let snapper = setup_snapper::plan(
        &proposed,
        snapshot_available,
        snapper_installed,
        paths,
        spaths,
    );
    extra.info.extend(snapper.info.iter().cloned());
    extra.marked.extend(snapper.marked.iter().cloned());
    // The executor's restart, last: always, as it reads the files only
    // when it starts.
    extra.marked.push((
        crate::setup_restart::RESTART_LINE.to_string(),
        vec![crate::setup_restart::RESTART_NOTE.to_string()],
    ));
    if asked_count(&d) + extra.marked.len() > MAX_MARKED_LINES {
        return Err(Error::new("too_many_marks"));
    }
    let (key_dir, previous, key_plan) = match &bundle.ai_key {
        Some(_) => {
            let dir = key_dir(paths)?;
            let previous = match read_previous_key(&dir, paths.owner) {
                Ok(key) => Some(key),
                Err(e) if e.code == "not_found" => None,
                Err(_) => return Err(Error::new("ai_key_file_mode")),
            };
            let plan = if previous.is_some() {
                KeyPlan::Replace
            } else {
                KeyPlan::Place
            };
            (Some(dir), previous, plan)
        }
        None => {
            use pezate_config::ai_key_file::{check, KeyFile};
            match check(&paths.config_dir, paths.owner, paths.group) {
                KeyFile::Placed => {}
                KeyFile::NotPlaced if endpoint.is_none() => {}
                KeyFile::NotPlaced => return Err(Error::new("ai_key_not_placed")),
                KeyFile::BadMode | KeyFile::Unknown(_) => {
                    return Err(Error::new("ai_key_file_mode"));
                }
            }
            (None, None, KeyPlan::Keep)
        }
    };
    let mut warnings = host_warnings(&proposed);
    warnings.extend(snapshot_warnings(&proposed));
    let prepared = prepare(&proposed, Options::default(), paths, &config_dir, now)?;
    // The rules the restore would write back are read now as well: a
    // rules file that could not be read back (another type, owner or
    // mode, too large) is refused before the operator answers, with the
    // same code as the `rules_read` step. The bytes are not kept: the
    // step reads the file again just before the first write.
    previous_rules(&prepared, paths)?;
    // The setup's own proposal of the diff backup, made here from what
    // root reads (never from the bundle), and checked as fully as the
    // bundle's file before anything is asked. It is left out when it
    // would make too many marked lines.
    let offer = match diff_backup_offer(&proposed, &rendered, snapshot_available) {
        Some((_, cfg)) => {
            let text = render_config(&cfg)?;
            let d2 = pezate_config_diff::diff(current.as_ref(), &cfg).map_err(|e| Error {
                code: "config_invalid",
                detail: Some(e.code),
                field: e.field,
                profile: None,
            })?;
            if asked_count(&d2) + extra.marked.len() > MAX_MARKED_LINES {
                None
            } else {
                let mut w2 = host_warnings(&cfg);
                w2.extend(snapshot_warnings(&cfg));
                let p2 = prepare(&cfg, Options::default(), paths, &config_dir, now)?;
                previous_rules(&p2, paths)?;
                Some((text, cfg, d2, w2, p2))
            }
        }
        None => None,
    };

    // The setup's own proposal is a question root asks itself on the
    // terminal, before the whole change: with it, the draw-only role is
    // stopped first and the screen is shown in line form.
    let had_role = role.is_some();
    if offer.is_some() {
        if let Some(r) = role.take() {
            review::stop_role(r, held)?;
        }
    }
    // No terminal: a role still held is stopped first (nothing is
    // asked or written either way).
    let inner = match sys.terminal() {
        Ok(t) => t,
        Err(()) => {
            if let Some(r) = role.take() {
                review::stop_role(r, held)?;
            }
            return Err(Error::new("no_terminal"));
        }
    };
    let mut term: Box<dyn Terminal> = Box::new(crate::setup_texts::Translated::new(inner, lang));
    // A role was handed over and is not used for the screen below: one
    // line, a paragraph of its own, before the first question.
    let fallback = |term: &mut dyn Terminal| {
        term.write_str(&format!("{DRAW_FALLBACK_LINE}\n\n"))
            .map_err(|()| Error::new("terminal_unwritable"))
    };
    if sys.draw_fell_back() || (had_role && role.is_none()) {
        fallback(term.as_mut())?;
    }
    // Asked on its own, before the whole change: `y` adds it to the
    // diff (where it is asked again as a marked line); another answer
    // keeps the method and goes on with the proposed values as they are.
    let mut offered_text = None;
    let (proposed, d, warnings, prepared) = match offer {
        Some((text, cfg, d2, w2, p2)) => {
            let line = d2
                .changes
                .iter()
                .find(|c| c.key == "snapshot.backend")
                .map(change_line)
                .unwrap_or_default();
            extra.heading_shown = true;
            if ask_offer(term.as_mut(), &line)? {
                offered_text = Some(text);
                (cfg, d2, w2, p2)
            } else {
                (proposed, d, warnings, prepared)
            }
        }
        None => (proposed, d, warnings, prepared),
    };
    // The bytes written: the rendering of the values shown below.
    let rendered_bytes = offered_text
        .as_deref()
        .map_or(rendered.as_bytes(), str::as_bytes);
    // The diff backup is chosen only in the root's file or by the
    // setup's own proposal (the bundle cannot change it); its fixed
    // notice is shown as the approval screens show it, with the sentence
    // when a snapshot was available.
    let restore = (proposed.snapshot.backend == pezate_config::SnapshotBackend::DiffBackup)
        .then(|| diff_notice(snapshot_available));
    // The protection level, shown whatever the change (the offer above
    // never changes it).
    let before_level = current
        .as_ref()
        .map_or(Declaration::NotDeclared, |c| c.host.protection_level);
    let level = proposed.host.protection_level;
    extra.level = level_lines(before_level, level);
    extra.level_note = match level {
        Declaration::Declared(l) => Some(level_note(l)),
        _ => None,
    };
    // pezate.toml is written when it changes, or when there is none yet;
    // an unchanged file is left as it is (the rules and the marker are
    // still written, so that the setup is finished).
    let config = (!d.is_empty() || current_raw.is_none()).then_some(rendered_bytes);
    let w = Writes {
        paths,
        spaths,
        sys,
        config_dir: &config_dir,
        base: &bundle.base_sha256,
        key: bundle.ai_key.as_ref().zip(key_dir.as_ref()),
        config,
        prepared: &prepared,
        approver: approver_plan.as_ref(),
        snapper: snapper.plan.as_ref(),
        review: None,
    };
    // What is about to be shown, as two values: the files to write and
    // what the decision was made from. Both are made again just before
    // the first write.
    let nonce = review::Nonce::new(sys.review_nonce().map_err(|()| Error::new("io"))?);
    let reviewed = review::Reviewed::take(&w, current_raw.as_deref(), paths, nonce)?;
    let w = Writes {
        review: Some(&reviewed),
        ..w
    };
    // With a draw-only role: the review goes to it, it is stopped
    // whatever it answered, and root asks once itself. Without one, or
    // when the review cannot be built, the root screen in line form.
    let mut asked = false;
    if let Some(mut r) = role.take() {
        let facts = review::Facts::new(
            approver_plan.as_ref(),
            endpoint.as_ref(),
            proposed.host.protection_level,
            reviewed.manifest(),
        );
        let files = review::planned(&w, current_raw.as_deref());
        let screen = review::screen_text(&d, key_plan, restore.as_deref(), &extra);
        let built = review::build(&screen, &files, &facts, reviewed.manifest().h(), lang);
        drop(files);
        match built {
            Ok(rv) => {
                let answer = review::exchange(r.as_mut(), &rv);
                // Root touches the terminal only after this.
                review::stop_role(r, held)?;
                if let Err(e) = answer {
                    let _ = term.write_str(&format!("{DECLINED_LINE}\n"));
                    return Err(e);
                }
                // One list and one question: every line asked on its
                // own in line form is printed by root, with its mark and
                // why it is asked, right above the question.
                let items = review::asked_items(&d, &extra);
                let before = draw_size(sys.draw_size_env().as_deref());
                review::final_check(term.as_mut(), &facts, &items, before)?;
                asked = true;
            }
            Err(_) => {
                review::stop_role(r, held)?;
                fallback(term.as_mut())?;
            }
        }
    }
    if !asked {
        approve_with(term.as_mut(), &d, key_plan, restore.as_deref(), &extra)?;
    }
    let new_hash = pezate_plan_model::hash_bytes(rendered_bytes);
    // No signal from the terminal while the files are written, and while
    // they are put back after a failure.
    let result = match term.set_signals(false) {
        Ok(()) => {
            // From here a file may be written: no "nothing was saved".
            progress.began = true;
            write_all(&w, previous.as_ref(), out)
        }
        Err(()) => Err(Failure {
            error: Error::new("terminal_unwritable"),
            step: Step::Signals,
            restored: Restored::Nothing,
            left: Vec::new(),
            copy_written: false,
            key_left: false,
            notes: None,
        }),
    };
    let _ = term.set_signals(true);
    drop(term);
    let done = match result {
        Ok(done) => done,
        Err(f) => {
            drop(previous);
            print_failure(&f, current_raw.is_some(), out);
            // A record the log refuses changes nothing but a notice: the
            // run failed already, with the step's own code.
            if sys
                .audit(&failure_record(
                    f.step,
                    f.error.code,
                    f.restored,
                    &bundle.base_sha256,
                    &new_hash,
                    &d,
                ))
                .is_err()
            {
                let _ = writeln!(out, "{AUDIT_FAILED_NOT_SENT_LINE}");
            }
            return Err(f.error);
        }
    };
    let key_written = bundle.ai_key.is_some();
    drop(previous);
    drop(bundle.ai_key);

    let record = audit_record_with(
        &bundle.base_sha256,
        &new_hash,
        &d,
        sudo_uid.as_deref(),
        key_written,
        approver_plan.as_ref(),
        (done.snapper_created, done.allow_added),
        done.restarted,
        level,
    );
    let mut warnings = warnings;
    if sys.audit(&record).is_err() {
        warnings.push(Warning {
            code: AUDIT_NOT_SENT,
            detail: None,
            field: None,
        });
    }
    match &approver_plan {
        None => {
            let _ = writeln!(out, "{}", approver::BY_HAND_LINE);
        }
        Some(p) => {
            match &p.signer {
                SignerPlan::Place => {
                    let _ = writeln!(out, "{}", approver::registered_line(p));
                }
                SignerPlan::Already(file) => {
                    let _ = writeln!(out, "{}", approver::approver_already_line(p, file));
                }
            }
            // A person added was told so as the group was written; the
            // final screen asks them to log in again.
            if p.group == GroupPlan::Already {
                let _ = writeln!(out, "{}", approver::group_already_line(p));
            }
        }
    }
    if !done.restarted {
        // Everything is written and stays: only the executor is left to
        // start by hand. The warnings go here, as there is no report.
        for w in &warnings {
            let _ = writeln!(out, "pezate-config-apply: warning: {w}");
        }
        let _ = writeln!(out, "{}", crate::setup_restart::RESTART_FAILED_LINE);
        return Err(Error::new(crate::setup_restart::RESTART_FAILED));
    }
    // The setup succeeded: every file is written and the executor runs
    // on them. Only here, and once, the first download is started; a
    // start that fails is one line and changes nothing of the result.
    let _ = crate::setup_restart::start_first_fetch(sys, out);
    let group_added = approver_plan
        .as_ref()
        .is_some_and(|p| p.group == GroupPlan::Add);
    let final_screen = if group_added {
        FINAL_SCREEN_GROUP
    } else {
        FINAL_SCREEN
    };
    for line in final_screen {
        let _ = writeln!(out, "{line}");
    }
    Ok(SetupReport {
        no_change: d.is_empty(),
        written: done.written,
        key_written,
        record: Some(record),
        warnings,
    })
}

/// The real terminal and system log.
pub mod real {
    use std::io::{Read, Write};

    use rustix::fs::{FileType, Mode, OFlags};

    use super::Terminal;

    /// `/dev/tty`, opened `O_RDWR | O_NOCTTY | O_CLOEXEC` (open(2)); it
    /// must be a character device (fstat(2)). Read in canonical mode, as
    /// `pezate-setup-root` restored it (termios(3)). The second field is
    /// the settings saved when `ISIG` was turned off.
    pub struct Tty(std::fs::File, Option<rustix::termios::Termios>);

    /// The longest answer kept; longer lines are read to their end and
    /// cut to this length, so they are never an empty answer (which is
    /// yes) and never a yes or a no.
    const LINE_MAX: usize = 64;

    /// One answer from `r`, without its `\n` and a `\r` before it; a line
    /// longer than [`LINE_MAX`] is cut and is neither yes nor no. The end
    /// of input gives `Ok(None)` even after some bytes: a line that has
    /// no `\n` (`\r` or `y` and then the end) was not finished, and is
    /// never taken as an answer.
    pub fn read_answer(r: &mut impl Read) -> Result<Option<String>, ()> {
        let mut line = Vec::new();
        let mut long = false;
        let mut b = [0u8; 1];
        loop {
            match r.read(&mut b) {
                Ok(0) => return Ok(None),
                Ok(_) if b[0] == b'\n' => break,
                Ok(_) if line.len() < LINE_MAX => line.push(b[0]),
                Ok(_) => long = true,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(()),
            }
        }
        if long {
            // More than LINE_MAX bytes: neither yes nor no.
            return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(Some(String::from_utf8_lossy(&line).into_owned()))
    }

    impl Tty {
        /// Open the controlling terminal.
        pub fn open() -> Result<Tty, ()> {
            let fd = rustix::fs::open(
                "/dev/tty",
                OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| ())?;
            let st = rustix::fs::fstat(&fd).map_err(|_| ())?;
            if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
                return Err(());
            }
            Ok(Tty(std::fs::File::from(fd), None))
        }
    }

    impl Terminal for Tty {
        fn write_str(&mut self, s: &str) -> Result<(), ()> {
            self.0.write_all(s.as_bytes()).map_err(|_| ())?;
            self.0.flush().map_err(|_| ())
        }

        fn read_line(&mut self) -> Result<Option<String>, ()> {
            read_answer(&mut self.0)
        }

        fn flush_input(&mut self) -> Result<(), ()> {
            rustix::termios::tcflush(&self.0, rustix::termios::QueueSelector::IFlush)
                .map_err(|_| ())
        }

        fn flush_output(&mut self) -> Result<(), ()> {
            self.0.flush().map_err(|_| ())?;
            rustix::termios::tcdrain(&self.0).map_err(|_| ())
        }

        fn wait(&mut self, d: std::time::Duration) {
            std::thread::sleep(d);
        }

        fn is_terminal(&mut self) -> bool {
            rustix::termios::isatty(&self.0)
        }

        fn columns(&mut self) -> Option<usize> {
            rustix::termios::tcgetwinsize(&self.0)
                .ok()
                .map(|w| usize::from(w.ws_col))
                .filter(|c| *c > 0)
        }

        fn rows(&mut self) -> Option<usize> {
            rustix::termios::tcgetwinsize(&self.0)
                .ok()
                .map(|w| usize::from(w.ws_row))
                .filter(|r| *r > 0)
        }

        fn set_signals(&mut self, on: bool) -> Result<(), ()> {
            use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};
            if on {
                let Some(saved) = self.1.take() else {
                    return Ok(());
                };
                return tcsetattr(&self.0, OptionalActions::Now, &saved).map_err(|_| ());
            }
            let saved = tcgetattr(&self.0).map_err(|_| ())?;
            let mut t = saved.clone();
            t.local_modes.remove(LocalModes::ISIG);
            tcsetattr(&self.0, OptionalActions::Now, &t).map_err(|_| ())?;
            if self.1.is_none() {
                self.1 = Some(saved);
            }
            Ok(())
        }
    }

    /// The frame `pezate-setup-launcher/1` that `pezate-setup-root` put
    /// on fd 3. The workspace forbids `unsafe`, so no descriptor can be
    /// made from the number 3: `/proc/self/fd/3` is looked at with
    /// stat(2) (`Ok(None)` when there is no fd 3), must be a pipe, and is
    /// then opened anew (proc(5): opening the link opens the pipe itself)
    /// with `O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, and must be
    /// the same pipe (`st_dev`, `st_ino`). It is read to its end, at most
    /// [`crate::approver::LAUNCHER_MAX`] + 1 bytes; the launcher wrote
    /// all of it and closed its end before the exec, so a read that
    /// would wait (`EAGAIN`: someone else holds the write end) refuses.
    /// Call it first, before the process opens or duplicates any
    /// descriptor: with fd 3 closed (`3<&-`) the next one made would
    /// take the number 3 and be read as the frame.
    pub fn read_fd3() -> Result<Option<Vec<u8>>, ()> {
        use rustix::io::Errno;
        const FD3: &str = "/proc/self/fd/3";
        let st = match rustix::fs::stat(FD3) {
            Ok(st) => st,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(()),
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::Fifo {
            return Err(());
        }
        let fd = rustix::fs::open(
            FD3,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| ())?;
        let again = rustix::fs::fstat(&fd).map_err(|_| ())?;
        if FileType::from_raw_mode(again.st_mode) != FileType::Fifo
            || again.st_dev != st.st_dev
            || again.st_ino != st.st_ino
        {
            return Err(());
        }
        let max = crate::approver::LAUNCHER_MAX + 1;
        let mut out = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match rustix::io::read(&fd, &mut chunk) {
                Ok(0) => return Ok(Some(out)),
                Ok(n) => {
                    out.extend_from_slice(&chunk[..n]);
                    if out.len() >= max {
                        return Ok(Some(out));
                    }
                }
                Err(Errno::INTR) => {}
                Err(_) => return Err(()),
            }
        }
    }

    /// Whether the absolute `path` is a program root may run, looked at
    /// without opening or running it: every directory above it (`/`,
    /// then each component: for `/usr/bin/snapper`, `/`, `/usr` and
    /// `/usr/bin`) opened with no link in any component
    /// ([`crate::fsio::open_dir_meta`]) and passing [`dir_mode_ok`] (of
    /// root, not writable by group or others), so that nobody but root
    /// can rename a directory on the way and put another program in its
    /// place; the file itself, by fstatat(2) with `AT_SYMLINK_NOFOLLOW`
    /// in its directory, must pass [`program_mode_ok`]. The launcher's
    /// check of ssh-keygen (`pezate_setup_root::real::program_ok`), with
    /// the directories above it as well. `false` for a relative path, a
    /// name that is not one plain component, or any failure.
    pub fn program_ok(path: &str) -> bool {
        program_ok_with(path, &dir_look, &|dir, name| {
            let d = crate::fsio::open_dir(dir, 0).ok()?;
            let st = rustix::fs::statat(&d, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).ok()?;
            Some((st.st_uid, st.st_mode))
        })
    }

    /// The owner and mode of the absolute directory `dir`, as
    /// [`program_ok`] looks at each directory above a program: opened
    /// from `/` with no link in any component, the last one included
    /// (path_resolution(7); [`crate::fsio::open_dir_meta`]), and a
    /// directory (`O_DIRECTORY`, then fstat(2)). `None` when any
    /// component is a symbolic link, is missing or is not a directory.
    pub fn dir_look(dir: &str) -> Option<crate::fsio::DirMeta> {
        crate::fsio::open_dir_meta(dir).ok().map(|(_, m)| m)
    }

    /// Run `program` as `run_fixed` does (no shell, the environment
    /// cleared but for a fixed `PATH`, no input), after looking at it
    /// again with [`program_ok`] (the file and every directory above it,
    /// up to `/`). Every program the setup runs as root goes through here, so
    /// that none is run without that look. `Err` without running it when
    /// the look fails; the caller then gives its step's own code.
    pub fn run_checked(program: &str, args: &[&str]) -> Result<(), ()> {
        if !program_ok(program) {
            return Err(());
        }
        run_fixed(program, args)
    }

    /// The owner and `st_mode` of a name in a directory, for
    /// [`program_ok_with`].
    pub type FileLook<'a> = dyn Fn(&str, &str) -> Option<(u32, u32)> + 'a;

    /// [`program_ok`] with the looks given: `dir` gives the owner and
    /// mode of a directory by its absolute path, `file` the owner and
    /// `st_mode` of a name in a directory. Each directory of
    /// [`dirs_above`] must pass [`dir_mode_ok`].
    pub fn program_ok_with(
        path: &str,
        dir: &dyn Fn(&str) -> Option<crate::fsio::DirMeta>,
        file: &FileLook<'_>,
    ) -> bool {
        let Some(dirs) = dirs_above(path) else {
            return false;
        };
        let Some((parent, name)) = path.rsplit_once('/') else {
            return false;
        };
        let parent = if parent.is_empty() { "/" } else { parent };
        dirs.iter().all(|d| dir(d).is_some_and(dir_mode_ok))
            && file(parent, name).is_some_and(|(uid, mode)| program_mode_ok(uid, mode))
    }

    /// The directories above the absolute `path`, from `/` down:
    /// `/usr/bin/snapper` gives `/`, `/usr`, `/usr/bin`. `None` for a
    /// relative path, an empty component, `.` or `..`, or a last
    /// component that is not a plain name.
    pub fn dirs_above(path: &str) -> Option<Vec<String>> {
        let rest = path.strip_prefix('/')?;
        let parts: Vec<&str> = rest.split('/').collect();
        if !parts.iter().all(|p| crate::fsio::is_name(p)) {
            return None;
        }
        let mut out = vec!["/".to_string()];
        let mut at = String::new();
        for p in &parts[..parts.len() - 1] {
            at.push('/');
            at.push_str(p);
            out.push(at.clone());
        }
        Some(out)
    }

    /// Whether a directory on the way to a program root runs is safe: of
    /// root, with no write bit for group or others (`0o022`; the sticky
    /// bit does not make up for it).
    pub fn dir_mode_ok(m: crate::fsio::DirMeta) -> bool {
        m.uid == 0 && m.mode & 0o022 == 0
    }

    /// Whether a file of owner `uid` and `st_mode` `mode` is a program
    /// root may run: a regular file owned by root, with no write bit for
    /// group or others (`0o022`), and executable (any of `0o111`).
    pub fn program_mode_ok(uid: u32, mode: u32) -> bool {
        FileType::from_raw_mode(mode) == FileType::RegularFile
            && uid == 0
            && mode & 0o022 == 0
            && mode & 0o111 != 0
    }

    /// Run `program` with `args`: no shell, the environment cleared but
    /// for a fixed `PATH`, no input, its output dropped. `Ok` when it
    /// exited 0. The workspace forbids `unsafe`, so the two inherited
    /// descriptors that are not close-on-exec cannot be closed by their
    /// number and are inherited too: fd 3 (the launcher's pipe, read to
    /// its end and with no writer left) and the one named by
    /// [`super::LOCK_FD_ENV`], which no longer holds the setup lock once
    /// [`super::lock::take`] moved it.
    fn run_fixed(program: &str, args: &[&str]) -> Result<(), ()> {
        use std::process::{Command, Stdio};
        let status = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| ())?;
        if status.success() {
            Ok(())
        } else {
            Err(())
        }
    }

    /// 32 bytes from `/dev/urandom` (random(4)), which must be a
    /// character device.
    pub fn random_bytes() -> Result<[u8; 32], ()> {
        use std::os::unix::fs::FileTypeExt;
        let mut f = std::fs::File::open("/dev/urandom").map_err(|_| ())?;
        if !f.metadata().map_err(|_| ())?.file_type().is_char_device() {
            return Err(());
        }
        let mut b = [0u8; 32];
        f.read_exact(&mut b).map_err(|_| ())?;
        Ok(b)
    }

    /// Send `line` to `/dev/log` as one datagram with the priority
    /// `authpriv.notice` (syslog(3): facility 10, level 5, so `<85>`) and
    /// the tag `pezate-config-apply`.
    pub fn send_log(line: &str) -> Result<(), ()> {
        let sock = std::os::unix::net::UnixDatagram::unbound().map_err(|_| ())?;
        let msg = format!("<85>pezate-config-apply: {line}");
        sock.send_to(msg.as_bytes(), "/dev/log").map_err(|_| ())?;
        Ok(())
    }
}
