// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-rollback`: the one-shot root helper that switches the system
//! back to the snapshot the executor took before applying a plan.
//!
//! It runs only as the systemd unit `pezate-rollback@<plan_id>.service`
//! (the unit text is `packaging/systemd/pezate-rollback@.service`). Both the
//! automatic path (a failed health check) and the manual path (a person,
//! with a signed request checked by the executor) start that same unit;
//! which one applies is decided elsewhere, and the checks here are the
//! same for both.
//!
//! # What it reads
//!
//! - `argv[1]`, the plan id (systemd's `%i`), and nothing else. It must
//!   pass [`pezate_plan_model::is_plan_id`]. `%i` is the instance name
//!   still escaped, so a backslash (an escape) is refused rather than
//!   unescaped. Extra arguments are refused.
//! - No environment variable.
//! - `/etc/passwd` and `/etc/group`, read directly (no NSS), for the uid
//!   and gid of `pezate-exec`.
//! - The executor's state file, `/var/lib/pezate-exec/state.json`, for the
//!   snapshot number recorded for this plan (see [`state`]). The number is
//!   never taken from anywhere else.
//! - `/etc/pezate/pezate.toml`, loaded exactly as the executor loads it,
//!   for the snapper config name (`[snapshot] config`, default `root`).
//! - snapper over D-Bus, read calls only (`GetConfig`, `GetSnapshot`,
//!   `ListSnapshots`, `GetDefaultSnapshot`); after a failed switch, one
//!   more `ListSnapshots` (see "What a failed switch may leave" below).
//! - The `flags` line of `/usr/bin/snapper --version`, for whether this
//!   build has the `rollback` command. Nothing else of snapper's output is
//!   read.
//! - The one line of `btrfs subvolume get-default /`, for the btrfs ID of
//!   the default subvolume, before and after the switch (see "The default
//!   subvolume" below).
//! - The boot configuration, for gate 2 (the boot pin): mountinfo, `os-release`,
//!   the efivars, the ESP's `grub.cfg`, the `grub.cfg` and `grubenv` it
//!   points at, `/etc/fstab` and `/etc/default/grub(.d)`; the full list is
//!   in [`boot`].
//!
//! It never reads the procedure's steps or any AI output.
//!
//! # Checks before the switch
//!
//! 1. The state records the plan as applied (`done`), stopped after a
//!    change (`needs_attention`) or rolling back (`rolling_back`), with a
//!    snapshot number; `rolled_back` and `awaiting_reboot` answer
//!    `already_rolled_back` without doing anything; `running` is refused.
//!    The state's versions are the ones the executor accepts; one written
//!    by a newer executor is `state_newer_version`.
//! 2. The snapper config is btrfs with subvolume `/` (`snapper rollback`
//!    refuses anything else).
//! 3. The snapshot is a single snapshot with the description
//!    `pezate:<plan_id>` and userdata `pezate_plan_id=<plan_id>`, created
//!    by the executor's uid ([`pezate_rollback_host::snapper::check_ours`]).
//! 4. Its snapper date is no earlier than the plan's time in the state:
//!    the executor's `approved_at` (written once, from the executor's own
//!    clock, when the plan becomes approved), or the procedure's
//!    `created_at` for a state saved before the executor wrote it.
//! 5. It is at most [`MAX_AGE_SECS`] (7 days) old, by snapper's date.
//! 6. No other snapshot created by the executor's uid is newer than it,
//!    by number or by date (`not_latest`). Only the creator uid counts,
//!    whatever the description and userdata say: both can be rewritten
//!    with `SetSnapshot`, the uid cannot.
//! 7. The current default subvolume can be read (its btrfs ID and path,
//!    and whether snapper knows it as a snapshot), else `default_unknown`
//!    (`btrfs_not_found` when there is no `btrfs` program). Then gate 2
//!    ([`boot`]): the next boot must start the default subvolume, else
//!    `rollback_ineffective_subvol_pinned`, `rollback_boot_config_unknown`
//!    or `root_not_default`, before anything is switched. It comes before
//!    the comparison below so that a pinned host is not reported as
//!    `default_changed`. Then gate 3 ([`boot_compare`]): the snapshot's
//!    `/boot` must be the `/boot` in use, else
//!    `boot_changed_since_snapshot` or `boot_compare_failed`; the two
//!    summaries go to the result file once both trees were read. Its ID and path
//!    are the ones the executor recorded at step 0, else `default_changed`
//!    (detail `id` or `path`). A state without them (written before the
//!    executor recorded them) is accepted only when the default is a
//!    snapper snapshot, as before, else `default_not_recorded`.
//! 8. This snapper build has the `rollback` command, else
//!    `rollback_unavailable` (see below).
//!
//! Checks 4 to 6 are against a compromised executor: the state file is
//! the executor's, so it can write any number and time there, and it may
//! change the description and userdata of its own snapshots (`SetSnapshot`).
//! The time in the state (check 4) is therefore not enough on its own;
//! checks 5 and 6 rest only on what snapper recorded (the date and the
//! creator uid, which the executor cannot change), and limit a rollback
//! to the executor's newest snapshot, taken within the last week.
//!
//! # The switch
//!
//! Exactly `/usr/bin/snapper --ambit classic -c <config> rollback <N>`,
//! run directly (no shell), with an empty environment except
//! `PATH=/usr/sbin:/usr/bin` and `LANG=C`, stdin from `/dev/null`, and the
//! working directory `/`. Only the exit status is used; the output is
//! hashed and dropped.
//!
//! `--ambit` and `-c` are global options and must come before the command:
//! snapper(8) says global options must be given before the command name
//! and a command's own options after it, and lists for `rollback` only
//! `-p`, `-d`, `-c` (there: the cleanup algorithm) and `-u`; so
//! `rollback --ambit classic` would be refused as an unknown option (the
//! refusal itself is assumed). The ambit is pinned to `classic` so that
//! snapper does not detect it itself (snapper(8): `--ambit` overrides the
//! detection and accepts `auto`, `classic` and `transactional`).
//!
//! The helper never sets the default subvolume itself, and asks nothing
//! of the mount of `/` that a read-only `/` would change: the unit may
//! mount `/` read-only (`ProtectSystem=strict`) with only `/.snapshots`
//! and the two directories it writes (the result directory and the
//! tombstones) writable. `btrfs subvolume get-default /` only reads the
//! default of the file system of `/` (btrfs-subvolume(8)); the setting
//! of the default is snapper's, in `snapper rollback`; and gate 3
//! checks the snapshot's mount and whether it can be written on the
//! mount of `/.snapshots`, not of `/` ([`boot_compare`]).
//!
//! snapper(8) says rollback support is a compile-time option, and that
//! the exit status is 1 on any error, so a build without it cannot be told
//! from the exit status. It is found beforehand instead: `snapper
//! --version` prints the version (snapper(8)); that it also prints a line
//! `flags <list>` with `rollback` or `no-rollback` in the comma-separated
//! list, and that such a build answers the `rollback` command with
//! "Unknown command", is assumed; to be confirmed by observing snapper on
//! a test VM, and guarded by tests. No `flags` line, no such word, or a
//! failed `--version` is `rollback_unavailable` too.
//!
//! What `snapper rollback <N>` does. Documented in snapper(8): it is
//! supported only with btrfs and a properly configured system; it creates
//! a read-only snapshot of the current system, then a read-write snapshot
//! of N, and sets the system to boot from that second snapshot (the btrfs
//! default subvolume); it sets a description, a cleanup algorithm and
//! some userdata unless given; it runs the `rollback-post` plugins; in
//! ambits other than classic it "does what is required to do a
//! rollback". Assumed, to be confirmed by observing snapper on a test VM
//! and guarded by tests: that it requires the config's subvolume to be
//! `/`; that it detects the ambit from whether the current default
//! subvolume is read-only (classic: a normal read-write root;
//! transactional: a read-only root); the exact values it sets in the
//! classic ambit (a read-only backup described `rollback backup`, with
//! cleanup `number` and userdata `important=yes`, and a read-write
//! snapshot described `writable copy of #N`); that it sets the
//! default subvolume in the client process, which is why root is needed;
//! and that in the transactional ambit it sets the default subvolume to
//! N itself. Either way nothing changes until the next boot, and the
//! helper never reboots. The classic-ambit values above are not taken
//! from snapper's source; they are what `snapper list` showed after
//! `snapper rollback` on Ubuntu 24.04 with snapper 0.10.6 in our test VM.
//!
//! # The default subvolume
//!
//! Before a first rollback the default subvolume is expected to be the
//! top level (ID 5), which is not a snapper snapshot: snapper's
//! `GetDefaultSnapshot` answers "not valid" for it. That holds both where
//! `/` is the top level itself and where the installer made a `@`
//! subvolume and mounts it with `subvol=@` (the default then stays 5;
//! inferred from the installers' bug reports and the h09 VM, to be
//! confirmed on the installer images). Gate 2 accepts only the first
//! shape ([`boot`]). Only after a rollback is the default a snapshot.
//! `snapper rollback` works from either. So the default before the switch
//! is a [`DefaultBefore`]: a snapshot (its number and btrfs ID) or a plain
//! subvolume (its btrfs ID only).
//!
//! The number comes from snapper over D-Bus (`GetDefaultSnapshot`), as
//! before. The ID comes from `btrfs subvolume get-default /`: snapper's
//! D-Bus interface has no subvolume IDs, and the btrfs ioctl that reads
//! the default (`BTRFS_IOC_TREE_SEARCH` on the root tree) needs `unsafe`,
//! which this workspace forbids. The program is the first of
//! [`BTRFS`] that exists (a fixed list, no `PATH` search; neither is
//! `btrfs_not_found`), run like snapper (no shell, the same environment,
//! exactly [`BTRFS_ARGS`]), within [`BTRFS_LIMITS`]: at most 4096 bytes of
//! stdout and 10 seconds, after which it is killed (`default_unknown`,
//! detail `btrfs_output_too_large` or `btrfs_timeout`). These two programs,
//! with these arguments, are the only ones the helper starts. Its one
//! output line is
//! parsed strictly ([`parse_get_default`]): `ID <id> gen <g> top level <t>
//! path <path>`, or `ID 5 (FS_TREE)` for the top-level subvolume. Any
//! other output, a failed run, or an ID that is not a subvolume ID is
//! `default_unknown`. When snapper names a snapshot, the path must end in
//! `<number>/snapshot` under a `snapshots` directory (`default_unknown`,
//! detail `inconsistent`, otherwise).
//!
//! The recorded ID and path (check 7, `default_subvol_id` and
//! `default_subvol_path` in the state; the path without its leading `/`
//! compared with the one btrfs prints, `/` matching the top level) tie the
//! default to the plan: the executor wrote them to its state when it took
//! the snapshot, and a default that
//! changed since (another rollback, or someone set it) means the snapshot
//! no longer describes the switch the plan expects.
//!
//! # The new default
//!
//! In the classic ambit `snapper rollback N` does not make N the default:
//! it makes a new read-write copy M of N and sets M as the default
//! subvolume. After an exit status 0 the helper reads the default again,
//! the same two ways, and requires all of:
//!
//! - its btrfs ID differs from the ID before the switch;
//! - snapper knows it as a snapshot M (on the same D-Bus connection);
//! - M is newer than every snapshot listed before the switch (the copy is
//!   the last snapshot `snapper rollback` makes);
//! - the btrfs path ends in `M/snapshot` under a `snapshots` directory.
//!
//! Then the code is `rolled_back` and M is recorded as `new_default` in
//! the result file, with its btrfs ID as `new_default_id`. After the
//! reboot the executor requires the `subvolid=` of `/` in its own
//! mountinfo to be that ID (a subvolume ID is never used again on the same
//! filesystem), and compares snapper's default and active snapshots with M
//! when snapper names them (with `/` the top level, the restored root has
//! an empty `.snapshots`, so snapper names none).
//! Otherwise the code is `switch_unverified` (detail `unreadable`,
//! `unchanged`, `not_a_snapshot`, `not_new` or `inconsistent`): the switch
//! may have happened, so it is never run again, it is never reported as
//! `rolled_back`, and a person looks; the journal line says so
//! ([`UNVERIFIED_ACTION`]). The executor makes the plan `needs_attention`.
//!
//! The number is not read from `snapper rollback`'s output ("Creating
//! read-write snapshot of snapshot N. (Snapshot M.)" is what snapper
//! 0.10.6 printed on Ubuntu 24.04 in our test VM): that text is meant
//! for people, may change
//! between versions or with the locale, and the output is only hashed and
//! dropped (it may carry text from the system, such as plugin messages).
//!
//! The default before the switch goes to the journal line only
//! (`default_before=snapshot:<n>` or `default_before=subvolume`,
//! `default_before_id=<id>`); the new default's ID goes to both the
//! journal line (`new_default_id=<id>`) and the result file.
//!
//! # The tombstone
//!
//! After every check has passed and just before the result file says
//! `rollback_started`, the helper leaves the tombstone
//! `/var/lib/pezate-runner/rolled_back/<plan_id>` (see [`tombstone`]), so
//! that it is in place before anything can switch. The directory is never
//! made here, and is used only when it is a real directory owned by root,
//! not writable by group or others, and off the subvolume of `/`. When
//! the tombstone cannot be written, the rollback goes on: the result file
//! and the journal line carry `tombstone_unwritten=<reason>`.
//!
//! # What a failed switch may leave
//!
//! snapper(8) says `snapper rollback` first creates a read-only snapshot
//! of the current system, then a read-write snapshot of N, then sets the
//! default subvolume. When it exits with an error (`snapper_failed`), or
//! exits 0 and the switch cannot be verified (`switch_unverified`), one or
//! both may be there, possibly as the new default, and nothing else
//! reports them; whether snapper's cleanup algorithms ever remove them is
//! not stated (snapper-configs(5)), so it is not counted on. The helper
//! never deletes or changes a snapshot. Once the outcome is written, it
//! lists the snapshots again, with one `ListSnapshots` call on the same
//! D-Bus connection, not retried, within
//! [`pezate_rollback_host::snapper::RELIST_TIMEOUT`] (10 seconds), and
//! writes the result again with the numbers newer than every snapshot it
//! listed before the switch (numbers only, ascending, at most
//! [`MAX_LEFT_BEHIND`]: `left_behind`), or why not (`left_behind_unread`:
//! `list_failed`, `timeout`, or `too_many` with the lowest 8). The
//! baseline is the helper's own list before the switch, so snapshots
//! taken before it (a package manager's pre and post pair) are never in
//! it; one taken by anyone else after it (a person, snapper's timeline)
//! may be. The code, the detail, the exit status and the rule "never
//! switch again" are the same whatever the second list gives: when it
//! fails, times out, or the second write fails, the result written first
//! stays. The journal line adds `left_behind=<count>` and
//! `left_behind_unread=<reason>`, never the numbers.
//!
//! # Idempotence and the result
//!
//! The outcome goes to one result file per plan (see [`result`]); the
//! executor owns its state and audit log and records the outcome there.
//! A run after a success answers `already_rolled_back` and does not
//! switch again.

pub mod boot;
pub mod boot_compare;
pub mod codes;
pub mod result;
pub mod state;
pub mod tombstone;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use pezate_rollback_host::snapper::{
    self, Cleanup, ConfigInfo, RawSnapshot, Snapper, SnapperSettings, SnapshotError,
    SnapshotNumber, RELIST_TIMEOUT,
};

use crate::boot::BootGate;
use crate::result::{ResultDir, ResultRecord, RESULT_VERSION, STARTED};
use crate::state::Found;
use pezate_rollback_core::boot::{BOOT_CHANGED_SINCE_SNAPSHOT, BOOT_COMPARE_FAILED};
pub use pezate_rollback_core::result::MAX_LEFT_BEHIND;
use pezate_rollback_core::result::{
    check_left_behind, LEFT_BEHIND, LEFT_BEHIND_AFTER, LEFT_BEHIND_UNREAD, LIST_FAILED,
    LIST_TIMEOUT, TOO_MANY,
};

/// The program run for the switch.
pub const SNAPPER: &str = "/usr/bin/snapper";
/// `PATH` given to it.
pub const CHILD_PATH: &str = "/usr/sbin:/usr/bin";
/// The executor's user and group.
pub const EXEC_USER: &str = "pezate-exec";
/// Oldest snapshot, by snapper's date, the helper switches to: 7 days, the
/// snapshot retention by default (`[snapshot] retain_days`,
/// default 7). Fixed here, not read from the configuration, so that it
/// does not move with a setting.
pub const MAX_AGE_SECS: i64 = 7 * 86_400;
/// Most bytes of `snapper --version` stdout read.
const MAX_VERSION_OUTPUT: usize = 64 * 1024;
/// Where `btrfs` is looked for, in this order (Debian and Ubuntu install
/// `/usr/bin/btrfs`; Fedora before the merge of `/usr/sbin`,
/// `/usr/sbin/btrfs`; to be confirmed on each distribution's VM).
pub const BTRFS: &[&str] = &["/usr/bin/btrfs", "/usr/sbin/btrfs"];
/// Bounds on `btrfs subvolume get-default /`: its one line is well under
/// 4 KiB, and it answers at once.
pub const BTRFS_LIMITS: Limits = Limits {
    max_stdout: 4096,
    timeout: std::time::Duration::from_secs(10),
};
/// The exact arguments of the one btrfs command the helper runs.
pub const BTRFS_ARGS: &[&str] = &["subvolume", "get-default", "/"];
/// What a person is told to do when the switch could not be verified.
pub const UNVERIFIED_ACTION: &str =
    "check with btrfs subvolume get-default / and snapper list before rebooting";
/// The top-level subvolume's ID (`BTRFS_FS_TREE_OBJECTID`).
pub const FS_TREE_ID: u64 = 5;
/// The first ID of a created subvolume (`BTRFS_FIRST_FREE_OBJECTID`).
const FIRST_SUBVOL_ID: u64 = 256;
/// The last ID of a created subvolume (`BTRFS_LAST_FREE_OBJECTID`, -256).
const LAST_SUBVOL_ID: u64 = u64::MAX - 255;

/// A failure: a stable code and, for the journal only, the code of the
/// layer below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fail {
    /// Stable code, one of [`codes::CODES`].
    pub code: &'static str,
    /// The underlying code, if any.
    pub detail: Option<&'static str>,
}

impl Fail {
    /// A failure without detail.
    pub fn new(code: &'static str) -> Fail {
        Fail { code, detail: None }
    }

    /// A failure with the underlying code.
    pub fn with(code: &'static str, detail: &'static str) -> Fail {
        Fail {
            code,
            detail: Some(detail),
        }
    }
}

/// Where everything is. Production values are [`Options::production`];
/// tests point every path at a temporary directory.
#[derive(Debug, Clone)]
pub struct Options {
    /// `/etc/passwd`.
    pub passwd: PathBuf,
    /// `/etc/group`.
    pub group: PathBuf,
    /// `/etc/pezate`.
    pub config_dir: String,
    /// `pezate.toml`.
    pub config_name: String,
    /// Owner of the configuration (root).
    pub config_owner: u32,
    /// Group of the configuration (root): `pezate.toml` is `root:root
    /// 0644` and never holds a secret.
    pub config_group: u32,
    /// The executor's state directory, `/var/lib/pezate-exec`.
    pub state_dir: PathBuf,
    /// The result directory, `/var/lib/pezate-exec/rollback`.
    pub result_dir: PathBuf,
    /// Owner of the result directory and files (root), and of the
    /// tombstone and its two directories.
    pub result_owner: u32,
    /// The runner's directory, `/var/lib/pezate-runner`, whose
    /// `rolled_back` holds the tombstones ([`tombstone`]).
    pub runner_dir: PathBuf,
    /// The mount table read for the tombstone, `/proc/self/mountinfo`.
    pub mountinfo: PathBuf,
    /// `/`, whose device the tombstone's directories are compared with.
    pub root: PathBuf,
}

impl Options {
    /// The fixed production paths.
    pub fn production() -> Options {
        Options {
            passwd: PathBuf::from("/etc/passwd"),
            group: PathBuf::from("/etc/group"),
            config_dir: pezate_rollback_host::config_file::CONFIG_DIR
                .trim_end_matches('/')
                .to_string(),
            config_name: "pezate.toml".to_string(),
            config_owner: 0,
            config_group: 0,
            state_dir: PathBuf::from("/var/lib/pezate-exec"),
            result_dir: PathBuf::from("/var/lib/pezate-exec/rollback"),
            result_owner: 0,
            runner_dir: PathBuf::from(tombstone::RUNNER_DIR),
            mountinfo: PathBuf::from(pezate_rollback_host::mountinfo::MOUNTINFO),
            root: PathBuf::from("/"),
        }
    }
}

/// The snapper reads the helper needs.
pub trait Snapshots {
    /// The configured config (`GetConfig`).
    fn config(&mut self) -> Result<ConfigInfo, SnapshotError>;
    /// One snapshot (`GetSnapshot`).
    fn get(&mut self, number: SnapshotNumber) -> Result<RawSnapshot, SnapshotError>;
    /// All snapshots (`ListSnapshots`).
    fn list(&mut self) -> Result<Vec<RawSnapshot>, SnapshotError>;
    /// The default subvolume's snapshot number, if known
    /// (`GetDefaultSnapshot`).
    fn default_snapshot(&mut self) -> Result<Option<u32>, SnapshotError>;
    /// The numbers of all snapshots, from one `ListSnapshots` call on the
    /// connection in use with `timeout`, never retried
    /// ([`Snapper::list_once`]); `no_reply` when not answered in time.
    fn list_numbers_once(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<Vec<u32>, SnapshotError>;
}

impl Snapshots for Snapper {
    fn config(&mut self) -> Result<ConfigInfo, SnapshotError> {
        self.get_config()
    }
    fn get(&mut self, number: SnapshotNumber) -> Result<RawSnapshot, SnapshotError> {
        self.get_snapshot(number)
    }
    fn list(&mut self) -> Result<Vec<RawSnapshot>, SnapshotError> {
        self.list_raw()
    }
    fn default_snapshot(&mut self) -> Result<Option<u32>, SnapshotError> {
        self.get_default()
    }
    fn list_numbers_once(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<Vec<u32>, SnapshotError> {
        self.list_once(timeout)
    }
}

/// Connect to snapper with these settings.
pub type Connect<'a> = dyn FnMut(SnapperSettings) -> Result<Box<dyn Snapshots>, SnapshotError> + 'a;

/// The real connection: snapper over the system bus.
pub fn connect_snapper(s: SnapperSettings) -> Result<Box<dyn Snapshots>, SnapshotError> {
    Ok(Box::new(Snapper::connect(s)?))
}

/// Whether `id` can be the ID of a btrfs default subvolume: the top level
/// (5) or a created subvolume.
pub fn is_subvol_id(id: u64) -> bool {
    id == FS_TREE_ID || (FIRST_SUBVOL_ID..=LAST_SUBVOL_ID).contains(&id)
}

/// The default subvolume as `btrfs subvolume get-default` prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultSubvol {
    /// Its btrfs ID.
    pub id: u64,
    /// Its path from the top level; `None` for the top level itself.
    pub path: Option<String>,
}

fn decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parse the output of `btrfs subvolume get-default <path>`: exactly one
/// line, `ID <id> gen <gen> top level <id> path <path>`, or `ID 5
/// (FS_TREE)`. `None` for anything else. btrfs-subvolume(8) says only that
/// the output is similar to `subvolume list`, whose line it gives as `ID
/// <id> gen <generation> top level <parent_id> path <path>`; the exact
/// get-default line, and the `ID 5 (FS_TREE)` form for the top level, are
/// assumed, to be confirmed by observing on a test VM, and guarded by
/// tests (anything else is refused).
pub fn parse_get_default(stdout: &[u8]) -> Option<DefaultSubvol> {
    let text = std::str::from_utf8(stdout).ok()?;
    let line = text.strip_suffix('\n').unwrap_or(text);
    if line.contains(['\n', '\r', '\0']) {
        return None;
    }
    let (id, rest) = line.strip_prefix("ID ")?.split_once(' ')?;
    let id = decimal(id)?;
    if rest == "(FS_TREE)" {
        return (id == FS_TREE_ID).then_some(DefaultSubvol { id, path: None });
    }
    let (generation, rest) = rest.strip_prefix("gen ")?.split_once(' ')?;
    decimal(generation)?;
    let (top, rest) = rest.strip_prefix("top level ")?.split_once(' ')?;
    if !is_subvol_id(decimal(top)?) {
        return None;
    }
    let path = rest.strip_prefix("path ")?;
    if path.is_empty() || id == FS_TREE_ID || !is_subvol_id(id) {
        return None;
    }
    Some(DefaultSubvol {
        id,
        path: Some(path.to_string()),
    })
}

/// The snapper snapshot number a subvolume path names, if it ends in
/// `<snapshots dir>/<number>/snapshot` (`@/.snapshots/45/snapshot` on
/// Ubuntu and openSUSE, `@snapshots/45/snapshot` where the snapshots have
/// a subvolume of their own).
pub fn path_snapshot(path: &str) -> Option<u32> {
    let mut parts = path.rsplit('/');
    if parts.next()? != "snapshot" {
        return None;
    }
    let number = parts.next()?;
    if !parts.next()?.ends_with("snapshots") {
        return None;
    }
    u32::try_from(decimal(number)?).ok()
}

/// The default subvolume before the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultBefore {
    /// A snapper snapshot of the config.
    Snapshot {
        /// Its snapper number.
        number: u32,
        /// Its btrfs ID.
        id: u64,
    },
    /// A subvolume snapper does not know as a snapshot (the top level, or
    /// an installer's `@`), known only by its btrfs ID.
    Subvolume {
        /// Its btrfs ID.
        id: u64,
    },
}

impl DefaultBefore {
    /// The btrfs ID.
    pub fn id(&self) -> u64 {
        match *self {
            DefaultBefore::Snapshot { id, .. } | DefaultBefore::Subvolume { id } => id,
        }
    }

    /// The snapper number, if a snapshot.
    pub fn snapshot(&self) -> Option<u32> {
        match *self {
            DefaultBefore::Snapshot { number, .. } => Some(number),
            DefaultBefore::Subvolume { .. } => None,
        }
    }
}

/// What running the switch gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    /// The exit status; `None` if killed by a signal.
    pub status: Option<i32>,
    /// [`pezate_plan_model::hash_bytes`] of stdout, a NUL byte and stderr.
    pub output_hash: String,
    /// The start of stdout. Read only for `snapper --version`.
    pub stdout: Vec<u8>,
}

/// Bounds on a child that only reports something (`btrfs subvolume
/// get-default`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most bytes of stdout accepted; more is an error
    /// (`ErrorKind::FileTooLarge`) and the child is killed.
    pub max_stdout: usize,
    /// Longest wait; then the child is killed and the run is an error
    /// (`ErrorKind::TimedOut`).
    pub timeout: std::time::Duration,
}

/// Runs a program.
pub trait Runner {
    /// Run `program` with `args` and exactly the environment `env`.
    fn run(
        &mut self,
        program: &str,
        args: &[String],
        env: &[(&str, &str)],
    ) -> std::io::Result<RunOutput>;

    /// The same, within `limits`. A program that does not exist is
    /// `ErrorKind::NotFound`.
    fn run_limited(
        &mut self,
        program: &str,
        args: &[String],
        env: &[(&str, &str)],
        limits: Limits,
    ) -> std::io::Result<RunOutput>;
}

/// The real runner: [`std::process::Command`], no shell.
#[derive(Debug, Default)]
pub struct CommandRunner;

impl Runner for CommandRunner {
    fn run(
        &mut self,
        program: &str,
        args: &[String],
        env: &[(&str, &str)],
    ) -> std::io::Result<RunOutput> {
        use std::process::{Command, Stdio};
        let out = Command::new(program)
            .args(args)
            .env_clear()
            .envs(env.iter().copied())
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        let mut both = out.stdout.clone();
        both.push(0);
        both.extend_from_slice(&out.stderr);
        let mut stdout = out.stdout;
        stdout.truncate(MAX_VERSION_OUTPUT);
        Ok(RunOutput {
            status: out.status.code(),
            output_hash: pezate_plan_model::hash_bytes(&both),
            stdout,
        })
    }

    fn run_limited(
        &mut self,
        program: &str,
        args: &[String],
        env: &[(&str, &str)],
        limits: Limits,
    ) -> std::io::Result<RunOutput> {
        use std::io::{ErrorKind, Read};
        use std::process::{Command, Stdio};
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .envs(env.iter().copied())
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let cap = limits.max_stdout;
        // Each pipe is read on its own thread, at most `cap + 1` bytes, so
        // a full pipe never blocks the child and nothing larger is kept;
        // then the pipe is closed, and a child that writes more gets
        // `EPIPE` (or the timeout kills it).
        let reader = |pipe: Option<Box<dyn Read + Send>>| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(p) = pipe {
                    let _ = p.take(cap as u64 + 1).read_to_end(&mut buf);
                }
                buf
            })
        };
        let out = reader(
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        );
        let err = reader(
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        );
        let deadline = std::time::Instant::now() + limits.timeout;
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break Some(st);
            }
            if std::time::Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let Some(status) = status else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out.join();
            let _ = err.join();
            return Err(ErrorKind::TimedOut.into());
        };
        let stdout = out.join().map_err(|_| std::io::Error::other("reader"))?;
        let stderr = err.join().map_err(|_| std::io::Error::other("reader"))?;
        if stdout.len() > cap {
            return Err(ErrorKind::FileTooLarge.into());
        }
        let mut both = stdout.clone();
        both.push(0);
        both.extend_from_slice(&stderr);
        Ok(RunOutput {
            status: status.code(),
            output_hash: pezate_plan_model::hash_bytes(&both),
            stdout,
        })
    }
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Stable code, one of [`codes::CODES`].
    pub code: &'static str,
    /// The underlying code, if any.
    pub detail: Option<&'static str>,
    /// The snapshot, once known.
    pub snapshot: Option<u32>,
    /// snapper's exit status, once it ran.
    pub exit_status: Option<i32>,
    /// Hash of snapper's output, once it ran.
    pub output_hash: Option<String>,
    /// The default snapshot after a verified switch.
    pub new_default: Option<u32>,
    /// The default subvolume before the switch, once read.
    pub default_before: Option<DefaultBefore>,
    /// The btrfs ID of the new default after a verified switch.
    pub new_default_id: Option<u64>,
    /// Keys of `pezate.toml` found in the file and dropped so that they
    /// do not stop the rollback
    /// ([`pezate_rollback_host::config_file::load_dropping_replaced`]). On the
    /// journal line, those another key replaced
    /// ([`pezate_config::REPLACED_KEYS`]) are shown as
    /// `dropped_replaced_key=<table.key>[,...]`, and every other one as
    /// `dropped_key=<field>:<reason>[,...]`, with the reason of
    /// [`pezate_config::dropped_reason`] (such as `not_supported`).
    pub dropped_keys: Vec<&'static str>,
    /// Why the tombstone could not be written before the switch, one of
    /// [`tombstone::TOMBSTONE_REASONS`]; on the journal line as
    /// `tombstone_unwritten=<reason>`. `None` when it was written, was
    /// already there, or the helper stopped before trying.
    pub tombstone_unwritten: Option<&'static str>,
    /// After a failed switch, how many snapshot numbers the second list
    /// found newer than the first (see "What a failed switch may leave");
    /// on the journal line as `left_behind=<count>`. `None` when not read.
    pub left_behind: Option<usize>,
    /// Why they were not read or not all kept, one of
    /// [`pezate_rollback_core::result::LEFT_BEHIND_REASONS`]; on the
    /// journal line as `left_behind_unread=<reason>`.
    pub left_behind_unread: Option<&'static str>,
}

impl Outcome {
    fn fail(f: Fail, snapshot: Option<u32>) -> Outcome {
        Outcome {
            code: f.code,
            detail: f.detail,
            snapshot,
            exit_status: None,
            output_hash: None,
            new_default: None,
            default_before: None,
            new_default_id: None,
            dropped_keys: Vec::new(),
            tombstone_unwritten: None,
            left_behind: None,
            left_behind_unread: None,
        }
    }

    /// The process exit status.
    pub fn exit_code(&self) -> u8 {
        codes::exit_code(self.code)
    }

    /// The journal line: codes, the number, the status and the hash only.
    /// The plan id is not repeated (it is in the unit's name).
    pub fn journal_line(&self) -> String {
        let prio = if codes::is_success(self.code) { 6 } else { 3 };
        let mut s = format!("<{prio}>pezate-rollback code={}", self.code);
        if let Some(d) = self.detail {
            s.push_str(&format!(" detail={d}"));
        }
        if let Some(n) = self.snapshot {
            s.push_str(&format!(" snapshot={n}"));
        }
        if let Some(e) = self.exit_status {
            s.push_str(&format!(" exit_status={e}"));
        }
        if let Some(h) = &self.output_hash {
            s.push_str(&format!(" output_hash={h}"));
        }
        if let Some(d) = self.new_default {
            s.push_str(&format!(" new_default={d}"));
        }
        match self.default_before {
            Some(DefaultBefore::Snapshot { number, id }) => {
                s.push_str(&format!(
                    " default_before=snapshot:{number} default_before_id={id}"
                ));
            }
            Some(DefaultBefore::Subvolume { id }) => {
                s.push_str(&format!(" default_before=subvolume default_before_id={id}"));
            }
            None => {}
        }
        if let Some(id) = self.new_default_id {
            s.push_str(&format!(" new_default_id={id}"));
        }
        let (replaced, other): (Vec<&str>, Vec<&str>) = self
            .dropped_keys
            .iter()
            .partition(|f| pezate_config::dropped_reason(f) == pezate_config::REPLACED_KEY);
        if !replaced.is_empty() {
            s.push_str(&format!(" dropped_replaced_key={}", replaced.join(",")));
        }
        if !other.is_empty() {
            let shown: Vec<String> = other
                .iter()
                .map(|f| format!("{f}:{}", pezate_config::dropped_reason(f)))
                .collect();
            s.push_str(&format!(" dropped_key={}", shown.join(",")));
        }
        if let Some(r) = self.tombstone_unwritten {
            s.push_str(&format!(" {}={r}", tombstone::TOMBSTONE_UNWRITTEN));
        }
        if let Some(n) = self.left_behind {
            s.push_str(&format!(" {LEFT_BEHIND}={n}"));
        }
        if let Some(r) = self.left_behind_unread {
            s.push_str(&format!(" {LEFT_BEHIND_UNREAD}={r}"));
        }
        if self.code == "switch_unverified" {
            s.push_str(&format!(" action=\"{UNVERIFIED_ACTION}\""));
        }
        s
    }
}

/// The plan id from the arguments (`argv[0]` first).
pub fn parse_args(args: &[OsString]) -> Result<String, Fail> {
    let [_, id] = args else {
        return Err(Fail::new("bad_args"));
    };
    let id = id.to_str().ok_or(Fail::new("bad_plan_id"))?;
    if id.contains('\\') {
        return Err(Fail::new("escaped_plan_id"));
    }
    if !pezate_plan_model::is_plan_id(id) {
        return Err(Fail::new("bad_plan_id"));
    }
    Ok(id.to_string())
}

struct Accounts {
    exec_uid: u32,
    group_gid: u32,
}

fn accounts(o: &Options) -> Result<Accounts, Fail> {
    let read = |p: &Path| {
        pezate_rollback_host::accounts::read_accounts(p).map_err(|_| Fail::new("users_unreadable"))
    };
    let passwd = read(&o.passwd)?;
    let groups = read(&o.group)?;
    let (exec_uid, _) = pezate_rollback_core::accounts::user(&passwd, EXEC_USER)
        .ok_or(Fail::new("user_missing"))?;
    let group_gid = pezate_rollback_core::accounts::group(&groups, EXEC_USER)
        .ok_or(Fail::new("user_missing"))?;
    // root is never the executor.
    if exec_uid == 0 {
        return Err(Fail::new("user_missing"));
    }
    Ok(Accounts {
        exec_uid,
        group_gid,
    })
}

/// The snapper config name, from the configuration loaded as the executor
/// loads it (`pezated_exec`'s start-up: a missing file means the defaults).
///
/// One difference: a key that another key replaced
/// ([`pezate_config::REPLACED_KEYS`], such as
/// `snapshot.allow_without_snapshot`), an approval setting this version
/// does not support and a `[host]` table the helper cannot read do not
/// stop the rollback. The file is read once, with every check of `load`
/// ([`pezate_rollback_host::config_file::load_dropping_replaced`]); the key is
/// dropped and added to `dropped` for the journal line, and the rest of
/// the file is read exactly as the executor reads it, so every other
/// problem is still `config_invalid`.
fn config_name(o: &Options, dropped: &mut Vec<&'static str>) -> Result<String, Fail> {
    let cfg = match pezate_rollback_host::config_file::load_dropping_replaced(
        &o.config_dir,
        &o.config_name,
        o.config_owner,
        o.config_group,
    ) {
        Ok((c, found)) => {
            dropped.extend(found);
            c
        }
        Err(e) if e.code == "not_found" => {
            pezate_config::parse(b"").map_err(|e| Fail::with("config_invalid", e.code))?
        }
        Err(e) => return Err(Fail::with("config_invalid", e.code)),
    };
    let name = cfg.snapshot.config;
    snapper::check_config_name(&name).map_err(|e| Fail::with("config_invalid", e.code))?;
    Ok(name)
}

fn snapshot_code(e: SnapshotError) -> Fail {
    match e.code {
        "snapshot_number_mismatch" => Fail::new("snapshot_number_mismatch"),
        "not_single_snapshot" => Fail::new("not_single_snapshot"),
        "description_mismatch" => Fail::new("description_mismatch"),
        "userdata_mismatch" => Fail::new("userdata_mismatch"),
        "creator_mismatch" => Fail::new("creator_mismatch"),
        c => Fail::with("snapshot_invalid", c),
    }
}

/// A failure, with the snapshot number and the default before the switch
/// once they are known.
type PrepFail = (Fail, Option<u32>, Option<DefaultBefore>);

/// Everything up to and including the checks; returns the config name
/// and the snapshot (with the snapper connection and the default before
/// the switch), or `None` when the state says it is already done.
#[allow(clippy::too_many_arguments)]
fn prepare(
    plan_id: &str,
    o: &Options,
    acc: &Accounts,
    connect: &mut Connect<'_>,
    runner: &mut dyn Runner,
    boot: &mut dyn BootGate,
    now: u64,
    dropped: &mut Vec<&'static str>,
    compared: &mut Option<boot_compare::Compared>,
) -> Result<Option<Prepared>, PrepFail> {
    let bytes = state::read(&o.state_dir, acc.exec_uid).map_err(|f| (f, None, None))?;
    let (number, not_before, recorded, approval_id) =
        match state::find(&bytes, plan_id).map_err(|f| (f, None, None))? {
            Found::AlreadyRolledBack => return Ok(None),
            Found::Ready {
                snapshot,
                not_before,
                default_subvol,
                approval_id,
            } => (snapshot, not_before, default_subvol, approval_id),
        };
    let n = Some(number.get());
    let at = |f: Fail| (f, n, None);
    let config = config_name(o, dropped).map_err(at)?;
    let settings = SnapperSettings {
        config: config.clone(),
        mount: PathBuf::from("/"),
        // Not used: the helper takes no snapshot itself.
        min_free_bytes: 1,
        cleanup: Cleanup::None,
        expected_uid: acc.exec_uid,
    };
    let mut s = connect(settings).map_err(|e| at(Fail::with("snapper_unavailable", e.code)))?;
    let info = s
        .config()
        .map_err(|e| at(Fail::with("snapper_config_unreadable", e.code)))?;
    snapper::check_config_fits(&info, Path::new("/")).map_err(|e| {
        let code = if e.code == "not_btrfs" {
            "snapper_not_btrfs"
        } else {
            "snapper_not_root_subvolume"
        };
        at(Fail::new(code))
    })?;
    let raw = s
        .get(number)
        .map_err(|e| at(Fail::with("snapshot_unreadable", e.code)))?;
    snapper::check_ours(&raw, plan_id, number, acc.exec_uid).map_err(|e| at(snapshot_code(e)))?;
    let date = raw.3;
    if date < not_before {
        return Err(at(Fail::with("snapshot_too_old", "before_plan")));
    }
    let now = i64::try_from(now).map_err(|_| at(Fail::new("clock_invalid")))?;
    if now.saturating_sub(date) > MAX_AGE_SECS {
        return Err(at(Fail::with("snapshot_too_old", "max_age")));
    }
    let all = s
        .list()
        .map_err(|e| at(Fail::with("snapshots_unreadable", e.code)))?;
    if all.iter().any(|x| {
        is_executors(x, acc.exec_uid) && x.0 != number.get() && (x.0 > number.get() || x.3 > date)
    }) {
        return Err(at(Fail::new("not_latest")));
    }
    let newest_before = all.iter().map(|x| x.0).fold(number.get(), u32::max);
    let (before, path) = default_before(s.as_mut(), runner).map_err(at)?;
    // Gate 2 (the boot pin): the next boot must start the default subvolume.
    boot.check(before.id()).map_err(|f| (f, n, Some(before)))?;
    // Gate 3: on the one shape gate 2 accepts, `/boot` is outside the
    // snapshot, so the snapshot's `/boot` must be the one in use.
    let cmp = boot
        .compare(number.get())
        .map_err(|d| (Fail::with(BOOT_COMPARE_FAILED, d), n, Some(before)))?;
    let first = cmp.changed.first().copied();
    *compared = Some(cmp);
    if let Some(k) = first {
        return Err((Fail::with(BOOT_CHANGED_SINCE_SNAPSHOT, k), n, Some(before)));
    }
    match (recorded, before) {
        (Some(r), b) => {
            if r.id != b.id() {
                return Err((Fail::with("default_changed", "id"), n, Some(b)));
            }
            if r.path.as_str() != path.as_deref().unwrap_or("") {
                return Err((Fail::with("default_changed", "path"), n, Some(b)));
            }
        }
        (None, DefaultBefore::Snapshot { .. }) => {}
        (None, b @ DefaultBefore::Subvolume { .. }) => {
            return Err((Fail::new("default_not_recorded"), n, Some(b)));
        }
    }
    check_rollback_available(runner).map_err(|f| (f, n, Some(before)))?;
    Ok(Some(Prepared {
        config,
        number,
        snapper: s,
        default_before: before,
        newest_before,
        approval_id,
    }))
}

/// What the checks before the switch give.
struct Prepared {
    config: String,
    number: SnapshotNumber,
    /// The connection, used again after the switch.
    snapper: Box<dyn Snapshots>,
    /// The default subvolume before the switch.
    default_before: DefaultBefore,
    /// The highest snapshot number listed before the switch.
    newest_before: u32,
    /// The plan's approval id from the state, for the tombstone.
    approval_id: Option<String>,
}

/// The default as snapper (its snapshot number, if it is one) and btrfs
/// (its ID and path) see it; the detail of `default_unknown` otherwise.
fn read_default(
    s: &mut dyn Snapshots,
    runner: &mut dyn Runner,
) -> Result<(Option<u32>, DefaultSubvol), &'static str> {
    let number = s.default_snapshot().map_err(|e| e.code)?;
    let sub = btrfs_get_default(runner)?;
    Ok((number, sub))
}

/// The default subvolume before the switch, and its path from the top
/// level (`None` for the top level).
fn default_before(
    s: &mut dyn Snapshots,
    runner: &mut dyn Runner,
) -> Result<(DefaultBefore, Option<String>), Fail> {
    let unknown = |d| {
        if d == BTRFS_NOT_FOUND {
            Fail::new(BTRFS_NOT_FOUND)
        } else {
            Fail::with("default_unknown", d)
        }
    };
    let (number, sub) = read_default(s, runner).map_err(unknown)?;
    let before = match number {
        None => DefaultBefore::Subvolume { id: sub.id },
        Some(number) => {
            if sub.path.as_deref().and_then(path_snapshot) != Some(number) {
                return Err(unknown("inconsistent"));
            }
            DefaultBefore::Snapshot { number, id: sub.id }
        }
    };
    Ok((before, sub.path))
}

/// After a switch that exited 0: the new default's snapshot number and
/// btrfs ID, if it is a new snapshot with a new ID (see "The new
/// default"); else the detail of `switch_unverified`.
fn verify_switch(p: &mut Prepared, runner: &mut dyn Runner) -> Result<(u32, u64), &'static str> {
    let (number, sub) = read_default(p.snapper.as_mut(), runner).map_err(|_| "unreadable")?;
    if sub.id == p.default_before.id() {
        return Err("unchanged");
    }
    let Some(m) = number else {
        return Err("not_a_snapshot");
    };
    if m <= p.newest_before {
        return Err("not_new");
    }
    if sub.path.as_deref().and_then(path_snapshot) != Some(m) {
        return Err("inconsistent");
    }
    Ok((m, sub.id))
}

/// Run `btrfs subvolume get-default /` (the first of [`BTRFS`] that
/// exists, within [`BTRFS_LIMITS`]) and parse its line; else a detail:
/// `btrfs_not_found` when neither exists, otherwise the detail of
/// `default_unknown`.
fn btrfs_get_default(runner: &mut dyn Runner) -> Result<DefaultSubvol, &'static str> {
    use std::io::ErrorKind;
    let env = [("PATH", CHILD_PATH), ("LANG", "C")];
    let args: Vec<String> = BTRFS_ARGS.iter().map(|a| a.to_string()).collect();
    for program in BTRFS {
        let out = match runner.run_limited(program, &args, &env, BTRFS_LIMITS) {
            Ok(out) => out,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) if e.kind() == ErrorKind::TimedOut => return Err("btrfs_timeout"),
            Err(e) if e.kind() == ErrorKind::FileTooLarge => return Err("btrfs_output_too_large"),
            Err(_) => return Err("btrfs_not_started"),
        };
        if out.status != Some(0) {
            return Err("btrfs_failed");
        }
        return parse_get_default(&out.stdout).ok_or("btrfs_output");
    }
    Err(BTRFS_NOT_FOUND)
}

/// Neither of [`BTRFS`] exists.
const BTRFS_NOT_FOUND: &str = "btrfs_not_found";

/// A snapshot created by the executor's uid, as snapper recorded it. The
/// description and userdata are not looked at: the executor can rewrite
/// both (`SetSnapshot`) to take a newer snapshot out of the count. The
/// target itself is still checked with `check_ours`, description included.
fn is_executors(raw: &RawSnapshot, exec_uid: u32) -> bool {
    raw.4 == exec_uid
}

/// Whether the `flags` line of `snapper --version` output lists
/// `rollback`: `Some(true)`, `Some(false)` for `no-rollback`, `None` when
/// there is no such line or word.
pub fn rollback_flag(stdout: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(stdout).ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix("flags "))?;
    let words: Vec<&str> = line.split(',').map(str::trim).collect();
    if words.contains(&"no-rollback") {
        Some(false)
    } else if words.contains(&"rollback") {
        Some(true)
    } else {
        None
    }
}

fn check_rollback_available(runner: &mut dyn Runner) -> Result<(), Fail> {
    let env = [("PATH", CHILD_PATH), ("LANG", "C")];
    let out = runner
        .run(SNAPPER, &["--version".to_string()], &env)
        .map_err(|_| Fail::with("rollback_unavailable", "version_not_started"))?;
    if out.status != Some(0) {
        return Err(Fail::with("rollback_unavailable", "version_failed"));
    }
    match rollback_flag(&out.stdout) {
        Some(true) => Ok(()),
        Some(false) => Err(Fail::with("rollback_unavailable", "no_rollback")),
        None => Err(Fail::with("rollback_unavailable", "no_flags")),
    }
}

/// Run the helper: `args` as from `std::env::args_os`, `boot` gate 2
/// ([`boot::BootFiles::production`] in production), `now` in seconds since
/// the epoch. Never reboots.
pub fn run(
    args: &[OsString],
    o: &Options,
    connect: &mut Connect<'_>,
    runner: &mut dyn Runner,
    boot: &mut dyn BootGate,
    now: u64,
) -> Outcome {
    let mut dropped = Vec::new();
    let out = run_steps(args, o, connect, runner, boot, now, &mut dropped);
    Outcome {
        dropped_keys: dropped,
        ..out
    }
}

/// [`run`], collecting in `dropped` the keys dropped while the
/// configuration was read.
fn run_steps(
    args: &[OsString],
    o: &Options,
    connect: &mut Connect<'_>,
    runner: &mut dyn Runner,
    boot: &mut dyn BootGate,
    now: u64,
    dropped: &mut Vec<&'static str>,
) -> Outcome {
    let plan_id = match parse_args(args) {
        Ok(p) => p,
        Err(f) => return Outcome::fail(f, None),
    };
    let acc = match accounts(o) {
        Ok(a) => a,
        Err(f) => return Outcome::fail(f, None),
    };
    let dir = match ResultDir::open(&o.result_dir, o.result_owner, acc.group_gid) {
        Ok(d) => d,
        Err(f) => return Outcome::fail(f, None),
    };
    if let Err(f) = dir.lock() {
        return Outcome::fail(f, None);
    }
    let at = pezate_plan_model::time::utc(now);
    // Version 1 unless the record carries `left_behind` or
    // `left_behind_unread` (only the second write after a failed switch
    // does): an executor from before version 2 still reads every other
    // result, until it is restarted after an update.
    let record = |code: &str, snapshot: Option<u32>, run: Option<&RunOutput>| ResultRecord {
        v: pezate_rollback_core::result::OLDEST_RESULT_VERSION,
        plan_id: plan_id.clone(),
        code: code.to_string(),
        snapshot,
        at: at.clone(),
        exit_status: run.and_then(|r| r.status),
        output_hash: run.map(|r| r.output_hash.clone()),
        new_default: None,
        new_default_id: None,
        boot_before: None,
        boot_now: None,
        boot_changed: Vec::new(),
        boot_entries: None,
        boot_detail: None,
        tombstone_unwritten: None,
        left_behind: None,
        left_behind_unread: None,
    };
    match dir.read(&plan_id) {
        Err(f) => return Outcome::fail(f, None),
        Ok(Some(prev)) if prev.code == "rolled_back" => {
            return Outcome::fail(Fail::new("already_rolled_back"), prev.snapshot);
        }
        Ok(Some(prev)) if result::AFTER_SWITCH_BEGAN.contains(&prev.code.as_str()) => {
            return Outcome::fail(Fail::new("outcome_unknown"), prev.snapshot);
        }
        Ok(_) => {}
    }
    let mut compared = None;
    let prep = prepare(
        &plan_id,
        o,
        &acc,
        connect,
        runner,
        boot,
        now,
        dropped,
        &mut compared,
    );
    let record = |code: &str, snapshot, run, detail| {
        with_boot(record(code, snapshot, run), compared.as_ref(), detail)
    };
    let mut prep = match prep {
        Ok(Some(x)) => x,
        Ok(None) => return Outcome::fail(Fail::new("already_rolled_back"), None),
        Err((f, n, before)) => {
            // A failure before the switch: recorded, and a later run may
            // try again.
            let failed = |f: Fail| Outcome {
                default_before: before,
                ..Outcome::fail(f, n)
            };
            if let Err(w) = dir.write(&record(f.code, n, None, f.detail)) {
                return failed(Fail::with(w.code, f.code));
            }
            return failed(f);
        }
    };
    let number = prep.number;
    let n = Some(number.get());
    let before = Some(prep.default_before);
    // The tombstone, before anything can switch: never a reason to stop.
    let unwritten = tombstone::write(
        &tombstone::Place {
            runner_dir: o.runner_dir.clone(),
            mountinfo: o.mountinfo.clone(),
            root: o.root.clone(),
            owner: o.result_owner,
            group: acc.group_gid,
        },
        &plan_id,
        prep.approval_id.as_deref(),
    )
    .err();
    let record = |code: &str, snapshot, run, detail| ResultRecord {
        tombstone_unwritten: unwritten.map(str::to_string),
        ..record(code, snapshot, run, detail)
    };
    let failed = |f: Fail| Outcome {
        default_before: before,
        tombstone_unwritten: unwritten,
        ..Outcome::fail(f, n)
    };
    if let Err(w) = dir.write(&record(STARTED, n, None, None)) {
        return failed(w);
    }
    let args = vec![
        "--ambit".to_string(),
        "classic".to_string(),
        "-c".to_string(),
        prep.config.clone(),
        "rollback".to_string(),
        number.to_string(),
    ];
    let env = [("PATH", CHILD_PATH), ("LANG", "C")];
    let out = match runner.run(SNAPPER, &args, &env) {
        Ok(out) => out,
        Err(_) => {
            // Not started: nothing switched, a later run may try again.
            let f = Fail::new("snapper_not_started");
            if let Err(w) = dir.write(&record(f.code, n, None, None)) {
                return failed(Fail::with(w.code, f.code));
            }
            return failed(f);
        }
    };
    let (code, detail, new_default) = if out.status == Some(0) {
        match verify_switch(&mut prep, runner) {
            Ok((m, id)) => ("rolled_back", None, Some((m, id))),
            Err(d) => ("switch_unverified", Some(d), None),
        }
    } else {
        ("snapper_failed", None, None)
    };
    let new_default_id = new_default.map(|(_, id)| id);
    let new_default = new_default.map(|(m, _)| m);
    let result = Outcome {
        code,
        detail,
        snapshot: n,
        exit_status: out.status,
        output_hash: Some(out.output_hash.clone()),
        new_default,
        default_before: before,
        new_default_id,
        dropped_keys: Vec::new(),
        tombstone_unwritten: unwritten,
        left_behind: None,
        left_behind_unread: None,
    };
    let rec = ResultRecord {
        new_default,
        new_default_id,
        ..record(code, n, Some(&out), None)
    };
    if let Err(w) = dir.write(&rec) {
        // The record still says `rollback_started`: a later run answers
        // `outcome_unknown` and does not switch again.
        return Outcome {
            code: w.code,
            detail: Some(code),
            ..result
        };
    }
    if !LEFT_BEHIND_AFTER.contains(&code) {
        return result;
    }
    // The outcome is on disk: only now list again. Nothing below changes
    // the code, the detail or the exit status.
    let (numbers, unread) = left_behind(prep.snapper.as_mut(), prep.newest_before);
    let (numbers, unread) = match check_left_behind(code, n, numbers.as_deref(), unread) {
        Ok(()) => (numbers, unread),
        Err(_) => (None, Some(LIST_FAILED)),
    };
    let count = numbers.as_ref().map(Vec::len);
    // A failed second write leaves the first one, without the fields.
    let v = if numbers.is_some() || unread.is_some() {
        RESULT_VERSION
    } else {
        rec.v
    };
    let _ = dir.write(&ResultRecord {
        v,
        left_behind: numbers,
        left_behind_unread: unread.map(str::to_string),
        ..rec
    });
    Outcome {
        left_behind: count,
        left_behind_unread: unread,
        ..result
    }
}

/// After a failed switch: the numbers of the snapshots newer than
/// `newest_before` (the highest number the helper listed before the
/// switch), ascending, at most [`MAX_LEFT_BEHIND`] (the lowest ones, with
/// `too_many` when there were more); or none, with `timeout` when snapper
/// did not answer within [`RELIST_TIMEOUT`] and `list_failed` otherwise.
/// One read call; nothing is deleted or changed.
fn left_behind(
    s: &mut dyn Snapshots,
    newest_before: u32,
) -> (Option<Vec<u32>>, Option<&'static str>) {
    let all = match s.list_numbers_once(RELIST_TIMEOUT) {
        Ok(all) => all,
        Err(e) if e.code == "no_reply" => return (None, Some(LIST_TIMEOUT)),
        Err(_) => return (None, Some(LIST_FAILED)),
    };
    let mut newer: Vec<u32> = all.into_iter().filter(|m| *m > newest_before).collect();
    newer.sort_unstable();
    newer.dedup();
    if newer.len() > MAX_LEFT_BEHIND {
        newer.truncate(MAX_LEFT_BEHIND);
        return (Some(newer), Some(TOO_MANY));
    }
    (Some(newer), None)
}

/// `rec` with gate 3's fields: both summaries and the counts once both
/// trees were read; what changed with `boot_changed_since_snapshot`; the
/// detail with that code and with `boot_compare_failed`.
fn with_boot(
    rec: ResultRecord,
    cmp: Option<&boot_compare::Compared>,
    detail: Option<&str>,
) -> ResultRecord {
    if rec.code == BOOT_COMPARE_FAILED {
        return ResultRecord {
            boot_detail: detail.map(str::to_string),
            ..rec
        };
    }
    let Some(c) = cmp else {
        return rec;
    };
    let changed = rec.code == BOOT_CHANGED_SINCE_SNAPSHOT;
    ResultRecord {
        boot_before: Some(c.before.hash.clone()),
        boot_now: Some(c.now.hash.clone()),
        boot_entries: Some([c.before.entries, c.now.entries]),
        boot_changed: if changed {
            c.changed.iter().map(|k| k.to_string()).collect()
        } else {
            Vec::new()
        },
        boot_detail: if changed {
            c.changed.first().map(|k| k.to_string())
        } else {
            None
        },
        ..rec
    }
}

#[cfg(test)]
mod tests;
