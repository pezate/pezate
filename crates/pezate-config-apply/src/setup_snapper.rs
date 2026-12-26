// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `--from-setup`: the snapper step.
//!
//! On a server whose configuration lets pezate apply changes (Protect-0
//! or Protect-1) with `snapshot.backend = "snapper"`, where root itself
//! reads `/` as btrfs and finds snapper installed, the setup makes the
//! snapper configuration the executor uses ready: it creates the
//! configuration `root` for `/` when there is none (only when
//! `/etc/snapper/configs` exists), and adds the
//! executor's user [`EXEC_USER`] to its `ALLOW_USERS`. Each is a marked
//! line of the root screen, asked with its own `y`; nothing runs before
//! the final `y`.
//!
//! What decides it is read by root here, never taken from the bundle:
//! the names in `/etc/snapper/configs` and, of the configuration used,
//! its `SUBVOLUME=` and `ALLOW_USERS=` lines ([`read_config`]); and
//! whether [`EXEC_USER`] is a system user in `/etc/passwd`. The bundle's
//! `snapshot.config` is only compared with the names root listed; the
//! name passed to snapper is the one root read, or the constant
//! [`CREATE_NAME`]. Every argument is a constant or a value root read
//! ([`create_args`], [`timeline_args`], [`allow_args`]). snapper runs
//! with no shell, an environment of `PATH` only and no input
//! (`from_setup::real::run_checked`).
//!
//! An `ALLOW_USERS` line of a form other than the plain one
//! ([`parse_allow`]) is left alone: the screen says how to add the user
//! by hand. `SYNC_ACL` is never touched. `TIMELINE_CREATE=no` is set
//! only on a configuration this run created.
//!
//! Written from the manual pages only: snapper(8) (the global option
//! `-c`, `create-config`, `set-config` and PERMISSIONS) and
//! snapper-configs(5) (`SUBVOLUME`, `ALLOW_USERS`, `TIMELINE_CREATE`,
//! `SYNC_ACL`), as Debian trixie ships them (snapper 0.10.6), and
//! passwd(5).

use std::ops::RangeInclusive;
use std::os::fd::OwnedFd;

use pezate_config::{Config, Declaration, SnapshotBackend};

use crate::from_setup::SetupPaths;
use crate::{approver, fsio, Error, Paths};

/// The executor's user, added to `ALLOW_USERS`.
pub const EXEC_USER: &str = "pezate-exec";

/// The uids of system users (Debian Policy 9.2.2): the executor's user
/// must have one.
pub const SYSTEM_IDS: RangeInclusive<u32> = 100..=999;

/// The only configuration this tool creates, for `/`.
pub const CREATE_NAME: &str = "root";

/// The largest snapper configuration file read.
pub const CONFIG_MAX: usize = 64 * 1024;

/// The most names read from `/etc/snapper/configs`.
pub const MAX_CONFIGS: usize = 256;

/// The marked line of the creation.
pub const CREATE_LINE: &str = "+ snapper create-config root / [SNAPPER]";

/// The note under [`CREATE_LINE`].
pub const CREATE_NOTE: &str = "Creates the snapper configuration \"root\" for / (and its \
     .snapshots subvolume), with timeline snapshots off. pezate takes one snapshot before \
     each change it applies.";

/// What `Users already listed stay:` says for a configuration this run
/// creates.
pub const NEW_CONFIG_USERS: &str = "(those of the new configuration, if any)";

/// The start of every line that says why the snapper step is not shown.
pub const NOT_SET_UP_START: &str = "Snapper: not set up by this setup, because ";

/// The end of the lines where the person sets it up by hand.
pub const BY_HAND_END: &str = "; set it up by hand: see pezate-config-apply(8).";

/// Whether `s` is a snapper configuration name this tool uses: 1 to 64
/// of `[A-Za-z0-9_-]` (the setup inspector's rule).
pub fn config_name_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

/// snapper's arguments to create [`CREATE_NAME`] for `/`.
pub fn create_args() -> [&'static str; 4] {
    ["-c", CREATE_NAME, "create-config", "/"]
}

/// snapper's arguments to turn the timeline off on the configuration this
/// run created (one key per call).
pub fn timeline_args() -> [&'static str; 4] {
    ["-c", CREATE_NAME, "set-config", "TIMELINE_CREATE=no"]
}

/// The value given to `set-config` for `users`: one argument, never split
/// by a shell.
pub fn allow_value(users: &[String]) -> String {
    format!("ALLOW_USERS={}", users.join(" "))
}

/// snapper's arguments to set `ALLOW_USERS` of `name` (a name root read,
/// or [`CREATE_NAME`]) to `value` ([`allow_value`]).
pub fn allow_args<'a>(name: &'a str, value: &'a str) -> [&'a str; 4] {
    ["-c", name, "set-config", value]
}

/// The form of an `ALLOW_USERS` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowForm {
    /// No line, `ALLOW_USERS=""`, or `ALLOW_USERS="<name> <name> ..."`
    /// with names of [`approver::name_ok`] separated by one space.
    List(Vec<String>),
    /// Anything else: left alone.
    Other,
}

/// What root read of one configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigRead {
    /// Exactly one `SUBVOLUME=` line, and it is `SUBVOLUME="/"`.
    pub for_root: bool,
    /// The `ALLOW_USERS` line.
    pub allow: AllowForm,
}

/// Read the `ALLOW_USERS` of a configuration file's text strictly: one
/// line at most whose first non-blank characters are `ALLOW_USERS`, of
/// the exact form `ALLOW_USERS="..."` with nothing before or after, the
/// quoted part empty or names of [`approver::name_ok`] separated by one
/// space. No line is the empty list (snapper-configs(5): the default is
/// `""`). Anything else ([`AllowForm::Other`]): a second line, a
/// backslash, `$`, a tab, another quote, a name of other characters.
pub fn parse_allow(text: &str) -> AllowForm {
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with("ALLOW_USERS"))
        .collect();
    let line = match lines.as_slice() {
        [] => return AllowForm::List(Vec::new()),
        [one] => *one,
        _ => return AllowForm::Other,
    };
    let Some(inner) = line
        .strip_prefix("ALLOW_USERS=\"")
        .and_then(|r| r.strip_suffix('"'))
    else {
        return AllowForm::Other;
    };
    if inner.is_empty() {
        return AllowForm::List(Vec::new());
    }
    let names: Vec<String> = inner.split(' ').map(str::to_string).collect();
    if names.iter().all(|n| approver::name_ok(n)) {
        AllowForm::List(names)
    } else {
        AllowForm::Other
    }
}

/// Read a configuration file's text: [`parse_allow`] and whether it is
/// for `/` (exactly one line starting with `SUBVOLUME=`, which is
/// `SUBVOLUME="/"`).
pub fn read_config(text: &str) -> ConfigRead {
    let sub: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with("SUBVOLUME"))
        .collect();
    ConfigRead {
        for_root: sub.as_slice() == ["SUBVOLUME=\"/\""],
        allow: parse_allow(text),
    }
}

/// Whether `passwd` (the text of `/etc/passwd`, passwd(5)) has exactly
/// one line for [`EXEC_USER`] and its uid is in [`SYSTEM_IDS`].
pub fn exec_user_ok(passwd: &str) -> bool {
    let lines: Vec<&str> = passwd
        .lines()
        .filter(|l| l.split(':').next() == Some(EXEC_USER))
        .collect();
    let [line] = lines.as_slice() else {
        return false;
    };
    line.split(':')
        .nth(2)
        .filter(|u| !u.is_empty() && u.len() <= 10 && u.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|u| u.parse::<u32>().ok())
        .is_some_and(|u| SYSTEM_IDS.contains(&u))
}

/// The snapper step to run after the final `y`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapperPlan {
    /// The configuration: a name root read from `/etc/snapper/configs`,
    /// or [`CREATE_NAME`] when it is created.
    pub config: String,
    /// Create [`CREATE_NAME`] first.
    pub create: bool,
    /// `ALLOW_USERS` as read before the screen (empty when created: the
    /// list is read again after the creation). [`EXEC_USER`] is added.
    pub previous: Vec<String>,
}

/// What [`plan`] found: the step (if any), the lines shown under the
/// diff, and the marked lines with their notes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Planned {
    /// The step, when something is to be done.
    pub plan: Option<SnapperPlan>,
    /// Shown, not asked.
    pub info: Vec<String>,
    /// Asked one at a time, after `[GROUP]`.
    pub marked: Vec<(String, Vec<String>)>,
}

impl Planned {
    fn not_set_up(reason: &str) -> Planned {
        Planned {
            info: vec![format!("{NOT_SET_UP_START}{reason}")],
            ..Planned::default()
        }
    }
}

/// The marked line of adding [`EXEC_USER`] to `config`.
pub fn allow_line(config: &str) -> String {
    format!("+ snapper ALLOW_USERS {EXEC_USER} (config {config}) [SNAPPER]")
}

/// The note under [`allow_line`]; `users` is the list read now, or
/// [`NEW_CONFIG_USERS`].
pub fn allow_note(users: &str) -> String {
    format!(
        "Lets pezate's executor (the user {EXEC_USER}) take and remove snapshots of / with \
         this configuration. Users already listed stay: {users}."
    )
}

/// The line when `config` exists.
pub fn exists_line(config: &str) -> String {
    format!("Snapper: the configuration \"{config}\" for / exists; not created again.")
}

/// The line when [`EXEC_USER`] is in `ALLOW_USERS` of `config` already.
pub fn already_line(config: &str) -> String {
    format!("Snapper: {EXEC_USER} is already in ALLOW_USERS of \"{config}\"; not changed.")
}

/// The line when `ALLOW_USERS` of `config` has a form this tool leaves
/// alone, with the command to run by hand.
pub fn other_form_line(config: &str) -> String {
    format!(
        "Snapper: ALLOW_USERS of \"{config}\" has a form the setup does not change; add \
         {EXEC_USER} by hand: sudo snapper -c {config} set-config \
         \"ALLOW_USERS=<the users listed now> {EXEC_USER}\""
    )
}

/// The line printed after the creation.
pub const CREATED_LINE: &str = "created the snapper configuration root";

/// The line printed after `ALLOW_USERS` was set.
pub fn added_line(config: &str) -> String {
    format!("added {EXEC_USER} to ALLOW_USERS of {config}")
}

/// Printed after a failure when this run created the configuration: it
/// is kept, as the next run uses it.
pub fn kept_line(config: &str) -> String {
    format!("kept: the snapper configuration {config} (created by this setup)")
}

/// The command to put `ALLOW_USERS` of `config` back by hand.
pub fn allow_by_hand(config: &str, previous: &[String]) -> String {
    format!(
        "to put ALLOW_USERS back by hand, run: sudo snapper -c {config} set-config \"{}\"",
        allow_value(previous)
    )
}

/// The command to turn the timeline off by hand.
pub const TIMELINE_BY_HAND: &str =
    "to turn timeline snapshots off by hand, run: sudo snapper -c root set-config TIMELINE_CREATE=no";

/// The names in `/etc/snapper/configs` that pass [`config_name_ok`],
/// sorted; `Ok(None)` when the directory is missing. `Err` when it is not
/// a directory of the owner that group and others cannot write, reached
/// with no link, or holds more than [`MAX_CONFIGS`] names.
fn list_configs(spaths: &SetupPaths, owner: u32) -> Result<Option<(OwnedFd, Vec<String>)>, ()> {
    let dir = match fsio::open_dir(&spaths.snapper_configs, owner) {
        Ok(d) => d,
        Err(e) if e.code == "not_found" => return Ok(None),
        Err(_) => return Err(()),
    };
    let listed = dir.try_clone().map_err(|_| ())?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&listed).map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        let Ok(n) = std::str::from_utf8(entry.file_name().to_bytes()) else {
            continue;
        };
        if config_name_ok(n) {
            names.push(n.to_string());
            if names.len() > MAX_CONFIGS {
                return Err(());
            }
        }
    }
    names.sort_unstable();
    Ok(Some((dir, names)))
}

/// Read the configuration `name` (a name root listed) as a regular file
/// of the owner that group and others cannot write, with no link.
pub fn read_named(spaths: &SetupPaths, owner: u32, name: &str) -> Result<ConfigRead, Error> {
    if !config_name_ok(name) {
        return Err(Error::new("snapper_failed"));
    }
    let dir = fsio::open_dir(&spaths.snapper_configs, owner)?;
    let (bytes, _) = fsio::read_file(&dir, name, owner, CONFIG_MAX)?;
    let text = String::from_utf8(bytes).map_err(|_| Error::new("snapper_failed"))?;
    Ok(read_config(&text))
}

/// Whether a configuration `name` is in `/etc/snapper/configs` now (a
/// file of any kind).
pub fn exists_now(spaths: &SetupPaths, owner: u32, name: &str) -> bool {
    let Ok(dir) = fsio::open_dir(&spaths.snapper_configs, owner) else {
        return false;
    };
    rustix::fs::statat(&dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).is_ok()
}

/// Decide the snapper step for the proposed configuration, from what root
/// reads itself: `facts` (statfs of `/` and the snapper program), the
/// passwd file, and `/etc/snapper/configs`. Shows a line saying why when
/// there is nothing to do.
pub fn plan(
    proposed: &Config,
    root_is_btrfs: bool,
    snapper_installed: bool,
    paths: &Paths,
    spaths: &SetupPaths,
) -> Planned {
    match proposed.host.protection_level {
        Declaration::Declared(l) if l.in_preview() => {}
        Declaration::Declared(l) => {
            return Planned::not_set_up(&format!(
                "pezate does not apply changes on {}.",
                l.public_name()
            ))
        }
        Declaration::NotDeclared | Declaration::Invalid => {
            return Planned::not_set_up("no protection level is declared.")
        }
    }
    if proposed.snapshot.backend != SnapshotBackend::Snapper {
        return Planned::not_set_up("snapshot.backend is not snapper.");
    }
    if !root_is_btrfs {
        return Planned::not_set_up("/ is not btrfs.");
    }
    if !snapper_installed {
        return Planned::not_set_up("snapper is not installed.");
    }
    let passwd = read_abs(&spaths.passwd, paths.owner);
    if !passwd.as_deref().is_some_and(exec_user_ok) {
        return Planned::not_set_up(&format!(
            "the user {EXEC_USER} is not a system user on this server{BY_HAND_END}"
        ));
    }
    let names = match list_configs(spaths, paths.owner) {
        Ok(Some((_, names))) => names,
        // snapper create-config fails without this directory, yet still
        // adds the name to SNAPPER_CONFIGS in /etc/default/snapper, after
        // which neither create-config nor delete-config works until the
        // file is fixed by hand. pezate does not create the directory.
        Ok(None) => {
            return Planned::not_set_up(&format!(
                "the directory {} does not exist{BY_HAND_END}",
                spaths.snapper_configs
            ))
        }
        Err(()) => {
            return Planned::not_set_up(&format!(
                "{} could not be read in full with these checks{BY_HAND_END}",
                spaths.snapper_configs
            ))
        }
    };
    // The bundle's name is only compared: the name used is root's own.
    let wanted = proposed.snapshot.config.as_str();
    let Some(config) = names.iter().find(|n| n.as_str() == wanted).cloned() else {
        if wanted != CREATE_NAME {
            return Planned::not_set_up(&format!(
                "the configuration named in snapshot.config does not exist{BY_HAND_END}"
            ));
        }
        return Planned {
            plan: Some(SnapperPlan {
                config: CREATE_NAME.to_string(),
                create: true,
                previous: Vec::new(),
            }),
            info: Vec::new(),
            marked: vec![
                (CREATE_LINE.to_string(), vec![CREATE_NOTE.to_string()]),
                (allow_line(CREATE_NAME), vec![allow_note(NEW_CONFIG_USERS)]),
            ],
        };
    };
    let read = match read_named(spaths, paths.owner, &config) {
        Ok(r) => r,
        Err(_) => {
            return Planned::not_set_up(&format!(
                "the configuration \"{config}\" could not be read in full with these checks{BY_HAND_END}"
            ))
        }
    };
    if !read.for_root {
        return Planned::not_set_up(&format!(
            "the configuration \"{config}\" is not for /{BY_HAND_END}"
        ));
    }
    let mut info = vec![exists_line(&config)];
    match read.allow {
        AllowForm::Other => {
            info.push(other_form_line(&config));
            Planned {
                info,
                ..Planned::default()
            }
        }
        AllowForm::List(users) if users.iter().any(|u| u == EXEC_USER) => {
            info.push(already_line(&config));
            Planned {
                info,
                ..Planned::default()
            }
        }
        AllowForm::List(users) => {
            let listed = if users.is_empty() {
                "(none)".to_string()
            } else {
                users.join(" ")
            };
            Planned {
                marked: vec![(allow_line(&config), vec![allow_note(&listed)])],
                plan: Some(SnapperPlan {
                    config,
                    create: false,
                    previous: users,
                }),
                info,
            }
        }
    }
}

fn read_abs(path: &str, owner: u32) -> Option<String> {
    let (dir, name) = path.rsplit_once('/')?;
    let dir = fsio::open_dir(if dir.is_empty() { "/" } else { dir }, owner).ok()?;
    let (bytes, _) = fsio::read_file(&dir, name, owner, approver::ACCOUNTS_MAX).ok()?;
    String::from_utf8(bytes).ok()
}

/// The words of the success record: whether this run created the
/// configuration and added [`EXEC_USER`] to `ALLOW_USERS`.
pub fn record_words(created: bool, added: bool) -> String {
    let yn = |b: bool| if b { "yes" } else { "no" };
    format!(
        " snapper_config_created={} allow_users_added={}",
        yn(created),
        yn(added)
    )
}
