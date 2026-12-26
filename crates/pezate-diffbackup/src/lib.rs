// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-diffbackup`: the one-shot root helper of the `diff-backup`
//! restore method, for hosts without snapshots.
//!
//! One binary, two actions, chosen by the fixed first argument of the
//! unit's `ExecStart=`, never by the executor:
//!
//! - `save <plan_id>` (unit `pezate-diffbackup-save@<plan_id>.service`):
//!   before a plan is applied, copy the current `.deb` and the conffiles
//!   of every package the plan's resolution upgrades into the root-only
//!   store, and write the record ([`save`]).
//! - `restore <plan_id>` (unit `pezate-diffbackup-restore@<plan_id>.service`):
//!   after a failed or cancelled plan, install the copied previous `.deb`
//!   files again and write back the conffiles that are still as the new
//!   version shipped them ([`restore`]).
//! - `restore --by-hand <plan_id>`: the same restore, run by root from a
//!   terminal for a plan pezate will not roll back by itself. A unit's
//!   `ExecStart=` never carries `--by-hand`.
//!
//! Written from dpkg(1), dpkg-query(1), dpkg-deb(1), deb(5),
//! deb-conffiles(5), deb-control(5), deb-triggers(5), Debian Policy
//! (5.6, 6 and the appendix on conffiles), apt(8) and apt-get(8) (the
//! cache directory), fcntl(2), openat2(2), systemd.exec(5)
//! (`$INVOCATION_ID`), sd_journal_print(3) and the journal's native
//! protocol, isatty(3). No source of dpkg, apt, systemd or PackageKit was
//! read.
//!
//! # What it trusts
//!
//! Nothing the executor wrote, except through a check: the procedure and
//! the stage-1 approval record by the approvers' signature with the keys
//! of now; the resolution (the packages that change, with their versions)
//! by the resolution hash that signed record names. The package list is
//! then checked against dpkg's status file under dpkg's front-end lock,
//! and every fixed rule of what this method covers is applied again here
//! ([`classify`]). Paths come only from dpkg's conffiles lists; `.deb`
//! files only from apt's cache or the helper's kept copies, and only when
//! their bytes match a signed index.
//!
//! The stage-1 record must name this restore method and the SHA-256 of
//! [`NOTICE`] the approver was shown; anything else is refused
//! (`input_mismatch`), so that a plan approved for another method, or
//! with another sentence, is never saved by this helper.

#![forbid(unsafe_code)]

pub mod boot_list;
pub mod child;
pub mod classify;
pub mod codes;
pub mod conffiles;
pub mod debfile;
pub mod debs;
pub mod dpkg_run;
pub mod dpkg_status;
pub mod frontend;
pub mod gpgv_home;
pub mod index;
pub mod info;
pub mod input;
pub mod journal;
pub mod kept;
pub mod ledger;
pub mod restore;
pub mod result;
pub mod save;
pub mod store;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::path::PathBuf;

pub use pezate_plan_input::diff::{NOTICE, ROLLED_BACK};

/// What a refused restore by hand prints after its code.
pub const BY_HAND_REFUSED_HINT: &str =
    "Nothing was changed. Read the Recovery section of the README for the manual steps.";

/// What a restore by hand prints when the system may have been changed.
pub const BY_HAND_INCOMPLETE_HINT: &str = pezate_plan_input::diff::DPKG_STOPPED_LINE;

/// The executor's user and group.
pub const EXEC_USER: &str = "pezate-exec";
/// apt's download user, which may own files in the cache.
pub const APT_USER: &str = "_apt";
/// The store.
pub const STORE_DIR: &str = "/var/lib/pezate-diffbackup";
/// The executor's files for the helper, one directory per plan.
pub const INPUT_DIR: &str = "/var/lib/pezate-exec/diff-input";
/// The result directory.
pub const RESULT_DIR: &str = "/var/lib/pezate-exec/diff";
/// How long a copy may be restored, by root's clock; baked in, never
/// read from the configuration (shared with the executor's `status`).
pub const RETAIN_SECS: u64 = pezate_plan_input::diff::RETAIN_SECS;
/// The free space that must stay on the store's file system.
pub const MIN_FREE_BYTES: u64 = 1024 * 1024 * 1024;
/// The largest copy of one plan (with the new `.deb` files and the index
/// bytes).
pub const MAX_PLAN_BYTES: u64 = 1024 * 1024 * 1024;
/// The largest store of copies (kept copies apart).
pub const MAX_STORE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// The largest set of kept copies.
pub const MAX_KEPT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// The most source packages in one plan.
pub const MAX_SOURCES: usize = 8;
/// The most binary packages in one plan.
pub const MAX_BINARIES: usize = 64;
/// The most names given back in a result list.
pub const MAX_NAMES: usize = pezate_plan_input::diff::result::MAX_NAMES;

/// A failure: a stable code and a detail of a fixed shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fail {
    /// One of [`codes::CODES`].
    pub code: &'static str,
    /// The underlying reason.
    pub detail: Option<String>,
}

impl Fail {
    /// Without detail.
    pub fn new(code: &'static str) -> Fail {
        Fail { code, detail: None }
    }

    /// With a detail.
    pub fn with(code: &'static str, detail: impl Into<String>) -> Fail {
        Fail {
            code,
            detail: Some(detail.into()),
        }
    }
}

/// Where everything is. Tests point every path at a temporary directory
/// and every owner at their own user.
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
    /// Owner of the configuration, the keys, the host id (root).
    pub config_owner: u32,
    /// Group of `pezate.toml` (root).
    pub config_group: u32,
    /// The host id file root's package writes.
    pub host_id_file: PathBuf,
    /// [`INPUT_DIR`].
    pub input_dir: PathBuf,
    /// [`RESULT_DIR`].
    pub result_dir: PathBuf,
    /// [`STORE_DIR`].
    pub store_dir: PathBuf,
    /// Owner of the store, the result files and dpkg's files (root).
    pub owner: u32,
    /// Group of the store (root).
    pub group_id: u32,
    /// `/`: conffile paths are reached from here.
    pub root: PathBuf,
    /// `/var/lib/dpkg/status`.
    pub dpkg_status: PathBuf,
    /// `/var/lib/dpkg/info`.
    pub dpkg_info: PathBuf,
    /// `/var/lib/dpkg/lock-frontend`.
    pub lock_frontend: PathBuf,
    /// `/var/cache/apt/archives`.
    pub archives: PathBuf,
    /// See [`MIN_FREE_BYTES`].
    pub min_free_bytes: u64,
    /// See [`MAX_PLAN_BYTES`].
    pub max_plan_bytes: u64,
    /// See [`MAX_STORE_BYTES`].
    pub max_store_bytes: u64,
    /// See [`MAX_KEPT_BYTES`].
    pub max_kept_bytes: u64,
}

impl Options {
    /// The fixed production paths.
    pub fn production() -> Options {
        Options {
            passwd: PathBuf::from("/etc/passwd"),
            group: PathBuf::from("/etc/group"),
            config_dir: pezate_rollback_host::config_file::CONFIG_DIR.to_string(),
            config_name: "pezate.toml".to_string(),
            config_owner: 0,
            config_group: 0,
            host_id_file: PathBuf::from(pezate_plan_input::HOST_ID_FILE),
            input_dir: PathBuf::from(INPUT_DIR),
            result_dir: PathBuf::from(RESULT_DIR),
            store_dir: PathBuf::from(STORE_DIR),
            owner: 0,
            group_id: 0,
            root: PathBuf::from("/"),
            dpkg_status: PathBuf::from("/var/lib/dpkg/status"),
            dpkg_info: PathBuf::from("/var/lib/dpkg/info"),
            lock_frontend: PathBuf::from("/var/lib/dpkg/lock-frontend"),
            archives: PathBuf::from("/var/cache/apt/archives"),
            min_free_bytes: MIN_FREE_BYTES,
            max_plan_bytes: MAX_PLAN_BYTES,
            max_store_bytes: MAX_STORE_BYTES,
            max_kept_bytes: MAX_KEPT_BYTES,
        }
    }
}

/// Who started the helper, as far as the process can tell. Only the
/// restore by hand looks at it; none of it is a proof that a person is
/// there (the guard is that no unprivileged user has a way to run the
/// helper as root, and the restore's own checks).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    /// `INVOCATION_ID` is set: systemd started this process for a unit
    /// (systemd.exec(5)).
    pub in_unit: bool,
    /// The real uid.
    pub uid: u32,
    /// Standard input is a terminal (a pseudo-terminal counts).
    pub tty: bool,
    /// `SUDO_UID`, when it is a number: recorded, never used to decide.
    pub sudo_uid: Option<String>,
}

impl Caller {
    /// The caller of this process.
    pub fn of_process() -> Caller {
        use std::io::IsTerminal;
        let sudo_uid = std::env::var("SUDO_UID")
            .ok()
            .filter(|v| !v.is_empty() && v.len() <= 10 && v.bytes().all(|b| b.is_ascii_digit()));
        Caller {
            in_unit: std::env::var_os("INVOCATION_ID").is_some(),
            uid: rustix::process::getuid().as_raw(),
            tty: std::io::stdin().is_terminal(),
            sudo_uid,
        }
    }
}

/// The outside world the helper calls.
pub struct Deps<'a> {
    /// The signed lists.
    pub lists: &'a dyn index::ListsSource,
    /// dpkg-deb.
    pub deb: &'a dyn debfile::DebInspector,
    /// dpkg's front-end lock.
    pub frontend: &'a mut dyn frontend::FrontendLock,
    /// dpkg, for the re-install.
    pub installer: &'a dyn dpkg_run::Installer,
    /// The journal.
    pub journal: &'a dyn journal::Journal,
    /// Who started the helper.
    pub caller: Caller,
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// One of [`codes::CODES`].
    pub code: &'static str,
    /// The detail.
    pub detail: Option<String>,
    /// Every word of [`codes::NOT_COVERED`] that applied.
    pub words: Vec<&'static str>,
    /// Whether the result file was written.
    pub wrote_result: bool,
    /// Restore: the packages outside the record, `outside_ledger: ...`.
    pub names: Vec<String>,
    /// Fixed notes for the journal of a save or a restore that went on
    /// (`ledger_unreadable_kept`, `inrelease_signers_changed`).
    pub notes: Vec<&'static str>,
}

impl Outcome {
    /// The exit status.
    pub fn exit_code(&self) -> u8 {
        codes::exit_code(self.code)
    }

    /// The journal line: codes and fixed words only (the plan id is in
    /// the unit's name).
    pub fn journal_line(&self) -> String {
        let prio = if codes::group(self.code) == codes::Group::Success {
            6
        } else {
            3
        };
        let mut s = format!("<{prio}>pezate-diffbackup code={}", self.code);
        if let Some(d) = &self.detail {
            s.push_str(&format!(" detail={d}"));
        }
        if !self.words.is_empty() {
            s.push_str(&format!(" words={}", self.words.join(",")));
        }
        if !self.notes.is_empty() {
            s.push_str(&format!(" notes={}", self.notes.join(",")));
        }
        s
    }
}

/// Whether stderr is the journal: `JOURNAL_STREAM` (systemd.exec(5):
/// `<device>:<inode>` of the stream the service's stderr was connected
/// to, in decimal) names the device and inode of `fd`. A service whose
/// output goes to a terminal or a pipe also inherits the variable, so it
/// is compared with the descriptor, never trusted alone.
pub fn stderr_is_journal(
    journal_stream: Option<&std::ffi::OsStr>,
    fd: impl std::os::fd::AsFd,
) -> bool {
    let Some(v) = journal_stream.and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    let Some((dev, ino)) = v.split_once(':') else {
        return false;
    };
    let (Ok(dev), Ok(ino)) = (dev.parse::<u64>(), ino.parse::<u64>()) else {
        return false;
    };
    rustix::fs::fstat(fd).is_ok_and(|st| st.st_dev == dev && st.st_ino == ino)
}

/// `line` (a line of [`Outcome::journal_line`] form) as written to
/// stderr: with its syslog priority prefix (`<3>`, `<6>`, which the
/// journal reads and removes) when stderr is the journal, without it
/// otherwise (a terminal, a pipe), so that a person reads
/// `pezate-diffbackup code=<code>`.
pub fn stderr_line(line: &str, journal: bool) -> String {
    if journal {
        return line.to_string();
    }
    let b = line.as_bytes();
    if b.len() >= 3 && b[0] == b'<' && b[1].is_ascii_digit() && b[2] == b'>' {
        line[3..].to_string()
    } else {
        line.to_string()
    }
}

/// What to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// `save`.
    Save,
    /// `restore`, by hand or from the unit.
    Restore {
        /// `--by-hand`.
        by_hand: bool,
    },
}

/// The action and the plan id from the arguments (`argv[0]` first):
/// exactly `save <plan_id>`, `restore <plan_id>` or
/// `restore --by-hand <plan_id>`, the id of the plan id's form with no
/// backslash.
pub fn parse_args(args: &[OsString]) -> Result<(Action, String), Fail> {
    let s = |a: &OsString| a.to_str().map(str::to_string);
    let (action, id) = match args {
        [_, a, id] => match s(a).as_deref() {
            Some("save") => (Action::Save, id),
            Some("restore") => (Action::Restore { by_hand: false }, id),
            _ => return Err(Fail::with("bad_args", "action")),
        },
        [_, a, f, id] => match (s(a).as_deref(), s(f).as_deref()) {
            (Some("restore"), Some("--by-hand")) => (Action::Restore { by_hand: true }, id),
            _ => return Err(Fail::with("bad_args", "action")),
        },
        _ => return Err(Fail::with("bad_args", "count")),
    };
    let id = id.to_str().ok_or(Fail::with("bad_args", "plan_id"))?;
    if id.contains('\\') || !pezate_plan_model::is_plan_id(id) {
        return Err(Fail::with("bad_args", "plan_id"));
    }
    Ok((action, id.to_string()))
}

/// Run the action in `args`. `now` is seconds since 1970.
pub fn run(args: &[OsString], o: &Options, deps: Deps<'_>, now: u64) -> Outcome {
    match parse_args(args) {
        Err(f) => Outcome {
            code: f.code,
            detail: f.detail,
            words: Vec::new(),
            wrote_result: false,
            names: Vec::new(),
            notes: Vec::new(),
        },
        Ok((Action::Save, id)) => save::run(&id, o, deps, now),
        Ok((Action::Restore { by_hand }, id)) => restore::run(&id, by_hand, o, deps, now),
    }
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
