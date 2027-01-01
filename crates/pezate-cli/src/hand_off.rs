// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate hand-off <plan_id> --out <dir>`: write a stored hand-off (stage
//! 2, prepared for a person to run outside pezate's checks) out as files.
//!
//! The executor hands out the bytes it stored (`hand_off` on
//! `admin.sock`). Nothing it says is taken as it is: the procedure's hash
//! is measured here again, the procedure is parsed and checked with the
//! plan model's rules, and every value that goes into a file (the head's
//! values, the paths, package names and versions, unit names) must pass
//! [`is_header_value`], the one check of the executor, before it is put
//! into a file. Any mismatch refuses before anything is written.
//!
//! What is written, in a new folder `<dir>/<plan_id>/` (mode 0700), each
//! file new (`O_EXCL`, `O_NOFOLLOW`), mode 0600, never executable:
//!
//! - `run.sh`: the head (fixed comment lines,
//!   [`pezate_render::hand_off::head_lines`]), then a fixed body. It
//!   moves to its own folder, then for each step checks the step's file
//!   against the sha256 that `run.sh` holds, runs it with `bash`, as its
//!   own process without `BASH_ENV` and `ENV`, and stops at the first
//!   that fails or differs. The only values in the body are step numbers
//!   and hex digests.
//! - `step-N.sh`, one per step but the snapshot, `N` the step's index in
//!   the procedure: commands made from fixed templates and checked values,
//!   each value in single quotes. A file step's template is described at
//!   [`file_step_files`]. A file step's file holds the fixed
//!   [`pezate_render::heading::HAND_OFF_FILE_STEP_NOTICE`] as a comment
//!   line right under its first line, and prints it right before it
//!   shows the new content or its difference; no other file holds it.
//! - for a file step, `data/N/content` (the new content, the exact bytes
//!   of the procedure, the only file that is not plain ASCII) and
//!   `undo-N.sh` (puts the previous file back, or removes the new one;
//!   `run.sh` never runs it).
//! - `reference.txt`: what the planner's model wrote, for reference only,
//!   with every character outside printable ASCII shown as an escape and
//!   each line after a fixed prefix.
//! - `SHA256SUMS`, written last: the hashes of the files above, in the
//!   form `sha256sum -c` reads.
//!
//! No file holds `<dir>`: the bytes of every file follow from the pezate
//! version and the stored bytes only.
//!
//! Script steps are not written out by this version: they need the
//! canonical script re-read with pezate's script parser first. A host
//! whose package format is rpm has no checked template yet. Both refuse
//! with [`TEMPLATE_MISSING`].
//!
//! A file step is measured here again, whatever the executor said about
//! it: its path against the refused places ([`plan::paths::refused`]) and
//! against the allow list of `/etc/pezate/pezate.toml` read now, with the
//! executor's own function ([`pezate_exec::allowed_file_target`]), and
//! only when that file is the one the executor stored the hand-off under
//! ([`CONFIG_STALE`]); its new content against
//! [`is_hand_off_content`]. pezate does not judge what the content means:
//! the person reads the difference the step file shows and decides.

use std::fmt::Write as _;
use std::io::Write as _;
use std::os::fd::{AsFd, OwnedFd};

use pezate_ipc::hand_off::{
    is_hand_off_content, is_header_value, HandOffFetched, EXECUTOR_CANNOT_WRITE, REASONS,
};
use pezate_plan_model::{
    self as plan, CheckKind, CheckStep, FileStep, PackageAction, PackageStep, Procedure, Step,
    UnitAction, UnitStep,
};
use pezate_render::hand_off::{self as text, files as t};
use pezate_render::heading::HAND_OFF_FILE_STEP_NOTICE;
use rustix::fs::{AtFlags, Mode, OFlags};

use crate::{stop, Stop};

/// The executor's answer does not match itself or the procedure: the
/// plan id, the hash measured here, the procedure's form, or the measured
/// values against the steps. Nothing is written.
pub const MISMATCH: &str = "hand_off_mismatch";
/// A value that would go into a file is outside [`is_header_value`] (or,
/// for a package, outside the package format's rules). Nothing is written.
pub const HEADER_VALUE_REFUSED: &str = "hand_off_header_value_refused";
/// No checked template for a step: script steps, holds, the fixed
/// operations, or any step on an rpm host. Nothing is written.
pub const TEMPLATE_MISSING: &str = "hand_off_template_missing";
/// The destination is not a folder of the person running the command
/// (or root) that only its owner can write, is reached through a link,
/// or has characters outside `[A-Za-z0-9._/-]`. Nothing is written.
pub const DEST_UNSAFE: &str = "hand_off_dest_unsafe";
/// `<dir>/<plan_id>` exists already. Nothing is written or replaced.
pub const DEST_EXISTS: &str = "hand_off_dest_exists";
/// Writing failed part way; what this command created was removed.
pub const WRITE_FAILED: &str = "hand_off_write_failed";
/// A file step's path is a refused place ([`plan::paths::refused`]) or
/// is not allowed by `allow.file_paths` of the configuration read now
/// ([`pezate_exec::allowed_file_target`]), whatever the executor said.
/// Nothing is written.
pub const PATH_REFUSED: &str = "hand_off_path_refused";
/// The configuration (`/etc/pezate/pezate.toml`) could not be read or
/// parsed, so a file step's path cannot be measured. Nothing is written.
pub const CONFIG_UNREADABLE: &str = "hand_off_config_unreadable";
/// The configuration now is not the one the executor had loaded when it
/// stored the hand-off (or the hand-off does not say which, as one
/// stored by an older version): the file steps were measured under
/// other allow lists. Nothing is written.
pub const CONFIG_STALE: &str = "hand_off_config_stale";
/// A file step's new content holds a character a person could not see
/// in the difference ([`is_hand_off_content`]). Nothing is written.
pub const CONTENT_REFUSED: &str = pezate_ipc::hand_off::HAND_OFF_CONTENT_REFUSED;

/// Every refusal of `pezate hand-off`, for the manual page.
pub const REFUSALS: &[&str] = &[
    MISMATCH,
    HEADER_VALUE_REFUSED,
    TEMPLATE_MISSING,
    DEST_UNSAFE,
    DEST_EXISTS,
    WRITE_FAILED,
    PATH_REFUSED,
    CONFIG_UNREADABLE,
    CONFIG_STALE,
    CONTENT_REFUSED,
];

/// Most bytes of `<dir>`.
pub const MAX_DEST: usize = 4096;

/// Most bytes of one name in a folder (`NAME_MAX` on Linux): a file
/// step's last name, its temporary name and its kept name.
const MAX_NAME: usize = 255;

/// One thing to create under `<dir>/<plan_id>/`, by its path there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A folder (mode 0700).
    Dir(String),
    /// A file (mode 0600) and its bytes.
    File(String, Vec<u8>),
}

/// The files of a hand-off, in the order they are created; `SHA256SUMS`
/// is the last entry.
#[derive(Debug, Clone)]
pub struct Files {
    /// The plan id: the folder's name.
    pub plan_id: String,
    /// What to create, in order.
    pub entries: Vec<Entry>,
    /// The sha256 of `run.sh`, as lowercase hex.
    pub run_sh_sha256: String,
}

impl Files {
    /// The bytes of the file at `path`, if it is one of them.
    pub fn file(&self, path: &str) -> Option<&[u8]> {
        self.entries.iter().find_map(|e| match e {
            Entry::File(p, b) if p == path => Some(b.as_slice()),
            _ => None,
        })
    }
}

/// A value in single quotes, after [`is_header_value`]: no quote,
/// backslash, `$`, space, newline or control character can pass, so the
/// shell (POSIX Shell Command Language, 2.2.2 Single-Quotes) takes every
/// character literally and the value cannot leave its quotes.
fn quoted(v: &str) -> Result<String, Stop> {
    if is_header_value(v) {
        Ok(format!("'{v}'"))
    } else {
        Err(stop(HEADER_VALUE_REFUSED))
    }
}

/// A value for a comment line, after the same check.
fn plain(v: &str) -> Result<&str, Stop> {
    if is_header_value(v) {
        Ok(v)
    } else {
        Err(stop(HEADER_VALUE_REFUSED))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    plan::hash_bytes(bytes)
        .strip_prefix("sha256:")
        .unwrap_or_default()
        .to_string()
}

/// A code of the executor's: 1 to 64 bytes of `[a-z0-9_]`.
pub(crate) fn is_code(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A package name and version for apt-get: the plan model's rules for
/// deb names (Debian Policy 5.6.1: lowercase letters, digits, `+`, `-`
/// and `.`, starting with a letter or digit, so it can never be read as
/// an option) and versions (Debian Policy 5.6.12), and
/// [`is_header_value`] for both.
fn package_arg(name: &str, version: &str) -> Result<String, Stop> {
    let f = pezate_pkgver::Format::Deb;
    pezate_pkgver::check_name(f, name).map_err(|_| stop(HEADER_VALUE_REFUSED))?;
    pezate_pkgver::compare(f, version, version).map_err(|_| stop(HEADER_VALUE_REFUSED))?;
    // Each part passed the check on its own; `=` is literal in single
    // quotes too.
    Ok(format!("'{}={}'", plain(name)?, plain(version)?))
}

const STRICT: &str = "set -euo pipefail\n";

/// The option every package step passes so that a configured
/// `APT::Get::Assume-Yes` does not answer apt-get's questions. apt-get(8),
/// `-o`: "Set a Configuration Option"; `-y`: "Configuration Item:
/// APT::Get::Assume-Yes". apt.conf(5): "the command line options are
/// applied to override the configuration directives". Not `--assume-no`
/// or `--trivial-only`: they answer no instead of asking.
pub(crate) const ASK: &str = "-o APT::Get::Assume-Yes=false";

/// A package step. apt-get(8): `install` with `pkg=version` selects that
/// version, and `--only-upgrade` upgrades only what is installed already.
/// No `-y`, and [`ASK`] before the command, as the synopsis places
/// options: apt-get shows what it will change and its questions go to
/// the person.
fn package_step(p: &PackageStep, new: bool) -> Result<String, Stop> {
    let to = match (&p.action, &p.to) {
        (PackageAction::Upgrade, Some(to)) => to,
        _ => return Err(stop(TEMPLATE_MISSING)),
    };
    let arg = package_arg(&p.name, to)?;
    // Empty for a package not installed yet.
    if !p.from.is_empty() {
        plain(&p.from)?;
    }
    Ok(if new {
        format!(
            "# {}\n{STRICT}apt-get {ASK} install {arg}\n",
            t::PACKAGE_INSTALL
        )
    } else {
        format!(
            "# {}\n{STRICT}apt-get {ASK} install --only-upgrade {arg}\n",
            t::PACKAGE_UPGRADE
        )
    })
}

/// A unit step. systemctl(1): `restart`, `reload` and `stop` take unit
/// names; `--` ends the options (POSIX Utility Syntax Guidelines,
/// guideline 10), so no name is read as an option.
fn unit_step(u: &UnitStep) -> Result<String, Stop> {
    let verb = match u.action {
        UnitAction::Restart => "restart",
        UnitAction::Reload => "reload",
        UnitAction::Stop => "stop",
        UnitAction::Enable | UnitAction::Disable => return Err(stop(TEMPLATE_MISSING)),
    };
    Ok(format!(
        "{STRICT}systemctl {verb} -- {}\n",
        quoted(&u.name)?
    ))
}

/// A check step: comments only. The check itself is pezate's (a
/// health-check profile is root's file under /etc/pezate), not a command.
fn check_step(c: &CheckStep) -> Result<String, Stop> {
    let what = match (c.kind, &c.name, c.port, &c.profile) {
        (CheckKind::UnitActive, Some(n), None, None) => {
            format!("{} {}", t::CHECK_UNIT_ACTIVE, plain(n)?)
        }
        (CheckKind::UnitInactive, Some(n), None, None) => {
            format!("{} {}", t::CHECK_UNIT_INACTIVE, plain(n)?)
        }
        (CheckKind::Port, None, Some(p), None) => format!("{} {p}", t::CHECK_PORT),
        (CheckKind::ConfigTest, None, None, Some(p)) => {
            format!("{} {}", t::CHECK_PROFILE, plain(p)?)
        }
        _ => return Err(stop(TEMPLATE_MISSING)),
    };
    Ok(format!("# {}\n#   {what}\n", t::CHECK_BY_HAND))
}

/// What a file step writes besides its step file.
struct FileFiles {
    /// `step-N.sh`.
    step: String,
    /// `undo-N.sh`.
    undo: String,
    /// The path of the previous file, kept beside it: replacing steps only.
    keep: Option<String>,
}

/// The names of a file step: its folder and last name (the path split at
/// its last `/`), its temporary and kept names in that folder
/// (`.pezate-<plan_id>-<N>.tmp`, `.pezate-<plan_id>-<N>.before`). Each
/// passes [`is_header_value`], and each name is at most [`MAX_NAME`]
/// bytes. Fixed names, not random ones: the step file checks that the
/// folder is root's and that its group and others cannot write it, so
/// between its checks and its writes only root can make or change a name
/// there; one left by an earlier try stops it.
struct Names {
    parent: String,
    name: String,
    tmp: String,
    keep: String,
}

fn names(plan_id: &str, n: usize, path: &str) -> Result<Names, Stop> {
    plain(path)?;
    let (dir, name) = path.rsplit_once('/').ok_or(stop(MISMATCH))?;
    let parent = if dir.is_empty() { "/" } else { dir };
    let tmp = format!(".pezate-{plan_id}-{n}.tmp");
    let keep = format!(".pezate-{plan_id}-{n}.before");
    for v in [parent, name, tmp.as_str(), keep.as_str()] {
        plain(v)?;
    }
    if [name, tmp.as_str(), keep.as_str()]
        .iter()
        .any(|v| v.len() > MAX_NAME)
    {
        return Err(stop(HEADER_VALUE_REFUSED));
    }
    Ok(Names {
        parent: parent.to_string(),
        name: name.to_string(),
        tmp,
        keep,
    })
}

/// A command line that stops the file with `msg` when it fails.
fn must(cmd: &str, msg: &str) -> String {
    format!("{cmd} || pezate_stop '{msg}'\n")
}

/// The same, for a command too long for one line: the stop goes on the
/// next line (bash(1): a backslash and newline continue the line).
fn must2(cmd: &str, msg: &str) -> String {
    format!("{cmd} \\\n    || pezate_stop '{msg}'\n")
}

/// Lines inside an `if`: four spaces before each.
fn indent(lines: &str) -> String {
    lines.lines().fold(String::new(), |mut o, l| {
        let _ = writeln!(o, "    {l}");
        o
    })
}

/// A `sha256sum -c` line for `hex` and `./<name>` (GNU coreutils manual,
/// md5sum invocation: `--check` reads lines of a hash, two spaces and a
/// name from standard input; `--quiet` prints nothing for a match;
/// `--strict` fails on a badly formed line).
fn sum_check(hex: &str, name: &str) -> String {
    format!("printf '%s  %s\\n' '{hex}' './{name}' | sha256sum -c --quiet --strict -")
}

/// The lines every file step's files start with after their comments: a
/// strict shell, files made readable by their owner only, the C locale
/// (so `cat -v` treats every byte above 127 alike) and the stop function.
fn shell_start(o: &mut String) {
    o.push_str(STRICT);
    o.push_str("umask 077\n");
    o.push_str("export LC_ALL=C\n");
    o.push_str("pezate_stop() { printf '%s\\n' \"$1\" >&2; exit 1; }\n");
}

/// Entering the folder and its checks (steps 1 and 2 of
/// [`file_step_files`]).
fn enter_folder(o: &mut String, parent: &str) {
    o.push_str("# 1. Enter the folder of the file and check that no link is on the way.\n");
    o.push_str(&must(&format!("cd -P -- '{parent}'"), t::NO_FOLDER));
    o.push_str(&must(
        &format!("[ \"$(pwd -P)\" = '{parent}' ]"),
        t::LINK_ON_WAY,
    ));
    o.push_str("# 2. The folder belongs to root, its group and others cannot write it,\n");
    o.push_str("#    and it has no ACL or SELinux label.\n");
    o.push_str(&must("du=$(stat -c '%u' -- .)", t::FOLDER_UNREADABLE));
    o.push_str(&must("[ \"$du\" = 0 ]", t::FOLDER_NOT_ROOT));
    o.push_str(&must("dm=$(stat -c '%a' -- .)", t::FOLDER_UNREADABLE));
    let _ = writeln!(
        o,
        "case \"$dm\" in *[!0-7]*|'') pezate_stop '{}' ;; esac",
        t::FOLDER_UNREADABLE
    );
    o.push_str(&must("[ $(( 0$dm & 022 )) -eq 0 ]", t::FOLDER_WRITABLE));
    o.push_str(&must("dl=$(ls -ld -- .)", t::FOLDER_UNREADABLE));
    let _ = writeln!(
        o,
        "case \"$dl\" in ??????????[+.]*) pezate_stop '{}' ;; esac",
        t::FOLDER_ACL
    );
}

/// The files of a file step: `step-N.sh` and `undo-N.sh`, made from the
/// fixed template below and the checked names and hashes only. The new
/// content is not in them: it is `data/N/content`, which `run.sh` checks
/// against its sha256 and passes as `$PEZATE_DATA/content`.
///
/// `step-N.sh`, run as root by `run.sh`:
///
/// 1. `cd -P` to the file's folder and check that `pwd -P` gives the
///    same path, so no link is on the way (POSIX cd and pwd: `-P` gives
///    the physical path). From here every name is relative to `./`, the
///    folder entered.
/// 2. The folder is root's (`stat -c %u`), its group and others cannot
///    write it (`stat -c %a`, 8-bit arithmetic on the octal digits), and
///    `ls -ld` shows no `+` (another access method, such as an ACL) or
///    `.` (an SELinux context) after its mode (GNU coreutils manual,
///    What information is listed).
/// 3. The file, the temporary name and the kept name are not links; the
///    temporary and kept names are not there.
/// 4. Replacing: the file is a regular file whose sha256 is the one the
///    procedure names (`sha256sum -c`), its owner, group and mode are
///    measured (`stat -c '%u %g %a'`, digits only), it is not executable
///    and has no setuid, setgid or sticky bit (three digits, each even),
///    and `ls -ld` shows no ACL or SELinux label. Creating: nothing is
///    there; the new file will be root's with mode 0644.
/// 5. A trap removes the copy on every exit and on INT, TERM and HUP
///    (bash(1), trap; the signal traps exit themselves). The data file
///    `$PEZATE_DATA/content` must be a regular file (`[ -f ]`, which
///    follows a link, so `[ ! -L ]` first) of the planned size
///    (`stat -c %s`, which does not follow a link), so a FIFO, a device
///    or a link put there before the step neither hangs it nor is
///    opened. Then the new content is copied once, and no more than its
///    planned size (`head -c N`, GNU coreutils manual, head invocation),
///    into the temporary name in the folder: under `umask 077` the new
///    file is mode 0600, and `set -C` (bash(1), set: noclobber; a `>`
///    redirection fails when the name is a regular file already) keeps
///    it from writing into a file there. It is made root's (`chown
///    +0:+0`, as step 7) and checked against the new content's sha256.
///    `$PEZATE_DATA/content` is read there only. Whoever can write the
///    data file between `run.sh`'s check and this copy can still give a
///    different file: `head -c` bounds the copy, so it cannot fill the
///    file system, and the sha256 stops the step; what remains is a
///    FIFO swapped in during that window, which holds the step until the
///    person interrupts it (the trap removes the copy). That person can
///    change `step-N.sh` itself in the same window, which is stronger.
/// 6. First the fixed [`HAND_OFF_FILE_STEP_NOTICE`] is printed (it is
///    also the comment line right under the file's first line). Then the
///    difference (`diff -u`; POSIX diff: exit 1 when they differ,
///    above 1 on an error) or the new content is shown from that copy,
///    through `cat -v` under `LC_ALL=C` (GNU coreutils manual, cat
///    invocation: control characters but tab and newline as `^X`, bytes
///    above 127 as `M-x`), so nothing written reaches the terminal as
///    it is. Then it asks, and only `yes` goes on.
/// 7. The copy gets the measured owner and mode (`chown`, `chmod`); the
///    numbers are given as `+<uid>:+<gid>` (GNU coreutils manual,
///    Disambiguating names and IDs: a `+` makes chown take a number as
///    an ID, never as a user or group name made of digits).
///    Replacing: the previous file is kept as a hard link under the kept
///    name (`ln -T`, which fails when the name exists), then the copy is
///    renamed over the file (`mv -T`; rename(2) replaces the name in one
///    step and follows no link). Creating: the copy is linked to the
///    file's name (`ln -T`, which fails when something appeared there:
///    link(2), `EEXIST`), then its temporary name is removed. The file in
///    place is checked against the new content's sha256.
///
/// Every command that must stop the file on a failure ends in
/// `|| pezate_stop '<text>'`, and no `&&` list is used: bash(1) does not
/// leave on `set -e` for a failure in a `&&` or `||` list but the last
/// command of it.
///
/// `undo-N.sh` makes the same checks 1 and 2, then, replacing: the kept
/// file must be the previous one; when the file is the one pezate wrote,
/// the kept file is renamed back over it (`mv -T`); when it is still the
/// previous one (the step stopped after keeping it), only the kept name
/// is removed; anything else stops. Creating: the file must be the one
/// pezate wrote, and it is removed.
fn file_step_files(plan_id: &str, n: usize, f: &FileStep) -> Result<FileFiles, Stop> {
    let Names {
        parent,
        name,
        tmp,
        keep,
    } = names(plan_id, n, &f.path)?;
    let hex_new = sha256_hex(f.content.as_bytes());
    let before = match &f.before_sha256 {
        Some(h) if plan::is_sha256(h) => h.strip_prefix("sha256:").map(str::to_string),
        Some(_) => return Err(stop(MISMATCH)),
        None => None,
    };
    let path = plain(&f.path)?;
    let undo_name = format!("undo-{n}.sh");
    let keep_path = if parent == "/" {
        format!("/{keep}")
    } else {
        format!("{parent}/{keep}")
    };
    plain(&keep_path)?;

    // step-N.sh
    let mut o = String::new();
    let first = if before.is_some() {
        t::FILE_REPLACE
    } else {
        t::FILE_CREATE
    };
    let _ = writeln!(o, "# {first}");
    let _ = writeln!(o, "# {}", HAND_OFF_FILE_STEP_NOTICE);
    let _ = writeln!(o, "# {}", t::NOT_JUDGED);
    let _ = writeln!(
        o,
        "# Path: {path}   New content: data/{n}/content, SHA-256 {hex_new}, {} bytes",
        f.content.len()
    );
    shell_start(&mut o);
    o.push_str("pezate_show() { cat -v -- \"$@\"; }\n");
    o.push_str("src=\"$PEZATE_DATA/content\"\n");
    o.push_str(&must("command -v diff >/dev/null", t::DIFF_MISSING));
    enter_folder(&mut o, &parent);
    o.push_str("# 3. The file, the temporary name and the kept name are not links;\n");
    o.push_str("#    the temporary and kept names are not there.\n");
    o.push_str(&must(&format!("[ ! -L './{name}' ]"), t::TARGET_LINK));
    o.push_str(&must(&format!("[ ! -e './{tmp}' ]"), t::LEFTOVER_TMP));
    o.push_str(&must(&format!("[ ! -L './{tmp}' ]"), t::LEFTOVER_TMP));
    o.push_str(&must(&format!("[ ! -e './{keep}' ]"), t::LEFTOVER_KEEP));
    o.push_str(&must(&format!("[ ! -L './{keep}' ]"), t::LEFTOVER_KEEP));
    match &before {
        Some(hex_before) => {
            o.push_str("# 4. The file is the one pezate planned for; its owner, group and mode\n");
            o.push_str("#    are measured and kept.\n");
            o.push_str(&must(&format!("[ -f './{name}' ]"), t::NOT_REGULAR));
            o.push_str(&must2(&sum_check(hex_before, &name), t::BEFORE_DIFFERS));
            o.push_str(&must(
                &format!("o=$(stat -c '%u %g %a' -- './{name}')"),
                t::FILE_UNREADABLE,
            ));
            o.push_str("set -- $o\n");
            o.push_str(&must("[ \"$#\" -eq 3 ]", t::FILE_UNREADABLE));
            o.push_str("u=$1; g=$2; m=$3\n");
            let _ = writeln!(
                o,
                "case \"$u\" in *[!0-9]*|'') pezate_stop '{}' ;; esac",
                t::FILE_UNREADABLE
            );
            let _ = writeln!(
                o,
                "case \"$g\" in *[!0-9]*|'') pezate_stop '{}' ;; esac",
                t::FILE_UNREADABLE
            );
            let _ = writeln!(
                o,
                "case \"$m\" in [0246][0246][0246]) ;; *) pezate_stop '{}' ;; esac",
                t::EXEC_MODE
            );
            o.push_str(&must(
                &format!("fl=$(ls -ld -- './{name}')"),
                t::FILE_UNREADABLE,
            ));
            let _ = writeln!(
                o,
                "case \"$fl\" in ??????????[+.]*) pezate_stop '{}' ;; esac",
                t::FILE_ACL
            );
        }
        None => {
            o.push_str("# 4. Nothing is there yet; the new file will be root's, mode 0644.\n");
            o.push_str(&must(&format!("[ ! -e './{name}' ]"), t::EXISTS_ALREADY));
            o.push_str("u=0; g=0; m=0644\n");
        }
    }
    o.push_str("# 5. Copy the new content once into the folder, readable by root only,\n");
    o.push_str("#    and check the copy. The copy goes on any exit before it is in place.\n");
    let _ = writeln!(o, "pezate_clean() {{ rm -f -- './{tmp}'; }}");
    o.push_str("trap pezate_clean EXIT\n");
    o.push_str("trap 'pezate_clean; exit 1' INT TERM HUP\n");
    let size = f.content.len();
    o.push_str(&must("[ ! -L \"$src\" ]", t::DATA_NOT_REGULAR));
    o.push_str(&must("[ -f \"$src\" ]", t::DATA_NOT_REGULAR));
    o.push_str(&must("ds=$(stat -c '%s' -- \"$src\")", t::DATA_UNREADABLE));
    o.push_str(&must(&format!("[ \"$ds\" = {size} ]"), t::DATA_SIZE));
    o.push_str(&must(
        &format!("(set -C; head -c {size} -- \"$src\" >'./{tmp}')"),
        t::COPY_FAILED,
    ));
    o.push_str(&must(&format!("chown -- +0:+0 './{tmp}'"), t::COPY_FAILED));
    o.push_str(&must2(&sum_check(&hex_new, &tmp), t::COPY_DIFFERS));
    o.push_str("# 6. Show what will be written, from the copy, with control characters\n");
    o.push_str("#    made visible, and ask.\n");
    // The notice first, before anything of the content. It holds an
    // apostrophe, so it is in double quotes, where it has nothing bash
    // expands (a test of pezate-render checks it).
    let _ = writeln!(o, "printf '%s\\n' \"{}\"", HAND_OFF_FILE_STEP_NOTICE);
    if before.is_some() {
        let _ = writeln!(
            o,
            "printf '%s %s\\n' '{}' '{hex_new}'",
            t::NEW_CONTENT_SHA256
        );
        o.push_str(&must2(
            &format!("{{ diff -u -- './{name}' './{tmp}' || [ $? -eq 1 ]; }} | pezate_show"),
            t::SHOW_FAILED,
        ));
    } else {
        let _ = writeln!(o, "printf '%s %s\\n' '{}' '{hex_new}'", t::NEW_FILE_SHA256);
        o.push_str(&must(
            &format!("pezate_show './{tmp}'"),
            t::SHOW_CONTENT_FAILED,
        ));
    }
    let _ = writeln!(o, "printf '%s ' '{}'", t::ASK);
    o.push_str(&must("read -r a", t::NOT_WRITTEN));
    o.push_str(&must("[ \"$a\" = yes ]", t::NOT_WRITTEN));
    o.push_str("# 7. Give the copy its owner and mode, then put it in place.\n");
    o.push_str(&must(
        &format!("chown -- \"+$u:+$g\" './{tmp}'"),
        t::SET_FAILED,
    ));
    o.push_str(&must(&format!("chmod -- \"$m\" './{tmp}'"), t::SET_FAILED));
    if before.is_some() {
        o.push_str(&must(
            &format!("ln -T -- './{name}' './{keep}'"),
            t::KEEP_FAILED,
        ));
        o.push_str(&must(
            &format!("mv -T -- './{tmp}' './{name}'"),
            &format!("{} {keep_path}, {}", t::MV_FAILED, t::MV_FAILED_END),
        ));
    } else {
        o.push_str(&must(
            &format!("ln -T -- './{tmp}' './{name}'"),
            t::APPEARED,
        ));
        o.push_str(&must(&format!("rm -f -- './{tmp}'"), t::RM_TMP_FAILED));
    }
    o.push_str("trap - EXIT INT TERM HUP\n");
    o.push_str(&must2(
        &sum_check(&hex_new, &name),
        &format!("{} sudo bash ./{undo_name}", t::PLACED_DIFFERS),
    ));
    if before.is_some() {
        let _ = writeln!(
            o,
            "printf '%s\\n' '{} {keep_path}{} sudo bash ./{undo_name}'",
            t::WRITTEN_KEPT,
            t::WRITTEN_KEPT_END
        );
    } else {
        let _ = writeln!(
            o,
            "printf '%s\\n' '{} sudo bash ./{undo_name}'",
            t::WRITTEN_NEW
        );
    }
    let step = o;

    // undo-N.sh
    let mut u = String::new();
    match &before {
        Some(_) => {
            let _ = writeln!(u, "# {}", t::UNDO_REPLACE);
            let _ = writeln!(u, "# Path: {path}   Kept previous file: {keep_path}");
        }
        None => {
            let _ = writeln!(u, "# {}", t::UNDO_CREATE);
            let _ = writeln!(u, "# Path: {path}");
        }
    }
    shell_start(&mut u);
    enter_folder(&mut u, &parent);
    match &before {
        Some(hex_before) => {
            u.push_str("# 3. The kept file is the previous one.\n");
            u.push_str(&must(&format!("[ ! -L './{name}' ]"), t::TARGET_LINK));
            u.push_str(&must(&format!("[ -f './{name}' ]"), t::NOT_REGULAR));
            u.push_str(&must(&format!("[ ! -L './{keep}' ]"), t::UNDO_KEEP_MISSING));
            u.push_str(&must(&format!("[ -f './{keep}' ]"), t::UNDO_KEEP_MISSING));
            u.push_str(&must2(&sum_check(hex_before, &keep), t::UNDO_KEEP_DIFFERS));
            u.push_str("# 4. The file is the one pezate wrote: put the previous file back.\n");
            let _ = writeln!(u, "if {} >/dev/null 2>&1; then", sum_check(&hex_new, &name));
            u.push_str(&indent(&must(
                &format!("mv -T -- './{keep}' './{name}'"),
                t::UNDO_MV_FAILED,
            )));
            u.push_str(&indent(&must2(
                &sum_check(hex_before, &name),
                t::UNDO_PLACED_DIFFERS,
            )));
            let _ = writeln!(u, "    printf '%s\\n' '{}'", t::UNDO_PUT_BACK);
            u.push_str("    exit 0\nfi\n");
            u.push_str("# 5. Else the file must still be the previous one (the step stopped\n");
            u.push_str("#    after keeping it): only the kept name goes.\n");
            u.push_str(&must2(&sum_check(hex_before, &name), t::UNDO_CHANGED));
            u.push_str(&must(
                &format!("rm -f -- './{keep}'"),
                t::UNDO_RM_KEEP_FAILED,
            ));
            let _ = writeln!(u, "printf '%s\\n' '{}'", t::UNDO_NEVER_REPLACED);
        }
        None => {
            u.push_str("# 3. The file is the one pezate wrote.\n");
            u.push_str(&must(&format!("[ ! -L './{name}' ]"), t::TARGET_LINK));
            u.push_str(&must(&format!("[ -f './{name}' ]"), t::UNDO_NOTHING));
            u.push_str(&must2(&sum_check(&hex_new, &name), t::UNDO_CHANGED));
            u.push_str("# 4. Remove it.\n");
            u.push_str(&must(&format!("rm -f -- './{name}'"), t::UNDO_RM_FAILED));
            u.push_str(&must(&format!("[ ! -e './{name}' ]"), t::UNDO_RM_FAILED));
            let _ = writeln!(u, "printf '%s\\n' '{}'", t::UNDO_REMOVED);
        }
    }
    Ok(FileFiles {
        step,
        undo: u,
        keep: before.map(|_| keep_path),
    })
}

/// The file steps' checks, made here whatever the executor said: each
/// path not a refused place ([`PATH_REFUSED`]); the configuration now
/// (`config`, the bytes of `/etc/pezate/pezate.toml`, empty when it is
/// missing; `None` when it cannot be read) parsed ([`CONFIG_UNREADABLE`])
/// and the one the executor stored the hand-off under ([`CONFIG_STALE`]);
/// each path allowed by its `allow.file_paths`, measured with the
/// executor's own function ([`PATH_REFUSED`]); each new content
/// ([`CONTENT_REFUSED`]). The executor's reasons and causes decide
/// nothing here.
fn check_file_steps(
    f: &HandOffFetched,
    steps: &[&FileStep],
    config: Option<&[u8]>,
) -> Result<(), Stop> {
    if steps.iter().any(|s| plan::paths::refused(&s.path)) {
        return Err(stop(PATH_REFUSED));
    }
    let bytes = config.ok_or(stop(CONFIG_UNREADABLE))?;
    let cfg = pezate_config::parse(bytes).map_err(|_| stop(CONFIG_UNREADABLE))?;
    let now = plan::config_hash::sha256(bytes);
    match f.config_sha256.as_deref() {
        Some(h) if plan::is_sha256(h) && h == now => {}
        _ => return Err(stop(CONFIG_STALE)),
    }
    if !steps
        .iter()
        .all(|s| pezate_exec::allowed_file_target(&cfg.allow.file_paths, &s.path))
    {
        return Err(stop(PATH_REFUSED));
    }
    if !steps.iter().all(|s| is_hand_off_content(&s.content)) {
        return Err(stop(CONTENT_REFUSED));
    }
    Ok(())
}

/// The fixed body of `run.sh` for these steps, each with the files it
/// uses (its own file first) and their sha256 as hex.
///
/// - It moves to the folder that holds it, so the files checked and run
///   are the ones beside it whatever folder it is started from. bash(1):
///   when bash runs a file of commands, `$0` is that file's name as given.
///   A name without `/` (bash may then have found it on `PATH`) or not
///   ending in `/run.sh` stops it; `${0%run.sh}` (bash(1), Parameter
///   Expansion, remove the shortest matching suffix) is the folder part,
///   and `cd -P --` goes there with no link left in `$PWD`.
/// - Each step's files are checked with `sha256sum -c -` (GNU coreutils
///   manual: lines of a hash, two spaces and a name, read from standard
///   input) against the digests written here, from a here-document whose
///   delimiter is quoted, so nothing in it is expanded (bash(1), Here
///   Documents). A file that differs stops `run.sh` before that step.
/// - A file step's files are its own and `data/N/content`, its new
///   content. After the last step, the previous files the file steps
///   kept (`kept`) are listed, to remove once the person decides not to
///   put them back.
/// - Each step runs with `bash` as its own process, its `PEZATE_DATA` set
///   to its own data folder, under `env -u BASH_ENV -u ENV` (GNU coreutils
///   manual, env: `-u` removes a variable): bash(1) reads the file named
///   by `BASH_ENV` before a non-interactive script, and by `ENV` in POSIX
///   mode. The first step that fails stops the rest.
fn run_body(snapshot: bool, steps: &[(usize, Vec<(String, String)>)], kept: &[String]) -> String {
    let mut o = String::new();
    o.push_str("set -euo pipefail\n");
    o.push_str("case \"$0\" in\n");
    o.push_str("    */run.sh) ;;\n");
    o.push_str("    *)\n");
    let _ = writeln!(o, "        printf '%s\\n' '{}' >&2", t::RUN_BY_PATH);
    o.push_str("        exit 1\n        ;;\nesac\n");
    o.push_str("cd -P -- \"${0%run.sh}\" || exit 1\n");
    if snapshot {
        let _ = writeln!(o, "# {}", t::NO_SNAPSHOT);
    }
    o.push_str("pezate_check() {\n");
    o.push_str("    if ! sha256sum -c -; then\n");
    let _ = writeln!(
        o,
        "        printf 'Step %s %s\\n' \"$1\" '{}' >&2",
        t::STEP_CHANGED
    );
    o.push_str("        exit 1\n    fi\n}\n");
    o.push_str("pezate_step() {\n");
    o.push_str(
        "    if ! env -u BASH_ENV -u ENV PEZATE_DATA=\"$PWD/data/$1\" bash \"./step-$1.sh\"; then\n",
    );
    let _ = writeln!(
        o,
        "        printf 'Step %s %s\\n' \"$1\" '{}' >&2",
        t::STEP_FAILED
    );
    o.push_str("        exit 1\n    fi\n}\n");
    for (n, files) in steps {
        let _ = writeln!(o, "pezate_check {n} <<'PEZATE_SUMS'");
        for (name, hex) in files {
            let _ = writeln!(o, "{hex}  {name}");
        }
        o.push_str("PEZATE_SUMS\n");
        let _ = writeln!(o, "pezate_step {n}");
    }
    let _ = writeln!(o, "printf '%s\\n' '{}'", t::ALL_STEPS_RAN);
    if !kept.is_empty() {
        let _ = writeln!(o, "printf '%s\\n' '{}'", t::KEPT_FILES);
        for k in kept {
            let _ = writeln!(o, "printf '%s\\n' '    {k}'");
        }
    }
    o
}

/// What the planner's model wrote, for `reference.txt`: printable ASCII
/// and newlines as they are, a backslash doubled, every other character
/// as a visible escape (never dropped, so that what a person reads shows
/// where it differs from what was stored). Each of its lines, once
/// escaped, starts with [`text::REFERENCE_PREFIX`] (an empty one is the
/// prefix without its space), so none can look like a line of pezate's
/// own; [`text::REFERENCE_NOTE`] says so under the heading.
fn reference(proc: &Procedure) -> String {
    let mut o = format!("{}\n", text::REFERENCE);
    if let Some(e) = &proc.explain {
        let _ = writeln!(o, "{}", text::REFERENCE_NOTE);
        o.push('\n');
        for line in e.split('\n') {
            let line = pezate_render::ident(line);
            if line.is_empty() {
                o.push_str(text::REFERENCE_PREFIX.trim_end());
            } else {
                o.push_str(text::REFERENCE_PREFIX);
                o.push_str(&line);
            }
            o.push('\n');
        }
    }
    o
}

/// Check the executor's answer to `hand_off` for `wanted` and make the
/// files. `config` is the configuration file now
/// ([`crate::status::config::read_current`]: empty bytes when there is
/// none, `None` when it cannot be read); it is used only for file steps
/// ([`check_file_steps`]). Nothing is written here.
pub fn build(f: &HandOffFetched, wanted: &str, config: Option<&[u8]>) -> Result<Files, Stop> {
    // Who and what: the id asked for, the hash measured here, the strict
    // form of the procedure.
    if f.plan_id != wanted || !plan::is_plan_id(wanted) {
        return Err(stop(MISMATCH));
    }
    if plan::hash_bytes(f.plan.as_bytes()) != f.plan_hash {
        return Err(stop(MISMATCH));
    }
    let proc = plan::parse(f.plan.as_bytes()).map_err(|_| stop(MISMATCH))?;
    if proc.plan_id != f.plan_id || proc.expires_at != f.expires_at {
        return Err(stop(MISMATCH));
    }
    match f.format.as_str() {
        "deb" => {}
        "rpm" => return Err(stop(TEMPLATE_MISSING)),
        _ => return Err(stop(MISMATCH)),
    }
    if !f.scripts.is_empty() {
        return Err(stop(TEMPLATE_MISSING));
    }
    // The executor's findings: codes from the closed list, values that
    // may go into a line.
    if f.reasons.is_empty()
        || !f.reasons.iter().all(|r| REASONS.contains(&r.as_str()))
        || !f.causes.iter().all(|c| is_code(c))
    {
        return Err(stop(MISMATCH));
    }
    for v in [
        &proc.plan_id,
        &proc.host_id,
        &proc.created_at,
        &proc.expires_at,
        &f.plan_hash,
    ] {
        plain(v)?;
    }
    for p in &f.outside_scope {
        plain(p)?;
    }
    for p in &f.new_packages {
        package_arg(&p.name, &p.version)?;
    }
    // The step files, each value checked as it is placed.
    let is_new = |name: &str| f.new_packages.iter().any(|p| p.name == name);
    let mut steps: Vec<(usize, String)> = Vec::new();
    // The file steps, made after their own checks below.
    let mut file_steps: Vec<(usize, &FileStep)> = Vec::new();
    let mut snapshot = false;
    for (i, s) in proc.steps.iter().enumerate() {
        let body = match s {
            Step::Snapshot {} => {
                snapshot = true;
                continue;
            }
            Step::Package(p) => package_step(p, is_new(&p.name))?,
            Step::Unit(u) => unit_step(u)?,
            Step::Check(c) => check_step(c)?,
            Step::File(fs) => {
                file_steps.push((i, fs));
                String::new()
            }
            Step::LevelB(_) | Step::SshdOption(_) | Step::Sysctl(_) | Step::ModuleBlock(_) => {
                return Err(stop(TEMPLATE_MISSING))
            }
        };
        steps.push((i, body));
    }
    // The plan model's rules, as for any procedure shown.
    plan::validate(
        &proc,
        &plan::Context {
            format: pezate_pkgver::Format::Deb,
        },
    )
    .map_err(|_| stop(MISMATCH))?;
    // A new package a step names is that upgrade step's target. One no
    // step names is pulled in by the update, as the executor's own
    // resolution found it: it is listed in the head, and no step of its
    // own installs it.
    for p in &f.new_packages {
        let named: Vec<&plan::PackageStep> = proc
            .steps
            .iter()
            .filter_map(|s| match s {
                Step::Package(ps) if ps.name == p.name => Some(ps),
                _ => None,
            })
            .collect();
        let target = named.iter().any(|ps| {
            ps.action == PackageAction::Upgrade && ps.to.as_deref() == Some(p.version.as_str())
        });
        if !named.is_empty() && !target {
            return Err(stop(MISMATCH));
        }
    }
    if steps.is_empty() {
        return Err(stop(MISMATCH));
    }
    // The file steps: measured here again, then made.
    let mut made: Vec<(usize, FileFiles, Vec<u8>)> = Vec::new();
    if !file_steps.is_empty() {
        let only: Vec<&FileStep> = file_steps.iter().map(|(_, fs)| *fs).collect();
        check_file_steps(f, &only, config)?;
        for (i, fs) in &file_steps {
            let ff = file_step_files(&proc.plan_id, *i, fs)?;
            made.push((*i, ff, fs.content.as_bytes().to_vec()));
        }
        for (i, body) in &mut steps {
            if let Some((_, ff, _)) = made.iter().find(|(n, _, _)| n == i) {
                *body = ff.step.clone();
            }
        }
    }
    // The files inside the restore scope that the executor cannot write,
    // for the head: the file steps' paths not listed outside.
    let helper_paths: Vec<String> = if f.reasons.iter().any(|r| r == EXECUTOR_CANNOT_WRITE) {
        file_steps
            .iter()
            .map(|(_, fs)| fs.path.clone())
            .filter(|p| !f.outside_scope.contains(p))
            .collect()
    } else {
        Vec::new()
    };

    let new_packages: Vec<(String, String)> = f
        .new_packages
        .iter()
        .map(|p| (p.name.clone(), p.version.clone()))
        .collect();
    let details: Vec<(String, String)> = f
        .details
        .iter()
        .map(|d| (d.cause.clone(), d.detail.clone()))
        .collect();
    let head = text::head_lines(&text::Head {
        plan_id: &proc.plan_id,
        host_id: &proc.host_id,
        plan_hash: &f.plan_hash,
        created_at: &proc.created_at,
        expires_at: &proc.expires_at,
        reasons: &f.reasons,
        causes: &f.causes,
        details: &details,
        outside_scope: &f.outside_scope,
        helper_paths: &helper_paths,
        new_packages: &new_packages,
    });
    let mut run = String::new();
    for l in &head {
        let _ = writeln!(run, "# {l}");
    }
    if !made.is_empty() {
        let _ = writeln!(run, "# {}", t::NOT_JUDGED);
        let _ = writeln!(run, "# {}", t::XATTRS_MEASURED);
    }
    run.push('\n');
    // Each step's file and its digest, then its data file.
    let sums: Vec<(usize, Vec<(String, String)>)> = steps
        .iter()
        .map(|(n, body)| {
            let mut files = vec![(format!("step-{n}.sh"), sha256_hex(body.as_bytes()))];
            if let Some((_, _, content)) = made.iter().find(|(i, _, _)| i == n) {
                files.push((format!("data/{n}/content"), sha256_hex(content)));
            }
            (*n, files)
        })
        .collect();
    let kept: Vec<String> = made
        .iter()
        .filter_map(|(_, ff, _)| ff.keep.clone())
        .collect();
    run.push_str(&run_body(snapshot, &sums, &kept));

    let mut entries = vec![Entry::File("run.sh".into(), run.into_bytes())];
    for (n, body) in &steps {
        entries.push(Entry::File(
            format!("step-{n}.sh"),
            body.clone().into_bytes(),
        ));
    }
    if !made.is_empty() {
        entries.push(Entry::Dir("data".into()));
    }
    for (n, ff, content) in &made {
        entries.push(Entry::Dir(format!("data/{n}")));
        entries.push(Entry::File(format!("data/{n}/content"), content.clone()));
        entries.push(Entry::File(
            format!("undo-{n}.sh"),
            ff.undo.clone().into_bytes(),
        ));
    }
    entries.push(Entry::File(
        "reference.txt".into(),
        reference(&proc).into_bytes(),
    ));
    // The files written must be plain ASCII, but a file step's new
    // content: its bytes are the procedure's, checked with
    // [`is_hand_off_content`], and it is only read by `head`.
    for e in &entries {
        if let Entry::File(p, b) = e {
            if p.starts_with("data/") {
                continue;
            }
            if !b.iter().all(|c| *c == b'\n' || (0x20..0x7f).contains(c)) {
                return Err(stop(HEADER_VALUE_REFUSED));
            }
        }
    }
    let mut sums = String::new();
    for e in &entries {
        if let Entry::File(p, b) = e {
            let _ = writeln!(sums, "{}  {p}", sha256_hex(b));
        }
    }
    entries.push(Entry::File("SHA256SUMS".into(), sums.into_bytes()));
    let run_sh_sha256 = entries
        .first()
        .and_then(|e| match e {
            Entry::File(_, b) => Some(sha256_hex(b)),
            Entry::Dir(_) => None,
        })
        .unwrap_or_default();
    Ok(Files {
        plan_id: proc.plan_id,
        entries,
        run_sh_sha256,
    })
}

/// `<dir>` as given: 1 to 4096 bytes of `[A-Za-z0-9._/-]`, not starting
/// with `-`, no `..` component. It is shown on the screen in single
/// quotes, so these characters keep it one literal word.
pub fn check_dest(dest: &str) -> Result<(), Stop> {
    let ok = (1..=MAX_DEST).contains(&dest.len())
        && !dest.starts_with('-')
        && dest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
        && !dest.split('/').any(|c| c == "..");
    if ok {
        Ok(())
    } else {
        Err(stop(DEST_UNSAFE))
    }
}

/// Open `<dir>` without following any link on the way, and check it: a
/// folder owned by `uid` (the real user) or root, that neither its group
/// nor others can write.
fn open_dest(dest: &str, uid: u32) -> Result<OwnedFd, Stop> {
    check_dest(dest)?;
    let walk = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let start = if dest.starts_with('/') { "/" } else { "." };
    let mut fd = rustix::fs::openat(rustix::fs::CWD, start, walk, Mode::empty())
        .map_err(|_| stop(DEST_UNSAFE))?;
    for c in dest.split('/').filter(|c| !c.is_empty() && *c != ".") {
        fd = rustix::fs::openat(&fd, c, walk, Mode::empty()).map_err(|_| stop(DEST_UNSAFE))?;
    }
    let st = rustix::fs::fstat(&fd).map_err(|_| stop(DEST_UNSAFE))?;
    let is_dir = (st.st_mode & 0o170_000) == 0o040_000;
    if !is_dir || (st.st_uid != uid && st.st_uid != 0) || st.st_mode & 0o022 != 0 {
        return Err(stop(DEST_UNSAFE));
    }
    Ok(fd)
}

/// The checks of [`write`] that need nothing fetched, made before the
/// hand-off is fetched (each fetch is an event in the executor's audit
/// log, so a refused export should not cost one): the plan id, `<dest>`
/// as [`open_dest`] checks it, and no `<dest>/<plan_id>` yet, a link
/// included. [`write`] checks all of it again when it writes.
pub fn check_before_fetch(dest: &str, plan_id: &str, uid: u32) -> Result<(), Stop> {
    if !plan::is_plan_id(plan_id) {
        return Err(stop("bad_plan_id"));
    }
    let base = open_dest(dest, uid)?;
    match rustix::fs::statat(&base, plan_id, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Err(stop(DEST_EXISTS)),
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(_) => Err(stop(DEST_UNSAFE)),
    }
}

/// The uid whose folders [`write`] accepts besides root's: the owner of
/// a file inside `/proc/self`. proc_pid(5): "The files inside each
/// /proc/pid directory are normally owned by the effective user and
/// effective group ID of the process", and by root when the process is
/// not dumpable.
///
/// This is the effective uid, not the real one. The `pezate` command is
/// not installed set-user-ID, so the two are the same: the person's own
/// uid, or 0 under sudo (both). Were they ever to differ, the effective
/// uid is the one that owns the files this command creates, so the check
/// still asks that the folder belongs to whoever owns what is written
/// (or to root). A process that is not dumpable sees root here, which
/// only narrows the check to root's folders.
pub fn process_uid() -> Result<u32, Stop> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self/stat")
        .map(|m| m.uid())
        .map_err(|_| stop(DEST_UNSAFE))
}

/// What was created, to remove on a failure.
struct Made {
    dirs: Vec<(String, OwnedFd)>,
    created: Vec<(String, bool)>,
}

impl Made {
    fn parent(&self, path: &str) -> Option<(&OwnedFd, String)> {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let fd = self.dirs.iter().find(|(d, _)| d == dir).map(|(_, fd)| fd)?;
        Some((fd, name.to_string()))
    }

    fn make(&mut self, e: &Entry) -> Result<(), Stop> {
        let fail = |_| stop(WRITE_FAILED);
        match e {
            Entry::Dir(p) => {
                let (parent, name) = self.parent(p).ok_or(stop(WRITE_FAILED))?;
                rustix::fs::mkdirat(parent, name.as_str(), Mode::from_raw_mode(0o700))
                    .map_err(fail)?;
                // Noted as soon as it exists, so that a failure to open
                // it removes it too.
                let opened = rustix::fs::openat(
                    parent,
                    name.as_str(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                );
                self.created.push((p.clone(), true));
                let fd = opened.map_err(fail)?;
                rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(fail)?;
                self.dirs.push((p.clone(), fd));
            }
            Entry::File(p, bytes) => {
                let (parent, name) = self.parent(p).ok_or(stop(WRITE_FAILED))?;
                let fd = rustix::fs::openat(
                    parent,
                    name.as_str(),
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(fail)?;
                self.created.push((p.clone(), false));
                rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o600)).map_err(fail)?;
                let mut file = std::fs::File::from(fd);
                file.write_all(bytes).map_err(|_| stop(WRITE_FAILED))?;
                file.sync_all().map_err(|_| stop(WRITE_FAILED))?;
            }
        }
        Ok(())
    }

    /// Remove what was created, the last first.
    fn undo(&self) {
        for (p, dir) in self.created.iter().rev() {
            if let Some((parent, name)) = self.parent(p) {
                let flags = if *dir {
                    AtFlags::REMOVEDIR
                } else {
                    AtFlags::empty()
                };
                let _ = rustix::fs::unlinkat(parent, name.as_str(), flags);
            }
        }
    }
}

/// Write `files` into a new folder `<dest>/<plan_id>/`, checking `dest`
/// first (owned by `uid` or root, written by its owner only, no link on
/// the way). On a failure part way, what was created is removed. Gives
/// the folder written, as `<dest>/<plan_id>`.
pub fn write(dest: &str, files: &Files, uid: u32) -> Result<String, Stop> {
    let base = open_dest(dest, uid)?;
    if !plan::is_plan_id(&files.plan_id) {
        return Err(stop(MISMATCH));
    }
    let id = files.plan_id.as_str();
    match rustix::fs::mkdirat(&base, id, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        Err(rustix::io::Errno::EXIST) => return Err(stop(DEST_EXISTS)),
        Err(_) => return Err(stop(DEST_UNSAFE)),
    }
    let top = rustix::fs::openat(
        &base,
        id,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    );
    let top = match top {
        Ok(fd) => fd,
        Err(_) => {
            let _ = rustix::fs::unlinkat(&base, id, AtFlags::REMOVEDIR);
            return Err(stop(WRITE_FAILED));
        }
    };
    let mut made = Made {
        dirs: vec![(String::new(), top)],
        created: Vec::new(),
    };
    let r = rustix::fs::fchmod(made.dirs[0].1.as_fd(), Mode::from_raw_mode(0o700))
        .map_err(|_| stop(WRITE_FAILED))
        .and_then(|()| files.entries.iter().try_for_each(|e| made.make(e)));
    if let Err(e) = r {
        made.undo();
        let _ = rustix::fs::unlinkat(&base, id, AtFlags::REMOVEDIR);
        return Err(e);
    }
    Ok(folder_of(dest, id))
}

/// Why [`export`] wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failed {
    /// One of the checks of this module refused, with its code.
    Refused(Stop),
    /// The fetch itself failed (the executor refused, or it could not
    /// be reached): its error line, as it came.
    Fetch(String),
}

/// `pezate hand-off <plan_id> --out <dest>` from start to end, for the
/// command and for the dashboard alike (one writer): the checks that
/// need nothing fetched ([`check_before_fetch`], so that a refused
/// export is no fetch and no audit event), then `fetch` once (the
/// `hand_off` request), `config` (the bytes of the configuration now),
/// [`build`] and [`write`]. Gives the folder written and the files.
/// Nothing is written unless every check passed.
pub fn export(
    dest: &str,
    plan_id: &str,
    uid: u32,
    fetch: impl FnOnce() -> Result<HandOffFetched, String>,
    config: impl FnOnce() -> Option<Vec<u8>>,
) -> Result<(String, Files), Failed> {
    check_before_fetch(dest, plan_id, uid).map_err(Failed::Refused)?;
    let fetched = fetch().map_err(Failed::Fetch)?;
    let config = config();
    let files = build(&fetched, plan_id, config.as_deref()).map_err(Failed::Refused)?;
    let folder = write(dest, &files, uid).map_err(Failed::Refused)?;
    Ok((folder, files))
}

/// The folder [`write`] creates for `plan_id` under `dest`, as it names
/// it: `<dest>/<plan_id>`, without a doubled `/`.
pub fn folder_of(dest: &str, plan_id: &str) -> String {
    let dest = dest.trim_end_matches('/');
    if dest.is_empty() {
        format!("/{plan_id}")
    } else {
        format!("{dest}/{plan_id}")
    }
}

/// What the screen shows after writing: where, the hash of `run.sh`, and
/// how to check and run it, from the folder written (checked by
/// [`check_dest`], so it is one literal word in single quotes).
pub fn screen(folder: &str, files: &Files) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{}", text::TITLE);
    let _ = writeln!(o, "{} {}", t::WRITTEN_TO, pezate_render::ident(folder));
    let _ = writeln!(o, "{} {}", t::RUN_SH_SHA256, files.run_sh_sha256);
    let _ = writeln!(o, "cd '{}'", pezate_render::ident(folder));
    let _ = writeln!(o, "{}", text::CHECK_FILES);
    let _ = writeln!(o, "{}", text::RUN_IT);
    o
}

#[cfg(test)]
#[path = "hand_off_tests.rs"]
mod tests;
