// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The accounts, read from `/etc/passwd` and `/etc/group` only (no NSS).
//!
//! Formats from passwd(5) (`name:password:UID:GID:GECOS:directory:shell`)
//! and group(5) (`group_name:password:GID:user_list`, the list separated
//! by commas).

use crate::{SETUP_HOME, SETUP_SHELL, SETUP_USER, SYSTEM_IDS};

/// One line of `/etc/passwd`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswdEntry<'a> {
    /// Login name.
    pub name: &'a str,
    /// Numeric user id.
    pub uid: u32,
    /// Numeric primary group id.
    pub gid: u32,
    /// Home directory.
    pub home: &'a str,
    /// Login shell.
    pub shell: &'a str,
}

/// One line of `/etc/group`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupEntry<'a> {
    /// Group name.
    pub name: &'a str,
    /// Numeric group id.
    pub gid: u32,
    /// The members listed (supplementary members).
    pub members: Vec<&'a str>,
}

fn id(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn passwd_line(l: &str) -> Result<PasswdEntry<'_>, &str> {
    let f: Vec<&str> = l.split(':').collect();
    match f.as_slice() {
        [name, _pw, uid, gid, _gecos, home, shell] => Ok(PasswdEntry {
            name,
            uid: id(uid).ok_or(l)?,
            gid: id(gid).ok_or(l)?,
            home,
            shell,
        }),
        _ => Err(l),
    }
}

fn group_line(l: &str) -> Result<GroupEntry<'_>, &str> {
    let f: Vec<&str> = l.split(':').collect();
    match f.as_slice() {
        [name, _pw, gid, list] => Ok(GroupEntry {
            name,
            gid: id(gid).ok_or(l)?,
            members: list.split(',').filter(|m| !m.is_empty()).collect(),
        }),
        _ => Err(l),
    }
}

/// Each non-empty line of `text` with its number (from 1, counting the
/// empty lines too), parsed by `parse`. The number is this counter's,
/// never anything read from the line.
fn numbered<'a, T>(
    text: &'a str,
    parse: fn(&'a str) -> Result<T, &'a str>,
) -> Vec<(usize, Result<T, &'a str>)> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.is_empty())
        .map(|(i, l)| (i + 1, parse(l)))
        .collect()
}

/// The lines of `/etc/passwd` that have the passwd(5) form. Lines that do
/// not (comments, `+` lines of old NIS setups, broken lines) are returned
/// as `Err` so that callers can refuse them where it matters.
pub fn passwd(text: &str) -> Vec<Result<PasswdEntry<'_>, &str>> {
    numbered(text, passwd_line)
        .into_iter()
        .map(|(_, r)| r)
        .collect()
}

/// The lines of `/etc/group` that have the group(5) form (others `Err`).
pub fn group(text: &str) -> Vec<Result<GroupEntry<'_>, &str>> {
    numbered(text, group_line)
        .into_iter()
        .map(|(_, r)| r)
        .collect()
}

/// The account file a refused line is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountFile {
    /// `/etc/passwd`.
    Passwd,
    /// `/etc/group`.
    Group,
}

impl AccountFile {
    /// The fixed path shown (the installed one, whatever path was read).
    pub fn path(self) -> &'static str {
        match self {
            AccountFile::Passwd => "/etc/passwd",
            AccountFile::Group => "/etc/group",
        }
    }
}

/// What is wrong with a refused line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineFault {
    /// Not the passwd(5) or group(5) form: another number of fields, or
    /// an id that is not a decimal number.
    Malformed,
    /// A second line with the name or the id of `pezate-setup` (the user
    /// or its group).
    Duplicate,
    /// A second passwd line with the name of the person sudo named
    /// ([`check_person_unique`]).
    PersonDuplicate,
}

/// The start of the line shown for a refused account line; the line
/// number (this launcher's own count, from 1) follows.
pub const ACCOUNT_LINE_PREFIX: &str = "pezate-setup-root: line ";
/// Between the line number and the file ([`AccountFile::path`]).
pub const ACCOUNT_LINE_OF: &str = " of ";
/// The end of the line for [`LineFault::Malformed`].
pub const ACCOUNT_LINE_MALFORMED: &str = " does not have the passwd(5) or group(5) form (for \
     example a comment, a + line of old NIS setups, or a broken line), so the system user \
     pezate-setup cannot be checked; nothing was written. Fix or remove that line, then run \
     the setup again.";
/// The end of the line for [`LineFault::Duplicate`].
pub const ACCOUNT_LINE_DUPLICATE: &str = " repeats the name or the id of the system user or \
     group pezate-setup; nothing was written. Remove the second entry, then run the setup \
     again.";

/// The end of the line for [`LineFault::PersonDuplicate`].
pub const ACCOUNT_LINE_PERSON_DUPLICATE: &str = " repeats the user name of the person who ran \
     the setup through sudo, which usermod(8) and the login look up by name; nothing was \
     written. Remove the second entry, then run the setup again.";

/// Why [`check_setup_user_at`] refused: the code, and the line that
/// stopped it when one did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupUserRefusal {
    /// `setup_user_invalid`.
    pub code: &'static str,
    /// The file, the line number (from 1) and what is wrong there.
    pub at: Option<(AccountFile, usize, LineFault)>,
}

impl SetupUserRefusal {
    /// The one line shown for [`SetupUserRefusal::at`]: fixed text with
    /// the line number and the fixed path only, never anything read from
    /// the line (not the name).
    pub fn line(&self) -> Option<String> {
        let (file, n, fault) = self.at?;
        let rest = match fault {
            LineFault::Malformed => ACCOUNT_LINE_MALFORMED,
            LineFault::Duplicate => ACCOUNT_LINE_DUPLICATE,
            LineFault::PersonDuplicate => ACCOUNT_LINE_PERSON_DUPLICATE,
        };
        Some(format!(
            "{ACCOUNT_LINE_PREFIX}{n}{ACCOUNT_LINE_OF}{}{rest}",
            file.path()
        ))
    }
}

/// The checked ids of `pezate-setup`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupUser {
    /// Its uid.
    pub uid: u32,
    /// Its only group.
    pub gid: u32,
}

/// Check the system user `pezate-setup` as the package creates it (the
/// sysusers line `u pezate-setup - "..." / /usr/sbin/nologin`):
///
/// - exactly one passwd line named `pezate-setup`, no other line with its
///   uid, the uid in [`SYSTEM_IDS`], home [`SETUP_HOME`], shell
///   [`SETUP_SHELL`];
/// - exactly one group line with its primary gid, named `pezate-setup`,
///   with no listed member, no other group line named `pezate-setup`, the
///   gid in [`SYSTEM_IDS`];
/// - no group lists `pezate-setup` as a member (no supplementary group).
///
/// Any line that has not the passwd(5) or group(5) form refuses, so a
/// broken line cannot hide a second entry. There is no fallback to
/// another user (`nobody` and the like). Returns `setup_user_invalid`
/// ([`check_setup_user_at`] also tells the line).
pub fn check_setup_user(passwd_text: &str, group_text: &str) -> Result<SetupUser, &'static str> {
    check_setup_user_at(passwd_text, group_text).map_err(|e| e.code)
}

/// [`check_setup_user`], with the file and number of the line that
/// stopped it when a line did: the first line that has not the passwd(5)
/// or group(5) form ([`LineFault::Malformed`]), or the second line with
/// the name or the id of `pezate-setup` or of its group
/// ([`LineFault::Duplicate`]). The other refusals carry no line.
pub fn check_setup_user_at(
    passwd_text: &str,
    group_text: &str,
) -> Result<SetupUser, SetupUserRefusal> {
    const BAD: &str = "setup_user_invalid";
    let bad = SetupUserRefusal {
        code: BAD,
        at: None,
    };
    let at = |file, n, fault| SetupUserRefusal {
        code: BAD,
        at: Some((file, n, fault)),
    };
    let users = numbered(passwd_text, passwd_line);
    let groups = numbered(group_text, group_line);
    // A line we cannot read could be anything: refuse rather than guess.
    if let Some((n, _)) = users.iter().find(|(_, r)| r.is_err()) {
        return Err(at(AccountFile::Passwd, *n, LineFault::Malformed));
    }
    if let Some((n, _)) = groups.iter().find(|(_, r)| r.is_err()) {
        return Err(at(AccountFile::Group, *n, LineFault::Malformed));
    }
    let users: Vec<(usize, PasswdEntry<'_>)> = users
        .into_iter()
        .filter_map(|(n, r)| r.ok().map(|e| (n, e)))
        .collect();
    let groups: Vec<(usize, GroupEntry<'_>)> = groups
        .into_iter()
        .filter_map(|(n, r)| r.ok().map(|e| (n, e)))
        .collect();
    let mut named = users.iter().filter(|(_, u)| u.name == SETUP_USER);
    let me = match (named.next(), named.next()) {
        (Some((_, me)), None) => me,
        (Some(_), Some((n, _))) => {
            return Err(at(AccountFile::Passwd, *n, LineFault::Duplicate));
        }
        _ => return Err(bad),
    };
    if !SYSTEM_IDS.contains(&me.uid) || !SYSTEM_IDS.contains(&me.gid) {
        return Err(bad);
    }
    if let Some((n, _)) = users
        .iter()
        .find(|(_, u)| u.uid == me.uid && u.name != SETUP_USER)
    {
        return Err(at(AccountFile::Passwd, *n, LineFault::Duplicate));
    }
    if me.home != SETUP_HOME || me.shell != SETUP_SHELL {
        return Err(bad);
    }
    let mut same_gid = groups.iter().filter(|(_, g)| g.gid == me.gid);
    let g = match (same_gid.next(), same_gid.next()) {
        (Some((_, g)), None) => g,
        (Some(_), Some((n, _))) => {
            return Err(at(AccountFile::Group, *n, LineFault::Duplicate));
        }
        _ => return Err(bad),
    };
    if g.name != SETUP_USER || !g.members.is_empty() {
        return Err(bad);
    }
    let mut group_named = groups.iter().filter(|(_, g)| g.name == SETUP_USER);
    if let (Some(_), Some((n, _))) = (group_named.next(), group_named.next()) {
        return Err(at(AccountFile::Group, *n, LineFault::Duplicate));
    }
    if groups.iter().any(|(_, g)| g.members.contains(&SETUP_USER)) {
        return Err(bad);
    }
    Ok(SetupUser {
        uid: me.uid,
        gid: me.gid,
    })
}

/// Check that the name of the person sudo named (`SUDO_USER`, already
/// matched to the first line with `SUDO_UID` by [`check_sudo`]) is on
/// exactly one passwd line: usermod(8) and initgroups(3) look the person
/// up by name, so a second line with that name could stand for another
/// account than the one `SUDO_UID` named. A line
/// that has not the passwd(5) form refuses as in
/// [`check_setup_user_at`]. Refuses with `setup_user_invalid` and the
/// number of the second line ([`LineFault::PersonDuplicate`]); the name
/// is never part of the line shown.
pub fn check_person_unique(passwd_text: &str, name: &str) -> Result<(), SetupUserRefusal> {
    const BAD: &str = "setup_user_invalid";
    let at = |n, fault| SetupUserRefusal {
        code: BAD,
        at: Some((AccountFile::Passwd, n, fault)),
    };
    let mut seen = false;
    for (n, line) in numbered(passwd_text, passwd_line) {
        match line {
            Err(_) => return Err(at(n, LineFault::Malformed)),
            Ok(e) if e.name == name => {
                if seen {
                    return Err(at(n, LineFault::PersonDuplicate));
                }
                seen = true;
            }
            Ok(_) => {}
        }
    }
    if seen {
        Ok(())
    } else {
        Err(SetupUserRefusal {
            code: BAD,
            at: None,
        })
    }
}

/// The human sudo named, after the check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Human {
    /// `SUDO_UID`.
    pub uid: u32,
    /// `SUDO_GID`.
    pub gid: u32,
    /// `SUDO_USER`.
    pub name: String,
    /// The home directory of that passwd line.
    pub home: String,
    /// The login shell of that passwd line.
    pub shell: String,
}

/// Check `SUDO_UID`, `SUDO_GID` and `SUDO_USER` (set by sudo(8)) against
/// `/etc/passwd`: the first line with that uid (as `getpwuid` answers)
/// must carry that name and that primary gid.
///
/// - none of the three set, or `SUDO_UID=0`: `Ok(None)` (root started us
///   directly; the human uid is not guessed);
/// - only some set, not numbers, no such uid, or a name or gid that does
///   not match: `sudo_env_mismatch`.
///
/// The human is then checked again for the approval key and the group
/// ([`approver_refusal`]).
pub fn check_sudo(
    uid: Option<&str>,
    gid: Option<&str>,
    user: Option<&str>,
    passwd_text: &str,
) -> Result<Option<Human>, &'static str> {
    const BAD: &str = "sudo_env_mismatch";
    let (uid, gid, user) = match (uid, gid, user) {
        (None, None, None) => return Ok(None),
        (Some(u), Some(g), Some(n)) => (id(u).ok_or(BAD)?, id(g).ok_or(BAD)?, n),
        _ => return Err(BAD),
    };
    if uid == 0 {
        return Ok(None);
    }
    let entry = passwd(passwd_text)
        .into_iter()
        .flatten()
        .find(|e| e.uid == uid)
        .ok_or(BAD)?;
    if entry.name != user || entry.gid != gid {
        return Err(BAD);
    }
    Ok(Some(Human {
        uid,
        gid,
        name: user.to_string(),
        home: entry.home.to_string(),
        shell: entry.shell.to_string(),
    }))
}

/// The uids of people (Debian Policy 9.2.2: 1000 to 59999 are the uids
/// of user accounts; below are system ids, above are reserved ranges).
/// `/etc/login.defs` is not read.
pub const HUMAN_IDS: std::ops::RangeInclusive<u32> = 1000..=59999;

/// The longest name accepted for the approval key and the group (the
/// longest login name useradd(8) creates).
pub const NAME_MAX: usize = 32;

/// Whether `name` may be the file name in `signers.d` (`<name>.pub`) and
/// the argument of usermod(8): 1 to [`NAME_MAX`] bytes, the first a
/// lower-case ASCII letter or `_`, the others lower-case ASCII letters,
/// digits, `_`, `-` and `.`, and no `..`. So a leading `-` (read as an
/// option), a `/` and `..` (another directory) can never pass. The same
/// rule as `pezate-config-apply`'s, which a test holds equal.
pub fn name_ok(name: &str) -> bool {
    let b = name.as_bytes();
    let Some(first) = b.first() else {
        return false;
    };
    b.len() <= NAME_MAX
        && (first.is_ascii_lowercase() || *first == b'_')
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-' | b'.')
        })
        && !name.contains("..")
}

/// Whether `shell` is one that refuses logins (`nologin`, `false`).
pub fn no_login_shell(shell: &str) -> bool {
    let base = shell.rsplit('/').next().unwrap_or(shell);
    matches!(base, "nologin" | "false")
}

/// Whether `home` can be walked by root with no link: absolute, not `/`,
/// every component `[A-Za-z0-9._-]` and not `.` or `..`.
pub fn home_ok(home: &str) -> bool {
    let Some(rest) = home.strip_prefix('/') else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    !rest.is_empty()
        && rest.len() < 4096
        && rest.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// Why the human sudo named gets no approval key and is not added to
/// `pezate-admin`, or `None` when both steps may be offered. A fixed
/// word:
///
/// - `name`: the name fails [`name_ok`];
/// - `service_user`: `root`, or a name starting with `pezate` (every
///   service user of the package; `pezate-config-apply` checks the list
///   itself again);
/// - `system_uid`: the uid is outside [`HUMAN_IDS`];
/// - `root_group`: the primary gid is 0 (the key child would run with
///   root's group);
/// - `no_login`: the shell refuses logins ([`no_login_shell`]);
/// - `home`: the home directory cannot be walked with no link
///   ([`home_ok`]).
pub fn approver_refusal(h: &Human) -> Option<&'static str> {
    if !name_ok(&h.name) {
        return Some("name");
    }
    if h.name == "root" || h.name.starts_with("pezate") {
        return Some("service_user");
    }
    if !HUMAN_IDS.contains(&h.uid) {
        return Some("system_uid");
    }
    if h.gid == 0 {
        return Some("root_group");
    }
    if no_login_shell(&h.shell) {
        return Some("no_login");
    }
    if !home_ok(&h.home) {
        return Some("home");
    }
    None
}
