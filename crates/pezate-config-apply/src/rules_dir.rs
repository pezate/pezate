// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Opening the polkit rules directory, `/etc/polkit-1/rules.d`, and its
//! parent, `/etc/polkit-1`, with the checks that hold only there.
//!
//! The rules directory is accepted in exactly two shapes
//! ([`RulesDirOwner`]):
//!
//! - `root`: owned by the owner of every other input (root in
//!   production) and not writable by group or others (group read, as in
//!   `root:<polkitd group> 0750`, is fine);
//! - `polkitd`: owned by the uid of the user named [`POLKITD_USER`] in
//!   the passwd file, which must be a system uid (not 0, not the owner,
//!   at most `SYS_UID_MAX` of the login.defs file, [`DEFAULT_SYS_UID_MAX`]
//!   when it gives none), with the group of the outputs (root in
//!   production) and mode exactly 0700. Debian 12's polkitd package ships
//!   the directory that way.
//!
//! Anything else is `rules_dir_wrong_owner` (the owner, or the group of
//! the `polkitd` shape) or `rules_dir_wrong_mode`. The parent must be
//! owned by the owner and the group of the outputs and not writable by
//! group or others (`polkit_dir_wrong_owner`,
//! `polkit_dir_writable_by_others`). Both are opened without following
//! a link in any component, the rules directory through the parent's
//! descriptor ([`fsio::open_dir_meta`], [`fsio::open_subdir`]). The files
//! in the rules directory are written as before ([`fsio::write_atomic`]).
//!
//! The passwd file is read only when the rules directory is not the
//! owner's. Both files are read as every input of this tool is
//! ([`fsio::read_file`]: no link in any component, owned by the owner,
//! not writable by group or others, size bounded). A line that is not
//! of the form below is skipped.
//!
//! Written from passwd(5) (seven fields separated by `:`, the third the
//! numeric uid), login.defs(5) (`NAME VALUE` lines separated by white
//! space, `#` comments, `SYS_UID_MAX`), polkit(8) (the rules
//! directories) and openat(2).

use std::os::fd::OwnedFd;

use pezate_config::applied::RulesDirOwner;

use crate::fsio::{self, DirMeta};
use crate::{Error, Paths};

/// The name of polkit's system user, looked up in the passwd file.
pub const POLKITD_USER: &str = "polkitd";

/// The largest system uid when the login.defs file gives no
/// `SYS_UID_MAX`.
pub const DEFAULT_SYS_UID_MAX: u32 = 999;

/// The largest passwd file read.
pub const PASSWD_MAX: usize = crate::approver::ACCOUNTS_MAX;

/// The largest login.defs file read.
pub const LOGIN_DEFS_MAX: usize = 256 * 1024;

/// The rules directory is owned by neither of the two accepted owners,
/// or has the `polkitd` owner with another group.
pub const RULES_DIR_WRONG_OWNER: &str = "rules_dir_wrong_owner";
/// The rules directory has an accepted owner but not its mode.
pub const RULES_DIR_WRONG_MODE: &str = "rules_dir_wrong_mode";
/// The parent of the rules directory is not the owner's and the group's.
pub const POLKIT_DIR_WRONG_OWNER: &str = "polkit_dir_wrong_owner";
/// The parent of the rules directory is writable by group or others.
pub const POLKIT_DIR_WRITABLE_BY_OTHERS: &str = "polkit_dir_writable_by_others";

/// A decimal uid: 1 to 10 ASCII digits, within `u32`.
fn decimal(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The uid of the one line of `passwd` (passwd(5)) whose name is `name`.
/// A line that is not UTF-8, has not exactly seven fields, or whose uid
/// is not a decimal number is skipped. `None` when no line, or more than
/// one, names `name`.
pub fn passwd_uid(passwd: &[u8], name: &str) -> Option<u32> {
    let mut found = None;
    for line in passwd.split(|&c| c == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let fields: Vec<&str> = line.split(':').collect();
        let [n, _, uid, _, _, _, _] = fields.as_slice() else {
            continue;
        };
        if *n != name {
            continue;
        }
        let Some(uid) = decimal(uid) else {
            continue;
        };
        if found.is_some() {
            return None;
        }
        found = Some(uid);
    }
    found
}

/// `SYS_UID_MAX` of `login_defs` (login.defs(5)): the smallest of the
/// lines `SYS_UID_MAX <decimal>`. Blank lines, comments, lines that are
/// not UTF-8 or not exactly a name and a value, and values that are not
/// decimal are skipped.
pub fn sys_uid_max(login_defs: &[u8]) -> Option<u32> {
    let mut found: Option<u32> = None;
    for line in login_defs.split(|&c| c == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_ascii_whitespace().collect();
        let ["SYS_UID_MAX", value] = words.as_slice() else {
            continue;
        };
        if let Some(v) = decimal(value) {
            found = Some(found.map_or(v, |f| f.min(v)));
        }
    }
    found
}

/// Whether `uid` may own the rules directory as polkit's system user:
/// not 0, not `owner`, at most `max` (`SYS_UID_MAX`).
pub fn is_system_uid(uid: u32, max: u32, owner: u32) -> bool {
    uid != 0 && uid != owner && uid <= max
}

/// The file at the absolute `path`, read as the inputs are; `Ok(None)`
/// when it does not exist.
fn read_abs(path: &str, owner: u32, max: usize) -> Result<Option<Vec<u8>>, Error> {
    let (dir, name) = path.rsplit_once('/').ok_or(Error::new("bad_path"))?;
    let read = fsio::open_dir(if dir.is_empty() { "/" } else { dir }, owner)
        .and_then(|d| fsio::read_file(&d, name, owner, max));
    match read {
        Ok((bytes, _)) => Ok(Some(bytes)),
        Err(e) if e.code == "not_found" => Ok(None),
        Err(e) => Err(e),
    }
}

/// The uid of [`POLKITD_USER`] in `paths.passwd_file` when it is a system
/// uid ([`is_system_uid`]) with `SYS_UID_MAX` of `paths.login_defs_file`.
/// `None` when the passwd file cannot be read as an input, when it has no
/// single such line, or when the uid is not a system uid. A login.defs
/// file that is missing, cannot be read as an input or gives no
/// `SYS_UID_MAX` stands for [`DEFAULT_SYS_UID_MAX`].
pub fn polkitd_uid(paths: &Paths) -> Option<u32> {
    let passwd = read_abs(&paths.passwd_file, paths.owner, PASSWD_MAX).ok()??;
    let uid = passwd_uid(&passwd, POLKITD_USER)?;
    let max = read_abs(&paths.login_defs_file, paths.owner, LOGIN_DEFS_MAX)
        .ok()
        .flatten()
        .and_then(|t| sys_uid_max(&t))
        .unwrap_or(DEFAULT_SYS_UID_MAX);
    is_system_uid(uid, max, paths.owner).then_some(uid)
}

/// The check of the parent of the rules directory: owned by `owner` and
/// `group`, not writable by group or others.
pub fn check_polkit_dir(m: DirMeta, owner: u32, group: u32) -> Result<(), Error> {
    if m.uid != owner || m.gid != group {
        return Err(Error::new(POLKIT_DIR_WRONG_OWNER));
    }
    if m.mode & 0o022 != 0 {
        return Err(Error::new(POLKIT_DIR_WRITABLE_BY_OTHERS));
    }
    Ok(())
}

/// The shape of the rules directory with owner, group and mode `m` (see
/// the module documentation). `polkitd` gives the system uid of
/// [`POLKITD_USER`] ([`polkitd_uid`]); it is called only when the
/// directory is not `owner`'s.
pub fn rules_dir_shape(
    m: DirMeta,
    owner: u32,
    group: u32,
    polkitd: &mut dyn FnMut() -> Option<u32>,
) -> Result<RulesDirOwner, Error> {
    if m.uid == owner {
        if m.mode & 0o022 != 0 {
            return Err(Error::new(RULES_DIR_WRONG_MODE));
        }
        return Ok(RulesDirOwner::Root);
    }
    match polkitd() {
        Some(p) if p == m.uid && p != 0 && p != owner => {
            if m.gid != group {
                return Err(Error::new(RULES_DIR_WRONG_OWNER));
            }
            if m.mode != 0o700 {
                return Err(Error::new(RULES_DIR_WRONG_MODE));
            }
            Ok(RulesDirOwner::Polkitd)
        }
        _ => Err(Error::new(RULES_DIR_WRONG_OWNER)),
    }
}

/// Open `paths.rules_dir` through its parent, both checked (see the
/// module documentation), and tell its shape. A missing parent or rules
/// directory is `rules_dir_missing`; neither is ever created.
pub fn open(paths: &Paths) -> Result<(OwnedFd, RulesDirOwner), Error> {
    let missing = |e: Error| {
        if e.code == "not_found" {
            Error::new("rules_dir_missing")
        } else {
            e
        }
    };
    let path = paths.rules_dir.trim_end_matches('/');
    let (parent, name) = path.rsplit_once('/').ok_or(Error::new("bad_path"))?;
    let (parent_fd, parent_meta) =
        fsio::open_dir_meta(if parent.is_empty() { "/" } else { parent }).map_err(missing)?;
    check_polkit_dir(parent_meta, paths.owner, paths.group)?;
    let (fd, meta) = fsio::open_subdir(&parent_fd, name).map_err(missing)?;
    let shape = rules_dir_shape(meta, paths.owner, paths.group, &mut || polkitd_uid(paths))?;
    Ok((fd, shape))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static N: AtomicUsize = AtomicUsize::new(0);

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                          daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                          polkitd:x:995:995:polkit:/nonexistent:/usr/sbin/nologin\n";

    fn meta(uid: u32, gid: u32, mode: u32) -> DirMeta {
        DirMeta { uid, gid, mode }
    }

    /// The shape in production (owner and group root) with `polkitd` as
    /// the lookup's answer.
    fn shape(m: DirMeta, polkitd: Option<u32>) -> Result<RulesDirOwner, &'static str> {
        rules_dir_shape(m, 0, 0, &mut || polkitd).map_err(|e| e.code)
    }

    #[test]
    fn accepts_polkitd_995_root_group_0700() {
        let uid = passwd_uid(PASSWD.as_bytes(), POLKITD_USER);
        assert_eq!(uid, Some(995));
        assert_eq!(shape(meta(995, 0, 0o700), uid), Ok(RulesDirOwner::Polkitd));
    }

    #[test]
    fn refuses_polkitd_owner_with_mode_0750() {
        assert_eq!(
            shape(meta(995, 0, 0o750), Some(995)),
            Err(RULES_DIR_WRONG_MODE)
        );
        for mode in [0o500, 0o710, 0o701, 0o1700, 0o2700, 0o4700, 0o777] {
            assert_eq!(
                shape(meta(995, 0, mode), Some(995)),
                Err(RULES_DIR_WRONG_MODE),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn refuses_polkitd_owner_with_its_own_group() {
        assert_eq!(
            shape(meta(995, 995, 0o700), Some(995)),
            Err(RULES_DIR_WRONG_OWNER)
        );
    }

    #[test]
    fn refuses_an_owner_no_passwd_name_maps_to_polkitd() {
        // Another user's uid, or no polkitd in the passwd file at all.
        assert_eq!(
            shape(meta(994, 0, 0o700), Some(995)),
            Err(RULES_DIR_WRONG_OWNER)
        );
        assert_eq!(shape(meta(995, 0, 0o700), None), Err(RULES_DIR_WRONG_OWNER));
        let other = "polkit:x:995:995::/:/usr/sbin/nologin\n\
                     polkitd2:x:995:995::/:/usr/sbin/nologin\n\
                     Polkitd:x:995:995::/:/usr/sbin/nologin\n\
                     +polkitd:x:995:995::/:/usr/sbin/nologin\n";
        assert_eq!(passwd_uid(other.as_bytes(), POLKITD_USER), None);
    }

    #[test]
    fn refuses_root_owner_with_group_write_0770() {
        assert_eq!(
            shape(meta(0, 995, 0o770), Some(995)),
            Err(RULES_DIR_WRONG_MODE)
        );
        assert_eq!(
            shape(meta(0, 0, 0o757), Some(995)),
            Err(RULES_DIR_WRONG_MODE)
        );
    }

    #[test]
    fn accepts_root_owner_with_group_read_0750() {
        // The lookup is not even made for root's directory.
        let mut asked = false;
        let got = rules_dir_shape(meta(0, 995, 0o750), 0, 0, &mut || {
            asked = true;
            None
        });
        assert_eq!(got.unwrap(), RulesDirOwner::Root);
        assert!(!asked);
        assert_eq!(shape(meta(0, 0, 0o755), None), Ok(RulesDirOwner::Root));
        assert_eq!(shape(meta(0, 0, 0o700), None), Ok(RulesDirOwner::Root));
    }

    #[test]
    fn refuses_a_parent_not_root_root_or_group_writable() {
        assert!(check_polkit_dir(meta(0, 0, 0o755), 0, 0).is_ok());
        assert!(check_polkit_dir(meta(0, 0, 0o700), 0, 0).is_ok());
        for (m, want) in [
            (meta(995, 0, 0o755), POLKIT_DIR_WRONG_OWNER),
            (meta(0, 995, 0o755), POLKIT_DIR_WRONG_OWNER),
            (meta(995, 995, 0o700), POLKIT_DIR_WRONG_OWNER),
            (meta(0, 0, 0o775), POLKIT_DIR_WRITABLE_BY_OTHERS),
            (meta(0, 0, 0o757), POLKIT_DIR_WRITABLE_BY_OTHERS),
        ] {
            assert_eq!(check_polkit_dir(m, 0, 0).unwrap_err().code, want, "{m:?}");
        }
    }

    #[test]
    fn refuses_polkitd_above_sys_uid_max_or_uid_0() {
        assert!(is_system_uid(995, 999, 0));
        assert!(is_system_uid(999, 999, 0));
        assert!(!is_system_uid(1000, 999, 0));
        assert!(!is_system_uid(995, 990, 0));
        assert!(!is_system_uid(0, 999, 0));
        assert!(!is_system_uid(0, 999, 1000));
        assert!(!is_system_uid(500, 999, 500));
        // A lookup that answers 0 never makes a directory of uid 0 the
        // polkitd shape when the owner is someone else.
        let got = rules_dir_shape(meta(0, 7, 0o700), 1000, 7, &mut || Some(0));
        assert_eq!(got.unwrap_err().code, RULES_DIR_WRONG_OWNER);
        // From the files.
        let t = Tmp::new();
        t.put("passwd", PASSWD);
        t.put("login.defs", "SYS_UID_MAX 990\n");
        assert_eq!(polkitd_uid(&t.paths), None);
        t.put("login.defs", "SYS_UID_MAX 995\n");
        assert_eq!(polkitd_uid(&t.paths), Some(995));
        t.put("passwd", "polkitd:x:0:0::/:/usr/sbin/nologin\n");
        assert_eq!(polkitd_uid(&t.paths), None);
        t.put("passwd", "polkitd:x:1200:1200::/:/usr/sbin/nologin\n");
        t.put("login.defs", "# none here\n");
        assert_eq!(polkitd_uid(&t.paths), None);
    }

    #[test]
    fn passwd_lines_that_are_not_seven_fields_are_skipped() {
        let text = b"polkitd:x:900:900::/\n\
                     polkitd:x:901:901::/:/bin/false:extra\n\
                     polkitd:x:-1:0::/:/bin/false\n\
                     polkitd:x:+5:0::/:/bin/false\n\
                     polkitd:x:99999999999:0::/:/bin/false\n\
                     polkitd:x::0::/:/bin/false\n\
                     \xff\xfe:x:1:1::/:/bin/false\n\
                     \n\
                     polkitd:x:995:995::/:/usr/sbin/nologin";
        assert_eq!(passwd_uid(text, POLKITD_USER), Some(995));
        // Two valid lines for the name: ambiguous.
        let two = format!("{PASSWD}polkitd:x:996:996::/:/usr/sbin/nologin\n");
        assert_eq!(passwd_uid(two.as_bytes(), POLKITD_USER), None);
        assert_eq!(passwd_uid(b"", POLKITD_USER), None);
    }

    #[test]
    fn login_defs_gives_the_smallest_well_formed_sys_uid_max() {
        let text = b"# SYS_UID_MAX 100\n\
                     \n\
                     UID_MIN 1000\n\
                     SYS_UID_MAX\n\
                     SYS_UID_MAX 0x3e7\n\
                     SYS_UID_MAX 500 extra\n\
                     sys_uid_max 10\n\
                     \tSYS_UID_MAX\t 998  \n\
                     SYS_UID_MAX 999\n";
        assert_eq!(sys_uid_max(text), Some(998));
        assert_eq!(sys_uid_max(b"UID_MIN 1000\n"), None);
        assert_eq!(sys_uid_max(b""), None);
    }

    #[test]
    fn polkitd_uid_reads_the_files_as_inputs() {
        let t = Tmp::new();
        // No passwd file: no polkitd.
        assert_eq!(polkitd_uid(&t.paths), None);
        // No login.defs: 999.
        t.put("passwd", PASSWD);
        assert_eq!(polkitd_uid(&t.paths), Some(995));
        // A login.defs that is not read as an input stands for 999 too.
        t.put("login.defs", "SYS_UID_MAX 10\n");
        assert_eq!(polkitd_uid(&t.paths), None);
        std::fs::set_permissions(t.p("login.defs"), PermissionsExt::from_mode(0o666)).unwrap();
        assert_eq!(polkitd_uid(&t.paths), Some(995));
        std::fs::remove_file(t.p("login.defs")).unwrap();
        // A passwd file that is a link, writable by others, or too large
        // is not read.
        std::fs::rename(t.p("passwd"), t.p("passwd.real")).unwrap();
        symlink(t.p("passwd.real"), t.p("passwd")).unwrap();
        assert_eq!(polkitd_uid(&t.paths), None);
        std::fs::remove_file(t.p("passwd")).unwrap();
        t.put("passwd", PASSWD);
        std::fs::set_permissions(t.p("passwd"), PermissionsExt::from_mode(0o646)).unwrap();
        assert_eq!(polkitd_uid(&t.paths), None);
        let big = format!("{PASSWD}{}", "x".repeat(PASSWD_MAX));
        t.put("passwd", &big);
        assert_eq!(polkitd_uid(&t.paths), None);
    }

    struct Tmp {
        base: PathBuf,
        paths: Paths,
    }

    impl Tmp {
        fn new() -> Tmp {
            let base = std::env::temp_dir().join(format!(
                "pezate-ca-rd-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(&base).unwrap();
            std::fs::set_permissions(&base, PermissionsExt::from_mode(0o755)).unwrap();
            let m = std::fs::metadata(&base).unwrap();
            let s = |n: &str| base.join(n).to_str().unwrap().to_string();
            let paths = Paths {
                passwd_file: s("passwd"),
                login_defs_file: s("login.defs"),
                owner: m.uid(),
                group: m.gid(),
                ..Paths::production()
            };
            Tmp { base, paths }
        }

        fn p(&self, n: &str) -> PathBuf {
            self.base.join(n)
        }

        fn put(&self, n: &str, text: &str) {
            std::fs::write(self.p(n), text).unwrap();
            std::fs::set_permissions(self.p(n), PermissionsExt::from_mode(0o644)).unwrap();
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }
}
