// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Where a script step may write (check 8), the bash it would run (check
//! 10) and the state before it (check 12), against the trial record.
//!
//! The paths come from the trial record, which is bound to the approval
//! by hash; they are still checked again here, as text and on the
//! machine, before anything relies on them.

use pezate_exec_host::mountinfo;
use pezate_plan_model::trial::{is_trial_path, TrialDir, TrialEntry, TrialKind, TrialStep};

use crate::host::{Facts, Host, Kind};

/// Places no script step may ever write, whatever the configuration or the
/// second stage opens: the kernel's and the runtime's trees, the boot
/// files, the homes, and the runner's and the executor's own state and the
/// approvers' keys.
pub const NEVER: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/boot",
    "/efi",
    "/home",
    "/root",
    "/var/lib/pezate-runner",
    "/var/lib/pezate-runner-root",
    "/var/lib/pezate-exec",
    "/etc/pezate/signers.d",
];

/// Places that hold secrets or pezate's state: refused unless the second
/// stage opened them (`opened` in the trial record).
pub const SECRETS: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/ssl/private",
    "/etc/pezate/secrets",
    "/var/lib/pezate",
    "/var/lib/pezate-collect",
    "/var/log/pezate-exec",
];

/// The bash a script step runs with.
pub const BASH: &str = "/usr/bin/bash";

/// The shallowest directory whose entries a script step may change: three
/// components (`/etc`, `/usr` and `/etc/nginx` never).
pub const MIN_RW_DIR_DEPTH: usize = 3;

/// `path` is `dir` or below it, by whole components.
fn under(path: &str, dir: &str) -> bool {
    path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// An SSH host key, `/etc/ssh/ssh_host_*_key`.
fn ssh_host_key(path: &str) -> bool {
    path.strip_prefix("/etc/ssh/ssh_host_")
        .is_some_and(|rest| rest.ends_with("_key") && !rest.contains('/'))
}

/// Whether a script step may not write `path`, with the places `opened`
/// by the second stage.
pub fn blocked(path: &str, opened: &[String]) -> bool {
    if NEVER.iter().any(|d| under(path, d)) {
        return true;
    }
    let guarded = pezate_path_policy::refused(path)
        || SECRETS.iter().any(|d| under(path, d))
        || ssh_host_key(path);
    guarded && !opened.iter().any(|o| under(path, o))
}

/// One of `places` lies strictly below `path`, by whole components
/// (everything but `/` itself lies below `/`).
fn place_below(path: &str, places: &[&str]) -> bool {
    places
        .iter()
        .any(|p| *p != path && (path == "/" || under(p, path)))
}

/// A place no script step may write lies strictly below `path`, whatever
/// the second stage opened: one of [`NEVER`] or [`SECRETS`], or a place
/// the path policy refuses ([`pezate_path_policy::refused_below`]). Making
/// all of `path` writable would reach it, at any depth below.
fn refused_below(path: &str) -> bool {
    place_below(path, NEVER)
        || place_below(path, SECRETS)
        || pezate_path_policy::refused_below(path)
}

/// A written `path` is refused by prefix: it is a refused place or below
/// one ([`blocked`], with the places `opened`), or above one
/// ([`refused_below`]). The names the trial saw in a directory are
/// checked on top of this, but they only reach one level down.
fn refused_around(path: &str, opened: &[String]) -> bool {
    blocked(path, opened) || refused_below(path)
}

/// The ancestors of `path`, from `/` down to its parent.
fn ancestors(path: &str) -> Vec<String> {
    let mut out = vec!["/".to_string()];
    let mut at = String::new();
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    for c in parts.iter().take(parts.len().saturating_sub(1)) {
        at.push('/');
        at.push_str(c);
        out.push(at.clone());
    }
    out
}

/// A directory owned by root that neither group nor others can write.
fn root_dir(f: &Facts) -> bool {
    f.kind == Kind::Dir && f.uid == 0 && f.mode & 0o022 == 0
}

/// Every ancestor of `path` is a root directory (no link on the way:
/// [`Host::facts`] refuses one).
fn ancestors_ok(host: &dyn Host, path: &str) -> bool {
    ancestors(path)
        .iter()
        .all(|a| host.facts(a).is_ok_and(|f| root_dir(&f)))
}

/// `path` is held by the mount of `/`, not hidden, and (when there) on
/// the device of `/`.
fn on_root(table: &[u8], path: &str, dev: Option<u64>, root_dev: u64) -> bool {
    let Ok(held) = mountinfo::holding_mount(table, path) else {
        return false;
    };
    held.is_root() && !held.covered && dev.is_none_or(|d| d == root_dev)
}

fn kind_of(k: TrialKind) -> Kind {
    match k {
        TrialKind::File => Kind::File,
        TrialKind::Dir => Kind::Dir,
        TrialKind::Symlink => Kind::Symlink,
        TrialKind::Absent => Kind::Absent,
    }
}

/// The limits of a directory a script step may write below, the same for
/// a directory whose entries it changes (`rw_dirs`) and for a directory it
/// writes itself (a `written` entry that is a directory before or after):
/// three components or more ([`MIN_RW_DIR_DEPTH`]), no refused place at
/// any depth below it ([`refused_below`]), whatever the second stage
/// opened, none of `names` (the names in it, when known) blocked, and no
/// other mount below it. Its own place is checked by the caller.
fn dir_limits_ok(table: &[u8], path: &str, names: &[&String], opened: &[String]) -> bool {
    let depth = path.split('/').filter(|c| !c.is_empty()).count();
    if depth < MIN_RW_DIR_DEPTH {
        return false;
    }
    if refused_below(path)
        || names
            .iter()
            .any(|n| blocked(&format!("{path}/{n}"), opened))
    {
        return false;
    }
    matches!(mountinfo::has_mount_below(table, path), Ok(false))
}

/// Check 8 for one path the step writes: `w` its state after the trial,
/// `b` before. `dirs` are the step's `rw_dirs`.
fn written_ok(
    host: &dyn Host,
    table: &[u8],
    root_dev: u64,
    (w, b): (&TrialEntry, &TrialEntry),
    dirs: &[TrialDir],
    opened: &[String],
) -> bool {
    let e = b;
    if !is_trial_path(&e.path) || refused_around(&e.path, opened) || !ancestors_ok(host, &e.path) {
        return false;
    }
    // A directory the step writes is made writable with everything below
    // it, so it has the limits of `rw_dirs`, with the names the trial saw
    // in it when it is one of them.
    if w.kind == TrialKind::Dir || b.kind == TrialKind::Dir {
        let names: Vec<&String> = dirs
            .iter()
            .filter(|d| d.path == e.path)
            .flat_map(|d| d.before.iter().chain(&d.after))
            .collect();
        if !dir_limits_ok(table, &e.path, &names, opened) {
            return false;
        }
    }
    // A link is never made writable itself (that would make its target
    // writable, which nothing here checked): the step can change it only
    // through its directory, which must be one of `rw_dirs`.
    if w.kind == TrialKind::Symlink || b.kind == TrialKind::Symlink {
        let parent = parent_of(&e.path);
        if !dirs.iter().any(|d| d.path == parent) {
            return false;
        }
    }
    let Ok(f) = host.facts(&e.path) else {
        return false;
    };
    if f.kind != kind_of(e.kind) || f.kind == Kind::Other {
        return false;
    }
    let dev = match f.kind {
        Kind::Absent => None,
        _ => Some(f.dev),
    };
    if !on_root(table, &e.path, dev, root_dev) {
        return false;
    }
    match f.kind {
        Kind::Absent => true,
        Kind::Symlink => f.uid == 0,
        Kind::File => f.uid == 0 && f.mode & 0o022 == 0 && f.nlink == e.nlink,
        Kind::Dir => root_dir(&f),
        Kind::Other => false,
    }
}

/// The directory of `path` (`/` for a path in `/`).
fn parent_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

/// Check 8 for one directory whose entries the step changes.
fn rw_dir_ok(
    host: &dyn Host,
    table: &[u8],
    root_dev: u64,
    path: &str,
    names: &[&String],
    opened: &[String],
) -> bool {
    if !is_trial_path(path) || blocked(path, opened) {
        return false;
    }
    // No place a script step may not write below it, whatever the second
    // stage opened: the fixed lists by prefix, the policy by every name in
    // it before and after.
    if !dir_limits_ok(table, path, names, opened) {
        return false;
    }
    if !ancestors_ok(host, path) {
        return false;
    }
    let Ok(f) = host.facts(path) else {
        return false;
    };
    root_dir(&f) && on_root(table, path, Some(f.dev), root_dev)
}

/// Check 8: every place the step's trial wrote, and every directory whose
/// entries it changed, may be written by a script step. `table` is the
/// whole mountinfo, `root_dev` the `st_dev` of `/`.
pub fn paths_ok(host: &dyn Host, item: &TrialStep, table: &[u8], root_dev: u64) -> bool {
    // A place in NEVER can never be opened.
    if item
        .opened
        .iter()
        .any(|o| !is_trial_path(o) || NEVER.iter().any(|d| under(o, d) || under(d, o)))
    {
        return false;
    }
    if item.written.len() != item.before.len() {
        return false;
    }
    for (w, b) in item.written.iter().zip(&item.before) {
        if w.path != b.path
            || !written_ok(host, table, root_dev, (w, b), &item.rw_dirs, &item.opened)
        {
            return false;
        }
    }
    item.rw_dirs.iter().all(|d| {
        let names: Vec<&String> = d.before.iter().chain(&d.after).collect();
        rw_dir_ok(host, table, root_dev, &d.path, &names, &item.opened)
    })
}

/// The paths a script step's sandbox may make writable
/// (`ReadWritePaths=`), once [`paths_ok`] holds: every directory of
/// `rw_dirs`, and every `written` path that is a link neither before nor
/// after. A link is left out (its directory, in `rw_dirs`, is what lets the
/// step change it): systemd would make the link's target writable.
pub fn writable_paths(item: &TrialStep) -> Vec<&str> {
    let mut out: Vec<&str> = item.rw_dirs.iter().map(|d| d.path.as_str()).collect();
    for (w, b) in item.written.iter().zip(&item.before) {
        if w.kind != TrialKind::Symlink && b.kind != TrialKind::Symlink {
            out.push(w.path.as_str());
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Check 10: `/usr/bin/bash` is a root file no one else can write, under
/// root directories, and is the bash the trial ran (by hash, which also
/// fixes its version).
pub fn bash_ok(host: &dyn Host, item: &TrialStep) -> bool {
    if !ancestors_ok(host, BASH) {
        return false;
    }
    host.facts(BASH).is_ok_and(|f| {
        f.kind == Kind::File
            && f.uid == 0
            && f.mode & 0o022 == 0
            && f.sha256.as_deref() == Some(item.bash_sha256.as_str())
    })
}

/// One path as it was before the trial, and as it is now.
fn same_state(e: &TrialEntry, f: &Facts) -> bool {
    if f.kind != kind_of(e.kind) {
        return false;
    }
    if f.kind == Kind::Absent {
        return true;
    }
    let content = match f.kind {
        Kind::File => e.varies || e.sha256 == f.sha256,
        Kind::Symlink => e.target == f.target,
        _ => true,
    };
    content
        && e.mode == f.mode
        && e.uid == f.uid
        && e.gid == f.gid
        && e.nlink == f.nlink
        && e.acl == f.acl
        && e.xattr == f.xattr
}

/// Check 12: every place the step writes is as it was before the trial
/// (kind, content, mode, owner, group, links, ACL and extended attributes),
/// and every directory whose entries it changes holds the same names.
pub fn prestate_ok(host: &dyn Host, item: &TrialStep) -> bool {
    let files = item
        .before
        .iter()
        .all(|e| host.facts(&e.path).is_ok_and(|f| same_state(e, &f)));
    files
        && item.rw_dirs.iter().all(|d| {
            host.dir_names(&d.path, pezate_plan_model::trial::MAX_TRIAL_DIR_ENTRIES)
                .is_ok_and(|n| n == d.before)
        })
}

#[cfg(test)]
mod prefix_tests {
    use super::{place_below, refused_around, refused_below};

    #[test]
    fn a_deeper_synthetic_refused_place_is_found_from_every_level_above() {
        let places = ["/srv/a/b/c/d/e", "/data/x/y/z/w"];
        for p in [
            "/",
            "/srv",
            "/srv/a",
            "/srv/a/b",
            "/srv/a/b/c",
            "/srv/a/b/c/d",
            "/data/x/y/z",
        ] {
            assert!(place_below(p, &places), "{p}");
        }
        for p in [
            // The place itself and below it are the other check's.
            "/srv/a/b/c/d/e",
            "/srv/a/b/c/d/e/f",
            // Beside it, by whole components only.
            "/srv/a/b/c/dd",
            "/srv/a/bb",
            "/srv/ab",
            "/data/x/y/z/ww",
            "/opt/app",
        ] {
            assert!(!place_below(p, &places), "{p}");
        }
    }

    #[test]
    fn written_paths_near_a_refused_place_are_refused() {
        let none: [String; 0] = [];
        // Above a fixed place, at any depth, whatever was opened.
        let opened = ["/var/lib".to_string(), "/etc/ssl".to_string()];
        for p in ["/var/lib", "/var", "/etc/pezate", "/etc/ssl"] {
            assert!(refused_below(p), "{p}");
            assert!(refused_around(p, &opened), "{p}");
        }
        // At or below a refused place.
        for p in [
            "/var/lib/pezate-runner",
            "/var/lib/pezate-runner/x",
            "/etc/apt/x",
        ] {
            assert!(refused_around(p, &none), "{p}");
        }
        // Ordinary places.
        for p in [
            "/etc/nginx",
            "/etc/nginx/conf.d",
            "/srv/www/site",
            "/opt/app/conf",
        ] {
            assert!(!refused_around(p, &none), "{p}");
        }
    }
}
