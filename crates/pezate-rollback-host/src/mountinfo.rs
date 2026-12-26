// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The subvolume mounted as `/`, read from `/proc/self/mountinfo`, which
//! mount holds a path and whether it is that subvolume
//! ([`holding_mount`]), and whether the `btrfs` program is there.
//!
//! The executor records the subvolume at step 0 with the snapshot
//! (`pezate_exec::Host::root_subvolume`); the root rollback helper checks
//! the default subvolume against it before it switches. The file is the
//! executor's own (`self`, not `/proc/1`): what its mount namespace shows
//! as `/`.
//!
//! # The format
//!
//! Each line (proc(5)): mount ID, parent ID, `major:minor`, root, mount
//! point, mount options, zero or more optional fields, a lone `-`, the
//! filesystem type, the source and the super options, separated by single
//! spaces. The kernel escapes a space, a tab, a newline and a backslash
//! in a path as `\ooo` (three octal digits); btrfs escapes its `subvol=`
//! option the same way (with `,` and `=` too). At most [`MAX_MOUNTINFO`]
//! bytes are read, and every line must end with a newline.
//!
//! Of every line, only the fifth field, the mount point, must parse (with
//! its escapes three octal digits). A line whose mount point is not `/` is
//! then left alone: whatever else is odd about it does not matter here.
//! A line whose mount point is `/` is parsed strictly: it must have the
//! whole form above, of type `btrfs` with exactly one `subvolid=` and one
//! `subvol=` in its super options, which [`RootSubvolume::new`] accepts.
//!
//! There may be several such lines: a unit with `ProtectSystem=strict`
//! sees `/` mounted again read-only on top of itself. They are accepted
//! only when every one is btrfs with the same device (`major:minor`), the
//! same `subvolid=` and the same `subvol=`; that subvolume is the answer.
//! Anything else (no such line, lines that differ, another type, a bad ID)
//! is refused: the executor then stops at step 0 with
//! `pezate_exec::ROOT_MOUNT_UNCLEAR`.
//!
//! # The mount that holds a path
//!
//! [`holding_mount`] reads the lines whose mount point is the path or one
//! of its ancestors (each parsed strictly, as a `/` line is), takes the
//! last one with the longest mount point (the one on top), and passes
//! over a bind on itself for the mount it is on (its parent ID). Every
//! check that asks "is this path on a mount of its own, and is that
//! mount the subvolume of `/`" (the placement rule's
//! `not_separately_mounted`, `mount_covered` and `same_subvolume`, for
//! the state and log directories and for swap files) uses it and
//! [`Holding::same_subvolume_as_root`], so they read mountinfo the same
//! way. It reads no clock and no other file.

use std::io::Read;
use std::path::Path;

use pezate_rollback_core::place::PLACE_MOUNTINFO_UNREADABLE;
use pezate_rollback_core::subvol::RootSubvolume;

/// The executor's own mount table.
pub const MOUNTINFO: &str = "/proc/self/mountinfo";
/// Most bytes of the mount table read; more is refused.
pub const MAX_MOUNTINFO: usize = 1024 * 1024;
/// Where the root rollback helper looks for `btrfs`, the same list
/// (`pezate_rollback::BTRFS`).
pub const BTRFS: &[&str] = &["/usr/bin/btrfs", "/usr/sbin/btrfs"];

/// Decode the kernel's `\ooo` escapes; `None` for a backslash not followed
/// by three octal digits, or a value above 255.
pub(crate) fn unescape(field: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while let Some(&b) = field.get(i) {
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        let digits = field.get(i + 1..i + 4)?;
        let mut v: u32 = 0;
        for &d in digits {
            if !(b'0'..=b'7').contains(&d) {
                return None;
            }
            v = v * 8 + u32::from(d - b'0');
        }
        out.push(u8::try_from(v).ok()?);
        i += 4;
    }
    Some(out)
}

/// A decimal `u64`: digits only, no sign, no leading zero (except `0`).
pub fn decimal(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if s.len() > 1 && s.first() == Some(&b'0') {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

/// One line's device, mount point, filesystem type, source and super
/// options, raw (the source decoded).
pub(crate) struct Line<'a> {
    pub(crate) id: u64,
    pub(crate) parent: u64,
    pub(crate) dev: &'a [u8],
    pub(crate) root: Vec<u8>,
    pub(crate) mount_point: Vec<u8>,
    pub(crate) fstype: &'a [u8],
    pub(crate) source: Vec<u8>,
    pub(crate) super_options: &'a [u8],
}

/// The mount point of a line (its fifth field, decoded), the only field
/// read of a line that is not `/`.
pub(crate) fn mount_point(line: &[u8]) -> Result<Vec<u8>, &'static str> {
    let field = line.split(|&b| b == b' ').nth(4).ok_or("bad_line")?;
    unescape(field).ok_or("bad_escape")
}

pub(crate) fn parse_line(line: &[u8]) -> Result<Line<'_>, &'static str> {
    if line.is_empty() || line.iter().any(|&b| b == b'\t' || b == b'\r' || b == 0) {
        return Err("bad_line");
    }
    let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
    if fields.iter().any(|f| f.is_empty()) {
        return Err("bad_line");
    }
    let sep = fields.iter().position(|f| *f == b"-").ok_or("bad_line")?;
    // Six fixed fields before the optional ones, exactly three after.
    if sep < 6 || fields.len() != sep + 4 {
        return Err("bad_line");
    }
    let get = |i: usize| fields.get(i).copied().ok_or("bad_line");
    let id = decimal(get(0)?).ok_or("bad_line")?;
    let parent = decimal(get(1)?).ok_or("bad_line")?;
    let dev = get(2)?;
    let (major, minor) = dev
        .iter()
        .position(|&b| b == b':')
        .map(|p| (&dev[..p], &dev[p + 1..]))
        .ok_or("bad_line")?;
    decimal(major).ok_or("bad_line")?;
    decimal(minor).ok_or("bad_line")?;
    let root = unescape(get(3)?).ok_or("bad_escape")?;
    let mount_point = unescape(get(4)?).ok_or("bad_escape")?;
    Ok(Line {
        id,
        parent,
        dev,
        root,
        mount_point,
        fstype: get(sep + 1)?,
        source: unescape(get(sep + 2)?).ok_or("bad_escape")?,
        super_options: get(sep + 3)?,
    })
}

/// The subvolume of the btrfs mount of `/` in `bytes`, a whole
/// `mountinfo` file: one line, or several stacked lines that all agree.
/// The error is a detail code (for tests and the journal; the executor
/// stops with `pezate_exec::ROOT_MOUNT_UNCLEAR` whatever it is).
pub fn parse_root(bytes: &[u8]) -> Result<RootSubvolume, &'static str> {
    if bytes.len() > MAX_MOUNTINFO {
        return Err("too_large");
    }
    let body = bytes.strip_suffix(b"\n").ok_or("bad_line")?;
    let mut found: Option<(&[u8], RootSubvolume)> = None;
    for raw in body.split(|&b| b == b'\n') {
        if mount_point(raw)? != b"/" {
            continue;
        }
        let line = parse_line(raw)?;
        // Checked again by the strict parse.
        if line.mount_point != b"/" {
            return Err("bad_line");
        }
        let sub = subvolume_of(&line)?;
        match &found {
            None => found = Some((line.dev, sub)),
            Some((dev, first)) if *dev == line.dev && *first == sub => {}
            Some(_) => return Err("several_root_mounts"),
        }
    }
    found.map(|(_, sub)| sub).ok_or("no_root_mount")
}

/// The subvolume of one strictly parsed line whose mount point is `/`.
fn subvolume_of(root: &Line<'_>) -> Result<RootSubvolume, &'static str> {
    if root.fstype != b"btrfs" {
        return Err("not_btrfs");
    }
    let mut id = None;
    let mut path = None;
    for opt in root.super_options.split(|&b| b == b',') {
        if let Some(v) = opt.strip_prefix(b"subvolid=") {
            if id.replace(decimal(v).ok_or("bad_subvol_id")?).is_some() {
                return Err("bad_subvol_id");
            }
        } else if let Some(v) = opt.strip_prefix(b"subvol=") {
            let v = unescape(v).ok_or("bad_escape")?;
            let v = String::from_utf8(v).map_err(|_| "bad_subvol_path")?;
            if path.replace(v).is_some() {
                return Err("bad_subvol_path");
            }
        }
    }
    let id = id.ok_or("bad_subvol_id")?;
    let path = path.ok_or("bad_subvol_path")?;
    RootSubvolume::new(id, &path).ok_or("bad_subvol")
}

/// Read `path` (normally [`MOUNTINFO`]), at most [`MAX_MOUNTINFO`] bytes,
/// and [`parse_root`] it.
pub fn read_root(path: &Path) -> Result<RootSubvolume, &'static str> {
    let f = std::fs::File::open(path).map_err(|_| "unreadable")?;
    let mut buf = Vec::new();
    f.take(MAX_MOUNTINFO as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "unreadable")?;
    parse_root(&buf)
}

/// One mountinfo line that covers the path, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// Mount ID.
    pub id: u64,
    /// Parent mount ID.
    pub parent: u64,
    /// `major:minor` (for btrfs, the file system's, not the subvolume's).
    pub dev: String,
    /// The root of the mount in its file system (for btrfs, the
    /// subvolume path from the top level, and below it).
    pub root: String,
    /// The mount point.
    pub point: String,
    /// The type.
    pub fstype: String,
    /// The source.
    pub source: String,
    /// `subvolid=` of the super options, if any.
    pub subvolid: Option<u64>,
}

/// `point` is `/`, the path itself or one of its ancestors.
fn covers(point: &str, path: &str) -> bool {
    point == "/"
        || path == point
        || path
            .strip_prefix(point)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// `root` joined with `rel` (a path below a mount point, without the
/// leading `/`; empty for the mount point itself).
fn join(root: &str, rel: &str) -> String {
    match (root, rel) {
        (r, "") => r.to_string(),
        ("/", r) => format!("/{r}"),
        (a, r) => format!("{a}/{r}"),
    }
}

fn utf8(b: Vec<u8>) -> Result<String, &'static str> {
    String::from_utf8(b).map_err(|_| PLACE_MOUNTINFO_UNREADABLE)
}

/// The lines of `bytes` whose mount point covers `path`, in file order.
fn covering(bytes: &[u8], path: &str) -> Result<Vec<Mount>, &'static str> {
    let bad = PLACE_MOUNTINFO_UNREADABLE;
    if bytes.len() > MAX_MOUNTINFO {
        return Err(bad);
    }
    let body = bytes.strip_suffix(b"\n").ok_or(bad)?;
    let mut out = Vec::new();
    for raw in body.split(|&b| b == b'\n') {
        let point = mount_point(raw).map_err(|_| bad)?;
        let Ok(point) = std::str::from_utf8(&point) else {
            continue;
        };
        if !covers(point, path) {
            continue;
        }
        let line = parse_line(raw).map_err(|_| bad)?;
        let mut subvolid = None;
        for opt in line.super_options.split(|&b| b == b',') {
            if let Some(v) = opt.strip_prefix(b"subvolid=") {
                let v = decimal(v).ok_or(bad)?;
                if subvolid.replace(v).is_some() {
                    return Err(bad);
                }
            }
        }
        out.push(Mount {
            id: line.id,
            parent: line.parent,
            dev: utf8(line.dev.to_vec())?,
            root: utf8(line.root)?,
            point: utf8(line.mount_point)?,
            fstype: utf8(line.fstype.to_vec())?,
            source: utf8(line.source)?,
            subvolid,
        });
    }
    Ok(out)
}

/// Whether `m` only shows what `p`, the mount it is on, shows there.
fn self_bind(m: &Mount, p: &Mount) -> bool {
    let Some(rel) = m.point.strip_prefix(p.point.as_str()) else {
        return false;
    };
    let rel = rel.trim_start_matches('/');
    m.dev == p.dev
        && m.fstype == p.fstype
        && m.source == p.source
        && m.subvolid == p.subvolid
        && m.root == join(&p.root, rel)
}

/// The index in `mounts` of the mount that holds `path`, as rule 1 of
/// the module documentation picks it, and the indices of the binds on
/// itself passed over to reach it (the top one first).
fn holder(mounts: &[Mount]) -> Option<(usize, Vec<usize>)> {
    let longest = mounts.iter().map(|m| m.point.len()).max()?;
    let mut cur = mounts.iter().rposition(|m| m.point.len() == longest)?;
    let mut passed = Vec::new();
    // At most one step per line: never a loop.
    for _ in 0..mounts.len() {
        let m = &mounts[cur];
        match mounts.iter().position(|p| p.id == m.parent && p.id != m.id) {
            Some(p) if self_bind(m, &mounts[p]) => {
                passed.push(cur);
                cur = p;
            }
            _ => break,
        }
    }
    Some((cur, passed))
}

/// Whether a mount listed after the holder (`at`) hides it: one that
/// covers the path (every line of `mounts` does) and is neither a bind
/// passed over (`passed`) nor one of the mounts the holder is on.
fn covered(mounts: &[Mount], at: usize, passed: &[usize]) -> bool {
    let mut chain = Vec::new();
    let mut cur = &mounts[at];
    // At most one step per line: never a loop.
    for _ in 0..mounts.len() {
        match mounts.iter().find(|p| p.id == cur.parent && p.id != cur.id) {
            Some(p) if !chain.contains(&p.id) => {
                chain.push(p.id);
                cur = p;
            }
            _ => break,
        }
    }
    mounts
        .iter()
        .enumerate()
        .skip(at + 1)
        .any(|(i, m)| !passed.contains(&i) && !chain.contains(&m.id))
}

/// A btrfs subvolume name from the top level, with one leading `/` and
/// no trailing one.
pub fn subvol_name(v: &str) -> String {
    let v = v.trim_matches('/');
    format!("/{v}")
}

/// The mount that holds a path, as the placement rule
/// (`pezate_exec_host::placement`, rule 1) picks it from a whole mountinfo file.
///
/// The one reading of mountinfo for "which mount is this path on, and is
/// it the subvolume of `/`": every check of that kind uses
/// [`holding_mount`] and [`Holding::same_subvolume_as_root`], so they
/// cannot drift apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    /// The subvolume of `/` ([`parse_root`]).
    pub root: RootSubvolume,
    /// `major:minor` of the last line whose mount point is `/`.
    pub root_dev: String,
    /// The mount that holds the path: of the lines whose mount point is
    /// the path or one of its ancestors, the last one with the longest
    /// mount point, with binds on itself passed over for the mount they
    /// are on.
    pub mount: Mount,
    /// Whether a line listed after [`Holding::mount`], whose mount point
    /// is the path or one of its ancestors, and that is neither a bind
    /// passed over nor one of the mounts it is on, hides it.
    pub covered: bool,
}

impl Holding {
    /// Whether the path is under no mount point but `/`.
    pub fn is_root(&self) -> bool {
        self.mount.point == "/"
    }

    /// Whether the holding mount is the subvolume of `/`: the path's
    /// `st_dev` (`path_dev`) is that of `/` (`root_dev`), or the mount is
    /// btrfs of the same `major:minor` as `/` with the same subvolume
    /// path (its root) or the same `subvolid=` (a bind of a directory of
    /// `/`).
    pub fn same_subvolume_as_root(&self, path_dev: u64, root_dev: u64) -> bool {
        let m = &self.mount;
        path_dev == root_dev
            || (m.fstype == "btrfs"
                && m.dev == self.root_dev
                && (subvol_name(&m.root) == subvol_name(self.root.path())
                    || m.subvolid == Some(self.root.id())))
    }
}

/// The mount that holds `path` (absolute) in `bytes`, a whole mountinfo
/// file. `Err` is always [`PLACE_MOUNTINFO_UNREADABLE`]: the file is over
/// [`MAX_MOUNTINFO`], [`parse_root`] refuses it, a mount point does not
/// decode, a line covering the path does not parse strictly
/// (`parse_line`), has a field that is not UTF-8, or has `subvolid=`
/// twice or not decimal. (A mount point that is not UTF-8 covers no
/// path.)
pub fn holding_mount(bytes: &[u8], path: &str) -> Result<Holding, &'static str> {
    let root = parse_root(bytes).map_err(|_| PLACE_MOUNTINFO_UNREADABLE)?;
    let mounts = covering(bytes, path)?;
    let root_dev = mounts
        .iter()
        .rev()
        .find(|m| m.point == "/")
        .map(|m| m.dev.clone())
        .ok_or(PLACE_MOUNTINFO_UNREADABLE)?;
    let (at, passed) = holder(&mounts).ok_or(PLACE_MOUNTINFO_UNREADABLE)?;
    let covered = covered(&mounts, at, &passed);
    let mount = mounts.get(at).cloned().ok_or(PLACE_MOUNTINFO_UNREADABLE)?;
    Ok(Holding {
        root,
        root_dev,
        mount,
        covered,
    })
}

/// Whether a line of `bytes`, a whole mountinfo file, has a mount point
/// strictly below `path` (absolute, no trailing `/`): something else is
/// mounted somewhere inside that directory. Read with the same decoding
/// as [`holding_mount`]; `Err` is always [`PLACE_MOUNTINFO_UNREADABLE`]
/// (the file is over [`MAX_MOUNTINFO`], or a mount point does not
/// decode). A mount point that is not UTF-8 counts as below, the safe
/// side for a caller that refuses a directory with a mount inside it.
pub fn has_mount_below(bytes: &[u8], path: &str) -> Result<bool, &'static str> {
    let bad = PLACE_MOUNTINFO_UNREADABLE;
    if bytes.len() > MAX_MOUNTINFO {
        return Err(bad);
    }
    let body = bytes.strip_suffix(b"\n").ok_or(bad)?;
    for raw in body.split(|&b| b == b'\n') {
        let point = mount_point(raw).map_err(|_| bad)?;
        let Ok(point) = std::str::from_utf8(&point) else {
            return Ok(true);
        };
        if point != path && covers(path, point) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether one of `paths` is a regular file with an execute bit (links
/// followed, as running it would). Looked at only, never run.
pub fn program_present<P: AsRef<Path>>(paths: &[P]) -> bool {
    use std::os::unix::fs::PermissionsExt;
    paths.iter().any(|p| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const UBUNTU_ROOT: &str = "29 1 0:26 /@ / rw,relatime shared:1 - btrfs /dev/vda2 rw,relatime,ssd,discard=async,space_cache=v2,subvolid=256,subvol=/@\n";
    const PROC: &str =
        "23 29 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n";
    const HOME: &str = "31 29 0:26 /@home /home rw,relatime shared:2 - btrfs /dev/vda2 rw,relatime,ssd,space_cache=v2,subvolid=257,subvol=/@home\n";

    fn root(id: u64, path: &str) -> RootSubvolume {
        RootSubvolume::new(id, path).unwrap()
    }

    #[test]
    fn one_btrfs_root_line() {
        let text = format!("{PROC}{UBUNTU_ROOT}{HOME}");
        assert_eq!(parse_root(text.as_bytes()), Ok(root(256, "/@")));
        // The top level.
        let top = "29 1 0:26 / / rw - btrfs /dev/vda2 rw,subvolid=5,subvol=/\n";
        assert_eq!(parse_root(top.as_bytes()), Ok(root(5, "/")));
        // A snapshot booted after a rollback, optional fields absent.
        let snap = "29 1 0:26 /@/.snapshots/45/snapshot / rw - btrfs /dev/vda2 rw,subvolid=301,subvol=/@/.snapshots/45/snapshot\n";
        assert_eq!(
            parse_root(snap.as_bytes()),
            Ok(root(301, "/@/.snapshots/45/snapshot"))
        );
        // Several optional fields.
        let many =
            "29 1 0:26 /@ / rw shared:1 master:2 - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n";
        assert_eq!(parse_root(many.as_bytes()), Ok(root(256, "/@")));
    }

    #[test]
    fn zero_root_lines() {
        let text = format!("{PROC}{HOME}");
        assert_eq!(parse_root(text.as_bytes()), Err("no_root_mount"));
        assert_eq!(parse_root(b""), Err("bad_line"));
    }

    /// The running executor's own line in a test VM: one `/` line, with
    /// the sandbox's per-mount `ro,nosuid` and two optional fields. The
    /// per-mount options are never read; only the type and the super
    /// options' `subvolid=` and `subvol=` matter.
    #[test]
    fn the_sandboxed_executor_line_is_accepted() {
        let vm = "421 64 0:28 /@ / ro,nosuid,relatime shared:320 master:1 - btrfs /dev/vda3 rw,discard=async,space_cache=v2,subvolid=256,subvol=/@\n";
        assert_eq!(parse_root(vm.as_bytes()), Ok(root(256, "/@")));
        let text = format!("{PROC}{vm}{HOME}");
        assert_eq!(parse_root(text.as_bytes()), Ok(root(256, "/@")));
        // Stacked on a `/` of another device (0:26): unclear. On a
        // read-write `/` of the same device and subvolume: agreed, whatever
        // the per-mount options say.
        let text = format!("{UBUNTU_ROOT}{vm}");
        assert_eq!(parse_root(text.as_bytes()), Err("several_root_mounts"));
        let rw_same_dev = vm
            .replacen("421 64", "64 1", 1)
            .replacen("ro,nosuid,", "", 1);
        let text = format!("{rw_same_dev}{vm}");
        assert_eq!(parse_root(text.as_bytes()), Ok(root(256, "/@")));
    }

    /// `ProtectSystem=strict`: `/` mounted again read-only on top of
    /// itself, the same subvolume.
    #[test]
    fn identical_stacked_root_lines_are_accepted() {
        let again = "40 29 0:26 /@ / ro,relatime shared:5 - btrfs /dev/vda2 rw,relatime,ssd,discard=async,space_cache=v2,subvolid=256,subvol=/@\n";
        let text = format!("{UBUNTU_ROOT}{PROC}{again}");
        assert_eq!(parse_root(text.as_bytes()), Ok(root(256, "/@")));
        let third = again.replacen("40 29", "41 40", 1);
        let text = format!("{UBUNTU_ROOT}{again}{HOME}{third}");
        assert_eq!(parse_root(text.as_bytes()), Ok(root(256, "/@")));
    }

    #[test]
    fn stacked_root_lines_that_differ_are_unclear() {
        let line = |dev: &str, fstype: &str, opts: &str| {
            format!("40 29 {dev} /@ / ro shared:5 - {fstype} /dev/vda2 rw,{opts}\n")
        };
        for (other, want) in [
            // Another subvolid, another subvol= path, another device.
            (
                line("0:26", "btrfs", "subvolid=257,subvol=/@"),
                "several_root_mounts",
            ),
            (
                line("0:26", "btrfs", "subvolid=256,subvol=/@x"),
                "several_root_mounts",
            ),
            (
                line("0:27", "btrfs", "subvolid=256,subvol=/@"),
                "several_root_mounts",
            ),
            // One btrfs and one not.
            (
                "41 29 0:30 / / rw - overlay overlay rw\n".to_string(),
                "not_btrfs",
            ),
            // One that is not clear by itself.
            (line("0:26", "btrfs", "subvolid=256"), "bad_subvol_path"),
        ] {
            for text in [
                format!("{UBUNTU_ROOT}{other}"),
                format!("{other}{UBUNTU_ROOT}"),
            ] {
                assert_eq!(parse_root(text.as_bytes()), Err(want), "{text}");
            }
        }
        // A stacked `/` line that is malformed is refused, not skipped.
        let bad = "40 29 0:26 /@ / ro btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n";
        let text = format!("{UBUNTU_ROOT}{bad}");
        assert_eq!(parse_root(text.as_bytes()), Err("bad_line"));
    }

    #[test]
    fn a_root_that_is_not_btrfs() {
        let ext4 = "29 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n";
        assert_eq!(parse_root(ext4.as_bytes()), Err("not_btrfs"));
        let btrfs_like = "29 1 0:26 /@ / rw - btrfsx /dev/vda2 rw,subvolid=256,subvol=/@\n";
        assert_eq!(parse_root(btrfs_like.as_bytes()), Err("not_btrfs"));
    }

    #[test]
    fn octal_escapes_are_decoded() {
        let text = "29 1 0:26 /my\\040root / rw - btrfs /dev/vda2 rw,subvolid=300,subvol=/my\\040root\\054x\\134y\n";
        assert_eq!(parse_root(text.as_bytes()), Ok(root(300, "/my root,x\\y")));
        // A mount point written with an escape is still `/` only when it
        // decodes to `/`.
        let spaced = "29 1 0:26 /@ /\\040 rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n";
        assert_eq!(parse_root(spaced.as_bytes()), Err("no_root_mount"));
        // Bad escapes, anywhere.
        for bad in ["/a\\04", "/a\\08x", "/a\\400", "/a\\"] {
            let t = format!("29 1 0:26 /@ / rw - btrfs /dev/vda2 rw,subvolid=256,subvol={bad}\n");
            assert_eq!(parse_root(t.as_bytes()), Err("bad_escape"), "{bad}");
        }
        let t = format!(
            "{}29 1 0:26 /@ / rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
            "30 29 0:1 / /x\\9 rw - tmpfs t rw\n"
        );
        assert_eq!(parse_root(t.as_bytes()), Err("bad_escape"));
        // A decoded NUL is refused by the helper's rule.
        let nul = "29 1 0:26 /@ / rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/a\\000b\n";
        assert_eq!(parse_root(nul.as_bytes()), Err("bad_subvol"));
    }

    #[test]
    fn a_bad_id_or_path() {
        let with = |opts: &str| format!("29 1 0:26 /@ / rw - btrfs /dev/vda2 rw,{opts}\n");
        for opts in [
            "subvolid=0,subvol=/@",
            "subvolid=255,subvol=/@",
            "subvolid=18446744073709551361,subvol=/@",
            "subvolid=18446744073709551616,subvol=/@",
            "subvolid=+256,subvol=/@",
            "subvolid=0256,subvol=/@",
            "subvolid=,subvol=/@",
            "subvolid=x,subvol=/@",
        ] {
            let r = parse_root(with(opts).as_bytes());
            assert!(
                matches!(r, Err("bad_subvol_id" | "bad_subvol")),
                "{opts}: {r:?}"
            );
        }
        // The highest created subvolume ID is fine.
        assert_eq!(
            parse_root(with("subvolid=18446744073709551360,subvol=/@").as_bytes()),
            Ok(root(u64::MAX - 255, "/@"))
        );
        for opts in [
            // Missing, twice, or not matching the ID.
            "subvol=/@",
            "subvolid=256",
            "subvolid=256,subvolid=256,subvol=/@",
            "subvolid=256,subvol=/@,subvol=/@",
            "subvolid=5,subvol=/@",
            "subvolid=256,subvol=/",
            "subvolid=256,subvol=@",
        ] {
            assert!(parse_root(with(opts).as_bytes()).is_err(), "{opts}");
        }
        let long = format!("/{}", "a".repeat(4096));
        assert_eq!(
            parse_root(with(&format!("subvolid=256,subvol={long}")).as_bytes()),
            Err("bad_subvol")
        );
    }

    #[test]
    fn malformed_lines_are_refused() {
        for bad in [
            // No separator, too few or too many fields after it.
            "29 1 0:26 /@ / rw btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
            "29 1 0:26 /@ / rw - btrfs /dev/vda2\n",
            "29 1 0:26 /@ / rw - btrfs /dev/vda2 rw x\n",
            // Too few fixed fields, bad numbers, double spaces, a tab.
            "29 1 0:26 / - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
            "x 1 0:26 /@ / rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
            "29 1 026 /@ / rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
            "29 1 0:26 /@  / rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
            "29 1 0:26 /@ /\trw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
            // No final newline, an empty line, a CR.
            "29 1 0:26 /@ / rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@",
            "29 1 0:26 /@ / rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n\n",
            "29 1 0:26 /@ / rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\r\n",
        ] {
            assert!(parse_root(bad.as_bytes()).is_err(), "{bad:?}");
        }
        // A line without even a mount point refuses the whole table.
        let text = format!("{UBUNTU_ROOT}garbage\n");
        assert_eq!(parse_root(text.as_bytes()), Err("bad_line"));
    }

    /// Lines that are not `/` are read only as far as their mount point.
    #[test]
    fn a_malformed_line_that_is_not_root_is_ignored() {
        for odd in [
            // No separator, a bad device, a bad ID, extra fields, a tab,
            // a CR, a bad escape after the mount point.
            "30 29 0:1 / /x rw tmpfs t rw\n",
            "30 29 01 / /x rw - tmpfs t rw\n",
            "x 29 0:1 / /x rw - tmpfs t rw\n",
            "30 29 0:1 / /x rw - tmpfs t rw extra\n",
            "30 29 0:1 / /x rw\t- tmpfs t rw\n",
            "30 29 0:1 / /x rw - tmpfs t rw\r\n",
            "30 29 0:1 / /x rw - tmpfs t\\9 rw\n",
        ] {
            for text in [format!("{UBUNTU_ROOT}{odd}"), format!("{odd}{UBUNTU_ROOT}")] {
                assert_eq!(parse_root(text.as_bytes()), Ok(root(256, "/@")), "{text:?}");
            }
        }
    }

    #[test]
    fn the_size_is_capped() {
        let filler = PROC.repeat(MAX_MOUNTINFO / PROC.len() + 1);
        let text = format!("{UBUNTU_ROOT}{filler}");
        assert_eq!(parse_root(text.as_bytes()), Err("too_large"));
        let dir = std::env::temp_dir().join(format!("pezate-mountinfo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("mountinfo");
        std::fs::write(&p, &text).unwrap();
        assert_eq!(read_root(&p), Err("too_large"));
        std::fs::write(&p, UBUNTU_ROOT).unwrap();
        assert_eq!(read_root(&p), Ok(root(256, "/@")));
        assert_eq!(read_root(&dir.join("none")), Err("unreadable"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // `holding_mount`: the expected values are written from
    // proc_pid_mountinfo(5): fields (1) to (6), zero or more optional
    // fields (7), a single hyphen (8), then type (9), source (10) and
    // super options (11); (3) is the `st_dev` of the file system, (4) the
    // directory in it that is the root of the mount.

    /// `/` on `/@` (ID 256), a separate subvolume on `/srv/data` (ID 257)
    /// and an ext4 on `/data`.
    const HOLD_ROOT: &str =
        "29 1 0:26 /@ / rw shared:1 - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n";
    const HOLD_SRV: &str =
        "40 29 0:26 /@data /srv/data rw shared:2 - btrfs /dev/vda2 rw,subvolid=257,subvol=/@data\n";
    const HOLD_EXT4: &str = "41 29 252:1 / /data rw shared:3 - ext4 /dev/vdb1 rw\n";

    fn held(text: &str, path: &str) -> Holding {
        holding_mount(text.as_bytes(), path).unwrap()
    }

    #[test]
    fn holding_mount_takes_the_longest_mount_point() {
        let text = format!("{PROC}{HOLD_ROOT}{HOLD_SRV}{HOLD_EXT4}");
        let h = held(&text, "/srv/data/x");
        assert_eq!(h.root, root(256, "/@"));
        assert_eq!(h.root_dev, "0:26");
        assert_eq!(h.mount.id, 40);
        assert_eq!(h.mount.parent, 29);
        assert_eq!(h.mount.point, "/srv/data");
        assert_eq!(h.mount.root, "/@data");
        assert_eq!(h.mount.fstype, "btrfs");
        assert_eq!(h.mount.source, "/dev/vda2");
        assert_eq!(h.mount.subvolid, Some(257));
        assert!(!h.is_root() && !h.covered);
        // The mount point itself; a name that only starts like it is not
        // below it.
        assert_eq!(held(&text, "/srv/data").mount.id, 40);
        assert!(held(&text, "/srv/database").is_root());
        assert!(held(&text, "/srv").is_root());
        assert!(held(&text, "/").is_root());
        let h = held(&text, "/data/a/b");
        assert_eq!((h.mount.id, h.mount.subvolid), (41, None));
    }

    #[test]
    fn holding_mount_decodes_octal_escapes() {
        // `\040` is a space, in the root (4) and the mount point (5).
        let line = "40 29 0:26 /@my\\040data /srv/my\\040data rw - btrfs /dev/vda2 rw,subvolid=257,subvol=/@my\\040data\n";
        let text = format!("{HOLD_ROOT}{line}");
        let h = held(&text, "/srv/my data/x");
        assert_eq!(h.mount.point, "/srv/my data");
        assert_eq!(h.mount.root, "/@my data");
        // The escaped spelling is not the path.
        assert!(held(&text, "/srv/my\\040data").is_root());
        // A bad escape on a line that covers the path refuses the table;
        // on one that does not, only its mount point must decode.
        let bad = "40 29 0:26 /@x\\04 /srv/x rw - btrfs /dev/vda2 rw,subvolid=257,subvol=/@x\n";
        let text = format!("{HOLD_ROOT}{bad}");
        assert_eq!(
            holding_mount(text.as_bytes(), "/srv/x"),
            Err(PLACE_MOUNTINFO_UNREADABLE)
        );
        assert!(held(&text, "/data").is_root());
        let bad_point =
            "40 29 0:26 /@x /srv/x\\9 rw - btrfs /dev/vda2 rw,subvolid=257,subvol=/@x\n";
        let text = format!("{HOLD_ROOT}{bad_point}");
        assert_eq!(
            holding_mount(text.as_bytes(), "/data"),
            Err(PLACE_MOUNTINFO_UNREADABLE)
        );
    }

    #[test]
    fn holding_mount_reads_optional_fields_up_to_the_separator() {
        // Zero, one and four optional fields (7): what follows the hyphen
        // (8) is the type, the source and the super options.
        for optional in [
            "",
            " shared:2",
            " shared:2 master:1 propagate_from:1 unbindable",
        ] {
            let line = format!(
                "40 29 0:26 /@data /srv/data rw{optional} - btrfs /dev/vda2 rw,subvolid=257,subvol=/@data\n"
            );
            let text = format!("{HOLD_ROOT}{line}");
            let h = held(&text, "/srv/data");
            assert_eq!(h.mount.fstype, "btrfs", "{optional:?}");
            assert_eq!(h.mount.source, "/dev/vda2", "{optional:?}");
            assert_eq!(h.mount.subvolid, Some(257), "{optional:?}");
        }
        // An unknown tag is still an optional field.
        let line = "40 29 0:26 / /data rw future:7 - ext4 /dev/vdb1 rw\n";
        let text = format!("{HOLD_ROOT}{line}");
        assert_eq!(held(&text, "/data").mount.fstype, "ext4");
    }

    #[test]
    fn holding_mount_refuses_a_missing_separator() {
        let no_sep = "40 29 0:26 /@data /srv/data rw shared:2 btrfs /dev/vda2 rw,subvolid=257,subvol=/@data\n";
        let text = format!("{HOLD_ROOT}{no_sep}");
        assert_eq!(
            holding_mount(text.as_bytes(), "/srv/data/x"),
            Err(PLACE_MOUNTINFO_UNREADABLE)
        );
        // On a line that does not cover the path, it is not read.
        assert!(held(&text, "/data").is_root());
        // On the `/` line, nothing can be told.
        let root_no_sep = "29 1 0:26 /@ / rw shared:1 btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n";
        assert_eq!(
            holding_mount(root_no_sep.as_bytes(), "/data"),
            Err(PLACE_MOUNTINFO_UNREADABLE)
        );
        // A hyphen that is a field of its own only after six fields.
        let early = "40 29 0:26 /@data /srv/data - btrfs /dev/vda2 rw,subvolid=257,subvol=/@data\n";
        let text = format!("{HOLD_ROOT}{early}");
        assert_eq!(
            holding_mount(text.as_bytes(), "/srv/data"),
            Err(PLACE_MOUNTINFO_UNREADABLE)
        );
    }

    /// The executor's sandbox (`ProtectSystem=strict`, `ProtectHome=`)
    /// shows every mount with its own per-mount flags, `/` as `ro,nosuid`.
    /// They are the sandbox's, not the host's: the root subvolume, the
    /// mount that holds a path and whether it is the root's subvolume are
    /// the same whatever they say.
    #[test]
    fn the_sandboxs_read_only_flags_change_no_answer() {
        let host = format!("{PROC}{HOLD_ROOT}{HOLD_SRV}{HOLD_EXT4}");
        let sandboxed = host
            .lines()
            .map(|l| {
                let mut f: Vec<&str> = l.split(' ').collect();
                f[5] = "ro,nosuid,nodev,relatime";
                format!("{}\n", f.join(" "))
            })
            .collect::<String>();
        assert_ne!(host, sandboxed);
        assert!(sandboxed.contains(" / ro,nosuid,"));
        assert_eq!(
            parse_root(sandboxed.as_bytes()),
            parse_root(host.as_bytes())
        );
        for path in ["/", "/srv/data", "/srv/data/x", "/data", "/etc"] {
            let (a, b) = (held(&host, path), held(&sandboxed, path));
            assert_eq!(a.root, b.root, "{path}");
            assert_eq!(a.mount.id, b.mount.id, "{path}");
            assert_eq!(a.covered, b.covered, "{path}");
            assert_eq!(a.is_root(), b.is_root(), "{path}");
            for (dev, root_dev) in [(40, 40), (41, 40)] {
                assert_eq!(
                    a.same_subvolume_as_root(dev, root_dev),
                    b.same_subvolume_as_root(dev, root_dev),
                    "{path} {dev}"
                );
            }
        }
        // `/` stacked read-only on itself, as `ProtectSystem=strict` adds
        // it: still the same answers.
        let again = HOLD_ROOT
            .replacen("29 1 ", "90 29 ", 1)
            .replacen(" / rw ", " / ro,nosuid ", 1);
        let stacked = format!("{host}{again}");
        assert_eq!(parse_root(stacked.as_bytes()), parse_root(host.as_bytes()));
    }

    #[test]
    fn same_subvolume_as_root_reads_the_super_options() {
        let text = format!("{HOLD_ROOT}{HOLD_SRV}{HOLD_EXT4}");
        // A separate subvolume (257, `/@data`) on another `st_dev`.
        assert!(!held(&text, "/srv/data").same_subvolume_as_root(41, 40));
        // The same `st_dev` as `/` decides alone.
        assert!(held(&text, "/srv/data").same_subvolume_as_root(40, 40));
        assert!(held(&text, "/data").same_subvolume_as_root(40, 40));
        // ext4 on another device: never the subvolume of `/` by mountinfo.
        assert!(!held(&text, "/data").same_subvolume_as_root(41, 40));
        // A bind of `/` itself: the same `subvol=` (with or without the
        // leading or trailing slash), or the same `subvolid=`.
        for line in [
            "50 29 0:26 /@ /srv/b rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
            "50 29 0:26 /@/ /srv/b rw - btrfs /dev/vda2 rw,subvolid=999,subvol=/@\n",
            "50 29 0:26 /other /srv/b rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n",
        ] {
            let text = format!("{HOLD_ROOT}{line}");
            assert!(
                held(&text, "/srv/b").same_subvolume_as_root(41, 40),
                "{line}"
            );
        }
        // Another device number in (3): another btrfs file system.
        let other = "50 29 0:27 /@ /srv/b rw - btrfs /dev/vdc1 rw,subvolid=256,subvol=/@\n";
        let text = format!("{HOLD_ROOT}{other}");
        assert!(!held(&text, "/srv/b").same_subvolume_as_root(41, 40));
        // `subvolid=` twice or not decimal, on a covering line, refuses.
        for opts in ["subvolid=257,subvolid=257", "subvolid=x", "subvolid=0257"] {
            let line = format!("40 29 0:26 /@data /srv/data rw - btrfs /dev/vda2 rw,{opts}\n");
            let text = format!("{HOLD_ROOT}{line}");
            assert_eq!(
                holding_mount(text.as_bytes(), "/srv/data"),
                Err(PLACE_MOUNTINFO_UNREADABLE),
                "{opts}"
            );
        }
        // The root's own `subvol=` and `subvolid=` must parse.
        let bad_root = "29 1 0:26 /@ / rw - btrfs /dev/vda2 rw,subvol=/@\n";
        assert_eq!(
            holding_mount(bad_root.as_bytes(), "/srv"),
            Err(PLACE_MOUNTINFO_UNREADABLE)
        );
    }

    #[test]
    fn holding_mount_passes_over_binds_and_tells_covering() {
        // A bind on itself: same device, type, source, `subvolid=`, and
        // a root of the parent's root joined with its place below it.
        let bind = "60 40 0:26 /@data/app /srv/data/app rw - btrfs /dev/vda2 rw,subvolid=257,subvol=/@data\n";
        let text = format!("{HOLD_ROOT}{HOLD_SRV}{bind}");
        let h = held(&text, "/srv/data/app/x");
        assert_eq!(h.mount.id, 40);
        assert!(!h.covered);
        // A bind of a directory of `/` is not passed over.
        let root_bind =
            "60 29 0:26 /@/srv/x /srv/y rw - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n";
        let text = format!("{HOLD_ROOT}{root_bind}");
        let h = held(&text, "/srv/y");
        assert_eq!(h.mount.id, 60);
        assert!(!h.is_root());
        assert!(h.same_subvolume_as_root(41, 40));
        // `/` mounted again after the holder hides it.
        let again = "70 29 0:26 /@ / ro - btrfs /dev/vda2 rw,subvolid=256,subvol=/@\n";
        let text = format!("{HOLD_ROOT}{HOLD_SRV}{again}");
        let h = held(&text, "/srv/data");
        assert_eq!((h.mount.id, h.covered), (40, true));
        assert_eq!(h.root_dev, "0:26");
        // The same `/` before the holder does not.
        let text = format!("{HOLD_ROOT}{again}{HOLD_SRV}");
        assert!(!held(&text, "/srv/data").covered);
    }

    #[test]
    fn holding_mount_with_over_long_lines() {
        // No limit per line: a long line that does not cover the path is
        // passed over, one that does is read, within the whole cap.
        let long = format!("/srv/{}", "a".repeat(64 * 1024));
        let line = format!(
            "40 29 0:26 /@data {long} rw - btrfs /dev/vda2 rw,subvolid=257,subvol=/@data\n"
        );
        let text = format!("{HOLD_ROOT}{line}");
        assert!(held(&text, "/data").is_root());
        assert_eq!(held(&text, &format!("{long}/x")).mount.point, long);
        // One line longer than the whole cap: refused.
        let huge = format!("/srv/{}", "a".repeat(MAX_MOUNTINFO));
        let line = format!("40 29 0:26 / {huge} rw - ext4 /dev/vdb1 rw\n");
        let text = format!("{HOLD_ROOT}{line}");
        assert_eq!(
            holding_mount(text.as_bytes(), "/data"),
            Err(PLACE_MOUNTINFO_UNREADABLE)
        );
        // Without its final newline, the table is refused.
        let cut = HOLD_ROOT.trim_end_matches('\n');
        assert_eq!(
            holding_mount(cut.as_bytes(), "/data"),
            Err(PLACE_MOUNTINFO_UNREADABLE)
        );
    }

    #[test]
    fn the_btrfs_program_is_looked_at_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pezate-btrfs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("btrfs");
        let plain = dir.join("plain");
        // A program that would leave a mark if it were run.
        let mark = dir.join("ran");
        std::fs::write(&exe, format!("#!/bin/sh\ntouch {}\n", mark.display())).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&plain, "").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644)).unwrap();
        let s = |p: &Path| p.to_str().unwrap().to_string();
        let missing = s(&dir.join("missing"));
        assert!(program_present(&[&missing, &s(&exe)]));
        assert!(!program_present(&[&missing]));
        assert!(!program_present(&[&s(&plain)]));
        // A directory is not a program, even with execute bits.
        assert!(!program_present(&[&s(&dir)]));
        assert!(!program_present::<&str>(&[]));
        assert!(!mark.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mounts_below_a_directory() {
        let srv = "40 29 0:30 / /srv/app/cache rw - tmpfs tmpfs rw\n";
        let spaced = "41 29 0:31 / /srv/my\\040app/x rw - tmpfs tmpfs rw\n";
        let text = format!("{PROC}{UBUNTU_ROOT}{HOME}{srv}{spaced}");
        let below = |p: &str| has_mount_below(text.as_bytes(), p);
        assert_eq!(below("/srv/app"), Ok(true));
        assert_eq!(below("/srv"), Ok(true));
        // The mount point itself is not below itself; a name that only
        // starts the same is not below either.
        assert_eq!(below("/srv/app/cache"), Ok(false));
        assert_eq!(below("/srv/ap"), Ok(false));
        assert_eq!(below("/srv/app/conf"), Ok(false));
        // The octal escape is decoded.
        assert_eq!(below("/srv/my app"), Ok(true));
        assert_eq!(below("/"), Ok(true));
        assert_eq!(
            has_mount_below(b"no newline", "/srv"),
            Err(PLACE_MOUNTINFO_UNREADABLE)
        );
    }
}
