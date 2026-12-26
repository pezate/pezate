// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Parsers of the file contents the inspector reads. Each takes bytes and
//! keeps only the fields Table B' names; every other byte is skipped
//! without being stored.

use std::collections::BTreeSet;

use crate::check;
use crate::{Os, Proto, RootFs, Subvolume, Swap};

/// os-release(5): the last assignment of `ID`, `VERSION_ID` and
/// `VERSION_CODENAME` (later lines win, as when a shell sources the file).
/// A value may be enclosed in one pair of double or single quotes. Any
/// value that does not fit [`check::os_value`] after that (an escape, a
/// blank, anything else) is dropped; the second element counts them.
pub fn os_release(bytes: &[u8]) -> (Os, usize) {
    let mut id = None;
    let mut version_id = None;
    let mut codename = None;
    let text = String::from_utf8_lossy(bytes);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        let slot = match key {
            "ID" => &mut id,
            "VERSION_ID" => &mut version_id,
            "VERSION_CODENAME" => &mut codename,
            _ => continue,
        };
        *slot = Some(unquote(raw).to_string());
    }
    let mut dropped = 0;
    let mut keep = |v: Option<String>| match v {
        Some(v) if check::os_value(&v) => Some(v),
        Some(_) => {
            dropped += 1;
            None
        }
        None => None,
    };
    let os = Os {
        id: keep(id),
        version_id: keep(version_id),
        version_codename: keep(codename),
    };
    (os, dropped)
}

fn unquote(raw: &str) -> &str {
    for q in ['"', '\''] {
        if let Some(inner) = raw.strip_prefix(q).and_then(|r| r.strip_suffix(q)) {
            return inner;
        }
    }
    raw
}

/// `/proc/net/{tcp,tcp6,udp,udp6}` (proc_pid_net(5)): one header line,
/// then one socket per line with `sl local_address rem_address st ...`;
/// each address is hex digits, `:`, and the port as four hex digits.
///
/// A TCP socket counts when its `st` is `0A` (the listening state, as in
/// the listening examples of proc_pid_net(5)). A UDP socket counts when
/// its remote address and port are all zeros (not connected). Port 0 is
/// skipped. Lines that do not have this shape are counted as dropped.
/// The addresses are never kept.
pub fn proc_net(bytes: &[u8], proto: Proto, out: &mut BTreeSet<(Proto, u16)>) -> usize {
    let mut dropped = 0;
    let text = String::from_utf8_lossy(bytes);
    for line in text.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let mut f = line.split_ascii_whitespace();
        let (Some(_sl), Some(local), Some(remote), Some(st)) =
            (f.next(), f.next(), f.next(), f.next())
        else {
            dropped += 1;
            continue;
        };
        let (Some(port), Some(rport), Some(raddr)) =
            (hex_port(local), hex_port(remote), addr(remote))
        else {
            dropped += 1;
            continue;
        };
        let listening = match proto {
            Proto::Tcp => st == "0A",
            Proto::Udp => rport == 0 && raddr.bytes().all(|b| b == b'0'),
        };
        if listening && port != 0 {
            out.insert((proto, port));
        }
    }
    dropped
}

fn addr(pair: &str) -> Option<&str> {
    let (a, _) = pair.rsplit_once(':')?;
    (!a.is_empty() && a.bytes().all(|b| b.is_ascii_hexdigit())).then_some(a)
}

fn hex_port(pair: &str) -> Option<u16> {
    let (a, p) = pair.rsplit_once(':')?;
    if a.is_empty() || !a.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if p.len() != 4 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(p, 16).ok()
}

/// The closed list of file system types reported; anything else is
/// `other`. Only one of these words is ever written, never the type the
/// file named.
pub const FS_TYPES: &[&str] = &[
    "btrfs", "ext2", "ext3", "ext4", "xfs", "zfs", "f2fs", "bcachefs", "overlay", "tmpfs", "nfs",
    "nfs4",
];

/// Map a file system type (`type[.subtype]`) to [`FS_TYPES`] or `other`.
pub fn fs_kind(t: &str) -> &'static str {
    let base = t.split_once('.').map_or(t, |(b, _)| b);
    FS_TYPES
        .iter()
        .find(|k| **k == base)
        .copied()
        .unwrap_or("other")
}

/// `/proc/self/mountinfo` (proc_pid_mountinfo(5)): the mount at `/`
/// (field 5). When several are stacked there, the last line wins (a mount
/// stacked later is listed later). The type is field 9 after the `-`
/// separator; for btrfs, the subvolume comes from `subvol=` in the super
/// options (field 11), else from the mount's root (field 4). Neither path
/// is kept: `/` gives `top_level`, anything else `subvolume`.
pub fn mountinfo(bytes: &[u8]) -> Option<RootFs> {
    let text = String::from_utf8_lossy(bytes);
    let mut found = None;
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let Some(sep) = f.iter().position(|x| *x == "-") else {
            continue;
        };
        if sep < 6 || f.len() < sep + 4 || f[4] != "/" {
            continue;
        }
        let kind = fs_kind(f[sep + 1]);
        let subvolume = if kind != "btrfs" {
            Subvolume::NotBtrfs
        } else {
            let sub = f[sep + 3]
                .split(',')
                .find_map(|o| o.strip_prefix("subvol="))
                .unwrap_or(f[3]);
            if sub == "/" {
                Subvolume::TopLevel
            } else {
                Subvolume::Subvolume
            }
        };
        found = Some(RootFs { kind, subvolume });
    }
    found
}

/// fstab(5): whether a line mounts `/` (the second field) and the kind of
/// its type (the third field, [`fs_kind`]). Comment lines (`#`) and blank
/// lines are skipped. The last such line wins.
pub fn fstab_root(bytes: &[u8]) -> Option<&'static str> {
    let text = String::from_utf8_lossy(bytes);
    let mut found = None;
    for line in text.lines() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_ascii_whitespace().collect();
        if f.len() >= 3 && f[1] == "/" {
            found = Some(fs_kind(f[2]));
        }
    }
    found
}

/// `/proc/swaps` (proc(5)): one header line, then `Filename Type ...`.
/// Only the `Type` column is read; the file names are never kept.
pub fn swaps(bytes: &[u8]) -> Swap {
    let text = String::from_utf8_lossy(bytes);
    let mut kinds = BTreeSet::new();
    for line in text.lines().skip(1) {
        let mut f = line.split_ascii_whitespace();
        let (Some(_name), Some(kind)) = (f.next(), f.next()) else {
            continue;
        };
        kinds.insert(match kind {
            "partition" => Swap::Partition,
            "file" => Swap::File,
            _ => Swap::Other,
        });
    }
    match kinds.len() {
        0 => Swap::None,
        1 => kinds.into_iter().next().unwrap_or(Swap::Other),
        _ => Swap::Mixed,
    }
}
