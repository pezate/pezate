// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-setup-inspect`: the inspector of the first-time setup.
//!
//! `pezate-setup-root` starts it once per setup, lowered to the system
//! user `pezate-setup` by `pezate-setup-lower`, as
//! `/usr/libexec/pezate/pezate-setup-inspect` with no argument, stdin
//! `/dev/null`, stdout a pipe, stderr `/dev/null`, working directory `/`
//! and an environment holding `PATH` only. The launcher reads at most
//! [`FACTS_MAX`] bytes within its time limit and requires exit status 0;
//! it carries the bytes to the front unchanged and never parses them.
//!
//! It is not a service unit. It has no network code, no AI client and no
//! executor or IPC code, opens no terminal, writes no file, and reads no
//! description, README or configuration content: only the fields and
//! directory listings below, from files any user can read.
//!
//! # What it collects (a closed list)
//!
//! | Key | From | Rule (a value that does not fit is dropped and counted) | Limit |
//! |---|---|---|---|
//! | `os` | `/etc/os-release` (else `/usr/lib/os-release`): `ID`, `VERSION_ID`, `VERSION_CODENAME` | [`check::os_value`] | one each |
//! | `package_manager` | whether `/usr/bin/apt-get` and `/usr/bin/dnf` exist | true or false | |
//! | `packages` | `/var/lib/dpkg/status` through `pezate-pkgdb`: installed names and versions only | [`check::package_name`], [`check::package_version`] | [`PACKAGES_MAX`] entries, [`PACKAGES_BYTES_MAX`] bytes of names and versions |
//! | `units` | names in the `*.wants` directories of `/usr/lib/systemd/system` and `/etc/systemd/system` (no file is opened) | [`check::unit_shape`]; a name pezate refuses ([`pezate_unit_policy::is_refused_unit`]) is counted in `refused` | [`UNITS_MAX`] names, [`UNITS_BYTES_MAX`] bytes |
//! | `listening` | `/proc/net/tcp`, `tcp6`, `udp`, `udp6`: listening port and `tcp` or `udp` | 1 to 65535; the address is never kept | [`LISTENING_MAX`] |
//! | `snapper_configs` | names in `/etc/snapper/configs/` (no file is opened) | [`check::snapper_config`] | [`SNAPPER_MAX`] |
//! | `root_fs` | `/proc/self/mountinfo`: the type of `/` and whether it is a btrfs subvolume | one word of a closed list ([`parse::FS_TYPES`] or `other`) | |
//! | `fstab` | `/etc/fstab`: whether a line mounts `/`, and its type | true or false, a word of the closed list | |
//! | `swap` | `/proc/swaps`: the `Type` column only | `none`, `partition`, `file`, `mixed`, `other` | |
//! | `tools` | whether fixed paths exist ([`TOOLS`]) | true or false | |
//!
//! Every list is sorted and has no duplicates. Entries past a limit are
//! counted in `over_limit` (also the directory entries past
//! [`DIR_ENTRIES_MAX`] in one directory, which are never looked at),
//! values that do not fit their rule in `dropped`, unit names pezate
//! refuses in `refused` (each name once), and directory entries or
//! `.wants` directories that could not be read in `unread_entries`. A
//! source that is missing or cannot be read is named in `unread` (one
//! word of [`SOURCES`]); it is not a failure. A dpkg status file that is
//! there but refused carries a fixed reason word after a colon (one of
//! [`DPKG_STATUS_UNREAD`]), never any of its text, and no package of it
//! is written.
//!
//! What the facts do not say:
//!
//! - The `udp` entries of `listening` are every UDP socket bound to a
//!   local port: UDP has no listening state, so a client socket bound to
//!   a port is in the list too.
//! - The address is never kept, so a port that listens on `127.0.0.1`
//!   (or `::1`) only is not told apart from one open to the network.
//! - A `tools` (or `package_manager`) value of `false` means only that no
//!   regular file is at the fixed paths; the tool may be installed
//!   elsewhere.
//!
//! # The output, `pezate-setup-facts/1`
//!
//! One JSON object on one line, ended by a newline, keys in this fixed
//! order (see [`render`]):
//!
//! ```text
//! {"schema":"pezate-setup-facts/1",
//!  "os":{"id":S|null,"version_id":S|null,"version_codename":S|null},
//!  "package_manager":{"apt":B,"dnf":B},
//!  "packages":[[NAME,VERSION],...],
//!  "units":[S,...],
//!  "listening":[["tcp"|"udp",PORT],...],
//!  "snapper_configs":[S,...],
//!  "root_fs":{"type":W|null,"subvolume":"top_level"|"subvolume"|"not_btrfs"|null},
//!  "fstab":{"root_entry":B,"root_type":W|null},
//!  "swap":"none"|"partition"|"file"|"mixed"|"other"|null,
//!  "tools":{"btrfs":B,"needrestart":B,"packagekitd":B,"polkitd":B,"snapper":B,"ssh_keygen":B},
//!  "dropped":{"os":N,"packages":N,"units":N,"listening":N,"snapper_configs":N},
//!  "refused":{"units":N},
//!  "over_limit":{"packages":N,"units":N,"listening":N,"snapper_configs":N},
//!  "unread_entries":{"units":N,"snapper_configs":N},
//!  "unread":[W,...]}
//! ```
//!
//! (shown on several lines here; the output has no blank and no line
//! break inside). Every string is printable ASCII without `"` or `\`, so
//! nothing is escaped. `null` means the source was unread or had no such
//! value.
//!
//! The paths are joined to a root directory, `/` in production and a fake
//! tree in the tests, so no test reads the host.
//!
//! Behaviour taken from the manual pages only: os-release(5),
//! proc_pid_net(5), proc_pid_mountinfo(5), proc(5) (`/proc/swaps`),
//! fstab(5), systemd.unit(5) (unit names, `.wants/` directories), prctl(2)
//! and execve(2) (`PR_SET_DUMPABLE`), open(2), fstat(2) and inode(7) (the
//! non-blocking, no-link open and the file type check), and the Debian
//! Policy Manual 5.6.7 and 5.6.12 for package names and versions.

pub mod check;
pub mod parse;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Read;
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags};

/// The schema value.
pub const SCHEMA: &str = "pezate-setup-facts/1";

/// The largest output; equal to the launcher's own limit
/// (`pezate_setup_root::FACTS_MAX`, checked by a test). The limits below
/// keep the output under it.
pub const FACTS_MAX: usize = 256 * 1024;

/// Most packages written.
pub const PACKAGES_MAX: usize = 5000;
/// Most bytes of package names and versions together.
pub const PACKAGES_BYTES_MAX: usize = 64 * 1024;
/// Most unit names written.
pub const UNITS_MAX: usize = 1000;
/// Most bytes of unit names together.
pub const UNITS_BYTES_MAX: usize = 64 * 1024;
/// Most listening ports written.
pub const LISTENING_MAX: usize = 256;
/// Most snapper configuration names written.
pub const SNAPPER_MAX: usize = 16;

/// Largest dpkg status file read.
pub const DPKG_STATUS_MAX: usize = pezate_pkgdb::MAX_INPUT;
/// Largest `/proc/net/*` file read (each).
pub const PROC_NET_MAX: usize = 8 * 1024 * 1024;
/// Largest other file read (os-release, mountinfo, fstab, swaps).
pub const SMALL_FILE_MAX: usize = 1024 * 1024;
/// Most directory entries looked at in one directory.
pub const DIR_ENTRIES_MAX: usize = 8192;

/// The source words of `unread`.
pub const SOURCES: &[&str] = &[
    "os_release",
    "dpkg_status",
    "systemd_lib",
    "systemd_etc",
    "proc_net_tcp",
    "proc_net_tcp6",
    "proc_net_udp",
    "proc_net_udp6",
    "snapper_configs",
    "mountinfo",
    "fstab",
    "swaps",
];

/// The `unread` words of a dpkg status file that is there but was not
/// used, by reason: `too_large` (over [`DPKG_STATUS_MAX`], or too many
/// entries), `bad_field` (a line or field `pezate-pkgdb` refuses), `io`
/// (not a regular file, or a read error), `other` (any other refusal).
/// A missing file is plain `dpkg_status`.
pub const DPKG_STATUS_UNREAD: &[&str] = &[
    "dpkg_status:too_large",
    "dpkg_status:bad_field",
    "dpkg_status:io",
    "dpkg_status:other",
];

/// The tools looked for: the key written and the paths, any of which
/// counts.
pub const TOOLS: &[(&str, &[&str])] = &[
    (
        "btrfs",
        &["usr/bin/btrfs", "usr/sbin/btrfs", "bin/btrfs", "sbin/btrfs"],
    ),
    ("needrestart", &["usr/sbin/needrestart"]),
    (
        "packagekitd",
        &["usr/libexec/packagekitd", "usr/lib/packagekit/packagekitd"],
    ),
    (
        "polkitd",
        &[
            "usr/lib/polkit-1/polkitd",
            "usr/libexec/polkitd",
            "usr/libexec/polkit-1/polkitd",
        ],
    ),
    ("snapper", &["usr/bin/snapper"]),
    ("ssh_keygen", &["usr/bin/ssh-keygen"]),
];

/// `os`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Os {
    /// `ID`.
    pub id: Option<String>,
    /// `VERSION_ID`.
    pub version_id: Option<String>,
    /// `VERSION_CODENAME`.
    pub version_codename: Option<String>,
}

/// The kind of a listening socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proto {
    /// `tcp` (from `tcp` and `tcp6`).
    Tcp,
    /// `udp` (from `udp` and `udp6`).
    Udp,
}

impl Proto {
    fn word(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// Whether `/` is a btrfs subvolume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subvolume {
    /// btrfs, mounted from its top level.
    TopLevel,
    /// btrfs, mounted from a subvolume below the top level.
    Subvolume,
    /// Not btrfs.
    NotBtrfs,
}

impl Subvolume {
    fn word(self) -> &'static str {
        match self {
            Subvolume::TopLevel => "top_level",
            Subvolume::Subvolume => "subvolume",
            Subvolume::NotBtrfs => "not_btrfs",
        }
    }
}

/// `root_fs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootFs {
    /// A word of [`parse::FS_TYPES`] or `other`.
    pub kind: &'static str,
    /// The subvolume kind.
    pub subvolume: Subvolume,
}

/// `swap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Swap {
    /// No swap in use.
    None,
    /// Partitions only.
    Partition,
    /// Files only.
    File,
    /// More than one kind.
    Mixed,
    /// One kind that is neither.
    Other,
}

impl Swap {
    fn word(self) -> &'static str {
        match self {
            Swap::None => "none",
            Swap::Partition => "partition",
            Swap::File => "file",
            Swap::Mixed => "mixed",
            Swap::Other => "other",
        }
    }
}

/// Counts per list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// `os` (only in `dropped`).
    pub os: usize,
    /// `packages`.
    pub packages: usize,
    /// `units`.
    pub units: usize,
    /// `listening`.
    pub listening: usize,
    /// `snapper_configs`.
    pub snapper_configs: usize,
}

/// Directory entries that could not be read, per list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EntryCounts {
    /// `units`: `.wants` directories (or entries of them) not read.
    pub units: usize,
    /// `snapper_configs`: entries not read.
    pub snapper_configs: usize,
}

/// Everything collected.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// `os`.
    pub os: Os,
    /// `package_manager.apt`.
    pub apt: bool,
    /// `package_manager.dnf`.
    pub dnf: bool,
    /// `packages`, by name.
    pub packages: Vec<(String, String)>,
    /// `units`.
    pub units: Vec<String>,
    /// `listening`.
    pub listening: Vec<(Proto, u16)>,
    /// `snapper_configs`.
    pub snapper_configs: Vec<String>,
    /// `root_fs`; `None` when unread or no mount at `/` was found.
    pub root_fs: Option<RootFs>,
    /// `fstab.root_type`; `None` when there is no line for `/`.
    pub fstab_root: Option<&'static str>,
    /// `swap`; `None` when unread.
    pub swap: Option<Swap>,
    /// `tools`, in [`TOOLS`] order.
    pub tools: Vec<(&'static str, bool)>,
    /// `dropped`.
    pub dropped: Counts,
    /// `refused.units`: distinct unit names pezate refuses.
    pub refused_units: usize,
    /// `over_limit` (`os` is unused).
    pub over_limit: Counts,
    /// `unread_entries`.
    pub unread_entries: EntryCounts,
    /// `unread`, words of [`SOURCES`] (or of [`DPKG_STATUS_UNREAD`]), in
    /// [`SOURCES`] order.
    pub unread: Vec<&'static str>,
}

/// Why [`read_file`] gave nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadError {
    /// There is no such file.
    Missing,
    /// Larger than the limit.
    TooLarge,
    /// Not a regular file (FIFO, device, socket, directory, a link where
    /// none is followed), or opening or reading failed.
    Io,
}

/// Whether the last part of a path may be a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Links {
    /// Follow it: `/proc` (`/proc/net` and `/proc/self` are links) and
    /// os-release (`/etc/os-release` is usually a link to
    /// `../usr/lib/os-release`; both are in places only root writes).
    Follow,
    /// `O_NOFOLLOW`: a link there is refused.
    Refuse,
}

/// Read at most `max` bytes of the regular file `root/rel`.
///
/// open(2) with `O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC` (and
/// `O_NOFOLLOW` for [`Links::Refuse`]), so that a FIFO or a device at
/// the path never blocks the open; then fstat(2) on the descriptor, and
/// only a regular file (inode(7) `S_IFREG`; the `/proc` files report
/// regular) is read. `O_NONBLOCK` has no effect on a regular file
/// (open(2)), so it is left set.
fn read_file(root: &Path, rel: &str, max: usize, links: Links) -> Result<Vec<u8>, ReadError> {
    let mut flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    if links == Links::Refuse {
        flags |= OFlags::NOFOLLOW;
    }
    let fd = rustix::fs::open(root.join(rel), flags, Mode::empty()).map_err(|e| {
        if e == rustix::io::Errno::NOENT {
            ReadError::Missing
        } else {
            ReadError::Io
        }
    })?;
    let st = rustix::fs::fstat(&fd).map_err(|_| ReadError::Io)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(ReadError::Io);
    }
    let f = std::fs::File::from(fd);
    let mut buf = Vec::new();
    let limit = u64::try_from(max)
        .map_err(|_| ReadError::Io)?
        .saturating_add(1);
    f.take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| ReadError::Io)?;
    if buf.len() > max {
        return Err(ReadError::TooLarge);
    }
    Ok(buf)
}

/// One directory listing: the names looked at (`None` for a name that is
/// not UTF-8, so it can be counted), the entries past
/// [`DIR_ENTRIES_MAX`] that were not looked at, and the entries that
/// could not be read.
struct Listing {
    names: Vec<Option<String>>,
    over: usize,
    errors: usize,
}

/// List the directory `root/rel` (not followed further). `None` when the
/// directory cannot be opened.
fn list_dir(root: &Path, rel: &str) -> Option<Listing> {
    let rd = std::fs::read_dir(root.join(rel)).ok()?;
    let mut l = Listing {
        names: Vec::new(),
        over: 0,
        errors: 0,
    };
    for e in rd {
        match e {
            Ok(_) if l.names.len() >= DIR_ENTRIES_MAX => l.over += 1,
            Ok(e) => l.names.push(e.file_name().into_string().ok()),
            Err(_) => l.errors += 1,
        }
    }
    Some(l)
}

fn exists(root: &Path, rel: &str) -> bool {
    std::fs::metadata(root.join(rel)).is_ok_and(|m| m.is_file())
}

/// The `unread` word of a dpkg status file `pezate-pkgdb` refused: a
/// fixed word chosen by the stable error code, never the code itself.
fn dpkg_refusal(e: pezate_pkgdb::Error) -> &'static str {
    match e.code {
        "too_large" | "too_many_stanzas" => "dpkg_status:too_large",
        "bad_name" | "bad_arch" | "bad_version" | "bad_status" | "bad_line" | "not_utf8"
        | "missing_package" | "missing_status" | "missing_arch" | "missing_version"
        | "duplicate_package" | "duplicate_field" | "field_too_long" | "multiline_field"
        | "ambiguous_arch" => "dpkg_status:bad_field",
        _ => "dpkg_status:other",
    }
}

/// Keep the sorted `items` while both limits hold; return the kept ones
/// and how many were left out.
fn cap<T>(
    items: Vec<T>,
    max: usize,
    bytes_max: usize,
    size: impl Fn(&T) -> usize,
) -> (Vec<T>, usize) {
    let total = items.len();
    let mut used = 0usize;
    let mut kept = Vec::new();
    for it in items {
        let s = size(&it);
        if kept.len() >= max || used + s > bytes_max {
            break;
        }
        used += s;
        kept.push(it);
    }
    let over = total - kept.len();
    (kept, over)
}

/// Collect every fact below `root`.
pub fn collect(root: &Path) -> Facts {
    let mut f = Facts::default();

    // os
    // os-release(5): fall back only when /etc/os-release is missing.
    let os = match read_file(root, "etc/os-release", SMALL_FILE_MAX, Links::Follow) {
        Err(ReadError::Missing) => {
            read_file(root, "usr/lib/os-release", SMALL_FILE_MAX, Links::Follow)
        }
        r => r,
    };
    match os {
        Ok(b) => (f.os, f.dropped.os) = parse::os_release(&b),
        Err(_) => f.unread.push("os_release"),
    }

    // package_manager
    f.apt = exists(root, "usr/bin/apt-get");
    f.dnf = exists(root, "usr/bin/dnf");

    // packages
    let db = match read_file(root, "var/lib/dpkg/status", DPKG_STATUS_MAX, Links::Refuse) {
        Ok(b) => pezate_pkgdb::parse_dpkg_status(&b).map_err(dpkg_refusal),
        Err(ReadError::Missing) => Err("dpkg_status"),
        Err(ReadError::TooLarge) => Err("dpkg_status:too_large"),
        Err(ReadError::Io) => Err("dpkg_status:io"),
    };
    // A refused file gives no package at all (the whole list is unread).
    match db {
        Ok(db) => {
            let by = db.by_name();
            let mut list = Vec::new();
            // A name installed with different versions has no one answer.
            f.dropped.packages += by.ambiguous.len();
            for (n, v) in by.installed {
                if check::package_name(&n) && check::package_version(&v) {
                    list.push((n, v));
                } else {
                    f.dropped.packages += 1;
                }
            }
            (f.packages, f.over_limit.packages) =
                cap(list, PACKAGES_MAX, PACKAGES_BYTES_MAX, |(n, v)| {
                    n.len() + v.len()
                });
        }
        Err(word) => f.unread.push(word),
    }

    // units
    let mut units = BTreeSet::new();
    let mut refused = BTreeSet::new();
    for (word, base) in [
        ("systemd_lib", "usr/lib/systemd/system"),
        ("systemd_etc", "etc/systemd/system"),
    ] {
        let Some(top) = list_dir(root, base) else {
            f.unread.push(word);
            continue;
        };
        // Entries not looked at may be `.wants` directories.
        f.over_limit.units += top.over;
        f.unread_entries.units += top.errors;
        for dir in top.names.into_iter().flatten() {
            if !dir.ends_with(".wants") || dir.contains('/') {
                continue;
            }
            let rel = format!("{base}/{dir}");
            match std::fs::metadata(root.join(&rel)) {
                Ok(m) if m.is_dir() => {}
                // A file (or a link to one) named `*.wants`: not a list.
                Ok(_) => continue,
                Err(_) => {
                    f.unread_entries.units += 1;
                    continue;
                }
            }
            let Some(l) = list_dir(root, &rel) else {
                f.unread_entries.units += 1;
                continue;
            };
            f.over_limit.units += l.over;
            f.unread_entries.units += l.errors;
            for name in l.names {
                match name {
                    Some(n) if check::unit_shape(&n) => {
                        if pezate_unit_policy::is_refused_unit(&n) {
                            refused.insert(n);
                        } else {
                            units.insert(n);
                        }
                    }
                    _ => f.dropped.units += 1,
                }
            }
        }
    }
    f.refused_units = refused.len();
    let (kept, over) = cap(
        units.into_iter().collect(),
        UNITS_MAX,
        UNITS_BYTES_MAX,
        String::len,
    );
    f.units = kept;
    f.over_limit.units += over;

    // listening
    let mut ports = BTreeSet::new();
    for (word, rel, proto) in [
        ("proc_net_tcp", "proc/net/tcp", Proto::Tcp),
        ("proc_net_tcp6", "proc/net/tcp6", Proto::Tcp),
        ("proc_net_udp", "proc/net/udp", Proto::Udp),
        ("proc_net_udp6", "proc/net/udp6", Proto::Udp),
    ] {
        match read_file(root, rel, PROC_NET_MAX, Links::Follow) {
            Ok(b) => f.dropped.listening += parse::proc_net(&b, proto, &mut ports),
            Err(_) => f.unread.push(word),
        }
    }
    (f.listening, f.over_limit.listening) = cap(
        ports.into_iter().collect(),
        LISTENING_MAX,
        usize::MAX,
        |_| 0,
    );

    // snapper_configs
    match list_dir(root, "etc/snapper/configs") {
        Some(l) => {
            f.unread_entries.snapper_configs += l.errors;
            let mut set = BTreeSet::new();
            for n in l.names {
                match n {
                    Some(n) if check::snapper_config(&n) => {
                        set.insert(n);
                    }
                    _ => f.dropped.snapper_configs += 1,
                }
            }
            let (kept, over) = cap(set.into_iter().collect(), SNAPPER_MAX, usize::MAX, |_| 0);
            f.snapper_configs = kept;
            f.over_limit.snapper_configs = over + l.over;
        }
        None => f.unread.push("snapper_configs"),
    }

    // root_fs, fstab, swap
    match read_file(root, "proc/self/mountinfo", SMALL_FILE_MAX, Links::Follow) {
        Ok(b) => f.root_fs = parse::mountinfo(&b),
        Err(_) => f.unread.push("mountinfo"),
    }
    match read_file(root, "etc/fstab", SMALL_FILE_MAX, Links::Refuse) {
        Ok(b) => f.fstab_root = parse::fstab_root(&b),
        Err(_) => f.unread.push("fstab"),
    }
    match read_file(root, "proc/swaps", SMALL_FILE_MAX, Links::Follow) {
        Ok(b) => f.swap = Some(parse::swaps(&b)),
        Err(_) => f.unread.push("swaps"),
    }

    // tools
    f.tools = TOOLS
        .iter()
        .map(|(k, paths)| (*k, paths.iter().any(|p| exists(root, p))))
        .collect();

    // `unread` in SOURCES order (a reason after `:` does not count).
    f.unread.sort_by_key(|w| {
        let src = w.split_once(':').map_or(*w, |(s, _)| s);
        SOURCES.iter().position(|s| *s == src)
    });
    f
}

/// Why [`render`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderError {
    /// A string would need escaping (never with values from [`collect`]).
    Unsafe,
    /// The output would exceed [`FACTS_MAX`].
    TooLarge,
}

fn s(out: &mut String, v: &str) -> Result<(), RenderError> {
    if !check::json_plain(v) {
        return Err(RenderError::Unsafe);
    }
    out.push('"');
    out.push_str(v);
    out.push('"');
    Ok(())
}

fn opt(out: &mut String, v: Option<&str>) -> Result<(), RenderError> {
    match v {
        Some(v) => s(out, v),
        None => {
            out.push_str("null");
            Ok(())
        }
    }
}

fn strings(out: &mut String, list: &[String]) -> Result<(), RenderError> {
    out.push('[');
    for (i, v) in list.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        s(out, v)?;
    }
    out.push(']');
    Ok(())
}

/// The `pezate-setup-facts/1` document (see the crate documentation).
pub fn render(f: &Facts) -> Result<Vec<u8>, RenderError> {
    let mut o = String::new();
    o.push_str("{\"schema\":");
    s(&mut o, SCHEMA)?;
    o.push_str(",\"os\":{\"id\":");
    opt(&mut o, f.os.id.as_deref())?;
    o.push_str(",\"version_id\":");
    opt(&mut o, f.os.version_id.as_deref())?;
    o.push_str(",\"version_codename\":");
    opt(&mut o, f.os.version_codename.as_deref())?;
    let _ = write!(
        o,
        "}},\"package_manager\":{{\"apt\":{},\"dnf\":{}}}",
        f.apt, f.dnf
    );
    o.push_str(",\"packages\":[");
    for (i, (n, v)) in f.packages.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push('[');
        s(&mut o, n)?;
        o.push(',');
        s(&mut o, v)?;
        o.push(']');
    }
    o.push_str("],\"units\":");
    strings(&mut o, &f.units)?;
    o.push_str(",\"listening\":[");
    for (i, (p, port)) in f.listening.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        let _ = write!(o, "[\"{}\",{port}]", p.word());
    }
    o.push_str("],\"snapper_configs\":");
    strings(&mut o, &f.snapper_configs)?;
    o.push_str(",\"root_fs\":{\"type\":");
    opt(&mut o, f.root_fs.map(|r| r.kind))?;
    o.push_str(",\"subvolume\":");
    opt(&mut o, f.root_fs.map(|r| r.subvolume.word()))?;
    let _ = write!(
        o,
        "}},\"fstab\":{{\"root_entry\":{},\"root_type\":",
        f.fstab_root.is_some()
    );
    opt(&mut o, f.fstab_root)?;
    o.push_str("},\"swap\":");
    opt(&mut o, f.swap.map(Swap::word))?;
    o.push_str(",\"tools\":{");
    for (i, (k, v)) in f.tools.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        s(&mut o, k)?;
        let _ = write!(o, ":{v}");
    }
    let d = &f.dropped;
    let _ = write!(
        o,
        "}},\"dropped\":{{\"os\":{},\"packages\":{},\"units\":{},\"listening\":{},\"snapper_configs\":{}}}",
        d.os, d.packages, d.units, d.listening, d.snapper_configs
    );
    let _ = write!(o, ",\"refused\":{{\"units\":{}}}", f.refused_units);
    let l = &f.over_limit;
    let _ = write!(
        o,
        ",\"over_limit\":{{\"packages\":{},\"units\":{},\"listening\":{},\"snapper_configs\":{}}}",
        l.packages, l.units, l.listening, l.snapper_configs
    );
    let _ = write!(
        o,
        ",\"unread_entries\":{{\"units\":{},\"snapper_configs\":{}}}",
        f.unread_entries.units, f.unread_entries.snapper_configs
    );
    o.push_str(",\"unread\":[");
    for (i, w) in f.unread.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        s(&mut o, w)?;
    }
    o.push_str("]}\n");
    if o.len() > FACTS_MAX {
        return Err(RenderError::TooLarge);
    }
    Ok(o.into_bytes())
}

#[cfg(test)]
mod tests;
