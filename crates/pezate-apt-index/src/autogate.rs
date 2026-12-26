// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The security-update gate of automatic approval over the real files:
//! one scan of the apt lists ([`crate::lists::scan`]) checked with the
//! fixed `gpgv` call against the distribution's fixed keyring, the
//! security gate over it ([`crate::lists::ListsIndex::security_gate`])
//! with the native architecture of [`crate::native_arch`], the `.deb`
//! files of apt's cache hashed for the check just before the apply, and
//! dpkg's status file read after the apply.
//!
//! Written from the specifications only: os-release(5), apt-get(8) (the
//! package cache `/var/cache/apt/archives/`), dpkg-query(1) and deb822(5)
//! (the `Package`, `Architecture`, `Status`, `Version` and `Source`
//! fields of dpkg's status file), and the Debian repository format. No
//! other tool's source or test tables were read.
//!
//! # What is trusted
//!
//! Only the roots of [`crate::TRUSTED_ROOTS`]: the distribution's
//! keyring of the row of [`crate::DISTROS`] that os-release names, and
//! [`crate::gpgv::GPGV`]. Their paths are constants; nothing here takes a
//! path, a keyring or an architecture from configuration, the
//! environment or an argument. A root that is missing or unsafe is a
//! refusal ([`Code::KeyringUnsafe`], [`Code::GpgvFailed`]), never a pass
//! and never a silent error: the caller keeps the plan for a person.
//!
//! # The `.deb` files
//!
//! [`AutoGate::cached_deb`] reads, for one package, the one file of apt's
//! cache with the package's file name ([`deb_file_name`]), checks that it
//! is a regular file of root's, not writable by group or others, and
//! hashes it. The caller compares its size and SHA-256 with the ones the
//! signed stanza gave at the decision (kept with the approval, so no scan
//! is needed): that is the chain InRelease -> Packages -> .deb on the
//! bytes in the cache right before the apply. The file is then applied
//! by its path, not through the descriptor hashed here; only root can
//! write the cache directory, so a change between the two needs root.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use sha2::{Digest, Sha256};

use crate::deb822::{self, Limits};
use crate::fsread::{self, Problem};
use crate::gpgv::{Gpgv, Runner, SystemRunner};
use crate::lists::{self, OriginFacts, ScanOptions};
use crate::packages::Key;
use crate::{Code, Distro, Refusal};

/// apt's package cache (apt-get(8)).
pub const ARCHIVES_DIR: &str = "/var/cache/apt/archives";
/// dpkg's status file.
pub const DPKG_STATUS_FILE: &str = "/var/lib/dpkg/status";
/// os-release, and the file read when it is a link or missing
/// (os-release(5)).
pub const OS_RELEASE: [&str; 2] = ["/etc/os-release", "/usr/lib/os-release"];
/// The largest dpkg status file read (64 MiB).
pub const MAX_DPKG_STATUS: u64 = 64 * 1024 * 1024;

const STATUS_LIMITS: Limits = Limits {
    max_stanzas: 200_000,
    max_fields: 64,
    max_line: 256 * 1024,
};

/// Where the gate reads. Production uses [`Places::system`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The apt lists directory.
    pub lists: PathBuf,
    /// apt's package cache.
    pub archives: PathBuf,
    /// dpkg's status file.
    pub dpkg_status: PathBuf,
    /// The owner of every list, of the cache directory and of the status
    /// file (root).
    pub owner: u32,
    /// The owner a cached `.deb` must have (root: a finished download is
    /// root's; apt's download user owns only the `partial/` directory).
    pub cache_owner: u32,
}

impl Places {
    /// The production places: [`crate::APT_LISTS_DIR`],
    /// [`ARCHIVES_DIR`], [`DPKG_STATUS_FILE`], root for all of them and
    /// for a cached `.deb`.
    pub fn system() -> Places {
        Places {
            lists: PathBuf::from(crate::APT_LISTS_DIR),
            archives: PathBuf::from(ARCHIVES_DIR),
            dpkg_status: PathBuf::from(DPKG_STATUS_FILE),
            owner: 0,
            cache_owner: 0,
        }
    }
}

/// One package the gate passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The package.
    pub key: Key,
    /// Its source package name (the binary name when the stanza names
    /// none).
    pub source: String,
    /// The SHA-256 of its `.deb`, from the signed stanza.
    pub sha256: String,
    /// The size of its `.deb`.
    pub size: u64,
    /// The security suite's origin the pass rests on.
    pub origin: OriginFacts,
    /// The `Date` of that `InRelease`'s signed text, seconds since the
    /// epoch (recorded only: an old index served again can pass only
    /// versions newer than the installed ones).
    pub date: Option<i64>,
}

/// The file of apt's cache that holds one package's `.deb`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedDeb {
    /// Its name in the cache ([`deb_file_name`]).
    pub file: String,
    /// Its size.
    pub size: u64,
    /// SHA-256 of its bytes.
    pub sha256: String,
}

/// The name of a package's `.deb` in apt's cache:
/// `<name>_<version>_<arch>.deb`, with every `:` of the version (the
/// epoch's) written `%3a`.
///
/// Read: Debian Policy (the `name_version_arch.deb` form), dpkg-name(1),
/// apt-get(8) and apt.conf(5) (the cache directory); these do not settle
/// how the epoch's colon is written, and the `%3a` form was observed on
/// the cache of an Ubuntu 24.04 host. A name that does not match is
/// simply not found (the procedure then waits for a person).
pub fn deb_file_name(key: &Key) -> String {
    format!(
        "{}_{}_{}.deb",
        key.name,
        key.version.replace(':', "%3a"),
        key.arch
    )
}

/// What one gate check read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRead {
    /// Every key, in the order asked.
    pub found: Vec<Found>,
    /// The SHA-256 of the keyring (a fact, not a check).
    pub keyring_sha256: String,
    /// The native architecture used ([`crate::native_arch`]).
    pub native_arch: &'static str,
    /// The distribution.
    pub distro: &'static Distro,
    /// [`Gpgv::homedir_leftovers`] after the scan.
    pub homedir_leftovers: u64,
}

/// One package as dpkg's status file has it installed (`Status:
/// install ok installed`; a package on hold, `hold ok installed`, counts
/// as not installed, so the check after the apply refuses it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// Binary package name.
    pub name: String,
    /// Architecture.
    pub arch: String,
    /// Installed version.
    pub version: String,
    /// Source package name (the binary name when the stanza names none;
    /// a version in parentheses is dropped).
    pub source: String,
}

/// The distribution os-release names ([`crate::distro_of_os_release`]),
/// read from [`OS_RELEASE`] as root's file with no link (the second
/// path when the first is a link or missing).
/// A row that is not [`Distro::measured`] is
/// [`Code::ReleaseNotMeasured`] (detail `os_release`): the gate has no
/// distribution there.
pub fn system_distro() -> Result<&'static Distro, Refusal> {
    distro_from(Path::new(OS_RELEASE[0]), Path::new(OS_RELEASE[1]), 0)
}

/// [`system_distro`] with the two paths and their owner given (tests).
pub(crate) fn distro_from(
    first: &Path,
    second: &Path,
    owner: u32,
) -> Result<&'static Distro, Refusal> {
    let no = |p: Problem| Refusal::new(Code::OsNotSupported, format!("os_release_{}", p.word()));
    let bytes = match fsread::read_path(first, owner, crate::MAX_OS_RELEASE) {
        Ok(b) => b,
        Err(Problem::Link | Problem::Missing) => {
            fsread::read_path(second, owner, crate::MAX_OS_RELEASE).map_err(no)?
        }
        Err(p) => return Err(no(p)),
    };
    let d = crate::distro_of_os_release(&bytes)?;
    if !d.measured {
        return Err(Refusal::new(Code::ReleaseNotMeasured, "os_release"));
    }
    Ok(d)
}

/// The gate.
#[derive(Debug)]
pub struct AutoGate<R> {
    gpgv: Gpgv<R>,
    distro: &'static Distro,
    places: Places,
}

impl AutoGate<SystemRunner> {
    /// The production gate for `distro`: [`Gpgv::system`] with the
    /// executor's uid `homedir_owner`, and [`Places::system`].
    pub fn system(distro: &'static Distro, homedir_owner: u32) -> AutoGate<SystemRunner> {
        AutoGate {
            gpgv: Gpgv::system(distro, homedir_owner),
            distro,
            places: Places::system(),
        }
    }
}

impl<R: Runner> AutoGate<R> {
    /// A gate with another `gpgv` call and other places; for this crate's
    /// tests only.
    #[cfg(test)]
    pub(crate) fn with_parts(gpgv: Gpgv<R>, distro: &'static Distro, places: Places) -> Self {
        AutoGate {
            gpgv,
            distro,
            places,
        }
    }

    /// The distribution.
    pub fn distro(&self) -> &'static Distro {
        self.distro
    }

    /// [`Gpgv::homedir_leftovers`].
    pub fn homedir_leftovers(&self) -> u64 {
        self.gpgv.homedir_leftovers()
    }

    /// Scan the lists now and run the security gate for `keys`: the
    /// distribution's security suite ([`crate::Distro::security`]), the native
    /// architecture of [`crate::native_arch`], `Valid-Until` checked
    /// against this system's clock. Nothing is kept between
    /// calls. The answer has one [`Found`] per key, in order.
    pub fn check(&mut self, keys: &[Key]) -> Result<GateRead, Refusal> {
        let native = crate::native_arch()?;
        if keys.is_empty() {
            return Err(Refusal::new(Code::NoStanza, "no_package"));
        }
        let mut opts = ScanOptions::new(self.places.owner);
        opts.names = Some(keys.iter().map(|k| k.name.clone()).collect());
        // The clock decides whether the security suite's `Valid-Until`
        // has passed; one before the epoch cannot be compared.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .ok_or_else(|| Refusal::new(Code::InreleaseExpired, "clock_invalid"))?;
        let idx = lists::scan(&self.places.lists, &self.gpgv, &opts)?;
        let ev = idx.security_gate(self.distro, self.distro.codename, native, now, keys)?;
        let date_of = |file: &Option<String>| {
            idx.inreleases
                .iter()
                .find(|ir| Some(&ir.file) == file.as_ref())
                .and_then(|ir| match &ir.state {
                    lists::InReleaseState::Signed { release, .. } => release.date,
                    lists::InReleaseState::Rejected(_) => None,
                })
        };
        let found = ev
            .into_iter()
            .map(|e| Found {
                date: date_of(&e.origin.inrelease_file),
                source: e.info.source,
                sha256: e.info.sha256,
                size: e.info.size,
                key: e.key,
                origin: e.origin,
            })
            .collect();
        Ok(GateRead {
            found,
            keyring_sha256: idx.keyring.sha256.clone(),
            native_arch: native,
            distro: self.distro,
            homedir_leftovers: self.gpgv.homedir_leftovers(),
        })
    }

    /// The file of apt's cache named [`deb_file_name`] for `key`, hashed
    /// now, when it is a regular file of root's that group and others
    /// cannot write, reached with no link; `None` when it is not there.
    /// One that is there but not of that kind, or cannot be read, is
    /// [`Code::Sha256Mismatch`] (detail `deb_<word>`). A cache directory
    /// that is missing or fails these checks holds nothing.
    pub fn cached_deb(&self, key: &Key) -> Result<Option<CachedDeb>, Refusal> {
        let Ok(dir) = fsread::open_dir(&self.places.archives, self.places.owner, None) else {
            return Ok(None);
        };
        let file = deb_file_name(key);
        if file.contains('/') {
            return Ok(None);
        }
        match hash_cached(&dir, file.as_bytes(), self.places.cache_owner) {
            Ok((size, sha256)) => Ok(Some(CachedDeb { file, size, sha256 })),
            Err(Problem::Missing) => Ok(None),
            Err(p) => Err(Refusal::new(
                Code::Sha256Mismatch,
                format!("{}:deb_{}", key.name, p.word()),
            )),
        }
    }

    /// dpkg's status file now, for the packages named by `wanted`
    /// (name, architecture): each installed one (`Status: install ok
    /// installed`) with its version and source name. A package not
    /// installed is left out. A file that [`crate::fsread`] refuses (a
    /// link, not a regular file of the owner, writable by group or
    /// others, over its size cap, or a read error) or that does not
    /// parse, or one that lists a package twice, is
    /// [`Code::ListsUnreadable`] (detail `dpkg_status:<word>`).
    pub fn installed(&self, wanted: &[(String, String)]) -> Result<Vec<Installed>, Refusal> {
        read_installed(&self.places.dpkg_status, self.places.owner, wanted)
    }
}

/// Open `name` in the cache `dir` with no link, check it (a regular file
/// of `owner`, not writable by group or others) and hash it: its size
/// and SHA-256.
fn hash_cached(
    dir: &impl std::os::fd::AsFd,
    name: &[u8],
    owner: u32,
) -> Result<(u64, String), Problem> {
    use std::os::unix::ffi::OsStrExt;
    let fd = rfs::openat(
        dir,
        std::ffi::OsStr::from_bytes(name),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        rustix::io::Errno::NOENT => Problem::Missing,
        rustix::io::Errno::LOOP => Problem::Link,
        _ => Problem::Io,
    })?;
    let st = rfs::fstat(&fd).map_err(|_| Problem::Io)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(Problem::NotRegular);
    }
    if st.st_uid != owner {
        return Err(Problem::WrongOwner);
    }
    if st.st_mode & 0o022 != 0 {
        return Err(Problem::Writable);
    }
    let size = u64::try_from(st.st_size).map_err(|_| Problem::Io)?;
    let mut f = std::fs::File::from(fd).take(size.saturating_add(1));
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|_| Problem::Io)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        h.update(buf.get(..n).ok_or(Problem::Io)?);
    }
    if total != size {
        return Err(Problem::Io);
    }
    Ok((size, crate::hex(&h.finalize())))
}

/// [`AutoGate::installed`] over the status file at `path`, owned by
/// `owner`.
pub(crate) fn read_installed(
    path: &Path,
    owner: u32,
    wanted: &[(String, String)],
) -> Result<Vec<Installed>, Refusal> {
    let bad = |w: &str| Refusal::new(Code::ListsUnreadable, format!("dpkg_status:{w}"));
    let bytes = fsread::read_path(path, owner, MAX_DPKG_STATUS).map_err(|p| bad(p.word()))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| bad("not_utf8"))?;
    let want: BTreeSet<(&str, &str)> = wanted
        .iter()
        .map(|(n, a)| (n.as_str(), a.as_str()))
        .collect();
    let mut out: Vec<Installed> = Vec::new();
    deb822::for_each_stanza(
        text,
        STATUS_LIMITS,
        |s| {
            let (Some(name), Some(arch)) = (s.single("Package")?, s.single("Architecture")?) else {
                return Ok(());
            };
            if !want.contains(&(name, arch)) {
                return Ok(());
            }
            if s.single("Status")? != Some("install ok installed") {
                return Ok(());
            }
            if out.iter().any(|i| i.name == name && i.arch == arch) {
                return Err("duplicate_package");
            }
            let version = s.single("Version")?.ok_or("no_version")?;
            let source = s
                .single("Source")?
                .and_then(|v| v.split(' ').next())
                .filter(|v| !v.is_empty())
                .unwrap_or(name);
            out.push(Installed {
                name: name.to_string(),
                arch: arch.to_string(),
                version: version.to_string(),
                source: source.to_string(),
            });
            Ok(())
        },
        |w| w,
    )
    .map_err(bad)?;
    Ok(out)
}
