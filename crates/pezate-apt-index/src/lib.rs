// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The signed apt lists, read the strict way: one fixed `gpgv` call per
//! `InRelease`, the signed body parsed as deb822, the `Packages` lists
//! bound to it by SHA-256, and a `.deb` bound to a `Packages` stanza by
//! SHA-256. The automatic-approval gate of the executor and the root
//! helper that keeps previous `.deb` files share this code.
//!
//! Written from the specifications only: the Debian repository format
//! (wiki.debian.org/DebianRepository/Format), deb822(5), Debian Policy
//! 5.1 (control file syntax), 5.6.1 (package names), 5.6.7 and 5.6.12
//! (versions), gpgv(1), apt_preferences(5) and RFC 2822 section 3.3 (the
//! `Valid-Until` date). No other tool's source or test tables were read.
//!
//! # What is trusted
//!
//! Only what `gpgv` printed as the signed text of an `InRelease` that it
//! verified against the fixed distribution keyring. The unsigned outer
//! text of the file is never parsed for values; it is only checked for
//! its shape (one cleartext header, nothing after the signature) before
//! `gpgv` sees it, see [`clearsign`].
//!
//! Every file is opened without following links, checked to belong to the
//! expected owner and not to be writable by group or others, read once
//! into memory under a size cap, and the same bytes are hashed, piped to
//! `gpgv` and parsed, see [`fsread`]. A list whose name looks like a
//! `Packages` list but that cannot be read in full as a plain file (a
//! compressed list among them) fails the whole scan with
//! [`Code::ListsUnreadable`]: an origin that cannot be counted is never
//! assumed absent.
//!
//! # Layers
//!
//! - [`gpgv`]: the fixed invocation, the runner trait, the status reading.
//! - [`release`], [`packages`]: the strict parsers (pure).
//! - [`lists`]: the scan of an apt lists directory, the security gate and
//!   the chain check; [`lists::verify_chain_bytes`] checks bytes kept
//!   elsewhere (no directory scan).

#![forbid(unsafe_code)]

pub mod autogate;
pub mod clearsign;
mod date;
pub mod deb822;
pub mod fsread;
pub mod gpgv;
pub mod lists;
pub mod packages;
pub mod release;

#[cfg(test)]
mod gpgv_real_tests;
#[cfg(test)]
mod multisig_tests;
#[cfg(test)]
mod noble_status_tests;
#[cfg(test)]
mod tests;

use sha2::{Digest, Sha256};

/// The apt lists directory.
pub const APT_LISTS_DIR: &str = "/var/lib/apt/lists";

/// A reason the gate or the chain check refuses. [`Code::word`] is the
/// neutral word (for the root helper's audit detail), [`Code::auto_word`]
/// the word the automatic-approval gate reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Code {
    /// The clearsign frame, the signed body or a `gpgv` status line set
    /// is not of the one accepted shape.
    InreleaseMalformed,
    /// A list that looks like a `Packages` list cannot be read in full
    /// with these checks, or the lists directory itself fails them.
    ListsUnreadable,
    /// `gpgv` could not be run, timed out, printed too much, or its home
    /// directory is not the private empty one.
    GpgvFailed,
    /// The keyring file is a link, not a regular file, not root's, or
    /// writable by group or others.
    KeyringUnsafe,
    /// A `Packages` list does not match the size and SHA-256 its
    /// `InRelease` gives, or the stanzas of one package disagree, or a
    /// `.deb` does not match its stanza.
    Sha256Mismatch,
    /// The same (name, version, architecture) is also offered by a list
    /// that is not bound to a verified `InRelease`.
    OtherOriginSameVersion,
    /// No bound stanza is in the distribution's security suite.
    NotSecurityOrigin,
    /// No stanza for the package at all.
    NoStanza,
    /// `gpgv` did not accept the `InRelease` with the fixed keyring (only
    /// from the chain check on kept bytes; in a scan such an origin is
    /// simply not bound).
    InreleaseNotSigned,
    /// `Valid-Until` is in the past, when the caller asked to enforce it.
    InreleaseExpired,
    /// The operating system (os-release) is not a row of [`DISTROS`].
    OsNotSupported,
    /// The operating system is a row of [`DISTROS`] that is not
    /// [`Distro::measured`]: the gate is not run there.
    ReleaseNotMeasured,
}

impl Code {
    /// The neutral word.
    pub fn word(self) -> &'static str {
        match self {
            Code::InreleaseMalformed => "inrelease_malformed",
            Code::ListsUnreadable => "lists_unreadable",
            Code::GpgvFailed => "gpgv_failed",
            Code::KeyringUnsafe => "keyring_unsafe",
            Code::Sha256Mismatch => "sha256_mismatch",
            Code::OtherOriginSameVersion => "other_origin_same_version",
            Code::NotSecurityOrigin => "not_security_origin",
            Code::NoStanza => "no_stanza",
            Code::InreleaseNotSigned => "inrelease_not_signed",
            Code::InreleaseExpired => "inrelease_expired",
            Code::OsNotSupported => "os_not_supported",
            Code::ReleaseNotMeasured => "release_not_measured",
        }
    }

    /// The word of the automatic-approval gate. A missing stanza and an
    /// unsigned `InRelease` both mean "not from the security suite".
    pub fn auto_word(self) -> &'static str {
        match self {
            Code::InreleaseMalformed => "auto_inrelease_malformed",
            Code::ListsUnreadable => "auto_lists_unreadable",
            Code::GpgvFailed => "auto_gpgv_failed",
            Code::KeyringUnsafe => "auto_keyring_unsafe",
            Code::Sha256Mismatch => "auto_sha256_mismatch",
            Code::OtherOriginSameVersion => "auto_other_origin_same_version",
            Code::NotSecurityOrigin | Code::NoStanza | Code::InreleaseNotSigned => {
                "auto_not_security_origin"
            }
            Code::InreleaseExpired => "auto_inrelease_expired",
            Code::OsNotSupported => "os_not_supported",
            Code::ReleaseNotMeasured => "release_not_measured",
        }
    }
}

/// A refusal: the code and a detail of a fixed shape (a list file name or
/// a package name, never free text from a file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Why.
    pub code: Code,
    /// What it is about (a list file name, a package key or a fixed
    /// word), for the audit detail.
    pub detail: String,
}

impl Refusal {
    pub(crate) fn new(code: Code, detail: impl Into<String>) -> Refusal {
        Refusal {
            code,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.word(), self.detail)
    }
}

impl std::error::Error for Refusal {}

/// One distribution this crate knows: the keyring that signs its archive,
/// the `Origin` of its `InRelease` files and how its security suite is
/// named in them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distro {
    /// `ID` in os-release.
    pub id: &'static str,
    /// `VERSION_ID` in os-release.
    pub version_id: &'static str,
    /// The keyring, a constant path (never configurable).
    pub keyring: &'static str,
    /// The `Origin` field of the archive's `InRelease`. The main archive
    /// and the security archive of every row give the same value.
    pub origin: &'static str,
    /// `VERSION_CODENAME` in os-release, and the release codename the
    /// security suite is named after (see [`SecurityNaming`]).
    pub codename: &'static str,
    /// How the signed `Suite` and `Codename` of the security suite are
    /// formed from [`Distro::codename`].
    pub security: SecurityNaming,
    /// Whether the security suite's `InRelease` must carry
    /// `Valid-Until` (see [`lists::ListsIndex::security_gate`]). Debian's
    /// does; Ubuntu's does not, and a `Valid-Until` there is still
    /// checked when present.
    pub requires_valid_until: bool,
    /// Whether the security gate was measured on this release: its
    /// archive's `InRelease` files and security suite seen as the row
    /// says. A row that is not measured is still known (os-release names
    /// it, and other readers such as the boot checks tell it from an
    /// unknown OS), but the security gate refuses it
    /// ([`Code::ReleaseNotMeasured`]): a package built for a measured
    /// release can be installed on it, so nothing there is approved
    /// automatically.
    pub measured: bool,
}

/// How a distribution names its security suite in the signed text of an
/// `InRelease`. The Debian repository format
/// (wiki.debian.org/DebianRepository/Format) makes `Suite` and
/// `Codename` single words; the two archives fill them differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityNaming {
    /// Ubuntu: `Suite: <codename>-security` and `Codename: <codename>`
    /// (`Suite: noble-security`, `Codename: noble`).
    SuiteSuffix,
    /// Debian: `Codename: <codename>-security`, and `Suite` the release
    /// class with `-security` added (`Codename: bookworm-security`,
    /// `Suite: oldstable-security`). The class (`stable`, `oldstable`,
    /// ...) moves when a new release comes out, so only its shape is
    /// checked: one or more lowercase ASCII letters, then `-security`.
    /// The release itself is bound by the exact `Codename`.
    CodenameSuffix,
}

impl SecurityNaming {
    /// Whether the signed `suite` and `release_codename` of an
    /// `InRelease` name the security suite of `codename`.
    pub fn is_security_suite(
        self,
        codename: &str,
        suite: Option<&str>,
        release_codename: Option<&str>,
    ) -> bool {
        let (Some(suite), Some(release_codename)) = (suite, release_codename) else {
            return false;
        };
        match self {
            SecurityNaming::SuiteSuffix => {
                suite.strip_suffix("-security") == Some(codename) && release_codename == codename
            }
            SecurityNaming::CodenameSuffix => {
                release_codename.strip_suffix("-security") == Some(codename)
                    && suite.strip_suffix("-security").is_some_and(|class| {
                        !class.is_empty() && class.bytes().all(|b| b.is_ascii_lowercase())
                    })
            }
        }
    }
}

/// The fixed keyring of Ubuntu's archive (the `ubuntu-keyring` package).
pub const UBUNTU_ARCHIVE_KEYRING: &str = "/usr/share/keyrings/ubuntu-archive-keyring.gpg";

/// The fixed keyring of Debian's archive as Debian 12 installs it: a
/// regular file of the `debian-archive-keyring` package. The Debian 12
/// row of [`DISTROS`] names it; it holds the keys of both the main
/// archive and the security archive.
pub const DEBIAN_ARCHIVE_KEYRING: &str = "/usr/share/keyrings/debian-archive-keyring.gpg";

/// The fixed keyring of Debian's archive as Debian 13 installs it: the
/// regular file of the `debian-archive-keyring` package under its `.pgp`
/// name. On Debian 13 the package's `.gpg` name
/// ([`DEBIAN_ARCHIVE_KEYRING`]) is a link to this file, and a keyring
/// reached through a link is refused (`keyring_unsafe`, `link`), so the
/// Debian 13 row of [`DISTROS`] names this file itself.
pub const DEBIAN_ARCHIVE_KEYRING_PGP: &str = "/usr/share/keyrings/debian-archive-keyring.pgp";

/// Every file the security gate trusts, a fixed list: the archive
/// keyrings of the `ubuntu-keyring` and `debian-archive-keyring`
/// packages (the latter under both the name Debian 12 installs it as
/// and the `.pgp` name of Debian 13), and the `gpgv` program
/// ([`gpgv::GPGV`]). No configuration, environment variable or argument
/// adds to it or changes a path; every row of [`DISTROS`] names one of
/// these keyrings (the Ubuntu rows the first, Debian 12 the second,
/// Debian 13 the third). Each is opened with no link on the way, the
/// last component included: a root that is missing, a link or fails a
/// check refuses (`keyring_unsafe`, `gpgv_failed`), and the caller keeps the
/// plan for a person.
pub const TRUSTED_ROOTS: &[&str] = &[
    UBUNTU_ARCHIVE_KEYRING,
    DEBIAN_ARCHIVE_KEYRING,
    DEBIAN_ARCHIVE_KEYRING_PGP,
    gpgv::GPGV,
];

/// The only distributions the gate knows. An unknown one never passes,
/// and neither does a known one that is not [`Distro::measured`]
/// (Ubuntu 26.04 in this version).
/// The first row stays Ubuntu 24.04 (tests of other crates take it).
///
/// The same four releases as the packaging's targets
/// (`packaging/deb-target.sh`; a test reads that file and compares the
/// codenames). `VERSION_ID` is the major release only on Debian (`12`,
/// not a point release) and `YY.MM` on Ubuntu. The values are those the
/// archives publish: `Origin: Debian` on deb.debian.org and on
/// security.debian.org, `Origin: Ubuntu` on the Ubuntu archive.
///
/// Debian signs its `InRelease` files with more than one key (the
/// current and the previous archive key, and on a stable release the
/// release key); [`gpgv::judge`] takes one or more good signatures by
/// keys of the fixed keyring and does not count a signature whose key
/// is not in it.
pub const DISTROS: &[Distro] = &[
    Distro {
        id: "ubuntu",
        version_id: "24.04",
        keyring: UBUNTU_ARCHIVE_KEYRING,
        origin: "Ubuntu",
        codename: "noble",
        security: SecurityNaming::SuiteSuffix,
        requires_valid_until: false,
        measured: true,
    },
    Distro {
        id: "ubuntu",
        version_id: "26.04",
        keyring: UBUNTU_ARCHIVE_KEYRING,
        origin: "Ubuntu",
        codename: "resolute",
        security: SecurityNaming::SuiteSuffix,
        requires_valid_until: false,
        // Known, not measured: the security gate refuses it.
        measured: false,
    },
    Distro {
        id: "debian",
        version_id: "12",
        keyring: DEBIAN_ARCHIVE_KEYRING,
        origin: "Debian",
        codename: "bookworm",
        security: SecurityNaming::CodenameSuffix,
        requires_valid_until: true,
        measured: true,
    },
    Distro {
        id: "debian",
        version_id: "13",
        keyring: DEBIAN_ARCHIVE_KEYRING_PGP,
        origin: "Debian",
        codename: "trixie",
        security: SecurityNaming::CodenameSuffix,
        requires_valid_until: true,
        measured: true,
    },
];

/// The longest os-release file read.
pub const MAX_OS_RELEASE: u64 = 64 * 1024;

/// The row of [`DISTROS`] that os-release (os-release(5): `KEY=value`
/// lines, the value plain or in one pair of double or single quotes,
/// `#` comments) names by `ID` and `VERSION_ID`, whose
/// `VERSION_CODENAME` must also be the row's. Anything else, a missing
/// field or a field given twice included, is [`Code::OsNotSupported`]
/// (detail `os_release`).
///
/// A row that is not [`Distro::measured`] is returned too: this names
/// the release, it does not say the security gate may run on it
/// ([`autogate::system_distro`] and
/// [`lists::ListsIndex::security_gate`] refuse such a row).
pub fn distro_of_os_release(bytes: &[u8]) -> Result<&'static Distro, Refusal> {
    let no = || Refusal::new(Code::OsNotSupported, "os_release");
    let text = std::str::from_utf8(bytes).map_err(|_| no())?;
    let field = |k: &str| -> Result<Option<&str>, Refusal> {
        let mut found = None;
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let Some(v) = line.strip_prefix(k).and_then(|r| r.strip_prefix('=')) else {
                continue;
            };
            if found.is_some() {
                return Err(no());
            }
            let v = match v.as_bytes().first() {
                Some(q @ (b'"' | b'\'')) => {
                    let q = char::from(*q);
                    v.strip_prefix(q)
                        .and_then(|r| r.strip_suffix(q))
                        .ok_or_else(no)?
                }
                _ => v,
            };
            found = Some(v);
        }
        Ok(found)
    };
    let (Some(id), Some(version_id), Some(codename)) = (
        field("ID")?,
        field("VERSION_ID")?,
        field("VERSION_CODENAME")?,
    ) else {
        return Err(no());
    };
    distro(id, version_id)
        .filter(|d| d.codename == codename)
        .ok_or_else(no)
}

/// The row of [`DISTROS`] for os-release's `ID` and `VERSION_ID`.
pub fn distro(id: &str, version_id: &str) -> Option<&'static Distro> {
    DISTROS
        .iter()
        .find(|d| d.id == id && d.version_id == version_id)
}

/// The Debian architecture name of the target this crate was built for,
/// fixed at build time; `None` for a target outside the list below.
///
/// | `target_arch` (and ABI) | Debian name |
/// |---|---|
/// | `x86_64`, 64-bit pointers (not the x32 ABI) | `amd64` |
/// | `aarch64` | `arm64` |
/// | `arm`, ABI `eabihf` | `armhf` |
/// | `x86` | `i386` |
/// | `powerpc64`, little endian | `ppc64el` |
/// | `s390x` | `s390x` |
/// | `riscv64` | `riscv64` |
///
/// Only Linux targets are mapped. The x32 ABI (`x86_64` with 32-bit
/// pointers, Debian's `x32`) is not `amd64` and is not mapped.
pub const NATIVE_ARCH: Option<&str> = native_arch_const();

const fn native_arch_const() -> Option<&'static str> {
    if cfg!(not(target_os = "linux")) {
        return None;
    }
    if cfg!(all(target_arch = "x86_64", target_pointer_width = "64")) {
        Some("amd64")
    } else if cfg!(target_arch = "aarch64") {
        Some("arm64")
    } else if cfg!(all(target_arch = "arm", target_abi = "eabihf")) {
        Some("armhf")
    } else if cfg!(target_arch = "x86") {
        Some("i386")
    } else if cfg!(all(target_arch = "powerpc64", target_endian = "little")) {
        Some("ppc64el")
    } else if cfg!(target_arch = "s390x") {
        Some("s390x")
    } else if cfg!(target_arch = "riscv64") {
        Some("riscv64")
    } else {
        None
    }
}

/// The native architecture to pass to
/// [`lists::ListsIndex::security_gate`], from the one fixed source: the
/// target the executor binary was built for ([`NATIVE_ARCH`]). The
/// executor's package is built per Debian architecture and dpkg installs
/// it only on a system of that architecture, so this is the system's
/// `dpkg --print-architecture` without running anything.
///
/// Callers must use this function and must never take the native
/// architecture from configuration, a plan, a message or any other
/// input: a wrong word would make the gate skip the architecture apt may
/// actually pick. A target outside the mapped list is a refusal
/// ([`Code::NotSecurityOrigin`], detail `native_arch`), never a guess.
pub fn native_arch() -> Result<&'static str, Refusal> {
    NATIVE_ARCH.ok_or_else(|| Refusal::new(Code::NotSecurityOrigin, "native_arch"))
}

/// SHA-256 of `bytes`, 64 lowercase hex digits.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    s
}

/// Whether `s` is 64 lowercase hex digits.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
