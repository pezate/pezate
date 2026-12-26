// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The apt lists directory, read once: every `*_InRelease` checked with
//! `gpgv`, every list that looks like a `Packages` list read in full and
//! bound (or not) to a verified `InRelease` by size and SHA-256; then the
//! security gate and the chain check over what was read.
//!
//! # File names
//!
//! The name of a list is only used to pair it with its `InRelease`: a
//! verified `<prefix>_InRelease` that lists `<path>` under `SHA256`
//! (`main/binary-amd64/Packages`, uncompressed) binds the list named
//! `<prefix>_<path with '/' as '_'>`. Which suite a list belongs to is
//! decided by the signed text (`Origin`, `Suite`, `Codename`), never by
//! the name. A name claimed by two `InRelease` files binds to neither.
//!
//! # Flat repositories
//!
//! A flat repository (wiki.debian.org/DebianRepository/Format, "Flat
//! Repository Format"; `deb uri directory/`, or `Suites: directory/`
//! with no `Components`) keeps its `InRelease` and its `Packages` list
//! side by side in `directory/`, so its `InRelease` lists the list as
//! `Packages`, with no component, and apt names both files with the same
//! prefix (`<prefix>_InRelease`, `<prefix>_Packages`). Such a list is
//! paired and bound exactly as above (the same signature, size and
//! SHA-256 checks); its `Filename` values may start with `./`
//! ([`crate::packages`]). A flat repository has no `Suite` the security
//! gate would take for the security suite unless it says so in its
//! signed text.
//!
//! # Lists that cannot be read
//!
//! A name that contains `_Packages`, or contains `binary-` and does not
//! end in `_Sources`, is a `Packages` list. Unless it ends in `_Packages`
//! and is a plain, uncompressed file that [`crate::fsread`] reads in full
//! (no link, a regular file of the owner that group and others cannot
//! write, within its size cap) and that parses in full, the whole scan
//! fails with [`Code::ListsUnreadable`] (a compressed list may offer the
//! same package from another origin, and is not unpacked). An
//! `InRelease` that `fsread` refuses fails the same way. `Release`
//! and `Release.gpg` pairs are not counted (their lists are not bound).
//!
//! # Narrowing the scan
//!
//! Every list is read and checked in full either way, but production
//! callers should set [`ScanOptions::names`] to the binary package names
//! of the plan, so that only those stanzas are kept in memory and
//! compared.
//!
//! # For integrators
//!
//! [`ListsIndex::security_gate`] decides on the lists only. Right before
//! a `.deb` is applied, the downloaded file itself must be checked
//! against the InRelease -> Packages -> .deb SHA-256 chain with
//! [`ListsIndex::chain`] (or [`verify_chain_bytes`] on kept bytes), on
//! the bytes that will be installed. The gate passing says nothing about
//! a file fetched later.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::fsread;
use crate::gpgv::{Gpgv, Ignored, KeyringFacts, Runner, Verification, Verified, MAX_INRELEASE};
use crate::packages::{self, Info, Key};
use crate::release::{self, Release, ValidUntil};
use crate::{sha256_hex, Code, Distro, Refusal};

/// The largest `Packages` list (256 MiB).
pub const MAX_PACKAGES: u64 = 256 * 1024 * 1024;
/// The most names read from the lists directory.
pub const MAX_LIST_NAMES: usize = 100_000;

/// How to scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// The owner every file and the directory must have (0 in
    /// production).
    pub owner: u32,
    /// Whether to check `Valid-Until`.
    pub valid_until: ValidUntil,
    /// Keep the bytes of every file read (the root helper stores the ones
    /// it used).
    pub keep_bytes: bool,
    /// Keep only the stanzas of these binary package names (all are still
    /// checked); `None` keeps every stanza. Production should set it to
    /// the plan's names (see the module documentation).
    pub names: Option<BTreeSet<String>>,
    /// The largest `InRelease`.
    pub max_inrelease: u64,
    /// The largest `Packages` list.
    pub max_packages: u64,
}

impl ScanOptions {
    /// Root as the owner, `Valid-Until` not checked, nothing kept, every
    /// stanza kept, the default caps.
    pub fn new(owner: u32) -> ScanOptions {
        ScanOptions {
            owner,
            valid_until: ValidUntil::Ignore,
            keep_bytes: false,
            names: None,
            max_inrelease: MAX_INRELEASE as u64,
            max_packages: MAX_PACKAGES,
        }
    }
}

/// What `gpgv` said about one `InRelease`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InReleaseState {
    /// Verified with the fixed keyring; the signed text parsed.
    Signed {
        /// The `gpgv` answer.
        verified: Box<Verified>,
        /// The signed text, parsed.
        release: Box<Release>,
    },
    /// Not accepted: its lists are not bound.
    Rejected(&'static str),
}

/// One `*_InRelease` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InReleaseFile {
    /// The file name in the lists directory.
    pub file: String,
    /// SHA-256 of the file's bytes.
    pub sha256: String,
    /// The verdict.
    pub state: InReleaseState,
    /// The bytes, when [`ScanOptions::keep_bytes`].
    pub bytes: Option<Vec<u8>>,
}

/// Why a `Packages` list is not bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unbound {
    /// No verified `InRelease` lists a file of this name.
    NotListed,
    /// Two verified `InRelease` files list this name.
    Ambiguous,
    /// The verified `InRelease` lists it with another size or SHA-256.
    Mismatch,
}

/// Whether a list is bound to a verified `InRelease`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binding {
    /// Bound: the index in [`ListsIndex::inreleases`] and the path the
    /// `InRelease` lists.
    Bound {
        /// Index in [`ListsIndex::inreleases`].
        inrelease: usize,
        /// The path under `SHA256`.
        path: String,
    },
    /// Not bound.
    Unbound(Unbound),
}

/// One `Packages` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackagesFile {
    /// The file name in the lists directory.
    pub file: String,
    /// SHA-256 of the bytes.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
    /// Bound or not.
    pub binding: Binding,
    /// The kept stanzas.
    pub stanzas: BTreeMap<Key, Info>,
    /// The bytes, when [`ScanOptions::keep_bytes`].
    pub bytes: Option<Vec<u8>>,
}

/// Everything one scan read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListsIndex {
    /// The keyring's facts.
    pub keyring: KeyringFacts,
    /// Every `*_InRelease`, by name.
    pub inreleases: Vec<InReleaseFile>,
    /// Every `Packages` list, by name.
    pub packages: Vec<PackagesFile>,
}

/// Where a stanza came from, for the audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginFacts {
    /// The `InRelease` file name (`None` for kept bytes).
    pub inrelease_file: Option<String>,
    /// SHA-256 of the `InRelease` bytes.
    pub inrelease_sha256: String,
    /// SHA-256 of the signed text `gpgv` printed.
    pub body_sha256: String,
    /// The primary key fingerprint of the first good signature.
    pub primary_fingerprint: String,
    /// The primary key fingerprints of every good signature, in the
    /// order of the signatures ([`Verified::signers`]).
    pub primary_fingerprints: Vec<String>,
    /// The signatures not counted ([`Verified::ignored`]).
    pub ignored_signatures: Vec<Ignored>,
    /// `Origin`.
    pub origin: Option<String>,
    /// `Suite`.
    pub suite: Option<String>,
    /// `Codename`.
    pub codename: Option<String>,
    /// The `Packages` list: its file name in the lists directory, or the
    /// path under `SHA256` for kept bytes.
    pub packages_file: String,
    /// SHA-256 of the `Packages` list.
    pub packages_sha256: String,
}

/// What the gate or the chain check found for one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// The package.
    pub key: Key,
    /// The stanza.
    pub info: Info,
    /// The origin the decision rests on (the security suite for the
    /// gate).
    pub origin: OriginFacts,
    /// How many lists offer this package (all bound, all the same SHA-256
    /// for the gate).
    pub stanzas: usize,
}

/// A `.deb`, as bytes or as a digest.
#[derive(Debug, Clone, Copy)]
pub enum Deb<'a> {
    /// The bytes, read once by the caller.
    Bytes(&'a [u8]),
    /// The SHA-256 (64 lowercase hex digits), and the size when known.
    Sha256 {
        /// The digest.
        sha256: &'a str,
        /// The size.
        size: Option<u64>,
    },
}

impl Deb<'_> {
    fn digest(&self) -> (String, Option<u64>) {
        match self {
            Deb::Bytes(b) => (sha256_hex(b), Some(b.len() as u64)),
            Deb::Sha256 { sha256, size } => (sha256.to_string(), *size),
        }
    }
}

fn list_name_for(prefix: &str, path: &str) -> String {
    format!("{prefix}_{}", path.replace('/', "_"))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Whether a lists file name is that of a `Packages` list (see the module
/// documentation).
pub fn looks_like_packages(name: &[u8]) -> bool {
    contains(name, b"_Packages") || (contains(name, b"binary-") && !name.ends_with(b"_Sources"))
}

fn compressed(bytes: &[u8]) -> bool {
    const MAGIC: &[&[u8]] = &[
        b"\xfd7zXZ\x00",
        b"\x1f\x8b",
        b"BZh",
        b"\x28\xb5\x2f\xfd",
        b"\x04\x22\x4d\x18",
    ];
    MAGIC.iter().any(|m| bytes.starts_with(m))
}

fn unreadable(file: &str, why: &str) -> Refusal {
    Refusal::new(Code::ListsUnreadable, format!("{file}:{why}"))
}

/// Scan the lists directory `dir` (see the module documentation).
pub fn scan<R: Runner>(
    dir: &Path,
    gpgv: &Gpgv<R>,
    opts: &ScanOptions,
) -> Result<ListsIndex, Refusal> {
    let keyring = gpgv.check_keyring()?;
    let dfd = fsread::open_dir(dir, opts.owner, None).map_err(|p| unreadable(".", p.word()))?;
    let names = fsread::dir_names(&dfd, MAX_LIST_NAMES).map_err(|p| unreadable(".", p.word()))?;
    let mut inrelease_names = Vec::new();
    let mut packages_names = Vec::new();
    for raw in names {
        let is_inrelease = raw.ends_with(b"_InRelease");
        let is_packages = looks_like_packages(&raw);
        if !is_inrelease && !is_packages {
            continue;
        }
        let Ok(name) = String::from_utf8(raw) else {
            return Err(Refusal::new(Code::ListsUnreadable, "name_not_utf8"));
        };
        if is_inrelease {
            inrelease_names.push(name);
        } else {
            packages_names.push(name);
        }
    }

    let mut inreleases = Vec::new();
    for name in inrelease_names {
        let bytes = fsread::read_in(&dfd, name.as_bytes(), opts.owner, opts.max_inrelease)
            .map_err(|p| unreadable(&name, p.word()))?;
        let state = match gpgv.verify(&bytes) {
            Ok(Verification::Verified(v)) => {
                let release = release::parse(&v.body, opts.valid_until)
                    .map_err(|r| Refusal::new(r.code, format!("{name}:{}", r.detail)))?;
                InReleaseState::Signed {
                    verified: Box::new(v),
                    release: Box::new(release),
                }
            }
            Ok(Verification::Rejected(w)) => InReleaseState::Rejected(w),
            Err(r) => return Err(Refusal::new(r.code, format!("{name}:{}", r.detail))),
        };
        inreleases.push(InReleaseFile {
            sha256: sha256_hex(&bytes),
            file: name,
            state,
            bytes: opts.keep_bytes.then_some(bytes),
        });
    }

    // Expected list names: name -> (inrelease, path, size, sha256), or
    // None when claimed twice.
    let mut expected: BTreeMap<String, Option<(usize, String, u64, String)>> = BTreeMap::new();
    for (i, ir) in inreleases.iter().enumerate() {
        let InReleaseState::Signed { release, .. } = &ir.state else {
            continue;
        };
        let Some(prefix) = ir.file.strip_suffix("_InRelease") else {
            continue;
        };
        for (path, e) in &release.sha256 {
            // `<component>/binary-<arch>/Packages` below `dists/<suite>`,
            // or `Packages` itself in a flat repository's directory
            // (see the module documentation, "Flat repositories").
            if !path.ends_with("/Packages") && path != "Packages" {
                continue;
            }
            let lname = list_name_for(prefix, path);
            let v = Some((i, path.clone(), e.size, e.sha256.clone()));
            match expected.get(&lname) {
                None => {
                    expected.insert(lname, v);
                }
                Some(Some((j, ..))) if *j == i => {}
                Some(_) => {
                    expected.insert(lname, None);
                }
            }
        }
    }

    let keep = |n: &str| opts.names.as_ref().is_none_or(|s| s.contains(n));
    let mut lists = Vec::new();
    for name in packages_names {
        if !name.ends_with("_Packages") {
            return Err(unreadable(&name, "compressed_or_unknown_name"));
        }
        let bytes = fsread::read_in(&dfd, name.as_bytes(), opts.owner, opts.max_packages)
            .map_err(|p| unreadable(&name, p.word()))?;
        if compressed(&bytes) {
            return Err(unreadable(&name, "compressed"));
        }
        let stanzas = packages::parse(&bytes, &keep).map_err(|w| unreadable(&name, w))?;
        let sha256 = sha256_hex(&bytes);
        let size = bytes.len() as u64;
        let binding = match expected.get(&name) {
            None => Binding::Unbound(Unbound::NotListed),
            Some(None) => Binding::Unbound(Unbound::Ambiguous),
            Some(Some((i, path, esize, esha))) => {
                if *esize == size && *esha == sha256 {
                    Binding::Bound {
                        inrelease: *i,
                        path: path.clone(),
                    }
                } else {
                    Binding::Unbound(Unbound::Mismatch)
                }
            }
        };
        lists.push(PackagesFile {
            file: name,
            sha256,
            size,
            binding,
            stanzas,
            bytes: opts.keep_bytes.then_some(bytes),
        });
    }
    Ok(ListsIndex {
        keyring,
        inreleases,
        packages: lists,
    })
}

/// One stanza found for a key.
#[derive(Debug, Clone, Copy)]
pub struct Hit<'a> {
    /// The list.
    pub list: &'a PackagesFile,
    /// The stanza.
    pub info: &'a Info,
    /// The `InRelease` it is bound to, when bound.
    pub signed: Option<(&'a InReleaseFile, &'a Verified, &'a Release)>,
}

impl Hit<'_> {
    fn facts(&self) -> Option<OriginFacts> {
        let (ir, v, rel) = self.signed?;
        Some(OriginFacts {
            inrelease_file: Some(ir.file.clone()),
            inrelease_sha256: ir.sha256.clone(),
            body_sha256: v.body_sha256.clone(),
            primary_fingerprint: v.primary_fingerprint().to_string(),
            primary_fingerprints: v.primary_fingerprints(),
            ignored_signatures: v.ignored.clone(),
            origin: rel.origin.clone(),
            suite: rel.suite.clone(),
            codename: rel.codename.clone(),
            packages_file: self.list.file.clone(),
            packages_sha256: self.list.sha256.clone(),
        })
    }
}

/// A version as Debian Policy 5.6.12 compares it, reduced so that two
/// versions are equal exactly when their reductions are: the epoch, then
/// for the upstream part and the revision each, the alternating runs of
/// non-digits (kept as written: the Policy order tells every two
/// different runs apart) and digits (as a number: leading zeros dropped,
/// an empty run is 0), with the trailing pairs of an empty non-digit run
/// and a zero dropped (a part that has ended compares as such pairs).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reduced<'a> {
    epoch: u32,
    upstream: Vec<(&'a str, &'a str)>,
    revision: Vec<(&'a str, &'a str)>,
}

fn reduce_part(mut s: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    while !s.is_empty() {
        let n = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
        let (text, rest) = s.split_at(n);
        let d = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let (digits, rest) = rest.split_at(d);
        out.push((text, digits.trim_start_matches('0')));
        s = rest;
    }
    while out.last() == Some(&("", "")) {
        out.pop();
    }
    out
}

/// The reduction of `v`, or `None` when Policy 5.6.12 does not accept it
/// (checked with [`pezate_pkgver::deb::parse`]).
fn reduce(v: &str) -> Option<Reduced<'_>> {
    let p = pezate_pkgver::deb::parse(v).ok()?;
    Some(Reduced {
        epoch: p.epoch,
        upstream: reduce_part(p.upstream),
        revision: reduce_part(p.revision),
    })
}

/// The reduction of `v` as text, for this crate's tests.
#[cfg(test)]
pub(crate) fn reduce_for_tests(v: &str) -> Option<String> {
    reduce(v).map(|r| format!("{r:?}"))
}

/// What the stanzas near a key hold (same name, an architecture apt may
/// choose between, other than the key itself).
#[derive(Debug)]
enum Near<'a> {
    /// A stanza of a list that is not bound, whose version is equal to
    /// the key's (`version_unreadable` false: the scan stops at the first
    /// one) or, when there is none of those, one whose version cannot be
    /// read (`true`).
    Unbound {
        /// The version of that stanza could not be read.
        version_unreadable: bool,
    },
    /// No such unbound stanza; the bound stanzas of the key's own
    /// architecture whose version is equal to the key's.
    Bound(Vec<Hit<'a>>),
}

impl ListsIndex {
    /// The stanzas near `key` (see [`Near`]), with `want` the key's
    /// version already reduced (read once). A version that cannot be read
    /// counts as equal for an unbound stanza (fail closed); a bound one
    /// is not the key's version and is not compared.
    fn near<'a>(&'a self, key: &Key, want: &Reduced<'_>, archs: &[&str]) -> Near<'a> {
        let mut same = Vec::new();
        let mut unreadable = false;
        let from = Key::new(&key.name, "", "");
        for list in &self.packages {
            let signed = self.signed_of(list);
            for (k, info) in list.stanzas.range(&from..) {
                if k.name != key.name {
                    break;
                }
                if k == key || !archs.contains(&k.arch.as_str()) {
                    continue;
                }
                if signed.is_some() && k.arch != key.arch {
                    // Bound and of another architecture: nothing to
                    // compare.
                    continue;
                }
                let got = reduce(&k.version);
                if signed.is_none() {
                    match got {
                        // Kept, and said only when no equal readable
                        // version is found: the answer does not depend
                        // on the order of the lists.
                        None => unreadable = true,
                        Some(g) if &g == want => {
                            return Near::Unbound {
                                version_unreadable: false,
                            }
                        }
                        Some(_) => {}
                    }
                } else if got.as_ref() == Some(want) {
                    same.push(Hit { list, info, signed });
                }
            }
        }
        if unreadable {
            return Near::Unbound {
                version_unreadable: true,
            };
        }
        Near::Bound(same)
    }

    fn signed_of<'a>(
        &'a self,
        list: &PackagesFile,
    ) -> Option<(&'a InReleaseFile, &'a Verified, &'a Release)> {
        match &list.binding {
            Binding::Bound { inrelease, .. } => {
                self.inreleases
                    .get(*inrelease)
                    .and_then(|ir| match &ir.state {
                        InReleaseState::Signed { verified, release } => {
                            Some((ir, verified.as_ref(), release.as_ref()))
                        }
                        InReleaseState::Rejected(_) => None,
                    })
            }
            Binding::Unbound(_) => None,
        }
    }

    /// Every stanza for `key`, bound or not, in list name order.
    pub fn hits(&self, key: &Key) -> Vec<Hit<'_>> {
        let mut out = Vec::new();
        for list in &self.packages {
            let Some(info) = list.stanzas.get(key) else {
                continue;
            };
            let signed = self.signed_of(list);
            out.push(Hit { list, info, signed });
        }
        out
    }

    /// The security gate: every key must have at least one stanza;
    /// every stanza for it must be in a bound list (a list whose
    /// `InRelease` does not match is [`Code::Sha256Mismatch`]; only
    /// unbound stanzas is [`Code::NotSecurityOrigin`]; an unbound stanza
    /// beside a bound one is [`Code::OtherOriginSameVersion`]); all its stanzas
    /// must have the same `SHA256` ([`Code::Sha256Mismatch`]); and one of
    /// them must be bound to an `InRelease` with `Origin` of `distro`
    /// whose `Suite` and `Codename` name the security suite of `codename`
    /// as [`Distro::security`] says ([`crate::SecurityNaming`]: `Suite:
    /// <codename>-security` and `Codename: <codename>` on Ubuntu,
    /// `Codename: <codename>-security` and `Suite: <class>-security` on
    /// Debian) ([`Code::NotSecurityOrigin`]). Every such security-suite
    /// `InRelease` the key's stanzas are bound to must not have expired:
    /// a `Valid-Until` before `now` (seconds since the epoch) is
    /// [`Code::InreleaseExpired`] (`valid_until`), on every row of
    /// [`crate::DISTROS`], and on a row with
    /// [`Distro::requires_valid_until`] a missing `Valid-Until` is too
    /// (`valid_until_missing`): a security suite frozen at an old state
    /// does not pass. Keys are checked in order; the first refusal is
    /// returned.
    ///
    /// The other-origin check is wider than the key: for a key
    /// (name, version, arch), a stanza of the same name with the
    /// architecture `arch`, `all` or `native_arch` and a version equal to
    /// the key's by Debian Policy 5.6.12 (so `0:1.2-3`, `1.02-3` and
    /// `1.2-3` are one version, and so are `2.0` and `2.0-0`; equal as
    /// [`pezate_pkgver::deb::compare`] decides, through a reduction made
    /// once per version, and a version that cannot be read counts as
    /// equal) in a list that is not bound is also
    /// [`Code::OtherOriginSameVersion`] (its detail ends in
    /// `:version_unreadable` when the version of that stanza cannot be
    /// read, so is taken as equal, and no stanza of an equal readable
    /// version is there). The scan stops at the first stanza of an equal
    /// readable version, and the key's version is read once. A bound stanza of the key's
    /// architecture with an equal but differently spelled version must
    /// name the same `SHA256` as the key's stanzas
    /// ([`Code::Sha256Mismatch`]). The stanza the pass rests on (the
    /// evidence) is still the one whose version is spelled exactly as in
    /// the key, and a key whose version Policy 5.6.12 does not accept is
    /// [`Code::NotSecurityOrigin`]. apt may pick
    /// either of `foo 1.2 all` and `foo 1.2 <native>`, so a third party
    /// offering one of them beside the security suite's other one must
    /// stop the gate. `native_arch` is the system's (`dpkg
    /// --print-architecture`), a single word; production callers must
    /// pass [`crate::native_arch`] and never a value from configuration
    /// or input (the parameter exists for tests of other architectures).
    ///
    /// A `distro` that is not [`Distro::measured`] is
    /// [`Code::ReleaseNotMeasured`] (detail its codename) before
    /// anything is looked at.
    ///
    /// This decides on the lists only: the `.deb` that is applied must
    /// still be checked with [`ListsIndex::chain`] right before (see the
    /// module documentation).
    pub fn security_gate(
        &self,
        distro: &Distro,
        codename: &str,
        native_arch: &str,
        now: i64,
        keys: &[Key],
    ) -> Result<Vec<Evidence>, Refusal> {
        if !distro.measured {
            return Err(Refusal::new(Code::ReleaseNotMeasured, distro.codename));
        }
        if codename.is_empty() || !codename.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Refusal::new(Code::NotSecurityOrigin, "codename"));
        }
        if !packages::valid_arch(native_arch) {
            return Err(Refusal::new(Code::NotSecurityOrigin, "native_arch"));
        }
        let mut out = Vec::new();
        for key in keys {
            let hits = self.hits(key);
            if hits.is_empty() {
                return Err(Refusal::new(Code::NoStanza, key.to_string()));
            }
            // The version of the key must be one Policy 5.6.12 accepts,
            // or nothing can be said to be equal to it. Read once.
            let Some(want) = reduce(&key.version) else {
                return Err(Refusal::new(Code::NotSecurityOrigin, key.to_string()));
            };
            // The same name and an equal version (as dpkg compares them,
            // so `0:1.2`, `1.02` and `1.2-0` are all `1.2`) under the
            // architectures apt may choose between: none of them may come
            // from an unbound list. A version that cannot be read is
            // taken as equal here (fail closed), and said so.
            let archs = [key.arch.as_str(), "all", native_arch];
            let same_arch = match self.near(key, &want, &archs) {
                Near::Unbound {
                    version_unreadable: true,
                } => {
                    return Err(Refusal::new(
                        Code::OtherOriginSameVersion,
                        format!("{}:version_unreadable", key.name),
                    ))
                }
                Near::Unbound {
                    version_unreadable: false,
                } => return Err(Refusal::new(Code::OtherOriginSameVersion, key.to_string())),
                Near::Bound(same) => same,
            };
            if let Some(h) = hits
                .iter()
                .find(|h| h.list.binding == Binding::Unbound(Unbound::Mismatch))
            {
                return Err(Refusal::new(Code::Sha256Mismatch, h.list.file.clone()));
            }
            if hits.iter().all(|h| h.signed.is_none()) {
                return Err(Refusal::new(Code::NotSecurityOrigin, key.to_string()));
            }
            if hits.iter().any(|h| h.signed.is_none()) {
                return Err(Refusal::new(Code::OtherOriginSameVersion, key.to_string()));
            }
            // Every stanza apt would take as this very package (the exact
            // key, and a bound one of the same architecture whose version
            // is only spelled differently) must name the same file.
            let first = &hits[0].info.sha256;
            if hits
                .iter()
                .chain(same_arch.iter())
                .any(|h| &h.info.sha256 != first)
            {
                return Err(Refusal::new(Code::Sha256Mismatch, key.to_string()));
            }
            let is_sec = |h: &&Hit<'_>| {
                h.signed.is_some_and(|(_, _, r)| {
                    r.origin.as_deref() == Some(distro.origin)
                        && distro.security.is_security_suite(
                            codename,
                            r.suite.as_deref(),
                            r.codename.as_deref(),
                        )
                })
            };
            for (ir, _, r) in hits.iter().filter(is_sec).filter_map(|h| h.signed) {
                match r.valid_until {
                    Some(until) if until < now => {
                        return Err(Refusal::new(
                            Code::InreleaseExpired,
                            format!("{}:valid_until", ir.file),
                        ))
                    }
                    None if distro.requires_valid_until => {
                        return Err(Refusal::new(
                            Code::InreleaseExpired,
                            format!("{}:valid_until_missing", ir.file),
                        ))
                    }
                    _ => {}
                }
            }
            let sec = hits.iter().find(is_sec);
            let Some(origin) = sec.and_then(Hit::facts) else {
                return Err(Refusal::new(Code::NotSecurityOrigin, key.to_string()));
            };
            out.push(Evidence {
                key: key.clone(),
                info: hits[0].info.clone(),
                origin,
                stanzas: hits.len(),
            });
        }
        Ok(out)
    }

    /// The chain check: whether `deb` is the `.deb` a bound stanza for
    /// `key` names (same SHA-256, and same size when known), through
    /// InRelease -> Packages -> .deb. No bound stanza is
    /// [`Code::NoStanza`]; bound stanzas that all differ are
    /// [`Code::Sha256Mismatch`].
    ///
    /// The key is matched exactly (the version as spelled in the stanza):
    /// a differently spelled equal version is not looked up. That can
    /// only refuse more, never pass a file that no bound stanza names.
    pub fn chain(&self, key: &Key, deb: Deb<'_>) -> Result<Evidence, Refusal> {
        let (sha, size) = deb.digest();
        let hits: Vec<Hit<'_>> = self
            .hits(key)
            .into_iter()
            .filter(|h| h.signed.is_some())
            .collect();
        if hits.is_empty() {
            return Err(Refusal::new(Code::NoStanza, key.to_string()));
        }
        let n = hits.len();
        for h in hits {
            if h.info.sha256 == sha && size.is_none_or(|s| s == h.info.size) {
                if let Some(origin) = h.facts() {
                    return Ok(Evidence {
                        key: key.clone(),
                        info: h.info.clone(),
                        origin,
                        stanzas: n,
                    });
                }
            }
        }
        Err(Refusal::new(Code::Sha256Mismatch, key.to_string()))
    }
}

/// The chain check on bytes kept elsewhere (the root helper's kept copy):
/// `inrelease` verified now with `gpgv` (a rejection is
/// [`Code::InreleaseNotSigned`]), `packages_path` listed under its
/// `SHA256` with the size and digest of `packages`
/// ([`Code::Sha256Mismatch`]), `packages` parsed strictly
/// ([`Code::ListsUnreadable`]), and its stanza for `key` naming `deb`
/// ([`Code::NoStanza`], [`Code::Sha256Mismatch`]).
///
/// It does not check `Origin`, `Suite` or `Codename` of the `InRelease`:
/// they are returned in [`Evidence::origin`], and the caller checks them
/// against the suite it expects.
pub fn verify_chain_bytes<R: Runner>(
    gpgv: &Gpgv<R>,
    inrelease: &[u8],
    packages_bytes: &[u8],
    packages_path: &str,
    key: &Key,
    deb: Deb<'_>,
    valid_until: ValidUntil,
) -> Result<Evidence, Refusal> {
    gpgv.check_keyring()?;
    let verified = match gpgv.verify(inrelease)? {
        Verification::Verified(v) => v,
        Verification::Rejected(w) => return Err(Refusal::new(Code::InreleaseNotSigned, w)),
    };
    let rel = release::parse(&verified.body, valid_until)?;
    let Some(entry) = rel.sha256.get(packages_path) else {
        return Err(Refusal::new(Code::Sha256Mismatch, "packages_not_listed"));
    };
    let psha = sha256_hex(packages_bytes);
    if entry.size != packages_bytes.len() as u64 || entry.sha256 != psha {
        return Err(Refusal::new(Code::Sha256Mismatch, "packages"));
    }
    if compressed(packages_bytes) {
        return Err(Refusal::new(Code::ListsUnreadable, "compressed"));
    }
    let stanzas = packages::parse(packages_bytes, &|n| n == key.name)
        .map_err(|w| Refusal::new(Code::ListsUnreadable, w))?;
    let Some(info) = stanzas.get(key) else {
        return Err(Refusal::new(Code::NoStanza, key.to_string()));
    };
    let (sha, size) = deb.digest();
    if info.sha256 != sha || size.is_some_and(|s| s != info.size) {
        return Err(Refusal::new(Code::Sha256Mismatch, key.to_string()));
    }
    Ok(Evidence {
        key: key.clone(),
        info: info.clone(),
        origin: OriginFacts {
            inrelease_file: None,
            inrelease_sha256: sha256_hex(inrelease),
            body_sha256: verified.body_sha256.clone(),
            primary_fingerprint: verified.primary_fingerprint().to_string(),
            primary_fingerprints: verified.primary_fingerprints(),
            ignored_signatures: verified.ignored.clone(),
            origin: rel.origin,
            suite: rel.suite,
            codename: rel.codename,
            packages_file: packages_path.to_string(),
            packages_sha256: psha,
        },
        stanzas: 1,
    })
}
