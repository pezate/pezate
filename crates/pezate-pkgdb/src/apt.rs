// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! apt's files, parsed without I/O: the package lists apt downloaded
//! (`InRelease` and `Packages` in `/var/lib/apt/lists`), the sources the
//! OS installed, pins in apt preferences, and dpkg's `md5sums` and
//! `conffiles` of one package.
//!
//! These are used to tell a distribution package rebuilt locally (a
//! "custom package") from the official build: the installed
//! `(name, arch, version)` is looked up in the lists of the official
//! repositories. The caller opens the files (owner and mode checks) and
//! hands the bytes here. Every parser is size-limited and refuses what it
//! does not understand rather than guess; the caller then treats the file
//! as not measured, which marks the package (the safe side).
//!
//! Field names are compared without regard to ASCII case, as apt and dpkg
//! do. Values that are kept must be UTF-8 and are checked.

use std::collections::{BTreeMap, BTreeSet};

use pezate_pkgver::{deb, Format};
use sha2::{Digest, Sha256};

use crate::{err, Error};

/// Largest `InRelease` or `Release` accepted (16 MiB).
pub const MAX_RELEASE: usize = 16 * 1024 * 1024;
/// Most `SHA256` entries in one release file.
pub const MAX_RELEASE_ENTRIES: usize = 200_000;
/// Largest `Packages` list accepted (256 MiB).
pub const MAX_PACKAGES: usize = 256 * 1024 * 1024;
/// Most stanzas in one `Packages` list.
pub const MAX_PACKAGES_STANZAS: usize = 2_000_000;
/// Largest sources, preferences, `md5sums` or `conffiles` file (8 MiB).
pub const MAX_SMALL: usize = 8 * 1024 * 1024;
/// Longest path in `md5sums`, `conffiles` and release entries.
pub const MAX_LIST_PATH: usize = 4096;
/// Longest list file name prefix (one path component).
pub const MAX_PREFIX: usize = 255;

/// One file a release file lists under `SHA256`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseEntry {
    /// Size in bytes.
    pub size: u64,
    /// 64 lowercase hex digits.
    pub sha256: String,
}

/// SHA-256 of `bytes` as 64 lowercase hex digits.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Lowercase hex of bytes.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
}

fn field_is(field: &[u8], name: &str) -> bool {
    field.eq_ignore_ascii_case(name.as_bytes())
}

const CLEARSIGN_HEADER: &[u8] = b"-----BEGIN PGP SIGNED MESSAGE-----";

/// Whether `bytes` is a clearsigned message: its first line (a trailing
/// CR dropped) is the header line of RFC 9580 section 7. Only the form is
/// looked at, never the signature. [`clearsigned_body`] takes anything
/// else as plain text, so an `InRelease` without the header parses too.
pub fn is_clearsigned(bytes: &[u8]) -> bool {
    lines(bytes).next() == Some(CLEARSIGN_HEADER)
}

/// The body of a clearsigned message, with dash-escaping undone; other
/// input is returned as it is.
fn clearsigned_body(bytes: &[u8]) -> Result<Vec<&[u8]>, Error> {
    if !is_clearsigned(bytes) {
        return Ok(lines(bytes).collect());
    }
    let mut it = lines(bytes);
    it.next();
    // Armor headers up to the first empty line.
    loop {
        match it.next() {
            Some([]) => break,
            Some(_) => {}
            None => return err("bad_clearsign"),
        }
    }
    let mut out = Vec::new();
    for l in it {
        if l == b"-----BEGIN PGP SIGNATURE-----" {
            return Ok(out);
        }
        out.push(l.strip_prefix(b"- ").unwrap_or(l));
    }
    err("bad_clearsign")
}

/// A relative path: no leading `/`, no empty, `.` or `..` component,
/// printable ASCII.
fn rel_path_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= MAX_LIST_PATH
        && p.bytes().all(|b| (0x21..=0x7e).contains(&b))
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Parse an `InRelease` (clearsigned) or `Release` file: the files listed
/// under `SHA256`, by path relative to the release file's directory.
///
/// The signature is not checked here: apt checked it before it put the
/// file in place, and only root can write there (the caller checks the
/// owner and mode). A missing `SHA256` field is `no_sha256`.
pub fn parse_release(bytes: &[u8]) -> Result<BTreeMap<String, ReleaseEntry>, Error> {
    if bytes.len() > MAX_RELEASE {
        return err("too_large");
    }
    let body = clearsigned_body(bytes)?;
    let mut out = BTreeMap::new();
    let mut seen = false;
    let mut in_sha = false;
    for l in body {
        if l.first().is_some_and(|&b| b == b' ' || b == b'\t') {
            if !in_sha {
                continue;
            }
            let Ok(text) = std::str::from_utf8(l) else {
                return err("not_utf8");
            };
            let mut w = text.split_ascii_whitespace();
            let (Some(h), Some(size), Some(path), None) = (w.next(), w.next(), w.next(), w.next())
            else {
                return err("bad_release_entry");
            };
            let h = h.to_ascii_lowercase();
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return err("bad_release_entry");
            }
            if size.is_empty() || size.len() > 19 || !size.bytes().all(|b| b.is_ascii_digit()) {
                return err("bad_release_entry");
            }
            let size: u64 = size.parse().map_err(|_| Error {
                code: "bad_release_entry",
            })?;
            if !rel_path_ok(path) {
                return err("bad_release_entry");
            }
            if out.len() >= MAX_RELEASE_ENTRIES {
                return err("too_many_entries");
            }
            let e = ReleaseEntry { size, sha256: h };
            if out.insert(path.to_string(), e).is_some() {
                return err("duplicate_entry");
            }
            continue;
        }
        in_sha = false;
        let Some(colon) = l.iter().position(|&b| b == b':') else {
            if l.is_empty() {
                continue;
            }
            return err("bad_line");
        };
        if field_is(&l[..colon], "SHA256") {
            if seen {
                return err("duplicate_field");
            }
            seen = true;
            in_sha = true;
        }
    }
    if !seen {
        return err("no_sha256");
    }
    Ok(out)
}

/// One package in a `Packages` list.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListEntry {
    /// Package name.
    pub name: String,
    /// Architecture (`all` for architecture-independent packages).
    pub arch: String,
    /// Version, exactly as written.
    pub version: String,
}

/// Lowercase ASCII letters, digits and `-`, 1 to [`crate::MAX_ARCH_LEN`]
/// bytes.
pub fn arch_ok(arch: &str) -> bool {
    crate::arch_ok(arch)
}

fn trim(b: &[u8]) -> &[u8] {
    crate::trim_blanks(b)
}

/// Parse a `Packages` list and keep the entries `keep` accepts (called
/// with name, arch and version, after they are checked). Each stanza must
/// have one-line `Package`, `Architecture` and `Version` fields; anything
/// else about the file is not looked at. One bad stanza refuses the whole
/// list.
pub fn parse_packages(
    bytes: &[u8],
    mut keep: impl FnMut(&str, &str, &str) -> bool,
) -> Result<Vec<ListEntry>, Error> {
    if bytes.len() > MAX_PACKAGES {
        return err("too_large");
    }
    #[derive(Default)]
    struct S<'a> {
        p: Option<&'a [u8]>,
        a: Option<&'a [u8]>,
        v: Option<&'a [u8]>,
        any: bool,
    }
    let mut out = Vec::new();
    let mut cur = S::default();
    let mut stanzas = 0usize;
    let mut finish = |s: &mut S<'_>, out: &mut Vec<ListEntry>| -> Result<(), Error> {
        let s = std::mem::take(s);
        if !s.any {
            return Ok(());
        }
        let (Some(p), Some(a), Some(v)) = (s.p, s.a, s.v) else {
            return err("missing_field");
        };
        let to_str = |b| std::str::from_utf8(b).map_err(|_| Error { code: "not_utf8" });
        let (p, a, v) = (to_str(p)?, to_str(a)?, to_str(v)?);
        if pezate_pkgver::check_name(Format::Deb, p).is_err() {
            return err("bad_name");
        }
        if !crate::arch_ok(a) {
            return err("bad_arch");
        }
        if v.len() > crate::MAX_FIELD_LEN || deb::parse(v).is_err() {
            return err("bad_version");
        }
        if keep(p, a, v) {
            out.push(ListEntry {
                name: p.to_string(),
                arch: a.to_string(),
                version: v.to_string(),
            });
        }
        Ok(())
    };
    for l in lines(bytes) {
        if l.is_empty() {
            finish(&mut cur, &mut out)?;
            continue;
        }
        if l[0] == b' ' || l[0] == b'\t' {
            if !cur.any {
                return err("bad_line");
            }
            continue;
        }
        let Some(colon) = l.iter().position(|&b| b == b':') else {
            return err("bad_line");
        };
        if !cur.any {
            stanzas += 1;
            if stanzas > MAX_PACKAGES_STANZAS {
                return err("too_many_stanzas");
            }
            cur.any = true;
        }
        let (f, v) = (&l[..colon], trim(&l[colon + 1..]));
        let slot = if field_is(f, "Package") {
            &mut cur.p
        } else if field_is(f, "Architecture") {
            &mut cur.a
        } else if field_is(f, "Version") {
            &mut cur.v
        } else {
            continue;
        };
        if slot.is_some() {
            return err("duplicate_field");
        }
        *slot = Some(v);
    }
    finish(&mut cur, &mut out)?;
    Ok(out)
}

/// The architecture of a `Packages` list from the rest of its file name
/// after the release prefix (`main_binary-amd64_Packages` gives `amd64`).
pub fn packages_arch(rest: &str) -> Option<&str> {
    let stem = rest.strip_suffix("_Packages")?;
    let (_, arch) = stem.rsplit_once("binary-")?;
    arch_ok(arch).then_some(arch)
}

/// The characters apt quotes in a list file name (apt's `QuoteString` as
/// called by `URItoFileName`), besides controls, space and non-ASCII.
/// Needs confirming on a VM against apt's own names.
const APT_QUOTED: &[u8] = b"\\|{}[]<>\"^~_=!@#$%^&*";

/// The list file name prefix apt uses for one repository and suite, as
/// apt's `URItoFileName` makes it: the URI without its scheme and user
/// information, then `dists/<suite>/` (or `<suite>` for a flat repository,
/// whose suite ends with `/`), quoted, with every `/` turned into `_`.
/// For example `http://deb.debian.org/debian` and `bookworm` give
/// `deb.debian.org_debian_dists_bookworm_`.
///
/// `None` for a URI without `://`, a `cdrom:` or `file:` URI (their lists
/// are named differently), or an empty suite.
pub fn list_prefix(uri: &str, suite: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    if scheme.is_empty() || matches!(scheme, "cdrom" | "file" | "copy") || suite.is_empty() {
        return None;
    }
    // User information goes; the port stays.
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host.is_empty() {
        return None;
    }
    let mut full = format!("{host}{path}");
    if !full.ends_with('/') {
        full.push('/');
    }
    if suite.ends_with('/') {
        if suite != "/" && suite != "./" {
            full.push_str(suite.trim_start_matches("./"));
        }
    } else {
        full.push_str("dists/");
        full.push_str(suite);
        full.push('/');
    }
    let mut out = String::new();
    for b in full.bytes() {
        if b <= 0x20 || b >= 0x7f || APT_QUOTED.contains(&b) {
            out.push_str(&format!("%{b:02x}"));
        } else if b == b'/' {
            out.push('_');
        } else {
            out.push(b as char);
        }
    }
    (out.len() <= MAX_PREFIX).then_some(out)
}

/// A repository from a sources file: URI and suite.
pub type Source = (String, String);

/// The `deb` lines of a one-line-style `sources.list`: URI and suite of
/// each. `deb-src`, comments and lines that do not parse are left out
/// (a line apt would not use adds no official repository).
pub fn parse_sources_list(bytes: &[u8]) -> Vec<Source> {
    let mut out = Vec::new();
    if bytes.len() > MAX_SMALL {
        return out;
    }
    for l in lines(bytes) {
        let Ok(l) = std::str::from_utf8(l) else {
            continue;
        };
        let l = l.split('#').next().unwrap_or("");
        let mut rest = l.trim();
        let Some(r) = rest.strip_prefix("deb") else {
            continue;
        };
        if !r.starts_with([' ', '\t']) {
            continue;
        }
        rest = r.trim_start();
        if let Some(r) = rest.strip_prefix('[') {
            let Some((_, after)) = r.split_once(']') else {
                continue;
            };
            rest = after.trim_start();
        }
        let mut w = rest.split_ascii_whitespace();
        if let (Some(uri), Some(suite)) = (w.next(), w.next()) {
            out.push((uri.to_string(), suite.to_string()));
        }
    }
    out
}

/// The `deb` entries of a deb822-style `.sources` file: every URI with
/// every suite of each stanza whose `Types` has `deb` and that is not
/// `Enabled: no`.
pub fn parse_deb822_sources(bytes: &[u8]) -> Vec<Source> {
    let mut out = Vec::new();
    if bytes.len() > MAX_SMALL {
        return out;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return out;
    };
    let mut stanza: Vec<(String, String)> = Vec::new();
    let mut flush = |stanza: &mut Vec<(String, String)>| {
        let get = |n: &str| {
            stanza
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, v)| v.clone())
        };
        let types = get("Types").unwrap_or_default();
        let enabled = get("Enabled").is_none_or(|v| !v.trim().eq_ignore_ascii_case("no"));
        if enabled && types.split_ascii_whitespace().any(|t| t == "deb") {
            let uris = get("URIs").unwrap_or_default();
            let suites = get("Suites").unwrap_or_default();
            for u in uris.split_ascii_whitespace() {
                for s in suites.split_ascii_whitespace() {
                    out.push((u.to_string(), s.to_string()));
                }
            }
        }
        stanza.clear();
    };
    for l in text.lines() {
        if l.starts_with('#') {
            continue;
        }
        if l.trim().is_empty() {
            flush(&mut stanza);
            continue;
        }
        if l.starts_with([' ', '\t']) {
            if let Some((_, v)) = stanza.last_mut() {
                v.push(' ');
                v.push_str(l.trim());
            }
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            stanza.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    flush(&mut stanza);
    out
}

/// What apt preferences say about pins, read only as far as package
/// names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pins {
    /// Package names (any `:arch` suffix removed) named in a `Package:`
    /// field.
    pub names: BTreeSet<String>,
    /// Some `Package:` value is a pattern (`*`, a glob, `/regex/`,
    /// `src:`), or the file could not be read as text: which packages are
    /// pinned is not known.
    pub pattern: bool,
}

/// Add the `Package:` names of one apt preferences file to `pins`. The
/// rest of the file (`Pin:`, priorities) is not read.
pub fn add_pins(bytes: &[u8], pins: &mut Pins) {
    if bytes.len() > MAX_SMALL {
        pins.pattern = true;
        return;
    }
    for l in lines(bytes) {
        let Some(colon) = l.iter().position(|&b| b == b':') else {
            continue;
        };
        if l.first()
            .is_some_and(|&b| b == b' ' || b == b'\t' || b == b'#')
        {
            continue;
        }
        if !field_is(trim(&l[..colon]), "Package") {
            continue;
        }
        let Ok(v) = std::str::from_utf8(&l[colon + 1..]) else {
            pins.pattern = true;
            continue;
        };
        for word in v.split_ascii_whitespace() {
            match package_name(word) {
                Some(name) => {
                    pins.names.insert(name.to_string());
                }
                None => pins.pattern = true,
            }
        }
    }
}

/// The package name a `Package:` word names (any `:arch` suffix
/// removed), or `None` when the word is not a plain name: `*`, a glob, a
/// `/regex/`, `src:` or a bad `:arch`.
fn package_name(word: &str) -> Option<&str> {
    let name = match word.split_once(':') {
        Some((n, arch)) if n != "src" && arch_ok(arch) => n,
        Some(_) => return None,
        None => word,
    };
    pezate_pkgver::check_name(Format::Deb, name)
        .is_ok()
        .then_some(name)
}

/// Most components kept from one release file's `Components:` field.
pub const MAX_COMPONENTS: usize = 64;
/// Most records in one apt preferences file.
pub const MAX_PREF_RECORDS: usize = 10_000;
/// Most words in one `Package:` field; more makes the record not known.
pub const MAX_PACKAGE_WORDS: usize = 1_000;
/// Most `key=value` terms in one `Pin: release` selector.
pub const MAX_SELECTOR_TERMS: usize = 16;

/// The fields of a release file that a `Pin: release` selector can name
/// (apt_preferences(5), "Determination of Package Version and
/// Distribution Properties"). A field that is absent, or present with an
/// empty value, is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseInfo {
    /// `Origin:`.
    pub origin: Option<String>,
    /// `Label:`.
    pub label: Option<String>,
    /// `Suite:`.
    pub suite: Option<String>,
    /// `Archive:`.
    pub archive: Option<String>,
    /// `Codename:`.
    pub codename: Option<String>,
    /// The words of `Components:`; empty when the field is absent.
    pub components: Vec<String>,
}

/// A field value kept: printable ASCII (spaces allowed inside), at most
/// [`MAX_PREFIX`] bytes after trimming.
fn release_value(v: &[u8]) -> Result<Option<String>, Error> {
    let v = trim(v);
    if v.len() > MAX_PREFIX || !v.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return err("bad_release_field");
    }
    if v.is_empty() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(v).into_owned()))
}

/// Parse the `Origin`, `Label`, `Suite`, `Archive`, `Codename` and
/// `Components` fields of an `InRelease` (clearsigned) or `Release`
/// file. The signature part of an `InRelease` is handled as
/// [`parse_release`] handles it (and not checked here either).
///
/// One of these fields twice is `duplicate_field`; a value that is not
/// printable ASCII or is too long, or a continuation line after one of
/// them, is `bad_release_field`. Other fields are not looked at.
pub fn parse_release_info(bytes: &[u8]) -> Result<ReleaseInfo, Error> {
    if bytes.len() > MAX_RELEASE {
        return err("too_large");
    }
    let body = clearsigned_body(bytes)?;
    let mut info = ReleaseInfo::default();
    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    let mut in_kept = false;
    for l in body {
        if l.first().is_some_and(|&b| b == b' ' || b == b'\t') {
            if in_kept {
                return err("bad_release_field");
            }
            continue;
        }
        in_kept = false;
        let Some(colon) = l.iter().position(|&b| b == b':') else {
            if l.is_empty() {
                continue;
            }
            return err("bad_line");
        };
        let field = &l[..colon];
        let Some(name) = [
            "Origin",
            "Label",
            "Suite",
            "Archive",
            "Codename",
            "Components",
        ]
        .into_iter()
        .find(|n| field_is(field, n)) else {
            continue;
        };
        if !seen.insert(name) {
            return err("duplicate_field");
        }
        in_kept = true;
        let value = &l[colon + 1..];
        if name == "Components" {
            let Some(v) = release_value(value)? else {
                continue;
            };
            for w in v.split_ascii_whitespace() {
                if info.components.len() >= MAX_COMPONENTS {
                    return err("bad_release_field");
                }
                info.components.push(w.to_string());
            }
            continue;
        }
        let v = release_value(value)?;
        match name {
            "Origin" => info.origin = v,
            "Label" => info.label = v,
            "Suite" => info.suite = v,
            "Archive" => info.archive = v,
            _ => info.codename = v,
        }
    }
    Ok(info)
}

/// A key of a `Pin: release` selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PinKey {
    /// `o=`: the `Origin:` field.
    Origin,
    /// `l=`: the `Label:` field.
    Label,
    /// `a=`: the `Suite:` or the `Archive:` field.
    Archive,
    /// `n=`: the `Codename:` field.
    Codename,
    /// `c=`: a component.
    Component,
}

/// What a preferences record's `Pin:` selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// `release` with `key=value` terms, each key once, values plain
    /// words (no glob, regular expression or quotes).
    Release(Vec<(PinKey, String)>),
    /// `origin` with one plain host name ([`origin_host_ok`]), quoted or
    /// not, kept exactly as written (no case folding): the versions the
    /// server of that name offers.
    Origin(String),
    /// Anything else: `version`, `origin` with anything but one plain
    /// host name (the empty name of local files, a port, a pattern),
    /// `release` with `v=`, a bare value, a repeated key, a pattern in a
    /// value, or a record whose shape is not understood. What it selects
    /// is not known.
    Unknown,
}

/// One preferences record whose `Package:` names packages by a pattern,
/// or whose shape is not understood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinRecord {
    /// What `Pin:` selects. Always [`Selector::Unknown`] for a record
    /// that is not understood.
    pub selector: Selector,
    /// `Pin-Priority:`; 0 for a record that is not understood.
    pub priority: i32,
    /// `Package:` is exactly the one word `*` (every package, no other
    /// word beside it). False for a record that is not understood.
    pub any_package: bool,
}

/// One apt preferences file, read as far as pins by pattern need.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preferences {
    /// Package names (any `:arch` suffix removed) in any `Package:`
    /// field, as [`add_pins`] reads them.
    pub names: BTreeSet<String>,
    /// The records that name packages by a pattern (`*`, a glob,
    /// `/regex/`, `src:`), and every record that is not understood.
    pub records: Vec<PinRecord>,
    /// The file as a whole is not known: too large or too many records.
    pub unknown: bool,
}

/// A `Pin:` selector value kept: not empty, at most [`MAX_PREFIX`] bytes,
/// printable ASCII without blanks, quotes, glob or regular expression
/// characters, `,`, `=` or `\`.
fn selector_value_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_PREFIX
        && v.bytes().all(|b| {
            (0x21..=0x7e).contains(&b)
                && !matches!(
                    b,
                    b'"' | b'\'' | b'*' | b'?' | b'[' | b']' | b'/' | b',' | b'=' | b'\\'
                )
        })
}

/// Longest host name of a `Pin: origin` kept (the longest DNS name).
pub const MAX_ORIGIN_HOST: usize = 253;

/// A host name of a `Pin: origin` kept: 1 to [`MAX_ORIGIN_HOST`] bytes of
/// ASCII letters, digits, `.` and `-`, not starting with `.` or `-`. No
/// port, no user part, no pattern, and not the empty name (which
/// apt_preferences(5) gives to local files).
pub fn origin_host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= MAX_ORIGIN_HOST
        && !h.starts_with(['.', '-'])
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// The host of a `Pin: origin` value after the keyword: one host name,
/// bare or in one pair of double quotes, with nothing else on the line.
fn origin_host(rest: &str) -> Option<&str> {
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let v = rest.trim_matches([' ', '\t']);
    let host = match v.strip_prefix('"') {
        Some(q) => q.strip_suffix('"')?,
        None => v,
    };
    origin_host_ok(host).then_some(host)
}

/// How a host written somewhere else (a source URI's authority, or the
/// start of a list file name) relates to the host of a `Pin: origin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostMatch {
    /// Byte for byte the pin's host.
    Same,
    /// Not the same bytes, but the same host once a user part, a port, a
    /// final `.` and ASCII case are set aside. Whether apt takes the pin
    /// to select it is not known here.
    Unclear,
    /// No plain host name could be read from it.
    Unknown,
    /// Another host.
    Other,
}

/// Compare `written` (`[user[:password]@]host[:port]`, as in a URI or at
/// the start of a list file name) with the host `pin` of a
/// `Pin: origin`.
///
/// apt_preferences(5) says only that `origin` selects by the host name of
/// the server; it does not say how case, a port or a user part are
/// treated. So only an exact match is [`HostMatch::Same`], and a host
/// that differs from the pin's in nothing but those is
/// [`HostMatch::Unclear`], for the caller to treat as the unsafe side.
///
/// An empty `written` is the site of a local archive (a `file:` source,
/// whose list file name starts with no host). The man page selects those
/// with `Pin: origin ""`, the empty site, so a pin on a plain host name,
/// which is never empty, does not select them: [`HostMatch::Other`].
pub fn origin_host_match(pin: &str, written: &str) -> HostMatch {
    if written == pin {
        return HostMatch::Same;
    }
    if written.is_empty() && origin_host_ok(pin) {
        return HostMatch::Other;
    }
    let loose = |h: &str| -> Option<String> {
        let h = h.rsplit_once('@').map_or(h, |(_, h)| h);
        let h = h.split_once(':').map_or(h, |(h, _)| h);
        let h = h.strip_suffix('.').unwrap_or(h);
        origin_host_ok(h).then(|| h.to_ascii_lowercase())
    };
    match (loose(pin), loose(written)) {
        (Some(a), Some(b)) if a == b => HostMatch::Unclear,
        (Some(_), Some(_)) => HostMatch::Other,
        _ => HostMatch::Unknown,
    }
}

/// The host part of a list file name as apt names it ([`list_prefix`]):
/// the text before the first `_`, with a port when the URI had one.
/// Empty for the list of a source without a host (a local directory).
pub fn list_name_host(name: &str) -> &str {
    name.split_once('_').map_or(name, |(h, _)| h)
}

/// Most authorities taken from one sources file by [`uri_authorities`].
pub const MAX_AUTHORITIES: usize = 10_000;

/// Every URI authority written anywhere in a sources file: after each
/// `://`, the bytes up to the next `/`, blank, control, quote, `<` or
/// `>`, with any user part and port still on it. Empty authorities (a
/// local path) are left out.
///
/// The file is not parsed as sources.list(5): a line apt would read but a
/// parser here would not must not hide a URI, so comments and unknown
/// lines are scanned too (more is found, never less). `None` when there
/// are more than [`MAX_AUTHORITIES`].
pub fn uri_authorities(bytes: &[u8]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(at) = bytes[i..].windows(3).position(|w| w == b"://") {
        let start = i + at + 3;
        let len = bytes[start..]
            .iter()
            .position(|&b| b <= 0x20 || matches!(b, b'/' | b'"' | b'\'' | b'<' | b'>'))
            .unwrap_or(bytes.len() - start);
        if len > 0 {
            if out.len() >= MAX_AUTHORITIES {
                return None;
            }
            out.push(String::from_utf8_lossy(&bytes[start..start + len]).into_owned());
        }
        i = start + len;
    }
    Some(out)
}

/// The URI schemes whose authority is the one server the packages come
/// from (sources.list(5), "URI specification"; the `tor+` forms are
/// those of apt-transport-tor it names).
pub const PLAIN_SCHEMES: &[&str] = &["http", "https", "tor+http", "tor+https", "ftp"];

/// The URI schemes of sources.list(5) that name no server: a directory
/// in the file system (`file`, `copy`) or a disc (`cdrom`). Their site
/// is the empty one of apt_preferences(5) (`Pin: origin ""`), which a
/// pin on a host name does not select.
pub const LOCAL_SCHEMES: &[&str] = &["file", "copy", "cdrom"];

/// Whether the site of every URI written in a sources file is known:
/// each has one of [`PLAIN_SCHEMES`] followed by `://` (its site is the
/// authority, which [`uri_authorities`] reads), or one of
/// [`LOCAL_SCHEMES`] (no site).
///
/// By sources.list(5) a `mirror` or `mirror+scheme` URI names a list of
/// servers rather than the server, `rsh` and `ssh` are not of the form
/// read here, and other methods can be added by packages. With any of
/// those, a host the packages come from may be one that cannot be read
/// from the file, so the answer is `false`, as it is for a scheme not
/// known here or written in another case.
///
/// Like [`uri_authorities`], the file is not parsed. In every line, a
/// `:` followed by a byte that is not blank is taken as the end of a
/// scheme: the letters, digits, `+`, `.` and `-` just before it. After
/// a known scheme the rest of the word (up to a blank) is the URI and is
/// skipped, with its port and user part. A field name of the deb822
/// style (`URIs: ...`) is followed by a blank and is no scheme; one
/// written with no blank after it reads as an unknown scheme (more is
/// refused, never less). Only a line whose first byte is `#` is left
/// out: a comment in both styles of sources.list(5), as the commented
/// `cdrom:` line an OS installer leaves behind.
pub fn uri_schemes_known(bytes: &[u8]) -> bool {
    for line in bytes.split(|&b| b == b'\n') {
        if line.first() == Some(&b'#') {
            continue;
        }
        let mut i = 0usize;
        while let Some(at) = line[i..].iter().position(|&b| b == b':') {
            let colon = i + at;
            i = colon + 1;
            if line.get(i).is_none_or(|&b| b <= 0x20) {
                continue;
            }
            let start = line[..colon]
                .iter()
                .rposition(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-')))
                .map_or(0, |p| p + 1);
            let scheme = &line[start..colon];
            let among = |set: &[&str]| set.iter().any(|s| s.as_bytes() == scheme);
            let known =
                among(LOCAL_SCHEMES) || (among(PLAIN_SCHEMES) && line[i..].starts_with(b"//"));
            if !known {
                return false;
            }
            i += line[i..]
                .iter()
                .position(|&b| b <= 0x20)
                .unwrap_or(line.len() - i);
        }
    }
    true
}

/// Parse a `Pin:` value. `release` followed by `key=value` terms
/// separated by `,`, with the keys `o`, `l`, `a`, `n` and `c`, each once,
/// is a [`Selector::Release`]; `origin` followed by one plain host name
/// is a [`Selector::Origin`]; everything else is [`Selector::Unknown`].
/// Written from apt_preferences(5).
pub fn parse_selector(value: &str) -> Selector {
    if let Some(rest) = value.trim().strip_prefix("origin") {
        return match origin_host(rest) {
            Some(h) => Selector::Origin(h.to_string()),
            None => Selector::Unknown,
        };
    }
    let Some(rest) = value.trim().strip_prefix("release") else {
        return Selector::Unknown;
    };
    if !rest.starts_with([' ', '\t']) {
        return Selector::Unknown;
    }
    let mut terms: Vec<(PinKey, String)> = Vec::new();
    for t in rest.split(',') {
        if terms.len() >= MAX_SELECTOR_TERMS {
            return Selector::Unknown;
        }
        let Some((k, v)) = t.trim().split_once('=') else {
            return Selector::Unknown;
        };
        let key = match k {
            "o" => PinKey::Origin,
            "l" => PinKey::Label,
            "a" => PinKey::Archive,
            "n" => PinKey::Codename,
            "c" => PinKey::Component,
            _ => return Selector::Unknown,
        };
        if !selector_value_ok(v) || terms.iter().any(|(seen, _)| *seen == key) {
            return Selector::Unknown;
        }
        terms.push((key, v.to_string()));
    }
    if terms.is_empty() {
        return Selector::Unknown;
    }
    Selector::Release(terms)
}

/// A `Pin-Priority:` value: a decimal integer with an optional sign that
/// fits an `i32`.
fn parse_priority(v: &str) -> Option<i32> {
    let v = v.trim();
    let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// One record being read.
#[derive(Default)]
struct RawRecord {
    any: bool,
    bad: bool,
    pattern: bool,
    star_only: bool,
    package: bool,
    pin: Option<Selector>,
    priority: Option<i32>,
}

impl RawRecord {
    fn finish(self, out: &mut Preferences) {
        if !self.any {
            return;
        }
        if out.records.len() >= MAX_PREF_RECORDS {
            out.unknown = true;
            return;
        }
        match (self.bad, self.package, self.pin, self.priority) {
            (false, true, Some(selector), Some(priority)) => {
                if self.pattern {
                    out.records.push(PinRecord {
                        selector,
                        priority,
                        any_package: self.star_only,
                    });
                }
            }
            _ => out.records.push(PinRecord {
                selector: Selector::Unknown,
                priority: 0,
                any_package: false,
            }),
        }
    }
}

/// Parse one apt preferences file into its records (apt_preferences(5)).
///
/// Records are separated by blank lines; lines starting with `#` and
/// `Explanation:` lines are skipped. A record must have exactly one
/// `Package:`, one `Pin:` and one `Pin-Priority:`. A record with another
/// field, a field twice, a missing field, a continuation line, a line
/// without `:` or a line that is not UTF-8 is not understood, and is kept
/// as a record with [`Selector::Unknown`]. Package names are collected
/// from every `Package:` field, understood or not, so that a pinned name
/// is never missed.
pub fn parse_preferences(bytes: &[u8]) -> Preferences {
    let mut out = Preferences::default();
    if bytes.len() > MAX_SMALL {
        out.unknown = true;
        return out;
    }
    let mut rec = RawRecord::default();
    for l in lines(bytes) {
        if trim(l).is_empty() {
            std::mem::take(&mut rec).finish(&mut out);
            continue;
        }
        if l.first() == Some(&b'#') {
            continue;
        }
        rec.any = true;
        if l.first().is_some_and(|&b| b == b' ' || b == b'\t') {
            rec.bad = true;
            continue;
        }
        let Ok(text) = std::str::from_utf8(l) else {
            rec.bad = true;
            continue;
        };
        let Some((field, value)) = text.split_once(':') else {
            rec.bad = true;
            continue;
        };
        let field = field.trim();
        if field.eq_ignore_ascii_case("Explanation") {
            continue;
        }
        if field.eq_ignore_ascii_case("Package") {
            if rec.package {
                rec.bad = true;
            }
            rec.package = true;
            let mut words = 0usize;
            rec.star_only = false;
            for word in value.split_ascii_whitespace() {
                words += 1;
                rec.star_only = words == 1 && word == "*";
                match package_name(word) {
                    Some(n) => {
                        out.names.insert(n.to_string());
                    }
                    None => rec.pattern = true,
                }
            }
            if words == 0 || words > MAX_PACKAGE_WORDS {
                rec.bad = true;
            }
        } else if field.eq_ignore_ascii_case("Pin") {
            if rec.pin.is_some() {
                rec.bad = true;
            }
            rec.pin = Some(parse_selector(value));
        } else if field.eq_ignore_ascii_case("Pin-Priority") {
            if rec.priority.is_some() {
                rec.bad = true;
            }
            match parse_priority(value) {
                Some(p) => rec.priority = Some(p),
                None => rec.bad = true,
            }
        } else {
            rec.bad = true;
        }
    }
    rec.finish(&mut out);
    out
}

fn same(field: Option<&str>, value: &str) -> bool {
    field.is_some_and(|f| f.eq_ignore_ascii_case(value))
}

/// Does a `Pin: release` selector select one repository unit: the release
/// file `info` with one of its components (`None` when the release file
/// names no components)?
///
/// Compared broadly, so that a repository apt would select is never left
/// out: without regard to ASCII case; `a=` against both `Suite:` and
/// `Archive:`; `c=` against the whole component or its last `/` part, and
/// always when the component is not known. A key whose field is absent
/// does not match. Every term must match.
pub fn release_selector_matches(
    terms: &[(PinKey, String)],
    info: &ReleaseInfo,
    component: Option<&str>,
) -> bool {
    !terms.is_empty()
        && terms.iter().all(|(k, v)| match k {
            PinKey::Origin => same(info.origin.as_deref(), v),
            PinKey::Label => same(info.label.as_deref(), v),
            PinKey::Archive => same(info.suite.as_deref(), v) || same(info.archive.as_deref(), v),
            PinKey::Codename => same(info.codename.as_deref(), v),
            PinKey::Component => component.is_none_or(|c| {
                c.eq_ignore_ascii_case(v)
                    || c.rsplit_once('/')
                        .is_some_and(|(_, last)| last.eq_ignore_ascii_case(v))
            }),
        })
}

/// One line of a package's `md5sums`: path (relative to `/`) and digest.
pub type Md5Entry = (String, [u8; 16]);

/// Parse dpkg's `md5sums` of one package: lines of 32 hex digits, blanks,
/// and a path relative to `/`. More than `max_files` lines is
/// `too_many_files`; a path with an empty, `.` or `..` component is
/// `bad_path`.
pub fn parse_md5sums(bytes: &[u8], max_files: usize) -> Result<Vec<Md5Entry>, Error> {
    if bytes.len() > MAX_SMALL {
        return err("too_large");
    }
    let mut out = Vec::new();
    for l in lines(bytes) {
        if l.is_empty() {
            continue;
        }
        if out.len() >= max_files {
            return err("too_many_files");
        }
        if l.len() < 34 || !l[..32].iter().all(u8::is_ascii_hexdigit) {
            return err("bad_line");
        }
        let mut d = [0u8; 16];
        for (i, b) in d.iter_mut().enumerate() {
            let pair = std::str::from_utf8(&l[i * 2..i * 2 + 2])
                .map_err(|_| Error { code: "bad_line" })?;
            *b = u8::from_str_radix(pair, 16).map_err(|_| Error { code: "bad_line" })?;
        }
        let rest = &l[32..];
        if !rest.starts_with(b" ") {
            return err("bad_line");
        }
        let path = rest.iter().position(|&b| b != b' ').map(|i| &rest[i..]);
        let Some(path) = path else {
            return err("bad_line");
        };
        let Ok(path) = std::str::from_utf8(path) else {
            return err("not_utf8");
        };
        let ok = path.len() <= MAX_LIST_PATH
            && !path.starts_with('/')
            && !path.contains('\0')
            && path
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != "..");
        if !ok {
            return err("bad_path");
        }
        out.push((path.to_string(), d));
    }
    Ok(out)
}

/// The flag `remove-on-upgrade` of a `conffiles` line: the file is still
/// a configuration file of the installed package until the next upgrade
/// removes it.
pub const REMOVE_ON_UPGRADE: &str = "remove-on-upgrade";

/// Characters a path from `conffiles` may not hold besides whitespace
/// and control characters: format and invisible characters that would
/// make a path read differently from what it is (bidirectional controls,
/// zero-width characters, the soft hyphen, the line and paragraph
/// separators, the byte order mark).
pub const CONFFILE_INVISIBLE: &[char] = &[
    '\u{00AD}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}', '\u{2028}', '\u{2029}',
    '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}',
    '\u{2069}', '\u{FEFF}',
];

/// One line of dpkg's `conffiles`, by the grammar of deb-conffiles(5):
/// an optional leading flag, whitespace, then an absolute path, with
/// trailing whitespace trimmed. Returns the path and whether the flag
/// [`REMOVE_ON_UPGRADE`] was set.
///
/// `None` for an empty or whitespace-only line, a line that starts with
/// whitespace, an unknown flag (never read as a path), and a path that
/// is not absolute, is longer than [`MAX_LIST_PATH`], or holds
/// whitespace, a control character or one of [`CONFFILE_INVISIBLE`].
/// A path with whitespace is refused so that a flag written after the
/// path (`/etc/x remove-on-upgrade`, not the grammar) is never shown as
/// part of one path. Pure: no I/O.
pub fn parse_conffile_line(line: &str) -> Option<(&str, bool)> {
    const WS: [char; 2] = [' ', '\t'];
    let line = line.trim_end_matches(WS);
    let (path, flagged) = if line.starts_with('/') {
        (line, false)
    } else {
        let (flag, rest) = line.split_once(WS)?;
        if flag != REMOVE_ON_UPGRADE {
            return None;
        }
        (rest.trim_start_matches(WS), true)
    };
    let ok = path.starts_with('/')
        && path.len() <= MAX_LIST_PATH
        && !path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || CONFFILE_INVISIBLE.contains(&c));
    ok.then_some((path, flagged))
}

/// dpkg's `conffiles` of one package, read by [`read_conffiles`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Conffiles {
    /// The absolute paths, including those flagged [`REMOVE_ON_UPGRADE`].
    pub paths: BTreeSet<String>,
    /// Lines that are not empty or whitespace-only but could not be read:
    /// not UTF-8, or not accepted by [`parse_conffile_line`].
    pub unread: u32,
    /// The list was there but could not be read as a whole (over
    /// [`MAX_SMALL`]): no paths and no count are given, and this says so.
    pub unreadable: bool,
}

/// The conffiles of one package (the copy of the control archive's
/// `DEBIAN/conffiles` kept in the dpkg database). Each line is read by
/// [`parse_conffile_line`]; a line that is not UTF-8 or that it does not
/// accept is counted in [`Conffiles::unread`], never dropped silently.
/// Empty and whitespace-only lines are skipped and not counted: they hold
/// nothing to read. A list over [`MAX_SMALL`] gives no paths, a count of
/// 0 and [`Conffiles::unreadable`]. Pure: no I/O.
///
/// Implements deb-conffiles(5) and the Debian Policy Manual, the
/// appendix on configuration files.
pub fn read_conffiles(bytes: &[u8]) -> Conffiles {
    let mut out = Conffiles::default();
    if bytes.len() > MAX_SMALL {
        out.unreadable = true;
        return out;
    }
    for l in lines(bytes) {
        if l.iter().all(|&b| b == b' ' || b == b'\t') {
            continue;
        }
        match std::str::from_utf8(l).ok().and_then(parse_conffile_line) {
            Some((path, _)) => {
                out.paths.insert(path.to_string());
            }
            None => out.unread = out.unread.saturating_add(1),
        }
    }
    out
}

/// The first line of the seen-versions ledger. Format 2 holds only
/// versions seen in signed official lists; format 1 could also hold
/// versions from unsigned repositories under an official prefix, so it is
/// not read (it parses as `None`) and is replaced on the next write.
pub const LEDGER_HEADER: &str = "pezate-seen-versions: 2";
/// Most entries kept in the ledger.
pub const MAX_LEDGER: usize = 200_000;

/// One ledger entry: name, arch, version, and the list prefix of the
/// official repository it was seen in.
pub type Seen = (String, String, String, String);

fn prefix_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= MAX_PREFIX
        && p.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'%' | b':' | b'+' | b'~')
        })
}

/// Is `p` usable as a list name prefix (one file name component of safe
/// characters, as apt names its lists)?
pub fn is_list_prefix(p: &str) -> bool {
    prefix_ok(p)
}

/// Parse the ledger of versions the executor saw in verified official
/// lists. `None` when anything about it is wrong: a ledger that cannot be
/// read is treated as absent.
pub fn parse_ledger(bytes: &[u8]) -> Option<BTreeSet<Seen>> {
    if bytes.len() > MAX_PACKAGES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut it = text.split_terminator('\n');
    if it.next()? != LEDGER_HEADER {
        return None;
    }
    let mut out = BTreeSet::new();
    for l in it {
        let mut f = l.split('\t');
        let (Some(n), Some(a), Some(v), Some(p), None) =
            (f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            return None;
        };
        let ok = pezate_pkgver::check_name(Format::Deb, n).is_ok()
            && arch_ok(a)
            && v.len() <= crate::MAX_FIELD_LEN
            && deb::parse(v).is_ok()
            && prefix_ok(p);
        if !ok || out.len() >= MAX_LEDGER {
            return None;
        }
        out.insert((n.to_string(), a.to_string(), v.to_string(), p.to_string()));
    }
    Some(out)
}

/// The ledger's bytes.
pub fn render_ledger(seen: &BTreeSet<Seen>) -> Vec<u8> {
    let mut s = String::from(LEDGER_HEADER);
    s.push('\n');
    for (n, a, v, p) in seen {
        s.push_str(&format!("{n}\t{a}\t{v}\t{p}\n"));
    }
    s.into_bytes()
}

#[cfg(test)]
#[path = "apt_tests.rs"]
mod tests;
