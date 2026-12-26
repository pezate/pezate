// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the discovery scanner's summary (`pezate-scan-summary/1`) into
//! machine facts for the request.
//!
//! The scanner looks for executable files that no package installed and
//! writes, beside its full results for administrators, a small summary
//! for the planner: counts, flags, and the names of installed packages
//! whose files differ from the package database. No path, file name or
//! build-id is in it. This module reads it with its own strict format
//! (the planner does not link the scanner) and opens it the way
//! [`crate::feeds`] opens the collector's feeds:
//!
//! - the directory with `openat2` from `/` and
//!   `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` (or
//!   [`pezate_safe_open`]'s component walk where `openat2` answers
//!   `ENOSYS`); the path must be absolute and normalised, each component
//!   `[A-Za-z0-9._-]`; the directory must belong to the scanner's uid or
//!   root and not be writable by group or others;
//! - the file below it with `RESOLVE_BENEATH` and `O_NOFOLLOW`: a regular
//!   file owned by the scanner's uid, not writable by group or others, at
//!   most [`MAX_SUMMARY_BYTES`];
//! - strict JSON (one value, no duplicate keys), every key known and every
//!   value of its exact type.
//!
//! The result is one of four states ([`ScanSummary`]): `present`,
//! `missing` (no file: the scanner is not installed or has not run yet),
//! `refused(<code>)` (one of [`CODES`]) or `stale` (its `finished_at` is
//! more than [`STALE_SECS`] before the planner's clock). Only `present`
//! passes counts on.
//!
//! The summary is data only. It adds no step and never names a file; the
//! model is told to state the counts in its explanation for the human
//! and never to act on files outside the package database.
//! `packages_changed` names must pass the package name rules of
//! `pezate-pkgver`; names that fail are dropped and counted, and at most
//! [`MAX_FACT_PACKAGES`] names are passed on.

use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;

use pezate_pkgver::Format;
use rustix::fs::{self as rfs, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::json;

/// `format` of the summary file.
pub const SUMMARY_FORMAT: &str = "pezate-scan-summary/1";
/// Where the scanner writes the summary.
pub const SUMMARY_PATH: &str = "/var/lib/pezate-scan/plan/scan-summary.json";
/// The scanner's user, who alone may own the summary.
pub const SCANNER_USER: &str = "pezate-scan";
/// Largest summary file accepted, in bytes.
pub const MAX_SUMMARY_BYTES: usize = 64 * 1024;
/// A summary that finished longer ago than this is `stale` (3 days).
pub const STALE_SECS: i64 = 3 * 86_400;
/// A summary that finished more than this after the planner's clock is
/// refused (`time_in_future`): a clock that far ahead would keep it fresh.
pub const FUTURE_SECS: i64 = 3600;
/// Most `packages_changed` names passed on to the facts.
pub const MAX_FACT_PACKAGES: usize = 64;

/// The refusal codes, as shown in `refused(<code>)`.
pub const CODES: &[&str] = &[
    BAD_PATH,
    OWNER_UNKNOWN,
    LINK_IN_PATH,
    NOT_DIR,
    PERMISSION,
    UNREADABLE,
    NOT_FILE,
    WRONG_OWNER,
    WRITABLE_BY_OTHERS,
    TOO_LARGE,
    BAD_JSON,
    BAD_FORMAT,
    BAD_TIME,
    TIME_IN_FUTURE,
];
/// The path is not absolute and normalised, or a component has other
/// characters.
pub const BAD_PATH: &str = "bad_path";
/// The scanner's user is not in `/etc/passwd`, but a summary is there.
pub const OWNER_UNKNOWN: &str = "owner_unknown";
/// A link in the path, or at the file.
pub const LINK_IN_PATH: &str = "link_in_path";
/// A component of the directory's path is not a directory.
pub const NOT_DIR: &str = "not_dir";
/// Permission denied.
pub const PERMISSION: &str = "permission";
/// Any other failure to open or read.
pub const UNREADABLE: &str = "unreadable";
/// Not a regular file.
pub const NOT_FILE: &str = "not_file";
/// The file is not the scanner's, or the directory neither the scanner's
/// nor root's.
pub const WRONG_OWNER: &str = "wrong_owner";
/// Group or others may write the file or the directory.
pub const WRITABLE_BY_OTHERS: &str = "writable_by_others";
/// Over [`MAX_SUMMARY_BYTES`].
pub const TOO_LARGE: &str = "too_large";
/// Not one strict JSON object of the summary's keys and types.
pub const BAD_JSON: &str = "bad_json";
/// `format` is not [`SUMMARY_FORMAT`].
pub const BAD_FORMAT: &str = "bad_format";
/// `finished_at` is not `YYYY-MM-DDTHH:MM:SSZ`.
pub const BAD_TIME: &str = "bad_time";
/// `finished_at` is more than [`FUTURE_SECS`] after the planner's clock.
pub const TIME_IN_FUTURE: &str = "time_in_future";

/// The summary file as the scanner writes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    format: String,
    finished_at: String,
    unmanaged_total: u64,
    root_path_writable: u64,
    strong: u64,
    unopened: u64,
    unreadable_places: u64,
    truncated: bool,
    containers_present: u64,
    special_files: u64,
    registry_complete: bool,
    packages_changed: Vec<String>,
}

/// The counts of a present summary, as sent in the facts (`scan`).
/// Numbers, flags and checked package names only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanFact {
    /// Executable files that no package installed.
    pub unmanaged_total: u64,
    /// Executable files, from a package or not, that someone other than
    /// root can replace (the file or a directory above it).
    pub root_path_writable: u64,
    /// Files that no package installed and that someone other than root
    /// can replace.
    pub strong: u64,
    /// Files not installed by a package that could not be opened.
    pub unopened: u64,
    /// Places that could not be opened or listed.
    pub unreadable_places: u64,
    /// A limit of the scan left something out.
    pub truncated: bool,
    /// Container stores present (not scanned).
    pub containers_present: u64,
    /// FIFOs, sockets and devices found (not opened).
    pub special_files: u64,
    /// The package database was read in full.
    pub registry_complete: bool,
    /// Installed packages whose files differ from the package database:
    /// checked names, sorted, without duplicates, at most
    /// [`MAX_FACT_PACKAGES`].
    pub packages_changed: Vec<String>,
    /// Names dropped because they failed the package name rules.
    pub packages_changed_dropped: u64,
    /// Checked names left out over [`MAX_FACT_PACKAGES`].
    pub packages_changed_left_out: u64,
}

/// What the planner knows of the scanner's summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanSummary {
    /// Read, checked and current.
    Present(ScanFact),
    /// No summary file (or no directory).
    Missing,
    /// The file is there but was refused; the code is one of [`CODES`].
    Refused(&'static str),
    /// Read and checked, but older than [`STALE_SECS`].
    Stale,
}

impl ScanSummary {
    /// The `scan_summary` value of the facts: `present`, `missing`,
    /// `stale` or `refused(<code>)`.
    pub fn state(&self) -> String {
        match self {
            ScanSummary::Present(_) => "present".to_string(),
            ScanSummary::Missing => "missing".to_string(),
            ScanSummary::Stale => "stale".to_string(),
            ScanSummary::Refused(code) => format!("refused({code})"),
        }
    }

    /// The counts, when present.
    pub fn fact(&self) -> Option<&ScanFact> {
        match self {
            ScanSummary::Present(f) => Some(f),
            _ => None,
        }
    }
}

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);
const BELOW: ResolveFlags = NO_LINKS.union(ResolveFlags::BENEATH);

fn from_errno(e: Errno) -> &'static str {
    match e {
        Errno::LOOP | Errno::XDEV => LINK_IN_PATH,
        Errno::NOTDIR => NOT_DIR,
        Errno::ACCESS | Errno::PERM => PERMISSION,
        _ => UNREADABLE,
    }
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn not_writable(st: &rfs::Stat) -> Result<(), &'static str> {
    if st.st_mode & 0o022 != 0 {
        return Err(WRITABLE_BY_OTHERS);
    }
    Ok(())
}

/// Read the summary file at the absolute `path`, owned by uid `owner`
/// (`None` when the scanner's user is unknown: a file there is refused
/// with [`OWNER_UNKNOWN`]). `Ok(None)` when there is no file.
pub fn read_file(path: &Path, owner: Option<u32>) -> Result<Option<Vec<u8>>, &'static str> {
    let text = path.to_str().ok_or(BAD_PATH)?;
    let rest = text.strip_prefix('/').ok_or(BAD_PATH)?;
    let (dir, name) = rest.rsplit_once('/').ok_or(BAD_PATH)?;
    if !is_name(name) || dir.is_empty() || !dir.split('/').all(is_name) {
        return Err(BAD_PATH);
    }
    let root = rfs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(from_errno)?;
    let dfd: OwnedFd = match pezate_safe_open::openat2(
        &root,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(from_errno(e)),
    };
    let fd = match pezate_safe_open::openat2(
        &dfd,
        name,
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        BELOW,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(LINK_IN_PATH),
        Err(e) => return Err(from_errno(e)),
    };
    let owner = owner.ok_or(OWNER_UNKNOWN)?;
    let dst = rfs::fstat(&dfd).map_err(from_errno)?;
    if FileType::from_raw_mode(dst.st_mode) != FileType::Directory {
        return Err(NOT_DIR);
    }
    if dst.st_uid != owner && dst.st_uid != 0 {
        return Err(WRONG_OWNER);
    }
    not_writable(&dst)?;
    let st = rfs::fstat(&fd).map_err(from_errno)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(NOT_FILE);
    }
    if st.st_uid != owner {
        return Err(WRONG_OWNER);
    }
    not_writable(&st)?;
    let max = MAX_SUMMARY_BYTES as u64;
    if u64::try_from(st.st_size).map_or(true, |n| n > max) {
        return Err(TOO_LARGE);
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| UNREADABLE)?;
    if buf.len() as u64 > max {
        return Err(TOO_LARGE);
    }
    Ok(Some(buf))
}

/// Seconds since 1970 for `YYYY-MM-DDTHH:MM:SSZ`.
fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[19] != b'Z' {
        return None;
    }
    let digits = [0..4, 5..7, 8..10, 11..13, 14..16, 17..19];
    if !digits
        .iter()
        .all(|r| b[r.clone()].iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Check the bytes of a summary at `now` (seconds since 1970). Package
/// names are checked by the rules of `format`.
pub fn parse(bytes: &[u8], now: i64, format: Format) -> ScanSummary {
    match parse_inner(bytes, now, format) {
        Ok(s) => s,
        Err(code) => ScanSummary::Refused(code),
    }
}

fn parse_inner(bytes: &[u8], now: i64, format: Format) -> Result<ScanSummary, &'static str> {
    if bytes.len() > MAX_SUMMARY_BYTES {
        return Err(TOO_LARGE);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| BAD_JSON)?;
    json::check(text, 2).map_err(|_| BAD_JSON)?;
    let raw: Raw = serde_json::from_str(text).map_err(|_| BAD_JSON)?;
    if raw.format != SUMMARY_FORMAT {
        return Err(BAD_FORMAT);
    }
    let finished = parse_time(&raw.finished_at).ok_or(BAD_TIME)?;
    if finished > now.saturating_add(FUTURE_SECS) {
        return Err(TIME_IN_FUTURE);
    }
    if now.saturating_sub(finished) > STALE_SECS {
        return Ok(ScanSummary::Stale);
    }
    let mut names = Vec::new();
    let mut dropped: u64 = 0;
    for n in raw.packages_changed {
        if pezate_pkgver::check_name(format, &n).is_ok() {
            names.push(n);
        } else {
            dropped = dropped.saturating_add(1);
        }
    }
    names.sort();
    names.dedup();
    let left_out = names.len().saturating_sub(MAX_FACT_PACKAGES);
    names.truncate(MAX_FACT_PACKAGES);
    Ok(ScanSummary::Present(ScanFact {
        unmanaged_total: raw.unmanaged_total,
        root_path_writable: raw.root_path_writable,
        strong: raw.strong,
        unopened: raw.unopened,
        unreadable_places: raw.unreadable_places,
        truncated: raw.truncated,
        containers_present: raw.containers_present,
        special_files: raw.special_files,
        registry_complete: raw.registry_complete,
        packages_changed: names,
        packages_changed_dropped: dropped,
        packages_changed_left_out: u64::try_from(left_out).unwrap_or(u64::MAX),
    }))
}

/// Read and check the summary at `path` (see [`read_file`] and
/// [`parse`]).
pub fn read(path: &Path, owner: Option<u32>, now: i64, format: Format) -> ScanSummary {
    match read_file(path, owner) {
        Ok(Some(bytes)) => parse(&bytes, now, format),
        Ok(None) => ScanSummary::Missing,
        Err(code) => ScanSummary::Refused(code),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    // 2026-11-24T03:00:00Z
    const NOW: i64 = 1_795_489_200;

    fn me() -> u32 {
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    fn summary(finished_at: &str, packages: &str) -> String {
        format!(
            "{{\"format\":\"pezate-scan-summary/1\",\"finished_at\":\"{finished_at}\",\
             \"unmanaged_total\":3,\"root_path_writable\":1,\"strong\":1,\"unopened\":0,\
             \"unreadable_places\":2,\"truncated\":false,\"containers_present\":1,\
             \"special_files\":4,\"registry_complete\":true,\"packages_changed\":[{packages}]}}\n"
        )
    }

    fn good() -> String {
        summary("2026-11-24T01:00:00Z", "\"openssl\",\"libc6\"")
    }

    struct Tmp(PathBuf);

    impl Tmp {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir()
                .join(format!("pezated-plan-scan-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("plan")).unwrap();
            chmod(&d.join("plan"), 0o750);
            Tmp(d)
        }
        fn path(&self) -> PathBuf {
            self.0.join("plan").join("scan-summary.json")
        }
        fn put(&self, text: &str, mode: u32) -> PathBuf {
            let p = self.path();
            std::fs::write(&p, text).unwrap();
            chmod(&p, mode);
            p
        }
        fn read(&self) -> ScanSummary {
            read(&self.path(), Some(me()), NOW, Format::Deb)
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn the_time_parser_matches_known_values() {
        assert_eq!(parse_time("2026-11-24T03:00:00Z"), Some(NOW));
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2026-11-24T03:00:0+Z"), None);
        assert_eq!(parse_time("2026-13-24T03:00:00Z"), None);
        assert_eq!(parse_time("2026-11-24 03:00:00Z"), None);
    }

    #[test]
    fn a_present_summary_gives_its_counts() {
        let t = Tmp::new("present");
        t.put(&good(), 0o640);
        let s = t.read();
        assert_eq!(s.state(), "present");
        let f = s.fact().unwrap();
        assert_eq!(f.unmanaged_total, 3);
        assert_eq!(f.root_path_writable, 1);
        assert_eq!(f.unreadable_places, 2);
        assert_eq!(f.special_files, 4);
        assert!(f.registry_complete);
        assert!(!f.truncated);
        assert_eq!(f.packages_changed, vec!["libc6", "openssl"]);
        assert_eq!(f.packages_changed_dropped, 0);
        assert_eq!(f.packages_changed_left_out, 0);
    }

    #[test]
    fn missing_file_or_directory_is_missing() {
        let t = Tmp::new("missing");
        assert_eq!(t.read(), ScanSummary::Missing);
        let none = t.0.join("nope").join("scan-summary.json");
        assert_eq!(
            read(&none, Some(me()), NOW, Format::Deb),
            ScanSummary::Missing
        );
        // No scanner user and no file: still missing.
        assert_eq!(
            read(&t.path(), None, NOW, Format::Deb),
            ScanSummary::Missing
        );
    }

    #[test]
    fn owner_mode_and_links_are_refused() {
        let t = Tmp::new("refuse");
        let f = t.put(&good(), 0o640);
        let refused = |s: ScanSummary| match s {
            ScanSummary::Refused(c) => c,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            refused(read(&f, Some(me() + 1), NOW, Format::Deb)),
            WRONG_OWNER
        );
        assert_eq!(refused(read(&f, None, NOW, Format::Deb)), OWNER_UNKNOWN);
        chmod(&f, 0o642);
        assert_eq!(refused(t.read()), WRITABLE_BY_OTHERS);
        chmod(&f, 0o660);
        assert_eq!(refused(t.read()), WRITABLE_BY_OTHERS);
        chmod(&f, 0o640);
        chmod(&t.0.join("plan"), 0o770);
        assert_eq!(refused(t.read()), WRITABLE_BY_OTHERS);
        chmod(&t.0.join("plan"), 0o750);
        // A symlink at the file is refused, not followed.
        let real = t.0.join("real.json");
        std::fs::rename(&f, &real).unwrap();
        std::os::unix::fs::symlink(&real, &f).unwrap();
        assert_eq!(refused(t.read()), LINK_IN_PATH);
        std::fs::remove_file(&f).unwrap();
        std::fs::create_dir(&f).unwrap();
        assert_eq!(refused(t.read()), NOT_FILE);
        std::fs::remove_dir(&f).unwrap();
        t.put(&good(), 0o640);
        // A symlink in the directory path.
        let link = t.0.join("link");
        std::os::unix::fs::symlink(t.0.join("plan"), &link).unwrap();
        assert_eq!(
            refused(read(
                &link.join("scan-summary.json"),
                Some(me()),
                NOW,
                Format::Deb
            )),
            LINK_IN_PATH
        );
        for bad in [
            "scan.json",
            "/scan.json",
            "/a/../b.json",
            "/a//b.json",
            "/a/",
        ] {
            assert_eq!(
                refused(read(Path::new(bad), Some(me()), NOW, Format::Deb)),
                BAD_PATH,
                "{bad}"
            );
        }
        // Too large.
        t.put(&" ".repeat(MAX_SUMMARY_BYTES + 1), 0o640);
        assert_eq!(refused(t.read()), TOO_LARGE);
        assert!(CODES.contains(&TOO_LARGE));
        assert_eq!(std::fs::metadata(t.path()).unwrap().uid(), me());
    }

    #[test]
    fn bad_json_unknown_keys_and_types_are_refused() {
        let p = |text: &str| parse(text.as_bytes(), NOW, Format::Deb);
        let r = |c| ScanSummary::Refused(c);
        assert_eq!(p("{"), r(BAD_JSON));
        assert_eq!(p("not json"), r(BAD_JSON));
        assert_eq!(p(&format!("{}{}", good(), good())), r(BAD_JSON));
        // An unknown key.
        let extra = good().replacen("{", "{\"note\":\"x\",", 1);
        assert_eq!(p(&extra), r(BAD_JSON));
        // A duplicate key.
        let dup = good().replacen("{", "{\"strong\":1,", 1);
        assert_eq!(p(&dup), r(BAD_JSON));
        // Wrong types: a negative or fractional count, a string flag, a
        // number for a name.
        for (from, to) in [
            ("\"unmanaged_total\":3", "\"unmanaged_total\":-3"),
            ("\"unmanaged_total\":3", "\"unmanaged_total\":3.0"),
            ("\"truncated\":false", "\"truncated\":\"false\""),
            ("\"openssl\"", "7"),
        ] {
            assert_eq!(p(&good().replace(from, to)), r(BAD_JSON), "{to}");
        }
        // A missing key.
        assert_eq!(p(&good().replace("\"strong\":1,", "")), r(BAD_JSON));
        assert_eq!(
            p(&good().replace("pezate-scan-summary/1", "pezate-scan-summary/2")),
            r(BAD_FORMAT)
        );
        assert_eq!(p(&summary("2026-11-24 01:00:00Z", "")), r(BAD_TIME));
        assert_eq!(p(&summary("2026-11-24T05:00:01Z", "")), r(TIME_IN_FUTURE));
        assert_eq!(p(&summary("2026-11-24T04:00:00Z", "")).state(), "present");
    }

    #[test]
    fn an_old_summary_is_stale() {
        let p = |t: &str| parse(summary(t, "").as_bytes(), NOW, Format::Deb);
        assert_eq!(p("2026-11-21T03:00:00Z").state(), "present");
        assert_eq!(p("2026-11-21T02:59:59Z"), ScanSummary::Stale);
        assert_eq!(p("2026-11-21T02:59:59Z").state(), "stale");
        assert!(p("2026-11-21T02:59:59Z").fact().is_none());
        let t = Tmp::new("stale");
        t.put(&summary("2026-11-01T00:00:00Z", "\"openssl\""), 0o640);
        assert_eq!(t.read(), ScanSummary::Stale);
    }

    #[test]
    fn names_that_fail_the_rules_are_dropped_and_counted() {
        let names = "\"openssl\",\"../etc/passwd\",\"Bad\",\"a\",\"x y\",\"/usr/bin/x\",\"openssl\",\"libssl3\"";
        let s = parse(
            summary("2026-11-24T01:00:00Z", names).as_bytes(),
            NOW,
            Format::Deb,
        );
        let f = s.fact().unwrap();
        assert_eq!(f.packages_changed, vec!["libssl3", "openssl"]);
        assert_eq!(f.packages_changed_dropped, 5);
        assert_eq!(f.packages_changed_left_out, 0);
        // At most MAX_FACT_PACKAGES names are passed on.
        let many: Vec<String> = (0..100).map(|i| format!("\"pkg{i:03}\"")).collect();
        let s = parse(
            summary("2026-11-24T01:00:00Z", &many.join(",")).as_bytes(),
            NOW,
            Format::Deb,
        );
        let f = s.fact().unwrap();
        assert_eq!(f.packages_changed.len(), MAX_FACT_PACKAGES);
        assert_eq!(f.packages_changed[0], "pkg000");
        assert_eq!(f.packages_changed_left_out, 36);
        assert_eq!(f.packages_changed_dropped, 0);
    }

    #[test]
    fn the_states_are_fixed_text() {
        assert_eq!(ScanSummary::Missing.state(), "missing");
        assert_eq!(
            ScanSummary::Refused(WRONG_OWNER).state(),
            "refused(wrong_owner)"
        );
        for c in CODES {
            assert!(
                c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{c}"
            );
        }
    }
}
