// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Is the running OS release near or past the end of its support?
//!
//! pezate never upgrades the OS (an OS release upgrade is outside its
//! scope). The collector only works out a small fact,
//! [`OsSupport`], on every run, and the operator is told.
//!
//! Everything is read from local files; nothing goes over the network.
//!
//! - The running release: `/etc/os-release`, or `/usr/lib/os-release`
//!   when the first is a symbolic link (as on Debian and Ubuntu) or
//!   missing, its `ID` and `VERSION_CODENAME` ([`read_os_release`]). It is
//!   read with [`pezate_safe_open::os_release::read_os_release`], as the
//!   planner reads it: no link is followed (the link's target is never
//!   read), and the file must be a regular file owned by root and not
//!   writable by group or others.
//! - The table of releases and their end dates: the distro-info-data
//!   package, `/usr/share/distro-info/ubuntu.csv` or `debian.csv`
//!   ([`read_table`]). The row is the one whose `series` column (the
//!   lowercase codename, in both files; `codename` holds the display name
//!   such as `Noble Numbat`) equals `VERSION_CODENAME`.
//!
//! Which date decides: on Ubuntu `eol-server` when the row has one, else
//! `eol`; `eol-esm` is shown only. On Debian `eol-lts` when the row has
//! one, else `eol` (the end of the security team's support, kept as
//! information): Debian LTS publishes its security updates in the same
//! security archive, so a release in LTS still gets them. `eol-elts` is
//! not read: Freexian's paid ELTS is a separate archive that pezate does
//! not configure. The status is `ended` after the deciding day,
//! `ending_soon` within the warning window (`--warn-days`, default
//! [`WARN_DAYS`], [`MIN_WARN_DAYS`] to [`MAX_WARN_DAYS`]) of it, else
//! `supported`.
//!
//! Only Debian and Ubuntu are read. For any other `ID` (Fedora, RHEL and
//! derivatives, even with `ID_LIKE=debian`) the status is `unknown` with
//! the reason `os_not_supported`.
//! TODO: Fedora and RHEL have no such local table; read one there or
//! ship our own, keyed by `ID` and the major `VERSION_ID`.
//!
//! Both files are untrusted data and read strictly within fixed limits.
//! A file that is missing or malformed never fails the run: the status is
//! `unknown` with a stable reason code (see [`check`]).

use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

use pezate_plan_model::feed::{is_date, is_release};
use pezate_plan_model::os_support::{
    OsSupport, ENDED, ENDING_SOON, OS_SUPPORT_SCHEMA, SUPPORTED, UNKNOWN,
};

/// Default root below which `etc/os-release` and `usr/lib/os-release`
/// are looked for.
pub const OS_RELEASE_ROOT: &str = "/";
/// The uid that must own the os-release file in production (root).
pub const OS_RELEASE_OWNER: u32 = 0;
/// Default directory of the distro-info-data tables.
pub const DISTRO_INFO_DIR: &str = "/usr/share/distro-info";
/// Default warning window: warn this many days before the end of
/// support. The collector's `--warn-days` sets it.
pub const WARN_DAYS: i64 = 90;
/// Smallest warning window accepted.
pub const MIN_WARN_DAYS: i64 = 1;
/// Largest warning window accepted.
pub const MAX_WARN_DAYS: i64 = 730;
/// Largest table file, in bytes.
pub const MAX_TABLE_BYTES: u64 = 1024 * 1024;
/// Most rows in a table, not counting the header.
pub const MAX_TABLE_ROWS: usize = 1000;
/// Largest os-release file, in bytes.
pub const MAX_OS_RELEASE_BYTES: u64 = pezate_safe_open::os_release::MAX_OS_RELEASE_BYTES;

/// Where the os-release file is read: `etc/os-release` or
/// `usr/lib/os-release` below `root`, owned by `owner`.
#[derive(Debug, Clone, Copy)]
pub struct OsReleaseAt<'a> {
    /// `/` in production ([`OS_RELEASE_ROOT`]).
    pub root: &'a Path,
    /// 0 in production ([`OS_RELEASE_OWNER`]); tests give their own uid.
    pub owner: u32,
}

/// The first columns every table starts with, in this order.
const HEADER_START: &[&str] = &["version", "codename", "series", "created", "release", "eol"];

/// `ID` and `VERSION_CODENAME` from an os-release file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsRelease {
    /// `ID`, when set.
    pub id: Option<String>,
    /// `VERSION_CODENAME`, when set and not empty.
    pub codename: Option<String>,
    /// The Debian release the file names, when `ID` is exactly `debian`
    /// and `ID`, `VERSION_ID` and `VERSION_CODENAME` are those of a
    /// Debian row of the apt index reader's table
    /// ([`pezate_apt_index::distro_of_os_release`]); `ID_LIKE` is never
    /// looked at.
    pub debian: Option<&'static str>,
}

/// The end dates of one release, from its table row. `None` is an empty
/// or absent cell.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dates {
    /// `eol`.
    pub eol: Option<String>,
    /// `eol-lts` (Debian only).
    pub eol_lts: Option<String>,
    /// `eol-server` (Ubuntu only).
    pub eol_server: Option<String>,
    /// `eol-esm` (Ubuntu only).
    pub eol_esm: Option<String>,
}

/// Read a regular file of at most `max` bytes (a distro-info table). Errors are `<what>_missing`,
/// `<what>_unreadable` or `<what>_too_large`.
fn read_limited(path: &Path, max: u64, codes: [&'static str; 3]) -> Result<Vec<u8>, &'static str> {
    let [missing, unreadable, too_large] = codes;
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(missing),
        Err(_) => return Err(unreadable),
    };
    match file.metadata() {
        Ok(m) if m.file_type().is_file() => {}
        _ => return Err(unreadable),
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable)?;
    if bytes.len() as u64 > max {
        return Err(too_large);
    }
    Ok(bytes)
}

/// The value of an os-release assignment: bare, or in one pair of `"` or
/// `'` with nothing inside that would need shell expansion or escapes.
fn unquote(v: &str) -> Option<&str> {
    let inner = match v.as_bytes() {
        [q @ (b'"' | b'\''), .., last] if last == q && v.len() >= 2 => &v[1..v.len() - 1],
        _ => v,
    };
    (!inner
        .bytes()
        .any(|c| matches!(c, b'"' | b'\'' | b'\\' | b'$' | b'`')))
    .then_some(inner)
}

/// Parse an os-release file. Only `ID` and `VERSION_CODENAME` are read
/// here, and other lines are ignored; the Debian release is then looked
/// up in the whole file ([`OsRelease::debian`]). Errors (`os_release_malformed`): not UTF-8,
/// one of the two keys repeated, or a value that is not a plain name
/// (`ID`: lowercase ASCII letters, digits, `.`, `_`, `-`;
/// `VERSION_CODENAME`: a release codename or empty).
pub fn parse_os_release(bytes: &[u8]) -> Result<OsRelease, &'static str> {
    const BAD: &str = "os_release_malformed";
    let text = std::str::from_utf8(bytes).map_err(|_| BAD)?;
    let mut out = OsRelease::default();
    let (mut seen_id, mut seen_codename) = (false, false);
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let seen = match key {
            "ID" => &mut seen_id,
            "VERSION_CODENAME" => &mut seen_codename,
            _ => continue,
        };
        if std::mem::replace(seen, true) {
            return Err(BAD);
        }
        let value = unquote(value).ok_or(BAD)?;
        if key == "ID" {
            let ok = !value.is_empty()
                && value.len() <= 64
                && value.bytes().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
                });
            if !ok {
                return Err(BAD);
            }
            out.id = Some(value.to_string());
        } else if !value.is_empty() {
            if !is_release(value) {
                return Err(BAD);
            }
            out.codename = Some(value.to_string());
        }
    }
    out.debian = pezate_apt_index::distro_of_os_release(bytes)
        .ok()
        .filter(|d| d.id == "debian" && out.id.as_deref() == Some("debian"))
        .map(|d| d.codename);
    Ok(out)
}

/// Read and parse the os-release file at `at` (see the module
/// documentation). Errors are the reader's codes
/// ([`pezate_safe_open::os_release::CODES`]) or `os_release_malformed`.
pub fn read_os_release(at: OsReleaseAt<'_>) -> Result<OsRelease, &'static str> {
    let f = pezate_safe_open::os_release::read_os_release(at.root, at.owner, MAX_OS_RELEASE_BYTES)?;
    parse_os_release(&f.bytes)
}

/// Find the row whose `series` is `series` in a distro-info table, and
/// return its end dates. `ubuntu` reads `eol-server` and `eol-esm` too;
/// otherwise (Debian) `eol-lts` is read too. `eol-elts` is never read.
///
/// The format is strict:
///
/// - printable ASCII and `\n` only (no `"`, so no quoting, and no `\r`);
///   no empty line, except that the file may end with `\n`;
/// - a header first: names of lowercase letters and `-`, none repeated,
///   starting with `version,codename,series,created,release,eol`
///   (`table_bad_header`);
/// - at most [`MAX_TABLE_ROWS`] rows (`table_too_many_rows`), each with at
///   least the first three fields and at most as many as the header; a
///   short row's missing cells are empty (`table_bad_row`);
/// - every `series` a release codename, none repeated (`table_bad_row`);
/// - every cell of `created`, `release`, `eol` and the read `eol-*`
///   columns empty or `YYYY-MM-DD` (`table_bad_date`).
///
/// Any other byte is `table_malformed`. The whole table is checked before
/// the row is looked up; no row found is `release_not_found`.
pub fn parse_table(bytes: &[u8], series: &str, ubuntu: bool) -> Result<Dates, &'static str> {
    if !bytes
        .iter()
        .all(|&c| c == b'\n' || (b' '..=b'~').contains(&c))
        || bytes.contains(&b'"')
    {
        return Err("table_malformed");
    }
    // Checked above: ASCII.
    let text = std::str::from_utf8(bytes).map_err(|_| "table_malformed")?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let mut lines = text.split('\n');
    let header: Vec<&str> = lines.next().unwrap_or("").split(',').collect();
    let name_ok =
        |n: &&str| !n.is_empty() && n.bytes().all(|c| c.is_ascii_lowercase() || c == b'-');
    let unique = header.iter().collect::<BTreeSet<_>>().len() == header.len();
    if !header.iter().all(name_ok) || !unique || !header.starts_with(HEADER_START) {
        return Err("table_bad_header");
    }
    let col = |name: &str| header.iter().position(|h| *h == name);
    let (eol_server, eol_esm, eol_lts) = if ubuntu {
        (col("eol-server"), col("eol-esm"), None)
    } else {
        (None, None, col("eol-lts"))
    };
    // created, release, eol: indexes 3, 4, 5 by HEADER_START.
    let mut date_cols = vec![3, 4, 5];
    date_cols.extend(eol_server);
    date_cols.extend(eol_esm);
    date_cols.extend(eol_lts);

    let rows: Vec<&str> = lines.collect();
    if rows.len() > MAX_TABLE_ROWS {
        return Err("table_too_many_rows");
    }
    let mut seen = BTreeSet::new();
    let mut found = None;
    for row in rows {
        if row.is_empty() {
            return Err("table_malformed");
        }
        let cells: Vec<&str> = row.split(',').collect();
        if cells.len() < 3 || cells.len() > header.len() {
            return Err("table_bad_row");
        }
        let cell = |i: usize| cells.get(i).copied().filter(|c| !c.is_empty());
        let s = cells[2];
        if !is_release(s) || !seen.insert(s) {
            return Err("table_bad_row");
        }
        if date_cols
            .iter()
            .any(|&i| cell(i).is_some_and(|d| !is_date(d)))
        {
            return Err("table_bad_date");
        }
        if s == series {
            let get = |i: Option<usize>| i.and_then(cell).map(str::to_string);
            found = Some(Dates {
                eol: get(Some(5)),
                eol_lts: get(eol_lts),
                eol_server: get(eol_server),
                eol_esm: get(eol_esm),
            });
        }
    }
    found.ok_or("release_not_found")
}

/// Read the table at `path` and find `series` in it ([`parse_table`]).
pub fn read_table(path: &Path, series: &str, ubuntu: bool) -> Result<Dates, &'static str> {
    let bytes = read_limited(
        path,
        MAX_TABLE_BYTES,
        ["table_missing", "table_unreadable", "table_too_large"],
    )?;
    parse_table(&bytes, series, ubuntu)
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date (Howard Hinnant's
/// days-from-civil). `None` when `d` is not a valid date.
pub fn days(d: &str) -> Option<i64> {
    if !is_date(d) {
        return None;
    }
    let y: i64 = d.get(0..4)?.parse().ok()?;
    let m: i64 = d.get(5..7)?.parse().ok()?;
    let dd: i64 = d.get(8..10)?.parse().ok()?;
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + dd - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// The status on `today` for support ending on `eol` (the last supported
/// day), warning `warn_days` before. `None` when either is not a date.
pub fn status_on(today: &str, eol: &str, warn_days: i64) -> Option<&'static str> {
    let left = days(eol)? - days(today)?;
    Some(if left < 0 {
        ENDED
    } else if left <= warn_days {
        ENDING_SOON
    } else {
        SUPPORTED
    })
}

/// Work out the fact for `today` (`YYYY-MM-DD`) from the os-release file
/// at `os_release` ([`read_os_release`]) and the tables in `distro_info_dir`, warning
/// `warn_days` before the end (the caller keeps it within
/// [`MIN_WARN_DAYS`]..=[`MAX_WARN_DAYS`]). Never fails: any
/// problem is status `unknown` with one of these reasons:
///
/// `bad_today`, `os_release_missing`, `os_release_link`,
/// `os_release_not_file`, `os_release_wrong_owner`, `os_release_writable`,
/// `os_release_unreadable`, `os_release_too_large`,
/// `os_release_malformed`, `os_not_supported`,
/// `no_codename`, `table_missing`, `table_unreadable`, `table_too_large`,
/// `table_malformed`, `table_bad_header`, `table_too_many_rows`,
/// `table_bad_row`, `table_bad_date`, `release_not_found`, `eol_unknown`.
pub fn check(
    os_release: OsReleaseAt<'_>,
    distro_info_dir: &Path,
    today: &str,
    warn_days: i64,
) -> OsSupport {
    check_read(
        read_os_release(os_release),
        distro_info_dir,
        today,
        warn_days,
    )
}

/// [`check`] from the os-release file as already read
/// ([`read_os_release`]): its error is the reason.
pub fn check_read(
    os: Result<OsRelease, &'static str>,
    distro_info_dir: &Path,
    today: &str,
    warn_days: i64,
) -> OsSupport {
    let mut fact = OsSupport {
        schema: OS_SUPPORT_SCHEMA.to_string(),
        checked: today.to_string(),
        os: None,
        release: None,
        eol: None,
        eol_lts: None,
        eol_server: None,
        eol_esm: None,
        status: UNKNOWN.to_string(),
        reason: None,
    };
    let reason = fill(&mut fact, os, distro_info_dir, today, warn_days).err();
    fact.reason = reason.map(str::to_string);
    fact
}

fn fill(
    fact: &mut OsSupport,
    os: Result<OsRelease, &'static str>,
    distro_info_dir: &Path,
    today: &str,
    warn_days: i64,
) -> Result<(), &'static str> {
    if !is_date(today) {
        fact.checked = "1970-01-01".to_string();
        return Err("bad_today");
    }
    let os = os?;
    let (table, ubuntu) = match os.id.as_deref() {
        Some("ubuntu") => ("ubuntu.csv", true),
        Some("debian") => ("debian.csv", false),
        // TODO: Fedora and RHEL.
        _ => return Err("os_not_supported"),
    };
    fact.os = os.id;
    let series = os.codename.ok_or("no_codename")?;
    fact.release = Some(series.clone());
    let dates = read_table(&distro_info_dir.join(table), &series, ubuntu)?;
    fact.eol = dates.eol;
    fact.eol_lts = dates.eol_lts;
    fact.eol_server = dates.eol_server;
    fact.eol_esm = dates.eol_esm;
    // A fact with a known status always has `eol`.
    if fact.eol.is_none() {
        return Err("eol_unknown");
    }
    let deciding = fact.deciding_eol().ok_or("eol_unknown")?;
    fact.status = status_on(today, deciding, warn_days)
        .ok_or("eol_unknown")?
        .to_string();
    Ok(())
}

/// The warning for the journal when support is ending or has ended:
/// `pezated-collect os_support status=<s> os=<id> release=<codename>
/// eol=<deciding date>`; `None` otherwise. Every value was checked to be a
/// plain name or a date. `journal` prefixes the warning priority `<4>`.
pub fn warning_line(fact: &OsSupport, journal: bool) -> Option<String> {
    if fact.status != ENDING_SOON && fact.status != ENDED {
        return None;
    }
    Some(format!(
        "{}pezated-collect os_support status={} os={} release={} eol={}",
        if journal { "<4>" } else { "" },
        fact.status,
        fact.os.as_deref().unwrap_or("-"),
        fact.release.as_deref().unwrap_or("-"),
        fact.deciding_eol().unwrap_or("-"),
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn days_and_status() {
        assert_eq!(days("1970-01-01"), Some(0));
        assert_eq!(days("2000-03-01"), Some(11_017));
        assert_eq!(
            days("2026-11-24").unwrap() - days("2025-11-24").unwrap(),
            365
        );
        assert_eq!(days("2026-02-30"), None);
        assert_eq!(status_on("2026-11-24", "2026-11-23", 180), Some(ENDED));
        assert_eq!(
            status_on("2026-11-24", "2026-11-24", 180),
            Some(ENDING_SOON)
        );
        // 2027-05-23 is 180 days after 2026-11-24.
        assert_eq!(
            status_on("2026-11-24", "2027-05-23", 180),
            Some(ENDING_SOON)
        );
        assert_eq!(status_on("2026-11-24", "2027-05-24", 180), Some(SUPPORTED));
        // 2027-02-22 is 90 days after 2026-11-24, the default window.
        assert_eq!(WARN_DAYS, 90);
        assert_eq!(
            status_on("2026-11-24", "2027-02-22", WARN_DAYS),
            Some(ENDING_SOON)
        );
        assert_eq!(
            status_on("2026-11-24", "2027-02-23", WARN_DAYS),
            Some(SUPPORTED)
        );
        assert_eq!(status_on("2026-11-24", "2026-11-25", 1), Some(ENDING_SOON));
        assert_eq!(status_on("2026-11-24", "2026-11-26", 1), Some(SUPPORTED));
    }

    #[test]
    fn os_release_values() {
        let p = |s: &str| parse_os_release(s.as_bytes());
        assert_eq!(
            p("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_CODENAME=noble\n# c\n\nPRETTY_NAME=\"x $y\"\n"),
            Ok(OsRelease {
                id: Some("ubuntu".into()),
                codename: Some("noble".into()),
                debian: None,
            })
        );
        let deb = |id: &str, v: &str, c: &str| {
            p(&format!(
                "ID={id}\nVERSION_ID=\"{v}\"\nVERSION_CODENAME={c}\n"
            ))
            .unwrap()
            .debian
        };
        assert_eq!(deb("debian", "12", "bookworm"), Some("bookworm"));
        assert_eq!(deb("debian", "13", "trixie"), Some("trixie"));
        // The three must be one row; ID exactly debian.
        assert_eq!(deb("debian", "13", "bookworm"), None);
        assert_eq!(deb("debian", "14", "forky"), None);
        assert_eq!(deb("raspbian", "12", "bookworm"), None);
        assert_eq!(deb("ubuntu", "24.04", "noble"), None);
        assert_eq!(
            p("ID=mint\nID_LIKE=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n")
                .unwrap()
                .debian,
            None
        );
        assert_eq!(
            p("ID='debian'\nVERSION_CODENAME=\"\"\n").unwrap().codename,
            None
        );
        assert_eq!(p("ID=ubuntu\nID=debian\n"), Err("os_release_malformed"));
        assert_eq!(p("ID=\"ubu$ntu\"\n"), Err("os_release_malformed"));
        assert_eq!(p("ID=Ubuntu\n"), Err("os_release_malformed"));
        assert_eq!(
            p("ID=ubuntu\nVERSION_CODENAME=No ble\n"),
            Err("os_release_malformed")
        );
        assert_eq!(parse_os_release(b"ID=\xff\n"), Err("os_release_malformed"));
    }
}
