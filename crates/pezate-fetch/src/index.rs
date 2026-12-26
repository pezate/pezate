// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The index of an OSV source, `modified_id.csv` ([`parse`]).
//!
//! This is the one piece of fetched data the fetcher reads: it needs the
//! list to know which records changed. The grammar is small, written by
//! hand, and strict; the data is untrusted, so nothing in it is followed
//! except IDs of the source's one fixed form ([`is_usn_id`] for the
//! Ubuntu source, [`is_crates_io_id`] for the crates.io source:
//! [`is_record_id`]), and any line outside the grammar fails the whole
//! index (`fetch_index_invalid`).
//!
//! ```text
//! index = line *( LF line ) [ LF ]
//! line  = time "," id                 ; at most MAX_LINE bytes
//! time  = YYYY-MM-DD "T" HH:MM:SS [ "." 1*9DIGIT ] "Z"   ; UTC
//! id    = 1*64( ALPHA / DIGIT / "-" / "." / "_" )
//! ```
//!
//! The lines are newest first: each time is no later than the one above
//! it. Only IDs of the source's form are kept: for the Ubuntu source
//! `USN-<1 to 6 digits>-<1 to 3 digits>`, the others (such as
//! `UBUNTU-CVE-*` and `LSN-*`) counted and never fetched; for the
//! crates.io source `RUSTSEC-*`, `GHSA-*` and `MAL-*` ([`parse_ids`]). A kept ID
//! appears once.
//!
//! The form was read from the osv.dev data page and the first KiB of the
//! real file.
//! TODO: confirm on the one allowed real fetch in the VM test that
//! the times carry a fractional part of at most 9 digits and no offset,
//! that the file ends with one LF, and that it has no header line; then
//! drop this note.

use std::collections::BTreeMap;

use crate::time::parse_rfc3339_utc;

/// Most bytes of one line, without its LF.
pub const MAX_LINE: usize = 128;
/// Most lines.
pub const MAX_LINES: usize = 200_000;
/// Most kept IDs; the same as the manifest's cap of files.
pub const MAX_IDS: usize = 20_000;
/// Longest ID of any form.
pub const MAX_ID: usize = 64;

/// The failure code of an index outside the grammar.
pub const INVALID: &str = "fetch_index_invalid";

/// The kept part of an index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Index {
    /// Kept ID to its time, as written in the file.
    pub ids: BTreeMap<String, Entry>,
    /// The newest time of any line (kept or not), with its seconds since
    /// 1970; `None` for an index of no line.
    pub newest: Option<(String, u64)>,
    /// Lines of other IDs, skipped.
    pub other: usize,
}

/// The time of one kept ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// As written in the file.
    pub modified: String,
    /// Seconds since 1970 and nanoseconds, for ordering.
    pub at: (u64, u32),
}

/// Whether `s` is an ID of the crates.io source, also defined in the
/// collector.
pub use pezated_collect::fetch_files::is_crates_io_id;
/// Whether `id` is of the form the source `source` keeps.
pub use pezated_collect::fetch_files::is_record_id;
/// Whether `s` is a USN ID: `USN-`, 1 to 6 digits, `-`, 1 to 3 digits.
/// Defined once in the collector, which checks the manifest's IDs again.
pub use pezated_collect::fetch_files::is_usn_id;

fn is_id(b: &[u8]) -> bool {
    (1..=MAX_ID).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
}

/// Read the index of the Ubuntu source, keeping `USN-*` IDs
/// ([`parse_ids`] with [`is_usn_id`]).
pub fn parse(body: &[u8]) -> Result<Index, &'static str> {
    parse_ids(body, &is_usn_id)
}

/// Read an index, keeping the IDs for which `keep` is true (a fixed form
/// of [`is_record_id`]; never one that can hold `/` or `.`). `Err` is
/// [`INVALID`]: an empty body, a line too long, too many lines or kept
/// IDs, an empty line, a CR, a line without exactly one comma, a time or
/// an ID outside the grammar, a time later than the line above, or a
/// kept ID twice.
pub fn parse_ids(body: &[u8], keep: &dyn Fn(&str) -> bool) -> Result<Index, &'static str> {
    if body.is_empty() {
        return Err(INVALID);
    }
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    let mut out = Index::default();
    let mut last: Option<(u64, u32)> = None;
    for (n, line) in body.split(|c| *c == b'\n').enumerate() {
        if n >= MAX_LINES || line.is_empty() || line.len() > MAX_LINE {
            return Err(INVALID);
        }
        let mut parts = line.split(|c| *c == b',');
        let (Some(t), Some(id), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(INVALID);
        };
        let at = parse_rfc3339_utc(t).ok_or(INVALID)?;
        if !is_id(id) || last.is_some_and(|l| at > l) {
            return Err(INVALID);
        }
        // Both parts are ASCII here.
        let t = String::from_utf8(t.to_vec()).map_err(|_| INVALID)?;
        let id = String::from_utf8(id.to_vec()).map_err(|_| INVALID)?;
        if last.is_none() {
            out.newest = Some((t.clone(), at.0));
        }
        last = Some(at);
        if !keep(&id) {
            out.other += 1;
            continue;
        }
        if out.ids.len() >= MAX_IDS {
            return Err(INVALID);
        }
        let entry = Entry { modified: t, at };
        if out.ids.insert(id, entry).is_some() {
            return Err(INVALID);
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn usn_ids() {
        for good in ["USN-1-1", "USN-7000-1", "USN-123456-123", "USN-0001-01"] {
            assert!(is_usn_id(good), "{good}");
        }
        for bad in [
            "",
            "USN-",
            "USN-7000",
            "USN-7000-",
            "USN--1",
            "USN-1234567-1",
            "USN-1-1234",
            "usn-7000-1",
            "USN-7000-1 ",
            "USN-7000-1/../x",
            "USN-7000-1.json",
            "USN-7000-1-2",
            "UBUNTU-CVE-2024-1234",
            "LSN-0100-1",
            "USN-\u{ff17}000-1",
        ] {
            assert!(!is_usn_id(bad), "{bad}");
        }
    }

    #[test]
    fn a_good_index() {
        let i = parse(include_bytes!(
            "../tests/fixtures/ubuntu-osv/modified_id.csv"
        ))
        .unwrap();
        assert_eq!(
            i.ids.keys().collect::<Vec<_>>(),
            ["USN-9001-1", "USN-9001-2", "USN-9002-1", "USN-9003-1"]
        );
        assert_eq!(i.other, 2);
        assert_eq!(
            i.newest,
            Some(("2026-11-23T10:00:00.123456Z".to_string(), 1_795_428_000))
        );
        assert_eq!(i.ids["USN-9002-1"].modified, "2026-11-21T08:00:00Z");
        // Without the last LF, and equal times.
        let i = parse(b"2026-11-23T10:00:00Z,USN-2-1\n2026-11-23T10:00:00Z,USN-1-1").unwrap();
        assert_eq!(i.ids.len(), 2);
        // Only other IDs.
        let i = parse(b"2026-11-23T10:00:00Z,LSN-0001-1\n").unwrap();
        assert!(i.ids.is_empty());
        assert_eq!(i.other, 1);
    }

    #[test]
    fn a_bad_line_fails_the_whole_index() {
        let long = format!(
            "2026-11-23T10:00:00Z,USN-1-1\n2026-11-22T10:00:00Z,{}\n",
            "A".repeat(110)
        );
        for bad in [
            &b""[..],
            b"\n",
            b"\n\n",
            b"2026-11-23T10:00:00Z,USN-1-1\n\n2026-11-22T10:00:00Z,USN-2-1\n",
            b"2026-11-23T10:00:00Z,USN-1-1\r\n",
            b"2026-11-23T10:00:00Z USN-1-1\n",
            b"2026-11-23T10:00:00Z,USN-1-1,x\n",
            b"2026-11-23T10:00:00Z,\n",
            b",USN-1-1\n",
            b"2026-11-23,USN-1-1\n",
            b"2026-11-23T10:00:00+01:00,USN-1-1\n",
            b"modified,id\n2026-11-23T10:00:00Z,USN-1-1\n",
            b"2026-11-23T10:00:00Z,USN-1-1/../../x\n",
            b"2026-11-23T10:00:00Z,../USN-1-1\n",
            b"2026-11-23T10:00:00Z,USN 1 1\n",
            b"2026-11-23T10:00:00Z,USN-1-1\x00\n",
            b"2026-11-23T10:00:00Z,USN-\xc3\xa9-1\n",
            // Older first.
            b"2026-11-22T10:00:00Z,USN-1-1\n2026-11-23T10:00:00Z,USN-2-1\n",
            b"2026-11-23T10:00:00.1Z,USN-1-1\n2026-11-23T10:00:00.2Z,USN-2-1\n",
            // Twice.
            b"2026-11-23T10:00:00Z,USN-1-1\n2026-11-22T10:00:00Z,USN-1-1\n",
            long.as_bytes(),
        ] {
            assert_eq!(parse(bad), Err(INVALID), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn the_counts_are_capped() {
        let line = "2026-11-23T10:00:00Z,LSN-1-1\n";
        assert!(parse(line.repeat(MAX_LINES).as_bytes()).is_ok());
        assert_eq!(parse(line.repeat(MAX_LINES + 1).as_bytes()), Err(INVALID));
        let mut many = String::new();
        for n in 0..=MAX_IDS {
            many.push_str(&format!("2026-11-23T10:00:00Z,USN-{n}-1\n"));
        }
        assert_eq!(parse(many.as_bytes()), Err(INVALID));
        let line = format!("2026-11-23T10:00:00Z,{}", "A".repeat(MAX_LINE - 21));
        assert_eq!(line.len(), MAX_LINE);
        assert_eq!(parse(line.as_bytes()), Err(INVALID)); // the ID is over 64
        let line = format!("2026-11-23T10:00:00.123456789Z,{}", "A".repeat(64));
        assert!(line.len() <= MAX_LINE);
        assert!(parse(line.as_bytes()).is_ok());
    }
}
