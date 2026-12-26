// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The manifest of an OSV source (`pezate-fetch-manifest/2`; `/1`, from
//! before `oversized`, is still read), such as
//! `ubuntu-osv.manifest.json` in the input directory: which records the
//! fetcher holds in the source's directory, with the time the index gave
//! each, its size and its SHA-256.
//!
//! ```json
//! {"schema":"pezate-fetch-manifest/2","source":"ubuntu-osv",
//!  "index_url":"https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/modified_id.csv",
//!  "index_modified":"2026-11-23T10:00:00Z","upstream_old_secs":259200,
//!  "complete":true,
//!  "files":{"USN-7000-1":{"modified":"2026-11-20T06:48:15Z","bytes":8706,
//!           "sha256":"sha256:<64 hex>"}},
//!  "gone":{"USN-6999-1":"2026-11-19T01:00:00Z"},
//!  "oversized":{"USN-7001-1":"2026-11-22T08:00:00Z"},"index_ids":8512,
//!  "index_left":0}
//! ```
//!
//! - `index_ids`: how many `USN-*` IDs the index last read lists, written
//!   on every read of the index, so that a reader can tell how far a
//!   first fill has got.
//! - `index_left`: how many of them were still to fetch when the
//!   manifest was written (counted against that index, so IDs it no
//!   longer lists are not counted as fetched).
//!
//! - `index_modified`: the newest time in the index last read (any ID),
//!   `null` before the first. With `upstream_old_secs` (the fetcher's
//!   setting, 24 to 168 hours) a reader can tell that the source itself
//!   stopped moving (`upstream_old`), even while every fetch succeeds.
//! - `complete`: `true` only when every kept ID of that index is in
//!   `files` with the index's time (or in `gone`), and the run that wrote
//!   it failed nowhere. A reader uses no record of an incomplete
//!   manifest. The fetcher writes `false` before it replaces the first
//!   record of a run, so a crash leaves `false`.
//! - `files`: by ID (only `USN-*`, [`crate::index::is_usn_id`], or the
//!   crates.io forms for that source, [`crate::index::is_record_id`]); the file
//!   is `<ID>.json` in the source's directory. A file there that is not
//!   listed is not read.
//! - `gone`: IDs the index lists but whose record answered 404, with the
//!   index's time then; not asked again until the index gives another
//!   time.
//! - `oversized`: IDs whose record was over [`MAX_FILE_BYTES`], with the
//!   index's time then; not asked again until the index gives another
//!   time, at most [`MAX_OVERSIZED`]. An old copy of the same ID may stay
//!   in `files` with an older time (see [`crate::osv`]).
//!
//! The record next to it (`pezate-fetch-record/1`, [`crate::record`])
//! names this file and its SHA-256, so a reader checks the record, then
//! this manifest, then each file. It is written in one line atomically,
//! mode 0600, and read back strictly ([`read`]).
//!
//! The format and its reader are defined once in the collector
//! ([`pezated_collect::fetch_files`]), which this crate already depends
//! on, and re-exported here: the fetcher and the collector accept and
//! refuse exactly the same manifests.

use std::path::Path;

pub use pezated_collect::fetch_files::{
    Manifest, ManifestEntry as Entry, MANIFEST_MODE, MANIFEST_SCHEMA, MANIFEST_SCHEMA_V1,
    MAX_MANIFEST_BYTES, MAX_MANIFEST_FILES as MAX_FILES, MAX_MANIFEST_FILE_BYTES as MAX_FILE_BYTES,
    MAX_MANIFEST_OVERSIZED as MAX_OVERSIZED, MAX_MANIFEST_READ_BYTES as MAX_READ_BYTES,
};

// The index keeps no more IDs than a manifest may list.
const _: () = assert!(crate::index::MAX_IDS == MAX_FILES);

/// Read the manifest `name` in `dir`, which must belong to `uid`, with
/// its bytes: [`pezated_collect::fetch_files::read_manifest`], the
/// collector's reader, so that both apply the same rules. `Ok(None)` when
/// there is none. `Err` is a stable code: `manifest_not_file` (a symbolic
/// link included), `manifest_wrong_owner`, `manifest_writable`,
/// `manifest_too_large`, `manifest_unreadable`, `manifest_invalid`, or a
/// code of [`Manifest::check`].
pub fn read(dir: &Path, name: &str, uid: u32) -> Result<Option<(Manifest, Vec<u8>)>, &'static str> {
    pezated_collect::fetch_files::read_manifest(dir, name, uid)
}

/// Write the manifest `name` in `dir` atomically, mode
/// [`MANIFEST_MODE`], and return its bytes.
pub fn write(dir: &Path, name: &str, m: &Manifest) -> Result<Vec<u8>, &'static str> {
    let bytes = m.encode()?;
    pezated_collect::write::write_atomic_mode(dir, name, &bytes, MANIFEST_MODE)?;
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;

    fn uid() -> u32 {
        fs::metadata("/proc/self").unwrap().uid()
    }

    fn sample() -> Manifest {
        let mut m = Manifest::new("ubuntu-osv", "https://example.invalid/x.csv", 72 * 3600);
        m.index_modified = Some("2026-11-23T10:00:00.5Z".to_string());
        m.files.insert(
            "USN-1-1".to_string(),
            Entry {
                modified: "2026-11-23T10:00:00Z".to_string(),
                bytes: 3,
                sha256: pezate_plan_model::hash_bytes(b"abc"),
            },
        );
        m.gone
            .insert("USN-2-1".to_string(), "2026-11-22T10:00:00Z".to_string());
        m
    }

    #[test]
    fn round_trip_and_strict_read() {
        let d = crate::tests::Dir::new("manifest");
        let m = sample();
        let bytes = write(&d.0, "m.json", &m).unwrap();
        assert_eq!(bytes.iter().filter(|c| **c == b'\n').count(), 1);
        let (back, raw) = read(&d.0, "m.json", uid()).unwrap().unwrap();
        assert_eq!((back, raw), (m, bytes));
        let p = d.0.join("m.json");
        assert_eq!(fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
        assert_eq!(read(&d.0, "none.json", uid()), Ok(None));
        assert_eq!(read(&d.0, "m.json", uid() + 1), Err("manifest_wrong_owner"));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o620)).unwrap();
        assert_eq!(read(&d.0, "m.json", uid()), Err("manifest_writable"));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&p, d.0.join("link.json")).unwrap();
        assert_eq!(read(&d.0, "link.json", uid()), Err("manifest_not_file"));
        let text = String::from_utf8(fs::read(&p).unwrap()).unwrap();
        fs::write(&p, text.replacen("{\"schema\"", "{\"x\":1,\"schema\"", 1)).unwrap();
        assert_eq!(read(&d.0, "m.json", uid()), Err("manifest_invalid"));
    }

    #[test]
    fn every_field_is_checked() {
        type Change = fn(&mut Manifest);
        let bad: Vec<(Change, &str)> = vec![
            (|m| m.schema = "x".into(), "manifest_bad_schema"),
            (|m| m.source = "Ubuntu".into(), "manifest_bad_source"),
            (|m| m.index_url = "http://x".into(), "manifest_bad_url"),
            (
                |m| m.index_modified = Some("yesterday".into()),
                "manifest_bad_time",
            ),
            (
                |m| {
                    let e = m.files["USN-1-1"].clone();
                    m.files.insert("../USN-1-1".into(), e);
                },
                "manifest_bad_id",
            ),
            (
                |m| m.files.get_mut("USN-1-1").unwrap().bytes = 0,
                "manifest_bad_entry",
            ),
            (
                |m| m.files.get_mut("USN-1-1").unwrap().bytes = MAX_FILE_BYTES + 1,
                "manifest_bad_entry",
            ),
            (
                |m| m.files.get_mut("USN-1-1").unwrap().sha256 = "abc".into(),
                "manifest_bad_entry",
            ),
            (
                |m| m.files.get_mut("USN-1-1").unwrap().modified = "x".into(),
                "manifest_bad_entry",
            ),
            (
                |m| {
                    m.gone
                        .insert("LSN-1-1".into(), "2026-11-22T10:00:00Z".into());
                },
                "manifest_bad_id",
            ),
            (
                |m| {
                    m.gone
                        .insert("USN-1-1".into(), "2026-11-22T10:00:00Z".into());
                },
                "manifest_both",
            ),
            (
                |m| {
                    m.oversized
                        .insert("USN-2-1".into(), "2026-11-22T10:00:00Z".into());
                },
                "manifest_both",
            ),
            (
                |m| {
                    m.oversized
                        .insert("USN-1-1".into(), "2026-11-23T10:00:00Z".into());
                },
                "manifest_oversized_not_newer",
            ),
            (
                // Older than the copy kept: never what the fetcher writes.
                |m| {
                    m.oversized
                        .insert("USN-1-1".into(), "2026-11-23T09:59:59.9Z".into());
                },
                "manifest_oversized_not_newer",
            ),
            (
                // The same instant spelt with a fraction.
                |m| {
                    m.oversized
                        .insert("USN-1-1".into(), "2026-11-23T10:00:00.000Z".into());
                },
                "manifest_oversized_not_newer",
            ),
            (
                |m| {
                    m.oversized
                        .insert("USN-3-1/".into(), "2026-11-22T10:00:00Z".into());
                },
                "manifest_bad_id",
            ),
            (
                |m| {
                    m.oversized.insert("USN-3-1".into(), "soon".into());
                },
                "manifest_bad_time",
            ),
            (
                |m| {
                    for i in 0..=MAX_OVERSIZED {
                        m.oversized
                            .insert(format!("USN-{}-1", 100 + i), "2026-11-22T10:00:00Z".into());
                    }
                },
                "manifest_too_many",
            ),
            (
                |m| {
                    m.schema = MANIFEST_SCHEMA_V1.into();
                    m.oversized
                        .insert("USN-3-1".into(), "2026-11-22T10:00:00Z".into());
                },
                "manifest_bad_schema",
            ),
        ];
        for (f, code) in bad {
            let mut m = sample();
            f(&mut m);
            assert_eq!(m.encode(), Err(code));
        }
        // Accepted: an old copy kept with another time than the
        // oversized one, and as many oversized as allowed.
        let mut m = sample();
        m.oversized
            .insert("USN-1-1".into(), "2026-11-24T10:00:00Z".into());
        for i in 1..MAX_OVERSIZED {
            m.oversized
                .insert(format!("USN-{}-1", 100 + i), "2026-11-22T10:00:00Z".into());
        }
        assert_eq!(m.oversized.len(), MAX_OVERSIZED);
        assert!(m.encode().is_ok());
    }

    #[test]
    fn a_manifest_of_the_first_schema_is_read() {
        let d = crate::tests::Dir::new("manifest-v1");
        let bytes = write(&d.0, "m.json", &sample()).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("{\"schema\":\"pezate-fetch-manifest/2\""));
        assert!(text.contains(",\"oversized\":{}}"));
        let p = d.0.join("m.json");
        let v1 = text
            .replace(MANIFEST_SCHEMA, MANIFEST_SCHEMA_V1)
            .replace(",\"oversized\":{}", "");
        fs::write(&p, &v1).unwrap();
        let (m, _) = read(&d.0, "m.json", uid()).unwrap().unwrap();
        assert_eq!(m.schema, MANIFEST_SCHEMA_V1);
        assert!(m.oversized.is_empty());
        assert_eq!(m.files, sample().files);
        // A `/1` manifest with an `oversized` entry is not one.
        let bad = v1.replacen(
            "}}\n",
            "},\"oversized\":{\"USN-3-1\":\"2026-11-22T10:00:00Z\"}}\n",
            1,
        );
        fs::write(&p, &bad).unwrap();
        assert_eq!(read(&d.0, "m.json", uid()), Err("manifest_bad_schema"));
    }
}
