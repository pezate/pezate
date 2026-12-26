// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The kinds of event the collector writes to its audit log.
//!
//! Each line of the collector's audit log ([`pezate_auditlog`]) has an
//! `event` field. Its value is always one of the constants below. These
//! names are stable: tests, scenario checks and log readers may match on
//! them, and they are never renamed. New kinds may be added.
//!
//! | Kind | Written when |
//! |---|---|
//! | `audit_genesis_created` | the first start made the genesis value (`genesis`); always the log's first line ([`crate::audit`]) |
//! | `collect_started` | a run starts (`sources`, the source names it will read; `usn_db` `off` when so; `release`, the host's release, when it is known) |
//! | `release_refused` | the host's release from os-release is not known, so no input is read and no feed written (`source`, `code` `release_unknown` with `release` the codename or `null`, or the os-release reader's code with `release` `null`); see [`crate::collect::run_at`] |
//! | `source_read` | a source file was read and accepted (`source`, `sha256` of the file as read, `bytes`, `notices`, `records`, `skipped_no_cve`). For the OSV input also `input` `ubuntu-osv`, `files`, `skipped_withdrawn`, `skipped_pro`, `skipped_release`, `skipped_bad`, `skipped_too_large` (records not fetched for their size, [`crate::osv::TooLarge`]), `release` (the host's, the only one kept), `skipped_other_release` (notices with nothing for it), `host_no_binaries` (its `affected` entries with no binary package) and `bad` (the refused records' IDs and codes, at most 21), and `sha256` is the manifest's ([`crate::osv`]). For the Debian tracker (`debian-tracker`, [`crate::debian`]): `sha256` and `bytes` of the compressed file, `json_bytes` decompressed, `packages`, `records`, `release`, `published` (the records' date, the file's `Last-Modified`), and the counts of the host release's issues not turned into records: `not_fixed`, `not_affected`, `no_dsa`, `postponed`, `ignored`, `undetermined`, and `temp` (issues with no CVE id); then `skipped_keys` (keys not known, skipped with their values, in the whole file) and `skipped_key_names` (at most 16 of their names, only those of `^[a-z_]{1,32}$`, sorted; never a value) |
//! | `source_refused` | a source file was refused (`source`, `code`, `notice` index when about one notice, `sha256` when the file was read); its feed is left as it was. For the OSV input also `input` `ubuntu-osv` (and `detail`, `bad` for `osv_too_many_bad`; `detail` `kept_bytes` or `kept_records` and the `id` of the record that put it over, for a feed limit `too_large` or `too_many_feed_records` met while reading, see [`crate::osv::Kept`]); another input may then be used ([`crate::collect::run_at`]). Also after `source_read` when the feed made from an accepted source does not encode: `code` a feed limit (`too_large`, `too_many_feed_records`) or `feed_invalid` with the check's code as `error`, `sha256` of the input as read, and `input` when it is not the USN database ([`crate::collect::encode_refusal`]); no other input is then tried |
//! | `notices_skipped` | after `source_read`, when notices of that input were left out of the feed and the rest used (`source`, `input` when it is not the USN database, `code` `too_many_cves`, `count` of all of them, `kernel` those for a Linux kernel package (a source package `linux` or `linux-*`, [`crate::usn::is_kernel_package`]), `max_cves` the limit, `notices` the first 16 in id order as `id` and `cves`, the number of CVEs); see [`crate::usn::Skipped`]. For the OSV input also, on every run while its manifest lists `oversized` records, a second one with `code` `record_too_large` (`count`, `kept_old` those whose older copy is used, `max_bytes` the cap of one record, `notices` the first 16 in id order as `id` and `kept_old`); see [`crate::osv::TooLarge`]. Each is also one line in the journal |
//! | `feed_written` | the feed file was replaced (`source`, `file`, `sha256` of the feed, `input_sha256`, `records`, and `input` when it is not the USN database) |
//! | `feed_failed` | the feed file could not be written to disk (`source`, `code` of [`crate::write::write_atomic`]); the old feed is left as it was |
//! | `os_support_checked` | the OS support fact was written (`status`, `os`, `release`, `eol`, `eol_lts`, `eol_server`, `eol_esm`, `reason`, `warn_days`, `file`, `sha256` of the file); see [`crate::os_support`] |
//! | `openat2_fallback` | once per run, after `os_support_checked`, when `openat2` answered `ENOSYS` and the os-release file was opened by [`pezate_safe_open`]'s component walk, with the same checks (`code` `openat2_fallback`; [`crate::collect::run_openat2_fallback`]); nothing is refused |
//! | `source_stale` | a source's feed was written but the fetcher's files do not vouch that its input is fresh (`source`, `code`, `detail` the reader's code or `null`); its `last_success` is not moved; see [`crate::freshness`]. Also, with `input` `ubuntu-osv` (and `id` for a file), when the OSV input is not used for such a reason |
//! | `upstream_old` | the OSV manifest's newest index time is older than the fetcher's setting: the source itself stopped moving (`source`, `input`, `index_modified`, `age_hours`, `limit_hours`); not a failure ([`crate::osv::upstream_old`]) |
//! | `osv_fallback_to_usn` | there was an OSV manifest but the OSV input was not used, and the feed is read from the USN database instead (`source`, `input` `ubuntu-osv`, `used` `ubuntu-usn`, `reason`: the code of the `source_stale` or `source_refused` before it, or `upstream_old`); logged after the database's `source_read`, never when there is no manifest at all ([`crate::collect::run_at`]) |
//! | `collect_status_reset` | the previous status file could not be used (`file`, `code`); the run goes on as a first run; see [`crate::status`] |
//! | `collect_status_skipped` | the status directory does not exist, so no status file was written (`dir`, `code` `status_dir_missing`); see [`crate::status`] |
//! | `collect_status_written` | the status file was written at the end of the run (`file`, `sha256` of the file, `sources`); see [`crate::status`] |
//! | `lang_osv_index_written` | the scanner's OSV index of the crates.io ecosystem was replaced ([`crate::collect::run_lang_osv_index`], from the fetcher's crates.io source, [`crate::collect::run_lang_osv`]): `file`, `sha256`, `bytes`, `generated_at`, `lines` (index records), and the counts of the input: `records` read, `refused` (records refused), `withdrawn`, `other_ecosystem`, `other_range_type` (ranges not `SEMVER`), `left_out` (ranges, versions and names outside the grammar, or ranges whose line would be over 4096 bytes). Counts only, never an ID or a name |
//! | `lang_osv_index_refused` | the index was not replaced and the old one is left as it was (`code`: an input refusal of [`crate::lang_osv::codes`], `lang_osv_no_records`, `lang_osv_index_invalid`, or a directory or write code of [`crate::lang_osv::write_index`]); the counts of `lang_osv_index_written` when the input was read, else `null`. Also, with `input` `crates-io-osv` and `detail` (the reader's code or `null`) and null counts, when the fetcher's crates.io files are there but cannot be used: `fetch_manifest_unusable`, `fetch_manifest_incomplete`, `fetch_file_mismatch` (`detail` `lang_osv_file_unlisted` for a record file its manifest does not list), `lang_osv_too_large`, or a code of [`crate::freshness`] |
//!
//! No line carries text from a source: only names fixed by this crate,
//! counts, hashes, refusal codes, and checked codenames and dates.

/// The first start created the audit log's genesis value.
pub const AUDIT_GENESIS_CREATED: &str = pezate_auditlog::start::GENESIS_CREATED;
/// A run starts.
pub const COLLECT_STARTED: &str = "collect_started";
/// The host's release is not known; nothing is read or written.
pub const RELEASE_REFUSED: &str = "release_refused";
/// A source file was read and accepted.
pub const SOURCE_READ: &str = "source_read";
/// A source file was refused.
pub const SOURCE_REFUSED: &str = "source_refused";
/// Notices of a source were skipped and the rest used.
pub const NOTICES_SKIPPED: &str = "notices_skipped";
/// A feed file was written.
pub const FEED_WRITTEN: &str = "feed_written";
/// A feed file could not be written.
pub const FEED_FAILED: &str = "feed_failed";

/// The OS support fact was worked out and written.
pub const OS_SUPPORT_CHECKED: &str = "os_support_checked";
/// Files were opened by the component walk, as `openat2` answered
/// `ENOSYS`. Equal to [`pezate_safe_open::FALLBACK_CODE`].
pub const OPENAT2_FALLBACK: &str = "openat2_fallback";
/// A written source is not vouched fresh by the fetcher's files.
pub const SOURCE_STALE: &str = "source_stale";
/// The OSV source's index stopped moving.
pub const UPSTREAM_OLD: &str = "upstream_old";
/// The OSV input was there but not used; the USN database was read.
pub const OSV_FALLBACK_TO_USN: &str = "osv_fallback_to_usn";
/// The previous status file could not be used and was not carried
/// forward.
pub const COLLECT_STATUS_RESET: &str = "collect_status_reset";
/// The status directory does not exist; no status file was written.
pub const COLLECT_STATUS_SKIPPED: &str = "collect_status_skipped";
/// The status file was written.
pub const COLLECT_STATUS_WRITTEN: &str = "collect_status_written";
/// The scanner's OSV index was written.
pub const LANG_OSV_INDEX_WRITTEN: &str = "lang_osv_index_written";
/// The scanner's OSV index was not written; the old one is left.
pub const LANG_OSV_INDEX_REFUSED: &str = "lang_osv_index_refused";

/// Every kind, in the order of the table above.
pub const ALL: &[&str] = &[
    AUDIT_GENESIS_CREATED,
    COLLECT_STARTED,
    RELEASE_REFUSED,
    SOURCE_READ,
    SOURCE_REFUSED,
    NOTICES_SKIPPED,
    FEED_WRITTEN,
    FEED_FAILED,
    OS_SUPPORT_CHECKED,
    OPENAT2_FALLBACK,
    SOURCE_STALE,
    UPSTREAM_OLD,
    OSV_FALLBACK_TO_USN,
    COLLECT_STATUS_RESET,
    COLLECT_STATUS_SKIPPED,
    COLLECT_STATUS_WRITTEN,
    LANG_OSV_INDEX_WRITTEN,
    LANG_OSV_INDEX_REFUSED,
];

/// Whether `s` is one of [`ALL`].
pub fn is_known(s: &str) -> bool {
    ALL.contains(&s)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    #[test]
    fn all_unique_and_snake_case() {
        for (i, k) in ALL.iter().enumerate() {
            assert!(!ALL[..i].contains(k), "duplicate kind {k}");
            assert!(pezate_auditlog::is_event(k), "not a valid event {k}");
            assert!(
                k.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "not snake_case: {k}"
            );
        }
    }

    #[test]
    fn fallback_kind_is_the_shared_code() {
        assert_eq!(OPENAT2_FALLBACK, pezate_safe_open::FALLBACK_CODE);
    }

    /// Every audit call in the run and at start names its kind through a
    /// constant of this module (no string literal), and every constant is
    /// used there.
    #[test]
    fn run_logs_only_listed_kinds() {
        let src = [include_str!("collect.rs"), include_str!("audit.rs")].concat();
        let calls: Vec<&str> = src
            .match_indices("audit(")
            .map(|(i, _)| {
                let rest = &src[i + "audit(".len()..];
                rest[..rest.find(',').unwrap()].trim()
            })
            .collect();
        assert!(calls.len() >= ALL.len(), "{calls:?}");
        for c in &calls {
            let name = c
                .strip_prefix("event_kind::")
                .unwrap_or_else(|| panic!("audit kind not from event_kind: {c}"));
            assert!(
                ALL.iter().any(|k| k.to_ascii_uppercase() == name),
                "unlisted constant {name}"
            );
        }
        for k in ALL {
            let constant = format!("event_kind::{}", k.to_ascii_uppercase());
            assert!(calls.contains(&constant.as_str()), "{k} is never logged");
        }
    }
}
