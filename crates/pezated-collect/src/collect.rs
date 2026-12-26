// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! One collector run over the source files in an input directory.

use std::collections::BTreeMap;
use std::path::Path;

use pezate_plan_model::collect_status::{
    self, CollectStatus, DebianCounts, FirstFill, COLLECT_STATUS_FILE, UPSTREAM_OLD,
};
use pezate_plan_model::feed;
use pezate_plan_model::os_support::{OsSupport, OS_SUPPORT_FILE};
use serde_json::{json, Value};

use crate::freshness::{self, Fresh, Input, Stale};
use crate::{debian, event_kind, fetch_files, lang_osv, os_support, osv, status, usn, write};

/// The source name in `feed_failed` when the OS support fact cannot be
/// written.
pub const OS_SUPPORT_SOURCE: &str = "os-support";

/// The source name in `feed_failed` when the status file cannot be
/// written.
pub const COLLECT_STATUS_SOURCE: &str = "collect-status";

/// The name of the Ubuntu notice database in the input directory.
pub const USN_INPUT: &str = "ubuntu-usn.json";
/// The fetcher's record of [`USN_INPUT`], beside it.
pub const USN_RECORD: &str = "ubuntu-usn.fetch.json";

/// Each input: the feed it gives, the fetcher's source name, the file
/// the fetcher's record names (the input file, or an OSV source's
/// manifest) and that record. The feed `ubuntu-usn` has two inputs while
/// the fetcher fetches both ([`run_at`] chooses one per run). The
/// Debian tracker's record names the compressed file and its SHA-256,
/// which the collector takes of the compressed bytes ([`debian`]).
pub const INPUTS: &[(&str, &str, &str, &str)] = &[
    (feed::UBUNTU_USN, feed::UBUNTU_USN, USN_INPUT, USN_RECORD),
    (
        feed::UBUNTU_USN,
        osv::OSV_SOURCE,
        osv::OSV_MANIFEST,
        osv::OSV_RECORD,
    ),
    (
        feed::DEBIAN_TRACKER,
        feed::DEBIAN_TRACKER,
        debian::INPUT,
        debian::RECORD,
    ),
];

/// Where [`run_status`] reads and writes.
#[derive(Debug, Clone, Copy)]
pub struct StatusDirs<'a> {
    /// The status directory, where `collect-status.json` is written.
    pub status: &'a Path,
    /// The input directory, with the fetcher's records.
    pub input: &'a Path,
    /// The fetcher's state directory, with `fetch-state.json`.
    pub fetch_state: &'a Path,
}

/// What happened to one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The feed was replaced.
    Written {
        /// Source name.
        source: &'static str,
        /// The fetcher's source name of the input read ([`INPUTS`]):
        /// `ubuntu-usn` or `ubuntu-osv`.
        input: &'static str,
        /// SHA-256 of the source file, as read (for an OSV input, of its
        /// manifest).
        input_sha256: String,
        /// SHA-256 of the feed file written.
        feed_sha256: String,
        /// Records in the feed.
        records: usize,
        /// The newest advisory date in the feed, by release codename.
        newest_published: BTreeMap<String, String>,
        /// Notices skipped as `too_many_cves` and so not in the feed
        /// (logged as `notices_skipped`).
        skipped: usn::Skipped,
        /// OSV records the fetcher did not fetch for their size
        /// (`record_too_large`, logged as `notices_skipped`); empty for
        /// the USN database.
        too_large: osv::TooLarge,
    },
    /// The source file was refused, or its feed was refused when
    /// encoded (over a feed limit, or failing its checks:
    /// [`encode_refusal`]); the old feed is left as it was. The run exits
    /// with status 2.
    Refused {
        /// Source name.
        source: &'static str,
        /// The fetcher's source name of the input the code is about
        /// ([`INPUTS`]): `ubuntu-usn` or `ubuntu-osv`.
        input: &'static str,
        /// Refusal code.
        code: &'static str,
    },
    /// The source was accepted and its feed encoded, but the feed could
    /// not be written (disk, permissions); the old feed is left as it
    /// was. The run fails (exit status 1).
    Failed {
        /// Source name.
        source: &'static str,
        /// Failure code.
        code: &'static str,
    },
}

/// Open a regular file (not a symlink). `Err` is a refusal code.
fn open_source(path: &Path) -> Result<std::fs::File, &'static str> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("source_missing"),
        Err(_) => return Err("source_unreadable"),
    };
    if !meta.file_type().is_file() {
        return Err("source_not_file");
    }
    let file = std::fs::File::open(path).map_err(|_| "source_unreadable")?;
    // The name may have been replaced between the two looks.
    match file.metadata() {
        Ok(m) if m.file_type().is_file() => Ok(file),
        Ok(_) => Err("source_not_file"),
        Err(_) => Err("source_unreadable"),
    }
}

/// Whether the feed `ubuntu-usn` may be read from the Ubuntu notice
/// database (`ubuntu-usn.json`, fetched from usn.ubuntu.com), the
/// setting `usn-db` of both the fetcher and the collector. With
/// [`UsnDb::Off`] the fetcher does not fetch it and the collector never
/// opens it, even when an old copy is still in the input directory: the
/// feed is read from the OSV input only, the source the feed is moving
/// to. [`UsnDb::Off`] is the default, so a host runs on the OSV input
/// alone unless `on` is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UsnDb {
    /// The database is fetched, and read when the OSV input cannot be
    /// used ([`run_at`]). Only when set explicitly.
    On,
    /// The database is neither fetched nor read. The default.
    #[default]
    Off,
}

impl UsnDb {
    /// The name of the setting (`--usn-db`, `PEZATE_FETCH_USN_DB`,
    /// `PEZATE_COLLECT_USN_DB`).
    pub const SETTING: &'static str = "usn-db";

    /// `on` or `off`, exactly; anything else is `None` (a setup error).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "on" => Some(UsnDb::On),
            "off" => Some(UsnDb::Off),
            _ => None,
        }
    }

    /// `on` or `off`.
    pub fn as_str(self) -> &'static str {
        match self {
            UsnDb::On => "on",
            UsnDb::Off => "off",
        }
    }
}

/// The refusal code when the host's release, from os-release, is not one
/// the feed is made for ([`osv::RELEASES`], or for Debian
/// [`os_support::OsRelease::debian`]), or is not named.
pub const RELEASE_UNKNOWN: &str = "release_unknown";

/// The host's release, read from os-release once before the run. Only
/// that release is kept in a feed read from the OSV input
/// ([`osv::read`]) or from the Debian tracker ([`debian`]); the USN
/// database, when it is used, is read as before, every release kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRelease {
    /// `VERSION_CODENAME`, a codename of [`osv::RELEASES`].
    Known(&'static str),
    /// A Debian host (`ID` exactly `debian`) of a release the Debian
    /// tracker is read for ([`os_support::OsRelease::debian`]): the feed
    /// `debian-tracker` is read instead of `ubuntu-usn`.
    Debian(&'static str),
    /// A Debian host of another release (its `VERSION_CODENAME`, a
    /// checked name, or `None`): as [`HostRelease::Unknown`], for the
    /// feed `debian-tracker`.
    DebianUnknown(Option<String>),
    /// os-release was read and is well formed, but `VERSION_CODENAME` is
    /// not in [`osv::RELEASES`] (the codename, a checked name) or is not
    /// set (`None`): a refusal of the data ([`RELEASE_UNKNOWN`], exit
    /// status 2), fixed by a line in the table.
    Unknown(Option<String>),
    /// os-release could not be used: the reader's code
    /// ([`pezate_safe_open::os_release::CODES`], or
    /// `os_release_malformed`). A fault of this host (exit status 1),
    /// not of the data.
    Unreadable(&'static str),
}

impl HostRelease {
    /// The host's release from the result of
    /// [`os_support::read_os_release`]. An `ID` of exactly `debian` is a
    /// Debian host ([`HostRelease::Debian`] or
    /// [`HostRelease::DebianUnknown`]); for any other `ID` it is not
    /// looked at: the codename alone decides, as before Debian was read.
    pub fn of(os: &Result<os_support::OsRelease, &'static str>) -> HostRelease {
        match os {
            Err(code) => HostRelease::Unreadable(code),
            Ok(o) if o.id.as_deref() == Some("debian") => match o.debian {
                Some(r) => HostRelease::Debian(r),
                None => HostRelease::DebianUnknown(o.codename.clone()),
            },
            Ok(o) => match o.codename.as_deref() {
                Some(c) => match osv::RELEASES.iter().find(|(_, r)| *r == c) {
                    Some((_, r)) => HostRelease::Known(r),
                    None => HostRelease::Unknown(Some(c.to_string())),
                },
                None => HostRelease::Unknown(None),
            },
        }
    }
}

/// Where [`run_at`] reads and writes, and as whom.
#[derive(Debug, Clone, Copy)]
pub struct RunAt<'a> {
    /// The input directory, with the fetcher's files and records.
    pub input: &'a Path,
    /// The feed directory.
    pub feed: &'a Path,
    /// The fetcher's state directory, with `fetch-state.json`.
    pub fetch_state: &'a Path,
    /// The collector's own uid, which must own the fetcher's files.
    pub uid: u32,
    /// The time of the run, `YYYY-MM-DDTHH:MM:SSZ`.
    pub now: &'a str,
    /// Whether the Ubuntu notice database may be read.
    pub usn_db: UsnDb,
    /// The host's release.
    pub release: &'a HostRelease,
}

/// The OSV source's index has stopped moving ([`osv::upstream_old`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamOld {
    /// The manifest's `index_modified`.
    pub index_modified: String,
    /// Its age at the run, in hours.
    pub age_hours: u64,
    /// The fetcher's setting, in hours.
    pub limit_hours: u64,
}

/// What [`run_at`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ran {
    /// One per feed.
    pub outcomes: Vec<Outcome>,
    /// Set when the OSV source has stopped moving, whichever input was
    /// used.
    pub upstream_old: Option<UpstreamOld>,
    /// Set when the OSV input was there but not used and the feed was
    /// read from the USN database instead: why, one of
    /// [`pezate_plan_model::collect_status::OSV_FALLBACK_REASONS`].
    /// `None` when OSV was used, when there is no OSV manifest at all,
    /// and when the database could not be read either.
    pub fallback: Option<&'static str>,
    /// Set when the OSV manifest is not complete and says how far the
    /// fill has got ([`osv::Unusable::fill`]).
    pub first_fill: Option<FirstFill>,
    /// What the Debian tracker's file held for the host's release and
    /// did not give records, when its feed was written in this run.
    pub debian: Option<DebianCounts>,
}

/// The exit status of a run whose only refusals are of sources whose
/// first fill goes on (the OSV manifest not complete yet and the feed
/// never written: `osv_first_fill` in the status file): nothing is
/// wrong, the fetcher has not finished yet. It is not used by any other
/// case, so the unit can count it as a success.
pub const EXIT_FIRST_FILL: u8 = 4;

/// The exit status after the feeds of `outcomes` gave `status` (0, 1 or
/// 2, see the binary's documentation) and the status file `written` was
/// written: [`EXIT_FIRST_FILL`] in place of 2 when every refused source
/// was refused as `fetch_manifest_incomplete` and the status file marks
/// it as in its first fill. Otherwise `status` unchanged: a 1, a real
/// refusal, or a status file not written keep their status.
pub fn exit_status(status: u8, outcomes: &[Outcome], written: Option<&CollectStatus>) -> u8 {
    if status != 2 {
        return status;
    }
    let Some(written) = written else {
        return status;
    };
    let only_fill = outcomes.iter().all(|o| match o {
        Outcome::Written { .. } => true,
        Outcome::Failed { .. } => false,
        Outcome::Refused { source, code, .. } => {
            *code == freshness::FETCH_MANIFEST_INCOMPLETE
                && written
                    .source(source)
                    .is_some_and(|s| s.osv_first_fill.is_some())
        }
    });
    if only_fill {
        EXIT_FIRST_FILL
    } else {
        status
    }
}

impl Ran {
    /// What the status file says of the OSV input in this run.
    pub fn osv_note(&self) -> status::OsvNote {
        status::OsvNote {
            upstream_old: self.upstream_old.as_ref().map(|u| u.index_modified.clone()),
            fallback: self.fallback,
            first_fill: self.first_fill,
            lang_index: None,
            debian: self.debian,
        }
    }
}

/// The Ubuntu notice database as read and normalised: the feed, the
/// notices skipped, the bytes read and their SHA-256.
type UsnRead = (usn::Normalised, usn::Skipped, u64, String);

/// Read and normalise the Ubuntu notice database in `input_dir`.
fn read_usn(input_dir: &Path) -> Result<UsnRead, usn::Refused> {
    // Read notice by notice: the file is never held whole.
    let parsed = open_source(&input_dir.join(USN_INPUT))
        .map_err(|code| usn::Refused {
            refusal: usn::Refusal { code, notice: None },
            sha256: None,
        })
        .and_then(|f| usn::read(f, crate::strict::Limits::USN))?;
    let n = usn::normalise(&parsed.notices, &parsed.sha256).map_err(|refusal| usn::Refused {
        refusal,
        sha256: Some(parsed.sha256.clone()),
    })?;
    Ok((n, parsed.skipped, parsed.bytes, parsed.sha256))
}

type Audit<'a> = dyn FnMut(&'static str, Value) -> Result<(), String> + 'a;

/// Log `source_refused` for the USN input as before the OSV input.
fn usn_refused(r: &usn::Refused, audit: &mut Audit<'_>) -> Result<(), String> {
    let mut fields = json!({"source": feed::UBUNTU_USN, "code": r.refusal.code});
    if let Some(sha256) = &r.sha256 {
        fields["notice"] = json!(r.refusal.notice);
        fields["sha256"] = json!(sha256);
    }
    audit(event_kind::SOURCE_REFUSED, fields)
}

/// Log `notices_skipped` for the notices of `input` skipped as
/// `too_many_cves`, when there are any.
fn skipped_logged(
    input: &'static str,
    skipped: &usn::Skipped,
    audit: &mut Audit<'_>,
) -> Result<(), String> {
    if skipped.count == 0 {
        return Ok(());
    }
    let mut fields = skipped.audit_fields();
    fields["source"] = json!(feed::UBUNTU_USN);
    if input != feed::UBUNTU_USN {
        fields["input"] = json!(input);
    }
    audit(event_kind::NOTICES_SKIPPED, fields)
}

/// The feed limits ([`feed::MAX_FEED_BYTES`], [`feed::MAX_FEED_RECORDS`]):
/// a feed over one is refused with this code as it is.
pub const FEED_LIMIT_CODES: &[&str] = &["too_large", "too_many_feed_records"];

/// The refusal code of a feed that failed its own checks when encoded
/// for any reason but a limit ([`FEED_LIMIT_CODES`]): a fault of the
/// collector's normalising, not of the size of the data. The check's own
/// code is logged beside it as `error`.
pub const FEED_INVALID: &str = "feed_invalid";

/// The refusal code for the error code of [`feed::Feed::encode`].
pub fn encode_refusal(code: &'static str) -> &'static str {
    if FEED_LIMIT_CODES.contains(&code) {
        code
    } else {
        FEED_INVALID
    }
}

/// Write `feed` of `source`, read from `input`, and log it; the
/// outcome. `skipped` are the notices of the input left out of it, and
/// `too_large` its records not fetched for their size. A feed that
/// does not encode (over a feed limit, or failing its checks) is
/// [`Outcome::Refused`] and logged as `source_refused`; one that cannot
/// be written to disk is [`Outcome::Failed`] and logged as `feed_failed`.
/// Either way the old feed is left as it was.
#[allow(clippy::too_many_arguments)]
fn write_feed(
    feed_dir: &Path,
    source: &'static str,
    input: &'static str,
    input_sha256: String,
    the_feed: &feed::Feed,
    skipped: &usn::Skipped,
    too_large: &osv::TooLarge,
    audit: &mut Audit<'_>,
) -> Result<Outcome, String> {
    let records = the_feed.records.len();
    let name = feed::file_name(source).ok_or("no feed name")?;
    // A feed that cannot be encoded is a refusal of the data (exit
    // status 2); only a feed that cannot be written is a failure (1).
    let feed_bytes = match the_feed.encode(pezate_pkgver::Format::Deb) {
        Ok(b) => b,
        Err(e) => {
            let code = encode_refusal(e.code);
            let mut fields = json!({"source": source, "code": code, "sha256": input_sha256});
            if input != source {
                fields["input"] = json!(input);
            }
            if code == FEED_INVALID {
                fields["error"] = json!(e.code);
            }
            audit(event_kind::SOURCE_REFUSED, fields)?;
            return Ok(Outcome::Refused {
                source,
                input,
                code,
            });
        }
    };
    if let Err(code) = write::write_atomic(feed_dir, &name, &feed_bytes) {
        audit(
            event_kind::FEED_FAILED,
            json!({"source": source, "code": code}),
        )?;
        return Ok(Outcome::Failed { source, code });
    }
    let feed_sha256 = pezate_plan_model::hash_bytes(&feed_bytes);
    let mut fields = json!({"source": source, "file": name, "sha256": feed_sha256,
                            "input_sha256": input_sha256, "records": records});
    if input != source {
        fields["input"] = json!(input);
    }
    audit(event_kind::FEED_WRITTEN, fields)?;
    let mut newest_published = BTreeMap::<String, String>::new();
    for r in &the_feed.records {
        match newest_published.get_mut(&r.release) {
            Some(d) if *d >= r.published => {}
            Some(d) => d.clone_from(&r.published),
            None => {
                newest_published.insert(r.release.clone(), r.published.clone());
            }
        }
    }
    Ok(Outcome::Written {
        source,
        input,
        input_sha256,
        feed_sha256,
        records,
        newest_published,
        skipped: skipped.clone(),
        too_large: too_large.clone(),
    })
}

/// Run once over the Ubuntu notice database alone (`ubuntu-usn.json`
/// in `input_dir`), as before the OSV input: replace its feed in
/// `feed_dir` when it is accepted. `audit` appends one audit line; when
/// it fails the run stops with `Err`. A refused source is an
/// [`Outcome`], not an error, and so is a feed that cannot be written
/// (after `feed_failed` is logged). [`run_at`] is the full run, which
/// may read the OSV input instead.
pub fn run(
    input_dir: &Path,
    feed_dir: &Path,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<Vec<Outcome>, String> {
    audit(
        event_kind::COLLECT_STARTED,
        json!({"sources": [feed::UBUNTU_USN]}),
    )?;
    Ok(vec![run_usn(input_dir, feed_dir, audit)?])
}

/// The USN input: its feed written, or its refusal logged.
fn run_usn(input_dir: &Path, feed_dir: &Path, audit: &mut Audit<'_>) -> Result<Outcome, String> {
    match read_usn(input_dir) {
        Ok((n, skipped, bytes, sha256)) => {
            usn_read_logged(&n, bytes, &sha256, audit)?;
            skipped_logged(feed::UBUNTU_USN, &skipped, audit)?;
            write_feed(
                feed_dir,
                feed::UBUNTU_USN,
                feed::UBUNTU_USN,
                sha256,
                &n.feed,
                &skipped,
                &osv::TooLarge::default(),
                audit,
            )
        }
        Err(r) => {
            usn_refused(&r, audit)?;
            Ok(Outcome::Refused {
                source: feed::UBUNTU_USN,
                input: feed::UBUNTU_USN,
                code: r.refusal.code,
            })
        }
    }
}

fn usn_read_logged(
    n: &usn::Normalised,
    bytes: u64,
    sha256: &str,
    audit: &mut Audit<'_>,
) -> Result<(), String> {
    audit(
        event_kind::SOURCE_READ,
        json!({"source": feed::UBUNTU_USN, "sha256": sha256, "bytes": bytes,
               "notices": n.notices, "records": n.feed.records.len(),
               "skipped_no_cve": n.skipped_no_cve}),
    )
}

/// Run once: the feed `ubuntu-usn` from one of its two inputs
/// ([`INPUTS`]), the notices in OSV form (`ubuntu-osv`, [`osv`]) or the
/// Ubuntu notice database (`ubuntu-usn.json`, [`usn`]). The source is
/// moving to OSV. With [`UsnDb::On`] the fetcher fetches both, and the
/// OSV input is used only when it is good and fresh, and the database
/// otherwise:
///
/// 1. The OSV input is used when its manifest is complete, every file
///    matches it and parses well enough ([`osv::read`]), the fetcher
///    vouches for it ([`freshness::check`] on the manifest and its
///    record), and its index has not stopped moving
///    ([`osv::upstream_old`]).
/// 2. Otherwise why is logged (`source_stale` or `source_refused` with
///    the input `ubuntu-osv`; nothing when there is no manifest at all),
///    and the database is read as before. When it is read, and there was
///    an OSV manifest, `osv_fallback_to_usn` is logged with the reason
///    (the code of step 2, or `upstream_old`), which is also returned in
///    [`Ran::fallback`] for the status file.
/// 3. When the database is refused too (it is missing, say), an OSV
///    input that was read well is used even though it is not fresh or
///    has stopped: its feed is written, and the status shows it stale
///    as for any other input ([`run_freshness`]).
/// 4. When neither can be used, the last good feed stays. The outcome's
///    code is the OSV input's (such as `fetch_manifest_incomplete`) when
///    the database is missing and there is an OSV manifest, and the
///    database's otherwise.
///
/// `upstream_old` is logged whenever the OSV manifest that was read says
/// so, whichever input is used, and returned in [`Ran`].
///
/// With [`UsnDb::Off`] in `at`, `collect_started` also has
/// `"usn_db": "off"`, and the database is never opened: step 1 is the
/// same, the reason of step 2 is logged but nothing falls back
/// ([`Ran::fallback`] is `None`), and step 3 applies at once: an OSV
/// input that was read well is used even though it is not fresh or has
/// stopped, shown stale in the status. When it was not read well, the
/// last good feed stays and the outcome is refused with the OSV input's
/// code, or [`osv::FETCH_MANIFEST_MISSING`] (logged as `source_stale`)
/// when there is no manifest at all.
///
/// Before any input is read, the host's release ([`RunAt::release`])
/// must be known: when it is not, no input is read, no feed is written,
/// and `release_refused` is logged with the code and the codename (or
/// `null`). A codename not in [`osv::RELEASES`], or none, is
/// [`Outcome::Refused`] with [`RELEASE_UNKNOWN`] (exit status 2); an
/// os-release that cannot be used is [`Outcome::Failed`] with the
/// reader's code (exit status 1). Either way the last good feed stays and
/// the status file says why. When it is known, `collect_started` has it
/// as `release`, and only that release is kept from the OSV input.
///
/// Every refused outcome names the input its code is about.
///
/// On a Debian host ([`HostRelease::Debian`],
/// [`HostRelease::DebianUnknown`]) the feed `debian-tracker` is read
/// instead, and nothing of the above applies ([`run_debian`]).
pub fn run_at(
    at: &RunAt<'_>,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<Ran, String> {
    if let HostRelease::Debian(_) | HostRelease::DebianUnknown(_) = at.release {
        return run_debian(at, audit);
    }
    let source = feed::UBUNTU_USN;
    let mut started = json!({"sources": [source]});
    if at.usn_db == UsnDb::Off {
        started["usn_db"] = json!(UsnDb::Off.as_str());
    }
    if let HostRelease::Known(r) = at.release {
        started["release"] = json!(r);
    }
    audit(event_kind::COLLECT_STARTED, started)?;
    let now_secs = crate::time::parse_time(at.now)
        .and_then(|t| u64::try_from(t).ok())
        .ok_or("bad time")?;
    let host = match at.release {
        // A Debian host never comes here (run_debian above).
        HostRelease::Known(r) | HostRelease::Debian(r) => *r,
        HostRelease::Unknown(codename) | HostRelease::DebianUnknown(codename) => {
            audit(
                event_kind::RELEASE_REFUSED,
                json!({"source": source, "code": RELEASE_UNKNOWN, "release": codename}),
            )?;
            return Ok(Ran {
                outcomes: vec![Outcome::Refused {
                    source,
                    input: osv::OSV_SOURCE,
                    code: RELEASE_UNKNOWN,
                }],
                upstream_old: None,
                fallback: None,
                first_fill: None,
                debian: None,
            });
        }
        HostRelease::Unreadable(code) => {
            audit(
                event_kind::RELEASE_REFUSED,
                json!({"source": source, "code": code, "release": null}),
            )?;
            return Ok(Ran {
                outcomes: vec![Outcome::Failed { source, code }],
                upstream_old: None,
                fallback: None,
                first_fill: None,
                debian: None,
            });
        }
    };
    let (osv_read, osv_problem) = match osv::read(at.input, at.uid, host) {
        Ok(r) => (r, None),
        Err(u) => (None, Some(u)),
    };
    let upstream_old = osv_read.as_ref().and_then(|r| {
        let (age_hours, limit_hours) = osv::upstream_old(&r.manifest, now_secs)?;
        Some(UpstreamOld {
            index_modified: r.manifest.index_modified.clone()?,
            age_hours,
            limit_hours,
        })
    });
    if let Some(u) = &upstream_old {
        audit(
            event_kind::UPSTREAM_OLD,
            json!({"source": source, "input": osv::OSV_SOURCE,
                   "index_modified": u.index_modified, "age_hours": u.age_hours,
                   "limit_hours": u.limit_hours}),
        )?;
    }
    let fresh = osv_read.as_ref().map(|r| {
        let state = fetch_files::read_state(at.fetch_state, at.uid);
        freshness::check(
            &state,
            at.input,
            at.uid,
            &Input {
                source: osv::OSV_SOURCE,
                file: osv::OSV_MANIFEST,
                record: osv::OSV_RECORD,
                sha256: &r.sha256,
            },
            i64::try_from(now_secs).unwrap_or(i64::MAX),
        )
    });
    let first_fill = osv_problem.as_ref().and_then(|u| u.fill);
    let outcome = |o, fallback| Ran {
        outcomes: vec![o],
        upstream_old: upstream_old.clone(),
        fallback,
        first_fill,
        debian: None,
    };
    if let (Some(r), Some(Ok(_)), None) = (&osv_read, &fresh, &upstream_old) {
        return Ok(outcome(write_osv(at.feed, r, audit)?, None));
    }
    // Why the OSV input is not used; `None` when there is no manifest.
    let reason = match (&osv_problem, &fresh) {
        (Some(u), _) => Some(u.code),
        (None, Some(Err(e))) => Some(e.code),
        (None, Some(Ok(_))) => Some(UPSTREAM_OLD),
        (None, None) => None,
    };
    if let Some(u) = &osv_problem {
        let mut fields = json!({"source": source, "input": osv::OSV_SOURCE,
                                "code": u.code, "detail": u.detail});
        if let Some(id) = &u.id {
            fields["id"] = json!(id);
        }
        if u.code.starts_with("fetch_") {
            audit(event_kind::SOURCE_STALE, fields)?;
        } else {
            fields["bad"] = json!(u.bad);
            audit(event_kind::SOURCE_REFUSED, fields)?;
        }
    } else if let Some(Err(e)) = &fresh {
        audit(
            event_kind::SOURCE_STALE,
            json!({"source": source, "input": osv::OSV_SOURCE,
                   "code": e.code, "detail": e.detail}),
        )?;
    }
    if at.usn_db == UsnDb::Off {
        if let Some(r) = &osv_read {
            return Ok(outcome(write_osv(at.feed, r, audit)?, None));
        }
        let code = match &osv_problem {
            Some(u) => u.code,
            None => {
                audit(
                    event_kind::SOURCE_STALE,
                    json!({"source": source, "input": osv::OSV_SOURCE,
                           "code": osv::FETCH_MANIFEST_MISSING, "detail": null}),
                )?;
                osv::FETCH_MANIFEST_MISSING
            }
        };
        let refused = Outcome::Refused {
            source,
            input: osv::OSV_SOURCE,
            code,
        };
        return Ok(outcome(refused, None));
    }
    let usn = match read_usn(at.input) {
        Ok((n, skipped, bytes, sha256)) => {
            usn_read_logged(&n, bytes, &sha256, audit)?;
            skipped_logged(feed::UBUNTU_USN, &skipped, audit)?;
            if let Some(reason) = reason {
                audit(
                    event_kind::OSV_FALLBACK_TO_USN,
                    json!({"source": source, "input": osv::OSV_SOURCE,
                           "used": feed::UBUNTU_USN, "reason": reason}),
                )?;
            }
            return Ok(outcome(
                write_feed(
                    at.feed,
                    feed::UBUNTU_USN,
                    feed::UBUNTU_USN,
                    sha256,
                    &n.feed,
                    &skipped,
                    &osv::TooLarge::default(),
                    audit,
                )?,
                reason,
            ));
        }
        Err(r) => r,
    };
    usn_refused(&usn, audit)?;
    if let Some(r) = &osv_read {
        return Ok(outcome(write_osv(at.feed, r, audit)?, None));
    }
    let (input, code) = match &osv_problem {
        Some(u) if usn.refusal.code == "source_missing" => (osv::OSV_SOURCE, u.code),
        _ => (feed::UBUNTU_USN, usn.refusal.code),
    };
    Ok(outcome(
        Outcome::Refused {
            source,
            input,
            code,
        },
        None,
    ))
}

/// One run on a Debian host: the feed `debian-tracker` from the
/// tracker's compressed file ([`debian::read`]).
///
/// `collect_started` names the source and the release. A release not
/// read for ([`HostRelease::DebianUnknown`]) is refused as on an Ubuntu
/// host (`release_refused`, [`RELEASE_UNKNOWN`]). Otherwise the file is
/// read and checked; its date is the `Last-Modified` the fetcher kept
/// for it ([`debian::published`]). A refusal is logged as
/// `source_refused` (`source`, `code`, and `sha256` of the compressed
/// file when it was read to its end) and the last good feed stays. An
/// accepted file is logged as `source_read` with the counts of what was
/// not turned into records, which are also returned in [`Ran::debian`]
/// for the status file, and its feed is written as any other. The
/// counts include the keys skipped as not known (`skipped_keys`) and
/// the `resolved` entries whose fixed version was not readable and
/// were read as not fixed (`unreadable_fixed`, a count only); the
/// audit line alone also names at most 16 of the skipped keys
/// ([`debian::SkippedKeys`]).
///
/// When the fetcher's state marks the source `off` (root's setting
/// `debian-tracker` `off`, which the fetcher writes on every run), the
/// file is not read: `source_refused` with the code
/// [`collect_status::SOURCE_OFF`], and the last feed stays.
pub fn run_debian(
    at: &RunAt<'_>,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<Ran, String> {
    let source = feed::DEBIAN_TRACKER;
    let mut started = json!({"sources": [source]});
    if let HostRelease::Debian(r) = at.release {
        started["release"] = json!(r);
    }
    audit(event_kind::COLLECT_STARTED, started)?;
    let ran = |o, debian| Ran {
        outcomes: vec![o],
        upstream_old: None,
        fallback: None,
        first_fill: None,
        debian,
    };
    let refused = |code| Outcome::Refused {
        source,
        input: source,
        code,
    };
    let host = match at.release {
        HostRelease::Debian(r) => *r,
        HostRelease::DebianUnknown(codename) => {
            audit(
                event_kind::RELEASE_REFUSED,
                json!({"source": source, "code": RELEASE_UNKNOWN, "release": codename}),
            )?;
            return Ok(ran(refused(RELEASE_UNKNOWN), None));
        }
        _ => return Err("not a Debian host".to_string()),
    };
    let state = fetch_files::read_state(at.fetch_state, at.uid);
    // Root turned the source off: nothing is read, the last feed stays
    // (it goes stale), and the status says so (`source_off`).
    let off = matches!(&state, Ok(Some(st))
        if st.sources.get(source).is_some_and(|r| r.off));
    if off {
        audit(
            event_kind::SOURCE_REFUSED,
            json!({"source": source, "code": collect_status::SOURCE_OFF}),
        )?;
        return Ok(ran(refused(collect_status::SOURCE_OFF), None));
    }
    let published = debian::published(&state);
    // The file first: a missing or bad file says more than a missing
    // date.
    let read = debian::read(
        at.input,
        at.uid,
        host,
        published.as_deref().unwrap_or("1970-01-01"),
    )
    .and_then(|r| match &published {
        Ok(_) => Ok(r),
        Err(code) => Err(debian::Refused {
            code,
            sha256: Some(r.sha256),
        }),
    });
    let r = match read {
        Ok(r) => r,
        Err(e) => {
            let mut fields = json!({"source": source, "code": e.code});
            if let Some(sha256) = &e.sha256 {
                fields["sha256"] = json!(sha256);
            }
            audit(event_kind::SOURCE_REFUSED, fields)?;
            return Ok(ran(refused(e.code), None));
        }
    };
    let c = r.counts;
    audit(
        event_kind::SOURCE_READ,
        json!({"source": source, "sha256": r.sha256, "bytes": r.bytes,
               "json_bytes": r.json_bytes, "packages": r.packages,
               "records": r.feed.records.len(), "release": host,
               "published": published.as_deref().unwrap_or(""),
               "not_fixed": c.not_fixed, "not_affected": c.not_affected,
               "no_dsa": c.no_dsa, "postponed": c.postponed, "ignored": c.ignored,
               "undetermined": c.undetermined, "temp": c.temp,
               "skipped_keys": c.skipped_keys,
               "unreadable_fixed": c.unreadable_fixed,
               "skipped_key_names": r.skipped_key_names}),
    )?;
    let o = write_feed(
        at.feed,
        source,
        source,
        r.sha256.clone(),
        &r.feed,
        &usn::Skipped::default(),
        &osv::TooLarge::default(),
        audit,
    )?;
    let counts = matches!(o, Outcome::Written { .. }).then_some(c);
    Ok(ran(o, counts))
}

/// Write the feed from the OSV input `r` and log it.
fn write_osv(feed_dir: &Path, r: &osv::Read, audit: &mut Audit<'_>) -> Result<Outcome, String> {
    let source = feed::UBUNTU_USN;
    let n = match usn::normalise(&r.notices, &r.sha256) {
        Ok(n) => n,
        Err(refusal) => {
            audit(
                event_kind::SOURCE_REFUSED,
                json!({"source": source, "input": osv::OSV_SOURCE,
                       "code": refusal.code, "sha256": r.sha256}),
            )?;
            return Ok(Outcome::Refused {
                source,
                input: osv::OSV_SOURCE,
                code: refusal.code,
            });
        }
    };
    audit(
        event_kind::SOURCE_READ,
        json!({"source": source, "input": osv::OSV_SOURCE, "sha256": r.sha256,
               "bytes": r.bytes, "files": r.files, "notices": n.notices,
               "records": n.feed.records.len(), "skipped_no_cve": n.skipped_no_cve,
               "skipped_withdrawn": r.withdrawn, "skipped_pro": r.skipped_pro,
               "skipped_release": r.skipped_release, "skipped_bad": r.bad_count,
               "skipped_too_large": r.too_large.count, "release": r.release,
               "skipped_other_release": r.skipped_other_release,
               "host_no_binaries": r.host_no_binaries, "bad": r.bad}),
    )?;
    skipped_logged(osv::OSV_SOURCE, &r.skipped, audit)?;
    if r.too_large.count > 0 {
        let mut fields = r.too_large.audit_fields();
        fields["source"] = json!(source);
        fields["input"] = json!(osv::OSV_SOURCE);
        audit(event_kind::NOTICES_SKIPPED, fields)?;
    }
    write_feed(
        feed_dir,
        source,
        osv::OSV_SOURCE,
        r.sha256.clone(),
        &n.feed,
        &r.skipped,
        &r.too_large,
        audit,
    )
}

/// Work out the OS support fact for `today` (`YYYY-MM-DD`), warning
/// `warn_days` before the end, from the
/// os-release file and the distro-info tables ([`os_support::check`]),
/// write it as `os-support.json` in `feed_dir`, and log
/// `os_support_checked`. A missing or malformed input is status `unknown`,
/// not an error. `Err` only when the audit log or the file cannot be
/// written (after `feed_failed` is logged).
pub fn run_os_support(
    os_release: os_support::OsReleaseAt<'_>,
    distro_info_dir: &Path,
    feed_dir: &Path,
    today: &str,
    warn_days: i64,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<OsSupport, String> {
    run_os_support_read(
        os_support::read_os_release(os_release),
        distro_info_dir,
        feed_dir,
        today,
        warn_days,
        audit,
    )
}

/// [`run_os_support`] from the os-release file as already read
/// ([`os_support::read_os_release`]), so that one run reads it once and
/// the fact and the feed name the same release.
pub fn run_os_support_read(
    os: Result<os_support::OsRelease, &'static str>,
    distro_info_dir: &Path,
    feed_dir: &Path,
    today: &str,
    warn_days: i64,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<OsSupport, String> {
    let fact = os_support::check_read(os, distro_info_dir, today, warn_days);
    let written = fact
        .encode()
        .map_err(|e| e.code)
        .and_then(|b| write::write_atomic(feed_dir, OS_SUPPORT_FILE, &b).map(|()| b));
    let bytes = match written {
        Ok(b) => b,
        Err(code) => {
            audit(
                event_kind::FEED_FAILED,
                json!({"source": OS_SUPPORT_SOURCE, "code": code}),
            )?;
            return Err(format!("{OS_SUPPORT_FILE}: {code}"));
        }
    };
    audit(
        event_kind::OS_SUPPORT_CHECKED,
        json!({"status": fact.status, "os": fact.os, "release": fact.release,
               "eol": fact.eol, "eol_lts": fact.eol_lts, "eol_server": fact.eol_server, "eol_esm": fact.eol_esm,
               "reason": fact.reason, "warn_days": warn_days, "file": OS_SUPPORT_FILE,
               "sha256": pezate_plan_model::hash_bytes(&bytes)}),
    )?;
    Ok(fact)
}

/// Write the status file `collect-status.json` in `dirs.status` at the
/// end of a run ([`status`]), at `now` (`YYYY-MM-DDTHH:MM:SSZ`), from
/// this run's `outcomes`, how fresh each written source is (from the
/// fetcher's files, [`run_freshness`]), the OS support `fact` (when it
/// was written) and the previous status file. `uid` is the collector's
/// own uid, which must own the previous file and the fetcher's files.
///
/// A missing `status_dir` (the lookup fails with ENOENT) is not an
/// error: nothing is written, `collect_status_skipped` is logged with the
/// code `status_dir_missing`, and `Ok(None)` is returned, so the exit
/// status is left to the rest of the run ([`status`] says why).
///
/// A previous file that is missing is a first run. One that cannot be
/// read or is invalid is not used: `collect_status_reset` is logged with
/// its code and the run goes on as a first run. Then the new file is
/// written and `collect_status_written` is logged with its SHA-256. `Err`
/// when the audit log or the file cannot be written (after `feed_failed`
/// with the source [`COLLECT_STATUS_SOURCE`] is logged), including when
/// `status_dir` exists but is not a directory.
pub fn run_status(
    dirs: &StatusDirs<'_>,
    uid: u32,
    now: &str,
    outcomes: &[Outcome],
    fact: Option<&OsSupport>,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<Option<CollectStatus>, String> {
    run_status_osv(
        dirs,
        uid,
        now,
        outcomes,
        &status::OsvNote::default(),
        fact,
        audit,
    )
}

/// [`run_status`] with what this run found of the OSV inputs
/// ([`Ran::osv_note`]): `osv_upstream_old` and `osv_fallback` of the
/// feed `ubuntu-usn`, and `lang_osv_index` from what [`run_lang_osv`]
/// did ([`status::OsvNote::lang_index`], [`status::next`]).
pub fn run_status_osv(
    dirs: &StatusDirs<'_>,
    uid: u32,
    now: &str,
    outcomes: &[Outcome],
    osv: &status::OsvNote,
    fact: Option<&OsSupport>,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<Option<CollectStatus>, String> {
    let status_dir = dirs.status;
    if let Err(e) = std::fs::symlink_metadata(status_dir) {
        if e.kind() == std::io::ErrorKind::NotFound {
            audit(
                event_kind::COLLECT_STATUS_SKIPPED,
                json!({"dir": status_dir.display().to_string(),
                       "code": status::STATUS_DIR_MISSING}),
            )?;
            return Ok(None);
        }
    }
    let previous = match status::read_previous(status_dir, uid, now) {
        Ok(p) => p,
        Err(code) => {
            audit(
                event_kind::COLLECT_STATUS_RESET,
                json!({"file": COLLECT_STATUS_FILE, "code": code}),
            )?;
            None
        }
    };
    // Read once, for how fresh each written source is and for the
    // fetcher's failures of every source.
    let state = fetch_files::read_state(dirs.fetch_state, uid);
    let fresh = run_freshness(dirs, &state, uid, now, outcomes, audit)?;
    let fetch = state.as_ref().ok().and_then(Option::as_ref);
    let next = status::next(previous.as_ref(), now, outcomes, &fresh, fact, fetch, osv);
    let written = next.encode().map_err(|e| e.code).and_then(|b| {
        write::write_atomic_mode(status_dir, COLLECT_STATUS_FILE, &b, status::STATUS_MODE)
            .map(|()| b)
    });
    let bytes = match written {
        Ok(b) => b,
        Err(code) => {
            audit(
                event_kind::FEED_FAILED,
                json!({"source": COLLECT_STATUS_SOURCE, "code": code}),
            )?;
            return Err(format!("{COLLECT_STATUS_FILE}: {code}"));
        }
    };
    audit(
        event_kind::COLLECT_STATUS_WRITTEN,
        json!({"file": COLLECT_STATUS_FILE, "sha256": pezate_plan_model::hash_bytes(&bytes),
               "sources": next.sources.len()}),
    )?;
    Ok(Some(next))
}

/// How fresh each written source in `outcomes` is at `now`
/// ([`freshness::check`]): `state` is the fetch state as read from
/// `dirs.fetch_state`, and each record is read beside its input in
/// `dirs.input`. Each source
/// that is not fresh is logged as `source_stale` (`source`, `code`,
/// `detail`). `Err` when the audit log cannot be written.
pub fn run_freshness(
    dirs: &StatusDirs<'_>,
    state: &freshness::StateRead,
    uid: u32,
    now: &str,
    outcomes: &[Outcome],
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<Vec<Fresh>, String> {
    let now_secs = crate::time::parse_time(now).ok_or("bad time")?;
    let mut out = Vec::new();
    for o in outcomes {
        let Outcome::Written {
            source,
            input,
            input_sha256,
            ..
        } = o
        else {
            continue;
        };
        let row = INPUTS.iter().find(|(s, i, _, _)| s == source && i == input);
        let fresh = match row {
            Some((_, fetched, file, record)) => freshness::check(
                state,
                dirs.input,
                uid,
                &Input {
                    source: fetched,
                    file,
                    record,
                    sha256: input_sha256,
                },
                now_secs,
            ),
            None => Err(Stale {
                code: freshness::FETCH_RECORD_MISSING,
                detail: None,
            }),
        };
        if let Err(e) = &fresh {
            audit(
                event_kind::SOURCE_STALE,
                json!({"source": source, "code": e.code, "detail": e.detail}),
            )?;
        }
        out.push((*source, fresh));
    }
    Ok(out)
}

/// What [`run_lang_osv_index`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LangOsvIndex {
    /// The index was replaced.
    Written {
        /// Index records written.
        lines: u64,
        /// SHA-256 of the index file.
        sha256: String,
        /// The index's `generated_at` (the fetcher's last success).
        generated_at: String,
    },
    /// The index was not replaced; the old one is left as it was.
    Refused {
        /// The code logged in `lang_osv_index_refused`.
        code: &'static str,
    },
}

/// The counts of a build, for the audit log: numbers only.
fn lang_osv_counts(b: &lang_osv::Built) -> Value {
    json!({"records": b.records, "refused": b.refused_count, "withdrawn": b.withdrawn,
           "other_ecosystem": b.other_ecosystem, "other_range_type": b.other_range_type,
           "left_out": b.left_out, "lines": b.lines.len()})
}

/// Build the scanner's OSV index of the crates.io ecosystem from the
/// record directories `input_dirs` ([`lang_osv::build`]) and write it in
/// `index_dir` ([`lang_osv::write_index`]), as of `generated_at`
/// (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// `generated_at` is what the scanner ages the index by (it stops
/// checking against an index older than seven days), so it must be the
/// time the input is known fresh as of (the fetcher's last success of the
/// source), not the time of this run: otherwise an input that stopped
/// being fetched would keep looking new.
///
/// Must be called while the run holds its lock ([`crate::lock`]). The
/// run calls it through [`run_lang_osv`], on the fetcher's crates.io
/// source.
///
/// Logs `lang_osv_index_written`, or `lang_osv_index_refused` with the
/// code, when the input is refused, gives no record at all
/// (`lang_osv_no_records`: an empty index would say nothing is
/// affected), or the index fails its checks or cannot be written. Both
/// carry counts only (records refused, withdrawn, of other ecosystems,
/// ranges of other types and those left out), never an ID or a name.
/// `Err` only when the audit log cannot be written.
pub fn run_lang_osv_index(
    input_dirs: &[&Path],
    index_dir: &Path,
    uid: u32,
    generated_at: &str,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<LangOsvIndex, String> {
    let refused = |code: &'static str, counts: Value| {
        let mut f = json!({"code": code, "file": lang_osv::INDEX_FILE});
        if let (Some(m), Some(c)) = (f.as_object_mut(), counts.as_object()) {
            m.extend(c.clone());
        }
        f
    };
    let nulls = json!({"records": null, "refused": null, "withdrawn": null,
                       "other_ecosystem": null, "other_range_type": null,
                       "left_out": null, "lines": null});
    let built = match lang_osv::build(input_dirs, uid) {
        Ok(b) => b,
        Err(code) => {
            audit(event_kind::LANG_OSV_INDEX_REFUSED, refused(code, nulls))?;
            return Ok(LangOsvIndex::Refused { code });
        }
    };
    let counts = lang_osv_counts(&built);
    let written = if built.records == 0 {
        Err(lang_osv::codes::LANG_OSV_NO_RECORDS)
    } else {
        lang_osv::index_bytes(&built.lines, generated_at)
            .and_then(|b| lang_osv::write_index(index_dir, uid, &b).map(|()| b))
    };
    let bytes = match written {
        Ok(b) => b,
        Err(code) => {
            audit(event_kind::LANG_OSV_INDEX_REFUSED, refused(code, counts))?;
            return Ok(LangOsvIndex::Refused { code });
        }
    };
    let sha256 = pezate_plan_model::hash_bytes(&bytes);
    let mut fields = json!({"file": lang_osv::INDEX_FILE, "sha256": sha256,
                            "bytes": bytes.len(), "generated_at": generated_at});
    if let (Some(m), Some(c)) = (fields.as_object_mut(), counts.as_object()) {
        m.extend(c.clone());
    }
    audit(event_kind::LANG_OSV_INDEX_WRITTEN, fields)?;
    Ok(LangOsvIndex::Written {
        lines: built.lines.len() as u64,
        sha256,
        generated_at: generated_at.to_string(),
    })
}

/// Where [`run_lang_osv`] reads and writes, and as whom.
#[derive(Debug, Clone, Copy)]
pub struct LangOsvAt<'a> {
    /// The input directory, with the fetcher's manifest, record and
    /// `crates-io-osv/`.
    pub input: &'a Path,
    /// The fetcher's state directory, with `fetch-state.json`.
    pub fetch_state: &'a Path,
    /// The scanner's index directory ([`lang_osv::INDEX_DIR`]).
    pub index_dir: &'a Path,
    /// The collector's own uid, which must own the fetcher's files and
    /// the index directory.
    pub uid: u32,
    /// The time of the run, `YYYY-MM-DDTHH:MM:SSZ`; only to judge the
    /// fetcher's times, never written in the index.
    pub now: &'a str,
}

/// The detail of a refused crates.io input whose directory holds a
/// `<name>.json` that its manifest does not list: the index reads the
/// whole directory, so such a file (left by a fetcher stopped between
/// its manifest and its removal) would be read, and the next fetch
/// removes it.
pub const LANG_OSV_FILE_UNLISTED: &str = "lang_osv_file_unlisted";

/// The scanner's index from the fetcher's crates.io OSV source
/// ([`lang_osv::CRATES_IO_SOURCE`]), as the Ubuntu OSV input is read
/// ([`osv::read`], [`freshness::check`]):
///
/// 1. No directory `crates-io-osv/` or no manifest (a fresh install, or
///    a host whose packaging does not make the directory): nothing is
///    done and nothing is logged, `Ok(None)`. The old index, if any,
///    stays and ages in the scanner.
/// 2. The manifest is read strictly; it must name this source, be
///    complete, list at most [`lang_osv::MAX_READ_BYTES`], and every file
///    it lists must match it (size and SHA-256, owner and mode, no link),
///    and the directory must hold no other `*.json`
///    ([`LANG_OSV_FILE_UNLISTED`]). Then the fetcher must vouch for it:
///    its state has a last success for the source and its record names
///    this manifest ([`freshness::check`]).
/// 3. Only then [`run_lang_osv_index`] builds and writes the index with
///    `generated_at` set to that last success, never this run's time: an
///    input whose fetch keeps failing gives an index that goes stale in
///    the scanner.
///
/// When step 2 fails, `lang_osv_index_refused` is logged with
/// `input` `crates-io-osv`, the code (`fetch_manifest_unusable`,
/// `fetch_manifest_incomplete`, `fetch_file_mismatch`,
/// `lang_osv_too_large`, or a code of [`freshness`]), its `detail` and
/// null counts, and the old index stays. Neither this nor a failure to
/// write the index changes the feeds or the exit status. `Err` only when
/// the audit log cannot be written. Must be called while the run holds
/// its lock ([`crate::lock`]).
pub fn run_lang_osv(
    at: &LangOsvAt<'_>,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<Option<LangOsvIndex>, String> {
    let dir = at.input.join(lang_osv::CRATES_IO_DIR);
    if let Err(e) = std::fs::symlink_metadata(&dir) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
    }
    let mut refused = |code: &'static str,
                       detail: Option<&'static str>|
     -> Result<Option<LangOsvIndex>, String> {
        let fields = json!({"code": code, "detail": detail, "input": lang_osv::CRATES_IO_SOURCE,
                            "file": lang_osv::INDEX_FILE, "records": null, "refused": null,
                            "withdrawn": null, "other_ecosystem": null,
                            "other_range_type": null, "left_out": null, "lines": null});
        audit(event_kind::LANG_OSV_INDEX_REFUSED, fields)?;
        Ok(Some(LangOsvIndex::Refused { code }))
    };
    let (manifest, mbytes) =
        match fetch_files::read_manifest(at.input, lang_osv::CRATES_IO_MANIFEST, at.uid) {
            Ok(Some(m)) => m,
            Ok(None) => return Ok(None),
            Err(code) => return refused(freshness::FETCH_MANIFEST_UNUSABLE, Some(code)),
        };
    if manifest.source != lang_osv::CRATES_IO_SOURCE {
        return refused(
            freshness::FETCH_MANIFEST_UNUSABLE,
            Some("manifest_other_source"),
        );
    }
    if !manifest.complete {
        return refused(freshness::FETCH_MANIFEST_INCOMPLETE, None);
    }
    let total = manifest
        .files
        .values()
        .fold(0u64, |t, e| t.saturating_add(e.bytes));
    if total > lang_osv::MAX_READ_BYTES {
        return refused(lang_osv::codes::LANG_OSV_TOO_LARGE, None);
    }
    let dfd = match osv::open_dir(at.input, lang_osv::CRATES_IO_DIR, at.uid) {
        Ok(fd) => fd,
        Err(u) => return refused(u.code, u.detail),
    };
    for (id, entry) in &manifest.files {
        if let Err(u) = osv::read_file(&dfd, lang_osv::CRATES_IO_SOURCE, id, entry, at.uid) {
            return refused(u.code, u.detail);
        }
    }
    let Ok(list) = std::fs::read_dir(&dir) else {
        return refused(freshness::FETCH_FILE_MISMATCH, Some("osv_dir_unreadable"));
    };
    for e in list {
        let Ok(e) = e else {
            return refused(freshness::FETCH_FILE_MISMATCH, Some("osv_dir_unreadable"));
        };
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        if let Some(id) = name.strip_suffix(".json") {
            if !manifest.files.contains_key(id) {
                return refused(freshness::FETCH_FILE_MISMATCH, Some(LANG_OSV_FILE_UNLISTED));
            }
        }
    }
    let now = crate::time::parse_time(at.now).ok_or("bad time")?;
    let state = fetch_files::read_state(at.fetch_state, at.uid);
    let sha256 = pezate_plan_model::hash_bytes(&mbytes);
    let generated_at = match freshness::check(
        &state,
        at.input,
        at.uid,
        &Input {
            source: lang_osv::CRATES_IO_SOURCE,
            file: lang_osv::CRATES_IO_MANIFEST,
            record: lang_osv::CRATES_IO_RECORD,
            sha256: &sha256,
        },
        now,
    ) {
        Ok(t) => t,
        Err(e) => return refused(e.code, e.detail),
    };
    run_lang_osv_index(&[&dir], at.index_dir, at.uid, &generated_at, audit).map(Some)
}

/// Log `openat2_fallback` once when `used`
/// ([`pezate_safe_open::fallback_used`], after the os-release file was
/// read): `openat2` answered `ENOSYS` and the component walk opened it,
/// with the same checks. Nothing is logged otherwise.
pub fn run_openat2_fallback(
    used: bool,
    audit: &mut dyn FnMut(&'static str, Value) -> Result<(), String>,
) -> Result<(), String> {
    if used {
        audit(
            event_kind::OPENAT2_FALLBACK,
            json!({"code": pezate_safe_open::FALLBACK_CODE}),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn record(id: &str) -> feed::FeedRecord {
        feed::FeedRecord {
            id: id.to_string(),
            published: "2026-11-01".to_string(),
            cves: vec!["CVE-2026-10000".to_string()],
            release: "noble".to_string(),
            package: "pkg".to_string(),
            fixed: "1.0-1ubuntu0.1".to_string(),
        }
    }

    fn normalised(records: Vec<feed::FeedRecord>) -> usn::Normalised {
        usn::Normalised {
            feed: feed::Feed {
                schema: feed::FEED_SCHEMA.to_string(),
                source: feed::UBUNTU_USN.to_string(),
                input_sha256: format!("sha256:{}", "a".repeat(64)),
                records,
            },
            notices: 1,
            skipped_no_cve: 0,
        }
    }

    /// Write `n` from `input` into `dir`: the outcome and the events.
    fn write(dir: &Path, input: &'static str, n: &usn::Normalised) -> (Outcome, Vec<Value>) {
        let mut events = Vec::new();
        let o = write_feed(
            dir,
            feed::UBUNTU_USN,
            input,
            n.feed.input_sha256.clone(),
            &n.feed,
            &usn::Skipped::default(),
            &osv::TooLarge::default(),
            &mut |k, v| {
                events.push(json!({"event": k, "data": v}));
                Ok(())
            },
        )
        .unwrap();
        (o, events)
    }

    /// A temporary directory, removed with its contents on drop, also when
    /// the test panics.
    struct TmpDir(std::path::PathBuf);

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TmpDir {
        type Target = std::path::Path;
        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TmpDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    fn temp_dir(tag: &str) -> TmpDir {
        let d =
            std::env::temp_dir().join(format!("pezated-collect-unit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TmpDir(d)
    }

    #[test]
    fn limit_codes_stay_and_other_check_codes_are_feed_invalid() {
        assert_eq!(encode_refusal("too_large"), "too_large");
        assert_eq!(
            encode_refusal("too_many_feed_records"),
            "too_many_feed_records"
        );
        for code in ["bad_feed_id", "unsorted_feed_records", "serialize"] {
            assert_eq!(encode_refusal(code), FEED_INVALID);
        }
    }

    /// A feed failing its own checks is refused (exit status 2) with
    /// `feed_invalid`, the check's code beside it: told apart from a
    /// limit, and nothing written.
    #[test]
    fn a_feed_failing_its_checks_is_refused_as_feed_invalid() {
        let dir = temp_dir("invalid");
        let sha = format!("sha256:{}", "a".repeat(64));
        let (o, events) = write(&dir, osv::OSV_SOURCE, &normalised(vec![record("bad id")]));
        assert_eq!(
            o,
            Outcome::Refused {
                source: feed::UBUNTU_USN,
                input: osv::OSV_SOURCE,
                code: FEED_INVALID
            }
        );
        assert_eq!(
            events,
            [json!({"event": "source_refused",
                    "data": {"source": "ubuntu-usn", "input": "ubuntu-osv",
                             "code": "feed_invalid", "error": "bad_feed_id",
                             "sha256": sha}})]
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A feed over the record limit is refused with that code as it is.
    #[test]
    fn a_feed_over_the_record_limit_is_refused() {
        let dir = temp_dir("records");
        let n = normalised(vec![record("USN-9000-1"); feed::MAX_FEED_RECORDS + 1]);
        let (o, events) = write(&dir, feed::UBUNTU_USN, &n);
        assert_eq!(
            o,
            Outcome::Refused {
                source: feed::UBUNTU_USN,
                input: feed::UBUNTU_USN,
                code: "too_many_feed_records"
            }
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event"], "source_refused");
        assert_eq!(events[0]["data"]["code"], "too_many_feed_records");
        assert!(events[0]["data"].get("error").is_none());
        assert!(events[0]["data"].get("input").is_none());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A good feed that cannot be written is still a failure (exit
    /// status 1), logged as `feed_failed`.
    #[test]
    fn a_feed_that_cannot_be_written_fails() {
        let dir = temp_dir("missing").join("not-there");
        let (o, events) = write(
            &dir,
            feed::UBUNTU_USN,
            &normalised(vec![record("USN-9000-1")]),
        );
        assert_eq!(
            o,
            Outcome::Failed {
                source: feed::UBUNTU_USN,
                code: "feed_dir_not_dir"
            }
        );
        assert_eq!(
            events,
            [json!({"event": "feed_failed",
                    "data": {"source": "ubuntu-usn", "code": "feed_dir_not_dir"}})]
        );
    }
}
