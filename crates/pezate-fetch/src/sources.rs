// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The sources the fetcher downloads: one fixed table, compiled in.
//!
//! Only sources the collector parses are here. No setting, argument or
//! environment variable adds a source or changes a URL, and a [`Source`]
//! cannot be made outside this crate.
//!
//! Each source has a minimum interval between two attempts, kept in the
//! state file ([`crate::state`]), on top of the one attempt per run.
//! Being polite to the sources (their terms of use and request rates)
//! is part of the design, so the rates for sources that may be added
//! later are fixed here as well, and a new source takes its row:
//!
//! | source | minimum interval |
//! |---|---|
//! | Ubuntu notice database (`ubuntu-usn`, only with `usn-db` on) | 1 day, from the last attempt; waited out when the state file is reset or the clock went back ([`USN_DB_MIN_INTERVAL_SECS`]) |
//! | CISA KEV (not fetched yet) | 15 minutes |
//! | EPSS (not fetched yet) | 1 day |
//! | NVD without a key (not fetched yet) | 5 requests per 30 s, at least 6 s apart |
//! | Debian Security Tracker (`debian-tracker`, only on a Debian host) | 6 hours by default, the setting `debian-tracker-interval-minutes` (at least 1 hour: a smaller value is raised to it, with a notice); a host's first attempt is spread over 0 to 6 hours ([`DEBIAN_TRACKER`]) |
//! | Ubuntu OSV records on osv.dev (`ubuntu-osv`) | 1 hour; while the first fill goes on, one run every 5 minutes of at most 1,000 records, one at a time and at least 0.2 s apart ([`Osv::fill_interval`]) |
//! | crates.io OSV records on osv.dev (`crates-io-osv`) | as `ubuntu-osv`: 1 hour, by `modified_id.csv` and its `ETag`; one request at a time, at least 0.2 s apart; while the first fill goes on, one run every 5 minutes of at most 500 records ([`CRATES_IO_OSV`]) |
//! | other OSV ecosystems (not fetched yet) | only the ecosystems pezate uses; never Chainguard or Wolfi |
//!
//! Every request carries the fixed [`USER_AGENT`], with no detail of the
//! host.
//!
//! An OSV source ([`Osv`]) is fetched in more than one request: its
//! index first, then the changed records one by one ([`crate::osv`]).
//!
//! Which sources a host fetches depends on its os-release `ID`, read
//! exactly (`ID_LIKE` is never looked at; [`for_host`]): `ubuntu`, and
//! any other `ID` or an os-release that cannot be read, fetch the Ubuntu
//! sources as before Debian was read ([`enabled`]); `debian` fetches the
//! Debian Security Tracker instead, and never the Ubuntu ones.

use std::time::Duration;

use pezate_plan_model::collect_status::{
    OSV_FILL_FILES_PER_RUN, OSV_FILL_INTERVAL_SECS, OSV_FILL_PACE_MS,
};
use pezate_plan_model::feed;
use pezated_collect::collect::{UsnDb, USN_INPUT, USN_RECORD};
use pezated_collect::debian;
use pezated_collect::lang_osv::{
    CRATES_IO_DIR, CRATES_IO_MANIFEST, CRATES_IO_RECORD, CRATES_IO_SOURCE,
};

/// The `User-Agent` header: the program, its version and the project
/// page, nothing about the host.
pub const USER_AGENT: &str = concat!(
    "pezate-fetch/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/pezate/pezate)"
);

/// One hour, the default minimum interval.
pub const HOUR: u64 = 3600;

/// One source: where it is, the input file the collector reads, and the
/// limits of fetching it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The source name: the collector's feed source, or for an OSV
    /// source the fetcher's own name ([`UBUNTU_OSV_NAME`]).
    pub(crate) name: &'static str,
    /// The host of the `https://` URL (port 443).
    pub(crate) host: &'static str,
    /// The path of the URL.
    pub(crate) path: &'static str,
    /// The file in the input directory that the collector reads.
    pub(crate) file: &'static str,
    /// The record file written next to it ([`crate::record`]).
    pub(crate) record: &'static str,
    /// Most bytes of the body. Never above what the collector accepts.
    pub(crate) max_bytes: u64,
    /// The least time between two attempts, in seconds.
    pub(crate) min_interval: u64,
    /// Whether the source waits when its last attempt is not known: the
    /// state file could not be used (and was reset), or the last attempt
    /// is ahead of the clock (the clock went back). Such a run does not
    /// fetch the source and starts its interval at that run's time, so
    /// the interval holds whatever happens to the state file or the
    /// clock. A source with no row in a state file that reads (a new
    /// host) is fetched as usual.
    pub(crate) wait_when_unknown: bool,
    /// For an OSV source: `path` is its index and `file` its manifest
    /// ([`crate::manifest`]), and the records are fetched as this says.
    pub(crate) osv: Option<Osv>,
    /// The body is a gzip file, asked for with `Accept-Encoding: gzip`
    /// and kept compressed ([`crate::https::Coding::Gzip`]). Every other
    /// source asks for `identity`.
    pub(crate) gzip: bool,
    /// A 200 must carry a `Last-Modified` (an IMF-fixdate), and one older
    /// than the file held is not taken: its body is dropped, the file
    /// held stays, and `fetch_older_copy` is logged; not a failure
    /// ([`crate::fetch`]).
    pub(crate) keep_newest: bool,
    /// When not 0: a host with no row for the source in its state file
    /// waits a delay fixed per host ([`crate::jitter`]) from 0 to this
    /// many seconds before the first attempt, so that hosts installed
    /// together do not all fetch at once.
    pub(crate) first_spread: u64,
}

/// How the records of an OSV source are fetched, after its index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Osv {
    /// The path every record's URL starts with; the record's is this, the
    /// ID and `.json`.
    pub(crate) prefix: &'static str,
    /// The directory in the input directory that holds the records,
    /// `<ID>.json`. Made by tmpfiles, never by the fetcher.
    pub(crate) dir: &'static str,
    /// Most bytes of one record; a record over it is skipped as
    /// `oversized` ([`crate::osv`]).
    pub(crate) max_file_bytes: u64,
    /// The read budget: most bytes of all the records the manifest lists
    /// together. A record that would put the copy over it is not put in
    /// place and the attempt fails (`fetch_read_budget`, [`crate::osv`]).
    pub(crate) read_budget: u64,
    /// Most records requested in one run (404s included).
    pub(crate) max_files_per_run: usize,
    /// The manifest is rewritten after every this many records written.
    pub(crate) checkpoint_every: usize,
    /// The wait before each request for a record.
    pub(crate) pace: Duration,
    /// Time limit of one record's request.
    pub(crate) file_timeout: Duration,
    /// Time limit of all the record requests of one run; when it is
    /// over, the rest waits for the next run (not a failure).
    pub(crate) run_budget: Duration,
    /// The least time between two attempts while the manifest is not
    /// complete and the last attempt did not fail, in seconds. A run that
    /// starts sooner waits for it rather than skip the source
    /// ([`crate::fetch::run`]), so that the fill keeps this cadence
    /// whenever the unit restarts it.
    pub(crate) fill_interval: u64,
    /// A run fails (`fetch_index_shrunk`) and deletes nothing when it
    /// would lose more than this many IDs ...
    pub(crate) shrink_max_ids: usize,
    /// ... or more than this percentage of them ([`crate::osv`]).
    pub(crate) shrink_max_percent: usize,
}

impl Source {
    /// The source name.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The URL.
    pub fn url(&self) -> String {
        format!("https://{}{}", self.host, self.path)
    }

    /// The file in the input directory.
    pub fn file(&self) -> &'static str {
        self.file
    }

    /// The record file in the input directory.
    pub fn record(&self) -> &'static str {
        self.record
    }

    /// Most bytes of the body.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// The least time between two attempts, in seconds.
    pub fn min_interval(&self) -> u64 {
        self.min_interval
    }

    /// How the records are fetched, for an OSV source.
    pub fn osv(&self) -> Option<&Osv> {
        self.osv.as_ref()
    }

    /// Whether the body is a gzip file kept compressed.
    pub fn gzip(&self) -> bool {
        self.gzip
    }
}

/// The least time between two attempts of the Ubuntu notice database
/// ([`UBUNTU_USN`]), in seconds: one day. The source is large (about
/// 363 MB in 2026-11) and its publisher asked that it not be fetched
/// hourly. It is a constant of this table: no setting, argument or
/// environment variable changes it.
pub const USN_DB_MIN_INTERVAL_SECS: u64 = 24 * HOUR;

/// The Ubuntu notice database, uncompressed JSON (about 363 MB in
/// 2026-11), fetched only while `usn-db` is `on` ([`enabled`]): at most
/// once a day ([`USN_DB_MIN_INTERVAL_SECS`], counted from the last
/// attempt kept in the state file, and waited out when that is not
/// known), with the conditional request every source has (`If-None-Match`
/// and `If-Modified-Since` from the validators of the file last
/// written; a 304 is a success that changes nothing), and after the
/// host's delay ([`crate::jitter`]) like every run with a source due.
/// To be checked: that this uncompressed URL is served (the documented
/// one may be `database.json.bz2` only), and the source's terms of use.
pub const UBUNTU_USN: Source = Source {
    name: feed::UBUNTU_USN,
    host: "usn.ubuntu.com",
    path: "/usn-db/database.json",
    file: USN_INPUT,
    record: USN_RECORD,
    max_bytes: 128 * 1024 * 1024,
    min_interval: USN_DB_MIN_INTERVAL_SECS,
    wait_when_unknown: true,
    osv: None,
    gzip: false,
    keep_newest: false,
    first_spread: 0,
};
const _: () = assert!(UBUNTU_USN.min_interval >= 24 * HOUR && UBUNTU_USN.wait_when_unknown);

/// The name of the Ubuntu OSV source. Its feed keeps the name
/// `ubuntu-usn` (the same notices); this is the fetcher's name only.
pub const UBUNTU_OSV_NAME: &str = "ubuntu-osv";

/// The Ubuntu Security Notices in OSV form, as osv.dev publishes them in
/// its public bucket: the source the Ubuntu feed is read from by
/// default. The index `modified_id.csv` is about 4 MB in 2026; only `USN-*` records
/// are fetched, never `UBUNTU-CVE-*` or `LSN-*`.
///
/// The first fill (about 8,500 records in 2026-11) is paced as the
/// source's terms allow: one request at a time, at least 0.2 s apart, at
/// most 1,000 records a run and one run every 5 minutes, so at most
/// about 3.3 records a second on average. A real first fill usually
/// takes 2 to 3 hours (about 2.5 hours in our tests).
/// The numbers are shared with `pezate status`, which estimates the end
/// of a fill from them ([`pezate_plan_model::collect_status`]). A run's
/// 1,000 requests take at least 200 s; the run budget of 270 s leaves
/// room for up to 70 ms of answer time per record and for the index and
/// the manifest within the 5 minutes.
pub const UBUNTU_OSV: Source = Source {
    name: UBUNTU_OSV_NAME,
    host: "storage.googleapis.com",
    path: "/osv-vulnerabilities/Ubuntu/modified_id.csv",
    file: "ubuntu-osv.manifest.json",
    record: "ubuntu-osv.fetch.json",
    max_bytes: 16 * 1024 * 1024,
    min_interval: HOUR,
    wait_when_unknown: false,
    osv: Some(Osv {
        prefix: "/osv-vulnerabilities/Ubuntu/",
        dir: "ubuntu-osv",
        max_file_bytes: crate::manifest::MAX_FILE_BYTES,
        read_budget: crate::manifest::MAX_READ_BYTES,
        max_files_per_run: OSV_FILL_FILES_PER_RUN as usize,
        checkpoint_every: 50,
        pace: Duration::from_millis(OSV_FILL_PACE_MS),
        file_timeout: Duration::from_secs(60),
        run_budget: Duration::from_secs(270),
        fill_interval: OSV_FILL_INTERVAL_SECS,
        shrink_max_ids: 50,
        shrink_max_percent: 1,
    }),
    gzip: false,
    keep_newest: false,
    first_spread: 0,
};

/// The name of the crates.io OSV source: the records the collector turns
/// into the scanner's index (`pezated_collect::lang_osv`), not a feed.
pub const CRATES_IO_OSV_NAME: &str = CRATES_IO_SOURCE;

/// The OSV records of the crates.io ecosystem, as osv.dev publishes them
/// in the same public bucket as [`UBUNTU_OSV`], under its own prefix:
/// the index `crates.io/modified_id.csv`, then each changed record.
/// Only IDs of the RustSec, GitHub advisory and OpenSSF Malicious
/// Packages forms ([`pezated_collect::fetch_files::is_crates_io_id`])
/// are fetched; the others are counted and never asked for. No other ecosystem is read.
///
/// Fetched as [`UBUNTU_OSV`] is, by the same code: one request at a
/// time (the fetcher never runs two at once, and fetches its sources one
/// after the other), at least 0.2 s apart, at most once an hour after
/// the fill, the index asked again only by its `ETag` and
/// `Last-Modified` and only changed records then, and backing off after
/// a 429 or a 5xx (doubled per failure, or a longer `Retry-After`, at
/// most a day; [`crate::fetch::run`]). The same caps of the index, of
/// the read budget and of the shrink guard. Two numbers are smaller:
/// one record is at most 4 MiB, the collector's cap of one crates.io
/// record ([`pezated_collect::lang_osv::LIMITS`]), not the 8 MiB of an
/// Ubuntu notice, so that nothing is fetched that the collector would
/// refuse; and a fill run is at most 500 records within 120 s, so that
/// a run that fills both OSV sources stays near the 5 minutes of the
/// fill interval.
///
/// To be checked on the one allowed real fetch in the VM test: that the
/// bucket serves this prefix and its `modified_id.csv` (it could not be
/// checked when this was written: no network), the ID forms it lists,
/// and the number of records (the fill estimate of `pezate status` is
/// for the Ubuntu source only).
pub const CRATES_IO_OSV: Source = Source {
    name: CRATES_IO_OSV_NAME,
    host: "storage.googleapis.com",
    path: "/osv-vulnerabilities/crates.io/modified_id.csv",
    file: CRATES_IO_MANIFEST,
    record: CRATES_IO_RECORD,
    max_bytes: 16 * 1024 * 1024,
    min_interval: HOUR,
    wait_when_unknown: false,
    osv: Some(Osv {
        prefix: "/osv-vulnerabilities/crates.io/",
        dir: CRATES_IO_DIR,
        max_file_bytes: pezated_collect::lang_osv::LIMITS.max_bytes as u64,
        read_budget: pezated_collect::lang_osv::MAX_READ_BYTES,
        max_files_per_run: 500,
        checkpoint_every: 50,
        pace: Duration::from_millis(OSV_FILL_PACE_MS),
        file_timeout: Duration::from_secs(60),
        run_budget: Duration::from_secs(120),
        fill_interval: OSV_FILL_INTERVAL_SECS,
        shrink_max_ids: 50,
        shrink_max_percent: 1,
    }),
    gzip: false,
    keep_newest: false,
    first_spread: 0,
};

/// The default least time between two attempts of the Debian Security
/// Tracker ([`DEBIAN_TRACKER`]), in seconds: 6 hours.
pub const DEBIAN_TRACKER_INTERVAL_SECS: u64 = 6 * HOUR;
/// The least the setting `debian-tracker-interval-minutes` gives, in
/// seconds: 1 hour. A smaller value is raised to it ([`debian_interval`]).
pub const DEBIAN_TRACKER_MIN_INTERVAL_SECS: u64 = HOUR;
/// The largest value of that setting, in minutes (7 days); a larger one
/// is a setup error.
pub const DEBIAN_TRACKER_MAX_INTERVAL_MINUTES: u64 = 7 * 24 * 60;
/// The name of the Debian Security Tracker, as `pezate status` and
/// `pezate show` credit it.
pub const DEBIAN_TRACKER_TITLE: &str = pezate_plan_model::collect_status::DEBIAN_TRACKER_TITLE;

/// The Debian Security Tracker's whole data, one JSON file (about 15 MB
/// gzip-compressed and 96 MB of JSON in 2026-12), read by the collector
/// on a Debian host ([`pezated_collect::debian`]). The fetcher keeps the
/// gzip file as it comes and never decompresses it (the collector, which
/// has no network, does):
///
/// - only on a host whose os-release `ID` is exactly `debian`
///   ([`for_host`]), unless root turned it off ([`DebianTracker::Off`]);
/// - `Accept-Encoding: gzip` for this source only; the answer must be a
///   gzip file ([`crate::https::Coding::Gzip`]), else `fetch_not_gzip`;
/// - at most 48 MiB, the collector's cap of the compressed file
///   ([`pezated_collect::debian::GZ_LIMITS`]); a longer body is not
///   written and fails (`fetch_too_large`, with the backoff);
/// - the conditional request every source has (`If-Modified-Since` from
///   the `Last-Modified` of the file held); a 200 must carry a
///   `Last-Modified`, which the collector takes as the data's date
///   (`fetch_last_modified_missing` otherwise), and one older than the
///   file held is not taken (`fetch_older_copy`, [`Source::keep_newest`]);
/// - at most every 6 hours by default, never more than once an hour
///   ([`debian_interval`]), and the host's first attempt spread over 0 to
///   6 hours ([`Source::first_spread`]); a 429 or 5xx backs off as for
///   every source (doubled per failure, or a longer `Retry-After`, at most
///   a day);
/// - the fixed [`USER_AGENT`].
///
/// To be checked on the one allowed real fetch in the VM test: that the
/// URL serves the file with `Content-Encoding: gzip` and a
/// `Last-Modified`, and that it answers 304 to `If-Modified-Since`.
pub const DEBIAN_TRACKER: Source = Source {
    name: feed::DEBIAN_TRACKER,
    host: "security-tracker.debian.org",
    path: "/tracker/data/json",
    file: debian::INPUT,
    record: debian::RECORD,
    max_bytes: debian::GZ_LIMITS.max_input,
    min_interval: DEBIAN_TRACKER_INTERVAL_SECS,
    wait_when_unknown: false,
    osv: None,
    gzip: true,
    keep_newest: true,
    first_spread: DEBIAN_TRACKER_INTERVAL_SECS,
};
const _: () = assert!(DEBIAN_TRACKER.max_bytes == 48 * 1024 * 1024);

/// Every source, in the order they are fetched.
///
/// A host is added to this table only by changing this code, and only
/// after legal has checked the source's terms of use, licence and rate
/// limits and recorded them, and after
/// a security review. No setting, argument or environment variable can
/// add a source or change a URL here; configuration may at most enable
/// or disable a source of this table.
///
/// `ubuntu-usn` is fetched only while the setting `usn-db` is `on`, set
/// explicitly, so that the collector can fall back to it; with `off`
/// (the default) a host runs on `ubuntu-osv` alone ([`enabled`]) for
/// its Ubuntu feed. `crates-io-osv` is fetched whatever the setting.
///
/// `debian-tracker` is fetched only on a Debian host ([`for_host`]).
pub const SOURCES: &[Source] = &[UBUNTU_USN, UBUNTU_OSV, CRATES_IO_OSV, DEBIAN_TRACKER];

/// The sources of [`SOURCES`] a host that is not Debian fetches, in its
/// order: all of them but `debian-tracker` when `usn_db` is
/// [`UsnDb::On`], or also without `ubuntu-usn` when it is
/// [`UsnDb::Off`] (the default). This is the
/// only way configuration changes the table: a source can be left out,
/// never added or changed. A source left out is not requested at all;
/// its file, record and state row are left as they are (the collector
/// does not read the file while its own `usn-db` is `off`).
pub fn enabled(usn_db: UsnDb) -> Vec<Source> {
    SOURCES
        .iter()
        .filter(|s| s.name != DEBIAN_TRACKER.name)
        .filter(|s| usn_db == UsnDb::On || s.name != UBUNTU_USN.name)
        .cloned()
        .collect()
}

/// The host's system, from the `ID` of its os-release, compared exactly
/// (`ID_LIKE` is never read).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    /// `ID=ubuntu`.
    Ubuntu,
    /// `ID=debian`.
    Debian,
    /// Any other `ID`, none, or an os-release that could not be read.
    Other,
}

impl HostOs {
    /// The system of an os-release `ID`.
    pub fn of_id(id: Option<&str>) -> HostOs {
        match id {
            Some("ubuntu") => HostOs::Ubuntu,
            Some("debian") => HostOs::Debian,
            _ => HostOs::Other,
        }
    }
}

/// The setting `debian-tracker`: whether a Debian host fetches the Debian
/// Security Tracker. Only root sets it: it is read from the fetcher's
/// arguments only (the unit's `ExecStart=`, in root's unit files), never
/// from the environment or from a file the fetcher can write.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DebianTracker {
    /// Fetched (the default).
    #[default]
    On,
    /// Not fetched: the host has no new vulnerability data from it, and
    /// its state row says so (`off`), for `pezate status`.
    Off,
}

impl DebianTracker {
    /// The name of the setting.
    pub const SETTING: &'static str = "debian-tracker";

    /// `on` or `off`, exactly.
    pub fn parse(s: &str) -> Option<DebianTracker> {
        match s {
            "on" => Some(DebianTracker::On),
            "off" => Some(DebianTracker::Off),
            _ => None,
        }
    }
}

/// The least time between two attempts of the Debian Security Tracker
/// for the setting `debian-tracker-interval-minutes` (`None`: not set):
/// the default 6 hours, or the setting, raised to 1 hour when it is
/// smaller. The second value is whether it was raised (the caller gives
/// the notice).
pub fn debian_interval(minutes: Option<u64>) -> (u64, bool) {
    match minutes {
        None => (DEBIAN_TRACKER_INTERVAL_SECS, false),
        Some(m) => {
            let secs = m.saturating_mul(60);
            if secs < DEBIAN_TRACKER_MIN_INTERVAL_SECS {
                (DEBIAN_TRACKER_MIN_INTERVAL_SECS, true)
            } else {
                (secs, false)
            }
        }
    }
}

/// What a host fetches: the sources in order, and the sources left out
/// by root's setting (whose state row says `off`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// The sources to fetch.
    pub sources: Vec<Source>,
    /// Sources turned off by root's setting.
    pub off: Vec<&'static str>,
}

/// The sources of a host of `os`:
///
/// - [`HostOs::Ubuntu`] and [`HostOs::Other`]: [`enabled`] (`usn_db`), as
///   before Debian was read: `ubuntu-osv` and `crates-io-osv`, and
///   `ubuntu-usn` first when `usn_db` is on. `debian` is not looked at;
/// - [`HostOs::Debian`]: `debian-tracker` (with `interval` between two
///   attempts, [`debian_interval`]) unless `debian` is
///   [`DebianTracker::Off`], then `crates-io-osv` (the scanner's index,
///   which is not of one system). Never `ubuntu-usn` or `ubuntu-osv`,
///   whatever `usn_db` says.
pub fn for_host(os: HostOs, usn_db: UsnDb, debian: DebianTracker, interval: u64) -> Selection {
    match os {
        HostOs::Ubuntu | HostOs::Other => Selection {
            sources: enabled(usn_db),
            off: Vec::new(),
        },
        HostOs::Debian => {
            let mut sources = Vec::new();
            let mut off = Vec::new();
            match debian {
                DebianTracker::On => sources.push(Source {
                    min_interval: interval.max(DEBIAN_TRACKER_MIN_INTERVAL_SECS),
                    ..DEBIAN_TRACKER
                }),
                DebianTracker::Off => off.push(DEBIAN_TRACKER.name),
            }
            sources.push(CRATES_IO_OSV);
            Selection { sources, off }
        }
    }
}
