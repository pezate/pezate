// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Widening a source-keyed feed ([`crate::widen`]), its counts, the kernel
//! table, and the per-source first fill. Synthetic data only: package
//! names `pezate-demo-*` (and kernel image names of the documented
//! shape), CVE ids `CVE-2099-*`, made-up versions.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pezate_pkgver::Format;
use pezate_plan_model::collect_status::{
    CollectStatus, DebianCounts, FirstFill, SourceStatus, COLLECT_STATUS_SCHEMA,
};
use pezate_plan_model::feed::{Feed, FeedRecord, DEBIAN_TRACKER, FEED_SCHEMA, UBUNTU_USN};

use super::*;
use crate::check::{package_allowed, STEP_FROM_RUNNING_KERNEL};
use crate::feeds::{self, Host, ReadFeed};
use crate::{gather_with_kernel, AdvisoryFile, FixedIsSource, Header, PlanError};

/// A dpkg status database from lines `name arch version [source]`, the
/// source being the whole `Source` value (absent when not given).
fn db(table: &str) -> pezate_pkgdb::Db {
    let text: Vec<String> = table
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut f = l.splitn(4, ' ');
            let (n, a, v) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());
            let src = f.next().map(|s| format!("Source: {s}\n")).unwrap_or_default();
            format!("Package: {n}\nStatus: install ok installed\nArchitecture: {a}\nVersion: {v}\n{src}")
        })
        .collect();
    pezate_pkgdb::parse_dpkg_status(text.join("\n").as_bytes()).unwrap()
}

/// A feed of `source` with one record per `(package, cve, fixed)`, for
/// `release`, checked as the planner reads it.
fn feed(source: &str, release: &str, recs: &[(&str, &str, &str)]) -> ReadFeed {
    let mut records: Vec<FeedRecord> = recs
        .iter()
        .map(|(package, cve, fixed)| FeedRecord {
            id: if source == DEBIAN_TRACKER {
                (*cve).to_string()
            } else {
                "USN-9999-1".to_string()
            },
            published: "2099-01-02".into(),
            cves: vec![(*cve).to_string()],
            release: release.into(),
            package: (*package).into(),
            fixed: (*fixed).into(),
        })
        .collect();
    records.sort_by(|a, b| (&a.release, &a.package, &a.id).cmp(&(&b.release, &b.package, &b.id)));
    let f = Feed {
        schema: FEED_SCHEMA.into(),
        source: source.into(),
        input_sha256: format!("sha256:{}", "b".repeat(64)),
        records,
    };
    f.check(Format::Deb).unwrap();
    ReadFeed {
        sha256: format!("sha256:{}", "c".repeat(64)),
        feed: f,
    }
}

fn tracker(recs: &[(&str, &str, &str)]) -> ReadFeed {
    feed(DEBIAN_TRACKER, "bookworm", recs)
}

fn run(
    feeds: &[ReadFeed],
    db: &pezate_pkgdb::Db,
    running: Option<&str>,
) -> Result<(AdvisoryFile, Option<WidenCounts>), PlanError> {
    feeds::advisories_for_host(
        feeds,
        "bookworm",
        Format::Deb,
        &Host {
            db,
            running_release: running,
        },
    )
}

/// The records as `cve package fixed`.
fn pairs(file: &[crate::Advisory]) -> Vec<String> {
    file.iter()
        .map(|a| format!("{} {} {}", a.cve, a.package, a.fixed))
        .collect()
}

/// One tracker record of `source` for `cve`, fixed in `fixed`, widened on
/// `d`.
fn one(
    d: &pezate_pkgdb::Db,
    source: &str,
    cve: &str,
    fixed: &str,
    running: Option<&str>,
) -> (AdvisoryFile, WidenCounts) {
    let (file, counts) = run(&[tracker(&[(source, cve, fixed)])], d, running).unwrap();
    (file, counts.unwrap())
}

#[test]
fn a_source_record_widens_to_the_binaries_of_that_source() {
    // The binary named like the source has no Source field: it is its
    // own source.
    let d = db("pezate-demo-src amd64 1.0-1
        pezate-demo-bin1 amd64 1.0-1 pezate-demo-src
        pezate-demo-bin2 all 1.0-1 pezate-demo-src (1.0-1)
        pezate-demo-unrelated amd64 0.1-1");
    let (file, c) = one(&d, "pezate-demo-src", "CVE-2099-0001", "1.0-2", None);
    assert_eq!(
        pairs(&file.advisories),
        [
            "CVE-2099-0001 pezate-demo-bin1 1.0-2",
            "CVE-2099-0001 pezate-demo-bin2 1.0-2",
            "CVE-2099-0001 pezate-demo-src 1.0-2",
        ]
    );
    assert!(file.kernel_only.is_empty());
    assert_eq!(
        (c.records, c.records_not_installed, c.unchecked()),
        (1, 0, 0)
    );
}

/// A tracker record is never matched by a binary name: a binary that has
/// the source's name but another `Source` is not widened to.
#[test]
fn a_binary_of_another_source_with_the_same_name_is_not_matched() {
    let d = db("pezate-demo-src amd64 1.0-1 pezate-demo-other
        pezate-demo-other amd64 1.0-1");
    let (file, c) = one(&d, "pezate-demo-src", "CVE-2099-0002", "9.0-1", None);
    assert!(file.advisories.is_empty(), "{:?}", file.advisories);
    assert_eq!((c.records, c.records_not_installed), (1, 1));
    // The other source's record reaches both of its binaries.
    let (file, _) = one(&d, "pezate-demo-other", "CVE-2099-0002", "9.0-1", None);
    assert_eq!(
        pairs(&file.advisories),
        [
            "CVE-2099-0002 pezate-demo-other 9.0-1",
            "CVE-2099-0002 pezate-demo-src 9.0-1"
        ]
    );
}

#[test]
fn an_unknown_source_is_never_widened_to_and_is_counted() {
    let d = db("pezate-demo-src amd64 1.0-1 Not A Source
        pezate-demo-bin1 amd64 1.0-1 pezate-demo-src (1.0-1) x
        pezate-demo-bin2 amd64 1.0-1 pezate-demo-src");
    let (file, c) = one(&d, "pezate-demo-src", "CVE-2099-0003", "1.0-2", None);
    // Not even the binary named like the source: its Source is unknown.
    assert_eq!(
        pairs(&file.advisories),
        ["CVE-2099-0003 pezate-demo-bin2 1.0-2"]
    );
    assert_eq!((c.unknown_source, c.unchecked()), (2, 2));
}

/// A binNMU goes to gather as any record; a binary with a version of its
/// own is compared by the source version its status entry names: below
/// the fix it is a source-versioned record, at or above it nothing.
#[test]
fn a_binnmu_matches_and_own_versions_compare_by_source() {
    let d = db("pezate-demo-nmu amd64 1.0-1+b2 pezate-demo-src (1.0-1)
        pezate-demo-old amd64 0.9-1 pezate-demo-src (1.0-1)
        pezate-demo-badb amd64 1.0-1+bx pezate-demo-src (1.0-1)
        pezate-demo-epoch amd64 1:1.0-1 pezate-demo-src (1.0-1)
        pezate-demo-atfix amd64 2:0.1-1 pezate-demo-src (1.0-1+deb12u1)
        pezate-demo-above amd64 0.1-1 pezate-demo-src (1.0-2)");
    let (file, c) = one(
        &d,
        "pezate-demo-src",
        "CVE-2099-0004",
        "1.0-1+deb12u1",
        None,
    );
    assert_eq!(
        pairs(&file.advisories),
        ["CVE-2099-0004 pezate-demo-nmu 1.0-1+deb12u1"]
    );
    assert_eq!(
        pairs(&file.source_versioned),
        [
            "CVE-2099-0004 pezate-demo-badb 1.0-1+deb12u1",
            "CVE-2099-0004 pezate-demo-epoch 1.0-1+deb12u1",
            "CVE-2099-0004 pezate-demo-old 1.0-1+deb12u1",
        ]
    );
    assert_eq!((c.version_mismatch, c.unchecked()), (0, 0));
    assert_eq!(
        file.source_epoch.iter().collect::<Vec<_>>(),
        ["pezate-demo-epoch"]
    );
    let f = gather(&d, &file, None);
    let got: Vec<_> = f
        .advisories
        .iter()
        .map(|a| (a.package.as_str(), a.installed.as_str(), a.fixed_is_source))
        .collect();
    let (epoch, own) = (Some(FixedIsSource::Epoch), Some(FixedIsSource::Own));
    assert_eq!(
        got,
        [
            ("pezate-demo-badb", "1.0-1+bx", own),
            ("pezate-demo-epoch", "1:1.0-1", epoch),
            ("pezate-demo-nmu", "1.0-1+b2", None),
            ("pezate-demo-old", "0.9-1", own),
        ]
    );
    assert!(f.fixed_epoch_missing.is_empty());
    // The binNMU of the fixed source version is fixed: gather leaves it
    // out.
    let d = db("pezate-demo-nmu amd64 1.0-1+deb12u1+b1 pezate-demo-src (1.0-1+deb12u1)");
    let (file, _) = one(
        &d,
        "pezate-demo-src",
        "CVE-2099-0004",
        "1.0-1+deb12u1",
        None,
    );
    assert_eq!(file.advisories.len(), 1);
    assert!(gather(&d, &file, None).advisories.is_empty());
}

/// A binary installed for two architectures is one `(cve, binary)`
/// record; architectures that name different sources are not matched.
#[test]
fn multi_arch_binaries_give_one_record_per_name() {
    let d = db("pezate-demo-lib amd64 1.0-1 pezate-demo-src
        pezate-demo-lib i386 1.0-1 pezate-demo-src
        pezate-demo-mixed amd64 1.0-1 pezate-demo-src
        pezate-demo-mixed i386 1.0-1 pezate-demo-other
        pezate-demo-half amd64 1.0-1 pezate-demo-src
        pezate-demo-half i386 0.9-1 pezate-demo-src (1.0-1)");
    let recs = [
        ("pezate-demo-src", "CVE-2099-0005", "1.0-2"),
        ("pezate-demo-src", "CVE-2099-0006", "1.0-3"),
    ];
    let (file, c) = run(&[tracker(&recs)], &d, None).unwrap();
    assert_eq!(
        pairs(&file.advisories),
        [
            "CVE-2099-0005 pezate-demo-lib 1.0-2",
            "CVE-2099-0006 pezate-demo-lib 1.0-3"
        ]
    );
    let c = c.unwrap();
    assert_eq!((c.arch_mismatch, c.version_mismatch), (1, 1));
    // The same CVE from two feeds keeps one record with the highest fix.
    let usn = feed(
        UBUNTU_USN,
        "bookworm",
        &[("pezate-demo-lib", "CVE-2099-0005", "1.0-4")],
    );
    let (file, _) = run(&[tracker(&recs[..1]), usn], &d, None).unwrap();
    assert_eq!(
        pairs(&file.advisories),
        ["CVE-2099-0005 pezate-demo-lib 1.0-4"]
    );
}

fn header() -> Header {
    Header::new(
        "pp-20991122-0001",
        "0123456789abcdef0123456789abcdef",
        "2099-11-22T03:00:00Z",
        "2099-11-23T03:00:00Z",
    )
}

fn try_gather(
    d: &pezate_pkgdb::Db,
    file: &AdvisoryFile,
    osrelease: Option<&[u8]>,
) -> Result<crate::Facts, PlanError> {
    let allow =
        b"[allow]\npackages = []\npackages_all_security = true\nunits = []\nfile_paths = []\n";
    let allow = pezate_config::parse(allow).unwrap().allow;
    gather_with_kernel(d, file, &allow, header(), osrelease)
}

fn gather(d: &pezate_pkgdb::Db, file: &AdvisoryFile, osrelease: Option<&[u8]>) -> crate::Facts {
    try_gather(d, file, osrelease).unwrap()
}

/// `n` binaries of `source`, all at 1.0-1, as table lines.
fn binaries(source: &str, n: usize) -> String {
    (0..n)
        .map(|i| format!("{source}-b{i:03} amd64 1.0-1 {source}\n"))
        .collect()
}

/// One source over the per-source limit is not widened and is counted;
/// it cannot make the facts refuse, so the other sources are still
/// planned. Widened records then meet gather's own cap as any record.
#[test]
fn one_large_source_cannot_refuse_the_plan() {
    let max = MAX_WIDEN_BINARIES;
    let d = db(&format!(
        "{}{}pezate-demo-small amd64 1.0-1",
        binaries("pezate-demo-huge", max + 1),
        binaries("pezate-demo-full", max)
    ));
    let recs = [
        ("pezate-demo-huge", "CVE-2099-0007", "1.0-2"),
        ("pezate-demo-huge", "CVE-2099-0008", "1.0-2"),
        ("pezate-demo-full", "CVE-2099-0007", "1.0-2"),
        ("pezate-demo-small", "CVE-2099-0009", "1.0-2"),
    ];
    let (file, c) = run(&[tracker(&recs)], &d, None).unwrap();
    let c = c.unwrap();
    assert_eq!((c.over_cap_sources, c.over_cap_binaries), (1, max + 1));
    assert_eq!(c.unchecked(), max + 1);
    // The full source's binaries and the small one.
    let f = gather(&d, &file, None);
    assert_eq!(f.advisories.len(), max + 1);
    assert!(f
        .advisories
        .iter()
        .any(|a| a.package == "pezate-demo-small"));
    assert!(!f
        .advisories
        .iter()
        .any(|a| a.package.starts_with("pezate-demo-huge")));
    // Five full sources: 320 affected binaries, over gather's cap, which
    // applies after widening as to any record.
    let names: Vec<String> = (0..5).map(|i| format!("pezate-demo-full{i}")).collect();
    let d = db(&names.iter().map(|n| binaries(n, max)).collect::<String>());
    let recs: Vec<_> = names
        .iter()
        .map(|n| (n.as_str(), "CVE-2099-0010", "1.0-2"))
        .collect();
    let (file, _) = run(&[tracker(&recs)], &d, None).unwrap();
    assert_eq!(
        try_gather(&d, &file, None).unwrap_err().code,
        "too_many_affected"
    );
}

/// The checks of an advisory file apply to widened records, the running
/// kernel's included.
#[test]
fn the_advisory_checks_apply_after_widening() {
    let a = |cve: &str, package: &str| crate::Advisory {
        cve: cve.into(),
        package: package.into(),
        fixed: "1.0-1".into(),
        kev: false,
        description: None,
    };
    let code = |f: &AdvisoryFile| f.check_records(Format::Deb).unwrap_err().code;
    let mut file = AdvisoryFile {
        schema: crate::ADVISORY_SCHEMA.into(),
        advisories: vec![a("CVE-2099-0011", "pezate-demo-a")],
        kernel_only: vec![a("CVE-2099-0011", "pezate-demo-a")],
        kernel_meta: Vec::new(),
        source_versioned: Vec::new(),
        source_epoch: Default::default(),
    };
    assert_eq!(code(&file), "duplicate_advisory");
    file.kernel_only = vec![a("CVE-99-1", "pezate-demo-b")];
    assert_eq!(code(&file), "bad_advisory");
    file.kernel_only.clear();
    // The meta package's records are checked the same way.
    file.kernel_meta = vec![a("CVE-2099-0011", "pezate-demo-a")];
    assert_eq!(code(&file), "duplicate_advisory");
    file.kernel_meta = vec![a("CVE-2099-0011", "Not A Name")];
    assert_eq!(code(&file), "bad_advisory");
    file.kernel_meta.clear();
    file.advisories.push(a("CVE-2099-0011", "pezate-demo-a"));
    assert_eq!(code(&file), "duplicate_advisory");
}

/// A Debian host's kernel packages: the running image, a Debian 13 image
/// (left from an upgrade, say), unsigned and debug images, headers, the
/// meta package, and with `newer` a newer image at the fix.
fn kernel_db(newer: bool) -> pezate_pkgdb::Db {
    let mut t = "linux-image-6.1.0-28-amd64 amd64 6.1.119-1 linux-signed-amd64 (6.1.119+1)
        linux-image-6.12.38+deb13-amd64 amd64 6.12.38-1 linux-signed-amd64 (6.12.38+1)
        linux-image-6.1.0-28-amd64-unsigned amd64 6.1.119-1 linux
        linux-image-unsigned-6.1.0-28-amd64 amd64 6.1.119-1 linux
        linux-image-6.1.0-28-amd64-dbg amd64 6.1.119-1 linux
        linux-headers-6.1.0-28-amd64 amd64 6.1.119-1 linux
        linux-image-amd64 amd64 6.1.119-1 linux-signed-amd64 (6.1.119+1)
        "
    .to_string();
    if newer {
        t.push_str("linux-image-6.1.0-29-amd64 amd64 6.1.123-1 linux-signed-amd64 (6.1.123+1)");
    }
    db(&t)
}

/// `linux` goes only to the matched kernel images (Debian 12 and 13
/// shapes), compared by their own version; the running image's record
/// feeds the summary only; the unsigned and debug images are counted;
/// headers and the meta package are not matched.
#[test]
fn the_kernel_source_goes_to_kernel_images_only() {
    let d = kernel_db(true);
    let running = Some("6.1.0-28-amd64");
    let (file, c) = one(&d, "linux", "CVE-2099-0012", "6.1.123-1", running);
    assert_eq!(
        pairs(&file.advisories),
        [
            "CVE-2099-0012 linux-image-6.1.0-29-amd64 6.1.123-1",
            "CVE-2099-0012 linux-image-6.12.38+deb13-amd64 6.1.123-1",
        ]
    );
    assert_eq!(
        pairs(&file.kernel_only),
        ["CVE-2099-0012 linux-image-6.1.0-28-amd64 6.1.123-1"]
    );
    assert_eq!((c.kernel_unmatched, c.version_mismatch), (3, 0));
    // Both other images are at the fix or later: gather leaves them out.
    let f = gather(&d, &file, Some(b"6.1.0-28-amd64\n"));
    assert!(f.advisories.is_empty());
    // A signed source's own record goes the same way, never through the
    // ordinary widening (which would reach the meta package).
    let (file, _) = one(
        &d,
        "linux-signed-amd64",
        "CVE-2099-0013",
        "6.1.123-1",
        running,
    );
    assert_eq!(
        pairs(&file.advisories),
        [
            "CVE-2099-0013 linux-image-6.1.0-29-amd64 6.1.123-1",
            "CVE-2099-0013 linux-image-6.12.38+deb13-amd64 6.1.123-1",
        ]
    );
    // The running release unknown: every image record is the summary's.
    let (file, _) = one(&d, "linux", "CVE-2099-0012", "6.1.123-1", None);
    assert!(file.advisories.is_empty());
    assert_eq!(file.kernel_only.len(), 3);
}

/// A Debian 13 host, `linux-image-6.12.38+deb13-amd64` running, with
/// `extra` lines added.
fn deb13_db(extra: &str) -> pezate_pkgdb::Db {
    db(&format!(
        "linux-image-6.12.38+deb13-amd64 amd64 6.12.38-1 linux-signed-amd64 (6.12.38+1)
        linux-image-6.12.38+deb13-amd64-unsigned amd64 6.12.38-1 linux
        linux-image-6.12.38+deb13-amd64-dbg amd64 6.12.38-1 linux
        linux-image-6.16.3+bpo-amd64 amd64 6.16.3-1~bpo13+1 linux
        linux-headers-6.12.38+deb13-amd64 amd64 6.12.38-1 linux
        linux-image-amd64 amd64 6.12.38-1 linux-signed-amd64 (6.12.38+1)
        {extra}"
    ))
}

const RUNNING13: Option<&str> = Some("6.12.38+deb13-amd64");
const OSRELEASE13: Option<&[u8]> = Some(b"6.12.38+deb13-amd64\n");

/// Debian 13 images, which have no ABI part, are matched as Debian 12's
/// are: by a kernel source, compared by the image's own version, the
/// running one from the release. With no fixed image installed the
/// summary says so and the meta package gets the hand-off; with one, a
/// reboot fixes it and no meta step is made. The unsigned, debug and
/// other-tag images stay counted.
#[test]
fn debian_13_kernels_are_matched() {
    let d = deb13_db("");
    let (file, c) = one(&d, "linux", "CVE-2099-0014", "6.12.41-1", RUNNING13);
    assert!(file.advisories.is_empty());
    assert_eq!(
        pairs(&file.kernel_only),
        ["CVE-2099-0014 linux-image-6.12.38+deb13-amd64 6.12.41-1"]
    );
    assert_eq!(
        pairs(&file.kernel_meta),
        ["CVE-2099-0014 linux-image-amd64 6.12.41-1"]
    );
    assert_eq!(
        (
            c.kernel_unmatched,
            c.records_not_installed,
            c.version_mismatch
        ),
        (3, 0, 0)
    );

    let f = gather(&d, &file, OSRELEASE13);
    let k = f.running_kernel.as_ref().expect("a running kernel summary");
    assert_eq!(
        (k.package.as_str(), k.release.as_str(), k.installed.as_str()),
        (
            "linux-image-6.12.38+deb13-amd64",
            "6.12.38+deb13-amd64",
            "6.12.38-1"
        )
    );
    assert_eq!(
        (k.open, k.reboot_fixes, k.highest_fixed.as_str()),
        (1, false, "6.12.41-1")
    );
    assert_eq!(f.codes, [crate::kernel::RUNNING_KERNEL_FIX_NOT_INSTALLED]);
    assert_eq!(
        f.running_kernel_release.as_deref(),
        Some("6.12.38+deb13-amd64")
    );
    // The meta package is a hand-off fact, never an affected package;
    // its name is in the closed table the executor hands off and never
    // approves on its own.
    assert!(f.advisories.is_empty());
    assert_eq!(f.kernel_meta.len(), 1);
    assert_eq!(f.kernel_meta[0].package, "linux-image-amd64");
    assert_eq!(f.kernel_meta[0].kernel_fixed, "6.12.41-1");
    assert!(DEBIAN_META_IMAGES.contains(&"linux-image-amd64"));
    let run = |f: &crate::Facts, step| crate::tests::run_with(f, &meta_answer(f, step), 1, 1);
    let step = serde_json::json!({"op": "package", "action": "upgrade",
        "name": "linux-image-amd64", "from": "6.12.38-1", "to": "6.12.41-1",
        "cves": ["CVE-2099-0014"]});
    assert!(run(&f, step).is_ok());
    // The running image stays out of reach.
    let step = serde_json::json!({"op": "package", "action": "upgrade",
        "name": "linux-image-6.12.38+deb13-amd64", "from": "6.12.38-1",
        "to": "6.12.41-1", "cves": ["CVE-2099-0014"]});
    assert_eq!(run(&f, step).unwrap_err().code, "package_not_affected");

    // A fixed image installed: a reboot fixes it, no meta step.
    let d =
        deb13_db("linux-image-6.12.41+deb13-amd64 amd64 6.12.41-1 linux-signed-amd64 (6.12.41+1)");
    let (file, c) = one(&d, "linux", "CVE-2099-0014", "6.12.41-1", RUNNING13);
    assert_eq!(
        pairs(&file.advisories),
        ["CVE-2099-0014 linux-image-6.12.41+deb13-amd64 6.12.41-1"]
    );
    assert!(file.kernel_meta.is_empty());
    assert_eq!(c.kernel_meta_missing, 0);
    let f = gather(&d, &file, OSRELEASE13);
    assert!(f.advisories.is_empty(), "the newer image is fixed");
    assert!(f.running_kernel.as_ref().unwrap().reboot_fixes);
    assert!(f.codes.is_empty());
    assert_eq!(
        package_allowed("linux-image-6.12.38+deb13-amd64", &f),
        Err(STEP_FROM_RUNNING_KERNEL)
    );

    // The running release unknown: every image record is the summary's.
    let (file, _) = one(&d, "linux", "CVE-2099-0014", "6.12.41-1", None);
    assert!(file.advisories.is_empty());
    assert_eq!(file.kernel_only.len(), 2);
}

/// A binary with an epoch of its own (`1:2.38.1-5` from source
/// `2.38.1-5`) is affected by a fix of its source, `2.38.1-6`: its
/// version is never compared with the source's fixed version (which
/// would call it fixed). An upgrade above its installed version is
/// accepted, and is not compared with the fixed version.
#[test]
fn an_epoch_binary_is_widened_by_its_source_version() {
    let line = |src: &str, bin: &str| {
        format!("pezate-demo-libblk amd64 {bin} pezate-demo-util ({src})\npezate-demo-util amd64 {src}\n")
    };
    let d = db(&line("2.38.1-5", "1:2.38.1-5"));
    let (file, c) = one(&d, "pezate-demo-util", "CVE-2099-0201", "2.38.1-6", None);
    assert_eq!(
        pairs(&file.advisories),
        ["CVE-2099-0201 pezate-demo-util 2.38.1-6"]
    );
    assert_eq!(
        pairs(&file.source_versioned),
        ["CVE-2099-0201 pezate-demo-libblk 2.38.1-6"]
    );
    assert_eq!(c.unchecked(), 0);
    let f = gather(&d, &file, None);
    let blk = f
        .advisories
        .iter()
        .find(|a| a.package == "pezate-demo-libblk")
        .expect("affected");
    assert_eq!(
        (
            blk.installed.as_str(),
            blk.fixed.as_str(),
            blk.fixed_is_source
        ),
        ("1:2.38.1-5", "2.38.1-6", Some(FixedIsSource::Epoch))
    );
    assert!(f.fixed_epoch_missing.is_empty());
    // The flag reaches the model; an ordinary entry has none.
    let doc = serde_json::to_value(&f).unwrap();
    let entry = |name: &str| {
        doc["advisories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["package"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(entry("pezate-demo-libblk")["fixed_is_source"], "epoch");
    assert!(entry("pezate-demo-util").get("fixed_is_source").is_none());

    let run = |step| crate::tests::run_with(&f, &meta_answer(&f, step), 1, 1);
    let up = |name: &str, from: &str, to: &str, cve: &str| {
        serde_json::json!({"op": "package", "action": "upgrade", "name": name,
                           "from": from, "to": to, "cves": [cve]})
    };
    let planned = run(up(
        "pezate-demo-libblk",
        "1:2.38.1-5",
        "1:2.38.1-6",
        "CVE-2099-0201",
    ))
    .unwrap();
    assert!(matches!(
        &planned.procedure.steps[1],
        pezate_plan_model::Step::Package(p) if p.to.as_deref() == Some("1:2.38.1-6")
    ));
    // Checked against the fixed version: nothing left unverified.
    assert!(planned.procedure.fixed_unverified.is_empty());
    // At the fix with a binary-only rebuild, or above it.
    for to in ["1:2.38.1-6+b1", "1:2.38.1-7"] {
        let planned = run(up("pezate-demo-libblk", "1:2.38.1-5", to, "CVE-2099-0201")).unwrap();
        assert!(planned.procedure.fixed_unverified.is_empty(), "{to}");
    }
    for (step, code) in [
        // Above the installed version but below the fix: an
        // intermediate version, or a rebuild of the installed one.
        (
            up(
                "pezate-demo-libblk",
                "1:2.38.1-5",
                "1:2.38.1-5+deb12u1",
                "CVE-2099-0201",
            ),
            "below_fixed",
        ),
        (
            up(
                "pezate-demo-libblk",
                "1:2.38.1-5",
                "1:2.38.1-5+b1",
                "CVE-2099-0201",
            ),
            "below_fixed",
        ),
        // Another epoch, even one whose rest is at the fix.
        (
            up(
                "pezate-demo-libblk",
                "1:2.38.1-5",
                "2:2.38.1-6",
                "CVE-2099-0201",
            ),
            crate::check::EPOCH_MISMATCH,
        ),
        (
            up(
                "pezate-demo-libblk",
                "1:2.38.1-5",
                "2:2.0-1",
                "CVE-2099-0201",
            ),
            crate::check::EPOCH_MISMATCH,
        ),
        (
            up(
                "pezate-demo-libblk",
                "1:2.38.1-5",
                "1:2.38.1-5",
                "CVE-2099-0201",
            ),
            "not_newer",
        ),
        // The source's fixed version without the epoch is below the
        // installed one.
        (
            up(
                "pezate-demo-libblk",
                "1:2.38.1-5",
                "2.38.1-6",
                "CVE-2099-0201",
            ),
            "not_newer",
        ),
        (
            up(
                "pezate-demo-libblk",
                "1:2.38.1-6",
                "1:2.38.1-7",
                "CVE-2099-0201",
            ),
            "from_mismatch",
        ),
        (
            up(
                "pezate-demo-libblk",
                "1:2.38.1-5",
                "1:2.38.1-6",
                "CVE-2099-0999",
            ),
            "unknown_cve",
        ),
        // An ordinary entry is still checked against its fixed version.
        (
            up(
                "pezate-demo-util",
                "2.38.1-5",
                "2.38.1-5+x",
                "CVE-2099-0201",
            ),
            "below_fixed",
        ),
    ] {
        assert_eq!(run(step.clone()).unwrap_err().code, code, "{step}");
    }

    // The source at the fix, or above it: no record, nothing unchecked.
    for (src, bin) in [("2.38.1-6", "1:2.38.1-6"), ("2.38.1-7", "1:2.38.1-7")] {
        let d = db(&line(src, bin));
        let (file, c) = one(&d, "pezate-demo-util", "CVE-2099-0201", "2.38.1-6", None);
        assert!(file.source_versioned.is_empty(), "{src}");
        assert_eq!(c.unchecked(), 0, "{src}");
        assert!(gather(&d, &file, None).advisories.is_empty(), "{src}");
    }
}

/// The epoch shape needs the binary's version to be exactly its source's
/// after the epoch (or a `+b<digits>` rebuild of it), with digits before
/// the colon, on every architecture.
#[test]
fn the_epoch_shape_is_read_exactly() {
    use crate::widen::{epoch_shape, without_binnmu};
    for (bin, src, want) in [
        ("1:2.38.1-5", "2.38.1-5", true),
        ("12:2.38.1-5+b3", "2.38.1-5", true),
        ("0:1.0", "1.0", true),
        ("1:2.38.1-5+bx", "2.38.1-5", false),
        ("1:2.38.1-5+b", "2.38.1-5", false),
        ("1:2.38.1-4", "2.38.1-5", false),
        ("1:2.38.1-5.1", "2.38.1-5", false),
        (":2.38.1-5", "2.38.1-5", false),
        ("a:2.38.1-5", "2.38.1-5", false),
        ("2.38.1-5", "2.38.1-5", false),
        ("3.1-2", "2.38.1-5", false),
    ] {
        assert_eq!(epoch_shape(bin, src), want, "{bin} {src}");
    }
    assert_eq!(without_binnmu("2.38.1-6+b12"), "2.38.1-6");
    assert_eq!(without_binnmu("2.38.1-6+bx"), "2.38.1-6+bx");
    assert_eq!(without_binnmu("2.38.1-6+b"), "2.38.1-6+b");
    assert_eq!(without_binnmu("2.38.1-6"), "2.38.1-6");
    // One architecture with another version of its own: not the epoch
    // shape for the name.
    let d = db("pezate-demo-lib amd64 1:1.0-1 pezate-demo-src (1.0-1)
        pezate-demo-lib i386 1:1.0-1 pezate-demo-src (1.0-1)
        pezate-demo-mix amd64 1:1.0-1 pezate-demo-src (1.0-1)
        pezate-demo-mix i386 7.0-1 pezate-demo-src (1.0-1)");
    let (file, c) = one(&d, "pezate-demo-src", "CVE-2099-0205", "1.0-2", None);
    assert_eq!(
        pairs(&file.source_versioned),
        [
            "CVE-2099-0205 pezate-demo-lib 1.0-2",
            "CVE-2099-0205 pezate-demo-mix 1.0-2"
        ]
    );
    assert_eq!(c.version_mismatch, 0);
    assert_eq!(
        file.source_epoch.iter().collect::<Vec<_>>(),
        ["pezate-demo-lib"]
    );
}

/// A binary with a version of its own that is not its source's with an
/// epoch: its upgrade is only checked to be above the installed version,
/// and the procedure lists the step in `fixed_unverified`, from the facts,
/// whatever the answer says. The facts say `"own"`.
#[test]
fn an_own_version_upgrade_is_listed_as_not_verified() {
    let d = db("pezate-demo-libown amd64 3.1-2 pezate-demo-util (2.38.1-5)
        pezate-demo-libblk amd64 1:2.38.1-5 pezate-demo-util (2.38.1-5)
        pezate-demo-util amd64 2.38.1-5");
    let (file, _) = one(&d, "pezate-demo-util", "CVE-2099-0206", "2.38.1-6", None);
    let f = gather(&d, &file, None);
    let doc = serde_json::to_value(&f).unwrap();
    let kind = |name: &str| {
        doc["advisories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["package"] == name)
            .unwrap()["fixed_is_source"]
            .clone()
    };
    assert_eq!(kind("pezate-demo-libown"), "own");
    assert_eq!(kind("pezate-demo-libblk"), "epoch");
    assert!(kind("pezate-demo-util").is_null());
    let up = |name: &str, from: &str, to: &str| {
        serde_json::json!({"op": "package", "action": "upgrade", "name": name,
                           "from": from, "to": to, "cves": ["CVE-2099-0206"]})
    };
    // The answer with the given extra keys, steps a snapshot and `steps`.
    let answer = |steps: Vec<serde_json::Value>, extra: serde_json::Value| {
        let mut a: serde_json::Value =
            serde_json::from_str(&meta_answer(&f, serde_json::json!({"op": "snapshot"}))).unwrap();
        let mut all = vec![serde_json::json!({"op": "snapshot"})];
        all.extend(steps);
        a["steps"] = serde_json::Value::Array(all);
        for (k, v) in extra.as_object().unwrap() {
            a[k] = v.clone();
        }
        a.to_string()
    };
    let run = |text: String| crate::tests::run_with(&f, &text, 1, 1);
    // Any version above the installed one passes, and is listed.
    let own = up("pezate-demo-libown", "3.1-2", "3.1-2+deb12u1");
    let blk = up("pezate-demo-libblk", "1:2.38.1-5", "1:2.38.1-6");
    let planned = run(answer(vec![own.clone()], serde_json::json!({}))).unwrap();
    assert_eq!(planned.procedure.fixed_unverified, [1]);
    let bytes = pezate_plan_model::canonical(&planned.procedure).unwrap();
    assert!(std::str::from_utf8(&bytes)
        .unwrap()
        .contains("\"fixed_unverified\":[1]"));
    assert_eq!(
        run(answer(
            vec![up("pezate-demo-libown", "3.1-2", "3.1-2")],
            serde_json::json!({})
        ))
        .unwrap_err()
        .code,
        "not_newer"
    );
    // Only the own-version step is listed, wherever it is.
    let planned = run(answer(
        vec![blk.clone(), own.clone()],
        serde_json::json!({}),
    ))
    .unwrap();
    assert_eq!(planned.procedure.fixed_unverified, [2]);
    // An answer that leaves the list empty, or lists another step, does
    // not change it: the planner writes it from the facts.
    let planned = run(answer(
        vec![own.clone()],
        serde_json::json!({"fixed_unverified": []}),
    ))
    .unwrap();
    assert_eq!(planned.procedure.fixed_unverified, [1]);
    let planned = run(answer(
        vec![blk.clone(), own],
        serde_json::json!({"fixed_unverified": [1]}),
    ))
    .unwrap();
    assert_eq!(planned.procedure.fixed_unverified, [2]);
    let planned = run(answer(
        vec![blk],
        serde_json::json!({"fixed_unverified": [1]}),
    ))
    .unwrap();
    assert!(planned.procedure.fixed_unverified.is_empty());
}

/// A source version that cannot be read makes the source unknown, as
/// before: never widened to, and counted.
#[test]
fn a_malformed_source_version_is_unknown() {
    for bad in ["(1.0-1-)", "(a1.0)", "(1:)", "()", "(1.0 1)"] {
        let d = db(&format!(
            "pezate-demo-bin amd64 1:1.0-1 pezate-demo-src {bad}\npezate-demo-src amd64 1.0-1"
        ));
        let (file, c) = one(&d, "pezate-demo-src", "CVE-2099-0202", "1.0-2", None);
        assert_eq!(
            pairs(&file.advisories),
            ["CVE-2099-0202 pezate-demo-src 1.0-2"],
            "{bad}"
        );
        assert!(file.source_versioned.is_empty(), "{bad}");
        assert_eq!((c.unknown_source, c.unchecked()), (1, 1), "{bad}");
    }
}

/// Architectures of a binary with a version of its own must name one
/// source version; else it is a version mismatch. A binary-keyed record
/// on the same package keeps its own comparison.
#[test]
fn own_versions_across_architectures_and_feeds() {
    let d = db("pezate-demo-lib amd64 1:1.0-1 pezate-demo-src (1.0-1)
        pezate-demo-lib i386 1:1.0-1 pezate-demo-src (1.0-1)
        pezate-demo-split amd64 1:1.0-1 pezate-demo-src (1.0-1)
        pezate-demo-split i386 1:0.9-1 pezate-demo-src (0.9-1)");
    let rec = [("pezate-demo-src", "CVE-2099-0203", "1.0-2")];
    let (file, c) = run(&[tracker(&rec)], &d, None).unwrap();
    assert_eq!(
        pairs(&file.source_versioned),
        ["CVE-2099-0203 pezate-demo-lib 1.0-2"]
    );
    assert_eq!(c.unwrap().version_mismatch, 1);
    let usn = feed(
        UBUNTU_USN,
        "bookworm",
        &[("pezate-demo-lib", "CVE-2099-0204", "1:1.0-3")],
    );
    let (file, _) = run(&[tracker(&rec), usn], &d, None).unwrap();
    assert!(file.source_versioned.is_empty());
    assert_eq!(
        pairs(&file.advisories),
        ["CVE-2099-0204 pezate-demo-lib 1:1.0-3"]
    );
}

/// Widening that reaches the running image never makes it an affected
/// package: a step on it is refused as before, with the reboot as the
/// remedy when the fixed image is installed, else as not affected.
#[test]
fn a_step_on_the_running_image_is_still_refused() {
    let running = "linux-image-6.1.0-28-amd64";
    for (newer, code) in [
        (true, STEP_FROM_RUNNING_KERNEL),
        (false, "package_not_affected"),
    ] {
        let d = kernel_db(newer);
        let (file, _) = one(
            &d,
            "linux",
            "CVE-2099-0015",
            "6.1.123-1",
            Some("6.1.0-28-amd64"),
        );
        let f = gather(&d, &file, Some(b"6.1.0-28-amd64\n"));
        let k = f.running_kernel.as_ref().expect("a running kernel summary");
        assert_eq!(
            (k.package.as_str(), k.open, k.reboot_fixes),
            (running, 1, newer)
        );
        assert!(!f.advisories.iter().any(|a| a.package == running));
        assert_eq!(package_allowed(running, &f), Err(code));
    }
}

/// The Ubuntu notices are binary-keyed: never widened, whatever the
/// `Source` fields say, and no counts; the planner's older entry point
/// refuses a source-keyed feed instead of matching it against nothing.
#[test]
fn usn_records_are_never_widened() {
    let d = db("pezate-demo-bin1 amd64 1.0-1 pezate-demo-src
        pezate-demo-src amd64 1.0-1 Not A Source");
    let rec = [("pezate-demo-src", "CVE-2099-0016", "1.0-2")];
    let usn = feed(UBUNTU_USN, "bookworm", &rec);
    let (file, counts) = run(std::slice::from_ref(&usn), &d, None).unwrap();
    assert_eq!(
        pairs(&file.advisories),
        ["CVE-2099-0016 pezate-demo-src 1.0-2"]
    );
    assert!(file.kernel_only.is_empty());
    assert_eq!(counts, None);
    let old = feeds::advisories(std::slice::from_ref(&usn), "bookworm", Format::Deb).unwrap();
    assert_eq!(old, file);
    assert_eq!(
        feeds::advisories(&[tracker(&rec)], "bookworm", Format::Deb)
            .unwrap_err()
            .code,
        "source_keyed_needs_host"
    );
    // No record for the release, from either kind: refused as before.
    let other = [
        feed(UBUNTU_USN, "noble", &rec),
        feed(DEBIAN_TRACKER, "trixie", &rec),
    ];
    assert_eq!(
        run(&other, &d, None).unwrap_err().code,
        "no_feed_for_release"
    );
}

fn entry(source: &str, success: Option<&str>, fill: Option<FirstFill>) -> SourceStatus {
    SourceStatus {
        source: source.into(),
        last_attempt: "2026-11-25T17:30:00Z".into(),
        last_success: success.map(str::to_string),
        last_result: if success.is_some() {
            "written"
        } else {
            "fetch_failed"
        }
        .into(),
        records: None,
        newest_published: None,
        fetch_failures: Some(0),
        fetch_last_failure: None,
        osv_upstream_old: None,
        osv_fallback: None,
        last_import: None,
        osv_first_fill: fill,
        debian_counts: None,
    }
}

fn status(sources: Vec<SourceStatus>) -> CollectStatus {
    CollectStatus {
        schema: COLLECT_STATUS_SCHEMA.into(),
        written: "2026-11-25T17:30:00Z".into(),
        sources,
        os_support: None,
        lang_osv_index: None,
        fetch_last_run: None,
    }
}

/// First fill and staleness are judged per source: the tracker's first
/// fill is "its feed not written yet", the Ubuntu notices keep their
/// progress, and a missing status file fails closed for the host's own
/// sources only.
#[test]
fn first_fill_and_stale_are_per_source() {
    let now = 1_795_627_800; // 2026-11-25T17:30:00Z
    let (deb, usn) = ([DEBIAN_TRACKER], [UBUNTU_USN]);
    let read_deb = [tracker(&[("pezate-demo-src", "CVE-2099-0017", "1.0-2")])];
    let sources = |w: &[feeds::Stale]| -> Vec<String> {
        w.iter()
            .map(|w| {
                format!(
                    "{} {}",
                    w.source.as_deref().unwrap(),
                    w.detail.as_deref().unwrap_or("-")
                )
            })
            .collect()
    };
    // No status file: the Debian host's source, unless its feed is read;
    // the Ubuntu host is as it was, and the tracker feed is not its own.
    for st in [Ok(None), Err("collect_status_bad")] {
        assert_eq!(
            sources(&feeds::first_fill(st.clone(), &[], &deb)),
            ["debian-tracker -"]
        );
        assert!(feeds::first_fill(st.clone(), &read_deb, &deb).is_empty());
        assert_eq!(
            sources(&feeds::first_fill(st, &read_deb, &usn)),
            ["ubuntu-usn -"]
        );
    }
    // A status file: each entry by its own rule.
    let s = status(vec![
        entry(
            UBUNTU_USN,
            None,
            Some(FirstFill {
                fetched: 10,
                listed: 20,
            }),
        ),
        entry(DEBIAN_TRACKER, None, None),
    ]);
    let w = feeds::first_fill(Ok(Some(s.clone())), &[], &deb);
    assert_eq!(
        sources(&w),
        [
            "ubuntu-usn 10 of 20 records fetched",
            "debian-tracker its feed has not been written yet"
        ]
    );
    assert!(feeds::not_all_read(&w)
        .unwrap()
        .contains("the first fill of debian-tracker goes on: its feed has not been written yet"));
    // With the tracker's feed read, its fill is over.
    let w = feeds::first_fill(Ok(Some(s)), &read_deb, &deb);
    assert_eq!(sources(&w), ["ubuntu-usn 10 of 20 records fetched"]);
    // Stale per source: an old tracker success marks the tracker only.
    let s = status(vec![
        entry(UBUNTU_USN, Some("2026-11-25T17:30:00Z"), None),
        entry(DEBIAN_TRACKER, Some("2026-11-20T17:30:00Z"), None),
    ]);
    let usn_read = feed(
        UBUNTU_USN,
        "noble",
        &[("pezate-demo-src", "CVE-2099-0018", "1.0-2")],
    );
    let both = [usn_read.clone(), read_deb[0].clone()];
    let w = feeds::stale(Ok(Some(s.clone())), &both, now, &deb);
    assert_eq!(sources(&w), ["debian-tracker 2026-11-20T17:30:00Z"]);
    assert_eq!(w[0].code, feeds::FEED_STALE);
    assert!(feeds::stale(Ok(Some(s)), &[usn_read], now, &usn).is_empty());
}

/// The Debian tracker's open issues are taken from the collector's
/// status only when a tracker feed was read and its counts are above 0;
/// an Ubuntu host (the USN feed read) never has them.
#[test]
fn debian_open_needs_the_tracker_feed_and_counts() {
    let read_deb = [tracker(&[("pezate-demo-src", "CVE-2099-0019", "1.0-2")])];
    let read_usn = [feed(
        UBUNTU_USN,
        "noble",
        &[("pezate-demo-src", "CVE-2099-0020", "1.0-2")],
    )];
    let counts = DebianCounts {
        not_fixed: 2,
        no_dsa: 1,
        undetermined: 1,
        not_affected: 7,
        temp: 3,
        ..Default::default()
    };
    let with = |c: Option<DebianCounts>| {
        let mut e = entry(DEBIAN_TRACKER, Some("2026-11-25T17:30:00Z"), None);
        e.debian_counts = c;
        let s = status(vec![
            entry(UBUNTU_USN, Some("2026-11-25T17:30:00Z"), None),
            e,
        ]);
        Ok(Some(s))
    };
    assert_eq!(feeds::debian_open(&with(Some(counts)), &read_deb), Some(4));
    // Only not-affected and TEMP- issues: nothing open.
    let closed = DebianCounts {
        not_affected: 7,
        temp: 3,
        ..Default::default()
    };
    assert_eq!(feeds::debian_open(&with(Some(closed)), &read_deb), None);
    assert_eq!(feeds::debian_open(&with(None), &read_deb), None);
    // Ubuntu: the USN feed read, whatever the status file has.
    assert_eq!(feeds::debian_open(&with(Some(counts)), &read_usn), None);
    assert_eq!(feeds::debian_open(&with(Some(counts)), &[]), None);
    // No status file, or a refused one.
    for st in [Ok(None), Err("collect_status_bad")] {
        assert_eq!(feeds::debian_open(&st, &read_deb), None);
    }
}

#[test]
fn host_sources_follow_the_os_release_id() {
    assert_eq!(feeds::host_sources(Some("debian")), [DEBIAN_TRACKER]);
    assert_eq!(feeds::host_sources(Some("ubuntu")), [UBUNTU_USN]);
    assert_eq!(feeds::host_sources(None), [UBUNTU_USN]);
    assert_eq!(feeds::host_sources(Some("pezate-demo-os")), [UBUNTU_USN]);
    let id = |t: &str| feeds::id_from_os_release(t);
    assert_eq!(id("NAME=x\nID=debian\n").as_deref(), Some("debian"));
    assert_eq!(
        id("ID=\"ubuntu\"\nID_LIKE=debian\n").as_deref(),
        Some("ubuntu")
    );
    assert_eq!(id("ID='debian'").as_deref(), Some("debian"));
    for bad in ["ID=Debian", "ID=", "ID_LIKE=debian"] {
        assert_eq!(id(bad), None, "{bad}");
    }
}

/// A Debian host running `linux-image-6.1.0-90-amd64`, with `meta` lines
/// added (each `name arch version source`).
fn meta_db(extra: &str) -> pezate_pkgdb::Db {
    db(&format!(
        "linux-image-6.1.0-90-amd64 amd64 6.1.900-1 linux-signed-amd64 (6.1.900+1)
        {extra}"
    ))
}

const RUNNING: Option<&str> = Some("6.1.0-90-amd64");
const OSRELEASE: Option<&[u8]> = Some(b"6.1.0-90-amd64\n");

/// The answer on `f` whose steps are a snapshot and `step`.
fn meta_answer(f: &crate::Facts, step: serde_json::Value) -> String {
    let h = &f.header;
    serde_json::json!({
        "schema": h.schema, "plan_id": h.plan_id, "host_id": h.host_id,
        "created_at": h.created_at, "expires_at": h.expires_at,
        "inventory_hash": h.inventory_hash,
        "steps": [{"op": "snapshot"}, step],
        "explain": "Upgrade the kernel meta package; a person runs it.",
    })
    .to_string()
}

fn meta_step(to: &str, cve: &str) -> serde_json::Value {
    serde_json::json!({"op": "package", "action": "upgrade", "name": "linux-image-amd64",
                       "from": "99.1", "to": to, "cves": [cve]})
}

/// A kernel fix under a new ABI: no installed image has it, so the
/// record also goes to the installed meta package, whose own version
/// (here far above the kernel's fixed version) is never compared with it.
/// The facts keep the running kernel's summary and its code, and add the
/// meta package beside it; an upgrade of the meta package above its
/// installed version is accepted, and nothing else on it.
#[test]
fn a_new_abi_fix_is_planned_through_the_installed_meta_package() {
    let d = meta_db("linux-image-amd64 amd64 99.1 linux-signed-amd64 (6.1.900+1)");
    let (file, c) = one(&d, "linux", "CVE-2099-0101", "6.1.905-1", RUNNING);
    assert!(file.advisories.is_empty());
    assert_eq!(
        pairs(&file.kernel_only),
        ["CVE-2099-0101 linux-image-6.1.0-90-amd64 6.1.905-1"]
    );
    assert_eq!(
        pairs(&file.kernel_meta),
        ["CVE-2099-0101 linux-image-amd64 6.1.905-1"]
    );
    assert_eq!(c.kernel_meta_missing, 0);
    assert_eq!(c.unchecked(), 0);

    let mut f = gather(&d, &file, OSRELEASE);
    let k = f.running_kernel.as_ref().expect("a running kernel summary");
    assert_eq!((k.open, k.reboot_fixes), (1, false));
    assert_eq!(
        f.codes,
        [crate::kernel::RUNNING_KERNEL_FIX_NOT_INSTALLED],
        "the summary still says the fix is not installed"
    );
    assert!(f.advisories.is_empty(), "never an affected package");
    assert_eq!(
        f.kernel_meta,
        [crate::KernelMetaFact {
            package: "linux-image-amd64".into(),
            installed: "99.1".into(),
            kernel_fixed: "6.1.905-1".into(),
            kev: false,
            cves: vec!["CVE-2099-0101".into()],
            cves_omitted: 0,
        }]
    );
    assert!(!f.is_empty());
    // Sent next to the summary.
    let doc = serde_json::to_value(&f).unwrap();
    assert_eq!(doc["kernel_meta"][0]["package"], "linux-image-amd64");
    assert_eq!(doc["kernel_meta"][0]["kernel_fixed"], "6.1.905-1");
    assert_eq!(doc["running_kernel"]["reboot_fixes"], false);
    assert_eq!(doc["codes"][0], "running_kernel_fix_not_installed");

    let run = |f: &crate::Facts, step| crate::tests::run_with(f, &meta_answer(f, step), 1, 1);
    let planned = run(&f, meta_step("99.2", "CVE-2099-0101")).unwrap();
    assert!(matches!(
        &planned.procedure.steps[1],
        pezate_plan_model::Step::Package(p) if p.name == "linux-image-amd64"
    ));
    for (step, code) in [
        // The kernel's fixed version is not a version of the meta package:
        // it is below the installed one here, so not newer.
        (meta_step("6.1.905-1", "CVE-2099-0101"), "not_newer"),
        (meta_step("99.1", "CVE-2099-0101"), "not_newer"),
        (meta_step("99.2", "CVE-2099-0999"), "unknown_cve"),
        (
            serde_json::json!({"op": "package", "action": "upgrade",
                "name": "linux-image-amd64", "from": "99.0", "to": "99.2",
                "cves": ["CVE-2099-0101"]}),
            "from_mismatch",
        ),
        (
            serde_json::json!({"op": "package", "action": "hold",
                "name": "linux-image-amd64", "from": "99.1"}),
            "kernel_meta_upgrade_only",
        ),
        // The running image stays out of reach, as before.
        (
            serde_json::json!({"op": "package", "action": "upgrade",
                "name": "linux-image-6.1.0-90-amd64", "from": "6.1.900-1",
                "to": "6.1.905-1", "cves": ["CVE-2099-0101"]}),
            "package_not_affected",
        ),
    ] {
        assert_eq!(run(&f, step.clone()).unwrap_err().code, code, "{step}");
    }
    // The allow lists hold for it as for any package.
    f.allow.packages_all_security = false;
    assert_eq!(
        run(&f, meta_step("99.2", "CVE-2099-0101"))
            .unwrap_err()
            .code,
        "package_not_allowed"
    );
    f.allow.packages = vec!["linux-image-amd64".into()];
    assert!(run(&f, meta_step("99.2", "CVE-2099-0101")).is_ok());
}

/// An installed image at the fixed version means no meta package is
/// needed, whatever the meta package's own version; an image whose
/// version cannot be told makes no step either.
#[test]
fn no_meta_step_when_an_image_may_have_the_fix() {
    let d = meta_db(
        "linux-image-6.1.0-91-amd64 amd64 6.1.905-1 linux-signed-amd64 (6.1.905+1)
        linux-image-amd64 amd64 0.1 linux-signed-amd64 (6.1.905+1)",
    );
    let (file, c) = one(&d, "linux", "CVE-2099-0102", "6.1.905-1", RUNNING);
    assert!(file.kernel_meta.is_empty());
    assert_eq!(c.kernel_meta_missing, 0);
    let f = gather(&d, &file, OSRELEASE);
    assert!(f.kernel_meta.is_empty());
    assert!(f.running_kernel.as_ref().unwrap().reboot_fixes);

    // One image installed for two architectures at different versions.
    let d = meta_db(
        "linux-image-6.1.0-91-amd64 amd64 6.1.902-1 linux-signed-amd64 (6.1.902+1)
        linux-image-6.1.0-91-amd64 i386 6.1.903-1 linux-signed-amd64 (6.1.903+1)
        linux-image-amd64 amd64 99.1 linux-signed-amd64 (6.1.900+1)",
    );
    let (file, c) = one(&d, "linux", "CVE-2099-0103", "6.1.905-1", RUNNING);
    assert!(file.kernel_meta.is_empty());
    assert_eq!(c.kernel_meta_missing, 0);
}

/// No meta package installed: no step can be made, which is counted, and
/// the summary says the fix is not installed, as before. A package named
/// like a meta package from another source, and a name outside the
/// table, are never taken for one.
#[test]
fn a_missing_meta_package_is_counted() {
    for extra in [
        "",
        "linux-image-amd64 amd64 99.1 pezate-demo-src",
        "linux-image-pezate-demo amd64 99.1 linux-signed-amd64 (6.1.900+1)",
    ] {
        let d = meta_db(extra);
        let (file, c) = one(&d, "linux", "CVE-2099-0104", "6.1.905-1", RUNNING);
        assert!(file.kernel_meta.is_empty(), "{extra}");
        assert_eq!(c.kernel_meta_missing, 1, "{extra}");
        assert_eq!(c.unchecked(), 0, "{extra}");
        let f = gather(&d, &file, OSRELEASE);
        assert!(f.kernel_meta.is_empty(), "{extra}");
        assert_eq!(f.codes, [crate::kernel::RUNNING_KERNEL_FIX_NOT_INSTALLED]);
        assert!(f.is_empty(), "{extra}");
    }
    // Only kernel sources: another source's record never reaches it.
    let d = meta_db(
        "linux-image-amd64 amd64 99.1 linux-signed-amd64 (6.1.900+1)
        pezate-demo-src amd64 1.0-1",
    );
    let (file, c) = one(&d, "pezate-demo-src", "CVE-2099-0105", "1.0-2", RUNNING);
    assert!(file.kernel_meta.is_empty());
    assert_eq!(c.kernel_meta_missing, 0);
}

/// The Ubuntu notices are binary-keyed and never widened: their meta
/// packages stay ordinary affected packages, as before, and nothing goes
/// to the Debian meta path. A binary-keyed record on a Debian meta
/// package keeps it an ordinary affected package too.
#[test]
fn ubuntu_meta_packages_are_unchanged() {
    let d = db("linux-image-6.8.0-49-generic amd64 6.8.0-49.49 linux-signed
        linux-image-generic amd64 6.8.0.49.49 linux-meta");
    let usn = feed(
        UBUNTU_USN,
        "bookworm",
        &[("linux-image-generic", "CVE-2099-0106", "6.8.0.50.51")],
    );
    let (file, counts) = run(std::slice::from_ref(&usn), &d, Some("6.8.0-49-generic")).unwrap();
    assert_eq!(
        pairs(&file.advisories),
        ["CVE-2099-0106 linux-image-generic 6.8.0.50.51"]
    );
    assert!(file.kernel_meta.is_empty() && file.kernel_only.is_empty());
    assert_eq!(counts, None);

    let d = meta_db("linux-image-amd64 amd64 99.1 linux-signed-amd64 (6.1.900+1)");
    let both = [
        tracker(&[("linux", "CVE-2099-0107", "6.1.905-1")]),
        feed(
            UBUNTU_USN,
            "bookworm",
            &[("linux-image-amd64", "CVE-2099-0107", "99.2")],
        ),
    ];
    let (file, _) = run(&both, &d, RUNNING).unwrap();
    assert_eq!(
        pairs(&file.advisories),
        ["CVE-2099-0107 linux-image-amd64 99.2"]
    );
    assert!(file.kernel_meta.is_empty());
    let f = gather(&d, &file, OSRELEASE);
    assert!(f.kernel_meta.is_empty());
    assert_eq!(f.advisories[0].package, "linux-image-amd64");
}
