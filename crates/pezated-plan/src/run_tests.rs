// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The helpers of the run.

#![allow(clippy::unwrap_used)]
use super::*;

#[test]
fn osrelease_defaults_to_uname() {
    // No file given: uname(2), whose value passes the check on the
    // build machine, and is what /proc says where it can be read.
    let bytes = osrelease_bytes(None).unwrap();
    assert_eq!(bytes, crate::kernel::uname_release());
    let release = crate::kernel::parse_osrelease(&bytes).unwrap();
    if let Ok(proc) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        assert_eq!(release, proc.trim_end_matches('\n'));
    }
    // A file that is not there is unknown, never uname's value.
    assert_eq!(
        osrelease_bytes(Some(Path::new("/nonexistent/osrelease"))),
        None
    );
}

#[test]
fn read_limited_refuses_links_and_fifos() {
    let d = std::env::temp_dir().join(format!("pezated-plan-rl-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir(&d).unwrap();
    let file = d.join("f");
    fs::write(&file, b"abc").unwrap();
    assert_eq!(read_limited(&file, 3).unwrap(), b"abc");
    assert!(read_limited(&file, 2).unwrap_err().starts_with("too large"));
    let link = d.join("l");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(read_limited(&link, 3)
        .unwrap_err()
        .starts_with("not a regular file"));
    assert!(read_limited(&d, 3)
        .unwrap_err()
        .starts_with("not a regular file"));
    let fifo = d.join("p");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    // Opened without blocking, then refused by its type.
    assert!(read_limited(&fifo, 3)
        .unwrap_err()
        .starts_with("not a regular file"));
    let _ = fs::remove_dir_all(&d);
}

fn summary(reboot_fixes: bool) -> crate::RunningKernelFact {
    crate::RunningKernelFact {
        package: "linux-image-6.8.0-49-generic".into(),
        release: "6.8.0-49-generic".into(),
        installed: "6.8.0-49.49".into(),
        open: 3,
        kev: 1,
        reboot_fixes,
        highest_fixed: "6.8.0-50.51".into(),
    }
}

#[test]
fn nothing_to_plan_names_the_kernel() {
    let db = pezate_pkgdb::parse_dpkg_status(b"").unwrap();
    let file = AdvisoryFile::parse(
        br#"{"schema":"pezate-advisories/1","advisories":[]}"#,
        pezate_pkgver::Format::Deb,
    )
    .unwrap();
    let allow = pezate_config::parse(
        b"[allow]\npackages = []\npackages_all_security = false\nunits = []\nfile_paths = []\n",
    )
    .unwrap()
    .allow;
    let header = Header::new(
        "pp-20261122-0001",
        "0123456789abcdef0123456789abcdef",
        "2026-11-22T03:00:00Z",
        "2026-11-23T03:00:00Z",
    );
    let mut f = crate::gather(&db, &file, &allow, header).unwrap();
    assert_eq!(
        nothing_to_plan(&f),
        "nothing to plan: no installed package is affected"
    );
    f.codes.push(crate::kernel::RUNNING_KERNEL_UNKNOWN);
    let t = nothing_to_plan(&f);
    assert!(t.contains("could not be checked"), "{t}");
    assert!(t.contains("may still be open"), "{t}");
    assert!(!t.contains("not affected"), "{t}");
    f.codes.clear();
    f.running_kernel = Some(summary(true));
    let t = nothing_to_plan(&f);
    assert!(t.contains("3 CVEs (1 in KEV); a reboot"), "{t}");
    assert!(!t.contains("not affected"), "{t}");
    f.running_kernel = Some(summary(false));
    let t = nothing_to_plan(&f);
    assert!(
        t.contains("3 CVEs (1 in KEV) and no fixed kernel is installed"),
        "{t}"
    );
    assert!(!t.contains("not affected"), "{t}");
    // While a first fill goes on, never "not affected".
    let fill = "not all notices have been read yet (the first fill of ubuntu-usn goes on: \
                    1000 of 8500 records fetched)";
    let t = nothing_line(&f, Some(fill));
    assert!(
        t.starts_with(&format!("nothing to plan yet: {fill}; ")),
        "{t}"
    );
    assert!(t.contains("no fixed kernel is installed"), "{t}");
    f.running_kernel = None;
    assert_eq!(
        nothing_line(&f, Some(fill)),
        format!("nothing to plan yet: {fill}")
    );
    assert_eq!(nothing_line(&f, None), nothing_to_plan(&f));
    // A fresh feed: the old line, unchanged.
    assert_eq!(f.osv_upstream_old_hours, None);
    assert_eq!(
        nothing_line(&f, None),
        "nothing to plan: no installed package is affected"
    );
    // An OSV feed whose upstream index stopped changing: never the plain
    // "not affected", but the fixed line with the hours.
    f.osv_upstream_old_hours = Some(100);
    assert_eq!(
        nothing_line(&f, None),
        "nothing to plan: no installed package is affected by the notices pezate has, \
         but the Ubuntu OSV source has not changed for 100 hours, so newer notices may \
         be missing. See: pezate status"
    );
    assert_eq!(
        nothing_line(&f, None),
        pezate_render::heading::upstream_old_nothing_line(100)
    );
    // The first fill still says "yet"; the kernel's parts are kept.
    assert_eq!(
        nothing_line(&f, Some(fill)),
        format!("nothing to plan yet: {fill}")
    );
    f.running_kernel = Some(summary(false));
    assert_eq!(nothing_line(&f, None), nothing_to_plan(&f));
}

/// On a Debian host whose tracker lists issues with no fixed version,
/// "nothing to plan" says so; with none, and on any other host, the line
/// is as before.
#[test]
fn nothing_to_plan_names_the_debian_tracker_open_issues() {
    let db = pezate_pkgdb::parse_dpkg_status(b"").unwrap();
    let file = AdvisoryFile::parse(
        br#"{"schema":"pezate-advisories/1","advisories":[]}"#,
        pezate_pkgver::Format::Deb,
    )
    .unwrap();
    let allow =
        b"[allow]\npackages = []\npackages_all_security = false\nunits = []\nfile_paths = []\n";
    let allow = pezate_config::parse(allow).unwrap().allow;
    let header = Header::new(
        "pp-20991122-0001",
        "0123456789abcdef0123456789abcdef",
        "2099-11-22T03:00:00Z",
        "2099-11-23T03:00:00Z",
    );
    let mut f = crate::gather(&db, &file, &allow, header).unwrap();
    let plain = "nothing to plan: no installed package is affected";
    // gather leaves it unset: the Ubuntu line, unchanged.
    assert_eq!(f.debian_open, None);
    assert_eq!(nothing_line(&f, None), plain);
    f.debian_open = Some(0);
    assert_eq!(nothing_line(&f, None), plain);
    f.debian_open = Some(5);
    assert_eq!(
        nothing_line(&f, None),
        "nothing to plan: no installed package is affected; the Debian tracker lists 5 \
         issues with no fixed version for this release, so this does not mean that nothing \
         is vulnerable"
    );
    // With the kernel's parts too, the note comes last.
    f.codes.push(crate::kernel::RUNNING_KERNEL_UNKNOWN);
    let t = nothing_line(&f, None);
    assert!(t.starts_with(&nothing_to_plan(&f)), "{t}");
    assert!(
        t.ends_with("so this does not mean that nothing is vulnerable"),
        "{t}"
    );
    // Not in the facts document: the request is the same.
    let with = serde_json::to_value(&f).unwrap();
    f.debian_open = None;
    assert_eq!(with, serde_json::to_value(&f).unwrap());
}

#[test]
fn time_round_trip() {
    for s in [
        "1970-01-01T00:00:00Z",
        "2026-11-22T03:00:00Z",
        "2028-02-29T23:59:59Z",
        "2100-03-01T12:34:56Z",
    ] {
        assert_eq!(format_time(parse_time(s).unwrap()), s);
    }
    assert_eq!(
        parse_time("2026-11-22T03:00:00Z").unwrap() % 86_400,
        3 * 3600
    );
    assert!(parse_time("2026-13-01T00:00:00Z").is_none());
    assert!(parse_time("2026-11-22 03:00:00Z").is_none());
}

#[test]
fn fixed_epoch_missing_warning_names_packages() {
    let db = pezate_pkgdb::parse_dpkg_status(b"").unwrap();
    let file = AdvisoryFile::parse(
        br#"{"schema":"pezate-advisories/1","advisories":[]}"#,
        pezate_pkgver::Format::Deb,
    )
    .unwrap();
    let allow = pezate_config::parse(
        b"[allow]\npackages = []\npackages_all_security = false\nunits = []\nfile_paths = []\n",
    )
    .unwrap()
    .allow;
    let header = Header::new(
        "pp-20261122-0001",
        "0123456789abcdef0123456789abcdef",
        "2026-11-22T03:00:00Z",
        "2026-11-23T03:00:00Z",
    );
    let mut f = crate::gather(&db, &file, &allow, header).unwrap();
    assert_eq!(fixed_epoch_missing_warning(&f), None);
    f.fixed_epoch_missing = vec!["tool".into()];
    let w = fixed_epoch_missing_warning(&f).unwrap();
    assert!(
        w.starts_with("pezated-plan: warning: fixed_epoch_missing: "),
        "{w}"
    );
    assert!(w.ends_with(": tool"), "{w}");
    f.fixed_epoch_missing = (0..10).map(|i| format!("p{i}")).collect();
    let w = fixed_epoch_missing_warning(&f).unwrap();
    assert!(
        w.ends_with(": p0, p1, p2, p3, p4, p5, p6, p7 and 2 more"),
        "{w}"
    );
}

/// What widening counted is in the run's state: on the `feed_read` line
/// of the source-keyed feed (never on a binary-keyed feed's line, which
/// is as it was), on standard error, and in the line for nothing to
/// plan, which then never reads as "not affected". Synthetic values.
#[test]
fn widening_counts_are_told_and_never_read_as_not_affected() {
    use pezate_plan_model::feed::{Feed, DEBIAN_TRACKER, FEED_SCHEMA, UBUNTU_USN};
    let read = |source: &str| feeds::ReadFeed {
        feed: Feed {
            schema: FEED_SCHEMA.into(),
            source: source.into(),
            input_sha256: format!("sha256:{}", "a".repeat(64)),
            records: Vec::new(),
        },
        sha256: format!("sha256:{}", "b".repeat(64)),
    };
    let counts = json!({"records": 5, "records_not_installed": 2, "unknown_source": 1,
        "version_mismatch": 2, "arch_mismatch": 0, "over_cap_sources": 1,
        "over_cap_binaries": 70, "kernel_unmatched": 1, "kernel_meta_missing": 3});
    let w: crate::widen::WidenCounts = serde_json::from_value(counts.clone()).unwrap();
    let usn = feed_read_data(&read(UBUNTU_USN), Some(&w));
    let keys: Vec<&String> = usn.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["input_sha256", "records", "sha256", "source"]);
    assert_eq!(feed_read_data(&read(UBUNTU_USN), None), usn);
    assert_eq!(
        feed_read_data(&read(DEBIAN_TRACKER), Some(&w))["widening"],
        counts
    );

    let db = pezate_pkgdb::parse_dpkg_status(b"").unwrap();
    let file = AdvisoryFile::parse(
        br#"{"schema":"pezate-advisories/1","advisories":[]}"#,
        pezate_pkgver::Format::Deb,
    )
    .unwrap();
    let allow =
        b"[allow]\npackages = []\npackages_all_security = false\nunits = []\nfile_paths = []\n";
    let allow = pezate_config::parse(allow).unwrap().allow;
    let header = Header::new(
        "pp-20991122-0001",
        "0123456789abcdef0123456789abcdef",
        "2099-11-22T03:00:00Z",
        "2099-11-23T03:00:00Z",
    );
    let mut f = crate::gather(&db, &file, &allow, header).unwrap();
    let plain = "nothing to plan: no installed package is affected";
    // No source-keyed feed (Ubuntu), or every binary matched: as it was.
    for counts in [None, Some(crate::widen::WidenCounts::default())] {
        f.widening = counts;
        assert_eq!(widening_warning(&f), None);
        assert_eq!(nothing_to_plan(&f), plain);
    }
    // Some could not be matched: said, never "not affected". Kernel
    // records with no meta package installed are counted on the
    // `feed_read` line only: those images were compared.
    f.widening = Some(w);
    assert_eq!(
        nothing_to_plan(&f),
        "nothing to plan: 74 installed packages could not be matched against the \
         source-keyed feed (source_widening_incomplete), so their advisories may still be open"
    );
    let e = widening_warning(&f).unwrap();
    assert!(
        e.starts_with("pezated-plan: warning: source_widening_incomplete: 74 "),
        "{e}"
    );
    assert!(e.contains("unknown source 1, version mismatch 2"), "{e}");
}
