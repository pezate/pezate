// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Parsing, normalising and refusing Ubuntu notice files.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use pezate_plan_model::feed::{FeedRecord, FEED_SCHEMA, UBUNTU_USN};
use pezated_collect::strict::Limits;
use pezated_collect::usn::{self, Refusal};

const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIX}/{name}")).unwrap()
}

fn refusal(bytes: &[u8]) -> Refusal {
    usn::parse(bytes).unwrap_err()
}

#[test]
fn parses_the_fixture() {
    let notices = usn::parse(&fixture("ubuntu-usn.json")).unwrap();
    let ids: Vec<&str> = notices.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "USN-9995-1",
            "USN-9996-1",
            "USN-9997-1",
            "USN-9998-1",
            "USN-9998-2",
            "USN-9999-1"
        ]
    );
    let n = &notices[5];
    // Bug links dropped, duplicates removed, sorted.
    assert_eq!(n.cves, ["CVE-2026-19001", "CVE-2026-19002"]);
    // A fractional timestamp is the UTC date.
    assert_eq!(n.published, "2026-11-02");
    assert_eq!(notices[4].published, "2026-10-25");
    // binaries and allbinaries are merged.
    let noble = &n.releases["noble"];
    assert_eq!(noble.len(), 2);
    assert_eq!(noble["libssl3"], "3.0.15-1ubuntu0.1");
    assert_eq!(n.releases["jammy"]["openssl"], "3.0.2-0ubuntu1.99");
    assert!(notices[0].cves.is_empty());
}

#[test]
fn normalises_without_free_text() {
    let bytes = fixture("ubuntu-usn.json");
    let hash = pezate_plan_model::hash_bytes(&bytes);
    let n = usn::normalise(&usn::parse(&bytes).unwrap(), &hash).unwrap();
    assert_eq!((n.notices, n.skipped_no_cve), (6, 1));
    let f = &n.feed;
    assert_eq!(f.schema, FEED_SCHEMA);
    assert_eq!(f.source, UBUNTU_USN);
    assert_eq!(f.input_sha256, hash);
    let rec = |id: &str, cves: &[&str], release: &str, package: &str, fixed: &str, date: &str| {
        FeedRecord {
            id: id.into(),
            published: date.into(),
            cves: cves.iter().map(|c| c.to_string()).collect(),
            release: release.into(),
            package: package.into(),
            fixed: fixed.into(),
        }
    };
    let two = ["CVE-2026-19001", "CVE-2026-19002"];
    assert_eq!(
        f.records,
        vec![
            rec(
                "USN-9999-1",
                &two,
                "jammy",
                "openssl",
                "3.0.2-0ubuntu1.99",
                "2026-11-02"
            ),
            rec(
                "USN-9997-1",
                &["CVE-2026-19004"],
                "noble",
                "curl",
                "7.88.1-10ubuntu0.1",
                "2026-09-30"
            ),
            rec(
                "USN-9999-1",
                &two,
                "noble",
                "libssl3",
                "3.0.15-1ubuntu0.1",
                "2026-11-02"
            ),
            rec(
                "USN-9998-1",
                &["CVE-2026-19003"],
                "noble",
                "nginx",
                "1.22.1-9ubuntu0.1",
                "2026-10-20"
            ),
            rec(
                "USN-9998-2",
                &["CVE-2026-19003"],
                "noble",
                "nginx",
                "1.22.1-9ubuntu0.2",
                "2026-10-25"
            ),
            rec(
                "USN-9996-1",
                &["CVE-2026-19005"],
                "noble",
                "not-installed",
                "1.0-1ubuntu0.1",
                "2026-09-01"
            ),
            rec(
                "USN-9999-1",
                &two,
                "noble",
                "openssl",
                "3.0.15-1ubuntu0.1",
                "2026-11-02"
            ),
        ]
    );
    // No text of the source survives into the feed.
    let out = String::from_utf8(f.encode(pezate_pkgver::Format::Deb).unwrap()).unwrap();
    for word in [
        "ignore",
        "instructions",
        "Synthetic",
        "OpenSSL",
        "launchpad",
        "http",
        "archive",
    ] {
        assert!(!out.contains(word), "{word} leaked into the feed");
    }
}

#[test]
fn refuses_malformed_files() {
    let cases = [
        ("bad-json.json", "bad_json", None),
        ("wrong-type.json", "bad_type", Some(0)),
        ("bad-version.json", "bad_version", Some(0)),
        ("bad-package.json", "bad_package", Some(0)),
        ("duplicate-key.json", "duplicate_key", None),
        ("too-deep.json", "too_deep", None),
        ("unknown-key.json", "unknown_key", Some(0)),
        ("id-mismatch.json", "id_mismatch", Some(0)),
    ];
    for (name, code, notice) in cases {
        let r = refusal(&fixture(name));
        assert_eq!((r.code, r.notice), (code, notice), "{name}");
    }
}

#[test]
fn refuses_inline_variants() {
    let notice = |body: &str| format!(r#"{{"USN-9999-1": {{{body}}}}}"#).into_bytes();
    let base = r#""cves":["CVE-2026-19001"],"timestamp":1793577600"#;
    let rel = |r: &str| notice(&format!(r#"{base},"releases":{r}"#));
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"[]".to_vec(), "bad_type"),
        (br#"{"USN-9999-1": []}"#.to_vec(), "bad_type"),
        (br#"{"not an id": {}}"#.to_vec(), "bad_id"),
        (
            notice(r#""cves":["CVE-2026-19001"],"releases":{}"#),
            "missing_timestamp",
        ),
        (notice(r#""timestamp":1,"releases":{}"#), "missing_cves"),
        (notice(base), "missing_releases"),
        (notice(&format!(r#"{base},"releases":[]"#)), "bad_type"),
        (
            notice(r#""cves":[1],"timestamp":1,"releases":{}"#),
            "bad_type",
        ),
        (
            notice(r#""cves":[],"timestamp":"1","releases":{}"#),
            "bad_type",
        ),
        (
            notice(r#""cves":[],"timestamp":-5,"releases":{}"#),
            "bad_timestamp",
        ),
        (
            notice(r#""cves":[],"timestamp":1e300,"releases":{}"#),
            "bad_timestamp",
        ),
        (
            notice(&format!(r#"{base},"releases":{{}},"title":7"#)),
            "bad_type",
        ),
        (rel(r#"{"Noble":{}}"#), "bad_release"),
        (rel(r#"{"noble":{"binaries":[]}}"#), "bad_type"),
        (rel(r#"{"noble":{"extra":{}}}"#), "unknown_key"),
        (
            rel(r#"{"noble":{"binaries":{"a1":{"version":1}}}}"#),
            "bad_type",
        ),
        (
            rel(r#"{"noble":{"binaries":{"a1":{}}}}"#),
            "missing_version",
        ),
        (
            rel(r#"{"noble":{"binaries":{"a1":{"version":"1","url":"x"}}}}"#),
            "unknown_key",
        ),
        (
            rel(
                r#"{"noble":{"binaries":{"a1":{"version":"1"}},"allbinaries":{"a1":{"version":"2"}}}}"#,
            ),
            "conflicting_version",
        ),
    ];
    for (input, code) in cases {
        let r = refusal(&input);
        assert_eq!(r.code, code, "{}", String::from_utf8_lossy(&input));
    }
}

#[test]
fn refuses_oversize() {
    assert_eq!(Limits::USN.max_bytes, 256 * 1024 * 1024);
    assert_eq!(Limits::USN.max_member_bytes, 16 * 1024 * 1024);
    // A whole file over the limit is refused, whatever it holds.
    let tight = Limits {
        max_bytes: 4096,
        ..Limits::USN
    };
    let big = vec![b' '; tight.max_bytes + 1];
    assert_eq!(usn::parse_with(&big, tight).unwrap_err().code, "too_large");
    // A free-text string over the limit is refused, though it is dropped.
    let long = format!(
        r#"{{"USN-9999-1":{{"cves":[],"timestamp":1,"releases":{{}},"description":"{}"}}}}"#,
        "A".repeat(Limits::USN.max_string + 1)
    );
    assert_eq!(refusal(long.as_bytes()).code, "string_too_long");
    // Tighter limits apply to the fixture itself.
    let small = Limits {
        max_bytes: 1024,
        ..Limits::USN
    };
    let r = usn::read(&fixture("ubuntu-usn.json")[..], small).unwrap_err();
    assert_eq!((r.refusal.code, r.sha256), ("too_large", None));
    let few = Limits {
        max_items: 3,
        ..Limits::USN
    };
    assert_eq!(
        usn::parse_with(&fixture("ubuntu-usn.json"), few)
            .unwrap_err()
            .code,
        "too_many_items"
    );
    let few_notices = Limits {
        max_members: 5,
        ..Limits::USN
    };
    assert_eq!(
        usn::parse_with(&fixture("ubuntu-usn.json"), few_notices)
            .unwrap_err()
            .code,
        "too_many_items"
    );
    let small_notice = Limits {
        max_member_bytes: 256,
        ..Limits::USN
    };
    assert_eq!(
        usn::parse_with(&fixture("ubuntu-usn.json"), small_notice).unwrap_err(),
        Refusal {
            code: "notice_too_large",
            notice: None
        }
    );
}

/// A notice of about `pad` bytes: one CVE, one package, and free text.
fn padded_notice(i: usize, pad: usize) -> String {
    format!(
        r#""USN-{i}-1":{{"id":"USN-{i}-1","cves":["CVE-2026-{cve}"],"timestamp":1793577600,"description":"{text}","releases":{{"noble":{{"binaries":{{"pkg{i}":{{"pocket":"security","version":"1.0-{i}"}}}}}}}}}}"#,
        cve = 10_000 + i,
        text = "x".repeat(pad),
    )
}

#[test]
fn streams_a_file_larger_than_one_notice_limit() {
    // 400 notices of about 48 KiB: a file over 18 MiB, larger than the
    // per-notice limit (and than the old whole-file limit of 16 MiB).
    let n = 400;
    let body: Vec<String> = (0..n).map(|i| padded_notice(i, 48 * 1024)).collect();
    let bytes = format!("{{{}}}", body.join(",\n")).into_bytes();
    assert!(bytes.len() > Limits::USN.max_member_bytes + 2 * 1024 * 1024);
    let p = usn::read(&bytes[..], Limits::USN).unwrap();
    assert_eq!(p.notices.len(), n);
    assert_eq!(p.bytes, bytes.len() as u64);
    assert_eq!(p.sha256, pezate_plan_model::hash_bytes(&bytes));
    // Sorted by id, as before.
    let ids: Vec<&str> = p.notices.iter().map(|n| n.id.as_str()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
    let f = usn::normalise(&p.notices, &p.sha256).unwrap().feed;
    assert_eq!(f.records.len(), n);
}

#[test]
fn refuses_one_oversize_notice() {
    // Each string is within the string limit; together they pass the
    // per-notice limit.
    let piece = format!(r#""{}""#, "y".repeat(60 * 1024));
    let many = vec![piece; 300].join(",");
    let bytes = format!(
        r#"{{{},"USN-9999-1":{{"cves":[{many}],"timestamp":1,"releases":{{}}}}}}"#,
        padded_notice(1, 10)
    )
    .into_bytes();
    assert!(bytes.len() > Limits::USN.max_member_bytes);
    let r = usn::read(&bytes[..], Limits::USN).unwrap_err();
    assert_eq!(r.refusal.code, "notice_too_large");
    // The file was still read to the end.
    assert_eq!(r.sha256, Some(pezate_plan_model::hash_bytes(&bytes)));
}

#[test]
fn refuses_truncated_files() {
    let bytes = fixture("ubuntu-usn.json");
    let end = bytes.iter().rposition(|b| *b == b'}').unwrap();
    for cut in 0..=end {
        let r = refusal(&bytes[..cut]);
        assert_eq!(r.code, "bad_json", "cut at {cut}");
    }
    assert!(usn::parse(&bytes[..=end]).is_ok());
}

#[test]
fn duplicate_keys_and_precedence() {
    let ok = padded_notice(1, 1);
    let bad = r#""USN-5-1":{"cves":[],"timestamp":1,"releases":[]}"#;
    let cases = [
        // A repeated notice.
        (format!("{{{ok},{ok}}}"), "duplicate_key", None),
        // A repeated key inside a notice.
        (
            format!(r#"{{{ok},"USN-2-1":{{"cves":[],"cves":[],"timestamp":1,"releases":{{}}}}}}"#),
            "duplicate_key",
            None,
        ),
        // A structural refusal anywhere wins over a bad notice before it.
        (format!("{{{bad},{ok},{ok}}}"), "duplicate_key", None),
        (format!("{{{bad},{ok}"), "bad_json", None),
        (format!("{{{bad},{ok}}} x"), "bad_json", None),
        // The bad notice is named by its place in key order, not in the
        // file: USN-1-1 sorts before USN-5-1.
        (format!("{{{bad},{ok}}}"), "bad_type", Some(1)),
        (format!("{{{ok},{bad}}}"), "bad_type", Some(1)),
    ];
    for (input, code, notice) in cases {
        let r = refusal(input.as_bytes());
        assert_eq!((r.code, r.notice), (code, notice), "{input}");
    }
    // Invalid UTF-8 after a repeated key: the encoding comes first.
    let mut bytes = format!("{{{ok},{ok}}}").into_bytes();
    bytes.push(0xff);
    assert_eq!(refusal(&bytes).code, "not_utf8");
}

#[test]
fn reads_from_a_reader_like_from_memory() {
    let bytes = fixture("ubuntu-usn.json");
    let p = usn::read(
        std::io::BufReader::with_capacity(7, &bytes[..]),
        Limits::USN,
    )
    .unwrap();
    assert_eq!(p.notices, usn::parse(&bytes).unwrap());
    assert_eq!(p.sha256, pezate_plan_model::hash_bytes(&bytes));
}

/// A notice `USN-<i>-1` naming `cves` CVEs (and one bug link) for one
/// package.
fn notice_with_cves(i: usize, cves: usize) -> String {
    let mut list: Vec<String> = (0..cves)
        .map(|c| format!(r#""CVE-2026-{}""#, 100_000 + i * 10_000 + c))
        .collect();
    list.push(r#""https://launchpad.net/bugs/1""#.to_string());
    format!(
        r#""USN-{i}-1":{{"id":"USN-{i}-1","cves":[{}],"timestamp":1793577600,"releases":{{"noble":{{"binaries":{{"linux-image-{i}":{{"pocket":"security","version":"6.8.0-{i}.1"}}}}}}}}}}"#,
        list.join(",")
    )
}

fn database(notices: &[String]) -> Vec<u8> {
    format!("{{{}}}", notices.join(",")).into_bytes()
}

#[test]
fn skips_only_a_notice_with_too_many_cves() {
    use pezate_plan_model::feed::MAX_RECORD_CVES;
    assert_eq!(MAX_RECORD_CVES, 1024);
    let bytes = database(&[
        notice_with_cves(1, 3),
        notice_with_cves(2, MAX_RECORD_CVES + 1),
        notice_with_cves(3, MAX_RECORD_CVES),
        padded_notice(4, 1),
    ]);
    let p = usn::read(&bytes[..], Limits::USN).unwrap();
    let ids: Vec<&str> = p.notices.iter().map(|n| n.id.as_str()).collect();
    // 1024 CVEs are accepted; 1025 skip that notice alone.
    assert_eq!(ids, ["USN-1-1", "USN-3-1", "USN-4-1"]);
    assert_eq!(p.notices[1].cves.len(), MAX_RECORD_CVES);
    assert_eq!(p.skipped.count, 1);
    assert_eq!(
        p.skipped.listed,
        [("USN-2-1".to_string(), MAX_RECORD_CVES + 1)]
    );
    assert_eq!(p.skipped.code(), Some("too_many_cves"));
    assert_eq!(
        p.skipped.audit_fields(),
        serde_json::json!({"code": "too_many_cves", "count": 1, "kernel": 1, "max_cves": 1024,
                           "notices": [{"id": "USN-2-1", "cves": 1025}]})
    );
    // Its binary is `linux-image-2`: a kernel notice, told as one.
    assert_eq!(p.skipped.kernel, 1);
    assert_eq!(
        p.skipped.journal_text().unwrap(),
        "1 notice(s) skipped: too_many_cves (over 1024 CVEs): USN-2-1 (1025 CVEs); \
         1 of them for the Linux kernel, so kernel fixes may be missing from plans"
    );
    // The feed has the others, the 1024 CVEs in one record.
    let n = usn::normalise(&p.notices, &p.sha256).unwrap();
    let recs: Vec<(&str, usize)> = n
        .feed
        .records
        .iter()
        .map(|r| (r.id.as_str(), r.cves.len()))
        .collect();
    assert_eq!(recs, [("USN-1-1", 3), ("USN-3-1", 1024), ("USN-4-1", 1)]);
    n.feed.encode(pezate_pkgver::Format::Deb).unwrap();
    // Nothing skipped: no code, no line.
    let p = usn::read(&fixture("ubuntu-usn.json")[..], Limits::USN).unwrap();
    assert_eq!(p.skipped, usn::Skipped::default());
    assert_eq!(p.skipped.code(), None);
    assert_eq!(p.skipped.journal_text(), None);
}

#[test]
fn a_skipped_notice_is_still_checked() {
    // Too many CVEs and a bad version: the bad version refuses the file,
    // so a notice is skipped only when nothing else is wrong with it.
    let bad = notice_with_cves(2, 1100).replace("6.8.0-2.1", "1.0 ;rm");
    let r = usn::read(&database(&[notice_with_cves(1, 1), bad])[..], Limits::USN).unwrap_err();
    assert_eq!(
        r.refusal,
        Refusal {
            code: "bad_version",
            notice: Some(1)
        }
    );
    // More entries in `cves` than MAX_CVE_ENTRIES, though fewer CVEs:
    // skipped with the same code and the CVE count.
    let links: Vec<String> = (0..usn::MAX_CVE_ENTRIES)
        .map(|i| format!(r#""https://launchpad.net/bugs/{i}""#))
        .collect();
    let n = format!(
        r#""USN-5-1":{{"cves":["CVE-2026-50001",{}],"timestamp":1,"releases":{{}}}}"#,
        links.join(",")
    );
    let p = usn::read(&database(&[notice_with_cves(1, 1), n])[..], Limits::USN).unwrap();
    assert_eq!(p.notices.len(), 1);
    assert_eq!(p.skipped.listed, [("USN-5-1".to_string(), 1)]);
}

#[test]
fn the_list_of_skipped_notices_is_bounded() {
    let many = usn::MAX_SKIPPED_LISTED + 5;
    // Big ids first in the file: the list is the first in id order.
    let mut notices: Vec<String> = (10..10 + many)
        .rev()
        .map(|i| notice_with_cves(i, 1025 + i))
        .collect();
    notices.push(notice_with_cves(1, 2));
    let p = usn::read(&database(&notices)[..], Limits::USN).unwrap();
    assert_eq!(p.notices.len(), 1);
    assert_eq!(p.skipped.count, many);
    assert_eq!(p.skipped.listed.len(), usn::MAX_SKIPPED_LISTED);
    let want: Vec<(String, usize)> = (10..10 + many)
        .map(|i| (format!("USN-{i}-1"), 1025 + i))
        .take(usn::MAX_SKIPPED_LISTED)
        .collect();
    assert_eq!(p.skipped.listed, want);
    let f = p.skipped.audit_fields();
    assert_eq!(f["count"], many);
    assert_eq!(
        f["notices"].as_array().unwrap().len(),
        usn::MAX_SKIPPED_LISTED
    );
    let line = p.skipped.journal_text().unwrap();
    assert!(
        line.starts_with(
            "21 notice(s) skipped: too_many_cves (over 1024 CVEs): USN-10-1 (1035 CVEs), "
        ),
        "{line}"
    );
    assert!(
        line.ends_with(
            "USN-25-1 (1050 CVEs) and 5 more; 21 of them for the Linux kernel, \
             so kernel fixes may be missing from plans"
        ),
        "{line}"
    );
    assert_eq!(f["kernel"], many);
    // A bad id is never listed as it is.
    let mut s = usn::Skipped::default();
    s.add("not an id", 2000, false);
    assert_eq!(s.listed, [(usn::UNNAMED.to_string(), 2000)]);
    assert_eq!(s.kernel, 0);
}

/// The kernel rule is the name alone: `linux` or `linux-*`, as a source
/// (a key of `sources` or a binary's `source`) or as a binary package.
#[test]
fn a_skipped_kernel_notice_is_counted_by_its_names() {
    for (name, want) in [
        ("linux", true),
        ("linux-aws", true),
        ("linux-image-6.8.0-1-generic", true),
        ("linuxfoo", false),
        ("xlinux", false),
        ("Linux", false),
        ("", false),
    ] {
        assert_eq!(usn::is_kernel_package(name), want, "{name:?}");
    }
    let big = |i: usize, release: &str| {
        let list: Vec<String> = (0..1025)
            .map(|c| format!(r#""CVE-2026-{}""#, 100_000 + i * 10_000 + c))
            .collect();
        format!(
            r#""USN-{i}-1":{{"id":"USN-{i}-1","cves":[{}],"timestamp":1793577600,"releases":{{"noble":{release}}}}}"#,
            list.join(",")
        )
    };
    let bin = |name: &str, source: &str| {
        format!(
            r#"{{"binaries":{{"{name}":{{"pocket":"security","source":"{source}","version":"1.0-1"}}}}}}"#
        )
    };
    let db = database(&[
        // Source `linux-aws` through `sources`.
        big(
            1,
            r#"{"sources":{"linux-aws":{"version":"1.0-1"}},"binaries":{"libexample1":{"pocket":"security","version":"1.0-1"}}}"#,
        ),
        // Source `linux` through a binary's `source`.
        big(2, &bin("libexample2", "linux")),
        // Nothing of the kernel.
        big(3, &bin("libexample3", "example")),
        notice_with_cves(4, 1),
    ]);
    let p = usn::read(&db[..], Limits::USN).unwrap();
    assert_eq!((p.skipped.count, p.skipped.kernel), (3, 2));
    assert_eq!(p.skipped.audit_fields()["kernel"], 2);
    assert!(p
        .skipped
        .journal_text()
        .unwrap()
        .ends_with("; 2 of them for the Linux kernel, so kernel fixes may be missing from plans"));
}
