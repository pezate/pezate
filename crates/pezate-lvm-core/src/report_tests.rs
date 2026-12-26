// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use super::*;
use crate::attr::Shape;
use crate::test_data::{
    lv_json, lvs, lvs_doc, lvs_invalidated, lvs_merging, lvs_plain, lvs_taken, lvs_waiting,
    root_json, snap_json, OTHER, OTHER_SNAP, ROOT, SNAP, SNAP_NAME, VG,
};

fn dev(major: u32, minor: u32) -> Option<DevNo> {
    Some(DevNo { major, minor })
}

/// One row with one field replaced.
fn with(field: &str, value: &str) -> String {
    let row = root_json("-wi-ao----", "");
    let start = row.find(&format!("\"{field}\":\"")).unwrap() + field.len() + 4;
    let end = start + row[start..].find('"').unwrap();
    lvs_doc(&[format!("{}{}{}", &row[..start], value, &row[end..])])
}

#[test]
fn the_fields_asked_match_the_fields_read() {
    let row = root_json("-wi-ao----", "");
    let mut at = 0;
    for field in LVS_FIELDS {
        let found = row[at..].find(&format!("\"{field}\":")).unwrap();
        at += found + 1;
    }
    assert_eq!(row.matches("\":\"").count(), LVS_FIELDS.len());
    assert_eq!(VGS_FIELDS.len(), 5);
    assert_eq!(PVS_FIELDS.len(), 3);
}

#[test]
fn a_root_lv_alone() {
    let rows = lvs_plain();
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r.uuid, ROOT);
    assert_eq!(r.name, "ubuntu-lv");
    assert!(!r.hidden);
    assert_eq!(r.vg_name, "ubuntu-vg");
    assert_eq!(r.vg_uuid, VG);
    assert_eq!(r.attr.as_str(), "-wi-ao----");
    assert_eq!(r.attr.shape(), Shape::Thick);
    assert_eq!(r.size, 10_737_418_240);
    assert_eq!(r.origin, None);
    assert_eq!(r.origin_uuid, None);
    assert_eq!(r.snap_percent, None);
    assert_eq!(r.kernel_dev, dev(252, 0));
    // Not a snapshot: the tools say `unknown`, which is not `invalid`.
    assert_eq!(r.snapshot_invalid, Flag::Unknown);
    assert_eq!(r.merge_failed, Flag::Unknown);
    assert!(!r.merging && !r.is_invalid() && !r.merge_failed());
    assert_eq!(r.roles, ["public"]);
}

#[test]
fn a_snapshot_before_and_after_the_merge_request() {
    let rows = lvs_taken();
    let s = lv_by_uuid(&rows, SNAP).unwrap();
    assert_eq!(s.name, SNAP_NAME);
    assert!(!s.hidden && !s.merging && !s.is_invalid());
    assert_eq!(s.origin.as_deref(), Some("ubuntu-lv"));
    assert_eq!(s.origin_uuid.as_deref(), Some(ROOT));
    assert_eq!(s.snap_percent, Some(1964));
    assert_eq!(s.snapshot_invalid, Flag::No);
    assert_eq!(s.merge_failed, Flag::No);
    assert_eq!(s.roles, ["public", "snapshot", "thicksnapshot"]);
    let o = lv_by_uuid(&rows, ROOT).unwrap();
    assert!(!o.merging && !o.attr.is_merging_origin());
    assert_eq!(o.roles, ["public", "origin", "thickorigin"]);

    // Requested: the snapshot becomes a hidden LV, name in brackets.
    let rows = lvs_waiting();
    let s = lv_by_uuid(&rows, SNAP).unwrap();
    assert_eq!(s.name, SNAP_NAME);
    assert!(s.hidden && s.merging && s.attr.is_merging_snapshot() && !s.is_invalid());
    let o = lv_by_uuid(&rows, ROOT).unwrap();
    assert!(o.merging && o.attr.is_merging_origin());

    // Data merged: usage exactly zero, still listed.
    let rows = lvs_merging("0.00");
    assert_eq!(lv_by_uuid(&rows, SNAP).unwrap().snap_percent, Some(0));

    // Overflowed after the request: invalid, never "merge failed".
    let rows = lvs_invalidated();
    let s = lv_by_uuid(&rows, SNAP).unwrap();
    assert!(s.hidden && s.merging && s.is_invalid() && !s.merge_failed());
    assert_eq!(s.snapshot_invalid, Flag::Yes);
    assert_eq!(s.snap_percent, Some(10_000));
    let o = lv_by_uuid(&rows, ROOT).unwrap();
    assert!(o.attr.is_invalid() && o.merging);
    assert_eq!(o.snapshot_invalid, Flag::Unknown);
}

#[test]
fn inactive_volumes_have_no_device_number() {
    let rows = lvs(&[lv_json(
        "[k_s]",
        SNAP,
        "Swi---s---",
        ("k_o", ROOT),
        "",
        ("-1", "-1"),
        "unknown",
        "merging",
        "public,snapshot,thicksnapshot",
    )]);
    assert_eq!(rows[0].kernel_dev, None);
    assert_eq!(rows[0].snap_percent, None);
    assert!(rows[0].hidden && rows[0].merging && !rows[0].is_invalid());
}

/// The root LV is found by device number. A merging snapshot shares
/// the number of its origin; names full of hyphens are never split.
#[test]
fn lookup_by_device_number() {
    let rows = lvs_merging("14.61");
    assert_eq!(
        lv_by_kernel_dev(
            &rows,
            DevNo {
                major: 252,
                minor: 0
            }
        )
        .unwrap()
        .uuid,
        ROOT
    );
    assert!(lv_by_kernel_dev(
        &rows,
        DevNo {
            major: 252,
            minor: 3
        }
    )
    .is_none());
    assert!(lv_by_kernel_dev(
        &rows,
        DevNo {
            major: 253,
            minor: 0
        }
    )
    .is_none());

    let hyphens = lv_json(
        "a--b-c-",
        OTHER,
        "-wi-ao----",
        ("", ""),
        "",
        ("252", "7"),
        "unknown",
        "",
        "public",
    )
    .replace("ubuntu-vg", "x-y--z-");
    let rows = lvs(&[root_json("-wi-ao----", ""), hyphens]);
    let found = lv_by_kernel_dev(
        &rows,
        DevNo {
            major: 252,
            minor: 7,
        },
    )
    .unwrap();
    assert_eq!(
        (found.vg_name.as_str(), found.name.as_str()),
        ("x-y--z-", "a--b-c-")
    );

    // Two visible rows with one number: no answer.
    let twin = lv_json(
        "twin",
        OTHER,
        "-wi-ao----",
        ("", ""),
        "",
        ("252", "0"),
        "unknown",
        "",
        "public",
    );
    let rows = lvs(&[root_json("-wi-ao----", ""), twin]);
    assert!(lv_by_kernel_dev(
        &rows,
        DevNo {
            major: 252,
            minor: 0
        }
    )
    .is_none());
}

#[test]
fn snapshots_of_an_origin() {
    let foreign = lv_json(
        "nightly",
        OTHER_SNAP,
        "swi-a-s---",
        ("ubuntu-lv", ROOT),
        "3.10",
        ("252", "5"),
        "",
        "",
        "public,snapshot,thicksnapshot",
    );
    let elsewhere = lv_json(
        "data_snap",
        "Dsnp00-0000-0000-0000-0000-0000-000001",
        "swi-a-s---",
        ("data", OTHER),
        "0.01",
        ("252", "9"),
        "",
        "",
        "public,snapshot,thicksnapshot",
    );
    let rows = lvs(&[
        snap_json(false, "swi-a-s---", "0.01", ""),
        foreign,
        elsewhere,
        root_json("owi-aos---", ""),
    ]);
    let uuids: Vec<&str> = snapshots_of(&rows, ROOT)
        .iter()
        .map(|r| r.uuid.as_str())
        .collect();
    assert_eq!(uuids, [SNAP, OTHER_SNAP]);
    assert_eq!(snapshots_of(&rows, OTHER).len(), 1);
    assert!(snapshots_of(&rows, VG).is_empty());
    assert!(snapshots_of(&lvs_plain(), ROOT).is_empty());
}

/// Layouts the backend refuses: a thin root in its pool, and a raid1
/// root with its images. Written from lvs(8).
#[test]
fn thin_and_raid_layouts() {
    let u = |n: u32| format!("Lv0000-0000-0000-0000-0000-0000-{n:06}");
    let row = |name: &str, n: u32, attr: &str, role: &str, dev: &str| {
        lv_json(
            name,
            &u(n),
            attr,
            ("", ""),
            "",
            ("252", dev),
            "unknown",
            "",
            role,
        )
    };
    let rows = lvs(&[
        row("root", 1, "Vwi-aotz--", "public", "4"),
        row("pool0", 2, "twi-aotz--", "private", "3"),
        row(
            "[pool0_tdata]",
            3,
            "Twi-ao----",
            "private,thin,pool,data",
            "1",
        ),
        row(
            "[pool0_tmeta]",
            4,
            "ewi-ao----",
            "private,thin,pool,metadata",
            "0",
        ),
        row(
            "[lvol0_pmspare]",
            5,
            "ewi-------",
            "private,pool,spare",
            "-1",
        )
        .replace("\"252\"", "\"-1\""),
    ]);
    assert_eq!(rows[0].attr.shape(), Shape::Thin);
    assert_eq!(rows[1].attr.shape(), Shape::Thin);
    assert!(rows[2].hidden && rows[3].hidden && rows[4].hidden);
    assert_eq!(rows[2].name, "pool0_tdata");
    assert_eq!(rows[4].kernel_dev, None);

    let rows = lvs(&[
        row("root", 1, "rwi-aor---", "public", "4"),
        row(
            "[root_rimage_0]",
            2,
            "iwi-aor---",
            "private,raid,image",
            "1",
        ),
        row(
            "[root_rimage_1]",
            3,
            "iwi-aor---",
            "private,raid,image",
            "3",
        ),
        row(
            "[root_rmeta_0]",
            4,
            "ewi-aor---",
            "private,raid,metadata",
            "0",
        ),
        row(
            "[root_rmeta_1]",
            5,
            "ewi-aor---",
            "private,raid,metadata",
            "2",
        ),
    ]);
    assert_eq!(rows[0].attr.shape(), Shape::Unsupported);
    assert_eq!(
        lv_by_kernel_dev(
            &rows,
            DevNo {
                major: 252,
                minor: 4
            }
        )
        .unwrap()
        .name,
        "root"
    );
}

/// The tools exit 0 with no rows when the devices hold no volume
/// group: an empty report is read, and the caller decides on it.
#[test]
fn empty_reports() {
    assert_eq!(parse_lvs(lvs_doc(&[]).as_bytes()), Ok(vec![]));
    assert_eq!(parse_lvs(br#"{"report":[{"lv":[]}]}"#), Ok(vec![]));
    assert_eq!(parse_vgs(br#"{"report":[{"vg":[]}]}"#), Ok(vec![]));
    assert_eq!(parse_pvs(br#"{"report":[{"pv":[]}]}"#), Ok(vec![]));
}

#[test]
fn reports_have_bounds() {
    let row = |n: usize| {
        lv_json(
            &format!("lv{n}"),
            &format!("Lv0000-0000-0000-0000-0000-0000-{n:06}"),
            "-wi-a-----",
            ("", ""),
            "",
            ("-1", "-1"),
            "unknown",
            "",
            "public",
        )
    };
    let compact = |n: usize| {
        let rows: Vec<String> = (0..n).map(row).collect();
        format!(r#"{{"report":[{{"lv":[{}]}}]}}"#, rows.join(",")).replace(", ", ",")
    };
    let most = compact(MAX_ROWS);
    assert!(most.len() <= MAX_REPORT_BYTES);
    assert_eq!(parse_lvs(most.as_bytes()).unwrap().len(), MAX_ROWS);
    let err = parse_lvs(compact(MAX_ROWS + 1).as_bytes()).unwrap_err();
    assert_eq!(err, ReportError::TooManyRows);
    assert_eq!(err.code(), "lvm_report_invalid");

    // Size is looked at before anything is parsed.
    let mut big = lvs_doc(&[root_json("-wi-ao----", "")]).into_bytes();
    big.resize(MAX_REPORT_BYTES, b' ');
    assert_eq!(parse_lvs(&big).unwrap().len(), 1);
    big.push(b' ');
    assert_eq!(parse_lvs(&big), Err(ReportError::TooLarge));
    assert_eq!(parse_vgs(&big), Err(ReportError::TooLarge));
    assert_eq!(parse_pvs(&big), Err(ReportError::TooLarge));
    assert_eq!(
        parse_lvs(&vec![b'['; MAX_REPORT_BYTES + 1]),
        Err(ReportError::TooLarge)
    );
    // Deep nesting ends in a refusal, not a crash.
    assert_eq!(
        parse_lvs(&vec![b'['; MAX_REPORT_BYTES]),
        Err(ReportError::Malformed)
    );
}

#[test]
fn unexpected_documents_are_refused() {
    let row = root_json("-wi-ao----", "");
    let good = lvs_doc(std::slice::from_ref(&row));
    assert!(parse_lvs(good.as_bytes()).is_ok());
    for bad in [
        String::new(),
        "null".to_owned(),
        "[]".to_owned(),
        "{}".to_owned(),
        r#"{"report":[]}"#.to_owned(),
        r#"{"report":{}}"#.to_owned(),
        r#"{"report":[{}]}"#.to_owned(),
        r#"{"report":[{"lv":{}}]}"#.to_owned(),
        // Another section, two sections, a second kind in one section.
        r#"{"report":[{"vg":[]}]}"#.to_owned(),
        r#"{"report":[{"lv":[]},{"lv":[]}]}"#.to_owned(),
        r#"{"report":[{"lv":[],"vg":[]}]}"#.to_owned(),
        // A key beside the report.
        r#"{"report":[{"lv":[]}],"log":[]}"#.to_owned(),
        // Text around the document.
        format!("{good}{good}"),
        format!("  WARNING: something\n{good}"),
        good.replacen('{', "", 1),
        // A field not asked for, a field missing, a field twice.
        good.replace("\"lv_role\"", "\"lv_tags\""),
        good.replace(", \"lv_role\":\"public\"", ""),
        good.replace(
            "\"lv_role\":\"public\"",
            "\"lv_role\":\"public\", \"lv_role\":\"public\"",
        ),
        good.replace(
            "\"lv_role\":\"public\"",
            "\"lv_role\":\"public\", \"devid\":\"\"",
        ),
        // Rows or sections given as arrays in field order.
        r#"{"report":[{"lv":[["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p"]]}]}"#
            .to_owned(),
        format!(r#"{{"report":[[[{row}]]]}}"#),
        format!(r#"[[{{"lv":[{row}]}}]]"#),
        // Values that are not strings.
        good.replace("\"10737418240\"", "10737418240"),
        good.replace("\"lv_merging\":\"\"", "\"lv_merging\":null"),
        good.replace("\"lv_merging\":\"\"", "\"lv_merging\":false"),
        good.replace("\"public\"", "[\"public\"]"),
        // A lone surrogate escape.
        good.replace("ubuntu-lv", "ubuntu\u{fffd}lv")
            .replace('\u{fffd}', "\\ud800"),
    ] {
        assert_eq!(
            parse_lvs(bad.as_bytes()),
            Err(ReportError::Malformed),
            "{bad}"
        );
    }
    let mut raw = good.clone().into_bytes();
    let at = good.find("ubuntu-lv").unwrap();
    raw[at] = 0xff;
    assert_eq!(parse_lvs(&raw), Err(ReportError::Malformed));
    // The other reports refuse a report of the wrong kind too.
    assert_eq!(parse_vgs(good.as_bytes()), Err(ReportError::Malformed));
    assert_eq!(parse_pvs(good.as_bytes()), Err(ReportError::Malformed));
}

#[test]
fn unexpected_values_are_refused() {
    for (field, value) in [
        ("lv_uuid", ""),
        ("lv_uuid", "ubuntu-lv"),
        ("lv_uuid", "Root00000000000000000000000000001"),
        ("lv_name", ""),
        ("lv_name", "-lvol1"),
        ("lv_name", "[ubuntu-lv"),
        ("lv_name", "ubuntu lv"),
        ("lv_name", "ubuntu-vg/ubuntu-lv"),
        ("lv_name", "[]"),
        ("vg_name", ""),
        ("vg_name", "-vg"),
        ("vg_name", "[ubuntu-vg]"),
        ("vg_name", ".."),
        ("vg_uuid", ""),
        ("vg_uuid", "ubuntu-vg"),
        ("lv_attr", ""),
        ("lv_attr", "-wi-ao---"),
        ("lv_attr", "-wi-ao-----"),
        ("lv_attr", "-wi-ao---1"),
        ("lv_size", ""),
        ("lv_size", "10.00g"),
        ("lv_size", "10737418240B"),
        ("lv_size", "-1"),
        ("lv_size", "+1"),
        ("lv_size", "010"),
        ("lv_size", " 10"),
        ("lv_size", "1e3"),
        ("lv_size", "18446744073709551616"),
        ("lv_size", "184467440737095516150"),
        ("origin", "-x"),
        ("origin", "a b"),
        ("origin", "[a"),
        ("origin_uuid", "ubuntu-lv"),
        ("snap_percent", "0"),
        ("snap_percent", "0.0"),
        ("snap_percent", "0.000"),
        ("snap_percent", ".00"),
        ("snap_percent", "00.00"),
        ("snap_percent", "100.01"),
        ("snap_percent", "101.00"),
        ("snap_percent", "1000.00"),
        ("snap_percent", "-0.00"),
        ("snap_percent", "1,00"),
        ("snap_percent", "1e-2"),
        ("snap_percent", "NaN"),
        ("lv_kernel_major", "-1"),
        ("lv_kernel_minor", "-1"),
        ("lv_kernel_major", ""),
        ("lv_kernel_minor", "-2"),
        ("lv_kernel_minor", "4294967296"),
        ("lv_kernel_major", "0x10"),
        ("lv_snapshot_invalid", "invalid"),
        ("lv_snapshot_invalid", "1"),
        ("lv_snapshot_invalid", "Unknown"),
        ("lv_merging", "unknown"),
        ("lv_merging", "1"),
        ("lv_merging", "Merging"),
        ("lv_merge_failed", "1"),
        ("lv_merge_failed", "Merge Failed"),
        ("lv_role", "public,"),
        ("lv_role", ",public"),
        ("lv_role", "public, origin"),
        ("lv_role", "Public"),
        ("lv_layout", "linear,"),
        ("lv_layout", "Linear"),
        ("lv_layout", "_linear"),
        ("lv_role", "public_"),
        ("lv_layout", "raid, raid1"),
        ("lv_layout", "unknown layout"),
    ] {
        assert_eq!(
            parse_lvs(with(field, value).as_bytes()),
            Err(ReportError::BadValue(field)),
            "{field}={value:?}"
        );
    }
    // The same edits with good values pass.
    for (field, value) in [
        ("lv_size", "0"),
        ("lv_size", "18446744073709551615"),
        ("snap_percent", "0.00"),
        ("snap_percent", "100.00"),
        ("snap_percent", "23.60"),
        ("lv_kernel_minor", "4294967295"),
        ("lv_role", ""),
        ("origin", "[hidden_origin]"),
    ] {
        assert!(
            parse_lvs(with(field, value).as_bytes()).is_ok(),
            "{field}={value}"
        );
    }
}

/// The word for a failed merge was never seen on a test machine, so
/// any lowercase word but `unknown` counts as one.
#[test]
fn a_failed_merge_counts_when_it_shows() {
    for word in ["merge failed", "failed"] {
        let rows = parse_lvs(with("lv_merge_failed", word).as_bytes()).unwrap();
        assert_eq!(rows[0].merge_failed, Flag::Yes);
        assert!(rows[0].merge_failed());
    }
    let rows = lvs(&[snap_json(true, "Swi-m-s---", "40.00", "merging")]);
    assert!(rows[0].merge_failed() && !rows[0].is_invalid());
    let rows = lvs(&[snap_json(true, "Swi-M-s---", "40.00", "merging")]);
    assert!(rows[0].merge_failed());
}

#[test]
fn two_rows_with_one_uuid_are_refused() {
    let doc = lvs_doc(&[root_json("-wi-ao----", ""), root_json("-wi-ao----", "")]);
    assert_eq!(parse_lvs(doc.as_bytes()), Err(ReportError::DuplicateUuid));
}

#[test]
fn percentages_are_read_as_text() {
    for (s, want) in [
        ("0.00", Some(0)),
        ("0.01", Some(1)),
        ("10.72", Some(1072)),
        ("19.64", Some(1964)),
        ("23.60", Some(2360)),
        ("99.99", Some(9999)),
        ("100.00", Some(10_000)),
        ("", None),
        ("0", None),
        ("0.0", None),
        ("0.001", None),
        ("100.01", None),
        ("0.00 ", None),
        ("+0.00", None),
    ] {
        assert_eq!(percent_hundredths(s), want, "{s:?}");
    }
}

/// The recorded default install: one group of 17.32 GiB with 7.32 GiB
/// free and 4 MiB extents.
#[test]
fn vgs_rows() {
    let doc = format!(
        "  {{\n      \"report\": [\n          {{\n              \"vg\": [\n                  {{\"vg_uuid\":\"{VG}\", \"vg_name\":\"ubuntu-vg\", \"vg_free\":\"7855931392\", \"vg_size\":\"18593349632\", \"vg_extent_size\":\"4194304\"}}\n              ]\n          }}\n      ]\n  }}\n"
    );
    let rows = parse_vgs(doc.as_bytes()).unwrap();
    assert_eq!(
        rows,
        [VgRow {
            uuid: VG.to_owned(),
            vg_name: "ubuntu-vg".to_owned(),
            free: 7_855_931_392,
            size: 18_593_349_632,
            extent_size: 4_194_304,
        }]
    );
    for (from, to, field) in [
        ("\"4194304\"", "\"0\"", "vg_extent_size"),
        ("\"4194304\"", "\"4.00m\"", "vg_extent_size"),
        ("\"7855931392\"", "\"18593349633\"", "vg_free"),
        ("\"7855931392\"", "\"\"", "vg_free"),
        ("\"18593349632\"", "\"17.32g\"", "vg_size"),
        (VG, "ubuntu-vg", "vg_uuid"),
        ("\"ubuntu-vg\"", "\"-vg\"", "vg_name"),
        ("\"ubuntu-vg\"", "\"\"", "vg_name"),
    ] {
        assert_eq!(
            parse_vgs(doc.replace(from, to).as_bytes()),
            Err(ReportError::BadValue(field)),
            "{to}"
        );
    }
    for bad in [
        doc.replace("\"vg_extent_size\"", "\"vg_tags\""),
        doc.replace("\"4194304\"", "4194304"),
        doc.replace("\"vg\"", "\"lv\""),
    ] {
        assert_eq!(parse_vgs(bad.as_bytes()), Err(ReportError::Malformed));
    }
    let two = format!(
        r#"{{"report":[{{"vg":[{0},{0}]}}]}}"#,
        format_args!(
            r#"{{"vg_uuid":"{VG}","vg_name":"vg0","vg_free":"0","vg_size":"1","vg_extent_size":"1"}}"#
        )
    );
    assert_eq!(parse_vgs(two.as_bytes()), Err(ReportError::DuplicateUuid));
}

#[test]
fn pvs_rows() {
    let pv = "Pv0000-0000-0000-0000-0000-0000-000001";
    let doc = |name: &str| {
        format!(
            r#"{{"report":[{{"pv":[{{"pv_uuid":"{pv}", "pv_name":"{name}", "vg_uuid":"{VG}"}}]}}]}}"#
        )
    };
    for name in [
        "/dev/vda3",
        "/dev/sda",
        "/dev/nvme0n1p3",
        "/dev/loop0",
        "/dev/mapper/luks-0b7c1a9e",
        "/dev/disk/by-id/lvm-pv-uuid-Pv0000-0000-0000-0000-0000-0000-000001",
        "/dev/md127",
    ] {
        let rows = parse_pvs(doc(name).as_bytes()).unwrap();
        assert_eq!(rows[0].name, name);
        assert_eq!(rows[0].uuid, pv);
        assert_eq!(rows[0].vg_uuid, VG);
        assert!(is_device_path(name));
    }
    for name in [
        "",
        "vda3",
        "/dev/",
        "/dev",
        "/dev//vda3",
        "/dev/../etc/passwd",
        "/dev/./vda3",
        "/dev/vda3/",
        "/dev/vda 3",
        "/tmp/vda3",
        "[unknown]",
        "--devices",
        "/dev/vda3\\n",
    ] {
        assert_eq!(
            parse_pvs(doc(name).as_bytes()),
            Err(ReportError::BadValue("pv_name")),
            "{name:?}"
        );
    }
    assert!(!is_device_path(&format!(
        "/dev/{}",
        "a".repeat(MAX_PV_NAME)
    )));
    for (from, field) in [(pv, "pv_uuid"), (VG, "vg_uuid")] {
        assert_eq!(
            parse_pvs(doc("/dev/vda3").replace(from, "").as_bytes()),
            Err(ReportError::BadValue(field))
        );
    }
    // A copied disk shows as two rows with one UUID; that is read, and
    // refused by the anchor check under its own name.
    let twice = format!(
        r#"{{"report":[{{"pv":[{0},{1}]}}]}}"#,
        format_args!(r#"{{"pv_uuid":"{pv}","pv_name":"/dev/vda3","vg_uuid":"{VG}"}}"#),
        format_args!(r#"{{"pv_uuid":"{pv}","pv_name":"/dev/vdb3","vg_uuid":"{VG}"}}"#)
    );
    assert_eq!(parse_pvs(twice.as_bytes()).unwrap().len(), 2);
}

/// The root LV is taken only as a plain LV or an origin of thick
/// snapshots laid out as the one word `linear`.
#[test]
fn only_a_linear_root_is_supported() {
    let layout = |row: String, words: &str| {
        let good = "\"lv_layout\":\"linear\"";
        assert!(row.contains(good));
        row.replace(good, &format!("\"lv_layout\":\"{words}\""))
    };
    let one = |row: String| lvs(&[row]).remove(0);
    // As recorded: alone, with a snapshot, and while a merge waits.
    for (attr, merging) in [
        ("-wi-ao----", ""),
        ("owi-aos---", ""),
        ("Owi-aos---", "merging"),
    ] {
        let root = one(root_json(attr, merging));
        assert_eq!(root.layout, ["linear"]);
        assert_eq!(root.root_supported(), Ok(()), "{attr}");
    }
    // Any other layout word, more than one word, or none.
    for words in [
        "",
        "striped",
        "mirror",
        "raid,raid1",
        "raid,raid5,raid5_ls",
        "cache",
        "writecache",
        "vdo",
        "linear,linear",
        "linear,striped",
        "linear2",
        "integrity",
    ] {
        let root = one(layout(root_json("-wi-ao----", ""), words));
        assert_eq!(
            root.root_supported(),
            Err(RootRefusal::LayoutUnsupported),
            "{words:?}"
        );
    }
    // Thin, by the layout word or by the attributes.
    for (attr, words) in [
        ("Vwi-aotz--", "thin,sparse"),
        ("Vwi-aotz--", "linear"),
        ("-wi-ao----", "thin,sparse"),
        ("twi-aotz--", "thin,pool"),
    ] {
        let root = one(layout(root_json(attr, ""), words));
        assert_eq!(
            root.root_supported(),
            Err(RootRefusal::Thin),
            "{attr} {words}"
        );
    }
    // Attributes of another kind under the word linear.
    for attr in ["rwi-aor---", "mwi-aom---", "Cwi-aoC---", "swi-a-s---"] {
        let root = one(layout(root_json(attr, ""), "linear"));
        assert_eq!(
            root.root_supported(),
            Err(RootRefusal::LayoutUnsupported),
            "{attr}"
        );
    }
    // A hidden LV.
    let hidden = one(root_json("-wi-ao----", "").replace("\"ubuntu-lv\"", "\"[ubuntu-lv]\""));
    assert_eq!(hidden.root_supported(), Err(RootRefusal::LayoutUnsupported));
    assert_eq!(RootRefusal::Thin.code(), "lvm_root_thin");
    assert_eq!(
        RootRefusal::LayoutUnsupported.code(),
        "lvm_root_layout_unsupported"
    );
}
