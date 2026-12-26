// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use super::*;
use crate::report::{parse_pvs, parse_vgs};
use crate::test_data::{anchor, EXEC, LOG, OTHER, PV, ROOT, RUNNER, VG};

const PV2: &str = "Pv0000-0000-0000-0000-0000-0000-000002";

fn vgs(uuids: &[&str]) -> Vec<VgRow> {
    let rows: Vec<String> = uuids
        .iter()
        .map(|u| {
            format!(
                r#"{{"vg_uuid":"{u}", "vg_name":"ubuntu-vg", "vg_free":"7855931392", "vg_size":"18593349632", "vg_extent_size":"4194304"}}"#
            )
        })
        .collect();
    parse_vgs(format!(r#"{{"report":[{{"vg":[{}]}}]}}"#, rows.join(",")).as_bytes()).unwrap()
}

fn pvs(rows: &[(&str, &str, &str)]) -> Vec<PvRow> {
    let rows: Vec<String> = rows
        .iter()
        .map(|(pv, dev, vg)| {
            format!(r#"{{"pv_uuid":"{pv}", "pv_name":"{dev}", "vg_uuid":"{vg}"}}"#)
        })
        .collect();
    parse_pvs(format!(r#"{{"report":[{{"pv":[{}]}}]}}"#, rows.join(",")).as_bytes()).unwrap()
}

#[test]
fn round_trip() {
    let a = anchor();
    let bytes = a.to_bytes().unwrap();
    assert!(bytes.is_ascii() && bytes.ends_with(b"}\n"));
    assert_eq!(parse_anchor(&bytes), Ok(a.clone()));
    assert!(a.is_state_lv(EXEC) && a.is_state_lv(LOG) && a.is_state_lv(RUNNER));
    assert!(!a.is_state_lv(ROOT) && !a.is_state_lv(VG) && !a.is_state_lv(""));
    let text = String::from_utf8(bytes).unwrap();
    // No names, only UUIDs and a time.
    assert!(!text.contains("ubuntu") && !text.contains("/dev"));
}

#[test]
fn malformed_files_are_refused() {
    let good = String::from_utf8(anchor().to_bytes().unwrap()).unwrap();
    assert_eq!(
        parse_anchor(&vec![b' '; MAX_ANCHOR_BYTES + 1]),
        Err(AnchorError::TooLarge)
    );
    let at = anchor().written_at;
    assert!(good.contains(&format!(":{at}}}")));
    assert!(good.contains(&format!(
        r#"{{"exec":"{EXEC}","log":"{LOG}","runner":"{RUNNER}"}}"#
    )));
    for bad in [
        String::new(),
        "{}".to_owned(),
        "[]".to_owned(),
        good.replace("\"written_at\"", "\"written\""),
        good.replacen('{', "{\"name\":\"ubuntu-vg\",", 1),
        good.replace(&format!("\"{ROOT}\""), "7"),
        format!("{good}{good}"),
        // Structures as arrays in field order.
        format!(
            r#"["pezate-lvm-anchor/1","{VG}",["{PV}"],"{ROOT}",{{"exec":"{EXEC}","log":"{LOG}","runner":"{RUNNER}"}},{at}]"#
        ),
        good.replace(
            &format!(r#"{{"exec":"{EXEC}","log":"{LOG}","runner":"{RUNNER}"}}"#),
            &format!(r#"["{EXEC}","{LOG}","{RUNNER}"]"#),
        ),
        // A number written another way.
        good.replace(&format!(":{at}}}"), &format!(":{at}.0}}")),
    ] {
        assert_eq!(
            parse_anchor(bad.as_bytes()),
            Err(AnchorError::Malformed),
            "{bad}"
        );
    }
    for bad in [
        good.replace("pezate-lvm-anchor/1", "pezate-lvm-anchor/2"),
        good.replace(ROOT, "ubuntu-lv"),
        good.replace(VG, ""),
        good.replace(&format!("[\"{PV}\"]"), "[]"),
        // The root LV as a state volume, and a PV named twice.
        good.replace(EXEC, ROOT),
        good.replace(LOG, RUNNER),
        good.replace(&format!("[\"{PV}\"]"), &format!("[\"{PV}\",\"{PV}\"]")),
    ] {
        assert_eq!(
            parse_anchor(bad.as_bytes()),
            Err(AnchorError::BadValue),
            "{bad}"
        );
        assert_eq!(AnchorError::BadValue.code(), "lvm_anchor_mismatch");
    }
    let mut many = anchor();
    many.pv_uuids = (0..9)
        .map(|i| format!("Pv0000-0000-0000-0000-0000-0000-00000{i}"))
        .collect();
    assert_eq!(many.validate(), Err(AnchorError::BadValue));
    many.pv_uuids.pop();
    assert_eq!(many.validate(), Ok(()));
    assert_eq!(parse_anchor(&many.to_bytes().unwrap()), Ok(many));
}

#[test]
fn reports_must_show_the_recorded_group_and_volumes() {
    let a = anchor();
    let one = pvs(&[(PV, "/dev/vda3", VG)]);
    let vg = vgs(&[VG]);
    assert_eq!(a.check(&vg, &one).unwrap().free, 7_855_931_392);

    // The tools exit 0 with empty reports for devices that hold nothing.
    assert_eq!(a.check(&[], &[]), Err(AnchorError::Mismatch));
    assert_eq!(a.check(&vg, &[]), Err(AnchorError::Mismatch));
    assert_eq!(a.check(&[], &one), Err(AnchorError::Mismatch));
    // Another group, or a second one.
    assert_eq!(a.check(&vgs(&[OTHER]), &one), Err(AnchorError::Mismatch));
    assert_eq!(
        a.check(&vgs(&[VG, OTHER]), &one),
        Err(AnchorError::Mismatch)
    );
    // Another, an extra or a missing physical volume.
    let other = pvs(&[(PV2, "/dev/vda3", VG)]);
    assert_eq!(a.check(&vg, &other), Err(AnchorError::Mismatch));
    let extra = pvs(&[(PV, "/dev/vda3", VG), (PV2, "/dev/vdb1", VG)]);
    assert_eq!(a.check(&vg, &extra), Err(AnchorError::Mismatch));
    // The recorded volume in another group.
    let moved = pvs(&[(PV, "/dev/vda3", OTHER)]);
    assert_eq!(a.check(&vg, &moved), Err(AnchorError::Mismatch));
    assert_eq!(AnchorError::Mismatch.code(), "lvm_anchor_mismatch");
}

#[test]
fn several_physical_volumes_in_any_order() {
    let mut a = anchor();
    a.pv_uuids.push(PV2.to_owned());
    let vg = vgs(&[VG]);
    let both = pvs(&[(PV2, "/dev/vdb1", VG), (PV, "/dev/vda3", VG)]);
    assert!(a.check(&vg, &both).is_ok());
    assert_eq!(
        a.check(&vg, &pvs(&[(PV, "/dev/vda3", VG)])),
        Err(AnchorError::Mismatch)
    );
}

#[test]
fn a_recorded_volume_on_two_devices_is_a_duplicate() {
    let a = anchor();
    let vg = vgs(&[VG]);
    let twice = pvs(&[(PV, "/dev/vda3", VG), (PV, "/dev/vdb3", VG)]);
    let err = a.check(&vg, &twice).unwrap_err();
    assert_eq!(err, AnchorError::DuplicatePv);
    assert_eq!(err.code(), "lvm_duplicate_pv");
    // Named even when the group does not match either.
    assert_eq!(a.check(&[], &twice), Err(AnchorError::DuplicatePv));
    // A foreign volume shown twice is a mismatch, not our duplicate.
    let foreign = pvs(&[
        (PV, "/dev/vda3", VG),
        (PV2, "/dev/vdb1", VG),
        (PV2, "/dev/vdc1", VG),
    ]);
    assert_eq!(a.check(&vg, &foreign), Err(AnchorError::Mismatch));
}
