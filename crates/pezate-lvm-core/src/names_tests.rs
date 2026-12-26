// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use super::*;

const VG: &str = "EbjUVg-1Vd1-MLob-qJk6-2fl5-WSNn-GjuYdU";
const LV: &str = "KEoW7d-XdLh-Wyiy-mAnl-3wPU-o8uV-deZ9WM";

#[test]
fn names_follow_the_manual() {
    for ok in [
        "ubuntu-vg",
        "ubuntu-lv",
        "root",
        "a",
        "A+b_c.d-e",
        "a--b---c-",
        "...",
        "pezate_snap_00c0ffee",
    ] {
        assert!(is_lvm_name(ok), "{ok}");
        assert!(is_lv_name(ok), "{ok}");
    }
    for bad in [
        "",
        ".",
        "..",
        "-a",
        "--poll",
        "a b",
        "a/b",
        "vg/lv",
        "a\n",
        "a\0",
        "[a]",
        "a:b",
        "a@b",
        "a,b",
        "a=b",
        "caf\u{e9}",
    ] {
        assert!(!is_lvm_name(bad), "{bad:?}");
        assert!(!is_lv_name(bad), "{bad:?}");
    }
    assert!(is_lvm_name(&"a".repeat(MAX_NAME)));
    assert!(!is_lvm_name(&"a".repeat(MAX_NAME + 1)));
}

#[test]
fn reserved_lv_names_are_internal_only() {
    for internal in [
        "snapshot",
        "pvmove",
        "pool_tdata",
        "pool_tmeta",
        "lv_rimage_0",
        "lv_rmeta_1",
        "lv_mimage_0",
        "lv_mlog",
        "lvol0_pmspare",
        "c_cdata",
        "c_cmeta",
        "lv_corig",
        "lv_iorig",
        "v_vdata",
        "lv_vorigin",
        "lv_wcorig",
    ] {
        assert!(is_lvm_name(internal), "{internal}");
        assert!(!is_lv_name(internal), "{internal}");
    }
    assert!(is_lv_name("snapshot1"));
    assert!(is_lv_name("pvmove0"));
}

#[test]
fn uuids_have_seven_groups() {
    assert!(is_lvm_uuid(VG));
    assert!(is_lvm_uuid(LV));
    assert!(is_lvm_uuid("vcK7pB-B46j-PIIk-hEyN-Ni96-SNLx-Cidgk0"));
    for bad in [
        "",
        "EbjUVg1Vd1MLobqJk62fl5WSNnGjuYdU",
        "EbjUVg-1Vd1-MLob-qJk6-2fl5-WSNn-GjuYd",
        "EbjUVg-1Vd1-MLob-qJk6-2fl5-WSNn-GjuYdUx",
        "EbjUVg-1Vd1-MLob-qJk6-2fl5-WSNn-GjuYdU-",
        "EbjUVg-1Vd1-MLob-qJk6-2fl5-WSNn-GjuYdU-abcd",
        "EbjUV-g1Vd1-MLob-qJk6-2fl5-WSNn-GjuYdU",
        "EbjUV_-1Vd1-MLob-qJk6-2fl5-WSNn-GjuYdU",
        "EbjUVg-1Vd1-MLob-qJk6-2fl5-WSNn-GjuYd\n",
        " EbjUVg-1Vd1-MLob-qJk6-2fl5-WSNn-GjuYdU",
    ] {
        assert!(!is_lvm_uuid(bad), "{bad:?}");
    }
}

#[test]
fn brackets_mark_hidden_lvs() {
    assert_eq!(strip_hidden("c2snap"), Some(("c2snap", false)));
    assert_eq!(strip_hidden("[c2snap]"), Some(("c2snap", true)));
    assert_eq!(strip_hidden("[v_s]"), Some(("v_s", true)));
    assert_eq!(strip_hidden(""), Some(("", false)));
    assert_eq!(strip_hidden("[]"), Some(("", true)));
    for bad in ["[a", "a]", "[[a]]", "[a]]", "a[b]", "[a][b]", "]a["] {
        assert_eq!(strip_hidden(bad), None, "{bad}");
    }
}

#[test]
fn snapshot_names_carry_eight_hex_digits() {
    assert_eq!(snapshot_name([0, 0xc0, 0xff, 0xee]), "pezate_snap_00c0ffee");
    assert_eq!(snapshot_name([0xff; 4]), "pezate_snap_ffffffff");
    assert!(is_snapshot_name("pezate_snap_00c0ffee"));
    assert!(is_lv_name(&snapshot_name([1, 2, 3, 4])));
    for bad in [
        "pezate_snap_",
        "pezate_snap_00c0ffe",
        "pezate_snap_00c0ffee0",
        "pezate_snap_00C0FFEE",
        "pezate_snap_00c0ffeg",
        "pezate-snap-00c0ffee",
        "c2snap",
    ] {
        assert!(!is_snapshot_name(bad), "{bad}");
    }
}

#[test]
fn dm_uuid_needs_prefix_length_and_suffix() {
    let ids = "EbjUVg1Vd1MLobqJk62fl5WSNnGjuYdUKEoW7dXdLhWyiymAnl3wPUo8uVdeZ9WM";
    let top = parse_dm_uuid(&format!("LVM-{ids}")).unwrap();
    assert_eq!(top.vg_uuid, VG);
    assert_eq!(top.lv_uuid, LV);
    assert_eq!(top.layer, DmLayer::Top);
    assert_eq!(parse_dm_uuid(&format!("LVM-{ids}\n")), Some(top));
    assert_eq!(
        parse_dm_uuid(&format!("LVM-{ids}-real")).unwrap().layer,
        DmLayer::Real
    );
    assert_eq!(
        parse_dm_uuid(&format!("LVM-{ids}-cow\n")).unwrap().layer,
        DmLayer::Cow
    );
    for bad in [
        String::new(),
        "LVM-".to_owned(),
        ids.to_owned(),
        format!("lvm-{ids}"),
        format!("CRYPT-LUKS2-{ids}"),
        format!("LVM-{}", &ids[1..]),
        format!("LVM-{ids}x"),
        format!("LVM-{ids}-pool"),
        format!("LVM-{ids}-real-cow"),
        format!("LVM-{ids}\n\n"),
        format!("LVM-{}-{}", &ids[..32], &ids[33..]),
        format!("LVM-{}\u{e9}{}", &ids[..31], &ids[33..]),
    ] {
        assert_eq!(parse_dm_uuid(&bad), None, "{bad:?}");
    }
}
