// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use super::*;

const PV: &str = "vcK7pB-B46j-PIIk-hEyN-Ni96-SNLx-Cidgk0";
const PV2: &str = "Ab3dEf-gh1J-kLmN-oPqR-sTuV-wXyZ-012345";

/// The shape of a record seen on Ubuntu 24.04 for a loop device that
/// holds a physical volume.
fn pv_record() -> String {
    format!(
        "S:disk/by-id/lvm-pv-uuid-{PV}\n\
         S:disk/by-diskseq/16\n\
         I:3569706\n\
         E:ID_FS_UUID={PV}\n\
         E:ID_FS_UUID_ENC={PV}\n\
         E:ID_FS_VERSION=LVM2 001\n\
         E:ID_FS_TYPE=LVM2_member\n\
         E:ID_FS_USAGE=raid\n\
         E:SYSTEMD_READY=1\n\
         E:LVM_VG_NAME_COMPLETE=lvm0vg\n\
         G:systemd\n"
    )
}

#[test]
fn a_physical_volume_gives_its_uuid() {
    assert_eq!(
        pv_uuid_in_record(pv_record().as_bytes()),
        Ok(Some(PV.to_owned()))
    );
}

#[test]
fn other_devices_give_none() {
    for text in [
        "",
        "I:1\n",
        "E:ID_FS_TYPE=ext4\nE:ID_FS_UUID=0b7c1a9e-3d0f-4c55-9d7e-1f2a3b4c5d6e\n",
        "E:ID_FS_TYPE=crypto_LUKS\nE:ID_FS_UUID=0b7c1a9e-3d0f-4c55-9d7e-1f2a3b4c5d6e\n",
        // The UUID alone, or the type in another line kind, proves nothing.
        "E:ID_FS_UUID=vcK7pB-B46j-PIIk-hEyN-Ni96-SNLx-Cidgk0\n",
        "S:ID_FS_TYPE=LVM2_member\nE:ID_FS_UUID=vcK7pB-B46j-PIIk-hEyN-Ni96-SNLx-Cidgk0\n",
        "E:ID_FS_TYPE=LVM2_member \n",
        "E:XID_FS_TYPE=LVM2_member\n",
        " E:ID_FS_TYPE=LVM2_member\n",
    ] {
        assert_eq!(pv_uuid_in_record(text.as_bytes()), Ok(None), "{text:?}");
    }
}

#[test]
fn bad_records_are_refused() {
    let big = vec![b'\n'; MAX_UDEV_RECORD + 1];
    assert_eq!(pv_uuid_in_record(&big), Err(UdevError::TooLarge));
    assert_eq!(pv_uuid_in_record(&big[1..]), Ok(None));
    assert_eq!(pv_uuid_in_record(b"E:A=\xff\n"), Err(UdevError::NotText));
    assert_eq!(pv_uuid_in_record(b"E:A=\0\n"), Err(UdevError::NotText));
    let twice = format!("{}E:ID_FS_UUID={PV2}\n", pv_record());
    assert_eq!(
        pv_uuid_in_record(twice.as_bytes()),
        Err(UdevError::Repeated)
    );
    assert_eq!(
        pv_uuid_in_record(b"E:ID_FS_TYPE=ext4\nE:ID_FS_TYPE=LVM2_member\n"),
        Err(UdevError::Repeated)
    );
    for text in [
        "E:ID_FS_TYPE=LVM2_member\n",
        "E:ID_FS_TYPE=LVM2_member\nE:ID_FS_UUID=\n",
        "E:ID_FS_TYPE=LVM2_member\nE:ID_FS_UUID=vcK7pBB46jPIIkhEyNNi96SNLxCidgk0\n",
        "E:ID_FS_TYPE=LVM2_member\nE:ID_FS_UUID=vcK7pB-B46j-PIIk-hEyN-Ni96-SNLx-Cidgk0 \n",
        "E:ID_FS_TYPE=LVM2_member\nE:ID_FS_UUID=--devices\n",
    ] {
        assert_eq!(
            pv_uuid_in_record(text.as_bytes()),
            Err(UdevError::BadUuid),
            "{text:?}"
        );
    }
}

#[test]
fn device_numbers() {
    let dev = |major, minor| Some(DevNo { major, minor });
    assert_eq!(parse_dev_no("252:0"), dev(252, 0));
    assert_eq!(parse_dev_no("7:0"), dev(7, 0));
    assert_eq!(parse_dev_no("0:4294967295"), dev(0, u32::MAX));
    assert_eq!(parse_udev_block_name("b252:15"), dev(252, 15));
    for bad in [
        "",
        ":",
        "252",
        "252:",
        ":0",
        "252:0:1",
        "-1:-1",
        "+1:0",
        "01:0",
        "1:00",
        " 1:0",
        "1:0\n",
        "1:4294967296",
        "a:b",
        "1.0",
    ] {
        assert_eq!(parse_dev_no(bad), None, "{bad:?}");
    }
    for bad in ["252:0", "c252:0", "B252:0", "b", "bb1:0", "n3"] {
        assert_eq!(parse_udev_block_name(bad), None, "{bad:?}");
    }
}

#[test]
fn wanted_pvs_map_to_one_device_each() {
    let d = |minor| DevNo { major: 8, minor };
    let wanted = vec![PV2.to_owned(), PV.to_owned()];
    let other = "Zz9zZz-zzzz-zzzz-zzzz-zzzz-zzzz-zzzzzz".to_owned();
    let seen = vec![
        (d(3), PV.to_owned()),
        (d(19), PV2.to_owned()),
        (d(35), other.clone()),
    ];
    assert_eq!(devices_of_pvs(&wanted, &seen), Ok(vec![d(19), d(3)]));
    assert_eq!(devices_of_pvs(&[], &seen), Ok(vec![]));

    // A copy of a recorded disk.
    let mut copied = seen.clone();
    copied.push((d(51), PV.to_owned()));
    let err = devices_of_pvs(&wanted, &copied).unwrap_err();
    assert_eq!(err, PvLookupError::Duplicate);
    assert_eq!(err.code(), "lvm_duplicate_pv");
    // A copy of somebody else's disk is not ours to judge.
    let mut foreign = seen.clone();
    foreign.push((d(51), other));
    assert_eq!(devices_of_pvs(&wanted, &foreign), Ok(vec![d(19), d(3)]));

    let err = devices_of_pvs(&wanted, &seen[..1]).unwrap_err();
    assert_eq!(err, PvLookupError::Missing);
    assert_eq!(err.code(), "lvm_anchor_mismatch");
}
