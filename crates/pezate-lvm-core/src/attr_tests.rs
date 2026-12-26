// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use super::*;

fn attr(s: &str) -> LvAttr {
    LvAttr::parse(s).unwrap()
}

/// Every letter lvs(8) lists for bit 1.
#[test]
fn bit_1_volume_type() {
    use VolumeType::*;
    for (c, want) in [
        ('-', Plain),
        ('C', Cache),
        ('m', Mirrored),
        ('M', MirroredNoSync),
        ('o', Origin),
        ('O', MergingOrigin),
        ('r', Raid),
        ('R', RaidNoSync),
        ('s', Snapshot),
        ('S', MergingSnapshot),
        ('p', Pvmove),
        ('v', Virtual),
        ('i', Image),
        ('I', ImageOutOfSync),
        ('l', MirrorLog),
        ('c', Converting),
        ('V', ThinVolume),
        ('t', ThinPool),
        ('T', ThinPoolData),
        ('d', VdoPool),
        ('D', VdoPoolData),
        ('e', Metadata),
        ('g', Other('g')),
        ('x', Other('x')),
    ] {
        assert_eq!(attr(&format!("{c}wi-a-----")).volume, want, "{c}");
    }
}

/// Every letter lvs(8) lists for bit 2.
#[test]
fn bit_2_permissions() {
    for (c, want) in [
        ('w', Permission::Writeable),
        ('r', Permission::ReadOnly),
        ('R', Permission::ReadOnlyActivation),
        ('-', Permission::Other('-')),
        ('W', Permission::Other('W')),
    ] {
        assert_eq!(attr(&format!("-{c}i-a-----")).permission, want, "{c}");
    }
}

/// Every letter lvs(8) lists for bit 5.
#[test]
fn bit_5_state() {
    use LvState::*;
    for (c, want, invalid, failed) in [
        ('-', Inactive, false, false),
        ('a', Active, false, false),
        ('h', Historical, false, false),
        ('s', Suspended, false, false),
        ('I', InvalidSnapshot, true, false),
        ('S', InvalidSuspendedSnapshot, true, false),
        ('m', MergeFailed, false, true),
        ('M', SuspendedMergeFailed, false, true),
        ('d', NoTables, false, false),
        ('i', InactiveTable, false, false),
        ('c', CheckNeeded, false, false),
        ('C', SuspendedCheckNeeded, false, false),
        ('X', Unknown, false, false),
        ('z', Other('z'), false, false),
    ] {
        let a = attr(&format!("swi-{c}-s---"));
        assert_eq!(a.state, want, "{c}");
        assert_eq!(a.is_invalid(), invalid, "{c}");
        assert_eq!(a.merge_failed(), failed, "{c}");
    }
}

/// Every letter lvs(8) lists for bit 6.
#[test]
fn bit_6_device_open() {
    for (c, want) in [
        ('-', OpenState::Closed),
        ('o', OpenState::Open),
        ('X', OpenState::Unknown),
        ('O', OpenState::Other('O')),
    ] {
        let a = attr(&format!("-wi-a{c}----"));
        assert_eq!(a.open, want, "{c}");
        assert_eq!(a.is_open(), c == 'o');
    }
}

/// Every letter lvs(8) lists for bit 7.
#[test]
fn bit_7_target_type() {
    use TargetType::*;
    for (c, want) in [
        ('-', Plain),
        ('C', Cache),
        ('m', Mirror),
        ('r', Raid),
        ('s', Snapshot),
        ('t', Thin),
        ('u', Unknown),
        ('v', Virtual),
        ('x', Other('x')),
    ] {
        assert_eq!(attr(&format!("-wi-a-{c}---")).target, want, "{c}");
    }
}

/// The values recorded on the test machines, with what each one means.
/// Columns: snapshot, merging snapshot, merging origin, invalid, open.
#[test]
fn recorded_values() {
    for (s, snap, msnap, morigin, invalid, open, shape) in [
        // A root LV with nothing on it.
        ("-wi-ao----", false, false, false, false, true, Shape::Thick),
        (
            "-wi-a-----",
            false,
            false,
            false,
            false,
            false,
            Shape::Thick,
        ),
        (
            "-wi-------",
            false,
            false,
            false,
            false,
            false,
            Shape::Thick,
        ),
        // An origin and its snapshot before any merge request.
        ("owi-aos---", false, false, false, false, true, Shape::Thick),
        (
            "owi-a-s---",
            false,
            false,
            false,
            false,
            false,
            Shape::Thick,
        ),
        (
            "owi---s---",
            false,
            false,
            false,
            false,
            false,
            Shape::Thick,
        ),
        (
            "swi-a-s---",
            true,
            false,
            false,
            false,
            false,
            Shape::Unsupported,
        ),
        (
            "swi---s---",
            true,
            false,
            false,
            false,
            false,
            Shape::Unsupported,
        ),
        // A read-only snapshot.
        (
            "sri-a-s---",
            true,
            false,
            false,
            false,
            false,
            Shape::Unsupported,
        ),
        // Overflowed before a merge request.
        (
            "swi-I-s---",
            true,
            false,
            false,
            true,
            false,
            Shape::Unsupported,
        ),
        // Merge requested; waiting and merging look the same.
        ("Owi-aos---", false, false, true, false, true, Shape::Thick),
        ("Owi-a-s---", false, false, true, false, false, Shape::Thick),
        (
            "Swi-a-s---",
            true,
            true,
            false,
            false,
            false,
            Shape::Unsupported,
        ),
        (
            "Swi-aos---",
            true,
            true,
            false,
            false,
            true,
            Shape::Unsupported,
        ),
        (
            "Swi---s---",
            true,
            true,
            false,
            false,
            false,
            Shape::Unsupported,
        ),
        // Overflowed after the merge request: I, never m.
        ("Owi-I-s---", false, false, true, true, false, Shape::Thick),
        ("Owi-Ios---", false, false, true, true, true, Shape::Thick),
        (
            "Swi-I-s---",
            true,
            true,
            false,
            true,
            false,
            Shape::Unsupported,
        ),
        (
            "Swi-Ios---",
            true,
            true,
            false,
            true,
            true,
            Shape::Unsupported,
        ),
    ] {
        let a = attr(s);
        assert_eq!(a.as_str(), s);
        assert_eq!(a.is_snapshot(), snap, "{s}");
        assert_eq!(a.is_merging_snapshot(), msnap, "{s}");
        assert_eq!(a.is_merging_origin(), morigin, "{s}");
        assert_eq!(a.is_invalid(), invalid, "{s}");
        assert!(!a.merge_failed(), "{s}");
        assert_eq!(a.is_open(), open, "{s}");
        assert_eq!(a.shape(), shape, "{s}");
        assert_eq!(a.permission == Permission::ReadOnly, s == "sri-a-s---");
    }
}

/// Values written from lvs(8) for layouts the backend refuses.
#[test]
fn shapes_of_other_layouts() {
    for (s, want) in [
        ("Vwi-aotz--", Shape::Thin),
        ("Vwi-a-tz--", Shape::Thin),
        ("twi-aotz--", Shape::Thin),
        ("owi-aot---", Shape::Thin),
        ("rwi-aor---", Shape::Unsupported),
        ("Rwi-aor---", Shape::Unsupported),
        ("mwi-aom---", Shape::Unsupported),
        ("Cwi-aoC---", Shape::Unsupported),
        ("dwi-ao----", Shape::Unsupported),
        ("vwi-aov---", Shape::Unsupported),
        ("cwi-ao----", Shape::Unsupported),
        ("pwi-ao----", Shape::Unsupported),
        ("iwi-aor---", Shape::Unsupported),
        ("ewi-aor---", Shape::Unsupported),
        ("-wi-aou---", Shape::Unsupported),
        ("-wi-aos---", Shape::Unsupported),
        ("owi-ao----", Shape::Unsupported),
        ("xwi-ao----", Shape::Unsupported),
    ] {
        assert_eq!(attr(s).shape(), want, "{s}");
    }
}

#[test]
fn malformed_values_are_refused() {
    for bad in ["", "-wi-ao---", "-wi-ao-----", "-wi-ao----\n"] {
        assert_eq!(LvAttr::parse(bad), Err(AttrError::Length), "{bad:?}");
    }
    for bad in [
        "-wi-ao--- ",
        "-wi-ao---1",
        "-wi-ao---\n",
        "[wi-ao---]",
        "-wi\0ao----",
    ] {
        assert_eq!(LvAttr::parse(bad), Err(AttrError::Character), "{bad:?}");
    }
    // Multi-byte text of the right byte length.
    assert_eq!(LvAttr::parse("-wi-ao--\u{e9}"), Err(AttrError::Character));
}
