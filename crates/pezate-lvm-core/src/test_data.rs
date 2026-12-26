// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Values the tests of several modules share. The UUIDs and attribute
//! strings have the form of those recorded on Ubuntu 24.04 with lvm2
//! 2.03.16; the UUIDs themselves are made up.

#![allow(clippy::unwrap_used)]

use crate::anchor::{Anchor, StateLvs, ANCHOR_FORMAT};
use crate::ledger::{Baseline, Ledger, MergeRequest, NewRow, Requester, Row, RowState};
use crate::report::{parse_lvs, LvRow, VgRow};

pub const VG: &str = "Vg0000-0000-0000-0000-0000-0000-000001";
pub const OTHER_VG: &str = "Vg0000-0000-0000-0000-0000-0000-000002";
pub const PV: &str = "Pv0000-0000-0000-0000-0000-0000-000001";
pub const ROOT: &str = "Root00-0000-0000-0000-0000-0000-000001";
pub const SNAP: &str = "Snap00-0000-0000-0000-0000-0000-000001";
pub const OTHER: &str = "Othr00-0000-0000-0000-0000-0000-000001";
pub const OTHER_SNAP: &str = "Osnp00-0000-0000-0000-0000-0000-000001";
pub const EXEC: &str = "Exec00-0000-0000-0000-0000-0000-000001";
pub const LOG: &str = "Log000-0000-0000-0000-0000-0000-000001";
pub const RUNNER: &str = "Runr00-0000-0000-0000-0000-0000-000001";
pub const SNAP_NAME: &str = "pezate_snap_00c0ffee";
pub const PLAN: &str = "pp-20261210-0001";
pub const BOOT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const BOOT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const MARK_BEFORE: &str = "00112233445566778899aabbccddeeff";
pub const MARK_AFTER: &str = "ffeeddccbbaa99887766554433221100";
pub const T0: u64 = 1_796_860_800;

pub fn anchor() -> Anchor {
    Anchor {
        format: ANCHOR_FORMAT.to_owned(),
        vg_uuid: VG.to_owned(),
        pv_uuids: vec![PV.to_owned()],
        root_lv_uuid: ROOT.to_owned(),
        state_lvs: StateLvs {
            exec: EXEC.to_owned(),
            log: LOG.to_owned(),
            runner: RUNNER.to_owned(),
        },
        written_at: T0 - 86_400,
    }
}

/// The `vgs` row of the recorded default install.
pub fn vg_row() -> VgRow {
    VgRow {
        uuid: VG.to_owned(),
        vg_name: "ubuntu-vg".to_owned(),
        free: 7_855_931_392,
        size: 18_593_349_632,
        extent_size: 4_194_304,
    }
}

/// One `lvs` row as the tool prints it: name (with brackets if hidden),
/// UUID, attributes, origin name and UUID, usage, the two device
/// numbers, and the three words.
#[allow(clippy::too_many_arguments)]
pub fn lv_json(
    name: &str,
    uuid: &str,
    attr: &str,
    origin: (&str, &str),
    percent: &str,
    dev: (&str, &str),
    invalid: &str,
    merging: &str,
    role: &str,
) -> String {
    format!(
        concat!(
            r#"{{"lv_uuid":"{}", "lv_name":"{}", "vg_name":"ubuntu-vg", "vg_uuid":"{}", "lv_attr":"{}", "#,
            r#""lv_size":"10737418240", "origin":"{}", "origin_uuid":"{}", "#,
            r#""snap_percent":"{}", "lv_kernel_major":"{}", "lv_kernel_minor":"{}", "#,
            r#""lv_snapshot_invalid":"{}", "lv_merging":"{}", "lv_merge_failed":"{}", "#,
            r#""lv_role":"{}", "lv_layout":"linear"}}"#
        ),
        uuid,
        name,
        VG,
        attr,
        origin.0,
        origin.1,
        percent,
        dev.0,
        dev.1,
        invalid,
        merging,
        if invalid == "unknown" { "unknown" } else { "" },
        role
    )
}

/// The same row text with another volume group UUID in it.
pub fn in_other_vg(row: &str) -> String {
    let ours = format!("\"vg_uuid\":\"{VG}\"");
    assert!(row.contains(&ours));
    row.replace(&ours, &format!("\"vg_uuid\":\"{OTHER_VG}\""))
}

/// The report text around rows, indented as the tool prints it.
pub fn lvs_doc(rows: &[String]) -> String {
    format!(
        "  {{\n      \"report\": [\n          {{\n              \"lv\": [\n                  {}\n              ]\n          }}\n      ]\n  }}\n",
        rows.join(",\n                  ")
    )
}

/// The root LV row with these attributes and `lv_merging` word.
pub fn root_json(attr: &str, merging: &str) -> String {
    lv_json(
        "ubuntu-lv",
        ROOT,
        attr,
        ("", ""),
        "",
        ("252", "0"),
        "unknown",
        merging,
        if attr.starts_with('-') {
            "public"
        } else {
            "public,origin,thickorigin"
        },
    )
}

/// The snapshot row of the ledger's snapshot: hidden or not, with
/// these attributes, usage and `lv_merging` word.
pub fn snap_json(hidden: bool, attr: &str, percent: &str, merging: &str) -> String {
    let name = if hidden {
        format!("[{SNAP_NAME}]")
    } else {
        SNAP_NAME.to_owned()
    };
    lv_json(
        &name,
        SNAP,
        attr,
        ("ubuntu-lv", ROOT),
        percent,
        ("252", if hidden { "0" } else { "3" }),
        if attr.as_bytes()[4] == b'I' {
            "snapshot invalid"
        } else {
            ""
        },
        merging,
        "public,snapshot,thicksnapshot",
    )
}

pub fn lvs(rows: &[String]) -> Vec<LvRow> {
    parse_lvs(lvs_doc(rows).as_bytes()).unwrap()
}

/// The root alone, after a finished merge or before any snapshot.
pub fn lvs_plain() -> Vec<LvRow> {
    lvs(&[root_json("-wi-ao----", "")])
}

/// A snapshot taken, no merge requested.
pub fn lvs_taken() -> Vec<LvRow> {
    lvs(&[
        snap_json(false, "swi-a-s---", "19.64", ""),
        root_json("owi-aos---", ""),
    ])
}

/// Merge requested, before the reboot.
pub fn lvs_waiting() -> Vec<LvRow> {
    lvs(&[
        snap_json(true, "Swi-a-s---", "19.65", "merging"),
        root_json("Owi-aos---", "merging"),
    ])
}

/// After the reboot: the merge runs, or its data is done (`0.00`).
pub fn lvs_merging(percent: &str) -> Vec<LvRow> {
    lvs(&[
        snap_json(true, "Swi-aos---", percent, "merging"),
        root_json("Owi-aos---", "merging"),
    ])
}

/// The snapshot overflowed after the merge request.
pub fn lvs_invalidated() -> Vec<LvRow> {
    lvs(&[
        snap_json(true, "Swi-Ios---", "100.00", "merging"),
        root_json("Owi-Ios---", "merging"),
    ])
}

/// A ledger row in the state `taken`.
pub fn row_taken() -> Row {
    let mut row = Row::intent(NewRow {
        plan_id: PLAN.to_owned(),
        approval_id: "ap-0001".to_owned(),
        plan_hash: format!("sha256:{}", "ab".repeat(32)),
        snap_name: SNAP_NAME.to_owned(),
        origin_uuid: ROOT.to_owned(),
        vg_uuid: VG.to_owned(),
        cow_bytes: 4_114_612_224,
        taken_at: T0,
        taken_boot_id: BOOT_A.to_owned(),
        mark_before: MARK_BEFORE.to_owned(),
        mark_after: MARK_AFTER.to_owned(),
        boot_hash: Some(format!("sha256:{}", "cd".repeat(32))),
        baseline: Baseline {
            units: Vec::new(),
            window_secs: 1800,
            packages: vec!["openssl".to_owned(), "libssl3t64".to_owned()],
        },
        swap_bytes: 1_966_075_904,
    });
    row.state = RowState::Taken;
    row.snap_uuid = Some(SNAP.to_owned());
    row.last_percent = Some(1);
    row
}

/// A ledger row in the state `merge_requested`, asked in boot A.
pub fn row_requested() -> Row {
    let mut row = row_taken();
    row.state = RowState::MergeRequested;
    row.merge = Some(MergeRequest {
        at: T0 + 600,
        boot_id: BOOT_A.to_owned(),
        by: Requester::Human,
        basis: "signed_rollback".to_owned(),
        rollback_id: Some("rb-0001".to_owned()),
        last_notice: None,
    });
    row
}

/// A ledger row in the state `merging`.
pub fn row_merging() -> Row {
    let mut row = row_requested();
    row.state = RowState::Merging;
    row.reboots = 1;
    row
}

/// A ledger with this live row.
pub fn ledger_with(row: Row) -> Ledger {
    let mut ledger = Ledger::new();
    ledger.live = Some(row);
    ledger
}

impl Row {
    /// The retention rule with a patrol that looked a moment ago, for
    /// tests that are not about the clock.
    pub fn sweep_now(
        &self,
        now: u64,
        keep: u64,
        snapshot: crate::landing::SnapshotSeen,
    ) -> crate::ledger::Sweep {
        let mut row = self.clone();
        row.seen_at = now;
        row.sweep(now, keep, snapshot)
    }
}
