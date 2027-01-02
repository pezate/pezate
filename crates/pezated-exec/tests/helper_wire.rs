// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Golden tests for what the executor shares with the root rollback
//! helper (`pezate-rollback`): the outer state file the executor writes
//! and the helper reads, the result file the helper writes and the
//! executor reads, and the helper's codes and exit statuses.
//!
//! Every expected value is written out literally, so that any change to
//! these formats (a field renamed, reordered, dropped, a serde attribute
//! lost, a code renumbered) shows as a change to this file. Moving the
//! definitions elsewhere must leave every test here passing unchanged.

#![allow(clippy::unwrap_used)]

use pezated_exec::audit::{self, Binding, Rotating, Saved};
use pezated_exec::rollback::{self, ResultRecord};

const HOST_ID: &str = "0123456789abcdef0123456789abcdef";
const H0: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const H1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const H2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const PLAN: &str = "pp-20261122-0001";
const AT: &str = "2026-11-22T00:00:00Z";

/// A state with every optional field unset.
fn saved_minimal() -> Saved {
    Saved {
        v: 22,
        host_id: HOST_ID.into(),
        log: Binding {
            file: "audit.jsonl".into(),
            genesis: H0.into(),
            last_seq: None,
            head: H0.into(),
            rotating: None,
        },
        exec: None,
        notify_seq: 0,
        machine_id_sha256: None,
        audit_notice_seq: 0,
        first_genesis: None,
    }
}

/// A state with every optional field set.
fn saved_full() -> Saved {
    Saved {
        v: 22,
        host_id: HOST_ID.into(),
        log: Binding {
            file: "audit.jsonl".into(),
            genesis: H0.into(),
            last_seq: Some(7),
            head: H1.into(),
            rotating: Some(Rotating {
                file: "audit.1.jsonl".into(),
                genesis: H1.into(),
            }),
        },
        exec: Some("{\"v\":4}".into()),
        notify_seq: 5,
        machine_id_sha256: Some("ab".repeat(32)),
        audit_notice_seq: 9,
        first_genesis: Some(H0.into()),
    }
}

const SAVED_MINIMAL_BYTES: &str = concat!(
    r#"{"v":22,"host_id":"0123456789abcdef0123456789abcdef","#,
    r#""log":{"file":"audit.jsonl","#,
    r#""genesis":"sha256:0000000000000000000000000000000000000000000000000000000000000000","#,
    r#""last_seq":null,"#,
    r#""head":"sha256:0000000000000000000000000000000000000000000000000000000000000000"},"#,
    r#""exec":null,"notify_seq":0,"audit_notice_seq":0}"#,
);

const SAVED_FULL_BYTES: &str = concat!(
    r#"{"v":22,"host_id":"0123456789abcdef0123456789abcdef","#,
    r#""log":{"file":"audit.jsonl","#,
    r#""genesis":"sha256:0000000000000000000000000000000000000000000000000000000000000000","#,
    r#""last_seq":7,"#,
    r#""head":"sha256:1111111111111111111111111111111111111111111111111111111111111111","#,
    r#""rotating":{"file":"audit.1.jsonl","#,
    r#""genesis":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}},"#,
    r#""exec":"{\"v\":4}","notify_seq":5,"#,
    r#""machine_id_sha256":"abababababababababababababababababababababababababababababababab","#,
    r#""audit_notice_seq":9,"#,
    r#""first_genesis":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#,
);

#[test]
fn helper_wire_saved_state_constants() {
    assert_eq!(audit::SAVED_VERSION, 22);
    assert_eq!(audit::STATE_NAME, "state.json");
    assert_eq!(pezate_exec_host::state::MAX_STATE, 64 * 1024 * 1024);
}

#[test]
fn helper_wire_saved_state_bytes() {
    // The executor writes its state with `serde_json::to_vec`
    // (`Audit::commit`); the helper reads it with `serde_json::from_slice`.
    for (saved, want) in [
        (saved_minimal(), SAVED_MINIMAL_BYTES),
        (saved_full(), SAVED_FULL_BYTES),
    ] {
        let bytes = serde_json::to_vec(&saved).unwrap();
        assert_eq!(std::str::from_utf8(&bytes).unwrap(), want);
        let back: Saved = serde_json::from_slice(want.as_bytes()).unwrap();
        assert_eq!(back, saved);
    }
}

#[test]
fn helper_wire_saved_state_defaults_and_strictness() {
    // The fields with `default` may be absent (an older state).
    let old = concat!(
        r#"{"v":1,"host_id":"0123456789abcdef0123456789abcdef","#,
        r#""log":{"file":"audit.jsonl","#,
        r#""genesis":"sha256:0000000000000000000000000000000000000000000000000000000000000000","#,
        r#""last_seq":null,"#,
        r#""head":"sha256:0000000000000000000000000000000000000000000000000000000000000000"},"#,
        r#""exec":null}"#,
    );
    let back: Saved = serde_json::from_slice(old.as_bytes()).unwrap();
    assert_eq!(
        back,
        Saved {
            v: 1,
            ..saved_minimal()
        }
    );
    // `exec`, an `Option` without `default`, may be absent too (serde
    // reads a missing `Option` as `None`).
    let mut v: serde_json::Value = serde_json::from_str(SAVED_MINIMAL_BYTES).unwrap();
    v.as_object_mut().unwrap().remove("exec");
    assert_eq!(serde_json::from_value::<Saved>(v).unwrap(), saved_minimal());
    // The required ones may not.
    for field in ["v", "host_id", "log"] {
        let mut v: serde_json::Value = serde_json::from_str(SAVED_MINIMAL_BYTES).unwrap();
        v.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<Saved>(v).is_err(), "{field}");
    }
    // Unknown fields are refused, outside and in the binding.
    let mut v: serde_json::Value = serde_json::from_str(SAVED_FULL_BYTES).unwrap();
    v["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<Saved>(v).is_err());
    let mut v: serde_json::Value = serde_json::from_str(SAVED_FULL_BYTES).unwrap();
    v["log"]["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<Saved>(v).is_err());
    let mut v: serde_json::Value = serde_json::from_str(SAVED_FULL_BYTES).unwrap();
    v["log"]["rotating"]["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<Saved>(v).is_err());
}

#[test]
fn helper_wire_saved_state_newer_version() {
    assert_eq!(audit::newer_version(SAVED_FULL_BYTES.as_bytes()), None);
    assert_eq!(audit::newer_version(br#"{"v":22}"#), None);
    assert_eq!(audit::newer_version(br#"{"v":21}"#), None);
    assert_eq!(
        audit::newer_version(br#"{"v":23}"#),
        Some(audit::Newer {
            v: 23,
            host_id: None
        })
    );
    assert_eq!(
        audit::newer_version(br#"  {"v":23,"host_id":"0123456789abcdef0123456789abcdef","x":1}"#),
        Some(audit::Newer {
            v: 23,
            host_id: Some(HOST_ID.into())
        })
    );
    assert_eq!(audit::newer_version(b"[23]"), None);
    assert_eq!(audit::newer_version(b"not json"), None);
}

/// A result with every optional field unset.
fn result_minimal() -> ResultRecord {
    ResultRecord {
        v: 1,
        plan_id: PLAN.into(),
        code: "snapper_unavailable".into(),
        snapshot: None,
        at: AT.into(),
        exit_status: None,
        output_hash: None,
        new_default: None,
        new_default_id: None,
        boot_before: None,
        boot_now: None,
        boot_changed: Vec::new(),
        boot_entries: None,
        boot_detail: None,
        tombstone_unwritten: None,
        left_behind: None,
        left_behind_unread: None,
    }
}

/// A result with every optional field set (and valid together).
fn result_full() -> ResultRecord {
    ResultRecord {
        v: 1,
        plan_id: PLAN.into(),
        code: "boot_changed_since_snapshot".into(),
        snapshot: Some(42),
        at: AT.into(),
        exit_status: Some(0),
        output_hash: Some(H0.into()),
        new_default: Some(43),
        new_default_id: Some(256),
        boot_before: Some(H1.into()),
        boot_now: Some(H2.into()),
        boot_changed: vec!["kernel".into(), "initrd".into()],
        boot_entries: Some([10, 11]),
        boot_detail: Some("kernel".into()),
        tombstone_unwritten: Some("dir_missing".into()),
        left_behind: None,
        left_behind_unread: None,
    }
}

const RESULT_MINIMAL_BYTES: &str = concat!(
    r#"{"v":1,"plan_id":"pp-20261122-0001","code":"snapper_unavailable","#,
    r#""snapshot":null,"at":"2026-11-22T00:00:00Z"}"#,
    "\n",
);

const RESULT_FULL_BYTES: &str = concat!(
    r#"{"v":1,"plan_id":"pp-20261122-0001","code":"boot_changed_since_snapshot","#,
    r#""snapshot":42,"at":"2026-11-22T00:00:00Z","exit_status":0,"#,
    r#""output_hash":"sha256:0000000000000000000000000000000000000000000000000000000000000000","#,
    r#""new_default":43,"new_default_id":256,"#,
    r#""boot_before":"sha256:1111111111111111111111111111111111111111111111111111111111111111","#,
    r#""boot_now":"sha256:2222222222222222222222222222222222222222222222222222222222222222","#,
    r#""boot_changed":["kernel","initrd"],"boot_entries":[10,11],"boot_detail":"kernel","#,
    r#""tombstone_unwritten":"dir_missing"}"#,
    "\n",
);

/// A failed switch's result of version 2, with what the second list
/// found.
fn result_left_behind() -> ResultRecord {
    ResultRecord {
        v: 2,
        code: "snapper_failed".into(),
        snapshot: Some(42),
        exit_status: Some(1),
        output_hash: Some(H0.into()),
        left_behind: Some(vec![43, 44]),
        ..result_minimal()
    }
}

const RESULT_LEFT_BEHIND_BYTES: &str = concat!(
    r#"{"v":2,"plan_id":"pp-20261122-0001","code":"snapper_failed","#,
    r#""snapshot":42,"at":"2026-11-22T00:00:00Z","exit_status":1,"#,
    r#""output_hash":"sha256:0000000000000000000000000000000000000000000000000000000000000000","#,
    r#""left_behind":[43,44]}"#,
    "\n",
);

#[test]
fn helper_wire_result_bytes() {
    // The helper writes `serde_json::to_vec` and a newline
    // (`pezate_rollback::result`); the executor reads it with
    // `parse_result`.
    for (rec, want) in [
        (result_minimal(), RESULT_MINIMAL_BYTES),
        (result_full(), RESULT_FULL_BYTES),
        (result_left_behind(), RESULT_LEFT_BEHIND_BYTES),
    ] {
        let mut bytes = serde_json::to_vec(&rec).unwrap();
        bytes.push(b'\n');
        assert_eq!(std::str::from_utf8(&bytes).unwrap(), want);
        assert_eq!(rollback::parse_result(want.as_bytes(), PLAN), Ok(rec));
    }
}

#[test]
fn helper_wire_result_parse_refusals() {
    let with = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v: serde_json::Value = serde_json::from_str(RESULT_FULL_BYTES).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    };
    let parse = |b: &[u8]| rollback::parse_result(b, PLAN);
    assert_eq!(
        rollback::parse_result(RESULT_FULL_BYTES.as_bytes(), "pp-other"),
        Err("plan_mismatch")
    );
    assert_eq!(parse(&with(&|v| v["extra"] = 1.into())), Err("json"));
    // Versions 1 and 2 are read; a later one is not.
    assert!(parse(&with(&|v| v["v"] = 2.into())).is_ok());
    assert_eq!(parse(&with(&|v| v["v"] = 3.into())), Err("version"));
    // `left_behind` only after a failed switch, and only from version 2.
    assert_eq!(
        parse(&with(&|v| v["left_behind"] = serde_json::json!([43]))),
        Err("bad_left_behind")
    );
    let lb = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v: serde_json::Value = serde_json::from_str(RESULT_LEFT_BEHIND_BYTES).unwrap();
        f(&mut v);
        rollback::parse_result(&serde_json::to_vec(&v).unwrap(), PLAN)
    };
    assert_eq!(lb(&|v| v["v"] = 1.into()), Err("bad_left_behind"));
    assert_eq!(
        lb(&|v| v["left_behind"] = serde_json::json!([44, 43])),
        Err("bad_left_behind")
    );
    assert_eq!(
        lb(&|v| v["left_behind"] = serde_json::json!(["43"])),
        Err("json")
    );
    assert_eq!(
        lb(&|v| v["left_behind_unread"] = "x".into()),
        Err("bad_left_behind")
    );
    assert_eq!(
        parse(&with(&|v| v["code"] = "x".into())),
        Err("unknown_code")
    );
    assert_eq!(
        parse(&with(&|v| v["at"] = "2026-11-22".into())),
        Err("bad_time")
    );
    assert_eq!(
        parse(&with(&|v| v["output_hash"] = "00".into())),
        Err("bad_output_hash")
    );
    // The subvolume ID bounds: 256 to 2^64 - 256.
    assert_eq!(
        parse(&with(&|v| v["new_default_id"] = 255.into())),
        Err("bad_new_default_id")
    );
    assert!(parse(&with(&|v| v["new_default_id"] = (u64::MAX - 255).into())).is_ok());
    assert_eq!(
        parse(&with(&|v| v["new_default_id"] = (u64::MAX - 254).into())),
        Err("bad_new_default_id")
    );
    assert_eq!(
        parse(&with(&|v| {
            v.as_object_mut().unwrap().remove("new_default");
        })),
        Err("bad_new_default_id")
    );
    assert_eq!(
        parse(&with(&|v| v["boot_detail"] = "initrd".into())),
        Err("bad_boot")
    );
    assert_eq!(
        parse(&with(&|v| v["tombstone_unwritten"] = "x".into())),
        Err("bad_tombstone_reason")
    );
    // The code the helper writes just before the switch is accepted.
    let started = ResultRecord {
        code: "rollback_started".into(),
        ..result_minimal()
    };
    let bytes = serde_json::to_vec(&started).unwrap();
    assert_eq!(parse(&bytes), Ok(started));
}

#[test]
fn helper_wire_result_constants() {
    assert_eq!(rollback::RESULT_VERSION, 2);
    assert_eq!(rollback::file_name(PLAN), "pp-20261122-0001.result");
    assert_eq!(rollback::DIR_MODE, 0o750);
    assert_eq!(rollback::FILE_MODE, 0o640);
    assert_eq!(rollback::MAX_RESULT, 4096);
    assert_eq!(rollback::RESULT_DIR, "/var/lib/pezate-exec/rollback");
    assert_eq!(rollback::STARTED, "rollback_started");
    assert_eq!(
        rollback::AFTER_SWITCH_BEGAN,
        &["rollback_started", "snapper_failed", "switch_unverified"]
    );
}

#[test]
fn helper_wire_tombstone_names() {
    assert_eq!(rollback::TOMBSTONE_UNWRITTEN, "tombstone_unwritten");
    assert_eq!(
        rollback::TOMBSTONE_REASONS,
        &[
            "bad_plan_id",
            "dir_missing",
            "dir_link",
            "dir_not_directory",
            "dir_wrong_owner",
            "dir_too_open",
            "dir_unreadable",
            "mountinfo_unreadable",
            "root_unreadable",
            "not_separately_mounted",
            "same_subvolume",
            "mount_covered",
            "not_persistent_fs",
            "write_failed",
        ]
    );
}

#[test]
fn helper_wire_helper_codes() {
    assert_eq!(
        rollback::HELPER_CODES,
        &[
            ("rolled_back", 0),
            ("already_rolled_back", 0),
            ("bad_args", 2),
            ("bad_plan_id", 3),
            ("escaped_plan_id", 4),
            ("not_root", 5),
            ("users_unreadable", 6),
            ("user_missing", 7),
            ("result_dir_invalid", 8),
            ("result_lock_failed", 9),
            ("result_invalid", 10),
            ("outcome_unknown", 11),
            ("state_dir_invalid", 12),
            ("state_missing", 13),
            ("state_link", 14),
            ("state_wrong_owner", 15),
            ("state_too_open", 16),
            ("state_unreadable", 17),
            ("state_invalid", 18),
            ("no_rollback_record", 19),
            ("plan_running", 20),
            ("config_invalid", 21),
            ("snapper_unavailable", 22),
            ("snapper_config_unreadable", 23),
            ("snapper_not_btrfs", 24),
            ("snapper_not_root_subvolume", 25),
            ("snapshot_unreadable", 26),
            ("snapshot_invalid", 27),
            ("snapshot_number_mismatch", 28),
            ("not_single_snapshot", 29),
            ("description_mismatch", 30),
            ("userdata_mismatch", 31),
            ("creator_mismatch", 32),
            ("snapshot_too_old", 33),
            ("snapper_not_started", 34),
            ("snapper_failed", 35),
            ("result_write_failed", 36),
            ("clock_invalid", 37),
            ("not_latest", 38),
            ("snapshots_unreadable", 39),
            ("default_unknown", 40),
            ("rollback_unavailable", 41),
            ("state_newer_version", 42),
            ("default_changed", 43),
            ("default_not_recorded", 44),
            ("switch_unverified", 45),
            ("btrfs_not_found", 46),
            ("rollback_ineffective_subvol_pinned", 47),
            ("rollback_boot_config_unknown", 48),
            ("root_not_default", 49),
            ("boot_changed_since_snapshot", 50),
            ("boot_compare_failed", 51),
        ]
    );
}

#[test]
fn helper_wire_retryable_codes() {
    assert_eq!(
        rollback::RETRYABLE,
        &[
            "state_dir_invalid",
            "state_missing",
            "state_link",
            "state_wrong_owner",
            "state_too_open",
            "state_unreadable",
            "state_invalid",
            "no_rollback_record",
            "plan_running",
            "config_invalid",
            "snapper_unavailable",
            "snapper_config_unreadable",
            "snapper_not_btrfs",
            "snapper_not_root_subvolume",
            "snapshot_unreadable",
            "snapshot_invalid",
            "snapshot_number_mismatch",
            "not_single_snapshot",
            "description_mismatch",
            "userdata_mismatch",
            "creator_mismatch",
            "snapshot_too_old",
            "snapper_not_started",
            "clock_invalid",
            "not_latest",
            "snapshots_unreadable",
            "default_unknown",
            "rollback_unavailable",
            "state_newer_version",
            "default_changed",
            "default_not_recorded",
            "btrfs_not_found",
            "rollback_ineffective_subvol_pinned",
            "rollback_boot_config_unknown",
            "root_not_default",
            "boot_changed_since_snapshot",
            "boot_compare_failed",
        ]
    );
}
