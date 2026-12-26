// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The result file's format and its strict parse.

#![allow(clippy::unwrap_used)]

use super::*;

const PLAN: &str = "pp-1";
const STARTED_AT: &str = "2026-11-22T10:00:00Z";
const HASH: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn record(code: &str, snapshot: Option<u32>, at: &str) -> Vec<u8> {
    let rec = ResultRecord {
        v: RESULT_VERSION,
        plan_id: PLAN.into(),
        code: code.into(),
        snapshot,
        at: at.into(),
        exit_status: (code == "rolled_back").then_some(0),
        output_hash: (code == "rolled_back").then(|| HASH.to_string()),
        new_default: (code == "rolled_back").then_some(43),
        new_default_id: (code == "rolled_back").then_some(301),
        boot_before: None,
        boot_now: None,
        boot_changed: Vec::new(),
        boot_entries: None,
        boot_detail: None,
        tombstone_unwritten: None,
        left_behind: None,
        left_behind_unread: None,
    };
    // Gate 3's codes carry their fields, as the helper writes them.
    let rec = match code {
        BOOT_CHANGED => ResultRecord {
            boot_before: Some(BOOT_A.into()),
            boot_now: Some(BOOT_B.into()),
            boot_changed: vec!["kernel".into(), "initrd".into()],
            boot_entries: Some([12, 14]),
            boot_detail: Some("kernel".into()),
            ..rec
        },
        BOOT_FAILED => ResultRecord {
            boot_detail: Some("limits".into()),
            ..rec
        },
        _ => rec,
    };
    serde_json::to_vec(&rec).unwrap()
}

const BOOT_CHANGED: &str = crate::boot::BOOT_CHANGED_SINCE_SNAPSHOT;
const BOOT_FAILED: &str = crate::boot::BOOT_COMPARE_FAILED;
const BOOT_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOOT_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[test]
fn new_default_is_optional_and_strict() {
    // A file from before the field existed still parses, without it.
    let old = format!(
        "{{\"v\":1,\"plan_id\":\"{PLAN}\",\"code\":\"rolled_back\",\"snapshot\":42,\"at\":\"{STARTED_AT}\",\"exit_status\":0}}"
    );
    let rec = parse_result(old.as_bytes(), PLAN).unwrap();
    assert_eq!(rec.new_default, None);
    // Left out when absent, a number when present, never text.
    let v = serde_json::to_value(&rec).unwrap();
    assert!(v.get("new_default").is_none());
    let mut j: serde_json::Value = serde_json::from_str(&old).unwrap();
    j["new_default"] = 43.into();
    let rec = parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap();
    assert_eq!(rec.new_default, Some(43));
    j["new_default"] = "43".into();
    assert_eq!(
        parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap_err(),
        "json"
    );
}

#[test]
fn new_default_id_is_optional_and_strict() {
    let old = format!(
        "{{\"v\":1,\"plan_id\":\"{PLAN}\",\"code\":\"rolled_back\",\"snapshot\":42,\"at\":\"{STARTED_AT}\",\"exit_status\":0,\"new_default\":43}}"
    );
    let rec = parse_result(old.as_bytes(), PLAN).unwrap();
    assert_eq!(rec.new_default_id, None);
    let v = serde_json::to_value(&rec).unwrap();
    assert!(v.get("new_default_id").is_none());
    let mut j: serde_json::Value = serde_json::from_str(&old).unwrap();
    j["new_default_id"] = 301.into();
    let rec = parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap();
    assert_eq!(rec.new_default_id, Some(301));
    // The first and the last ID a created subvolume can have.
    for ok in [256, u64::MAX - 255] {
        j["new_default_id"] = ok.into();
        let rec = parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap();
        assert_eq!(rec.new_default_id, Some(ok));
    }
    // The top level, the reserved IDs on either side, or no snapshot it
    // is the ID of: malformed, as any other bad field.
    for bad in [0, 5, 255, u64::MAX - 254, u64::MAX] {
        j["new_default_id"] = bad.into();
        assert_eq!(
            parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap_err(),
            "bad_new_default_id",
            "{bad}"
        );
    }
    j["new_default_id"] = 301.into();
    for absent in [None, Some(serde_json::Value::Null)] {
        let mut k = j.clone();
        match absent {
            None => {
                k.as_object_mut().unwrap().remove("new_default");
            }
            Some(v) => k["new_default"] = v,
        }
        assert_eq!(
            parse_result(&serde_json::to_vec(&k).unwrap(), PLAN).unwrap_err(),
            "bad_new_default_id"
        );
    }
    for bad in [serde_json::Value::from("301"), serde_json::Value::from(-1)] {
        j["new_default_id"] = bad;
        assert_eq!(
            parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap_err(),
            "json"
        );
    }
}

/// Gate 3's fields are checked strictly: a bad one makes the whole file
/// malformed (`rollback_result_invalid`, a person looks).
#[test]
fn boot_compare_fields_are_strict() {
    let good: serde_json::Value =
        serde_json::from_slice(&record(BOOT_CHANGED, Some(42), STARTED_AT)).unwrap();
    assert!(parse_result(&serde_json::to_vec(&good).unwrap(), PLAN).is_ok());
    let bad = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut j = good.clone();
        f(&mut j);
        parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap_err()
    };
    let o = |j: &mut serde_json::Value, k: &str| {
        j.as_object_mut().unwrap().remove(k);
    };
    // Only one summary, or one that is not a hash.
    assert_eq!(bad(&|j| o(j, "boot_now")), "bad_boot");
    assert_eq!(bad(&|j| j["boot_before"] = "kernel".into()), "bad_boot");
    // The same summaries cannot have changed.
    assert_eq!(bad(&|j| j["boot_now"] = BOOT_A.into()), "bad_boot");
    // Unknown, repeated or out-of-order kinds; none at all.
    assert_eq!(
        bad(&|j| j["boot_changed"] = serde_json::json!(["vmlinuz"])),
        "bad_boot"
    );
    assert_eq!(
        bad(&|j| j["boot_changed"] = serde_json::json!(["kernel", "kernel"])),
        "bad_boot"
    );
    assert_eq!(
        bad(&|j| j["boot_changed"] = serde_json::json!(["initrd", "kernel"])),
        "bad_boot"
    );
    assert_eq!(bad(&|j| o(j, "boot_changed")), "bad_boot");
    // The detail is the first kind.
    assert_eq!(bad(&|j| j["boot_detail"] = "initrd".into()), "bad_boot");
    assert_eq!(bad(&|j| o(j, "boot_detail")), "bad_boot");
    // Counts without summaries.
    assert_eq!(
        bad(&|j| {
            o(j, "boot_before");
            o(j, "boot_now");
            o(j, "boot_changed");
            o(j, "boot_detail");
            j["code"] = "not_latest".into();
        }),
        "bad_boot"
    );
    // A kind or detail with another code.
    assert_eq!(bad(&|j| j["code"] = "not_latest".into()), "bad_boot");
    // Not a number pair.
    assert_eq!(
        bad(&|j| j["boot_entries"] = serde_json::json!([1, 2, 3])),
        "json"
    );
    // boot_compare_failed: a known detail, and no summary.
    let failed: serde_json::Value =
        serde_json::from_slice(&record(BOOT_FAILED, Some(42), STARTED_AT)).unwrap();
    assert!(parse_result(&serde_json::to_vec(&failed).unwrap(), PLAN).is_ok());
    for d in crate::boot::BOOT_COMPARE_DETAILS {
        let mut j = failed.clone();
        j["boot_detail"] = (*d).into();
        assert!(
            parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).is_ok(),
            "{d}"
        );
    }
    for f in [
        &(|j: &mut serde_json::Value| j["boot_detail"] = "kernel".into())
            as &dyn Fn(&mut serde_json::Value),
        &|j| {
            j.as_object_mut().unwrap().remove("boot_detail");
        },
        &|j| {
            j["boot_before"] = BOOT_A.into();
            j["boot_now"] = BOOT_B.into();
        },
    ] {
        let mut j = failed.clone();
        f(&mut j);
        assert_eq!(
            parse_result(&serde_json::to_vec(&j).unwrap(), PLAN).unwrap_err(),
            "bad_boot"
        );
    }
}

/// The largest record gate 3 can make fits the result file's bound.
#[test]
fn the_largest_boot_record_fits() {
    let rec = ResultRecord {
        v: RESULT_VERSION,
        // The longest plan id the model accepts.
        plan_id: format!("pp-{}", "a".repeat(60)),
        code: BOOT_CHANGED.into(),
        snapshot: Some(u32::MAX),
        at: STARTED_AT.into(),
        exit_status: Some(i32::MIN),
        output_hash: Some(HASH.into()),
        new_default: Some(u32::MAX),
        new_default_id: Some(u64::MAX - 255),
        boot_before: Some(BOOT_A.into()),
        boot_now: Some(BOOT_B.into()),
        boot_changed: crate::boot::BOOT_CHANGE_KINDS
            .iter()
            .map(|k| k.to_string())
            .collect(),
        boot_entries: Some([u32::MAX, u32::MAX]),
        boot_detail: Some("boot_other".into()),
        tombstone_unwritten: TOMBSTONE_REASONS
            .iter()
            .max_by_key(|r| r.len())
            .map(|r| r.to_string()),
        left_behind: Some(vec![MAX_SNAPSHOT_NUMBER; MAX_LEFT_BEHIND]),
        left_behind_unread: Some(TOO_MANY.into()),
    };
    let n = serde_json::to_vec(&rec).unwrap().len() + 1;
    assert!(n < MAX_RESULT / 4, "{n}");
}

/// A failed switch's record with `left_behind` and `left_behind_unread`
/// set from `numbers` and `unread`, as JSON.
fn left(code: &str, numbers: Option<&[u32]>, unread: Option<&str>) -> serde_json::Value {
    let mut j: serde_json::Value =
        serde_json::from_slice(&record(code, Some(42), STARTED_AT)).unwrap();
    if let Some(ns) = numbers {
        j[LEFT_BEHIND] = serde_json::json!(ns);
    }
    if let Some(u) = unread {
        j[LEFT_BEHIND_UNREAD] = serde_json::json!(u);
    }
    j
}

fn parse_json(j: &serde_json::Value) -> Result<ResultRecord, &'static str> {
    parse_result(&serde_json::to_vec(j).unwrap(), PLAN)
}

#[test]
fn left_behind_is_written_with_version_2() {
    assert_eq!(RESULT_VERSION, 2);
    assert_eq!(OLDEST_RESULT_VERSION, 1);
    assert!(version_read(1) && version_read(2));
    assert!(!version_read(0) && !version_read(3));
    assert_eq!(LEFT_BEHIND_REASONS, ["list_failed", "timeout", "too_many"]);
    assert_eq!(LEFT_BEHIND_AFTER, ["snapper_failed", "switch_unverified"]);
    assert_eq!(MAX_LEFT_BEHIND, 8);
}

#[test]
fn left_behind_parses_after_a_failed_switch_only() {
    let eight = [43, 44, 45, 46, 47, 48, 49, 50];
    for code in LEFT_BEHIND_AFTER {
        for (numbers, unread) in [
            (Some(&[][..]), None),
            (Some(&[43, 44][..]), None),
            (Some(&eight[..]), None),
            (Some(&eight[..]), Some(TOO_MANY)),
            (None, Some(LIST_FAILED)),
            (None, Some(LIST_TIMEOUT)),
        ] {
            let rec = parse_json(&left(code, numbers, unread)).unwrap();
            assert_eq!(rec.left_behind.as_deref(), numbers, "{code}");
            assert_eq!(rec.left_behind_unread.as_deref(), unread, "{code}");
        }
        // Without either: as before.
        let rec = parse_json(&left(code, None, None)).unwrap();
        assert!(rec.left_behind.is_none() && rec.left_behind_unread.is_none());
    }
    // Never with another code, even empty.
    for code in ["rolled_back", STARTED, "snapper_not_started", BOOT_FAILED] {
        for (numbers, unread) in [
            (Some(&[][..]), None),
            (Some(&[43][..]), None),
            (None, Some(LIST_FAILED)),
        ] {
            assert_eq!(
                parse_json(&left(code, numbers, unread)).unwrap_err(),
                "bad_left_behind",
                "{code}"
            );
        }
    }
}

#[test]
fn left_behind_refuses_what_is_not_a_short_ascending_list_of_newer_numbers() {
    let code = "snapper_failed";
    let nine = [43, 44, 45, 46, 47, 48, 49, 50, 51];
    for (numbers, unread) in [
        // Not newer than the target, 42.
        (Some(&[42][..]), None),
        (Some(&[1, 43][..]), None),
        (Some(&[0][..]), None),
        // Not ascending, or twice.
        (Some(&[44, 43][..]), None),
        (Some(&[43, 43][..]), None),
        // Above snapper's numbers.
        (Some(&[MAX_SNAPSHOT_NUMBER + 1][..]), None),
        // More than 8, with or without the reason.
        (Some(&nine[..]), None),
        (Some(&nine[..]), Some(TOO_MANY)),
        // `too_many` with fewer than 8.
        (Some(&[43][..]), Some(TOO_MANY)),
        (None, Some(TOO_MANY)),
        // A list that was read, with a reason it was not.
        (Some(&[43][..]), Some(LIST_FAILED)),
        (Some(&[][..]), Some(LIST_TIMEOUT)),
        // A word not in the list.
        (None, Some("deleted")),
        (None, Some("")),
    ] {
        assert_eq!(
            parse_json(&left(code, numbers, unread)).unwrap_err(),
            "bad_left_behind",
            "{numbers:?} {unread:?}"
        );
    }
    // Numbers only: anything else is not of the record's shape.
    for v in [
        serde_json::json!(["43"]),
        serde_json::json!([-1]),
        serde_json::json!([43.5]),
        serde_json::json!([4_294_967_296_u64]),
        serde_json::json!("43"),
        serde_json::json!({"n": 43}),
    ] {
        let mut j = left(code, None, None);
        j[LEFT_BEHIND] = v.clone();
        assert_eq!(parse_json(&j).unwrap_err(), "json", "{v}");
    }
    let mut j = left(code, None, None);
    j[LEFT_BEHIND_UNREAD] = serde_json::json!(1);
    assert_eq!(parse_json(&j).unwrap_err(), "json");
    // Without a snapshot there is nothing to be newer than.
    let mut j = left(code, Some(&[43]), None);
    j["snapshot"] = serde_json::Value::Null;
    assert_eq!(parse_json(&j).unwrap_err(), "bad_left_behind");
}

#[test]
fn version_1_is_read_without_left_behind_and_version_3_is_not() {
    for code in ["snapper_failed", "boot_compare_failed", "rolled_back"] {
        let mut j: serde_json::Value =
            serde_json::from_slice(&record(code, Some(42), STARTED_AT)).unwrap();
        j["v"] = 1.into();
        assert_eq!(parse_json(&j).unwrap().v, 1, "{code}");
        j["v"] = 3.into();
        assert_eq!(parse_json(&j).unwrap_err(), "version", "{code}");
        j["v"] = 0.into();
        assert_eq!(parse_json(&j).unwrap_err(), "version", "{code}");
    }
    // The new fields exist only from version 2 on.
    for (numbers, unread) in [(Some(&[43][..]), None), (None, Some(LIST_FAILED))] {
        let mut j = left("snapper_failed", numbers, unread);
        j["v"] = 1.into();
        assert_eq!(parse_json(&j).unwrap_err(), "bad_left_behind");
    }
}

/// The reader of format version 1, as it was before version 2: the record
/// without the two fields, unknown fields refused, the version compared
/// for equality. Kept here, frozen, to show how such a reader (an
/// executor not yet restarted after an update) takes a file of version 2:
/// it refuses it, never reads it as something else.
mod v1_reader {
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct V1 {
        v: u32,
        plan_id: String,
        code: String,
        snapshot: Option<u32>,
        at: String,
        #[serde(default)]
        exit_status: Option<i32>,
        #[serde(default)]
        output_hash: Option<String>,
        #[serde(default)]
        new_default: Option<u32>,
        #[serde(default)]
        new_default_id: Option<u64>,
        #[serde(default)]
        boot_before: Option<String>,
        #[serde(default)]
        boot_now: Option<String>,
        #[serde(default)]
        boot_changed: Vec<String>,
        #[serde(default)]
        boot_entries: Option<[u32; 2]>,
        #[serde(default)]
        boot_detail: Option<String>,
        #[serde(default)]
        tombstone_unwritten: Option<String>,
    }

    /// Its first two checks, which come before any other.
    pub fn parse(bytes: &[u8]) -> Result<(), &'static str> {
        let rec: V1 = serde_json::from_slice(bytes).map_err(|_| "json")?;
        if rec.v != 1 {
            return Err("version");
        }
        Ok(())
    }
}

#[test]
fn a_reader_of_version_1_refuses_every_file_of_version_2() {
    // A file of version 1 is what it reads.
    let mut j: serde_json::Value =
        serde_json::from_slice(&record("snapper_failed", Some(42), STARTED_AT)).unwrap();
    j["v"] = 1.into();
    assert_eq!(v1_reader::parse(&serde_json::to_vec(&j).unwrap()), Ok(()));
    // Version 2 without the new fields: refused on the version.
    for code in [
        "rolled_back",
        "snapper_failed",
        "switch_unverified",
        STARTED,
    ] {
        let bytes = record(code, Some(42), STARTED_AT);
        assert_eq!(v1_reader::parse(&bytes), Err("version"), "{code}");
    }
    // With them: refused as not of its shape. Either way the executor
    // reports `rollback_result_invalid` (a person looks, never retried).
    for (numbers, unread) in [(Some(&[43][..]), None), (None, Some(LIST_TIMEOUT))] {
        let j = left("snapper_failed", numbers, unread);
        assert_eq!(
            v1_reader::parse(&serde_json::to_vec(&j).unwrap()),
            Err("json")
        );
    }
}
