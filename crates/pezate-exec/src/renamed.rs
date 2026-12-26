// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading an executor state saved before the Level-B rename (a daemon
//! state of version 18 or below), whose procedures may carry the words
//! of before: the auditor's outcome `no_script_steps`, a step `"op":"l3"`,
//! the tags `l3-canon/1` and `l3-effects/1`, the codes `script_steps_*`
//! and the others in [`RENAMED_WORDS`].
//!
//! An old word is never read as the new one. A procedure that carries
//! one is set aside, so that the executor still starts:
//!
//! - one still waiting (`pending`, `awaiting_second`, `approved`) becomes
//!   `invalid` with [`PLAN_WORDS_RENAMED`], and its auditor's result and
//!   approval records are dropped: it is never applied;
//! - one that already ran keeps its state; the auditor's result and the
//!   records (read only before running) are dropped, and any other field
//!   that is exactly an old word reads [`PLAN_WORDS_RENAMED`];
//! - a hand-off that carries one is dropped (pezate never applies a
//!   hand-off; the procedure must be planned again).
//!
//! A procedure without an old word loads as before.

use serde_json::{Map, Value};

use super::{no, Refused};

/// The reason of a procedure set aside because it carries a word of
/// before the rename; also the value that replaces such a word.
pub const PLAN_WORDS_RENAMED: &str = "plan_words_renamed";

/// The machine words renamed for Level-A and Level-B (2026-11), each of
/// which no state, record or plan of this version carries.
pub const RENAMED_WORDS: &[&str] = &[
    "no_script_steps",
    "script_steps_unsupported",
    "too_many_script_steps",
    "script_steps_not_run",
    "script_steps_disabled",
    "script_steps_not_yet_executable",
    "bad_script_step",
    "auto_script_step",
    "l3_disabled",
    "step_not_l3",
    "unit_action_not_in_l2",
    "l3-canon/1",
    "l3-effects/1",
];

/// What the upgrade set aside: the plan hashes of the procedures (made
/// `invalid` or cleared) and of the hand-offs dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetAside {
    /// Procedures still waiting, now `invalid`.
    pub invalidated: Vec<String>,
    /// Procedures that had run, their old words cleared.
    pub cleared: Vec<String>,
    /// Hand-offs dropped.
    pub hand_offs: Vec<String>,
}

impl SetAside {
    /// How many procedures and hand-offs were set aside.
    pub fn count(&self) -> usize {
        self.invalidated.len() + self.cleared.len() + self.hand_offs.len()
    }
}

/// Whether the text `s` is or holds a word of before the rename.
fn old_text(s: &str) -> bool {
    RENAMED_WORDS.contains(&s)
        || s.contains("l3-canon/1")
        || s.contains("l3-effects/1")
        || s.contains("\"op\":\"l3\"")
}

/// Whether `v` carries a word of before the rename anywhere: a string,
/// or an object `{"op": "l3", ...}`.
pub(crate) fn carries_old(v: &Value) -> bool {
    match v {
        Value::String(s) => old_text(s),
        Value::Array(a) => a.iter().any(carries_old),
        Value::Object(o) => {
            o.get("op").and_then(Value::as_str) == Some("l3") || o.values().any(carries_old)
        }
        _ => false,
    }
}

/// Every string of `v` that is an old word, replaced by
/// [`PLAN_WORDS_RENAMED`].
fn replace_old(v: &mut Value) {
    match v {
        Value::String(s) if old_text(s) => *s = PLAN_WORDS_RENAMED.to_string(),
        Value::Array(a) => a.iter_mut().for_each(replace_old),
        Value::Object(o) => o.values_mut().for_each(replace_old),
        _ => {}
    }
}

fn plan_hash_of(e: &Map<String, Value>) -> String {
    e.get("plan_hash")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// States in which a procedure waits to be approved or run.
const WAITING: [&str; 3] = ["pending", "awaiting_second", "approved"];

/// Read before running only: dropped from a procedure set aside.
const RECORDS: [&str; 4] = ["auditor", "issued", "stage1", "stage2"];

/// See the module documentation. `bytes` is the executor's state in the
/// current shape; the answer is that state with the procedures set aside,
/// for [`super::Executor::restore`].
pub fn upgrade(bytes: &[u8]) -> Result<(Vec<u8>, SetAside), Refused> {
    let mut saved: Value = serde_json::from_slice(bytes).map_err(|_| no("bad_state"))?;
    let mut out = SetAside::default();
    let plans = saved
        .get_mut("plans")
        .and_then(Value::as_array_mut)
        .ok_or(no("bad_state"))?;
    for p in plans.iter_mut() {
        let e = p.as_object_mut().ok_or(no("bad_state"))?;
        let carries = e.iter().any(|(k, v)| k != "proc" && carries_old(v));
        if !carries {
            continue;
        }
        let waiting = e
            .get("state")
            .and_then(Value::as_str)
            .is_some_and(|s| WAITING.contains(&s));
        for k in RECORDS {
            e.insert(k.to_string(), Value::Null);
        }
        e.remove("issued_at");
        e.remove("issued_boot");
        e.remove("approved_boot");
        e.remove("stage");
        e.remove("stage_reasons");
        for (k, v) in e.iter_mut() {
            if k != "proc" {
                replace_old(v);
            }
        }
        if waiting {
            e.insert("state".to_string(), Value::from("invalid"));
            e.insert("reason".to_string(), Value::from(PLAN_WORDS_RENAMED));
            out.invalidated.push(plan_hash_of(e));
        } else {
            out.cleared.push(plan_hash_of(e));
        }
    }
    if let Some(h) = saved.get_mut("hand_offs").and_then(Value::as_array_mut) {
        h.retain(|o| {
            let old = carries_old(o);
            if old {
                let hash = o
                    .get("plan_hash")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                out.hand_offs.push(hash.to_string());
            }
            !old
        });
    }
    let bytes = serde_json::to_vec(&saved).map_err(|_| no("serialize"))?;
    Ok((bytes, out))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    fn run(v: Value) -> (Value, SetAside) {
        let (b, s) = upgrade(&serde_json::to_vec(&v).unwrap()).unwrap();
        (serde_json::from_slice(&b).unwrap(), s)
    }

    /// Waiting: `invalid` with the reason, records dropped. Ran: state
    /// kept, old words cleared. None: untouched. A hand-off with one:
    /// dropped. The new word is never written in place of an old one.
    #[test]
    fn each_kind_of_entry_is_set_aside_or_kept() {
        let audit = json!({"outcome": "no_script_steps", "reason": null, "marks": []});
        let state = json!({"v": 3, "plans": [
            {"proc": {"plan_id": "a"}, "plan_hash": "h-a", "state": "approved",
             "auditor": audit, "stage1": [{"audit_outcome": "no_script_steps"}, [1]],
             "stage2": null, "issued": null, "reason": null, "stage": "apply_irreversible",
             "stage_reasons": ["restore_disabled_by_admin"]},
            {"proc": {"plan_id": "b"}, "plan_hash": "h-b", "state": "done",
             "auditor": audit, "stage1": null, "stage2": null, "issued": null,
             "reason": null, "failure": "l3_disabled"},
            {"proc": {"plan_id": "c"}, "plan_hash": "h-c", "state": "pending",
             "auditor": {"outcome": "no_level_b_steps"}, "issued": null, "reason": null},
        ], "hand_offs": [
            {"plan_hash": "h-d", "reasons": ["script_steps_not_run"]},
            {"plan_hash": "h-e", "reasons": ["outside_restore_scope"]},
            {"plan_hash": "h-f", "reasons": ["outside_restore_scope"],
             "plan": "{\"steps\":[{\"op\":\"l3\"}]}"},
        ]});
        let (v, s) = run(state.clone());
        assert_eq!(s.invalidated, ["h-a"]);
        assert_eq!(s.cleared, ["h-b"]);
        assert_eq!(s.hand_offs, ["h-d", "h-f"]);
        assert_eq!(s.count(), 4);
        let a = &v["plans"][0];
        assert_eq!(
            (a["state"].clone(), a["reason"].clone()),
            (json!("invalid"), json!(PLAN_WORDS_RENAMED))
        );
        assert!(a["auditor"].is_null() && a["stage1"].is_null());
        assert!(a.get("stage").is_none() && a.get("stage_reasons").is_none());
        let b = &v["plans"][1];
        assert_eq!(b["state"], "done");
        assert_eq!(b["failure"], PLAN_WORDS_RENAMED);
        assert_eq!(v["plans"][2], state["plans"][2]);
        assert_eq!(v["hand_offs"].as_array().unwrap().len(), 1);
        let text = v.to_string();
        assert!(!carries_old(&v), "{text}");
        assert!(
            !text.contains("\"no_level_b_steps\"") || text.matches("no_level_b_steps").count() == 1
        );
        // Nothing old: the same bytes' meaning, nothing set aside.
        let (w, s) = run(v.clone());
        assert_eq!((w, s), (v, SetAside::default()));
    }
}
