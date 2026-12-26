// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The protective settings compared at each start.
//!
//! The executor reads `pezate.toml` only at its start. At each start the
//! daemon takes the settings below from the configuration it loaded, as
//! fixed words ([`baseline`]), and compares them with the ones it
//! recorded in its state at an earlier start
//! ([`pezate_exec::Executor::config_baseline`]):
//!
//! | Setting | Lowered when it becomes |
//! |---|---|
//! | `host.protection_level` | a lower effective level (not declared and invalid count as `PL2`) |
//! | `approval.mode` | anything but `manual` |
//! | `approval.second_signer` | `same` |
//! | `snapshot.backend` | `none` |
//! | `rollback.mode` | `manual` |
//!
//! The rules are those of the configuration diff shown before a change
//! is approved (`pezate-config-diff`, its `LOWER` mark).
//!
//! - Another protection level, either way: the audit event
//!   `protection_level_changed` (`before`, `after`, `lowered`,
//!   `invalidated`, `invalidated_count`, `config_sha256`); when lowered,
//!   also one journal line: critical when waiting procedures were
//!   cancelled for it or when the level before is not known, a warning
//!   when none was waiting.
//! - Any other setting lowered: the audit event `config_lowered`
//!   (`changes`: each `field`, `before`, `after`; `config_sha256`) and one
//!   critical journal line.
//!
//! Then the settings loaded are recorded as the new baseline. With no
//! record yet (the first start, or a state saved before the record
//! existed), or a setting the record does not name, the settings are
//! only recorded: nothing is logged and no notice is sent.
//!
//! The recorded values come from the state file and are trusted for
//! nothing: they only choose what is logged. A recorded value that is not
//! one of the setting's words is logged as `unknown` and counts as
//! lowered, so a damaged or forged record gives more notice, never less.
//! Nothing here changes what the executor allows.
//!
//! The executor itself acts on the protection level, apart from this
//! record: at a start it makes the waiting procedures `invalid`
//! (`protection_level_lowered`) when the level is lower than the one of
//! the previous start, which the daemon reads from its chained audit log
//! ([`crate::auto_ledger::AutoLedger::level`]), when that log gives no
//! previous level, and for each procedure accepted under a higher level
//! ([`pezate_exec::Executor::restore_after_level`]). How many it made
//! `invalid`, by state, is written in this module's
//! `protection_level_changed` event ([`records`]).

use std::collections::BTreeMap;

use pezate_exec::LevelLowered;
use serde_json::{json, Value};

/// The setting `[host] protection_level`.
pub const PROTECTION_LEVEL: &str = pezate_exec::BASELINE_PROTECTION_LEVEL;
/// The setting `[approval] mode`.
pub const APPROVAL_MODE: &str = "approval.mode";
/// The setting `[approval] second_signer`.
pub const SECOND_SIGNER: &str = "approval.second_signer";
/// The setting `[snapshot] backend`.
pub const SNAPSHOT_BACKEND: &str = "snapshot.backend";
/// The setting `[rollback] mode`.
pub const ROLLBACK_MODE: &str = "rollback.mode";

/// The word logged for a recorded value that is not one of the setting's.
pub const UNKNOWN: &str = pezate_exec::LEVEL_UNKNOWN;

/// The words of each setting, in the order they are compared.
const FIELDS: [(&str, &[&str]); 5] = [
    (PROTECTION_LEVEL, pezate_plan_model::protection_level::CODES),
    (APPROVAL_MODE, &["manual", "auto-low-risk", "auto-kev"]),
    (SECOND_SIGNER, &["same", "other"]),
    (SNAPSHOT_BACKEND, &["snapper", "diff-backup", "none"]),
    (ROLLBACK_MODE, &["auto", "manual"]),
];

/// The settings of `cfg`, as fixed words.
pub fn baseline(cfg: &pezate_config::Config) -> BTreeMap<String, String> {
    let mode = match cfg.approval.mode {
        pezate_config::Mode::Manual => "manual",
        pezate_config::Mode::AutoLowRisk => "auto-low-risk",
        pezate_config::Mode::AutoKev => "auto-kev",
    };
    let second = match cfg.approval.second_signer {
        pezate_config::SecondSigner::Same => "same",
        pezate_config::SecondSigner::Other => "other",
    };
    let backend = match cfg.snapshot.backend {
        pezate_config::SnapshotBackend::Snapper => "snapper",
        pezate_config::SnapshotBackend::DiffBackup => "diff-backup",
        pezate_config::SnapshotBackend::None => "none",
    };
    let rollback = match cfg.rollback.mode {
        pezate_config::RollbackMode::Auto => "auto",
        pezate_config::RollbackMode::Manual => "manual",
    };
    [
        (PROTECTION_LEVEL, cfg.host.protection_level.code()),
        (APPROVAL_MODE, mode),
        (SECOND_SIGNER, second),
        (SNAPSHOT_BACKEND, backend),
        (ROLLBACK_MODE, rollback),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// How much of the host a restore method puts back: snapper all of it,
/// the diff backup only the upgraded packages, none nothing. A word not
/// listed ranks lowest.
fn backend_rank(word: &str) -> u8 {
    match word {
        "snapper" => 2,
        "diff-backup" => 1,
        _ => 0,
    }
}

/// Whether `after` is lower than `before` for `field` (both its words).
fn lowered(field: &str, before: &str, after: &str) -> bool {
    match field {
        PROTECTION_LEVEL => pezate_exec::protection_level_lowered(before, after),
        APPROVAL_MODE => after != "manual",
        SECOND_SIGNER => after == "same",
        SNAPSHOT_BACKEND => backend_rank(after) < backend_rank(before),
        ROLLBACK_MODE => after == "manual",
        _ => true,
    }
}

/// One setting that differs from the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    /// The setting's name ([`PROTECTION_LEVEL`], ...).
    pub field: &'static str,
    /// The recorded word, or [`UNKNOWN`] when it is not one of the
    /// setting's.
    pub before: &'static str,
    /// The word loaded now, or [`UNKNOWN`] when it is not one of the
    /// setting's.
    pub after: &'static str,
    /// Lower than before (always when either side is [`UNKNOWN`]).
    pub lowered: bool,
}

/// The settings of `now` (from [`baseline`]) that differ from `recorded`.
/// A setting `recorded` does not name is not compared. A word that is not
/// one of the setting's, on either side, is [`UNKNOWN`] and lowered.
pub fn compare(
    recorded: &BTreeMap<String, String>,
    now: &BTreeMap<String, String>,
) -> Vec<Changed> {
    let mut out = Vec::new();
    for (field, words) in FIELDS {
        let (Some(was), Some(is)) = (recorded.get(field), now.get(field)) else {
            continue;
        };
        if was == is {
            continue;
        }
        let after = words.iter().copied().find(|w| w == is).unwrap_or(UNKNOWN);
        let before = words.iter().copied().find(|w| w == was).unwrap_or(UNKNOWN);
        out.push(Changed {
            field,
            before,
            after,
            lowered: before == UNKNOWN || after == UNKNOWN || lowered(field, before, after),
        });
    }
    out
}

/// One audit event to write, and its journal lines when it is serious (a
/// lowering, or procedures cancelled).
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// The event kind.
    pub event: &'static str,
    /// Its data.
    pub data: Value,
    /// The journal lines, each with its priority: critical (`<3>`) for
    /// a lowering of another setting, for procedures cancelled for the
    /// protection level, and for a protection level before that is not
    /// known; a warning (`<4>`) for a protection level lowered from a
    /// known one with no procedure waiting. Empty when not serious; two
    /// only for procedures cancelled for two reasons.
    pub serious: Vec<String>,
}

/// A protection level code (`PL0` to `PL3`, `not_declared`, `invalid`,
/// `unknown`) in the words of a sentence: the public names `Protect-0` to
/// `Protect-3`; the other codes as they are.
fn level_words(code: &str) -> &str {
    pezate_plan_model::protection_level::ProtectionLevel::parse(code)
        .map_or(code, |l| l.public_name())
}

/// The journal priority of a critical line.
const CRITICAL: &str = "<3>";
/// The journal priority of a warning.
const WARNING: &str = "<4>";

/// The `protection_level_changed` event: the level `before` and `after`,
/// whether it was `lowered`, and how many waiting procedures the
/// executor made `invalid` for it (`counts`; none when it made none).
/// Its journal lines never name a level that is not known and never say
/// that zero procedures were cancelled. Each begins with the same words
/// as the event (`before`, `after`, and `invalidated`, the event's
/// `invalidated_count`), where `before` is `unknown` as in the event:
///
/// - the level before cannot be told (not in the audit log, or a recorded
///   value that is not a level): critical; with the number of procedures
///   made `invalid`, or with none waiting, only that it is not known;
/// - lowered, and procedures were made `invalid`: critical, with their
///   number;
/// - lowered, and none was waiting: a warning that says so;
/// - not lowered, and procedures were made `invalid`: critical; one line
///   with the number of those that recorded no level, one with the
///   number of those that recorded a higher level than `after`;
/// - not lowered, and none was: no line.
fn level_record(
    before: &str,
    after: &str,
    lowered: bool,
    counts: Option<&LevelLowered>,
    config_sha256: &str,
) -> Record {
    let (approved, awaiting_second, pending) =
        counts.map_or((0, 0, 0), |l| (l.approved, l.awaiting_second, l.pending));
    let total = approved
        .saturating_add(awaiting_second)
        .saturating_add(pending);
    // Among them, those that recorded a higher level; the others are
    // told as having recorded none, so that every one is told once.
    let higher = counts.map_or(0, |l| l.higher_record).min(total);
    let unrecorded = total - higher;
    let head = |priority: &str| {
        format!(
            "{priority}pezated-exec {} before={before} after={after} invalidated={total}:",
            crate::event_kind::PROTECTION_LEVEL_CHANGED,
        )
    };
    let (from, to) = (level_words(before), level_words(after));
    let not_known = before == UNKNOWN || after == UNKNOWN;
    let mut serious = Vec::new();
    if not_known && total == 0 {
        serious.push(format!(
            "{} pezate cannot tell the previous protection level of this host.",
            head(CRITICAL),
        ));
    } else if not_known {
        serious.push(format!(
            "{} pezate cannot tell the previous protection level of this host, so {total} procedure(s) waiting for approval or approved were cancelled. Run pezate check to write them again.",
            head(CRITICAL),
        ));
    } else if lowered && total == 0 {
        serious.push(format!(
            "{} The protection level was lowered from {from} to {to}; no procedure was waiting, so nothing was cancelled.",
            head(WARNING),
        ));
    } else if lowered {
        serious.push(format!(
            "{} The protection level was lowered from {from} to {to}, so {total} procedure(s) waiting for approval or approved were cancelled. Run pezate check to write them again for the new level.",
            head(CRITICAL),
        ));
    } else {
        if unrecorded > 0 {
            serious.push(format!(
                "{} {unrecorded} procedure(s) made before pezate recorded the protection level were cancelled. Run pezate check to write them again.",
                head(CRITICAL),
            ));
        }
        if higher > 0 {
            serious.push(format!(
                "{} {higher} procedure(s) made for a higher protection level than this host now has ({to}) were cancelled. Run pezate check to write them again.",
                head(CRITICAL),
            ));
        }
    }
    Record {
        event: crate::event_kind::PROTECTION_LEVEL_CHANGED,
        data: json!({
            "op": "start",
            "before": before,
            "after": after,
            "lowered": lowered,
            "invalidated": {
                "approved": approved,
                "awaiting_second": awaiting_second,
                "pending": pending,
            },
            "invalidated_count": total,
            "config_sha256": config_sha256,
        }),
        serious,
    }
}

/// What to log for `changes`, in order: `protection_level_changed` for
/// the protection level, then one `config_lowered` for the other settings
/// that were lowered. Other settings raised are not logged.
///
/// `invalidated` is what the executor made `invalid` at this start for a
/// lowered level ([`pezate_exec::Executor::take_level_lowered`]), with
/// the levels it compared (the previous one from the chained audit log,
/// `unknown` when that gives none). Its counts go in the event of the
/// same change. When `changes` holds no such change (no previous level
/// known, or only procedures accepted under a higher level), it is
/// logged as its own event first: what was made `invalid` is always
/// logged. The event of another change of the level recorded then
/// follows without the warning that nothing was cancelled: the lines of
/// one start do not contradict each other.
pub fn records(
    changes: &[Changed],
    invalidated: Option<&LevelLowered>,
    config_sha256: &str,
) -> Vec<Record> {
    let mut out = Vec::new();
    let mut level = changes.iter().find(|c| c.field == PROTECTION_LEVEL);
    if let Some(l) = invalidated {
        if level.is_some_and(|c| c.before == l.before && c.after == l.after) {
            level = None;
        }
        let down = l.before == UNKNOWN || lowered(PROTECTION_LEVEL, l.before, l.after);
        out.push(level_record(
            l.before,
            l.after,
            down,
            Some(l),
            config_sha256,
        ));
    }
    if let Some(c) = level {
        let mut r = level_record(c.before, c.after, c.lowered, None, config_sha256);
        if invalidated.is_some() {
            r.serious.retain(|line| !line.starts_with(WARNING));
        }
        out.push(r);
    }
    let lower: Vec<&Changed> = changes
        .iter()
        .filter(|c| c.field != PROTECTION_LEVEL && c.lowered)
        .collect();
    if !lower.is_empty() {
        let list: Vec<Value> = lower
            .iter()
            .map(|c| json!({ "field": c.field, "before": c.before, "after": c.after }))
            .collect();
        let words: Vec<String> = lower
            .iter()
            .map(|c| format!("{}:{}>{}", c.field, c.before, c.after))
            .collect();
        out.push(Record {
            event: crate::event_kind::CONFIG_LOWERED,
            data: json!({
                "op": "start",
                "changes": list,
                "config_sha256": config_sha256,
            }),
            serious: vec![format!(
                "<3>pezated-exec {} fields={}: Protective settings were lowered since the last start.",
                crate::event_kind::CONFIG_LOWERED,
                words.join(","),
            )],
        });
    }
    out
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn cfg(text: &str) -> BTreeMap<String, String> {
        baseline(&pezate_config::parse(text.as_bytes()).unwrap())
    }

    const PL1: &str = "[host]\nprotection_level = \"PL1\"\n";

    #[test]
    fn the_baseline_names_every_setting_with_its_word() {
        let b = cfg(PL1);
        assert_eq!(b.len(), FIELDS.len());
        assert_eq!(b[PROTECTION_LEVEL], "PL1");
        assert_eq!(b[APPROVAL_MODE], "manual");
        assert_eq!(b[SECOND_SIGNER], "same");
        assert_eq!(b[SNAPSHOT_BACKEND], "snapper");
        assert_eq!(b[ROLLBACK_MODE], "auto");
        assert_eq!(cfg("")[PROTECTION_LEVEL], "not_declared");
        for (f, words) in FIELDS {
            assert!(words.contains(&b[f].as_str()), "{f}");
        }
    }

    #[test]
    fn a_lowered_level_is_serious() {
        let ch = compare(&cfg(PL1), &cfg("[host]\nprotection_level = \"PL0\"\n"));
        assert_eq!(
            ch,
            [Changed {
                field: PROTECTION_LEVEL,
                before: "PL1",
                after: "PL0",
                lowered: true
            }]
        );
        let r = records(&ch, None, "sha256:x");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].event, "protection_level_changed");
        assert_eq!(r[0].data["before"], "PL1");
        assert_eq!(r[0].data["after"], "PL0");
        assert_eq!(r[0].data["lowered"], true);
        assert_eq!(r[0].data["config_sha256"], "sha256:x");
        assert_eq!(
            r[0].data["invalidated"],
            json!({"approved": 0, "awaiting_second": 0, "pending": 0})
        );
        assert_eq!(r[0].data["invalidated_count"], 0);
        // Nothing waited: a warning, not a critical line.
        let line = r[0].serious[0].as_str();
        assert!(line.starts_with(
            "<4>pezated-exec protection_level_changed before=PL1 after=PL0 invalidated=0: "
        ));
        assert!(line.is_ascii());
    }

    fn found(before: &'static str, after: &'static str) -> LevelLowered {
        LevelLowered {
            before,
            after,
            approved: 2,
            awaiting_second: 1,
            pending: 4,
            no_record: 0,
            higher_record: 7,
        }
    }

    /// The same seven, `no_record` of them with no level recorded and
    /// the others with a higher one.
    fn mixed(before: &'static str, after: &'static str, no_record: usize) -> LevelLowered {
        LevelLowered {
            no_record,
            higher_record: 7 - no_record,
            ..found(before, after)
        }
    }

    /// What the executor made `invalid` for the lowered level is counted,
    /// by state, in the event of that change and in its journal line.
    #[test]
    fn the_invalidated_counts_go_in_the_event_of_the_change() {
        let ch = compare(&cfg(PL1), &cfg("[host]\nprotection_level = \"PL0\"\n"));
        let r = records(&ch, Some(&found("PL1", "PL0")), "h");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].event, "protection_level_changed");
        assert_eq!(r[0].data["before"], "PL1");
        assert_eq!(r[0].data["after"], "PL0");
        assert_eq!(r[0].data["lowered"], true);
        assert_eq!(
            r[0].data["invalidated"],
            json!({"approved": 2, "awaiting_second": 1, "pending": 4})
        );
        assert_eq!(r[0].data["invalidated_count"], 7);
        let line = r[0].serious[0].as_str();
        assert!(
            line.starts_with(
                "<3>pezated-exec protection_level_changed before=PL1 after=PL0 invalidated=7: "
            ),
            "{line}"
        );
        assert!(line.is_ascii());
    }

    /// With no change of the recorded level, what was made `invalid` is
    /// still logged, under the levels the executor compared: no previous
    /// level known (`unknown`, lowered), or only procedures accepted
    /// under a higher level (not lowered, still serious). With another
    /// change recorded, both are logged.
    #[test]
    fn what_was_invalidated_is_logged_without_a_recorded_change() {
        let r = records(&[], Some(&found(UNKNOWN, "PL1")), "h");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data["before"], UNKNOWN);
        assert_eq!(r[0].data["after"], "PL1");
        assert_eq!(r[0].data["lowered"], true);
        assert_eq!(r[0].data["invalidated_count"], 7);
        assert_eq!(
            r[0].serious,
            [
                "<3>pezated-exec protection_level_changed before=unknown after=PL1 invalidated=7: \
              pezate cannot tell the previous protection level of this host, so 7 \
              procedure(s) waiting for approval or approved were cancelled. Run pezate check \
              to write them again."
            ]
        );
        let r = records(&[], Some(&found("PL0", "PL0")), "h");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data["lowered"], false);
        assert_eq!(r[0].data["invalidated_count"], 7);
        assert_eq!(
            r[0].serious,
            [
                "<3>pezated-exec protection_level_changed before=PL0 after=PL0 invalidated=7: \
              7 procedure(s) made for a higher protection level than this host now has \
              (Protect-0) were cancelled. Run pezate check to write them again."
            ]
        );
        assert!(r[0].serious[0].is_ascii());
        let ch = compare(&cfg(PL1), &cfg("[host]\nprotection_level = \"PL2\"\n"));
        let r = records(&ch, Some(&found(UNKNOWN, "PL2")), "h");
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].data["invalidated_count"], 7);
        assert_eq!(r[1].data["before"], "PL1");
        assert_eq!(r[1].data["lowered"], false);
        assert_eq!(r[1].data["invalidated_count"], 0);
        assert!(r[1].serious.is_empty());
    }

    /// The line of a lowered level with procedures made `invalid`.
    #[test]
    fn the_line_of_a_lowered_level_with_procedures_cancelled() {
        let ch = compare(&cfg(PL1), &cfg("[host]\nprotection_level = \"PL0\"\n"));
        let r = records(&ch, Some(&found("PL1", "PL0")), "h");
        assert_eq!(r.len(), 1);
        assert_eq!(
            r[0].serious[0].as_str(),
            "<3>pezated-exec protection_level_changed before=PL1 after=PL0 invalidated=7: \
             The protection level was lowered from Protect-1 to Protect-0, so 7 procedure(s) \
             waiting for approval or approved were cancelled. Run pezate check to write them \
             again for the new level."
        );
    }

    /// The line of a lowered level with no procedure waiting: a warning.
    #[test]
    fn the_line_of_a_lowered_level_with_nothing_waiting() {
        let ch = compare(&cfg(PL1), &cfg("[host]\nprotection_level = \"PL0\"\n"));
        let r = records(&ch, None, "h");
        assert_eq!(r.len(), 1);
        assert_eq!(
            r[0].serious[0].as_str(),
            "<4>pezated-exec protection_level_changed before=PL1 after=PL0 invalidated=0: \
             The protection level was lowered from Protect-1 to Protect-0; no procedure was \
             waiting, so nothing was cancelled."
        );
    }

    /// The line of procedures made `invalid` with no change of the level.
    #[test]
    fn the_line_of_procedures_cancelled_with_no_change_of_level() {
        let r = records(&[], Some(&mixed("PL1", "PL1", 7)), "h");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data["lowered"], false);
        assert_eq!(
            r[0].serious,
            [
                "<3>pezated-exec protection_level_changed before=PL1 after=PL1 invalidated=7: \
              7 procedure(s) made before pezate recorded the protection level were cancelled. \
              Run pezate check to write them again."
            ]
        );
    }

    /// The line of procedures that recorded a higher level than the one
    /// in force, with no change of the level.
    #[test]
    fn the_line_of_procedures_made_for_a_higher_level() {
        let r = records(&[], Some(&mixed("PL0", "PL0", 0)), "h");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data["lowered"], false);
        assert_eq!(
            r[0].serious,
            [
                "<3>pezated-exec protection_level_changed before=PL0 after=PL0 invalidated=7: \
              7 procedure(s) made for a higher protection level than this host now has \
              (Protect-0) were cancelled. Run pezate check to write them again."
            ]
        );
    }

    /// Some with no level recorded and some with a higher one, at the
    /// same start: two lines, each with its own number; the event counts
    /// them all.
    #[test]
    fn no_record_and_a_higher_record_together_are_two_lines() {
        let r = records(&[], Some(&mixed("PL0", "PL0", 3)), "h");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data["lowered"], false);
        assert_eq!(r[0].data["invalidated_count"], 7);
        assert_eq!(
            r[0].serious,
            [
                "<3>pezated-exec protection_level_changed before=PL0 after=PL0 invalidated=7: \
                 3 procedure(s) made before pezate recorded the protection level were \
                 cancelled. Run pezate check to write them again.",
                "<3>pezated-exec protection_level_changed before=PL0 after=PL0 invalidated=7: \
                 4 procedure(s) made for a higher protection level than this host now has \
                 (Protect-0) were cancelled. Run pezate check to write them again.",
            ]
        );
    }

    /// The previous level is not in the audit log and procedures wait:
    /// the line does not name a level before.
    #[test]
    fn the_line_of_no_previous_level_with_procedures_cancelled() {
        for l in [
            mixed(UNKNOWN, "PL1", 0),
            mixed(UNKNOWN, "PL1", 7),
            mixed(UNKNOWN, "PL1", 3),
        ] {
            let r = records(&[], Some(&l), "h");
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].data["before"], UNKNOWN);
            assert_eq!(r[0].data["lowered"], true);
            assert_eq!(
                r[0].serious,
                [
                    "<3>pezated-exec protection_level_changed before=unknown after=PL1 \
                  invalidated=7: pezate cannot tell the previous protection level of this \
                  host, so 7 procedure(s) waiting for approval or approved were cancelled. \
                  Run pezate check to write them again."
                ]
            );
        }
    }

    /// The audit log gives no previous level, the recorded settings tell
    /// a real lowering, and procedures wait: one sentence for the start,
    /// the critical one that counts them, and no warning that nothing
    /// was cancelled; both events are still written.
    #[test]
    fn a_start_that_cancelled_does_not_also_say_nothing_was_cancelled() {
        let ch = compare(&cfg(PL1), &cfg("[host]\nprotection_level = \"PL0\"\n"));
        // Alone, the recorded lowering gives the warning.
        let alone = records(&ch, None, "h");
        assert!(alone[0].serious[0].starts_with("<4>"));
        let r = records(&ch, Some(&mixed(UNKNOWN, "PL0", 0)), "h");
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].data["before"], UNKNOWN);
        assert_eq!(r[0].data["invalidated_count"], 7);
        assert_eq!(r[1].data["before"], "PL1");
        assert_eq!(r[1].data["after"], "PL0");
        assert_eq!(r[1].data["lowered"], true);
        assert_eq!(r[1].data["invalidated_count"], 0);
        let lines: Vec<&String> = r.iter().flat_map(|r| &r.serious).collect();
        assert_eq!(
            lines,
            [
                "<3>pezated-exec protection_level_changed before=unknown after=PL0 invalidated=7: \
              pezate cannot tell the previous protection level of this host, so 7 \
              procedure(s) waiting for approval or approved were cancelled. Run pezate check \
              to write them again."
            ]
        );
        // Whatever the levels the executor compared: with procedures
        // cancelled, no line of the start is the warning.
        for l in [
            mixed("PL0", "PL0", 3),
            mixed("PL2", "PL0", 0),
            mixed("PL3", "PL0", 7),
        ] {
            let r = records(&ch, Some(&l), "h");
            assert_eq!(r.len(), 2);
            let lines: Vec<&String> = r.iter().flat_map(|r| &r.serious).collect();
            assert!(!lines.is_empty());
            for line in lines {
                assert!(line.starts_with("<3>"), "{line}");
                assert!(line.contains(" were cancelled. "), "{line}");
            }
        }
        // A damaged record of the settings stays critical next to it.
        let mut was = cfg(PL1);
        was.insert(PROTECTION_LEVEL.into(), "PL9".into());
        let r = records(
            &compare(&was, &cfg(PL1)),
            Some(&mixed("PL1", "PL1", 7)),
            "h",
        );
        assert_eq!(r.len(), 2);
        assert_eq!(
            sentence(&r[1].serious[0]),
            "pezate cannot tell the previous protection level of this host."
        );
        assert!(r[1].serious[0].starts_with("<3>"));
    }

    /// A damaged or forged record of the previous level (a value that is
    /// not a level) with no procedure waiting stays a critical line, and
    /// counts nothing.
    #[test]
    fn a_damaged_previous_level_with_nothing_waiting_is_critical() {
        let now = cfg(PL1);
        for word in ["PL9", "", "unknown", "PL1 <script>\n"] {
            let mut was = now.clone();
            was.insert(PROTECTION_LEVEL.into(), word.into());
            let r = records(&compare(&was, &now), None, "h");
            assert_eq!(r.len(), 1, "{word:?}");
            assert_eq!(r[0].data["before"], UNKNOWN);
            assert_eq!(r[0].data["lowered"], true);
            assert_eq!(r[0].data["invalidated_count"], 0);
            assert_eq!(
                r[0].serious,
                [
                    "<3>pezated-exec protection_level_changed before=unknown after=PL1 \
                  invalidated=0: pezate cannot tell the previous protection level of this \
                  host."
                ],
                "{word:?}"
            );
        }
    }

    /// Every pair of levels, with no procedure, with counts that are all
    /// zero and with some: the journal lines of the start.
    fn every_line(mut see: impl FnMut(&str, usize, &Record)) {
        const CODES: [&str; 7] = [
            "PL0",
            "PL1",
            "PL2",
            "PL3",
            "not_declared",
            "invalid",
            UNKNOWN,
        ];
        let level =
            |word: &'static str| BTreeMap::from([(PROTECTION_LEVEL.to_string(), word.to_string())]);
        for before in CODES {
            for after in &CODES[..6] {
                let ch = compare(&level(before), &level(after));
                // The procedures made `invalid`, and how many of them
                // recorded no level; the others a higher one.
                for n in [
                    None,
                    Some((0, 0)),
                    Some((1, 0)),
                    Some((1, 1)),
                    Some((4, 0)),
                    Some((4, 1)),
                    Some((4, 4)),
                ] {
                    let counts = n.map(|(n, no_record)| LevelLowered {
                        before,
                        after,
                        approved: n - n / 2,
                        awaiting_second: 0,
                        pending: n / 2,
                        no_record,
                        higher_record: n - no_record,
                    });
                    let what = format!("{before}>{after} {n:?}");
                    for r in records(&ch, counts.as_ref(), "h") {
                        let total = r.data["invalidated_count"].as_u64().unwrap();
                        see(&what, usize::try_from(total).unwrap(), &r);
                    }
                }
            }
        }
    }

    /// The sentence of a journal line, after the words of the event.
    fn sentence(line: &str) -> &str {
        let (head, sentence) = line.split_once(": ").unwrap();
        assert!(head.contains(" invalidated="), "{line}");
        sentence
    }

    /// A level lowered from a known one that made no procedure `invalid`
    /// writes no line of error priority or above, only the warning. A
    /// level before that is not known stays critical.
    #[test]
    fn a_lowering_with_nothing_cancelled_is_not_an_error_line() {
        let (mut warnings, mut critical) = (0, 0);
        every_line(|what, total, r| {
            if total > 0 {
                return;
            }
            if r.serious.is_empty() {
                assert_eq!(r.data["lowered"], false, "{what}");
                return;
            }
            assert_eq!(r.data["lowered"], true, "{what}");
            assert_eq!(r.serious.len(), 1, "{what}");
            let line = r.serious[0].as_str();
            if r.data["before"] == UNKNOWN {
                assert!(line.starts_with("<3>pezated-exec "), "{what}: {line}");
                assert_eq!(
                    sentence(line),
                    "pezate cannot tell the previous protection level of this host.",
                    "{what}"
                );
                critical += 1;
            } else {
                assert!(line.starts_with("<4>pezated-exec "), "{what}: {line}");
                assert!(
                    line.ends_with("; no procedure was waiting, so nothing was cancelled."),
                    "{what}: {line}"
                );
                warnings += 1;
            }
        });
        assert!(warnings > 0 && critical > 0);
    }

    /// No line says that zero procedures were cancelled: the lines that
    /// count procedures count at least one each and, together, every one
    /// made `invalid`; with none made `invalid` no line says that any
    /// was.
    #[test]
    fn no_line_counts_zero_procedures() {
        let mut counted = 0;
        every_line(|what, total, r| {
            if r.serious.is_empty() {
                assert_eq!(total, 0, "{what}");
                return;
            }
            let mut sum = 0;
            for line in &r.serious {
                let text = sentence(line);
                assert!(
                    !text.starts_with("0 ") && !text.contains(" 0 "),
                    "{what}: {line}"
                );
                if total == 0 {
                    assert!(!text.contains("procedure(s)"), "{what}: {line}");
                    assert!(!text.contains("were cancelled"), "{what}: {line}");
                    continue;
                }
                assert!(line.starts_with("<3>pezated-exec "), "{what}: {line}");
                assert!(
                    text.contains(" were cancelled. Run pezate check "),
                    "{what}: {line}"
                );
                let before = text.split(" procedure(s) ").next().unwrap();
                let n: usize = before.rsplit(' ').next().unwrap().parse().unwrap();
                assert!(n > 0, "{what}: {line}");
                sum += n;
            }
            if total > 0 {
                assert_eq!(sum, total, "{what}");
                counted += 1;
            }
        });
        assert!(counted > 0);
    }

    /// No sentence of a journal line has the word `unknown`, whatever the
    /// levels and the counts; only the words of the event before it do.
    #[test]
    fn no_sentence_says_unknown() {
        let (mut lines, mut heads) = (0, 0);
        every_line(|what, _, r| {
            for line in &r.serious {
                assert!(!sentence(line).contains(UNKNOWN), "{what}: {line}");
                lines += 1;
                if line.contains("before=unknown ") {
                    assert_eq!(r.data["before"], UNKNOWN, "{what}");
                    heads += 1;
                }
            }
        });
        assert!(lines > 0 && heads > 0);
    }

    #[test]
    fn a_raised_level_is_logged_without_notice() {
        for (to, word) in [
            ("[host]\nprotection_level = \"PL2\"\n", "PL2"),
            ("", "not_declared"),
            ("[host]\nprotection_level = \"PL9\"\n", "invalid"),
        ] {
            let ch = compare(&cfg(PL1), &cfg(to));
            assert_eq!(ch.len(), 1, "{word}");
            assert!(!ch[0].lowered, "{word}");
            let r = records(&ch, None, "h");
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].data["after"], word);
            assert_eq!(r[0].data["lowered"], false);
            assert_eq!(r[0].data["invalidated_count"], 0);
            assert!(r[0].serious.is_empty(), "{word}");
        }
        // Not declared to PL2: another word, the same effective level.
        let ch = compare(&cfg(""), &cfg("[host]\nprotection_level = \"PL2\"\n"));
        assert_eq!(ch.len(), 1);
        assert!(!ch[0].lowered);
    }

    #[test]
    fn nothing_changed_logs_nothing() {
        let ch = compare(&cfg(PL1), &cfg(PL1));
        assert!(ch.is_empty());
        assert!(records(&ch, None, "h").is_empty());
    }

    #[test]
    fn other_settings_lowered_are_one_serious_event() {
        let to = "[host]\nprotection_level = \"PL1\"\n[approval]\nsecond_signer = \"same\"\n\
                  [snapshot]\nbackend = \"none\"\n[rollback]\nmode = \"manual\"\n";
        let from = "[host]\nprotection_level = \"PL1\"\n[approval]\nsecond_signer = \"other\"\n";
        let ch = compare(&cfg(from), &cfg(to));
        let r = records(&ch, None, "h");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].event, "config_lowered");
        assert_eq!(
            r[0].data["changes"],
            json!([
                {"field": "approval.second_signer", "before": "other", "after": "same"},
                {"field": "snapshot.backend", "before": "snapper", "after": "none"},
                {"field": "rollback.mode", "before": "auto", "after": "manual"},
            ])
        );
        assert_eq!(
            r[0].serious[0].as_str(),
            "<3>pezated-exec config_lowered fields=approval.second_signer:other>same,snapshot.backend:snapper>none,rollback.mode:auto>manual: Protective settings were lowered since the last start."
        );
        // Raised back: not logged.
        let back = compare(&cfg(to), &cfg(from));
        assert_eq!(back.len(), 3);
        assert!(back.iter().all(|c| !c.lowered));
        assert!(records(&back, None, "h").is_empty());
    }

    #[test]
    fn approval_mode_to_automatic_is_lowered() {
        let mut was = cfg(PL1);
        let mut now = was.clone();
        now.insert(APPROVAL_MODE.into(), "auto-low-risk".into());
        let ch = compare(&was, &now);
        assert_eq!(ch.len(), 1);
        assert!(ch[0].lowered);
        was.insert(APPROVAL_MODE.into(), "auto-kev".into());
        assert!(compare(&was, &now)[0].lowered);
        assert!(!compare(&now, &cfg(PL1))[0].lowered);
    }

    /// A forged or damaged record never gives less notice: a word that is
    /// not the setting's is `unknown` and lowered; a setting not recorded
    /// is only recorded; a recorded value is never copied into a line.
    #[test]
    fn a_forged_record_gives_more_notice_never_less() {
        let now = cfg("[host]\nprotection_level = \"PL3\"\n");
        let mut was = now.clone();
        was.insert(PROTECTION_LEVEL.into(), "PL9 <script>\n".into());
        let ch = compare(&was, &now);
        assert_eq!(ch[0].before, UNKNOWN);
        assert!(ch[0].lowered);
        let r = records(&ch, None, "h");
        let line = r[0].serious[0].as_str();
        assert!(line.contains("before=unknown after=PL3"), "{line}");
        assert!(!line.contains("script") && !line.contains('\n'));
        // A record without the setting: nothing to compare.
        let mut partial = now.clone();
        partial.remove(PROTECTION_LEVEL);
        partial.insert("other.key".into(), "x".into());
        assert!(compare(&partial, &now).is_empty());
        assert!(compare(&BTreeMap::new(), &now).is_empty());
    }

    /// A word loaded now that the list does not have (a setting added to
    /// the configuration but not here) is `unknown` and lowered, so it is
    /// never skipped.
    #[test]
    fn a_word_missing_from_the_list_now_is_lowered() {
        let was = cfg(PL1);
        let mut now = was.clone();
        now.insert(SNAPSHOT_BACKEND.into(), "zfs".into());
        let ch = compare(&was, &now);
        assert_eq!(ch.len(), 1);
        assert_eq!((ch[0].before, ch[0].after), ("snapper", UNKNOWN));
        assert!(ch[0].lowered);
        let rec = records(&ch, None, "h");
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].serious.len(), 1);
    }

    /// The restore methods rank snapper, then the diff backup, then none:
    /// each step down is lowered, each step up is not.
    #[test]
    fn restore_methods_are_ranked() {
        let with = |b: &str| {
            let mut m = cfg(PL1);
            m.insert(SNAPSHOT_BACKEND.into(), b.into());
            m
        };
        for (from, to, low) in [
            ("snapper", "diff-backup", true),
            ("snapper", "none", true),
            ("diff-backup", "none", true),
            ("diff-backup", "snapper", false),
            ("none", "diff-backup", false),
            ("none", "snapper", false),
        ] {
            let ch = compare(&with(from), &with(to));
            assert_eq!(ch.len(), 1, "{from}>{to}");
            assert_eq!(ch[0].lowered, low, "{from}>{to}");
        }
    }
}
