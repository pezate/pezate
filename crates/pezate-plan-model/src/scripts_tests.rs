// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The check of script texts against the procedure, on the views
//! directly.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{hash_bytes, DataRef, LEVEL_B_CANON_VERSION};

const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Owned texts of one script step, as a holder of them would keep them.
#[derive(Debug, Clone)]
struct Owned {
    step: u32,
    canon: String,
    data: Vec<(String, String)>,
    human: String,
}

impl Owned {
    fn texts(&self) -> ScriptTexts<'_> {
        ScriptTexts {
            step: self.step,
            canon: &self.canon,
            data: self
                .data
                .iter()
                .map(|(name, content)| DataText { name, content })
                .collect(),
            human: &self.human,
        }
    }
}

fn views(b: &[Owned]) -> Vec<ScriptTexts<'_>> {
    b.iter().map(Owned::texts).collect()
}

fn verify(p: &Procedure, b: &[Owned]) -> Result<(), ScriptsError> {
    verify_scripts(p, &views(b))
}

fn bounds(b: &[Owned]) -> Result<(), ScriptsError> {
    check_bounds(&views(b))
}

/// A change to a procedure and its bundles.
type Change = dyn Fn(&mut Procedure, &mut Vec<Owned>);
/// A change to the bundles alone.
type Grow = dyn Fn(&mut Vec<Owned>);

fn bundle(step: u32, tag: &str) -> Owned {
    Owned {
        step,
        canon: format!("set -euo pipefail\ncat -- \"${{PEZATE_DATA}}/d1\"\n# {tag}\n"),
        data: vec![
            (
                "d1".into(),
                format!("first {tag}\n\tsecond \"quoted\" \\\n"),
            ),
            ("d2".into(), format!("other {tag}\n")),
        ],
        human: format!("#!/bin/bash\nset -euo pipefail\n# human {tag}\n"),
    }
}

fn step_of(b: &Owned) -> Step {
    Step::LevelB(ScriptStep {
        canon_version: LEVEL_B_CANON_VERSION.into(),
        canon_sha256: hash_bytes(b.canon.as_bytes()),
        canon_bytes: b.canon.len() as u64,
        human_sha256: hash_bytes(b.human.as_bytes()),
        human_bytes: b.human.len() as u64,
        data: b
            .data
            .iter()
            .map(|(name, content)| DataRef {
                name: name.clone(),
                sha256: hash_bytes(content.as_bytes()),
                bytes: content.len() as u64,
            })
            .collect(),
    })
}

/// A procedure with script steps at 1 and 3, and the bundles for them.
fn sample() -> (Procedure, Vec<Owned>) {
    let bundles = vec![bundle(1, "one"), bundle(3, "three")];
    let p = Procedure {
        schema: crate::SCHEMA.into(),
        plan_id: "pp-1".into(),
        host_id: "0".repeat(32),
        created_at: "2026-11-24T00:00:00Z".into(),
        expires_at: "2026-11-25T00:00:00Z".into(),
        inventory_hash: H.into(),
        steps: vec![
            Step::Snapshot {},
            step_of(&bundles[0]),
            Step::Snapshot {},
            step_of(&bundles[1]),
        ],
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    };
    (p, bundles)
}

fn step_mut(p: &mut Procedure, i: usize) -> &mut ScriptStep {
    match &mut p.steps[i] {
        Step::LevelB(s) => s,
        _ => panic!("not a script step"),
    }
}

fn code(p: &Procedure, b: &[Owned]) -> &'static str {
    verify(p, b).unwrap_err().code
}

/// `n` bytes of script text.
fn big(n: usize) -> String {
    "a".repeat(n - 1) + "\n"
}

/// Same length, other bytes: only the hash differs.
fn flip(s: &mut String) {
    let last = s.pop().unwrap();
    s.pop();
    s.push('X');
    s.push(last);
}

#[test]
fn a_matching_bundle_is_verified() {
    let (p, b) = sample();
    verify(&p, &b).unwrap();
    // The order of the bundles does not matter.
    let rev: Vec<_> = b.iter().rev().cloned().collect();
    verify(&p, &rev).unwrap();
    // A procedure without script steps takes no bundles.
    let mut plain = p.clone();
    plain.steps.retain(|s| !matches!(s, Step::LevelB(_)));
    verify(&plain, &[]).unwrap();
}

#[test]
fn each_mismatch_has_its_code() {
    let (p, b) = sample();
    let cases: Vec<(&str, Box<Change>)> = vec![
        (
            SCRIPT_CANON_SHA256_MISMATCH,
            Box::new(|_, b| flip(&mut b[1].canon)),
        ),
        (
            SCRIPT_CANON_BYTES_MISMATCH,
            Box::new(|p, _| step_mut(p, 3).canon_bytes += 1),
        ),
        (
            SCRIPT_CANON_BYTES_MISMATCH,
            Box::new(|_, b| b[1].canon.push('\n')),
        ),
        (
            SCRIPT_HUMAN_SHA256_MISMATCH,
            Box::new(|_, b| flip(&mut b[0].human)),
        ),
        (
            SCRIPT_HUMAN_BYTES_MISMATCH,
            Box::new(|p, _| step_mut(p, 1).human_bytes -= 1),
        ),
        (
            SCRIPT_DATA_NAME_MISMATCH,
            Box::new(|_, b| b[0].data[1].0 = "d3".into()),
        ),
        (
            SCRIPT_DATA_NAME_MISMATCH,
            Box::new(|_, b| b[0].data.swap(0, 1)),
        ),
        (
            SCRIPT_DATA_SHA256_MISMATCH,
            Box::new(|_, b| flip(&mut b[1].data[0].1)),
        ),
        (
            SCRIPT_DATA_BYTES_MISMATCH,
            Box::new(|p, _| step_mut(p, 3).data[1].bytes += 1),
        ),
        (
            SCRIPT_DATA_BYTES_MISMATCH,
            Box::new(|_, b| b[1].data[1].1.clear()),
        ),
        (SCRIPT_DATA_MISSING, Box::new(|_, b| drop(b[0].data.pop()))),
        (
            SCRIPT_DATA_EXTRA,
            Box::new(|_, b| b[0].data.push(("d3".into(), "more\n".into()))),
        ),
    ];
    for (want, change) in cases {
        let (mut p, mut b) = (p.clone(), b.clone());
        change(&mut p, &mut b);
        let e = verify(&p, &b).unwrap_err();
        assert_eq!(e.code, want);
        assert!(e.step == Some(1) || e.step == Some(3), "{e}");
        assert!(SCRIPT_CODES.contains(&e.code));
    }
}

#[test]
fn missing_extra_and_duplicate_bundles() {
    let (p, b) = sample();
    assert_eq!(code(&p, &b[..1]), SCRIPT_BUNDLE_MISSING);
    assert_eq!(code(&p, &[]), SCRIPT_BUNDLE_MISSING);
    assert_eq!(verify(&p, &b[1..]).unwrap_err().step, Some(1));
    // A bundle for a step that is not a script step, or past the end.
    for at in [0, 2, 4, u32::MAX] {
        let mut extra = b.clone();
        extra.push(bundle(at, "x"));
        assert_eq!(code(&p, &extra), SCRIPT_BUNDLE_EXTRA, "{at}");
    }
    let mut plain = p.clone();
    plain.steps.retain(|s| !matches!(s, Step::LevelB(_)));
    assert_eq!(code(&plain, &b[..1]), SCRIPT_BUNDLE_EXTRA);
    // The same step twice, even with the same bytes.
    let mut dup = b.clone();
    dup.push(b[0].clone());
    assert_eq!(code(&p, &dup), SCRIPT_BUNDLE_DUPLICATE);
}

#[test]
fn the_order_of_the_checks_is_fixed() {
    let (p, b) = sample();
    // Bounds come before everything else: an over-size text in a
    // duplicate bundle is too large, not a duplicate.
    let mut dup = b.clone();
    dup.push(Owned {
        canon: big(MAX_SCRIPT_BYTES + 1),
        ..b[0].clone()
    });
    assert_eq!(code(&p, &dup), SCRIPT_BUNDLE_TOO_LARGE);
    // A duplicate is named before an extra bundle later in the list, and
    // an extra bundle before a missing one.
    let mut both = vec![b[0].clone(), b[0].clone(), bundle(0, "x")];
    assert_eq!(code(&p, &both), SCRIPT_BUNDLE_DUPLICATE);
    both.remove(1);
    assert_eq!(code(&p, &both), SCRIPT_BUNDLE_EXTRA);
    // Script steps in procedure order: a mismatch at step 1 is named
    // before a missing bundle at step 3.
    let mut first = vec![b[0].clone()];
    flip(&mut first[0].canon);
    let e = verify(&p, &first).unwrap_err();
    assert_eq!((e.code, e.step), (SCRIPT_CANON_SHA256_MISMATCH, Some(1)));
    // Within a step: canonical script, then human form, then data, and
    // each size before its hash.
    let mut all = b.clone();
    all[0].canon.push('\n');
    flip(&mut all[0].human);
    all[0].data.pop();
    assert_eq!(code(&p, &all), SCRIPT_CANON_BYTES_MISMATCH);
    all[0].canon = b[0].canon.clone();
    assert_eq!(code(&p, &all), SCRIPT_HUMAN_SHA256_MISMATCH);
    all[0].human = b[0].human.clone();
    assert_eq!(code(&p, &all), SCRIPT_DATA_MISSING);
    let mut both = b.clone();
    both[0].data[0].1.push('\n');
    flip(&mut both[0].data[1].1);
    assert_eq!(code(&p, &both), SCRIPT_DATA_BYTES_MISMATCH);
}

#[test]
fn over_size_is_refused() {
    let (p, b) = sample();
    let cases: Vec<Box<Grow>> = vec![
        Box::new(|b| b[0].canon = big(MAX_SCRIPT_BYTES + 1)),
        Box::new(|b| b[1].human = big(MAX_SCRIPT_BYTES + 1)),
        Box::new(|b| b[0].data[0].1 = big(MAX_DATA_BYTES + 1)),
        Box::new(|b| {
            b[0].data = (1..=MAX_DATA_SECTIONS + 1)
                .map(|k| (format!("d{k}"), String::new()))
                .collect()
        }),
        Box::new(|b| {
            *b = (0..=MAX_SCRIPT_STEPS as u32)
                .map(|k| bundle(k, "n"))
                .collect()
        }),
        // Each part at its limit, but over the total.
        Box::new(|b| {
            let full = Owned {
                step: 0,
                canon: big(MAX_SCRIPT_BYTES),
                data: (1..=MAX_DATA_SECTIONS)
                    .map(|k| (format!("d{k}"), big(MAX_DATA_BYTES)))
                    .collect(),
                human: big(MAX_SCRIPT_BYTES),
            };
            assert!(full.texts().bytes() * 2 > MAX_SCRIPT_BUNDLE_BYTES);
            assert!(full.texts().bytes() <= MAX_SCRIPT_BUNDLE_BYTES);
            *b = vec![full.clone(), Owned { step: 1, ..full }];
        }),
    ];
    for change in cases {
        let mut b = b.clone();
        change(&mut b);
        assert_eq!(code(&p, &b), SCRIPT_BUNDLE_TOO_LARGE);
        assert_eq!(bounds(&b).unwrap_err().code, SCRIPT_BUNDLE_TOO_LARGE);
    }
    // The largest bundles are within bounds.
    let full: Vec<Owned> = (0..MAX_SCRIPT_STEPS as u32)
        .map(|k| Owned {
            step: k,
            canon: big(MAX_SCRIPT_BYTES),
            data: (1..=MAX_DATA_SECTIONS)
                .map(|d| (format!("d{d}"), big(MAX_DATA_BYTES / 4)))
                .collect(),
            human: big(MAX_SCRIPT_BYTES / 2),
        })
        .collect();
    bounds(&full).unwrap();
}

#[test]
fn only_printable_ascii_tab_and_newline() {
    let (p, b) = sample();
    for bad in ["\r", "\u{e9}", "\0", "\u{202e}", "\x7f"] {
        let changes: [fn(&mut Owned, &str); 4] = [
            |o, s| o.canon.push_str(s),
            |o, s| o.human.push_str(s),
            |o, s| o.data[0].1.push_str(s),
            |o, s| o.data[1].0.push_str(s),
        ];
        for change in changes {
            let mut b = b.clone();
            change(&mut b[1], bad);
            let e = verify(&p, &b).unwrap_err();
            assert_eq!((e.code, e.step), (SCRIPT_BUNDLE_BAD_TEXT, Some(3)));
            assert_eq!(bounds(&b).unwrap_err().code, SCRIPT_BUNDLE_BAD_TEXT);
        }
    }
}

#[test]
fn the_error_reads_as_its_code_and_step() {
    let e = ScriptsError {
        code: SCRIPT_BUNDLE_MISSING,
        step: Some(2),
    };
    assert_eq!(e.to_string(), "script_bundle_missing (step 2)");
    let e = ScriptsError {
        code: SCRIPT_BUNDLE_TOO_LARGE,
        step: None,
    };
    assert_eq!(e.to_string(), "script_bundle_too_large");
}
