// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The scripts of script steps on receipt: checked against the procedure
//! before anything else of V1, then the script step is refused as before,
//! and nothing is stored.

use super::*;
use pezate_ipc::scripts::{
    SCRIPT_BUNDLE_DUPLICATE, SCRIPT_BUNDLE_EXTRA, SCRIPT_BUNDLE_MISSING, SCRIPT_BUNDLE_TOO_LARGE,
    SCRIPT_CANON_BYTES_MISMATCH, SCRIPT_CANON_SHA256_MISMATCH, SCRIPT_DATA_BYTES_MISMATCH,
    SCRIPT_DATA_NAME_MISMATCH, SCRIPT_DATA_SHA256_MISMATCH, SCRIPT_HUMAN_BYTES_MISMATCH,
    SCRIPT_HUMAN_SHA256_MISMATCH,
};
use pezate_ipc::{DataSection, ScriptBundle};
use pezate_plan_model::{DataRef, ScriptStep};

/// A change to a bundle.
type Change = fn(&mut ScriptBundle);

fn bundle(step: u32) -> ScriptBundle {
    ScriptBundle {
        step,
        canon: "set -euo pipefail\nsystemctl reload -- nginx.service\n".into(),
        data: vec![DataSection {
            name: "d1".into(),
            content: "server_tokens off;\n".into(),
        }],
        human: "#!/bin/bash\nset -euo pipefail\nsystemctl reload nginx.service\n".into(),
    }
}

fn script_step(b: &ScriptBundle) -> Step {
    Step::LevelB(ScriptStep {
        canon_version: pezate_plan_model::LEVEL_B_CANON_VERSION.into(),
        canon_sha256: plan::hash_bytes(b.canon.as_bytes()),
        canon_bytes: b.canon.len() as u64,
        human_sha256: plan::hash_bytes(b.human.as_bytes()),
        human_bytes: b.human.len() as u64,
        data: b
            .data
            .iter()
            .map(|d| DataRef {
                name: d.name.clone(),
                sha256: plan::hash_bytes(d.content.as_bytes()),
                bytes: d.content.len() as u64,
            })
            .collect(),
    })
}

/// A procedure with one script step at index 2, and its bundle.
fn with_script() -> (Vec<u8>, ScriptBundle) {
    let b = bundle(2);
    (procedure("pp-1", vec![script_step(&b)]), b)
}

/// Nothing was accepted: no procedure, no stored scripts, no save.
fn nothing_kept(x: &Executor<Fake>) {
    assert_eq!(x.state("pp-1"), None);
    assert!(x.host.stored_scripts.is_empty());
    assert!(x.host.saved.is_empty());
}

#[test]
fn a_matching_bundle_is_verified_then_the_script_step_refused() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let (bytes, b) = with_script();
    // Without the scripts, the step is not even looked at.
    assert_eq!(x.submit(&bytes).unwrap_err().code, SCRIPT_BUNDLE_MISSING);
    // With the right scripts the check passes, and V1 refuses the script
    // step as before: the runner does not exist yet.
    assert_eq!(
        x.submit_with_scripts(&bytes, std::slice::from_ref(&b))
            .unwrap_err()
            .code,
        "level_b_unsupported"
    );
    nothing_kept(&x);
}

#[test]
fn each_mismatch_is_refused_on_receipt() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let (bytes, good) = with_script();
    let cases: [(&str, Change); 7] = [
        (SCRIPT_CANON_SHA256_MISMATCH, |b| {
            b.canon = b.canon.replace("reload", "reXoad")
        }),
        (SCRIPT_CANON_BYTES_MISMATCH, |b| b.canon.push('\n')),
        (SCRIPT_HUMAN_SHA256_MISMATCH, |b| {
            b.human = b.human.replace("bash", "bXsh")
        }),
        (SCRIPT_HUMAN_BYTES_MISMATCH, |b| {
            b.human.pop();
        }),
        (SCRIPT_DATA_NAME_MISMATCH, |b| b.data[0].name = "d2".into()),
        (SCRIPT_DATA_SHA256_MISMATCH, |b| {
            b.data[0].content = b.data[0].content.replace("off", "ofX")
        }),
        (SCRIPT_DATA_BYTES_MISMATCH, |b| b.data[0].content.push(' ')),
    ];
    for (want, change) in cases {
        let mut b = good.clone();
        change(&mut b);
        assert_eq!(x.submit_with_scripts(&bytes, &[b]).unwrap_err().code, want);
    }
    nothing_kept(&x);
}

#[test]
fn missing_extra_duplicate_and_over_size_bundles_are_refused() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let (bytes, good) = with_script();
    let refuse = |x: &mut Executor<Fake>, bytes: &[u8], s: &[ScriptBundle]| {
        x.submit_with_scripts(bytes, s).unwrap_err().code
    };
    assert_eq!(refuse(&mut x, &bytes, &[]), SCRIPT_BUNDLE_MISSING);
    assert_eq!(
        refuse(&mut x, &bytes, &[good.clone(), bundle(1)]),
        SCRIPT_BUNDLE_EXTRA
    );
    assert_eq!(
        refuse(&mut x, &bytes, &[good.clone(), good.clone()]),
        SCRIPT_BUNDLE_DUPLICATE
    );
    let mut big = good.clone();
    big.canon = "a".repeat(pezate_plan_model::MAX_SCRIPT_BYTES + 1);
    assert_eq!(refuse(&mut x, &bytes, &[big]), SCRIPT_BUNDLE_TOO_LARGE);
    // A procedure without script steps takes no scripts.
    let plain = procedure("pp-1", vec![]);
    assert_eq!(refuse(&mut x, &plain, &[bundle(2)]), SCRIPT_BUNDLE_EXTRA);
    nothing_kept(&x);
}

#[test]
fn a_procedure_without_script_steps_is_accepted_as_before() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.submit_with_scripts(&procedure("pp-1", vec![]), &[])
        .unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    // Nothing to store: no scripts.
    assert!(x.host.stored_scripts.is_empty());
}
