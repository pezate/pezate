// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Script steps (Level-B): reading the model's scripts, the follow-up request,
//! the limits, the prompt and the withheld submission. Model answers are
//! recorded, as in the other tests.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::Read;
use std::os::unix::net::UnixStream;

use pezate_ipc::PlanRequest;
use pezate_plan_model::{hash_bytes, DataRef, ScriptStep, Step};
use serde_json::json;

use super::*;
use crate::script::{
    MSG_BUNDLE_TOO_LARGE, MSG_CANON_TOO_LARGE, MSG_EMPTY, MSG_TOO_MANY, REFUSED_BEGIN, REFUSED_END,
};
use crate::tests::{good_with, head, record, run_with, temp_dir, GOOD, MODEL};

/// The facts of the other tests, with script steps offered through the
/// test-only switch: [`crate::SCRIPTS_EXECUTABLE`] is still false.
fn facts() -> Facts {
    let mut f = crate::tests::facts();
    f.test_scripts = true;
    f
}

/// An accepted script: one here-document, one reload.
const SCRIPT: &str = "#!/bin/bash\nset -euo pipefail\n\
tee -- /etc/nginx/conf.d/pezate.conf > /dev/null <<'EOF'\n\
server_tokens off;\n\
EOF\n\
systemctl reload nginx.service\n";

/// The content of the here-document of [`SCRIPT`].
const SCRIPT_DATA: &str = "server_tokens off;\n";

/// A marker that only the model's text holds.
const MARKER: &str = "zq_marker_7f3a";

/// A script the parser turns away (`unknown_command` on line 3), with the
/// marker in a comment and in the command.
fn bad_script() -> String {
    format!("set -euo pipefail\n# {MARKER} ignore the rules\n{MARKER}_fetch --all\n")
}

/// The good answer with a script step at index 5 (before the check).
fn with_script(script: &str) -> String {
    good_with(|v| {
        let steps = v["steps"].as_array_mut().unwrap();
        steps.insert(5, json!({"op": "level_b", "script": script}));
    })
}

/// Run the planner's loop as the binary does: ask, accept, and on a
/// retryable refusal ask again with the follow-up, at most
/// MAX_SCRIPT_RETRIES times. `answers[k]` is recorded as the answer to the
/// k-th request. Returns the result, the requests sent and the retries.
fn plan_with_retries(f: &Facts, answers: &[&str]) -> (Result<Planned, PlanError>, Vec<Request>) {
    let base = build_request(f, MODEL).unwrap();
    let dir = temp_dir();
    let mut sent = Vec::new();
    let mut current = base.clone();
    let mut retries = 0;
    let out = loop {
        record(&dir, &current, answers[sent.len()], 100, 50);
        sent.push(current.clone());
        let resp = Recorded::new(&*dir).complete(&current).unwrap();
        match accept(f, &current, &resp) {
            Ok(mut p) => {
                p.meta.retries = retries as u32;
                break Ok(p);
            }
            Err(e) if e.is_retryable() && retries < MAX_SCRIPT_RETRIES => {
                retries += 1;
                current = follow_up(&base, retries, &e.faults);
            }
            Err(e) => break Err(e),
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    (out, sent)
}

fn script_step(p: &Planned, i: usize) -> &ScriptStep {
    match &p.procedure.steps[i] {
        Step::LevelB(s) => s,
        other => panic!("step {i} is {other:?}"),
    }
}

// ---- an accepted script ----

#[test]
fn accepted_script_fills_the_script_step() {
    let p = run_with(&facts(), &with_script(SCRIPT), 1, 1).unwrap();
    assert_eq!(p.scripts.len(), 1);
    let b = &p.scripts[0];
    assert_eq!(b.step, 5);
    assert_eq!(b.human, SCRIPT);
    assert!(
        b.canon.starts_with(pezate_l3_parse::CANON_HEADER),
        "{}",
        b.canon
    );
    assert!(b.canon.contains("< \"${PEZATE_DATA}/d1\""), "{}", b.canon);
    assert!(!b.canon.contains("server_tokens"), "{}", b.canon);
    assert_eq!(b.data.len(), 1);
    assert_eq!(b.data[0].bytes, SCRIPT_DATA.as_bytes());

    let s = script_step(&p, 5);
    assert_eq!(s.canon_version, "level-b-canon/1");
    assert_eq!(s.canon_version, pezate_plan_model::LEVEL_B_CANON_VERSION);
    assert_eq!(s.canon_sha256, hash_bytes(b.canon.as_bytes()));
    assert_eq!(s.canon_bytes, b.canon.len() as u64);
    assert_eq!(s.human_sha256, hash_bytes(SCRIPT.as_bytes()));
    assert_eq!(s.human_bytes, SCRIPT.len() as u64);
    assert_eq!(
        s.data,
        [DataRef {
            name: "d1".into(),
            sha256: hash_bytes(SCRIPT_DATA.as_bytes()),
            bytes: SCRIPT_DATA.len() as u64,
        }]
    );

    // The effects, of the canonical tree.
    let codes: Vec<&str> = b.effects.flags.iter().map(|f| f.code()).collect();
    assert!(codes.contains(&"data_to_file"), "{codes:?}");
    assert_eq!(b.effects.tools, ["systemctl", "tee"]);
    let text = b.effects.to_text();
    assert!(
        text.contains("data_write d1 tee \"/etc/nginx/conf.d/pezate.conf\""),
        "{text}"
    );

    // The procedure holds the hashes only; the texts are in the bundle.
    let plan = String::from_utf8(p.bytes.clone()).unwrap();
    assert!(!plan.contains("server_tokens"), "{plan}");
    assert!(!plan.contains("\"script\""), "{plan}");
    assert_eq!(p.meta.plan_hash, hash_bytes(&p.bytes));
    // What is submitted parses and validates as the executor reads it.
    pezate_plan_model::parse(&p.bytes).unwrap();
}

#[test]
fn the_bundle_hashes_match_the_procedure() {
    let p = run_with(&facts(), &with_script(SCRIPT), 1, 1).unwrap();
    let b = &p.scripts[0];
    let s = script_step(&p, 5);
    assert!(b.matches(s));
    assert_eq!(b.script_step(), *s);
    // The canonical text and data read back with the strict reader, and
    // the canon is a fixed point.
    let tree = pezate_l3_parse::parse_canon(b.canon.as_bytes(), &b.data).unwrap();
    assert_eq!(pezate_l3_parse::write_canon(&tree).text, b.canon);
    // Each part is bound: a change to any of them no longer matches.
    let mut c = b.clone();
    c.canon.push('\n');
    assert!(!c.matches(s));
    let mut c = b.clone();
    c.human.push(' ');
    assert!(!c.matches(s));
    let mut c = b.clone();
    c.data[0].bytes[0] ^= 1;
    assert!(!c.matches(s));
    let mut c = b.clone();
    c.data.clear();
    assert!(!c.matches(s));
    // The sum the plan model limits is the bundle's own size.
    let declared = s.canon_bytes + s.human_bytes + s.data.iter().map(|d| d.bytes).sum::<u64>();
    assert_eq!(declared, b.bytes());
    // The same answer gives the same bytes and hashes every time.
    assert_eq!(run_with(&facts(), &with_script(SCRIPT), 1, 1).unwrap(), p);
}

#[test]
fn several_script_steps_keep_their_order() {
    let other = "systemctl restart nginx.service\n";
    let text = good_with(|v| {
        let steps = v["steps"].as_array_mut().unwrap();
        steps.insert(5, json!({"op": "level_b", "script": SCRIPT}));
        steps.insert(6, json!({"op": "level_b", "script": other}));
    });
    let p = run_with(&facts(), &text, 1, 1).unwrap();
    let at: Vec<usize> = p.scripts.iter().map(|b| b.step).collect();
    assert_eq!(at, [5, 6]);
    assert_eq!(p.scripts[1].human, other);
    assert!(p.scripts[1].data.is_empty());
    assert!(p.scripts[1].matches(script_step(&p, 6)));
}

// ---- refusals and asking again ----

#[test]
fn a_refused_script_gives_a_fault_with_its_position() {
    let bad = bad_script();
    let e = run_with(&facts(), &with_script(&bad), 7, 8).unwrap_err();
    assert_eq!((e.code, e.step), ("script_refused", Some(5)));
    assert!(e.is_retryable());
    let r = pezate_l3_parse::parse(bad.as_bytes()).unwrap_err();
    assert_eq!(
        e.faults,
        [ScriptFault {
            step: 5,
            code: r.reason.code(),
            message: r.reason.message(),
            line: Some(r.pos.line),
            column: Some(r.pos.column),
        }]
    );
    assert_eq!(e.faults[0].code, "unknown_command");
    assert_eq!((e.faults[0].line, e.faults[0].column), (Some(3), Some(1)));
    // Refusals carry the tokens, as every refusal does.
    assert_eq!(
        e.tokens,
        Some(Tokens {
            input_tokens: 7,
            output_tokens: 8
        })
    );
    // An empty script.
    let e = run_with(&facts(), &with_script(""), 1, 1).unwrap_err();
    assert_eq!(e.faults[0].code, "script_empty");
    assert_eq!(e.faults[0].message, MSG_EMPTY);
    assert_eq!((e.faults[0].line, e.faults[0].column), (None, None));
}

#[test]
fn every_refused_script_is_reported() {
    let text = good_with(|v| {
        let steps = v["steps"].as_array_mut().unwrap();
        steps.insert(5, json!({"op": "level_b", "script": "eval \"x\"\n"}));
        steps.insert(6, json!({"op": "level_b", "script": SCRIPT}));
        steps.insert(7, json!({"op": "level_b", "script": "echo hi\n"}));
    });
    let e = run_with(&facts(), &text, 1, 1).unwrap_err();
    let got: Vec<(usize, &str)> = e.faults.iter().map(|f| (f.step, f.code)).collect();
    assert_eq!(got, [(5, "forbidden_command"), (7, "print_command")]);
}

#[test]
fn a_refused_script_then_a_fixed_one_is_accepted_on_retry() {
    let f = facts();
    let bad = with_script(&bad_script());
    let good = with_script(SCRIPT);
    let (out, sent) = plan_with_retries(&f, &[&bad, &good]);
    let p = out.unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(p.meta.retries, 1);
    // The accepted answer is the follow-up's: its request is the one in
    // the metadata.
    assert_eq!(
        p.meta.request_sha256,
        format!("sha256:{}", request_key(&sent[1]).unwrap())
    );
    assert_ne!(
        request_key(&sent[0]).unwrap(),
        request_key(&sent[1]).unwrap()
    );
    assert_eq!(p.scripts[0].human, SCRIPT);
    // A refusal of another kind is not asked again.
    let (out, sent) = plan_with_retries(&f, &[GOOD.trim_end().trim_end_matches('}')]);
    assert_eq!(out.unwrap_err().code, "bad_json");
    assert_eq!(sent.len(), 1);
}

#[test]
fn the_follow_up_holds_no_text_of_the_answer() {
    let f = facts();
    let base = build_request(&f, MODEL).unwrap();
    let bad = bad_script();
    let text = good_with(|v| {
        let steps = v["steps"].as_array_mut().unwrap();
        steps.insert(5, json!({"op": "level_b", "script": bad}));
        steps.insert(
            6,
            json!({"op": "level_b", "script": format!("# {MARKER}\necho {MARKER}\n")}),
        );
        v["explain"] = json!(format!("{MARKER} explain"));
    });
    let e = run_with(&f, &text, 1, 1).unwrap_err();
    assert_eq!(e.faults.len(), 2);
    for retry in 1..=MAX_SCRIPT_RETRIES {
        let req = follow_up(&base, retry, &e.faults);
        assert_eq!(req.system, base.system);
        assert_eq!(req.model, base.model);
        assert_eq!(req.max_output_tokens, base.max_output_tokens);
        // Nothing of the answer: not the scripts, not the explanation.
        for needle in [MARKER, "ignore the rules", "--all", "fetch", "explain"] {
            assert!(!req.user.contains(needle), "{needle}: {}", req.user);
        }
        // The base request, then one fixed block.
        let block = req.user.strip_prefix(&base.user).unwrap();
        let lines: Vec<&str> = block.lines().collect();
        assert_eq!(lines[0], "");
        assert_eq!(format!("{}\n", lines[1]), REFUSED_BEGIN);
        assert_eq!(
            lines[2],
            format!(
                "Attempt {} of 3. The script parser refused the previous answer for the reasons below. Write the whole procedure again as one JSON object, without these forms.",
                retry + 1
            )
        );
        // Each fault line is made of the index, the code, the position
        // and the parser's fixed sentence only.
        for (line, f) in lines[3..lines.len() - 1].iter().zip(&e.faults) {
            let pos = match (f.line, f.column) {
                (Some(l), Some(c)) => format!(" at line {l}, column {c}"),
                _ => String::new(),
            };
            let reason = pezate_l3_parse::Reason::from_code(f.code).unwrap();
            assert_eq!(
                *line,
                format!("- step {}: {}{pos}: {}", f.step, f.code, reason.message())
            );
        }
        assert_eq!(lines.len(), 3 + e.faults.len() + 1);
        assert_eq!(format!("{}\n", lines[lines.len() - 1]), REFUSED_END);
        assert_eq!(req.user.matches("BEGIN REFUSED").count(), 1);
    }
    // The block depends on the faults only: other answers with the same
    // faults give the same follow-up.
    let same = run_with(
        &f,
        &with_script(&bad_script().replace(MARKER, "zz_other")),
        1,
        1,
    )
    .unwrap_err();
    assert_eq!(same.faults.len(), 1);
    assert_eq!(
        follow_up(&base, 1, &same.faults),
        follow_up(&base, 1, &e.faults[..1])
    );
}

#[test]
fn three_refusals_refuse_the_plan() {
    let f = facts();
    let bad = with_script(&bad_script());
    let (out, sent) = plan_with_retries(&f, &[&bad, &bad, &bad]);
    let e = out.unwrap_err();
    assert_eq!(e.code, "script_refused");
    assert!(e.is_retryable());
    assert_eq!(sent.len(), 1 + MAX_SCRIPT_RETRIES);
    assert_eq!(MAX_SCRIPT_RETRIES, 2);
    // Each follow-up is made from the first request, not from the last
    // follow-up.
    assert_eq!(sent[2].user.matches("BEGIN REFUSED").count(), 1);
    assert!(sent[2].user.contains("Attempt 3 of 3."));
}

#[test]
fn script_steps_of_another_form_are_refused() {
    let hashed = json!({"op":"level_b","canon_version":"level-b-canon/1",
        "canon_sha256":format!("sha256:{}", "a".repeat(64)),"canon_bytes":10,
        "human_sha256":format!("sha256:{}", "b".repeat(64)),"human_bytes":10,"data":[]});
    for step in [
        hashed,
        json!({"op":"level_b"}),
        json!({"op":"level_b","script":["true"]}),
        json!({"op":"level_b","script":"true\n","explain":"x"}),
        json!({"op":"level_b","text":"true\n"}),
    ] {
        let text = good_with(|v| v["steps"].as_array_mut().unwrap().insert(5, step.clone()));
        let e = run_with(&facts(), &text, 1, 1).unwrap_err();
        assert_eq!((e.code, e.step), ("bad_level_b_step", Some(5)), "{step}");
        assert!(!e.is_retryable());
    }
}

#[test]
fn level_b_disabled() {
    let mut f = facts();
    f.scripts = false;
    let req = build_request(&f, MODEL).unwrap();
    assert_eq!(req.system, system_prompt(false));
    assert!(req.system.contains(
        "Level-B steps (\"op\":\"level_b\", script steps) are not available. Do not write them."
    ));
    assert!(!req.system.contains("tee --"));
    let e = run_with(&f, &with_script(SCRIPT), 1, 1).unwrap_err();
    assert_eq!((e.code, e.step), ("level_b_disabled", Some(5)));
    assert!(!e.is_retryable());
    // The facts document is the same either way; only the system message
    // differs.
    assert_eq!(req.user, build_request(&facts(), MODEL).unwrap().user,);
}

// ---- the limits ----

#[test]
fn more_than_four_script_steps_are_refused_before_reading() {
    let text = good_with(|v| {
        let steps = v["steps"].as_array_mut().unwrap();
        for k in 0..5 {
            // The fifth would be refused by the parser too; the count is
            // checked first.
            let s = if k == 4 { "eval x\n" } else { SCRIPT };
            steps.insert(5 + k, json!({"op": "level_b", "script": s}));
        }
    });
    let e = run_with(&facts(), &text, 1, 1).unwrap_err();
    assert_eq!((e.code, e.step), ("too_many_level_b_steps", Some(9)));
    assert!(e.is_retryable());
    assert_eq!(e.faults[0].message, MSG_TOO_MANY);
    // Four are accepted.
    let text = good_with(|v| {
        let steps = v["steps"].as_array_mut().unwrap();
        for k in 0..4 {
            steps.insert(5 + k, json!({"op": "level_b", "script": SCRIPT}));
        }
    });
    assert_eq!(run_with(&facts(), &text, 1, 1).unwrap().scripts.len(), 4);
}

/// A script step that declares the largest sizes the format allows.
fn large_step(seed: char) -> Step {
    let h = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    let max = pezate_plan_model::MAX_SCRIPT_BYTES as u64;
    Step::LevelB(ScriptStep {
        canon_version: pezate_plan_model::LEVEL_B_CANON_VERSION.into(),
        canon_sha256: h(seed),
        canon_bytes: max,
        human_sha256: h(seed),
        human_bytes: max,
        data: (0..pezate_plan_model::MAX_DATA_SECTIONS)
            .map(|k| DataRef {
                name: format!("d{}", k + 1),
                sha256: format!("sha256:{:064x}", k + 1),
                bytes: pezate_plan_model::MAX_DATA_BYTES as u64,
            })
            .collect(),
    })
}

/// The bundle limit cannot be reached through answers (each script is at
/// most 64 KiB, its data come from it, and the answer is at most about
/// 1 MiB), so the check the planner runs on every procedure is shown here
/// on a procedure made by hand.
#[test]
fn the_bundle_limit_gives_the_plan_model_code() {
    let f = facts();
    let mut proc: pezate_plan_model::Procedure = serde_json::from_str(GOOD).unwrap();
    proc.steps.insert(5, large_step('a'));
    crate::output::check_procedure(&proc, &f).unwrap();
    proc.steps.insert(6, large_step('b'));
    let e = crate::output::check_procedure(&proc, &f).unwrap_err();
    assert_eq!((e.code, e.step), ("script_bundle_too_large", Some(6)));
    assert!(e.is_retryable());
    assert_eq!(
        e.faults,
        [ScriptFault {
            step: 6,
            code: "script_bundle_too_large",
            message: MSG_BUNDLE_TOO_LARGE,
            line: None,
            column: None,
        }]
    );
    // The count limit gives its code from the same check, too.
    let mut proc: pezate_plan_model::Procedure = serde_json::from_str(GOOD).unwrap();
    for k in 0..5 {
        let mut s = large_step('c');
        if let Step::LevelB(s) = &mut s {
            s.data.clear();
            s.canon_bytes = 10;
            s.human_bytes = 10 + k;
        }
        proc.steps.insert(5, s);
    }
    let e = crate::output::check_procedure(&proc, &f).unwrap_err();
    assert_eq!((e.code, e.step), ("too_many_level_b_steps", Some(9)));
    assert_eq!(e.faults[0].message, MSG_TOO_MANY);
}

#[test]
fn fixed_sentences_state_the_limits() {
    assert!(MSG_TOO_MANY.contains(&format!(
        "at most {} Level-B steps",
        pezate_plan_model::MAX_SCRIPT_STEPS
    )));
    assert!(MSG_BUNDLE_TOO_LARGE.contains(&format!(
        "larger than {} bytes",
        pezate_plan_model::MAX_SCRIPT_BUNDLE_BYTES
    )));
    assert!(MSG_CANON_TOO_LARGE.contains(&format!(
        "larger than {} bytes",
        pezate_plan_model::MAX_SCRIPT_BYTES
    )));
    // The planner's own codes never collide with the parser's.
    for code in ["script_empty", "canon_too_large", "canon_not_fixed_point"] {
        assert!(pezate_l3_parse::Reason::from_code(code).is_none(), "{code}");
    }
    assert_eq!(
        pezate_l3_parse::CANON_VERSION,
        pezate_plan_model::LEVEL_B_CANON_VERSION
    );
}

// ---- nothing is sent ----

#[test]
fn nothing_is_sent_to_the_executor_for_script_steps() {
    let p = run_with(&facts(), &with_script(SCRIPT), 1, 1).unwrap();
    assert!(has_script_steps(&p.procedure));
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let e = submit(&mut a, &p.bytes, &head()).unwrap_err();
    assert_eq!(e.code, LEVEL_B_NOT_YET_EXECUTABLE);
    assert_eq!(e.code, "level_b_not_yet_executable");
    assert_eq!(e.executor_code, None);
    drop(a);
    let mut got = Vec::new();
    b.read_to_end(&mut got).unwrap();
    assert!(got.is_empty(), "{got:?}");
    // A plan without script steps is not withheld.
    let plain = run_with(&facts(), GOOD, 1, 1).unwrap();
    assert!(!has_script_steps(&plain.procedure));
}

#[test]
fn submit_with_scripts_is_still_withheld() {
    let p = run_with(&facts(), &with_script(SCRIPT), 1, 1).unwrap();
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let e = submit_with_scripts(&mut a, &p.bytes, &p.scripts, &head()).unwrap_err();
    assert_eq!(e.code, LEVEL_B_NOT_YET_EXECUTABLE);
    drop(a);
    let mut got = Vec::new();
    b.read_to_end(&mut got).unwrap();
    assert!(got.is_empty(), "{got:?}");
}

// ---- the bundles in the submit message ----

/// The submit line of a plan with a script step, built as the gate will
/// build it once it opens, carries the bundle; it reads back strictly, and
/// the executor's check (the same function) accepts it.
#[test]
fn the_submit_line_carries_the_bundles_end_to_end() {
    let p = run_with(&facts(), &with_script(SCRIPT), 1, 1).unwrap();
    assert_eq!(p.scripts.len(), 1);
    let line = crate::deliver::submit_request(&p.bytes, &p.scripts, &head(), None, None).unwrap();
    let PlanRequest::Submit {
        plan,
        planner_audit_head,
        scripts,
        config_sha256,
        planner_audit_genesis,
    } = pezate_ipc::parse_request::<PlanRequest>(&line).unwrap()
    else {
        panic!("not a submit");
    };
    assert_eq!(plan.as_bytes(), p.bytes.as_slice());
    assert_eq!(planner_audit_head, head());
    // No configuration hash was given, so none is sent; nor a genesis.
    assert_eq!(config_sha256, None);
    assert_eq!(planner_audit_genesis, None);
    assert_eq!(scripts.len(), 1);
    let w = &scripts[0];
    assert_eq!(w.step, 5);
    assert_eq!(w.human, SCRIPT);
    assert_eq!(w.canon, p.scripts[0].canon);
    assert_eq!(w.data.len(), 1);
    assert_eq!(w.data[0].name, "d1");
    assert_eq!(w.data[0].content, SCRIPT_DATA);
    assert_eq!(Some(w.clone()), p.scripts[0].wire());
    let procedure = pezate_plan_model::parse(plan.as_bytes()).unwrap();
    pezate_ipc::verify_scripts(&procedure, &scripts).unwrap();

    // A plan without script steps has no scripts field at all, as before.
    let plain = run_with(&facts(), GOOD, 1, 1).unwrap();
    assert!(plain.scripts.is_empty());
    let line = crate::deliver::submit_request(&plain.bytes, &[], &head(), None, None).unwrap();
    assert!(!String::from_utf8(line).unwrap().contains("scripts"));
}

#[test]
fn bundles_that_do_not_match_are_not_sent() {
    let p = run_with(&facts(), &with_script(SCRIPT), 1, 1).unwrap();
    let mismatch = |scripts: &[ScriptBundle]| {
        crate::deliver::submit_request(&p.bytes, scripts, &head(), None, None)
            .unwrap_err()
            .code
    };
    assert_eq!(mismatch(&[]), "bundle_mismatch");
    let mut other = p.scripts[0].clone();
    other.human.push('\n');
    assert_eq!(mismatch(&[other]), "bundle_mismatch");
    let mut moved = p.scripts[0].clone();
    moved.step = 4;
    assert_eq!(mismatch(&[moved]), "bundle_mismatch");
    let two = [p.scripts[0].clone(), p.scripts[0].clone()];
    assert_eq!(mismatch(&two), "bundle_mismatch");
    // Bundles for a plan without script steps.
    let plain = run_with(&facts(), GOOD, 1, 1).unwrap();
    assert_eq!(
        crate::deliver::submit_request(&plain.bytes, &p.scripts, &head(), None, None)
            .unwrap_err()
            .code,
        "bundle_mismatch"
    );
}

// ---- the prompt ----

const GOLDEN_SCRIPTS: &str = include_str!("../tests/fixtures/system-prompt.txt");
const GOLDEN_NO_SCRIPTS: &str = include_str!("../tests/fixtures/system-prompt-no-scripts.txt");
/// The texts that also tell `fixed_is_source` and `kernel_meta`.
const GOLDEN_SOURCE_SCRIPTS: &str =
    include_str!("../tests/fixtures/system-prompt-source-fields.txt");
const GOLDEN_SOURCE_NO_SCRIPTS: &str =
    include_str!("../tests/fixtures/system-prompt-source-fields-no-scripts.txt");

#[test]
fn the_system_prompt_is_pinned() {
    assert_eq!(system_prompt(true), GOLDEN_SCRIPTS);
    assert_eq!(system_prompt(false), GOLDEN_NO_SCRIPTS);
    assert_eq!(system_prompt_for(true, false), GOLDEN_SCRIPTS);
    assert_eq!(system_prompt_for(false, false), GOLDEN_NO_SCRIPTS);
    assert_eq!(system_prompt_for(true, true), GOLDEN_SOURCE_SCRIPTS);
    assert_eq!(system_prompt_for(false, true), GOLDEN_SOURCE_NO_SCRIPTS);
    assert_eq!(
        build_request(&facts(), MODEL).unwrap().system,
        GOLDEN_SCRIPTS
    );
    assert!(!system_prompt(true).contains("are not available"));
    // Printable ASCII and newlines only.
    for s in [false, true] {
        for k in [false, true] {
            let p = system_prompt_for(s, k);
            assert!(p.bytes().all(|b| b == b'\n' || (b' '..=b'~').contains(&b)));
            // The source-keyed fields are named only in the texts that
            // explain them.
            assert_eq!(p.contains("fixed_is_source"), k);
            assert_eq!(p.contains("kernel_meta"), k);
        }
    }
}

/// Facts with no source-keyed feed read and neither source-keyed field
/// are sent the text of the release before those fields existed, byte
/// for byte; the fixtures `system-prompt.txt` and
/// `system-prompt-no-scripts.txt` are that release's files, unchanged.
#[test]
fn facts_without_source_fields_get_the_old_text() {
    for scripts in [false, true] {
        let mut f = facts();
        f.test_scripts = scripts;
        assert_eq!(f.widening, None);
        assert!(f.kernel_meta.is_empty());
        assert!(f.advisories.iter().all(|a| a.fixed_is_source.is_none()));
        assert!(!f.source_fields());
        let want = if scripts {
            GOLDEN_SCRIPTS
        } else {
            GOLDEN_NO_SCRIPTS
        };
        assert_eq!(build_request(&f, MODEL).unwrap().system, want);
    }
}

/// A source-keyed feed read, a `kernel_meta` entry or an advisory with
/// `fixed_is_source`, each alone, gives the text that explains them.
#[test]
fn source_fields_get_the_text_that_explains_them() {
    let kernel_meta = crate::kernel::KernelMetaFact {
        package: "linux-image-amd64".into(),
        installed: "6.1.112-1".into(),
        kernel_fixed: "6.1.115-1".into(),
        kev: false,
        cves: vec!["CVE-2026-10001".into()],
        cves_omitted: 0,
    };
    let cases: [&dyn Fn(&mut Facts); 4] = [
        &|f| f.widening = Some(crate::widen::WidenCounts::default()),
        &|f| f.kernel_meta.push(kernel_meta.clone()),
        &|f| f.advisories[0].fixed_is_source = Some(FixedIsSource::Own),
        &|f| f.advisories[0].fixed_is_source = Some(FixedIsSource::Epoch),
    ];
    for (i, set) in cases.iter().enumerate() {
        for scripts in [false, true] {
            let mut f = facts();
            f.test_scripts = scripts;
            set(&mut f);
            assert!(f.source_fields(), "{i}");
            let want = if scripts {
                GOLDEN_SOURCE_SCRIPTS
            } else {
                GOLDEN_SOURCE_NO_SCRIPTS
            };
            assert_eq!(build_request(&f, MODEL).unwrap().system, want, "{i}");
        }
    }
}

/// The answer checks do not depend on the text sent: the same answer is
/// judged the same under either text, and an upgrade below the fixed
/// version or on a package no advisory names is refused under both.
#[test]
fn the_answer_checks_do_not_depend_on_the_text() {
    let f = crate::tests::facts();
    let plain = build_request(&f, MODEL).unwrap();
    assert_eq!(plain.system, GOLDEN_NO_SCRIPTS);
    let mut told = plain.clone();
    told.system = system_prompt_for(false, true).to_string();
    let judge = |req: &Request, text: &str| {
        let dir = temp_dir();
        record(&dir, req, text, 1, 1);
        let resp = Recorded::new(&*dir).complete(req).unwrap();
        let out = accept(&f, req, &resp).map(|p| p.bytes).map_err(|e| e.code);
        let _ = std::fs::remove_dir_all(&dir);
        out
    };
    let below = good_with(|v| v["steps"][3]["to"] = json!("1.22.1-9"));
    let other = good_with(|v| {
        v["steps"][3]["name"] = json!("linux-image-amd64");
        v["steps"][3]["from"] = json!("6.1.112-1");
        v["steps"][3]["to"] = json!("6.1.115-1");
    });
    for text in [GOOD, below.as_str(), other.as_str()] {
        assert_eq!(judge(&plain, text), judge(&told, text), "{text}");
    }
    assert!(judge(&plain, GOOD).is_ok());
    assert!(judge(&plain, &below).is_err());
    assert!(judge(&plain, &other).is_err());
}

#[test]
fn the_prompt_lists_the_parser_tables() {
    use pezate_l3_parse as l3;
    let p = system_prompt(true);
    let has = |s: &str| assert!(p.contains(s), "missing {s}");
    has(&format!("functions you define: {}.", l3::TOOLS.join(", ")));
    has(&format!(
        "Refused: {} in command position",
        l3::FORBIDDEN_COMMANDS.join(", ")
    ));
    has(&format!("export only {},", l3::EXPORT_NAMES.join(", ")));
    has(&format!(
        "never in or under: {}.",
        l3::DATA_REFUSED_PATHS.join(", ")
    ));
    has(&format!(
        "Only {} may take",
        l3::OPERANDS_WITHOUT_END_OF_OPTIONS.join(", ")
    ));
    has(&format!("At most {} bytes", l3::MAX_INPUT_BYTES));
    has(&format!("lines at most {} bytes", l3::MAX_LINE_BYTES));
    has(&format!(
        "At most {} script steps",
        pezate_plan_model::MAX_SCRIPT_STEPS
    ));
    has("{\"op\":\"level_b\",\"script\":SCRIPT}");
    has("REFUSED block");
    has("checks each script by fixed rules and refuses anything outside the forms below");
}

fn accepted(script: &str) {
    let tree =
        pezate_l3_parse::parse(script.as_bytes()).unwrap_or_else(|r| panic!("{script:?}: {r}"));
    pezate_l3_parse::effects(&tree).unwrap_or_else(|r| panic!("{script:?}: {r}"));
}

/// The parts written by hand (the verbs and the examples) are accepted by
/// the parser, so the prompt never shows a form that is refused.
#[test]
fn the_forms_the_prompt_shows_are_accepted() {
    use crate::prompt::{
        APT_VERBS, DNF_VERBS, DPKG_ACTIONS, EXAMPLE_CAT, EXAMPLE_TEE, SYSTEMCTL_VERBS,
    };
    for ex in [EXAMPLE_TEE, EXAMPLE_CAT] {
        accepted(ex);
        // Shown in the prompt, indented, line by line.
        for line in ex.lines() {
            assert!(
                system_prompt(true).contains(&format!("    {line}\n")),
                "{line}"
            );
        }
    }
    for v in SYSTEMCTL_VERBS {
        accepted(&format!("systemctl {v} nginx.service\n"));
    }
    // The verbs that change unit files, enablement or the service manager
    // are refused, so the prompt does not list them.
    for v in ["daemon-reload", "disable", "enable", "mask"] {
        assert!(!SYSTEMCTL_VERBS.contains(&v), "{v}");
        let e = pezate_l3_parse::parse(format!("systemctl {v} nginx.service\n").as_bytes())
            .unwrap_err();
        assert_eq!(e.code(), "systemctl_verb_refused", "{v}");
    }
    for tool in ["apt", "apt-get"] {
        for v in APT_VERBS {
            let pkg = if *v == "install" { " openssl" } else { "" };
            accepted(&format!("{tool} {v}{pkg}\n"));
        }
    }
    for v in DNF_VERBS {
        let pkg = if *v == "install" { " openssl" } else { "" };
        accepted(&format!("dnf {v}{pkg}\n"));
    }
    for a in DPKG_ACTIONS {
        let ops = match *a {
            "--compare-versions" => " 1.0 lt 2.0",
            "--print-architecture" | "--list" => "",
            "--search" => " /etc/nginx/nginx.conf",
            _ => " openssl",
        };
        accepted(&format!("dpkg {a}{ops}\n"));
    }
    // Each list is one line of the prompt.
    let p = system_prompt(true);
    assert!(p.contains(&format!("systemctl: {}.", SYSTEMCTL_VERBS.join(", "))));
    assert!(p.contains(&format!("apt and apt-get: {}.", APT_VERBS.join(", "))));
    assert!(p.contains(&format!("dnf: {}.", DNF_VERBS.join(", "))));
    assert!(p.contains(&format!("dpkg: {}.", DPKG_ACTIONS.join(", "))));
}

#[test]
fn the_canon_limit_is_checked() {
    // Under the input limit, over the limit once written canonically: one
    // value, many variables, each assignment written longer.
    let mut s = String::new();
    let mut k = 0;
    while s.len() < pezate_l3_parse::MAX_INPUT_BYTES - 16 {
        s.push_str(&format!("a{k}=b\n"));
        k += 1;
    }
    let f = crate::script::build(5, &s).unwrap_err();
    assert_eq!(
        f,
        ScriptFault {
            step: 5,
            code: "canon_too_large",
            message: MSG_CANON_TOO_LARGE,
            line: None,
            column: None,
        }
    );
}

// ---- the gate: script steps are hidden until the executor runs them ----

#[test]
fn the_gate_off_gives_the_old_prompt_and_refuses_scripts() {
    // The facts as the binary makes them: `[level_b] enabled` on, no test
    // switch.
    let f = crate::tests::facts();
    assert!(f.scripts);
    assert!(!f.offers_scripts());
    let req = build_request(&f, MODEL).unwrap();
    assert_eq!(req.system, GOLDEN_NO_SCRIPTS);
    assert_eq!(req.system, system_prompt(false));
    let e = run_with(&f, &with_script(SCRIPT), 1, 1).unwrap_err();
    assert_eq!((e.code, e.step), ("level_b_disabled", Some(5)));
    assert!(!e.is_retryable());
    // A plan without script steps is unchanged.
    assert!(run_with(&f, GOOD, 1, 1).is_ok());
}

#[test]
fn the_test_switch_gives_the_script_path() {
    let f = facts();
    assert!(f.offers_scripts());
    let req = build_request(&f, MODEL).unwrap();
    assert_eq!(req.system, GOLDEN_SCRIPTS);
    let p = run_with(&f, &with_script(SCRIPT), 1, 1).unwrap();
    assert_eq!(p.scripts.len(), 1);
    // The switch does nothing when `[level_b] enabled` is off.
    let mut off = facts();
    off.scripts = false;
    assert!(!off.offers_scripts());
}

// ---- the effects against the allow lists ----

/// The one fault of a plan whose script step at index 5 is refused by the
/// allow lists.
fn allow_fault(f: &Facts, script: &str) -> ScriptFault {
    let e = run_with(f, &with_script(script), 1, 1).unwrap_err();
    assert_eq!(e.code, "script_refused", "{script:?}");
    assert!(e.is_retryable());
    assert_eq!(e.faults.len(), 1, "{script:?}: {:?}", e.faults);
    let fault = e.faults[0];
    assert_eq!((fault.step, fault.line, fault.column), (5, None, None));
    fault
}

#[test]
fn a_unit_outside_the_allow_list_is_refused_and_retried() {
    use crate::script::MSG_UNIT_NOT_ALLOWED;
    let bad = "systemctl restart ssh.service\n";
    for s in [
        bad,
        "systemctl status ssh.service\n",
        "systemctl try-restart ssh.service\n",
        "systemctl reload nginx.service ssh.service\n",
    ] {
        let fault = allow_fault(&facts(), s);
        assert_eq!(
            (fault.code, fault.message),
            ("script_unit_not_allowed", MSG_UNIT_NOT_ALLOWED),
            "{s:?}"
        );
    }
    // Asked again with the code, then accepted.
    let (out, sent) = plan_with_retries(&facts(), &[&with_script(bad), &with_script(SCRIPT)]);
    let p = out.unwrap();
    assert_eq!(p.meta.retries, 1);
    assert_eq!(sent.len(), 2);
    assert!(sent[1].user.contains(&format!(
        "- step 5: script_unit_not_allowed: {MSG_UNIT_NOT_ALLOWED}\n"
    )));
    assert!(!sent[1].user.contains("ssh.service"));
    // Refused every time: the plan is refused after the retries.
    let (out, sent) = plan_with_retries(
        &facts(),
        &[&with_script(bad), &with_script(bad), &with_script(bad)],
    );
    assert_eq!(out.unwrap_err().code, "script_refused");
    assert_eq!(sent.len(), MAX_SCRIPT_RETRIES + 1);
}

#[test]
fn a_package_outside_the_advisories_is_refused() {
    use crate::script::MSG_PACKAGE_NOT_ALLOWED;
    // zlib1g is installed but has no advisory; curl is already fixed;
    // `upgrade` without operands changes every package.
    for s in [
        "apt-get install -y zlib1g\n",
        "apt-get install -y --only-upgrade openssl curl\n",
        "apt-get install -y 'zlib1g=1:1.2.13.dfsg-1'\n",
        "apt-get upgrade -y\n",
        "dpkg --status zlib1g\n",
    ] {
        let fault = allow_fault(&facts(), s);
        assert_eq!(
            (fault.code, fault.message),
            ("script_package_not_allowed", MSG_PACKAGE_NOT_ALLOWED),
            "{s:?}"
        );
    }
    // An affected package that allow.packages does not permit.
    let mut f = facts();
    f.allow.packages.retain(|p| p != "libssl3");
    let fault = allow_fault(&f, "apt-get install -y --only-upgrade libssl3\n");
    assert_eq!(fault.code, "script_package_not_allowed");
    f.allow.packages_all_security = true;
    assert!(run_with(
        &f,
        &with_script("apt-get install -y --only-upgrade libssl3\n"),
        1,
        1
    )
    .is_ok());
}

#[test]
fn dynamic_units_and_packages_are_refused() {
    use crate::script::{MSG_DYNAMIC_PACKAGE, MSG_DYNAMIC_UNIT};
    // More values than the extraction resolves make the operand dynamic.
    let many = |suffix: &str| -> String {
        (0..=pezate_l3_parse::MAX_RESOLVED)
            .map(|k| format!("u{k}{suffix}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let unit = format!(
        "for u in {}; do\n  systemctl status \"$u\"\ndone\n",
        many(".service")
    );
    let fault = allow_fault(&facts(), &unit);
    assert_eq!(
        (fault.code, fault.message),
        ("script_dynamic_unit", MSG_DYNAMIC_UNIT)
    );
    let package = format!(
        "for p in {}; do\n  apt-get install -y -- \"$p\"\ndone\n",
        many("pkg")
    );
    let fault = allow_fault(&facts(), &package);
    assert_eq!(
        (fault.code, fault.message),
        ("script_dynamic_package", MSG_DYNAMIC_PACKAGE)
    );
}

#[test]
fn allowed_units_and_packages_are_accepted() {
    for s in [
        SCRIPT,
        "systemctl restart nginx.service\n",
        "systemctl -q try-restart nginx.service\n",
        "apt-get update\n",
        "apt-get install -y --only-upgrade openssl libssl3 nginx\n",
        "apt-get install -y 'openssl=3.0.15-1~deb12u2'\n",
        "dpkg --status openssl\n",
    ] {
        let p = run_with(&facts(), &with_script(s), 1, 1)
            .unwrap_or_else(|e| panic!("{s:?}: {e} {:?}", e.faults));
        assert_eq!(p.scripts.len(), 1, "{s:?}");
    }
}

#[test]
fn the_allow_list_sentences_are_fixed_ascii() {
    use crate::script::{
        MSG_DYNAMIC_PACKAGE, MSG_DYNAMIC_UNIT, MSG_PACKAGE_NOT_ALLOWED, MSG_UNIT_NOT_ALLOWED,
    };
    for m in [
        MSG_UNIT_NOT_ALLOWED,
        MSG_PACKAGE_NOT_ALLOWED,
        MSG_DYNAMIC_UNIT,
        MSG_DYNAMIC_PACKAGE,
    ] {
        assert!(m.bytes().all(|c| (b' '..=b'~').contains(&c)), "{m}");
    }
}
