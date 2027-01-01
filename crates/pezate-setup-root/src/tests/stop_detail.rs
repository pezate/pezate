// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The launcher's last line after the AI part gave no proposal: the
//! `STOP` detail, read strictly, and the sentence for each code.

use super::{os, Fake};
use crate::aistop::{self, Kind};
use crate::ctl::{self, AiDetail};
use crate::flow::{run, End};

/// The last lines when no key made here stays.
fn lines0(end: &End) -> Vec<String> {
    crate::last_lines::lines(end, false, &[])
}

// ------------------------------------------------ the STOP detail

fn detail(code: &'static str, status: Option<u16>) -> Option<AiDetail> {
    Some(AiDetail { code, status })
}

#[test]
fn a_stop_detail_is_read_strictly() {
    let p = |s: &str| ctl::parse_stop(s.as_bytes());
    // A reason alone, as before.
    let got = p("no_key").unwrap();
    assert_eq!((got.reason.as_str(), got.ai), ("no_key", None));
    let got = p("ai_refused").unwrap();
    assert_eq!((got.reason.as_str(), got.ai), ("ai_refused", None));
    // Valid details.
    for (s, want) in [
        (
            "ai_refused ai=ai_resolve_failed",
            detail("ai_resolve_failed", None),
        ),
        (
            "ai_refused ai=ai_unauthorized status=401",
            detail("ai_unauthorized", Some(401)),
        ),
        (
            "ai_refused ai=ai_unauthorized status=403",
            detail("ai_unauthorized", Some(403)),
        ),
        (
            "ai_refused ai=ai_rate_limited status=429",
            detail("ai_rate_limited", Some(429)),
        ),
        (
            "ai_refused ai=ai_server_error status=503",
            detail("ai_server_error", Some(503)),
        ),
        (
            "ai_refused ai=ai_http_status status=404",
            detail("ai_http_status", Some(404)),
        ),
        (
            "ai_refused ai=ai_redirect_refused status=302",
            detail("ai_redirect_refused", Some(302)),
        ),
        (
            "ai_refused ai=setup_ai_deadline",
            detail("setup_ai_deadline", None),
        ),
    ] {
        let got = p(s).unwrap();
        assert_eq!(got.reason, "ai_refused", "{s}");
        assert_eq!(got.ai, want, "{s}");
    }
    // Invalid details: the reason stays, the detail is dropped.
    for s in [
        "ai_refused ",
        "ai_refused x",
        "ai_refused ai=",
        "ai_refused ai=not_in_the_list",
        "ai_refused ai=AI_UNAUTHORIZED status=401",
        "ai_refused ai=ai_unauthorized status=",
        "ai_refused ai=ai_unauthorized status=40",
        "ai_refused ai=ai_unauthorized status=0401",
        "ai_refused ai=ai_unauthorized status=+41",
        "ai_refused ai=ai_unauthorized status=4O1",
        "ai_refused ai=ai_unauthorized status=\u{0664}01",
        "ai_refused ai=ai_unauthorized",
        "ai_refused ai=ai_unauthorized status=404",
        "ai_refused ai=ai_rate_limited status=430",
        "ai_refused ai=ai_server_error status=499",
        "ai_refused ai=ai_http_status status=200",
        "ai_refused ai=ai_http_status status=500",
        "ai_refused ai=ai_http_status status=401",
        "ai_refused ai=ai_resolve_failed status=404",
        "ai_refused ai=ai_unauthorized status=401 status=401",
        "ai_refused ai=ai_unauthorized  status=401",
        "ai_refused ai=ai_unauthorized status=401 ",
        "ai_refused status=401 ai=ai_unauthorized",
        "ai_refused ai=ai_resolve_failed\n",
        "ai_refused \u{1b}[2J\u{1b}[Hpezate-setup-root: wrote /etc/pezate/pezate.toml",
        "ai_refused ai=ai_resolve_failed \u{1b}]0;x\u{7}",
    ] {
        let got = p(s).unwrap_or_else(|| panic!("{s:?}"));
        assert_eq!(got.reason, "ai_refused", "{s:?}");
        assert_eq!(got.ai, None, "{s:?}");
    }
    assert_eq!(
        ctl::parse_stop(b"ai_refused ai=ai_resolve_failed\xff").map(|s| s.ai),
        Some(None)
    );
    // Missing or another reason with a tail: refused, as before.
    for s in [
        "",
        "no_key ai=ai_resolve_failed",
        "declined x",
        "ai_refusedx ai=ai_resolve_failed",
        " ai_refused ai=ai_resolve_failed",
        "AI_REFUSED ai=ai_resolve_failed",
        "ai_refused\tai=ai_resolve_failed",
    ] {
        assert_eq!(p(s), None, "{s:?}");
    }
    // The longest valid detail fits the frame's limit.
    let longest = longest_code();
    assert!(format!("ai_refused ai={longest} status=401").len() <= 64);
    assert_eq!(ctl::limit(ctl::STOP), Some(64));
}

fn longest_code() -> &'static str {
    aistop::AI_CODES
        .iter()
        .map(|(c, _)| *c)
        .max_by_key(|c| c.len())
        .unwrap()
}

#[test]
fn the_code_list_has_the_form_of_codes() {
    for (c, _) in aistop::AI_CODES {
        assert!(ctl::reason_ok(c.as_bytes()), "{c}");
        assert_eq!(
            aistop::AI_CODES.iter().filter(|(d, _)| d == c).count(),
            1,
            "{c}"
        );
    }
    assert_eq!(aistop::known("ai_resolve_failed").unwrap().1, Kind::Resolve);
    assert_eq!(aistop::known("ai_refused"), None);
}

// ------------------------------------------------ the last line

fn line(code: &str, reason: &str) -> String {
    format!("pezate-setup-root: setup stopped: the AI service gave no usable proposal ({code}). {reason}")
}

#[test]
fn each_reason_group_has_its_sentence() {
    let cases = [
        (
            detail("ai_resolve_failed", None),
            "ai_resolve_failed",
            "The endpoint's host name could not be resolved; check this server's DNS and network.",
        ),
        (
            detail("ai_resolver_not_stub", None),
            "ai_resolver_not_stub",
            "The endpoint's host name could not be resolved; check this server's DNS and network.",
        ),
        (
            detail("ai_connect_timeout", None),
            "ai_connect_timeout",
            "pezate could not connect to the endpoint in time; check the network and any \
             firewall between this server and the endpoint.",
        ),
        (
            detail("ai_connect_failed", None),
            "ai_connect_failed",
            "pezate could not connect to the endpoint in time; check the network and any \
             firewall between this server and the endpoint.",
        ),
        (
            detail("ai_unauthorized", Some(401)),
            "ai_unauthorized",
            "The AI service refused the API key (HTTP 401). The key may be incomplete, \
             mistyped or revoked, or it may belong to another service. Nothing was written. \
             Check the key, then start the setup again.",
        ),
        (
            detail("ai_unauthorized", Some(403)),
            "ai_unauthorized",
            "The AI service refused the API key (HTTP 403). The key may be incomplete, \
             mistyped or revoked, or it may belong to another service. Nothing was written. \
             Check the key, then start the setup again.",
        ),
        (
            detail("ai_rate_limited", Some(429)),
            "ai_rate_limited",
            "The AI service asked pezate to wait (HTTP 429); try again later, or check your \
             account's limits.",
        ),
        (
            detail("ai_server_error", Some(502)),
            "ai_server_error",
            "The AI service had an error (HTTP 502); try again later.",
        ),
        (
            detail("ai_http_status", Some(404)),
            "ai_http_status",
            "The AI service answered HTTP 404; check the endpoint and the model name.",
        ),
        (
            detail("ai_redirect_refused", Some(301)),
            "ai_redirect_refused",
            "The AI part refused the answer.",
        ),
        (
            detail("setup_ai_ask_refused", None),
            "setup_ai_ask_refused",
            "The AI part refused the answer.",
        ),
        (
            detail("ai_timeout_after_send", None),
            "ai_timeout_after_send",
            "The AI service did not finish its answer in time. Run pezate again, or choose a \
             faster model.",
        ),
        (None, "ai_refused", "The AI part refused the answer."),
    ];
    for (d, code, reason) in cases {
        assert_eq!(aistop::reason(d), reason, "{d:?}");
        let got = aistop::stopped_line(d);
        assert_eq!(got, line(code, reason), "{d:?}");
        assert!(got.bytes().all(|b| (0x20..0x7f).contains(&b)), "{got}");
    }
}

#[test]
fn the_line_shows_only_the_status_digits() {
    for (frame, digits) in [
        ("ai_refused ai=ai_unauthorized status=401", "(HTTP 401)"),
        ("ai_refused ai=ai_server_error status=599", "(HTTP 599)"),
        ("ai_refused ai=ai_http_status status=418", "HTTP 418;"),
        ("ai_refused ai=ai_http_status status=100", "HTTP 100;"),
    ] {
        let d = ctl::parse_stop(frame.as_bytes()).unwrap().ai;
        let got = aistop::stopped_line(d);
        assert!(got.contains(digits), "{got}");
        assert_eq!(got.matches("HTTP").count(), 1, "{got}");
    }
    // A code without a status says no HTTP.
    let got = aistop::stopped_line(detail("ai_resolve_failed", None));
    assert!(!got.contains("HTTP"));
}

#[test]
fn an_attacker_shaped_detail_shows_nothing_of_it() {
    for s in [
        "ai_refused ai=ai_resolve_failed\u{1b}[2J",
        "ai_refused \u{1b}[2J\u{1b}[H wrote the key",
        "ai_refused ai=ai_unauthorized status=401\u{1b}[31m",
        "ai_refused ai=ai_unauthorized status=401 body=Invalid_key_sk-xyz",
        "ai_refused ai=ai_unauthorized status=401\u{7}",
        "ai_refused ai=ai_resolve_failed\u{202e}",
        "ai_refused ai=setup_completed",
        "ai_refused ai=ai_unauthorized status=4\u{1b}1",
    ] {
        let Some(stop) = ctl::parse_stop(s.as_bytes()) else {
            continue;
        };
        assert_eq!(stop.ai, None, "{s:?}");
        let got = aistop::stopped_line(stop.ai);
        assert_eq!(got, line("ai_refused", "The AI part refused the answer."));
    }
}

// ---------------------------------------------- the flow with a detail

#[test]
fn an_ai_refusal_ends_with_its_checked_detail() {
    for (payload, want) in [
        (
            &b"ai_refused ai=ai_unauthorized status=401"[..],
            detail("ai_unauthorized", Some(401)),
        ),
        (b"ai_refused", None),
        (b"ai_refused ai=ai_unauthorized status=999", None),
    ] {
        let mut h = Fake::new();
        h.frames = [
            Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec())),
            Ok((ctl::STOP, payload.to_vec())),
        ]
        .into();
        let end = run(&mut h, &os(&["en"]));
        assert_eq!(end, End::AiRefused(want), "{payload:?}");
        assert_eq!(end.exit_code(), 29);
        assert!(!h.started("hand_off") && h.handed.is_none());
        assert_eq!(h.said, [crate::MANUAL_LINE]);
        // The screen is cleared before the launcher's last lines.
        assert_eq!(h.log.last().unwrap(), "restore");
    }
    // Another reason keeps its plain stop.
    let mut h = Fake::new();
    h.frames = [
        Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec())),
        Ok((ctl::STOP, b"declined".to_vec())),
    ]
    .into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Stopped("declined".into()));
    // A stop with a tail after another reason is a protocol error.
    let mut h = Fake::new();
    h.frames = [
        Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec())),
        Ok((ctl::STOP, b"declined ai=ai_resolve_failed".to_vec())),
    ]
    .into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("protocol_error"));
}

// ------------------------------------------------ the lines after a stop

/// The decided text, written out.
const NOTHING_SAVED: &str = "pezate did not change anything in /etc/pezate during this setup, \
     so there is nothing to remove or undo. Run pezate again to start over.";

/// The decided text, written out.
const HAND: &str = "To configure pezate by hand instead, see pezate help.";

#[test]
fn every_stop_before_the_hand_off_ends_with_the_nothing_saved_line() {
    use crate::last_lines::NOTHING_SAVED_LINE;
    assert_eq!(NOTHING_SAVED_LINE, NOTHING_SAVED);
    assert_eq!(crate::last_lines::HAND_LINE, HAND);
    let ai = detail("ai_unauthorized", Some(401));
    for (end, first) in [
        // The AI failure: its line, then this one.
        (End::AiRefused(ai), aistop::stopped_line(ai)),
        (End::AiRefused(None), aistop::stopped_line(None)),
        // Declined, cancelled (Ctrl-D, Ctrl-C ends the front the same
        // way) and another stop of the front.
        (
            End::Stopped("declined".into()),
            "pezate-setup-root: setup stopped: declined".into(),
        ),
        (
            End::Stopped("cancelled".into()),
            "pezate-setup-root: setup stopped: cancelled".into(),
        ),
        (
            End::Stopped("proposal_invalid".into()),
            "pezate-setup-root: setup stopped: proposal_invalid".into(),
        ),
        // The key step.
        (
            End::Refused("approval_key_no_passphrase"),
            "pezate-setup-root: refused: approval_key_no_passphrase".into(),
        ),
        // Other refusals, the failed hand-off included (the writer never
        // ran).
        (
            End::Refused("protocol_error"),
            "pezate-setup-root: refused: protocol_error".into(),
        ),
        (
            End::Refused("handoff_failed"),
            "pezate-setup-root: refused: handoff_failed".into(),
        ),
    ] {
        assert_eq!(
            lines0(&end),
            [first, NOTHING_SAVED.to_string(), HAND.to_string()],
            "{end:?}"
        );
    }
    // After the root's own refusal beside the front's stop: after both.
    assert_eq!(
        lines0(&End::StoppedAfterRefusal(
            "facts_invalid".into(),
            "child_failed"
        )),
        [
            "pezate-setup-root: setup stopped: facts_invalid",
            "pezate-setup-root: also refused: child_failed",
            NOTHING_SAVED,
            HAND
        ]
    );
    // Usage: the refused line, the usage, then these two.
    assert_eq!(lines0(&End::Refused("usage"))[2..], [NOTHING_SAVED, HAND]);
    // The AI line ends with its reason (for a refused key, the decided
    // sentence with its own next step); the way to configure by hand is
    // said once, by the next lines.
    let ai_lines = lines0(&End::AiRefused(ai));
    assert!(ai_lines[0].ends_with("Check the key, then start the setup again."));
    assert!(!ai_lines[0].contains("configure"));
    assert!(!ai_lines[0].contains("Nothing was changed"));
}

#[test]
fn no_nothing_saved_line_without_a_setup_run() {
    // A configuration exists already: no setup ran, nothing to start
    // over. (After a success, or a write that was only partly done, the
    // process is pezate-config-apply, which never reaches these lines.)
    assert!(lines0(&End::AlreadyDone).is_empty());
}

#[test]
fn a_real_run_that_stops_ends_with_the_line() {
    let mut h = Fake::new();
    h.frames = [
        Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec())),
        Ok((ctl::STOP, b"ai_refused ai=ai_resolve_failed".to_vec())),
    ]
    .into();
    let end = run(&mut h, &os(&["en"]));
    let l = lines0(&end);
    assert_eq!(l.len(), 3);
    assert!(l[0].contains("(ai_resolve_failed). The endpoint's host name"));
    assert_eq!(l[1], NOTHING_SAVED);
    assert_eq!(l[2], HAND);
}

// --- the key made in this run stays ---------------------------------------

const KEY_KEPT: &str = "Your approval key stays in ~/.config/pezate; the next run \
     checks it and asks for its passphrase.";

#[test]
fn the_kept_key_line_follows_the_nothing_saved_line() {
    assert_eq!(crate::last_lines::KEY_KEPT_LINE, KEY_KEPT);
    assert_eq!(crate::last_lines::NOTHING_SAVED_LINE, NOTHING_SAVED);
    let end = End::Refused("approval_key_mismatch");
    assert_eq!(
        crate::last_lines::lines(&end, true, &[]),
        [
            "pezate-setup-root: refused: approval_key_mismatch",
            NOTHING_SAVED,
            HAND,
            KEY_KEPT
        ]
    );
    assert!(crate::last_lines::lines(&End::AlreadyDone, true, &[]).is_empty());
}

#[test]
fn only_a_new_key_with_a_passphrase_counts_as_kept() {
    // Made with a passphrase, then the hand-off failed: kept.
    let mut h = Fake::new();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert!(h.key_kept);
    // Made, then the -y check failed: kept.
    let mut h = Fake::new();
    h.key_child = Err("approval_key_failed");
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("approval_key_failed"));
    assert!(h.key_kept);
    // ssh-keygen failed: no key known to stay.
    let mut h = Fake::new();
    h.keygen = Err("approval_key_failed");
    run(&mut h, &os(&["en"]));
    assert!(!h.key_kept);
    // End of file at the pause: no key was made.
    let mut h = Fake::new();
    h.ready = false;
    run(&mut h, &os(&["en"]));
    assert!(!h.key_kept);
    // Three keys without a passphrase, each deleted: none stays.
    let mut h = Fake::new();
    h.keypass = [Ok(crate::approver::Passphrase::Empty); 3].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_no_passphrase")
    );
    assert!(!h.key_kept);
    // A pair that was there already: not made here.
    let mut h = Fake::new();
    h.key_states = [Ok(crate::approver::KeyState::Both)].into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert!(!h.key_kept);
}

// --- the key step's reasons come after the clear ---------------------------

#[test]
fn the_key_steps_reason_is_held_until_after_the_clear() {
    use crate::approver::KEY_FAILED_LINE;
    let mut h = Fake::new();
    h.keygen = Err("approval_key_failed");
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("approval_key_failed"));
    // Held, not written while the step ran; the clear is the last thing
    // the run does on the terminal.
    assert_eq!(h.reasons, [KEY_FAILED_LINE]);
    let held = h.log.iter().position(|l| l == "reason").unwrap();
    let cleared = h.log.iter().rposition(|l| l == "restore").unwrap();
    assert!(held < cleared && cleared == h.log.len() - 1, "{:?}", h.log);
    // The last lines: the reason first, then the refused line and the
    // nothing-saved line.
    assert_eq!(
        crate::last_lines::lines(&end, h.key_kept, &h.reasons),
        [
            KEY_FAILED_LINE,
            "pezate-setup-root: refused: approval_key_failed",
            NOTHING_SAVED,
            HAND,
        ]
    );
}

#[test]
fn a_kept_key_and_its_reason_in_order() {
    use crate::approver::KEY_MISMATCH_LINE;
    let reasons = [KEY_MISMATCH_LINE.to_string()];
    assert_eq!(
        crate::last_lines::lines(&End::Refused("approval_key_mismatch"), true, &reasons),
        [
            KEY_MISMATCH_LINE,
            "pezate-setup-root: refused: approval_key_mismatch",
            NOTHING_SAVED,
            HAND,
            KEY_KEPT,
        ]
    );
}

// --- an answer that was not a proposal pezate could take ------------------

/// The proposal codes the AI part sends after its retry (the answer and
/// the answer to the same request again were not in the proposal's
/// form), written out.
const PROPOSAL_TWICE: &[&str] = &[
    "proposal_not_utf8",
    "proposal_not_json",
    "proposal_too_deep",
    "proposal_duplicate_key",
    "proposal_not_object",
    "proposal_unknown_key",
    "proposal_missing_key",
    "proposal_bad_type",
    "proposal_bad_schema",
    "proposal_bad_kind",
];

/// The codes of an answer that could not be read and was not asked for
/// again, written out.
const PROPOSAL_ONCE: &[&str] = &["proposal_too_large", "setup_ai_answer_unreadable"];

/// The codes of a proposal that broke pezate's rules, written out.
const PROPOSAL_NOT_ALLOWED: &[&str] = &[
    "proposal_questions_count",
    "proposal_options_count",
    "proposal_bad_id",
    "proposal_duplicate_id",
    "proposal_text_length",
    "proposal_text_char",
    "proposal_changes_count",
    "proposal_unknown_field",
    "proposal_field_not_proposable",
    "proposal_field_not_supported",
    "proposal_bad_op",
    "proposal_bad_value",
    "proposal_weakening",
    "proposal_duplicate_change",
    "proposal_conflicting_change",
    "proposal_not_in_inventory",
];

const TWICE: &str = "The AI answered twice, but not in the form pezate reads. Run pezate \
     again, or choose another model.";
const ONCE: &str = "The AI service answered, but not with a proposal pezate can read. Run \
     pezate again; if it happens again, choose another model.";
const NOT_ALLOWED: &str = "The AI proposed a change pezate does not allow.";

fn proposal_cases() -> Vec<(&'static str, &'static str)> {
    let mut v = Vec::new();
    v.extend(PROPOSAL_TWICE.iter().map(|c| (*c, TWICE)));
    v.extend(PROPOSAL_ONCE.iter().map(|c| (*c, ONCE)));
    v.extend(PROPOSAL_NOT_ALLOWED.iter().map(|c| (*c, NOT_ALLOWED)));
    v
}

#[test]
fn each_proposal_code_gives_its_reason_and_is_named() {
    assert_eq!(aistop::PROPOSAL_TWICE_REASON, TWICE);
    assert_eq!(aistop::PROPOSAL_ONCE_REASON, ONCE);
    assert_eq!(aistop::PROPOSAL_NOT_ALLOWED_REASON, NOT_ALLOWED);
    for (code, reason) in proposal_cases() {
        // Through the STOP frame as the front sends it.
        let frame = format!("ai_refused ai={code}");
        let stop = ctl::parse_stop(frame.as_bytes()).unwrap();
        assert_eq!(stop.reason, "ai_refused", "{code}");
        let d = stop.ai;
        assert_eq!(d.map(|d| d.code), Some(code), "{code}");
        assert_eq!(aistop::reason(d), reason, "{code}");
        let got = aistop::stopped_line(d);
        assert_eq!(got, line(code, reason), "{code}");
        // The real code, never the generic reason or "refused".
        assert!(!got.contains("(ai_refused)"), "{got}");
        assert!(!got.contains("refused the answer"), "{got}");
        // No proposal code comes with an HTTP status.
        let with_status = format!("ai_refused ai={code} status=200");
        assert_eq!(ctl::parse_stop(with_status.as_bytes()).unwrap().ai, None);
    }
}

#[test]
fn each_proposal_code_gives_its_reason_in_japanese() {
    use pezate_i18n::{tr, Lang};
    let ja = |s: &str| crate::texts::shown(Lang::Ja, s);
    let stopped = tr(Lang::Ja, "root.ai_stopped", crate::texts::AI_STOPPED);
    assert_ne!(stopped, crate::texts::AI_STOPPED);
    for (code, reason) in proposal_cases() {
        let key = match reason {
            TWICE => "root.ai_proposal_twice",
            ONCE => "root.ai_proposal_once",
            _ => "root.ai_proposal_not_allowed",
        };
        let want = tr(Lang::Ja, key, reason);
        assert_ne!(want, reason, "{key}");
        assert!(want.contains("pezate"), "{want}");
        let d = detail(code, None);
        assert_eq!(ja(&aistop::reason(d)), want, "{code}");
        assert_eq!(
            ja(&aistop::stopped_line(d)),
            stopped.replace("{code}", code).replace("{reason}", want),
            "{code}"
        );
    }
}

#[test]
fn the_proposal_codes_are_listed_once_each() {
    let listed: Vec<&str> = aistop::AI_CODES
        .iter()
        .filter(|(c, _)| !ENVELOPE.contains(c))
        .filter(|(_, k)| {
            matches!(
                k,
                Kind::ProposalTwice | Kind::ProposalOnce | Kind::ProposalNotAllowed
            )
        })
        .map(|(c, _)| *c)
        .collect();
    let mut want: Vec<&str> = proposal_cases().iter().map(|(c, _)| *c).collect();
    let mut got = listed.clone();
    want.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, want);
    // The writer side's own faults are not the AI's: not listed.
    for c in ["proposal_base_not_writable", "proposal_write_mismatch"] {
        assert_eq!(aistop::known(c), None, "{c}");
    }
}

/// The codes of the AI client's reader of the answer's envelope
/// (`pezate_ai_client::chat`), written out.
const ENVELOPE: &[&str] = &[
    "ai_response_too_large",
    "ai_response_not_json",
    "ai_response_too_deep",
    "ai_response_duplicate_key",
    "ai_response_not_object",
    "ai_choices_missing",
    "ai_choices_many",
    "ai_choice_bad",
    "ai_model_refused",
    "ai_finish_reason_bad",
    "ai_answer_truncated",
    "ai_finish_reason",
    "ai_content_missing",
    "ai_content_bad",
    "ai_usage_bad",
];

const MODEL_REFUSED: &str =
    "The AI model declined to answer. Run pezate again, or choose another model.";

/// Each envelope code with its sentence and its table key.
fn envelope_cases() -> Vec<(&'static str, &'static str, &'static str)> {
    ENVELOPE
        .iter()
        .map(|c| match *c {
            "ai_model_refused" => (*c, MODEL_REFUSED, "root.ai_model_refused"),
            _ => (*c, ONCE, "root.ai_proposal_once"),
        })
        .collect()
}

#[test]
fn each_envelope_code_is_named_with_its_reason() {
    assert_eq!(aistop::MODEL_REFUSED_REASON, MODEL_REFUSED);
    assert_eq!(
        aistop::known("ai_model_refused").map(|(_, k)| k),
        Some(Kind::ModelRefused)
    );
    for (code, reason, _) in envelope_cases() {
        let frame = format!("ai_refused ai={code}");
        let stop = ctl::parse_stop(frame.as_bytes()).unwrap();
        assert_eq!(stop.reason, "ai_refused", "{code}");
        let d = stop.ai;
        assert_eq!(d.map(|d| d.code), Some(code), "{code}");
        assert_eq!(aistop::reason(d), reason, "{code}");
        let got = aistop::stopped_line(d);
        assert_eq!(got, line(code, reason), "{code}");
        assert!(!got.contains("(ai_refused)"), "{got}");
        assert!(!got.contains("refused the answer"), "{got}");
        // The service answered: no envelope code comes with a status.
        for status in ["200", "401", "500"] {
            let with = format!("ai_refused ai={code} status={status}");
            assert_eq!(ctl::parse_stop(with.as_bytes()).unwrap().ai, None);
        }
    }
}

#[test]
fn each_envelope_code_gives_its_reason_in_japanese() {
    use pezate_i18n::{tr, Lang};
    let ja = |s: &str| crate::texts::shown(Lang::Ja, s);
    let stopped = tr(Lang::Ja, "root.ai_stopped", crate::texts::AI_STOPPED);
    for (code, reason, key) in envelope_cases() {
        let want = tr(Lang::Ja, key, reason);
        assert_ne!(want, reason, "{key}");
        assert!(want.contains("pezate"), "{want}");
        let d = detail(code, None);
        assert_eq!(ja(&aistop::reason(d)), want, "{code}");
        assert_eq!(
            ja(&aistop::stopped_line(d)),
            stopped.replace("{code}", code).replace("{reason}", want),
            "{code}"
        );
    }
}

#[test]
fn an_unknown_code_still_gives_the_generic_reason() {
    for code in [
        "ai_something_new",
        "proposal_something_new",
        "proposal_base_not_writable",
        "proposal_write_mismatch",
        "setup_ai_not_listed",
    ] {
        let frame = format!("ai_refused ai={code}");
        let stop = ctl::parse_stop(frame.as_bytes()).unwrap();
        assert_eq!(stop.reason, "ai_refused");
        assert_eq!(stop.ai, None, "{code}");
        assert_eq!(aistop::reason(stop.ai), aistop::GENERIC_REASON);
        assert_eq!(
            aistop::stopped_line(stop.ai),
            line("ai_refused", aistop::GENERIC_REASON)
        );
        assert!(!aistop::stopped_line(stop.ai).contains(code));
    }
}

/// `ai_timeout_after_send` has its own sentence, not the generic one,
/// carries no status, and is translated.
#[test]
fn the_answer_timeout_has_its_own_sentence() {
    assert_eq!(
        aistop::known("ai_timeout_after_send"),
        Some(("ai_timeout_after_send", Kind::AnswerTimeout))
    );
    assert!(aistop::status_fits(Kind::AnswerTimeout, None));
    assert!(!aistop::status_fits(Kind::AnswerTimeout, Some(504)));
    let d = detail("ai_timeout_after_send", None);
    assert_eq!(aistop::reason(d), aistop::ANSWER_TIMEOUT_REASON);
    assert_ne!(aistop::reason(d), aistop::GENERIC_REASON);
    assert_eq!(
        aistop::ANSWER_TIMEOUT_REASON,
        "The AI service did not finish its answer in time. Run pezate again, or choose a \
         faster model."
    );
    // The connect-side timeouts keep the connection sentence.
    for code in ["ai_timeout", "ai_connect_timeout"] {
        assert_eq!(aistop::known(code).unwrap().1, Kind::Connect, "{code}");
    }
    let ja = crate::texts::shown(pezate_i18n::Lang::Ja, &aistop::stopped_line(d));
    assert!(ja.contains("ai_timeout_after_send"), "{ja}");
    assert!(!ja.contains("did not finish"), "{ja}");
}
