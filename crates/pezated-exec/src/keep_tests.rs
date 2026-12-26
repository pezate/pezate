// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Keeping a stuck procedure as it is through the daemon: `show_keep`
//! and a signed `keep` on `admin.sock`, the audit events, the warning
//! notification, and `status`.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use pezate_exec::{KeptByHand, ShownKeep};
use pezate_exec_host::systemd_actions::JobResult;
use pezate_ipc::{AdminRequest, ErrorBody, State};
use pezate_plan_model::notify::{Kind as NoteKind, Notification, Severity};

use crate::event_kind;
use crate::server::Kind;
use crate::tests::{call, env, rollback_run, state_of, status};
use crate::verify_tests::events;

fn show(d: &crate::Daemon, id: &str, why: &str) -> Result<ShownKeep, ErrorBody> {
    call(
        d,
        Kind::Admin,
        &AdminRequest::ShowKeep {
            plan_id: id.into(),
            person_reason: why.into(),
        },
    )
}

fn keep(d: &crate::Daemon, id: &str, sig: String) -> Result<KeptByHand, ErrorBody> {
    call(
        d,
        Kind::Admin,
        &AdminRequest::Keep {
            plan_id: id.into(),
            signature: sig,
        },
    )
}

#[test]
fn a_signed_keep_is_logged_notified_and_shown_in_status() {
    let e = env("keep");
    std::fs::write(
        e.root.join("etc/pezate.toml"),
        b"[host]\nprotection_level = \"PL1\"\n[rollback]\nmode = \"manual\"\n[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n",
    )
    .unwrap();
    let (d, _) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    let why = pezate_approval::keep::FIXED_BY_HAND;
    // Free text never reaches the executor; a word not in the table is
    // refused by it.
    assert_eq!(show(&d, "pp-1", "free text").unwrap_err().code, "bad_field");
    assert_eq!(
        show(&d, "pp-1", "other").unwrap_err().code,
        "bad_person_reason"
    );
    let shown = show(&d, "pp-1", why).unwrap();
    assert_eq!(shown.reason, pezate_exec::ROLLBACK_MANUAL_REQUIRED);
    let rec = pezate_approval::keep::parse(shown.record.as_bytes()).unwrap();
    // A rollback signature is not a keep.
    let err = keep(&d, "pp-1", e.key.sign_rollback(shown.record.as_bytes())).unwrap_err();
    assert_eq!(err.code, "wrong_namespace");
    let got = keep(&d, "pp-1", e.key.sign_keep(shown.record.as_bytes())).unwrap();
    assert_eq!(
        (got.state, got.reason.as_deref(), got.second_needed),
        (State::Done, Some(pezate_exec::KEPT_AS_IS), false)
    );
    let p = status(&d)
        .plans
        .into_iter()
        .find(|p| p.plan_id == "pp-1")
        .unwrap();
    assert_eq!(p.state, State::Done);
    let k = p.kept_as_is.unwrap();
    assert_eq!(
        (k.person_reason.as_str(), k.reason.as_str()),
        (why, pezate_exec::ROLLBACK_MANUAL_REQUIRED)
    );
    assert_eq!(k.signer_fingerprint, e.key.fingerprint());
    assert_eq!(k.approval_id, rec.approval_id);
    assert!(k.second_signer_fingerprint.is_none());
    // Used once: the procedure is no longer one that may be kept.
    let err = keep(&d, "pp-1", e.key.sign_keep(shown.record.as_bytes())).unwrap_err();
    assert_eq!(err.code, pezate_exec::KEEP_STATE_NOT_ALLOWED);
    d.stop().unwrap();

    let lines = e.log_lines();
    for l in &lines {
        assert!(
            event_kind::is_known(l["event"].as_str().unwrap()),
            "{}",
            l["event"]
        );
    }
    let issued = events(&lines, event_kind::KEEP_ISSUED);
    assert_eq!(issued.len(), 1);
    let i = &issued[0]["data"];
    assert_eq!(i["approval_id"], rec.approval_id.as_str());
    assert_eq!(i["state"], "needs_attention");
    assert_eq!(i["reason"], pezate_exec::ROLLBACK_MANUAL_REQUIRED);
    assert_eq!(i["person_reason"], why);
    assert_eq!(i["plan_hash"], shown.plan_hash.as_str());
    let refused: Vec<&str> = events(&lines, event_kind::KEEP_REFUSED)
        .into_iter()
        .map(|l| l["data"]["code"].as_str().unwrap())
        .collect();
    assert_eq!(
        refused,
        [
            "bad_person_reason",
            "wrong_namespace",
            pezate_exec::KEEP_STATE_NOT_ALLOWED
        ]
    );
    let kept = events(&lines, event_kind::KEEP_AS_IS);
    assert_eq!(kept.len(), 1);
    let k = &kept[0]["data"];
    assert_eq!(k["approval_id"], rec.approval_id.as_str());
    assert_eq!(k["signer_fingerprint"], e.key.fingerprint());
    assert_eq!(k["person_reason"], why);
    assert_eq!(k["reason"], pezate_exec::ROLLBACK_MANUAL_REQUIRED);
    // Logged before the state change it explains.
    let pos = |name: &str| lines.iter().rposition(|l| l["event"] == name).unwrap();
    assert!(pos(event_kind::KEEP_AS_IS) < pos(event_kind::STATE_CHANGED));
    let last = lines
        .iter()
        .rfind(|l| l["event"] == event_kind::STATE_CHANGED)
        .unwrap();
    assert_eq!(
        (last["data"]["to"].as_str(), last["data"]["reason"].as_str()),
        (Some("done"), Some(pezate_exec::KEPT_AS_IS))
    );

    // The notification: kept_as_is, at warning, never plain done.
    let notes: Vec<Notification> = std::fs::read_dir(e.root.join("notify"))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|f| Notification::parse(&std::fs::read(f.path()).ok()?).ok())
        .collect();
    let kept: Vec<&Notification> = notes
        .iter()
        .filter(|n| n.kind == NoteKind::KeptAsIs)
        .collect();
    assert_eq!(kept.len(), 1, "{notes:?}");
    assert!(NoteKind::KeptAsIs.severity() >= Severity::Warning);
    assert!(!notes.iter().any(|n| n.kind == NoteKind::Done));
}

#[test]
fn the_first_of_two_keep_signatures_is_logged() {
    use std::os::unix::fs::PermissionsExt;
    let e = env("keep-two");
    std::fs::write(
        e.root.join("etc/pezate.toml"),
        b"[host]\nprotection_level = \"PL1\"\n[rollback]\nmode = \"manual\"\n\
          [approval]\nsecond_signer = \"other\"\n[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n",
    )
    .unwrap();
    let other = crate::tests::Key::new(8);
    let path = e.root.join("etc/signers.d/k1.pub");
    std::fs::write(&path, other.public()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (d, _) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    let why = pezate_approval::keep::FIXED_BY_HAND;
    let shown = show(&d, "pp-1", why).unwrap();
    let rec = pezate_approval::keep::parse(shown.record.as_bytes()).unwrap();
    let got = keep(&d, "pp-1", e.key.sign_keep(shown.record.as_bytes())).unwrap();
    assert!(got.second_needed);
    assert_eq!(got.state, State::NeedsAttention);
    // Another reason while the first waits is refused and logged.
    let err = show(&d, "pp-1", pezate_approval::keep::ACCEPTED_AS_IS).unwrap_err();
    assert_eq!(err.code, pezate_exec::KEEP_AWAITS_SECOND);
    let lines = e.log_lines();
    let first = events(&lines, event_kind::KEEP_FIRST_SIGNED);
    assert_eq!(first.len(), 1);
    let f = &first[0]["data"];
    assert_eq!(f["approval_id"], rec.approval_id.as_str());
    assert_eq!(f["signer_fingerprint"], e.key.fingerprint());
    assert!(events(&lines, event_kind::KEEP_AS_IS).is_empty());
    let refused: Vec<&str> = events(&lines, event_kind::KEEP_REFUSED)
        .into_iter()
        .map(|l| l["data"]["code"].as_str().unwrap())
        .collect();
    assert_eq!(refused, [pezate_exec::KEEP_AWAITS_SECOND]);
    // The second, by the other key, closes it.
    let got = keep(&d, "pp-1", other.sign_keep(shown.record.as_bytes())).unwrap();
    assert_eq!((got.state, got.second_needed), (State::Done, false));
    let k = status(&d)
        .plans
        .into_iter()
        .find(|p| p.plan_id == "pp-1")
        .unwrap()
        .kept_as_is
        .unwrap();
    assert_eq!(k.signer_fingerprint, e.key.fingerprint());
    assert_eq!(
        k.second_signer_fingerprint.as_deref(),
        Some(other.fingerprint().as_str())
    );
    d.stop().unwrap();
}

/// Repeated `show_keep` refusals and records are thinned as the other
/// refused requests: the first of each is written, the repeats within the
/// minute are counted, and a new record (another person reason) is
/// written.
#[test]
fn repeated_show_keep_lines_are_thinned() {
    let e = env("keep-thin");
    std::fs::write(
        e.root.join("etc/pezate.toml"),
        b"[host]\nprotection_level = \"PL1\"\n[rollback]\nmode = \"manual\"\n[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n",
    )
    .unwrap();
    let (d, _) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    for _ in 0..3 {
        assert_eq!(
            show(&d, "pp-1", "other").unwrap_err().code,
            "bad_person_reason"
        );
    }
    let why = pezate_approval::keep::FIXED_BY_HAND;
    let shown = show(&d, "pp-1", why).unwrap();
    for _ in 0..3 {
        assert_eq!(show(&d, "pp-1", why).unwrap().record, shown.record);
    }
    let other = show(&d, "pp-1", pezate_approval::keep::ACCEPTED_AS_IS).unwrap();
    assert_ne!(other.record, shown.record);
    d.stop().unwrap();

    let lines = e.log_lines();
    let refused = events(&lines, event_kind::KEEP_REFUSED);
    assert_eq!(refused.len(), 1);
    let r = &refused[0]["data"];
    assert_eq!(
        (r["op"].as_str(), r["code"].as_str()),
        (Some("show_keep"), Some("bad_person_reason"))
    );
    assert_eq!(r["plan_hash"], shown.plan_hash.as_str());
    assert!(r.get("suppressed").is_none());
    // One line per record: the first, then the new one.
    let ids: Vec<&str> = events(&lines, event_kind::KEEP_ISSUED)
        .into_iter()
        .map(|l| l["data"]["approval_id"].as_str().unwrap())
        .collect();
    let first = pezate_approval::keep::parse(shown.record.as_bytes()).unwrap();
    let second = pezate_approval::keep::parse(other.record.as_bytes()).unwrap();
    assert_eq!(
        ids,
        [first.approval_id.as_str(), second.approval_id.as_str()]
    );
}
