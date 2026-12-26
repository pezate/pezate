// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The trial record: strict parsing, shapes, limits and the step hash.
//! Every value here is synthetic.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use crate::trial::{parse, to_bytes, *};
use crate::*;

fn h(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

fn script() -> Step {
    Step::LevelB(ScriptStep {
        canon_version: LEVEL_B_CANON_VERSION.into(),
        canon_sha256: h('1'),
        canon_bytes: 10,
        human_sha256: h('2'),
        human_bytes: 12,
        data: vec![],
    })
}

fn proc() -> Procedure {
    Procedure {
        schema: SCHEMA.into(),
        plan_id: "pp-1".into(),
        host_id: "0".repeat(32),
        created_at: "2026-11-21T03:00:00Z".into(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        inventory_hash: h('a'),
        steps: vec![Step::Snapshot {}, script()],
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    }
}

fn file(path: &str) -> TrialEntry {
    TrialEntry {
        path: path.into(),
        kind: TrialKind::File,
        sha256: Some(h('c')),
        target: None,
        mode: 0o644,
        uid: 0,
        gid: 0,
        nlink: 1,
        acl: false,
        xattr: false,
        varies: false,
    }
}

fn absent(path: &str) -> TrialEntry {
    TrialEntry {
        path: path.into(),
        kind: TrialKind::Absent,
        sha256: None,
        target: None,
        mode: 0,
        uid: 0,
        gid: 0,
        nlink: 0,
        acl: false,
        xattr: false,
        varies: false,
    }
}

fn step(index: u32) -> TrialStep {
    TrialStep {
        index,
        written: vec![file("/etc/example/a.conf")],
        before: vec![absent("/etc/example/a.conf")],
        rw_dirs: vec![TrialDir {
            path: "/etc/example".into(),
            before: vec![],
            after: vec!["a.conf".into()],
        }],
        opened: vec![],
        bash_sha256: h('b'),
        bash_version: "5.2.15(1)-release".into(),
    }
}

fn trial() -> Trial {
    Trial {
        schema: TRIAL_SCHEMA.into(),
        plan_id: "pp-1".into(),
        plan_hash: hash(&proc()).unwrap(),
        steps: vec![step(1)],
    }
}

fn round(t: &Trial) -> Result<Trial, Error> {
    parse(&to_bytes(t).unwrap())
}

#[test]
fn round_trip_and_binding_to_the_procedure() {
    let t = trial();
    let bytes = to_bytes(&t).unwrap();
    assert_eq!(parse(&bytes).unwrap(), t);
    check_procedure(&t, &proc()).unwrap();
    assert!(needs_trial(&proc()));
    assert_eq!(trial_sha256(&bytes), hash_bytes(&bytes));
    // Another procedure, another hash, an item for a non-script step or a
    // missing item: not this procedure's trial.
    let mut other = proc();
    other.plan_id = "pp-2".into();
    assert_eq!(
        check_procedure(&t, &other).unwrap_err().code,
        "trial_mismatch"
    );
    let mut later = proc();
    later.expires_at = "2026-11-22T04:00:00Z".into();
    assert!(check_procedure(&t, &later).is_err());
    let mut wrong_index = t.clone();
    wrong_index.steps[0].index = 0;
    assert!(check_procedure(&wrong_index, &proc()).is_err());
    let mut two = proc();
    two.steps.push(script());
    assert!(check_procedure(&t, &two).is_err());
    let mut none = proc();
    none.steps.pop();
    assert!(!needs_trial(&none));
}

#[test]
fn parsing_is_strict() {
    let text = String::from_utf8(to_bytes(&trial()).unwrap()).unwrap();
    // Not canonical, an unknown key, a duplicate key, another schema.
    assert!(parse(format!(" {text}").as_bytes()).is_err());
    assert!(parse(text.replacen('{', "{\"aa\":1,", 1).as_bytes()).is_err());
    let dup = text.replacen("{\"plan_hash\"", "{\"plan_id\":\"pp-1\",\"plan_hash\"", 1);
    assert_ne!(dup, text);
    assert!(parse(dup.as_bytes()).is_err());
    let v2 = text.replacen("pezate-trial/1", "pezate-trial/2", 1);
    assert_eq!(parse(v2.as_bytes()).unwrap_err().code, "bad_trial_schema");
    // Too large, before any parsing.
    let big = vec![b' '; MAX_TRIAL_BYTES + 1];
    assert_eq!(parse(&big).unwrap_err().code, "too_large");
}

#[test]
fn shapes_are_checked() {
    let ok = trial();
    let with = |f: &dyn Fn(&mut Trial)| {
        let mut t = ok.clone();
        f(&mut t);
        round(&t)
    };
    assert!(with(&|_| ()).is_ok());
    // No step, a step that wrote nothing, steps out of order.
    assert!(with(&|t| t.steps.clear()).is_err());
    assert_eq!(
        with(&|t| {
            t.steps[0].written.clear();
            t.steps[0].before.clear();
        })
        .unwrap_err()
        .code,
        "trial_written_empty"
    );
    assert!(with(&|t| t.steps.push(step(0))).is_err());
    assert!(with(&|t| t.steps.push(step(1))).is_err());
    // `before` names exactly the written paths.
    assert_eq!(
        with(&|t| t.steps[0].before[0].path = "/etc/example/b.conf".into())
            .unwrap_err()
            .code,
        "bad_trial_before"
    );
    assert!(with(&|t| t.steps[0].before.clear()).is_err());
    // Paths.
    for bad in [
        "",
        "/",
        "etc/a",
        "/etc//a",
        "/etc/a/",
        "/etc/./a",
        "/etc/../a",
        "/etc/-a",
        "/etc/+a",
        "/etc/a b",
        "/etc/a\\b",
        "/etc/a:b",
        "/etc/\u{e9}",
    ] {
        assert!(!is_trial_path(bad), "{bad:?}");
        let r = with(&|t| {
            t.steps[0].written[0].path = bad.into();
            t.steps[0].before[0].path = bad.into();
        });
        assert!(r.is_err(), "{bad:?}");
        assert!(with(&|t| t.steps[0].opened = vec![bad.into()]).is_err());
        assert!(with(&|t| t.steps[0].rw_dirs[0].path = bad.into()).is_err());
    }
    let long = format!("/{}", "a".repeat(MAX_PATH));
    assert!(!is_trial_path(&long));
    assert!(is_trial_path("/var/lib/app-1/x_y.z+1"));
    // Lists sorted and once each.
    assert!(with(&|t| {
        let w = t.steps[0].written[0].clone();
        let b = t.steps[0].before[0].clone();
        t.steps[0].written.push(w);
        t.steps[0].before.push(b);
    })
    .is_err());
    assert!(with(&|t| t.steps[0].opened = vec!["/etc/b".into(), "/etc/a".into()]).is_err());
    assert!(with(&|t| t.steps[0].opened = vec!["/etc/a".into(), "/etc/a".into()]).is_err());
    assert!(with(&|t| t.steps[0].opened = vec!["/etc/a".into(), "/etc/b".into()]).is_ok());
    // Directory listings: plain names, sorted, and changed.
    assert!(with(&|t| t.steps[0].rw_dirs[0].after = vec!["b".into(), "a".into()]).is_err());
    assert!(with(&|t| t.steps[0].rw_dirs[0].after = vec!["..".into()]).is_err());
    assert!(with(&|t| t.steps[0].rw_dirs[0].after = vec!["a/b".into()]).is_err());
    assert!(with(&|t| t.steps[0].rw_dirs[0].after.clear()).is_err());
    let many: Vec<String> = (0..=MAX_TRIAL_DIR_ENTRIES)
        .map(|i| format!("n{i:06}"))
        .collect();
    assert!(with(&|t| t.steps[0].rw_dirs[0].after = many.clone()).is_err());
    // bash.
    assert!(with(&|t| t.steps[0].bash_sha256 = "sha256:x".into()).is_err());
    assert!(with(&|t| t.steps[0].bash_version = String::new()).is_err());
    assert!(with(&|t| t.steps[0].bash_version = "5.2 release".into()).is_err());
    assert!(with(&|t| t.steps[0].bash_version = "x".repeat(MAX_BASH_VERSION + 1)).is_err());
    // The record's own header.
    assert!(with(&|t| t.plan_id = "nope".into()).is_err());
    assert!(with(&|t| t.plan_hash = "sha256:x".into()).is_err());
}

#[test]
fn entries_fit_their_kind() {
    let ok = trial();
    let entry = |f: &dyn Fn(&mut TrialEntry)| {
        let mut t = ok.clone();
        f(&mut t.steps[0].written[0]);
        round(&t)
    };
    assert!(entry(&|_| ()).is_ok());
    // A file has a hash exactly when its content does not vary.
    assert!(entry(&|e| e.sha256 = None).is_err());
    assert!(entry(&|e| e.varies = true).is_err());
    assert!(entry(&|e| {
        e.varies = true;
        e.sha256 = None;
    })
    .is_ok());
    assert!(entry(&|e| e.sha256 = Some("sha256:x".into())).is_err());
    assert!(entry(&|e| e.target = Some("x".into())).is_err());
    assert!(entry(&|e| e.nlink = 0).is_err());
    assert!(entry(&|e| e.mode = 0o10000).is_err());
    assert!(entry(&|e| e.mode = 0o7777).is_ok());
    // A link has a target and no hash.
    let link = |e: &mut TrialEntry| {
        e.kind = TrialKind::Symlink;
        e.sha256 = None;
        e.target = Some("../b.conf".into());
    };
    assert!(entry(&link).is_ok());
    assert!(entry(&|e| {
        link(e);
        e.target = None;
    })
    .is_err());
    for bad in ["", "a b", "a//b", "a\u{0}"] {
        assert!(
            entry(&|e| {
                link(e);
                e.target = Some(bad.into());
            })
            .is_err(),
            "{bad:?}"
        );
    }
    // A directory has neither.
    assert!(entry(&|e| {
        e.kind = TrialKind::Dir;
        e.sha256 = None;
    })
    .is_ok());
    assert!(entry(&|e| e.kind = TrialKind::Dir).is_err());
    // Nothing at the path: every other field empty.
    let gone = |e: &mut TrialEntry| *e = absent(&e.path);
    assert!(entry(&gone).is_ok());
    for f in [
        (|e: &mut TrialEntry| e.mode = 0o644) as fn(&mut TrialEntry),
        |e| e.uid = 1,
        |e| e.gid = 1,
        |e| e.nlink = 1,
        |e| e.acl = true,
        |e| e.xattr = true,
        |e| e.varies = true,
        |e| e.sha256 = Some(h('c')),
    ] {
        assert!(entry(&|e| {
            gone(e);
            f(e);
        })
        .is_err());
    }
    // The kind is one of four words.
    let text = String::from_utf8(to_bytes(&ok).unwrap()).unwrap();
    let other = text.replacen("\"kind\":\"file\"", "\"kind\":\"fifo\"", 1);
    assert_ne!(other, text);
    assert!(parse(other.as_bytes()).is_err());
    for k in [
        TrialKind::File,
        TrialKind::Dir,
        TrialKind::Symlink,
        TrialKind::Absent,
    ] {
        let json = serde_json::to_string(&k).unwrap();
        assert_eq!(json, format!("\"{}\"", k.as_str()));
    }
}

#[test]
fn the_step_hash_covers_every_part_of_the_item() {
    let s = step(1);
    let base = trial_step_hash(&s).unwrap();
    assert!(is_sha256(&base));
    // The hash of the item's canonical JSON, nothing else.
    assert_eq!(base, hash_bytes(&canonical_of(&s).unwrap()));
    assert_eq!(trial_step_hash(&s.clone()).unwrap(), base);
    let changed: Vec<fn(&mut TrialStep)> = vec![
        |s| s.index = 2,
        |s| s.written[0].mode = 0o600,
        |s| s.written[0].uid = 1,
        |s| s.written[0].gid = 1,
        |s| s.written[0].sha256 = Some(h('d')),
        |s| s.written[0].acl = true,
        |s| s.written[0].nlink = 2,
        |s| s.before[0] = file("/etc/example/a.conf"),
        |s| s.rw_dirs.clear(),
        |s| s.opened = vec!["/etc/ssh".into()],
        |s| s.bash_sha256 = h('e'),
        |s| s.bash_version = "5.2.21(1)-release".into(),
    ];
    for f in changed {
        let mut t = s.clone();
        f(&mut t);
        assert_ne!(trial_step_hash(&t).unwrap(), base, "{t:?}");
    }
}
