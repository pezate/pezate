// SPDX-License-Identifier: Apache-2.0
//! The state the package manager left a package in (`after_state`), in
//! the record of what changed after an apply: only reported, closed to
//! the five words, and no check decides by it.

use super::*;
use crate::PartwayState;

/// The differences, as the saved state holds them.
fn saved_changes(x: &Executor<Fake>, out: &Outcome) -> serde_json::Value {
    assert_rolled_back_unexpected(x, out)
}

#[test]
fn a_package_left_half_configured_says_so_and_has_no_version_after() {
    let (x, out) = run_with_side_change(|f| {
        f.installed.retain(|(n, _)| n != "curl");
        f.partway
            .push(("curl".into(), PartwayState::HalfConfigured));
    });
    assert_eq!(
        saved_changes(&x, &out),
        serde_json::json!({
            "changes": [{
                "name": "curl",
                "kind": "version",
                "before": "7.0",
                "after_state": "half-configured"
            }],
            "total": 1
        })
    );
}

/// With and without the state, the same things are differences and the
/// outcome is the same: the state is only added to what is reported.
#[test]
fn the_state_changes_no_decision() {
    for state in PartwayState::ALL {
        let before = Packages {
            installed: [("curl", "7.0"), ("vim", "9.0"), ("zsh", "5.9")]
                .into_iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            // Part way before the apply already, and still so after it.
            partway: [("nginx".to_string(), state)].into(),
            ..Packages::default()
        };
        let mut after = before.clone();
        after.installed.remove("curl");
        let mut plain = after.clone();
        // curl left part way; vim installed and, for another
        // architecture, part way; lynx never installed, part way.
        after.partway.insert("curl".into(), state);
        after.partway.insert("vim".into(), state);
        after.partway.insert("lynx".into(), state);
        plain.partway.clear();
        let res = Resolution::default();
        let (with, n_with) = package_deltas(&before, &after, &res);
        let (without, n_without) = package_deltas(&before, &plain, &res);
        assert_eq!((n_with, n_without), (1, 1));
        assert_eq!(with[0].after_state, Some(state));
        assert_eq!(with[0].after, None);
        let mut stripped = with.clone();
        stripped[0].after_state = None;
        assert_eq!(stripped, without);
        // No part-way package alone is a difference.
        let mut only = before.clone();
        only.partway.insert("lynx".into(), state);
        only.partway.remove("nginx");
        assert_eq!(package_deltas(&before, &only, &res).1, 0);
        // A package the transaction names, left part way.
        let res = Resolution {
            changes: vec![Change {
                name: "zsh".into(),
                arch: "amd64".into(),
                from: Some("5.9".into()),
                to: Some("6.0".into()),
                origin: None,
                files: None,
            }],
            ..Resolution::default()
        };
        let mut failed = before.clone();
        failed.installed.remove("zsh");
        failed.partway.insert("zsh".into(), state);
        let (d, n) = package_deltas(&before, &failed, &res);
        assert_eq!(n, 1);
        assert_eq!(
            (
                d[0].after.as_deref(),
                d[0].after_state,
                d[0].expected.as_deref()
            ),
            (None, Some(state), Some("6.0"))
        );
        let (d, _) = partial_deltas(&before, &failed, &res);
        assert_eq!(
            (d[0].after_state, d[0].expected.as_deref()),
            (Some(state), Some("6.0"))
        );
    }
    // The run ends the same way with the state as without it.
    let (x, out) = run_with_side_change(|f| f.installed.retain(|(n, _)| n != "curl"));
    let plain = saved_changes(&x, &out);
    let (y, out) = run_with_side_change(|f| {
        f.installed.retain(|(n, _)| n != "curl");
        f.partway.push(("curl".into(), PartwayState::Unpacked));
    });
    let mut with = saved_changes(&y, &out);
    assert_eq!(with["changes"][0]["after_state"], "unpacked");
    with["changes"][0]
        .as_object_mut()
        .unwrap()
        .remove("after_state");
    assert_eq!(with, plain);
    assert_eq!(x.host.log, y.host.log);
}

#[test]
fn the_saved_state_keeps_the_word_and_takes_only_the_five() {
    let (x, _) = run_with_side_change(|f| {
        f.installed.retain(|(n, _)| n != "curl");
        f.partway
            .push(("curl".into(), PartwayState::TriggersAwaited));
    });
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(v["v"], crate::STATE_VERSION);
    let y = Executor::restore(x.cfg.clone(), fresh_host(&x), &x.host.saved).unwrap();
    assert_eq!(y.save_bytes().unwrap(), x.save_bytes().unwrap());
    let at = |v: &mut serde_json::Value, word: serde_json::Value| {
        let plan = &mut v["plans"][0];
        assert_eq!(
            plan["unexpected"]["changes"][0]["after_state"],
            "triggers-awaited"
        );
        plan["unexpected"]["changes"][0]["after_state"] = word;
    };
    for word in PartwayState::ALL {
        let mut w = v.clone();
        at(&mut w, word.as_str().into());
        let bytes = serde_json::to_vec(&w).unwrap();
        assert!(Executor::restore(x.cfg.clone(), fresh_host(&x), &bytes).is_ok());
    }
    for word in [
        serde_json::json!("installed"),
        serde_json::json!("config-files"),
        serde_json::json!("not-installed"),
        serde_json::json!("Half-Configured"),
        serde_json::json!("half_configured"),
        serde_json::json!("half-configured "),
        serde_json::json!(""),
        serde_json::json!(3),
        serde_json::json!(["half-configured"]),
    ] {
        let mut w = v.clone();
        at(&mut w, word.clone());
        let bytes = serde_json::to_vec(&w).unwrap();
        assert_eq!(
            Executor::restore(x.cfg.clone(), fresh_host(&x), &bytes).err(),
            Some(no("bad_state")),
            "{word}"
        );
    }
    // Still no other field in a difference.
    let mut w = v.clone();
    w["plans"][0]["unexpected"]["changes"][0]["after_arch"] = "amd64".into();
    let bytes = serde_json::to_vec(&w).unwrap();
    assert_eq!(
        Executor::restore(x.cfg.clone(), fresh_host(&x), &bytes).err(),
        Some(no("bad_state"))
    );
}

/// A reader from before the field: its shape of a difference, which takes
/// no field it does not know, and its rule for the version (the number it
/// writes, and nothing newer). It refuses a state of this version on the
/// number, and would refuse the difference itself if it ever read one.
#[test]
fn a_reader_from_before_the_field_refuses_a_state_that_carries_it() {
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct DeltaBefore {
        name: String,
        kind: pezate_ipc::DeltaKind,
        #[serde(default)]
        before: Option<String>,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        expected: Option<String>,
    }
    const VERSION_BEFORE: u64 = 3;
    let (x, _) = run_with_side_change(|f| {
        f.installed.retain(|(n, _)| n != "curl");
        f.partway
            .push(("curl".into(), PartwayState::HalfConfigured));
    });
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    // The number: this state says a version the older reader does not
    // write.
    assert_eq!(u64::from(crate::STATE_VERSION), VERSION_BEFORE + 1);
    assert!(v["v"].as_u64().unwrap() > VERSION_BEFORE);
    // The shape: the difference does not parse for it.
    let change = v["plans"][0]["unexpected"]["changes"][0].clone();
    assert_eq!(change["after_state"], "half-configured");
    let e = serde_json::from_value::<DeltaBefore>(change.clone()).unwrap_err();
    assert!(e.to_string().contains("after_state"), "{e}");
    // The same difference without the field does.
    let mut plain = change;
    plain.as_object_mut().unwrap().remove("after_state");
    assert!(serde_json::from_value::<DeltaBefore>(plain).is_ok());
    // And this reader holds to the same rule for what is newer than it.
    let mut newer = v;
    newer["v"] = (crate::STATE_VERSION + 1).into();
    let bytes = serde_json::to_vec(&newer).unwrap();
    assert!(Executor::restore(x.cfg.clone(), fresh_host(&x), &bytes).is_err());
}
