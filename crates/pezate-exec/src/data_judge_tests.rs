// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use crate::Change;

fn change(name: &str, arch: &str) -> Change {
    Change {
        name: name.into(),
        arch: arch.into(),
        from: Some("1".into()),
        to: Some("2".into()),
        origin: None,
        files: None,
    }
}

fn res(names: &[&str]) -> Resolution {
    Resolution {
        changes: names.iter().map(|n| change(n, "amd64")).collect(),
        pins_by_pattern: false,
    }
}

fn source(name: &str, source: &str) -> AutoPackage {
    AutoPackage {
        name: name.into(),
        source: source.into(),
        version: "2".into(),
        arch: "amd64".into(),
        sha256: String::new(),
        size: 0,
        date: None,
    }
}

/// A judge that answers by name (else `no_state`) and keeps what it was
/// asked.
#[derive(Default)]
struct ByName {
    rules: Vec<(&'static str, Rule)>,
    asked: Vec<Vec<DataSubject>>,
    /// Answers to leave out.
    short: usize,
}

impl DataJudge for ByName {
    fn judge(&mut self, packages: &[DataSubject]) -> Vec<Rule> {
        self.asked.push(packages.to_vec());
        let mut v: Vec<Rule> = packages
            .iter()
            .map(|p| {
                self.rules
                    .iter()
                    .find(|(n, _)| *n == p.name)
                    .map_or(Rule::NoState, |(_, r)| *r)
            })
            .collect();
        v.truncate(v.len().saturating_sub(self.short));
        v
    }
}

/// The codes and the answer of each rule are fixed: the audit log and
/// `status` use them.
#[test]
fn the_codes_and_their_answers_are_stable() {
    let want = [
        (Rule::Listed, "listed", Verdict::Holds),
        (Rule::Declared, "declared", Verdict::Holds),
        (Rule::ServiceAccount, "service_account", Verdict::Holds),
        (Rule::OwnedDir, "owned_dir", Verdict::Holds),
        (Rule::Unreadable, "unreadable", Verdict::Unknown),
        (Rule::UnitUnread, "unit_unread", Verdict::Unknown),
        (Rule::UnusualPath, "unusual_path", Verdict::Unknown),
        (
            Rule::OffSnapshotState,
            "off_snapshot_state",
            Verdict::Unknown,
        ),
        (Rule::AccountNoState, "account_no_state", Verdict::Unknown),
        (
            Rule::RootServiceState,
            "root_service_state",
            Verdict::Unknown,
        ),
        (Rule::ScheduledState, "scheduled_state", Verdict::Unknown),
        (Rule::OwnedCache, "owned_cache", Verdict::Unknown),
        (Rule::NotReady, "not_ready", Verdict::Unknown),
        (Rule::NoState, "no_state", Verdict::Not),
        (Rule::StaticDir, "static_dir", Verdict::Not),
    ];
    let all: Vec<Rule> = want.iter().map(|w| w.0).collect();
    assert_eq!(all, Rule::ALL);
    for (rule, code, verdict) in want {
        assert_eq!(rule.code(), code);
        assert_eq!(rule.verdict(), verdict, "{code}");
        // Saved and read back under the same name.
        assert_eq!(serde_json::to_value(rule).unwrap(), code);
        assert_eq!(serde_json::from_value::<Rule>(code.into()).unwrap(), rule);
    }
    for (v, name) in [
        (Verdict::Holds, "holds"),
        (Verdict::Not, "not"),
        (Verdict::Unknown, "unknown"),
    ] {
        assert_eq!(v.as_str(), name);
        assert_eq!(serde_json::to_value(v).unwrap(), name);
    }
    for (w, name) in [
        (When::Decide, "decide"),
        (When::BeforeRun, "before_run"),
        (When::AfterApply, "after_apply"),
    ] {
        assert_eq!(serde_json::to_value(w).unwrap(), name);
    }
    assert_eq!(DATA_RULES, "data-rules/1");
    assert_eq!(MAX_JUDGED, 64);
    assert_eq!(auto::AUTO_DATA_PACKAGE, "auto_data_package");
    assert_eq!(auto::AUTO_DATA_UNKNOWN, "auto_data_unknown");
    // Only the two last rules ever say "holds no data".
    let not: Vec<&str> = Rule::ALL
        .iter()
        .filter(|r| r.verdict() == Verdict::Not)
        .map(|r| r.code())
        .collect();
    assert_eq!(not, ["no_state", "static_dir"]);
}

/// The judge until one is installed cannot tell for any package, so a
/// person decides for every transaction.
#[test]
fn the_default_judge_cannot_tell_for_any_package() {
    let names = ["openssl", "libssl3t64", "postgresql-16", "zlib1g"];
    let r = res(&names);
    let v = judge(&mut NotReady, &r, &[], When::Decide);
    assert_eq!(v.rules, DATA_RULES);
    assert_eq!(v.at, When::Decide);
    assert!(!v.incomplete);
    assert_eq!(v.packages.len(), names.len());
    for p in &v.packages {
        assert_eq!((p.verdict, p.code), (Verdict::Unknown, Rule::NotReady));
        assert_eq!(p.read(), Verdict::Unknown);
    }
    // The first by name is the one named.
    assert_eq!(
        check(&v),
        Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "libssl3t64"))
    );
    // One package, or its source name known: the same.
    let one = res(&["openssl"]);
    let v = judge(
        &mut NotReady,
        &one,
        &[source("openssl", "openssl")],
        When::BeforeRun,
    );
    assert_eq!(
        v.packages,
        [PackageVerdict::new("openssl", "amd64", Rule::NotReady)]
    );
    assert_eq!(
        check(&v),
        Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "openssl"))
    );
    assert_eq!(NotReady.judge(&[]), []);
}

/// The judge is given the resolved packages sorted, with the source
/// name of the gate's facts, and its answers are kept in that order.
#[test]
fn the_judge_gets_the_resolved_packages_and_their_source_names() {
    let mut r = res(&["zlib1g", "libssl3t64"]);
    r.changes.push(change("libssl3t64", "i386"));
    let mut j = ByName::default();
    let v = judge(&mut j, &r, &[source("libssl3t64", "openssl")], When::Decide);
    let subject = |name: &str, arch: &str, source: Option<&str>| DataSubject {
        name: name.into(),
        arch: arch.into(),
        source: source.map(str::to_string),
    };
    assert_eq!(
        j.asked,
        [vec![
            subject("libssl3t64", "amd64", Some("openssl")),
            // Another architecture has no facts of its own here.
            subject("libssl3t64", "i386", None),
            subject("zlib1g", "amd64", None),
        ]]
    );
    assert_eq!(
        v.packages,
        [
            PackageVerdict::new("libssl3t64", "amd64", Rule::NoState),
            PackageVerdict::new("libssl3t64", "i386", Rule::NoState),
            PackageVerdict::new("zlib1g", "amd64", Rule::NoState),
        ]
    );
    assert!(!v.incomplete);
    assert_eq!(check(&v), Ok(()));
}

/// Only "holds no data" for every package passes; a package that holds
/// data is named before one the judge cannot tell about.
#[test]
fn only_a_transaction_whose_packages_all_hold_no_data_passes() {
    let r = res(&["a", "b", "c"]);
    let run = |rules: Vec<(&'static str, Rule)>| {
        let mut j = ByName {
            rules,
            ..ByName::default()
        };
        check(&judge(&mut j, &r, &[], When::Decide))
    };
    assert_eq!(run(vec![]), Ok(()));
    assert_eq!(run(vec![("b", Rule::StaticDir)]), Ok(()));
    for rule in Rule::ALL {
        let got = run(vec![("b", *rule)]);
        let want = match rule.verdict() {
            Verdict::Holds => Err(Refusal::at(auto::AUTO_DATA_PACKAGE, "b")),
            Verdict::Unknown => Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "b")),
            Verdict::Not => Ok(()),
        };
        assert_eq!(got, want, "{}", rule.code());
    }
    assert_eq!(
        run(vec![("a", Rule::Unreadable), ("c", Rule::OwnedDir)]),
        Err(Refusal::at(auto::AUTO_DATA_PACKAGE, "c"))
    );
}

/// A transaction that cannot be judged as a whole is not given to the
/// judge, and never passes.
#[test]
fn a_transaction_not_judged_as_a_whole_is_unreadable() {
    let no_data = || ByName::default();
    // More packages than a judgement keeps.
    let names: Vec<String> = (0..=MAX_JUDGED).map(|i| format!("lib{i:03}")).collect();
    let many = Resolution {
        changes: names.iter().map(|n| change(n, "amd64")).collect(),
        pins_by_pattern: false,
    };
    let mut j = no_data();
    let v = judge(&mut j, &many, &[], When::Decide);
    assert!(j.asked.is_empty());
    assert!(v.incomplete);
    assert_eq!(v.packages.len(), MAX_JUDGED);
    assert!(v.packages.iter().all(|p| p.code == Rule::Unreadable));
    assert_eq!(
        check(&v),
        Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "lib000"))
    );
    // Exactly the limit is judged.
    let mut at_limit = many.clone();
    at_limit.changes.pop();
    let mut j = no_data();
    let v = judge(&mut j, &at_limit, &[], When::Decide);
    assert_eq!((v.packages.len(), v.incomplete), (MAX_JUDGED, false));
    assert_eq!(check(&v), Ok(()));

    // A package twice.
    let mut j = no_data();
    let v = judge(&mut j, &res(&["a", "b", "a"]), &[], When::Decide);
    assert!(j.asked.is_empty() && v.incomplete);
    assert_eq!(
        v.packages,
        [
            PackageVerdict::new("a", "amd64", Rule::Unreadable),
            PackageVerdict::new("b", "amd64", Rule::Unreadable),
        ]
    );

    // A name or an architecture that is not a package token is never
    // kept, and nothing passes.
    for (name, arch) in [
        ("/var/lib/x", "amd64"),
        ("a b", "amd64"),
        ("", "amd64"),
        ("a", "amd 64"),
        ("\u{202e}a", "amd64"),
    ] {
        let mut r = res(&["ok"]);
        r.changes.push(change(name, arch));
        let mut j = no_data();
        let v = judge(&mut j, &r, &[], When::Decide);
        assert!(j.asked.is_empty() && v.incomplete, "{name:?} {arch:?}");
        assert_eq!(
            v.packages,
            [PackageVerdict::new("ok", "amd64", Rule::Unreadable)]
        );
        assert_eq!(check(&v), Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "ok")));
    }

    // An answer of another length is not used.
    let mut j = ByName {
        short: 1,
        ..ByName::default()
    };
    let v = judge(&mut j, &res(&["a", "b"]), &[], When::Decide);
    assert_eq!(j.asked.len(), 1);
    assert!(v.incomplete);
    assert!(v.packages.iter().all(|p| p.code == Rule::Unreadable));

    // No package at all: nothing was judged to hold no data.
    let mut j = no_data();
    let v = judge(&mut j, &res(&[]), &[], When::Decide);
    assert!(v.packages.is_empty());
    assert_eq!(check(&v), Err(Refusal::new(auto::AUTO_DATA_UNKNOWN)));
}

/// A saved judgement that does not agree with itself, or was made with
/// other rules, never passes.
#[test]
fn a_judgement_read_back_is_not_trusted_beyond_what_it_says() {
    let good = judge(&mut ByName::default(), &res(&["a"]), &[], When::Decide);
    assert_eq!(check(&good), Ok(()));

    let mut v = good.clone();
    v.rules = "data-rules/0".into();
    assert_eq!(check(&v), Err(Refusal::new(auto::AUTO_DATA_UNKNOWN)));

    let mut v = good.clone();
    v.incomplete = true;
    assert_eq!(check(&v), Err(Refusal::new(auto::AUTO_DATA_UNKNOWN)));

    // "not" written next to a rule that never says so, and the reverse.
    let mut v = good.clone();
    v.packages[0].code = Rule::NotReady;
    assert_eq!(check(&v), Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "a")));
    let mut v = good.clone();
    v.packages[0].verdict = Verdict::Unknown;
    assert_eq!(check(&v), Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "a")));
    let mut v = good.clone();
    v.packages[0].code = Rule::Listed;
    assert_eq!(check(&v), Err(Refusal::at(auto::AUTO_DATA_PACKAGE, "a")));
    let mut v = good;
    v.packages[0].verdict = Verdict::Holds;
    assert_eq!(check(&v), Err(Refusal::at(auto::AUTO_DATA_PACKAGE, "a")));
}

/// What is kept: names, answers, codes, the rule set and the moment, in
/// one fixed shape, and no path.
#[test]
fn the_kept_judgement_has_a_fixed_shape_and_no_path() {
    let mut j = ByName {
        rules: vec![("chrony", Rule::ServiceAccount)],
        ..ByName::default()
    };
    let v = judge(&mut j, &res(&["libssl3t64", "chrony"]), &[], When::Decide);
    let json = serde_json::to_value(&v).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "rules": "data-rules/1",
            "at": "decide",
            "packages": [
                {"name": "chrony", "arch": "amd64", "verdict": "holds", "code": "service_account"},
                {"name": "libssl3t64", "arch": "amd64", "verdict": "not", "code": "no_state"},
            ],
        })
    );
    assert_eq!(serde_json::from_value::<DataVerdicts>(json).unwrap(), v);
    // No value begins with `/`, whatever the judge answered.
    fn strings(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            serde_json::Value::Object(o) => o.values().for_each(|x| strings(x, out)),
            _ => {}
        }
    }
    for rule in Rule::ALL {
        let mut j = ByName {
            rules: vec![("a", *rule)],
            ..ByName::default()
        };
        let v = judge(&mut j, &res(&["a"]), &[], When::AfterApply);
        let mut all = Vec::new();
        strings(&serde_json::to_value(&v).unwrap(), &mut all);
        assert!(all.iter().all(|s| !s.starts_with('/')), "{all:?}");
    }
    // A field or a code it does not know is refused, not skipped.
    for bad in [
        r#"{"rules":"data-rules/1","at":"decide","packages":[],"paths":["/var/lib/x"]}"#,
        r#"{"rules":"data-rules/1","at":"decide","packages":[{"name":"a","arch":"amd64","verdict":"not","code":"no_state","dir":"/var/lib/a"}]}"#,
        r#"{"rules":"data-rules/1","at":"decide","packages":[{"name":"a","arch":"amd64","verdict":"not","code":"safe"}]}"#,
        r#"{"rules":"data-rules/1","at":"later","packages":[]}"#,
    ] {
        assert!(serde_json::from_str::<DataVerdicts>(bad).is_err(), "{bad}");
    }
}

/// A judge that gives back `extra` more answers than it was asked for,
/// or none at all.
struct Miscounting {
    extra: usize,
    none: bool,
}

impl DataJudge for Miscounting {
    fn judge(&mut self, packages: &[DataSubject]) -> Vec<Rule> {
        if self.none {
            return Vec::new();
        }
        vec![Rule::NoState; packages.len() + self.extra]
    }
}

/// An answer longer than the packages asked about, or empty for a
/// transaction that has packages, is not used: every package is
/// unreadable and nothing passes, even when every answer says "no
/// data". The pair of the right length passes.
#[test]
fn an_answer_of_another_length_is_never_read_as_no_data() {
    let r = res(&["a", "b"]);
    let right = judge(
        &mut Miscounting {
            extra: 0,
            none: false,
        },
        &r,
        &[],
        When::Decide,
    );
    assert_eq!(check(&right), Ok(()));
    for (what, mut j) in [
        (
            "one more",
            Miscounting {
                extra: 1,
                none: false,
            },
        ),
        (
            "many more",
            Miscounting {
                extra: MAX_JUDGED,
                none: false,
            },
        ),
        (
            "none",
            Miscounting {
                extra: 0,
                none: true,
            },
        ),
    ] {
        let v = judge(&mut j, &r, &[], When::Decide);
        assert!(v.incomplete, "{what}");
        assert_eq!(
            v.packages,
            [
                PackageVerdict::new("a", "amd64", Rule::Unreadable),
                PackageVerdict::new("b", "amd64", Rule::Unreadable),
            ],
            "{what}"
        );
        assert_eq!(
            check(&v),
            Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "a")),
            "{what}"
        );
    }
}

/// A judgement that names a rule set other than this executor's, older,
/// newer or spelled otherwise, never passes, whatever its packages say.
#[test]
fn a_judgement_of_another_rule_set_never_passes() {
    let good = judge(&mut ByName::default(), &res(&["a"]), &[], When::Decide);
    assert_eq!(check(&good), Ok(()));
    for rules in [
        "data-rules/0",
        "data-rules/2",
        "data-rules/10",
        "",
        "data-rules/1 ",
        " data-rules/1",
        "Data-Rules/1",
        "data-rules/01",
        "data-rules",
    ] {
        let mut v = good.clone();
        v.rules = rules.into();
        assert_eq!(
            check(&v),
            Err(Refusal::new(auto::AUTO_DATA_UNKNOWN)),
            "{rules:?}"
        );
    }
}
