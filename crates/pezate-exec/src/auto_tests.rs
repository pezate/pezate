// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use crate::Change;

fn change(name: &str) -> Change {
    Change {
        name: name.into(),
        arch: "amd64".into(),
        from: Some("1".into()),
        to: Some("2".into()),
        origin: None,
        files: None,
    }
}

fn facts(res: &Resolution, source: impl Fn(usize) -> String) -> GateFacts {
    GateFacts {
        packages: res
            .changes
            .iter()
            .enumerate()
            .map(|(i, c)| AutoPackage {
                name: c.name.clone(),
                source: source(i),
                version: "2".into(),
                arch: "amd64".into(),
                sha256: String::new(),
                size: 0,
                date: None,
            })
            .collect(),
        facts_sha256: "sha256:x".into(),
        native_arch: "amd64".into(),
        homedir_leftovers: 0,
    }
}

#[test]
fn the_data_list_matches_by_prefix_or_exactly() {
    for n in [
        "postgresql-16",
        "postgresql-common",
        "postgresql",
        "mysql-server-8.0",
        "redis-server",
        "dovecot-core",
        "exim4-daemon-light",
        "krb5-kdc",
        "docker.io",
    ] {
        assert!(is_data_package(n), "{n}");
    }
    for n in [
        "redis-tools",
        "krb5-user",
        "openssl",
        "libpq5",
        "sqlite3",
        "bind9-host",
    ] {
        assert!(!is_data_package(n), "{n}");
    }
}

/// There is one list of data names: the automatic-approval gate and the
/// diff backup read the same constant, and none of its 17 patterns was
/// lost when the two lists became one.
#[test]
fn the_data_list_is_one_constant_with_every_pattern() {
    use pezate_plan_input::diff::classify::{self, DIFF_DATA_PACKAGES};
    assert!(std::ptr::eq(AUTO_DATA_PACKAGES, DIFF_DATA_PACKAGES));
    assert_eq!(
        AUTO_DATA_PACKAGES,
        [
            "postgresql*",
            "mysql-server*",
            "mariadb-server*",
            "mongodb*",
            "redis-server",
            "postfix",
            "dovecot*",
            "exim4*",
            "slapd",
            "krb5-kdc",
            "bind9",
            "rabbitmq-server",
            "elasticsearch",
            "opensearch",
            "docker.io",
            "containerd",
            "podman",
        ]
    );
    // Each pattern hits by itself, by a longer name when it is a prefix,
    // and the gate and the diff backup's words agree on every name.
    for p in AUTO_DATA_PACKAGES {
        let exact = p.trim_end_matches('*');
        let longer = format!("{exact}-extra");
        assert!(is_data_package(exact), "{p}");
        assert_eq!(is_data_package(&longer), p.ends_with('*'), "{p}");
        for name in [exact, longer.as_str(), "openssl"] {
            let words = classify::words(
                "plain",
                &classify::Facts {
                    source: name.to_string(),
                    ..classify::Facts::default()
                },
            );
            assert_eq!(
                words.contains(&pezate_plan_input::diff::codes::DIFF_DATA_PACKAGE),
                is_data_package(name),
                "{name}"
            );
        }
    }
}

#[test]
fn the_caps_are_fixed() {
    assert_eq!(
        (AUTO_MAX_PER_DAY, AUTO_MAX_SOURCES, AUTO_MAX_BINARIES),
        (3, 2, 32)
    );
    // 32 binaries of one source pass; 33 do not.
    let mut res = Resolution {
        changes: (0..32).map(|i| change(&format!("lib{i}"))).collect(),
        pins_by_pattern: false,
    };
    assert_eq!(check_transaction(&res, &[]), Ok(()));
    assert_eq!(check_facts(&res, &facts(&res, |_| "glibc".into())), Ok(()));
    res.changes.push(change("lib32"));
    assert_eq!(
        check_transaction(&res, &[]).unwrap_err().code,
        AUTO_TOO_MANY_PACKAGES
    );
    // Two sources pass; three do not.
    let res = Resolution {
        changes: vec![change("a"), change("b"), change("c")],
        pins_by_pattern: false,
    };
    assert_eq!(
        check_facts(&res, &facts(&res, |i| format!("s{}", i % 2))),
        Ok(())
    );
    assert_eq!(
        check_facts(&res, &facts(&res, |i| format!("s{i}")))
            .unwrap_err()
            .code,
        AUTO_TOO_MANY_PACKAGES
    );
}

#[test]
fn the_facts_must_cover_the_transaction_exactly() {
    let res = Resolution {
        changes: vec![change("a"), change("b")],
        pins_by_pattern: false,
    };
    let mut f = facts(&res, |_| "s".into());
    f.packages.pop();
    assert_eq!(
        check_facts(&res, &f).unwrap_err().code,
        AUTO_NOT_SECURITY_ORIGIN
    );
    let mut f = facts(&res, |_| "s".into());
    f.packages[0].version = "3".into();
    assert_eq!(
        check_facts(&res, &f).unwrap_err().code,
        AUTO_NOT_SECURITY_ORIGIN
    );
    let f = facts(&res, |i| {
        if i == 1 {
            "mariadb-server".into()
        } else {
            "s".into()
        }
    });
    assert_eq!(
        check_facts(&res, &f).unwrap_err(),
        Refusal::at(AUTO_DATA_PACKAGE, "mariadb-server")
    );
}

#[test]
fn the_placeholder_gate_says_no() {
    let res = Resolution {
        changes: vec![change("openssl")],
        pins_by_pattern: false,
    };
    assert_eq!(
        NotYet.check(&res).unwrap_err().code,
        AUTO_NOT_SECURITY_ORIGIN
    );
}

#[test]
fn a_detail_is_a_plain_name_or_nothing() {
    assert_eq!(
        clean_detail(Some("libc6:amd64")).as_deref(),
        Some("libc6:amd64")
    );
    for bad in ["", "a b", "x\n", "\u{202e}x", &"a".repeat(129)] {
        assert_eq!(clean_detail(Some(bad)), None, "{bad:?}");
    }
}

#[test]
fn a_stop_is_given_one_reason_of_a_closed_list() {
    for r in AUTO_STOP_REASONS {
        assert_eq!(stop_reason(r), Some(*r));
        assert!(r.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    }
    // Any other code, the event's own included: a failed plan.
    for c in [AUTO_STOPPED, "step_failed", "rolled_back", "x\u{1b}[2J", ""] {
        assert_eq!(stop_reason(c), Some(AUTO_PLAN_FAILED));
    }
    // The unreadable record is given as its own code.
    assert_eq!(stop_reason(AUTO_STATE_UNREADABLE), None);
}
