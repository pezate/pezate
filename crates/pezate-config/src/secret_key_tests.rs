// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate.toml` never holds a secret: a walk over every key the reader
//! accepts, against [`SECRET_FILE_FIELDS`] and a short list of keys that
//! look secret-like but are not.
//!
//! The walk is `raw::keys()`, which destructures every raw struct without
//! `..`: a new field does not compile until it is listed there, and then
//! this test sees it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

/// Parts of a key name that suggest a secret. Matched on the whole
/// `table.key`, ASCII lower case.
const SECRET_LIKE: &[&str] = &[
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "webhook",
    "credential",
    "auth",
    "apikey",
];

/// Keys whose name looks secret-like but that hold no secret: a boolean
/// or a name. Each with the reason. Keep this short; a key that holds a
/// secret belongs in a file named by a `*_file` key in
/// [`SECRET_FILE_FIELDS`], never here.
const NOT_SECRET: &[(&str, &str)] = &[
    ("notify.webhook", "a bool: whether the webhook is used"),
    (
        "allow.sysctl_keys",
        "names of sysctl keys the executor may set",
    ),
];

/// Old keys that held a secret and are still known so old files read,
/// but only empty: any other value is refused with [`SECRET_IN_CONFIG`]
/// (the configuration file is world-readable, so it never holds a
/// secret). Never add a new key here.
const REFUSED_UNLESS_EMPTY: &[&str] = &["notify.slack_webhook"];

/// Every key the reader accepts, as `table.key`.
fn all_keys() -> Vec<String> {
    let (tables, keys) = raw::keys();
    assert_eq!(tables.len(), keys.len());
    tables
        .iter()
        .zip(keys.iter())
        .flat_map(|(t, ks)| ks.iter().map(move |k| format!("{t}.{k}")))
        .collect()
}

fn secret_like(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    SECRET_LIKE.iter().any(|w| k.contains(w))
}

/// The keys among `keys` that look secret-like and are in neither list,
/// each with the message the test prints.
fn unlisted(keys: &[String]) -> Vec<String> {
    keys.iter()
        .filter(|k| secret_like(k))
        .filter(|k| !SECRET_FILE_FIELDS.contains(&k.as_str()))
        .filter(|k| !NOT_SECRET.iter().any(|(n, _)| n == k))
        .filter(|k| !REFUSED_UNLESS_EMPTY.contains(&k.as_str()))
        .map(|k| {
            format!(
                "{k}: the name looks like a secret. pezate.toml is root:root 0644 \
and never holds a secret. If the value is a secret, keep it in its own file and \
make this a `*_file` key that names that file (absolute, below /etc/pezate), \
validated like notify.webhook_url_file, and add it to \
pezate_config::SECRET_FILE_FIELDS. If it is only a boolean or a name, add it \
with the reason to NOT_SECRET in src/secret_key_tests.rs."
            )
        })
        .collect()
}

#[test]
fn every_secret_like_key_is_listed() {
    let keys = all_keys();
    let bad = unlisted(&keys);
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}

#[test]
fn the_walk_catches_a_new_secret_like_key() {
    let mut keys = all_keys();
    assert!(unlisted(&keys).is_empty());
    for new in [
        "ai.api_key",
        "ai.apikey",
        "ai.token",
        "notify.slack_webhook_url",
        "notify.password",
        "repositories.auth_header",
        "notify.Credential",
    ] {
        keys.push(new.to_string());
        let bad = unlisted(&keys);
        assert_eq!(bad.len(), 1, "{new}");
        assert!(bad[0].starts_with(new), "{}", bad[0]);
        assert!(bad[0].contains("SECRET_FILE_FIELDS"), "{}", bad[0]);
        assert!(bad[0].contains("NOT_SECRET"), "{}", bad[0]);
        keys.pop();
    }
    // Names that only look close are not flagged.
    for fine in ["ai.auditor_model", "approval.signers", "ai.ca_file"] {
        assert!(!secret_like(fine), "{fine}");
    }
}

#[test]
fn the_lists_are_current() {
    let keys = all_keys();
    let mut seen: Vec<&str> = Vec::new();
    for k in SECRET_FILE_FIELDS
        .iter()
        .copied()
        .chain(NOT_SECRET.iter().map(|(k, _)| *k))
        .chain(REFUSED_UNLESS_EMPTY.iter().copied())
    {
        assert!(
            keys.iter().any(|x| x == k),
            "{k} is listed but is not a key of pezate.toml; remove it"
        );
        assert!(
            secret_like(k),
            "{k} is listed but does not look secret-like"
        );
        assert!(!seen.contains(&k), "{k} is listed twice");
        seen.push(k);
    }
    for k in SECRET_FILE_FIELDS {
        assert!(k.ends_with("_file"), "{k}: a secret-file key ends in _file");
    }
    for (k, why) in NOT_SECRET {
        assert!(
            !k.ends_with("_file"),
            "{k}: a *_file key belongs in SECRET_FILE_FIELDS"
        );
        assert!(!why.is_empty(), "{k}: say why it holds no secret");
    }
}

/// Each secret-file key accepts only a path below `/etc/pezate/`, so an
/// inline secret is refused at parse time, naming the key and never its
/// value.
#[test]
fn secret_file_fields_refuse_an_inline_secret() {
    for field in SECRET_FILE_FIELDS {
        let (table, key) = field.split_once('.').unwrap();
        let doc = |v: &str| format!("[{table}]\n{key} = \"{v}\"\n");
        for inline in [
            "https://hooks.slack.example/services/T000/B000/abcdefabcdef",
            "abcdef0123456789abcdef0123456789",
            "notify.d/webhook.url",
            "/tmp/webhook.url",
            "/etc/pezate",
            "/etc/pezate/",
            "/etc/pezate/notify.d/../../shadow",
            "",
        ] {
            let e = match parse(doc(inline).as_bytes()) {
                Ok(_) => panic!("{field} accepted {inline:?}"),
                Err(e) => e,
            };
            assert_eq!(e.field, Some(*field), "{inline:?}: {e}");
            assert!(
                ["bad_path", "outside_config_dir"].contains(&e.code),
                "{inline:?}: {e}"
            );
            if !inline.is_empty() {
                assert!(!e.to_string().contains(inline), "no value in {e}");
            }
        }
        if let Err(e) = parse(doc("/etc/pezate/notify.d/other.secret").as_bytes()) {
            panic!("{field} refused a path in /etc/pezate/notify.d: {e}");
        }
    }
}

/// The old secret keys read only when empty.
#[test]
fn old_secret_keys_refuse_any_value() {
    for field in REFUSED_UNLESS_EMPTY {
        let (table, key) = field.split_once('.').unwrap();
        let doc = |v: &str| format!("[{table}]\n{key} = \"{v}\"\n");
        match parse(doc("https://hooks.slack.example/services/T/B/x").as_bytes()) {
            Ok(_) => panic!("{field} accepted a value"),
            Err(e) => assert_eq!(e, Error::at(SECRET_IN_CONFIG, field), "{e}"),
        }
        if let Err(e) = parse(doc("").as_bytes()) {
            panic!("{field} refused the empty value: {e}");
        }
    }
}
