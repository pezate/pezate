// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

/// The root rollback helper links this library; it reads only and pulls
/// in nothing but rustix with `fs`, dbus without its default features,
/// the configuration, the plan model, the rollback core and the safe
/// open.
#[test]
fn dependencies_stay_small() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let manifest: toml::Table = toml::from_str(&text).unwrap();
    let deps = manifest["dependencies"].as_table().unwrap();
    let names: Vec<&String> = deps.keys().collect();
    assert_eq!(
        names,
        [
            "dbus",
            "pezate-apt-index",
            "pezate-config",
            "pezate-plan-model",
            "pezate-rollback-core",
            "pezate-safe-open",
            "rustix"
        ]
    );
    let features: Vec<&str> = deps["rustix"]["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    assert_eq!(features, ["std", "fs"]);
    assert_eq!(deps["dbus"]["default-features"].as_bool(), Some(false));
    assert!(deps["dbus"].get("features").is_none());
    assert!(deps["pezate-config"].get("features").is_none());
    for section in ["build-dependencies", "target"] {
        assert!(!manifest.contains_key(section), "{section}");
    }
}

/// The source files of this crate, but this one, by name.
fn sources() -> Vec<(String, String)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if name == "lib_tests.rs" || !name.ends_with(".rs") {
            continue;
        }
        out.push((name, std::fs::read_to_string(&path).unwrap()));
    }
    assert!(out.iter().any(|(n, _)| n == "snapper.rs"));
    out
}

/// The calls of snapper's D-Bus interface that change something: none of
/// them may be named anywhere in this crate (code, comments or tests),
/// so that the root helper cannot take, change or delete a snapshot
/// through it. The executor takes its snapshots in its own host crate.
#[test]
fn no_snapper_call_that_writes() {
    const WRITES: &[&str] = &[
        "CreateSingleSnapshot",
        "CreatePreSnapshot",
        "CreatePostSnapshot",
        "CreateSnapshot",
        "DeleteSnapshots",
        "DeleteSnapshot",
        "SetSnapshot",
        "CreateConfig",
        "DeleteConfig",
        "SetConfig",
        "MountSnapshot",
        "UmountSnapshot",
        "CreateComparison",
        "DeleteComparison",
        "UndoChanges",
        "Undo",
        "Rollback",
        "Sync",
        "SetupQuota",
        "PrepareQuota",
        "Cleanup",
    ];
    for (name, text) in sources() {
        for w in WRITES {
            // As a string: a method name given to a call.
            let quoted = format!("\"{w}\"");
            assert!(!text.contains(&quoted), "{name}: {quoted}");
            // As a word, in code or documentation. `Cleanup` is also the
            // name of a type here (snapper's cleanup algorithm), so it is
            // only looked for as a string.
            if *w == "Cleanup" {
                continue;
            }
            let found = text.match_indices(w).any(|(i, _)| {
                let before = text[..i].chars().next_back();
                let after = text[i + w.len()..].chars().next();
                let word =
                    |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                !word(before) && !word(after)
            });
            assert!(!found, "{name}: {w}");
        }
    }
}

/// No public item of this crate returns, holds or re-exports a D-Bus
/// connection: a caller gets only the reading calls of [`Snapper`], never
/// the connection they are made on. Each `pub` item is read up to its
/// body or end (a field up to its comma), so a signature over several
/// lines is read whole.
#[test]
fn no_public_connection() {
    let mut items = 0;
    for (name, text) in sources() {
        for (i, line) in text.lines().enumerate() {
            let line = line.trim_start();
            if !line.starts_with("pub ") && !line.starts_with("pub(") {
                continue;
            }
            let start = text.lines().take(i).map(|l| l.len() + 1).sum::<usize>();
            let rest = &text[start..];
            let words: Vec<&str> = line.split_whitespace().collect();
            let is_field = words.get(1).is_some_and(|w| w.ends_with(':'));
            let end = if is_field {
                rest.find([',', '}'])
            } else {
                rest.find(['{', ';'])
            };
            let header = &rest[..end.unwrap_or(rest.len())];
            assert!(!header.contains("Connection"), "{name}: {header}");
            assert!(!header.contains("dbus"), "{name}: {header}");
            items += 1;
        }
    }
    assert!(items > 0);
}

/// Every method this crate calls over D-Bus is one that only reads (or,
/// for the bus itself, finds or starts snapperd).
#[test]
fn snapper_calls_only_read() {
    const READS: &[&str] = &[
        "GetConfig",
        "ListSnapshots",
        "GetSnapshot",
        "GetDefaultSnapshot",
        "GetActiveSnapshot",
    ];
    const BUS: &[&str] = &["GetNameOwner", "StartServiceByName"];
    let mut seen = 0;
    for (name, text) in sources() {
        for (i, _) in text.match_indices(".read(\"") {
            let rest = &text[i + ".read(\"".len()..];
            let method = &rest[..rest.find('"').unwrap()];
            assert!(READS.contains(&method), "{name}: {method}");
            seen += 1;
        }
        for (i, _) in text.match_indices("method_call(") {
            let rest = &text[i + "method_call(".len()..];
            let args = &rest[..rest.find(')').unwrap()];
            let ok = args.starts_with("IFACE, method, args")
                || BUS
                    .iter()
                    .any(|m| args.starts_with(&format!("DBUS_NAME, \"{m}\"")));
            assert!(ok, "{name}: method_call({args}");
        }
        // The one call on snapper's interface, `call_once`, is defined
        // once and used by `read`, twice, and by `list_once`, once, for
        // `ListSnapshots` with no retry.
        if name == "snapper.rs" {
            assert_eq!(text.matches("fn call_once<").count(), 1, "{name}");
            assert_eq!(text.matches("call_once(").count(), 3, "{name}");
            assert_eq!(text.matches("self.call_once(").count(), 3, "{name}");
            assert_eq!(
                text.matches("self.call_once(\"ListSnapshots\",").count(),
                1,
                "{name}"
            );
        } else {
            assert!(!text.contains("call_once"), "{name}");
        }
    }
    assert_eq!(seen, READS.len() + 1, "ListSnapshots is read twice");
}

/// The list after a failed rollback answers within 10 seconds, and the
/// highest snapshot number is the one the result file's check uses.
#[test]
fn the_list_after_a_failed_switch_is_bounded() {
    assert_eq!(
        crate::snapper::RELIST_TIMEOUT,
        std::time::Duration::from_secs(10)
    );
    assert_eq!(
        crate::snapper::MAX_NUMBER,
        pezate_rollback_core::result::MAX_SNAPSHOT_NUMBER
    );
}
