// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `snapshot.backend` (`snapper`, `none`), the replaced key
//! `snapshot.allow_without_snapshot`, and the protective components'
//! reading path ([`parse_dropping_replaced_for`]).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const OLD: &str = "snapshot.allow_without_snapshot";

fn backend(text: &str) -> SnapshotBackend {
    parse(text.as_bytes()).unwrap().snapshot.backend
}

fn refused(text: &str) -> Error {
    parse(text.as_bytes()).unwrap_err()
}

/// `snapper` by default, also with no file, an
/// empty file or an empty table; `none` only when written; anything else
/// is refused.
#[test]
fn backend_is_snapper_unless_none_is_written() {
    for text in [
        "",
        "[snapshot]\n",
        "[snapshot]\nconfig = \"root\"\n",
        "[rollback]\n",
    ] {
        assert_eq!(backend(text), SnapshotBackend::Snapper, "{text:?}");
    }
    assert_eq!(
        backend("[snapshot]\nbackend = \"snapper\"\n"),
        SnapshotBackend::Snapper
    );
    assert_eq!(
        backend("[snapshot]\nbackend = \"none\"\n"),
        SnapshotBackend::None
    );
    assert_eq!(
        backend("snapshot.backend = \"none\"\n"),
        SnapshotBackend::None
    );
    for v in [
        "\"lvm\"",
        "\"NONE\"",
        "\"None\"",
        "\"none \"",
        "\"\"",
        "\"out_of_host\"",
        "\"out-of-host\"",
        "\"aws\"",
        "false",
        "0",
        "[\"none\"]",
    ] {
        assert_eq!(
            refused(&format!("[snapshot]\nbackend = {v}\n")),
            Error::new("bad_toml"),
            "{v}"
        );
    }
    assert_eq!(SnapshotBackend::Snapper.as_str(), "snapper");
    assert_eq!(SnapshotBackend::None.as_str(), "none");
}

/// The old key is `replaced_key` whatever
/// its value, type or shape, before the refusal of unknown keys, and is
/// never read as `none`.
#[test]
fn allow_without_snapshot_is_a_replaced_key() {
    let want = Error::at(REPLACED_KEY, OLD);
    for v in [
        "true",
        "false",
        "\"true\"",
        "\"none\"",
        "0",
        "1979-05-27",
        "[]",
        "{ a = 1 }",
        "[{ a = 1 }]",
    ] {
        let kv = format!("allow_without_snapshot = {v}");
        assert_eq!(refused(&format!("[snapshot]\n{kv}\n")), want, "{v}");
        for backend in ["snapper", "none"] {
            let full = format!("[snapshot]\nbackend = \"{backend}\"\nretain_days = 7\n{kv}\n");
            assert_eq!(refused(&full), want, "{v} {backend}");
        }
        // Even next to another error: the replaced key comes first.
        let bad = format!("[snapshot]\nretain_days = 0\n{kv}\n[nope]\n");
        assert_eq!(refused(&bad), want, "{v}");
        assert_eq!(
            parse_for(format!("[snapshot]\n{kv}\n").as_bytes(), Format::Rpm).unwrap_err(),
            want
        );
    }
    // The dotted and inline spellings name the same key.
    assert_eq!(refused("snapshot.allow_without_snapshot = true\n"), want);
    assert_eq!(
        refused("snapshot = { allow_without_snapshot = true }\n"),
        want
    );
    // In another table the key is only unknown.
    assert_eq!(
        refused("[rollback]\nallow_without_snapshot = true\n"),
        Error::new("bad_toml")
    );
    // The byte checks still come first.
    assert_eq!(
        refused("\u{feff}[snapshot]\nallow_without_snapshot = true\n"),
        Error::new("bom")
    );
}

#[test]
fn replaced_key_hint_names_the_replacement() {
    let e = refused("[snapshot]\nallow_without_snapshot = true\n");
    let hint = e.hint().expect("hint");
    assert_eq!(
        hint,
        "snapshot.allow_without_snapshot was replaced by snapshot.backend = \"none\" \
         (not recommended: changes cannot be rolled back); delete the line, and set \
         backend only if you mean it"
    );
    assert!(hint.is_ascii());
    assert_eq!(
        e.to_string(),
        format!("replaced_key (snapshot.allow_without_snapshot): {hint}")
    );
    // Without a listed field there is no hint.
    assert_eq!(Error::new(REPLACED_KEY).hint(), None);
    assert_eq!(Error::at(REPLACED_KEY, "snapshot.backend").hint(), None);
    // Every listed key names itself in its hint, and no struct reads it.
    let (tables, keys) = raw::keys();
    for (field, hint) in REPLACED_KEYS {
        assert!(hint.contains(field), "{field}");
        let (table, key) = field.split_once('.').expect("table.key");
        if let Some(i) = tables.iter().position(|t| *t == table) {
            assert!(!keys[i].contains(&key), "{field} is still read");
        }
    }
}

/// Automatic approval with `none` is
/// `auto_approval_needs_restore_point`. `auto-kev`, itself refused, is
/// refused by its own code first.
#[test]
fn automatic_approval_needs_a_restore_point() {
    use validate::auto_approval_restore_point as check;
    let want = Error::at(AUTO_APPROVAL_NEEDS_RESTORE_POINT, "approval.mode");
    for mode in [Mode::AutoLowRisk, Mode::AutoKev] {
        assert_eq!(check(mode, SnapshotBackend::None), Err(want));
        assert_eq!(check(mode, SnapshotBackend::Snapper), Ok(()));
    }
    assert_eq!(check(Mode::Manual, SnapshotBackend::None), Ok(()));
    assert_eq!(check(Mode::Manual, SnapshotBackend::Snapper), Ok(()));
    assert!(want
        .hint()
        .is_some_and(|h| h.is_ascii() && h.contains("none")));
    // `auto-kev` is refused first by its own code; `auto-low-risk` with
    // `none` by the restore point's.
    for (m, code) in [
        ("auto-low-risk", AUTO_APPROVAL_NEEDS_RESTORE_POINT),
        ("auto-kev", "auto_approval_not_available"),
    ] {
        let text = format!("[approval]\nmode = \"{m}\"\n[snapshot]\nbackend = \"none\"\n");
        assert_eq!(refused(&text), Error::at(code, "approval.mode"), "{m}");
    }
    let text = "[approval]\nmode = \"auto-low-risk\"\n[snapshot]\nbackend = \"snapper\"\n";
    assert_eq!(
        parse(text.as_bytes()).unwrap().approval.mode,
        Mode::AutoLowRisk
    );
    let text = "[approval]\nmode = \"manual\"\n[snapshot]\nbackend = \"none\"\n";
    assert_eq!(backend(text), SnapshotBackend::None);
}

/// Automatic approval with `[rollback] mode = "manual"` is
/// `auto_approval_needs_auto_rollback`, on both reading paths; `manual`
/// approval with a manual rollback is read.
#[test]
fn automatic_approval_needs_automatic_rollback() {
    use validate::auto_approval_rollback as check;
    let want = Error::at(AUTO_APPROVAL_NEEDS_AUTO_ROLLBACK, "approval.mode");
    for mode in [Mode::AutoLowRisk, Mode::AutoKev] {
        assert_eq!(check(mode, RollbackMode::Manual), Err(want));
        assert_eq!(check(mode, RollbackMode::Auto), Ok(()));
    }
    assert_eq!(check(Mode::Manual, RollbackMode::Manual), Ok(()));
    assert!(want
        .hint()
        .is_some_and(|h| h.is_ascii() && h.contains("rollback.mode")));
    let text = "[approval]\nmode = \"auto-low-risk\"\n[rollback]\nmode = \"manual\"\n";
    assert_eq!(refused(text), want);
    assert_eq!(parse_dropping_replaced(text.as_bytes()).unwrap_err(), want);
    // `none` and a manual rollback: the restore point's code first.
    let text = "[approval]\nmode = \"auto-low-risk\"\n[snapshot]\nbackend = \"none\"\n\
                [rollback]\nmode = \"manual\"\n";
    assert_eq!(
        refused(text),
        Error::at(AUTO_APPROVAL_NEEDS_RESTORE_POINT, "approval.mode")
    );
    let text = "[approval]\nmode = \"auto-low-risk\"\n[rollback]\nmode = \"auto\"\n";
    assert_eq!(
        parse(text.as_bytes()).unwrap().approval.mode,
        Mode::AutoLowRisk
    );
    let text = "[approval]\nmode = \"manual\"\n[rollback]\nmode = \"manual\"\n";
    assert_eq!(
        parse(text.as_bytes()).unwrap().rollback.mode,
        RollbackMode::Manual
    );
}

/// The protective path drops the old key with any value, reports it, and
/// reads the rest as a file without the line; the old key never makes
/// `none`.
#[test]
fn dropping_path_skips_and_reports_the_key() {
    let base = "[approval]\nmode = \"manual\"\n[snapshot]\nconfig = \"sys\"\nretain_days = 9\n";
    let want = parse(base.as_bytes()).unwrap();
    for v in ["true", "false", "\"yes\"", "[]", "{ a = 1 }", "1979-05-27"] {
        let text = format!("{base}allow_without_snapshot = {v}\n");
        assert_eq!(refused(&text).code, REPLACED_KEY, "{v}");
        let (c, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
        assert_eq!(c, want, "{v}");
        assert_eq!(c.snapshot.backend, SnapshotBackend::Snapper, "{v}");
        assert_eq!(found, [OLD], "{v}");
        let (c, _) = parse_dropping_replaced_for(text.as_bytes(), Format::Rpm).unwrap();
        assert_eq!(c, parse_for(base.as_bytes(), Format::Rpm).unwrap());
    }
    // With `none` written, `none` stays.
    let text = "[snapshot]\nbackend = \"none\"\nallow_without_snapshot = false\n";
    let (c, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
    assert_eq!(
        (c.snapshot.backend, found),
        (SnapshotBackend::None, vec![OLD])
    );
    // The dotted spelling, and a table left empty.
    for text in [
        "snapshot.allow_without_snapshot = true\n",
        "[snapshot]\nallow_without_snapshot = true\n",
        "snapshot = { allow_without_snapshot = true }\n",
    ] {
        let (c, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
        assert_eq!(c, parse(b"").unwrap(), "{text}");
        assert_eq!(found, [OLD], "{text}");
    }
    // Without the key: the same as `parse`, nothing reported.
    for text in [base, "", "[snapshot]\nbackend = \"none\"\n"] {
        let (c, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
        assert_eq!(c, parse(text.as_bytes()).unwrap());
        assert!(found.is_empty());
    }
}

/// Every other problem is still an error on the protective path, the
/// same as without the old key.
#[test]
fn dropping_path_keeps_every_other_error() {
    let old = "allow_without_snapshot = false\n";
    for (extra, want) in [
        (
            "retain_days = 0\n",
            Error::at("bad_retain_days", "snapshot.retain_days"),
        ),
        (
            "config = \".x\"\n",
            Error::at("bad_snapshot_config", "snapshot.config"),
        ),
        ("allow_without_snapshots = false\n", Error::new("bad_toml")),
        ("backend = { a = 1 }\n", Error::new("bad_toml")),
        ("backend = \"lvm\"\n", Error::new("bad_toml")),
        ("backend = \"out_of_host\"\n", Error::new("bad_toml")),
        ("[nope]\n", Error::new("bad_toml")),
    ] {
        let plain = format!("[snapshot]\n{extra}");
        assert_eq!(refused(&plain), want, "{plain}");
        let text = format!("[snapshot]\n{old}{extra}");
        assert_eq!(
            parse_dropping_replaced(text.as_bytes()).unwrap_err(),
            want,
            "{text}"
        );
    }
    // A secret is still refused.
    let text = format!("[snapshot]\n{old}[notify]\nslack_webhook = \"x\"\n");
    assert_eq!(
        parse_dropping_replaced(text.as_bytes()).unwrap_err(),
        Error::at(SECRET_IN_CONFIG, "notify.slack_webhook")
    );
    // Automatic approval is still refused.
    let text = format!("[approval]\nmode = \"auto-kev\"\n[snapshot]\n{old}");
    assert_eq!(
        parse_dropping_replaced(text.as_bytes()).unwrap_err(),
        Error::at("auto_approval_not_available", "approval.mode")
    );
    // The byte checks are those of `parse`.
    let with = format!("[snapshot]\n{old}");
    let pad = "#".repeat(MAX_BYTES - with.len());
    let fits = format!("{with}{pad}");
    assert!(parse_dropping_replaced(fits.as_bytes()).is_ok());
    for bad in [
        format!("{fits}#").into_bytes(),
        format!("\u{feff}{with}").into_bytes(),
        format!("{with}# \0\n").into_bytes(),
        [with.as_bytes(), b"# \xff\n"].concat(),
        b"[snapshot\n".to_vec(),
        b"x = 1\n".to_vec(),
    ] {
        assert_eq!(
            parse_dropping_replaced(&bad).unwrap_err(),
            parse(&bad).unwrap_err()
        );
    }
}

/// Next to the old key, every accepted key with every kind
/// of value reads exactly as `parse` reads it without the old key: the
/// same configuration or the same error. The protective path writes the
/// table back to text and reads it by `parse`'s own path, so no typed
/// check is skipped (a datetime is never let into a string field).
#[test]
fn dropping_path_reads_every_key_and_type_as_parse_does() {
    const VALUES: &[&str] = &[
        "1979-05-27T07:32:00Z",
        "1979-05-27T07:32:00",
        "1979-05-27",
        "07:32:00",
        "1",
        "-1",
        "0",
        "7",
        "1.5",
        "7.0",
        "nan",
        "inf",
        "true",
        "false",
        "[]",
        "[1]",
        "[\"x\"]",
        "[1979-05-27]",
        "[[1]]",
        "{ a = 1 }",
        "[{ a = 1 }]",
        "\"x\"",
        "\"\"",
        "\"none\"",
        "\"snapper\"",
        "\"manual\"",
        "\"/etc/pezate/x/\"",
        "\"a\\u0000b\"",
        "'''multi\nline'''",
    ];
    let old = "allow_without_snapshot = true\n";
    let (tables, keys) = raw::keys();
    let mut checked = 0;
    for (table, keys) in tables.iter().zip(&keys) {
        for key in keys {
            for v in VALUES {
                let plain = format!("[{table}]\n{key} = {v}\n");
                let with = if *table == "snapshot" {
                    format!("[snapshot]\n{old}{key} = {v}\n")
                } else {
                    format!("{plain}[snapshot]\n{old}")
                };
                // The one exception: a bad `host.protection_level`, of
                // any type or shape, is dropped there too (and reported
                // after the old key), never read.
                let bad_level = *table == "host"
                    && !parse(plain.as_bytes()).is_ok_and(|c| c.host.protection_level.declared());
                let (want_found, want) = if bad_level {
                    (vec![OLD, "host.protection_level"], parse(b""))
                } else {
                    (vec![OLD], parse(plain.as_bytes()))
                };
                let got = parse_dropping_replaced(with.as_bytes()).map(|(c, found)| {
                    assert_eq!(found, want_found, "{with}");
                    c
                });
                assert_eq!(got, want, "{with}");
                checked += 1;
            }
        }
    }
    assert!(checked > 1000, "{checked}");
    // A whole valid file with every table, and the old key in the middle.
    let full = "[approval]\nmode = \"manual\"\nsecond_signer = \"other\"\n\
                [allow]\npackages = [\"openssl\"]\nunits = [\"nginx.service\"]\n\
                [snapshot]\nbackend = \"none\"\nallow_without_snapshot = 3\nretain_days = 30\n\
                [healthcheck]\nsecond_check_after = \"5m\"\n\
                [notify]\nallowed_hosts = [\"hooks.example.invalid\"]\nmax_per_hour = 9\n";
    let without = full.replace("allow_without_snapshot = 3\n", "");
    let (c, _) = parse_dropping_replaced(full.as_bytes()).unwrap();
    assert_eq!(c, parse(without.as_bytes()).unwrap());
}

/// `diff-backup` only when written, spelled so; with an automatic
/// approval mode it is read (not refused) and marks the configuration
/// [`AUTO_RESTORE_PARTIAL`].
#[test]
fn diff_backup_is_read_and_never_approves_by_itself() {
    let c = parse(b"[snapshot]\nbackend = \"diff-backup\"\n").unwrap();
    assert_eq!(c.snapshot.backend, SnapshotBackend::DiffBackup);
    assert_eq!(c.snapshot.backend.as_str(), "diff-backup");
    assert!(!c.snapshot.auto_restore_partial(c.approval.mode));
    for v in ["\"diff_backup\"", "\"DiffBackup\"", "\"diff-backup \""] {
        assert!(
            parse(format!("[snapshot]\nbackend = {v}\n").as_bytes()).is_err(),
            "{v}"
        );
    }
    let auto =
        parse(b"[approval]\nmode = \"auto-low-risk\"\n[snapshot]\nbackend = \"diff-backup\"\n")
            .unwrap();
    assert!(auto.snapshot.auto_restore_partial(auto.approval.mode));
    assert_eq!(AUTO_RESTORE_PARTIAL, "auto_restore_partial");
    let snapper = parse(b"[approval]\nmode = \"auto-low-risk\"\n").unwrap();
    assert!(!snapper.snapshot.auto_restore_partial(snapper.approval.mode));
    // The default stays the snapshot method: only an explicit setting
    // chooses the diff backup.
    assert_eq!(
        parse(b"").unwrap().snapshot.backend,
        SnapshotBackend::Snapper
    );
    assert_eq!(
        parse(b"[snapshot]\n").unwrap().snapshot.backend,
        SnapshotBackend::Snapper
    );
}
