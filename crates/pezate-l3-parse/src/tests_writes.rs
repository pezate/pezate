// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of where every write lands: the targets of redirections and the
//! operands of the tools that write them are judged by the same two lists
//! as data sections, copies, moves and links.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::tests_parse::reason;
use super::*;

/// One way to write a path: a name and the script that writes `{}`.
const FORMS: &[(&str, &str)] = &[
    (">", "cat -- /srv/app/a > {}\n"),
    (">>", "cat -- /srv/app/a >> {}\n"),
    ("2>", "cat -- /srv/app/a 2> {}\n"),
    ("2>>", "cat -- /srv/app/a 2>> {}\n"),
    ("tee", "cat -- /srv/app/a | tee -- {}\n"),
    ("tee -a", "cat -- /srv/app/a | tee -a -- {}\n"),
    ("tee <", "tee -- {} < /srv/app/a\n"),
    ("chmod", "chmod 0644 -- {}\n"),
    ("chown", "chown 'root:root' -- {}\n"),
    ("chgrp", "chgrp root -- {}\n"),
    ("touch", "touch -- {}\n"),
    ("mkdir", "mkdir -p -- {}\n"),
    ("rm", "rm -f -- {}\n"),
    ("rmdir", "rmdir -- {}\n"),
    ("call >", "f() {\n  true\n}\nf > {}\n"),
    ("call 2>>", "f() {\n  true\n}\nf 2>> {}\n"),
    ("exit >", "exit 0 > {}\n"),
    ("return >", "f() {\n  return 0 > {}\n}\nf\n"),
];

/// The recursive forms.
const TREE_FORMS: &[(&str, &str)] = &[
    ("rm -r", "rm -rf -- {}\n"),
    ("chmod -R", "chmod -R 'u=rwX,go=rX' -- {}\n"),
    ("chown -R", "chown -R 'root:root' -- {}\n"),
    ("chgrp -R", "chgrp -R root -- {}\n"),
];

fn script(form: &str, path: &str) -> String {
    form.replace("{}", path)
}

fn fx(src: &str) -> Effects {
    let tree = parse(src.as_bytes()).unwrap_or_else(|e| panic!("{src:?}: {e}"));
    let e = effects(&tree).unwrap_or_else(|e| panic!("{src:?}: {e}"));
    // The canonical form gives the same effects.
    let c = write_canon(&tree);
    let again = parse_canon(c.text.as_bytes(), &c.data).unwrap();
    assert_eq!(effects(&again).unwrap(), e, "{src:?}");
    e
}

fn writes(e: &Effects, path: &str) -> bool {
    e.writes
        .iter()
        .any(|w| w.path == ValRef::Lit(path.to_string()))
}

#[test]
fn the_codes_are_stable() {
    assert_eq!(
        Reason::WriteToProtectedPath.code(),
        "write_to_protected_path"
    );
    assert_eq!(
        Reason::WriteAboveProtectedPath.code(),
        "write_above_protected_path"
    );
    assert_eq!(Reason::WriteToProtectedPath.kind(), Kind::Refused);
    assert_eq!(Reason::WriteAboveProtectedPath.kind(), Kind::Refused);
    assert_eq!(
        Reason::from_code("write_to_protected_path"),
        Some(Reason::WriteToProtectedPath)
    );
    assert_eq!(Flag::WriteToCodePath.code(), "write_to_code_path");
    // Added after the codes that existed: their order is kept.
    let at = |r: Reason| Reason::ALL.iter().position(|x| *x == r).unwrap();
    assert_eq!(
        at(Reason::SystemctlVerbRefused) + 1,
        at(Reason::WriteToProtectedPath)
    );
    assert_eq!(
        at(Reason::WriteToProtectedPath) + 1,
        at(Reason::WriteAboveProtectedPath)
    );
}

#[test]
fn every_write_form_is_refused_on_a_protected_path() {
    for (name, form) in FORMS.iter().chain(TREE_FORMS) {
        for path in [
            "/etc/sudoers",
            "/etc/sudoers.d/app",
            "/etc/ld.so.preload",
            "/etc/pam.d/sshd",
            "/root/.ssh/authorized_keys",
            "/home/u/.ssh",
            "/etc/polkit-1/rules.d/10-app.rules",
            "/usr/share/polkit-1/actions/app.policy",
            "/etc/pezate/pezate.toml",
            "/var/lib/pezate/state",
            "/var/lib/pezate-plan",
            "/run/pezate/exec.sock",
            // Resolved by text.
            "/etc/app/../sudoers",
            "/etc//pam.d/./app",
        ] {
            let src = script(form, path);
            assert_eq!(
                reason(&src),
                Reason::WriteToProtectedPath,
                "{name}: {src:?}"
            );
        }
    }
}

#[test]
fn every_write_form_is_flagged_on_a_code_path() {
    for (name, form) in FORMS.iter().chain(TREE_FORMS) {
        for path in [
            "/etc/cron.d/app",
            "/etc/systemd/system/app.service",
            "/usr/lib/systemd/system/app.service",
            "/etc/profile.d/app.sh",
            "/etc/apt/sources.list.d/app.list",
            "/usr/local/bin/app",
            "/etc/udev/rules.d/99-app.rules",
        ] {
            let src = script(form, path);
            let e = fx(&src);
            assert!(
                e.flags.contains(&Flag::WriteToCodePath),
                "{name}: {src:?}: {:?}",
                e.flags
            );
            // No data section: the flag of the data rule is not set.
            assert!(!e.flags.contains(&Flag::DataToCodePath), "{name}: {src:?}");
            assert!(writes(&e, path), "{name}: {src:?}");
            assert!(e.to_text().contains("flag write_to_code_path\n"), "{name}");
        }
    }
}

#[test]
fn every_write_form_is_plain_on_a_harmless_path() {
    for (name, form) in FORMS.iter().chain(TREE_FORMS) {
        for path in [
            "/srv/app/out",
            "/etc/app/app.conf",
            "/var/log/app/run.log",
            "/tmp/pezate-like-name",
            "/etc/sudoers.bak",
            "/etc/pam.conf.d",
            "/home/u/ssh",
            "/var/lib/app",
            "/etc/app/./x//y",
            "/usr/local/share/app",
        ] {
            let src = script(form, path);
            let e = fx(&src);
            assert!(
                !e.flags.contains(&Flag::WriteToCodePath),
                "{name}: {src:?}: {:?}",
                e.flags
            );
            assert!(!e.flags.contains(&Flag::DataToCodePath), "{name}: {src:?}");
        }
    }
}

#[test]
fn a_recursive_write_above_a_protected_path_is_refused() {
    for (name, form) in TREE_FORMS {
        for path in ["/", "/etc", "/usr/share", "/var/lib", "/run", "/usr"] {
            let src = script(form, path);
            assert_eq!(
                reason(&src),
                Reason::WriteAboveProtectedPath,
                "{name}: {src:?}"
            );
        }
        // Above a code path only: accepted, with the strong flag.
        for path in ["/usr/local", "/usr/lib", "/lib", "/var/spool"] {
            let src = script(form, path);
            let e = fx(&src);
            assert!(e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
        }
        for path in ["/srv/app", "/var/backups/app", "/opt/app"] {
            let src = script(form, path);
            let e = fx(&src);
            assert!(!e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
        }
    }
    // Without the recursive option, the directory above is not the
    // path, except for a change of mode or owner.
    for (name, form) in FORMS {
        if changes_mode_or_owner(name) {
            continue;
        }
        for path in ["/etc", "/usr/lib", "/var/lib"] {
            let src = script(form, path);
            let e = fx(&src);
            assert!(!e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
        }
    }
}

#[test]
fn variables_resolved_to_literals_are_judged() {
    for src in [
        "d=/etc/sudoers.d\ntouch -- \"$d/app\"\n",
        "d=/etc/sudoers.d\ncat -- /srv/a > \"$d/app\"\n",
        "for f in /srv/app/a /etc/pam.d/app; do\n  rm -f -- \"$f\"\ndone\n",
        "for f in /srv/app/a /etc/pam.d/app; do\n  cat -- /srv/x >> \"$f\"\ndone\n",
        // The assignment comes after the write: every value counts.
        "f() {\n  chmod 0600 -- \"$p\"\n}\np=/srv/a\nf\np=/etc/pezate/x\nf\n",
    ] {
        assert_eq!(reason(src), Reason::WriteToProtectedPath, "{src:?}");
    }
    let e = fx("d=/etc/cron.d\nchmod 0755 -- \"$d/app\"\n");
    assert!(e.flags.contains(&Flag::WriteToCodePath));
    let e = fx("for f in /srv/a /usr/local/bin/app; do\n  cat -- /srv/x > \"$f\"\ndone\n");
    assert!(e.flags.contains(&Flag::WriteToCodePath));
}

#[test]
fn the_rejection_points_at_the_command() {
    let src = "set -euo pipefail\ntouch -- /srv/a\ncat -- /srv/a > /etc/sudoers.d/app\n";
    let e = parse(src.as_bytes()).unwrap_err();
    assert_eq!(e.reason, Reason::WriteToProtectedPath);
    assert_eq!((e.pos.line, e.pos.column), (3, 1));
    let src = "f() {\n  true\n}\ntrue\nf 2> /etc/pam.d/x\n";
    let e = parse(src.as_bytes()).unwrap_err();
    assert_eq!(e.reason, Reason::WriteToProtectedPath);
    assert_eq!((e.pos.line, e.pos.column), (5, 1));
}

#[test]
fn paths_known_only_at_run_time_keep_their_flags() {
    let e = fx("f() {\n  touch -- \"$1\"\n  cat -- /srv/a > \"$1\"\n}\nf /x\n");
    assert!(e.flags.contains(&Flag::DynamicPath));
    assert!(!e.flags.contains(&Flag::WriteToCodePath));
    // A relative path inside a `.ssh` directory is a protected one
    // before it is a relative one.
    assert_eq!(
        reason("touch -- .ssh/authorized_keys\n"),
        Reason::WriteToProtectedPath
    );
}

#[test]
fn the_null_device_and_reads_are_not_writes() {
    let e = fx("cat -- /etc/sudoers > /dev/null 2> /dev/null\n");
    assert!(e.writes.is_empty());
    let e = fx("cat < /etc/cron.d/app > /srv/app/copy\n");
    assert!(!e.flags.contains(&Flag::WriteToCodePath));
}

#[test]
fn a_data_section_keeps_the_codes_of_the_data_rule() {
    // Refused and flagged with the codes of the data rule, as before.
    for src in [
        "cat > /etc/sudoers.d/app <<'EOF'\nx\nEOF\n",
        "cat >> /etc/pam.d/app <<'EOF'\nx\nEOF\n",
        "tee -- /etc/sudoers.d/app > /dev/null <<'EOF'\nx\nEOF\n",
        "tee -a -- /etc/ld.so.preload > /dev/null <<'EOF'\nx\nEOF\n",
    ] {
        assert_eq!(reason(src), Reason::DataToCodePath, "{src:?}");
    }
    for src in [
        "cat > /etc/cron.d/app <<'EOF'\nx\nEOF\n",
        "tee -- /etc/cron.d/app > /dev/null <<'EOF'\nx\nEOF\n",
    ] {
        let e = fx(src);
        assert!(e.flags.contains(&Flag::DataToCodePath), "{src:?}");
        assert!(!e.flags.contains(&Flag::WriteToCodePath), "{src:?}");
    }
    // The error output of such a command is no data section: it is
    // judged as any other write.
    assert_eq!(
        reason("cat > /etc/app.conf 2> /etc/sudoers.d/app <<'EOF'\nx\nEOF\n"),
        Reason::WriteToProtectedPath
    );
    let e = fx("cat > /etc/app.conf 2>> /etc/cron.d/app <<'EOF'\nx\nEOF\n");
    assert!(e.flags.contains(&Flag::WriteToCodePath));
    assert!(!e.flags.contains(&Flag::DataToCodePath));
}

#[test]
fn copies_moves_and_links_keep_the_codes_of_the_landing_rule() {
    for src in [
        "cp -- /srv/app/sudoers /etc/sudoers.d/app\n",
        "mv -- /srv/app/x /etc/pam.d/app\n",
        "ln -s -- /srv/app/rule /etc/polkit-1/rules.d/10-app.rules\n",
    ] {
        assert_eq!(reason(src), Reason::DataToCodePath, "{src:?}");
    }
    for src in [
        "cp -- /srv/a /etc/cron.d/app\n",
        "mv -- /srv/a /etc/cron.d/app\n",
        "ln -s -- /srv/a /usr/local/bin/app\n",
    ] {
        let e = fx(src);
        assert!(e.flags.contains(&Flag::DataToCodePath), "{src:?}");
        assert!(!e.flags.contains(&Flag::WriteToCodePath), "{src:?}");
    }
    // The redirection of such a command is judged as any other write.
    assert_eq!(
        reason("cp -v -- /srv/a /srv/b > /etc/sudoers.d/app\n"),
        Reason::WriteToProtectedPath
    );
}

#[test]
fn effects_judge_hand_built_trees_too() {
    // Swap a literal of a parsed tree for a protected path: the
    // extraction refuses it, as the parser would.
    fn swap(src: &str, to: &str) -> Script {
        let mut t = parse(src.as_bytes()).unwrap();
        let last = t.body.len() - 1;
        let Statement::List(a) = &mut t.body[last] else {
            panic!()
        };
        let (args, redirects) = match &mut a.first.commands[0] {
            Command::Simple(s) => (&mut s.args, &mut s.redirects),
            Command::Call(c) => (&mut c.args, &mut c.redirects),
            _ => panic!("{src:?}"),
        };
        let value = match (redirects.first_mut(), args.last_mut()) {
            (Some(Redirect::File { target, .. }), _) => target,
            (_, Some(Arg::Value(v))) => v,
            _ => panic!("{src:?}"),
        };
        value.parts = vec![Part::Lit(to.to_string())];
        t
    }
    for src in [
        "cat -- /srv/a > /srv/b\n",
        "cat -- /srv/a 2>> /srv/b\n",
        "touch -- /srv/b\n",
        "chmod 0600 -- /srv/b\n",
        "rm -f -- /srv/b\n",
        "f() {\n  true\n}\nf >> /srv/b\n",
        "exit 0 > /srv/b\n",
    ] {
        assert_eq!(
            effects(&swap(src, "/etc/sudoers.d/x")),
            Err(Reason::WriteToProtectedPath),
            "{src:?}"
        );
        let e = effects(&swap(src, "/etc/cron.d/x")).unwrap();
        assert!(e.flags.contains(&Flag::WriteToCodePath), "{src:?}");
        let e = effects(&swap(src, "/srv/c")).unwrap();
        assert!(!e.flags.contains(&Flag::WriteToCodePath), "{src:?}");
    }
    assert_eq!(
        effects(&swap("rm -rf -- /srv/b\n", "/etc")),
        Err(Reason::WriteAboveProtectedPath)
    );
}

/// Ways to move `{}` away.
const MOVE_FORMS: &[(&str, &str)] = &[
    ("mv", "mv -- {} /srv/backup\n"),
    ("mv -T", "mv -T -- {} /srv/backup/moved\n"),
    ("mv -f", "mv -f -- {} /srv/backup/\n"),
];

#[test]
fn the_source_of_a_move_is_judged_as_a_recursive_write() {
    for (name, form) in MOVE_FORMS {
        // A protected path, or a path inside one, may not be moved away.
        for path in [
            "/etc/sudoers",
            "/etc/sudoers.d",
            "/etc/sudoers.d/app",
            "/etc/pam.d",
            "/etc/pam.d/sshd",
            "/etc/ld.so.preload",
            "/root/.ssh/authorized_keys",
            "/etc/polkit-1",
            "/usr/share/polkit-1/actions",
            "/etc/pezate",
            "/var/lib/pezate",
            "/run/pezate-exec",
        ] {
            let src = script(form, path);
            assert_eq!(
                reason(&src),
                Reason::WriteToProtectedPath,
                "{name}: {src:?}"
            );
        }
        // Nor a directory above one: another tree could be put under
        // its name.
        for path in ["/etc", "/usr/share", "/var/lib", "/run", "/usr", "/var"] {
            let src = script(form, path);
            assert_eq!(
                reason(&src),
                Reason::WriteAboveProtectedPath,
                "{name}: {src:?}"
            );
        }
        // A code path, or a directory above one: the strong flag.
        for path in [
            "/etc/cron.d/app",
            "/etc/systemd/system",
            "/usr/local/bin/app",
            "/usr/local",
            "/usr/lib",
        ] {
            let src = script(form, path);
            let e = fx(&src);
            assert!(e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
        }
        for path in ["/srv/app/old", "/etc/app/app.conf", "/var/log/app", "/opt"] {
            let src = script(form, path);
            let e = fx(&src);
            assert!(!e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
            assert!(writes(&e, path), "{name}: {src:?}");
        }
    }
    assert_eq!(
        reason("mv -T -- / /srv/backup/root\n"),
        Reason::WriteAboveProtectedPath
    );
}

#[test]
fn a_directory_above_a_protected_path_cannot_be_swapped() {
    // Move the directory away, then put a prepared tree under its name:
    // the first step is refused, whatever follows.
    for src in [
        "mv -- /etc /srv/backup/etc.old\nmv -- /srv/app/etc /etc\n",
        "mv -T -- /usr/share /srv/backup/share.old\nmv -T -- /srv/app/share /usr/share\n",
        "d=/var/lib\nmv -- \"$d\" /srv/backup\ncp -a -- /srv/app/lib \"$d\"\n",
        "for d in /srv/app/old /run; do\n  mv -- \"$d\" /srv/backup\ndone\n",
    ] {
        let e = parse(src.as_bytes()).unwrap_err();
        assert_eq!(e.reason, Reason::WriteAboveProtectedPath, "{src:?}");
        assert_eq!(e.pos.column, if src.starts_with("for") { 3 } else { 1 });
    }
    // The same inside the protected directory.
    assert_eq!(
        reason("mv -- /etc/pam.d /srv/backup/pam.old\nmv -- /srv/app/pam.d /etc/pam.d\n"),
        Reason::WriteToProtectedPath
    );
}

#[test]
fn a_move_lists_its_source_as_the_path_itself() {
    for src in [
        "mv -- /srv/app/old /srv/backup\n",
        "mv -T -- /srv/app/old /srv/backup/old\n",
        "d=/srv/app/old\nmv -f -- \"$d\" /srv/backup/\n",
    ] {
        let e = fx(src);
        assert!(
            e.writes.contains(&PathWrite {
                path: ValRef::Lit("/srv/app/old".to_string()),
                by: "mv".to_string(),
                scope: Scope::Exact,
            }),
            "{src:?}"
        );
        assert!(e.writes.iter().all(|w| w.scope != Scope::Tree), "{src:?}");
        assert!(!e.flags.contains(&Flag::RecursiveWrite), "{src:?}");
        assert!(
            e.to_text().contains("write exact mv \"/srv/app/old\"\n"),
            "{src:?}"
        );
    }
    // A source known only at run time, too.
    let e = fx("f() {\n  mv -T -- \"$1\" /srv/backup/old\n}\nf /srv/app/old\n");
    assert!(e.writes.contains(&PathWrite {
        path: ValRef::Dynamic,
        by: "mv".to_string(),
        scope: Scope::Exact,
    }));
    assert!(!e.flags.contains(&Flag::RecursiveWrite));
    // It is still judged as a tree.
    assert_eq!(
        reason("mv -T -- /etc /srv/backup/etc\n"),
        Reason::WriteAboveProtectedPath
    );
    // A recursive write beside it keeps its own scope and flag.
    let e = fx("mv -- /srv/app/old /srv/backup\nrm -rf -- /srv/app/tmp\n");
    assert!(e.flags.contains(&Flag::RecursiveWrite));
    assert!(e.to_text().contains("write tree rm \"/srv/app/tmp\"\n"));
}

#[test]
fn effects_judge_the_source_of_a_move_in_hand_built_trees() {
    let mut t = parse(b"mv -T -- /srv/a /srv/b\n").unwrap();
    v_set(&mut t, "/etc");
    assert_eq!(effects(&t), Err(Reason::WriteAboveProtectedPath));
    v_set(&mut t, "/etc/sudoers.d");
    assert_eq!(effects(&t), Err(Reason::WriteToProtectedPath));
    v_set(&mut t, "/usr/local");
    let e = effects(&t).unwrap();
    assert!(e.flags.contains(&Flag::WriteToCodePath));
}

/// Sets the source of the hand-built `mv -T -- SRC DEST`.
fn v_set(t: &mut Script, to: &str) {
    let Statement::List(a) = &mut t.body[0] else {
        panic!()
    };
    let Command::Simple(s) = &mut a.first.commands[0] else {
        panic!()
    };
    let n = s.args.len();
    let Arg::Value(v) = &mut s.args[n - 2] else {
        panic!()
    };
    v.parts = vec![Part::Lit(to.to_string())];
}

#[test]
fn the_dot_dot_code_is_stable() {
    assert_eq!(Reason::WritePathDotDot.code(), "write_path_dot_dot");
    assert_eq!(Reason::WritePathDotDot.kind(), Kind::Refused);
    assert_eq!(
        Reason::from_code("write_path_dot_dot"),
        Some(Reason::WritePathDotDot)
    );
    let at = |r: Reason| Reason::ALL.iter().position(|x| *x == r).unwrap();
    assert_eq!(
        at(Reason::WriteAboveProtectedPath) + 1,
        at(Reason::WritePathDotDot)
    );
}

#[test]
fn a_written_path_with_dot_dot_is_refused() {
    for (name, form) in FORMS.iter().chain(TREE_FORMS).chain(MOVE_FORMS) {
        for path in [
            "/srv/app/../out",
            "/srv/app/..",
            "/srv/app/../",
            "/etc/crontab.d/../app/x",
            // By text this is /var/etc/app; with /var/run a link to
            // /run it is /etc/app.
            "/var/run/../etc/app",
            "../out",
            "work/../out",
            "..",
        ] {
            let src = script(form, path);
            let got = reason(&src);
            // A source of `mv` that ends in `..` has no final name: the
            // landing rule turns it away first.
            let no_name = name.starts_with("mv") && path.trim_end_matches('/').ends_with("..");
            if no_name && !name.contains("-T") {
                assert_eq!(got, Reason::DataPathUnchecked, "{name}: {src:?}");
            } else {
                assert_eq!(got, Reason::WritePathDotDot, "{name}: {src:?}");
            }
        }
        // A name that only looks like it, and `.` and `//`, are not `..`.
        for path in ["/srv/app/..out", "/srv/app/out..", "/srv/app/.../out"] {
            let src = script(form, path);
            assert!(parse(src.as_bytes()).is_ok(), "{name}: {src:?}");
        }
        for path in ["/srv/app/./out", "/srv//app/out"] {
            let src = script(form, path);
            let e = fx(&src);
            assert!(e.flags.contains(&Flag::PathNotNormal), "{name}: {src:?}");
        }
    }
    // Through a variable, a loop word and a part of a value.
    for src in [
        "d=/srv/app/..\ntouch -- \"$d/out\"\n",
        "for f in /srv/app/a /srv/app/../b; do\n  rm -f -- \"$f\"\ndone\n",
        "up=..\ncat -- /srv/app/a > \"/srv/app/$up/out\"\n",
    ] {
        assert_eq!(reason(src), Reason::WritePathDotDot, "{src:?}");
    }
}

#[test]
fn data_copies_and_links_with_dot_dot_get_the_dot_dot_code() {
    for src in [
        "cat > /srv/app/../out <<'EOF'\nx\nEOF\n",
        "tee -- /srv/app/../out > /dev/null <<'EOF'\nx\nEOF\n",
        "cp -- /srv/app/a /srv/app/../out\n",
        "cp -rT -- /srv/app/a /srv/app/../out\n",
        "mv -- /srv/app/a /srv/backup/../out\n",
        "mv -T -- /srv/app/a /var/run/../srv/out\n",
        "ln -s -- /srv/app/a /srv/app/../link\n",
        "ln -sfT -- /srv/app/a /srv/app/x/../current\n",
        // A relative destination with `..`.
        "cp -- /srv/app/a ../out\n",
        "mv -T -- /srv/app/a backup/../out\n",
        // Through a variable, and one such string among several.
        "d=/srv/app/..\ncp -- /srv/app/a \"$d/out\"\n",
        "for d in /srv/out /srv/app/../out; do\n  cp -T -- /srv/app/a \"$d\"\ndone\n",
        // What a link points to.
        "ln -s -- /srv/app/../a /srv/app/link\n",
        "ln -sT -- /var/run/../etc/app /srv/app/link\n",
        "t=/srv/app/../shared/app.conf\nln -s -- \"$t\" /srv/app/app.conf\n",
    ] {
        let e = parse(src.as_bytes()).unwrap_err();
        assert_eq!(e.reason, Reason::WritePathDotDot, "{src:?}");
        assert_eq!(e.code(), "write_path_dot_dot", "{src:?}");
    }
    // A relative link target is refused as relative, `..` or not.
    for src in [
        "ln -sfT -- ../releases/2 /srv/app/current\n",
        "ln -s -- a/../b /srv/app/link\n",
        "t=../shared/app.conf\nln -s -- \"$t\" /srv/app/app.conf\n",
    ] {
        assert_eq!(reason(src), Reason::DataPathUnchecked, "{src:?}");
    }
    // A hand-built tree gets the same code.
    let mut t = parse(b"ln -sT -- /srv/a /srv/b\n").unwrap();
    v_set(&mut t, "/srv/x/../a");
    assert_eq!(effects(&t), Err(Reason::WritePathDotDot));
    // The lists are asked about the text first.
    for src in [
        "cp -- /srv/app/a /etc/app/../sudoers.d/app\n",
        "ln -s -- /srv/app/../../etc/pam.d/app /srv/app/link\n",
        "cat > /etc/app/../sudoers <<'EOF'\nx\nEOF\n",
    ] {
        assert_eq!(reason(src), Reason::DataToCodePath, "{src:?}");
    }
    // A source read through `..` is not a write.
    let src = "cp -- /srv/app/../shared/a /srv/app/a\n";
    assert!(parse(src.as_bytes()).is_ok(), "{src:?}");
}

#[test]
fn a_link_target_must_be_absolute() {
    for src in [
        "ln -s -- app.conf /srv/app/link\n",
        "ln -sfT -- releases/2 /srv/app/current\n",
        "ln -sT -- sudoers.d /srv/app/link\n",
        "ln -sfn -- releases/2 /srv/app/current\n",
        "ln --symbolic -- x /srv/app/link\n",
        "ln -s -- '' /srv/app/link\n",
        "t=sudoers.d\nln -sT -- \"$t\" /srv/app/link\n",
        // One relative string among the values is enough.
        "for t in /srv/app/a pam.d; do\n  ln -s -- \"$t\" /srv/app/link\ndone\n",
    ] {
        assert_eq!(reason(src), Reason::DataPathUnchecked, "{src:?}");
    }
    // The same text names another place once the link is moved or
    // copied: the link is refused where it is made, whatever follows.
    for src in [
        concat!(
            "ln -sT -- sudoers.d /srv/app/link\n",
            "mv -T -- /srv/app/link /etc/app-link\n",
            "touch -- /etc/app-link/app\n",
        ),
        concat!(
            "ln -sT -- pam.d /srv/app/link\n",
            "cp -a -T -- /srv/app/link /etc/app-link\n",
            "touch -- /etc/app-link/app\n",
        ),
        concat!(
            "mkdir -p -- /srv/app/etc\n",
            "ln -sT -- ssh/keys /srv/app/etc/link\n",
            "mv -- /srv/app/etc/link /srv/app/\n",
        ),
    ] {
        let e = parse(src.as_bytes()).unwrap_err();
        assert_eq!(e.reason, Reason::DataPathUnchecked, "{src:?}");
        assert_eq!(
            src.lines()
                .nth(e.pos.line - 1)
                .map(|l| l.starts_with("ln ")),
            Some(true),
            "{src:?}"
        );
    }
    // An absolute target names the same place wherever the link goes,
    // and is judged where the link is made.
    let e = fx(concat!(
        "ln -sT -- /srv/app/releases/2 /srv/app/current\n",
        "mv -T -- /srv/app/current /srv/app/live\n",
    ));
    assert_eq!(
        e.links,
        [Link {
            at: ValRef::Lit("/srv/app/current".to_string()),
            target: ValRef::Lit("/srv/app/releases/2".to_string()),
        }]
    );
    assert!(!e.flags.contains(&Flag::RelativePath));
    assert_eq!(
        reason("ln -sT -- /etc/sudoers.d /srv/app/link\nmv -T -- /srv/app/link /srv/app/l2\n"),
        Reason::DataToCodePath
    );
    // A tree built by hand is judged the same way.
    let mut t = parse(b"ln -sT -- /srv/a /srv/b\n").unwrap();
    v_set(&mut t, "sudoers.d");
    assert_eq!(effects(&t), Err(Reason::DataPathUnchecked));
}

#[test]
fn the_other_name_of_the_run_directory_is_protected() {
    for (name, form) in FORMS.iter().chain(TREE_FORMS).chain(MOVE_FORMS) {
        for path in [
            "/var/run/pezate",
            "/var/run/pezate/exec.sock",
            "/var/run/pezate-exec/x",
        ] {
            let src = script(form, path);
            assert_eq!(
                reason(&src),
                Reason::WriteToProtectedPath,
                "{name}: {src:?}"
            );
        }
        let src = script(form, "/var/run/systemd/system/app.service");
        let e = fx(&src);
        assert!(e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
        let src = script(form, "/var/run/app/app.pid");
        let e = fx(&src);
        assert!(!e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
    }
    for (name, form) in TREE_FORMS.iter().chain(MOVE_FORMS) {
        let src = script(form, "/var/run");
        assert_eq!(
            reason(&src),
            Reason::WriteAboveProtectedPath,
            "{name}: {src:?}"
        );
    }
    for src in [
        "cat > /var/run/pezate/x <<'EOF'\nx\nEOF\n",
        "cp -- /srv/app/a /var/run/pezate\n",
        "ln -s -- /var/run/pezate/exec.sock /srv/app/link\n",
    ] {
        assert_eq!(reason(src), Reason::DataToCodePath, "{src:?}");
    }
    let e = fx("cat -- /var/run/pezate/state\n");
    assert!(e.flags.contains(&Flag::SensitiveRead));
}

#[test]
fn nothing_is_written_under_proc() {
    for (name, form) in FORMS.iter().chain(TREE_FORMS).chain(MOVE_FORMS) {
        for path in [
            "/proc",
            "/proc/self/root/etc/app/app.conf",
            "/proc/1/cwd/out",
            "/proc/self/fd/2",
            "/proc/sys/kernel/core_pattern",
        ] {
            let src = script(form, path);
            assert_eq!(
                reason(&src),
                Reason::WriteToProtectedPath,
                "{name}: {src:?}"
            );
        }
        // Not /proc: a name that starts like it.
        let src = script(form, "/srv/proc/out");
        assert!(parse(src.as_bytes()).is_ok(), "{name}: {src:?}");
    }
    for src in [
        "cat > /proc/sys/kernel/core_pattern <<'EOF'\nx\nEOF\n",
        "tee -- /proc/self/root/srv/app/out > /dev/null <<'EOF'\nx\nEOF\n",
        "cp -- /srv/app/a /proc/self/cwd\n",
        "mv -- /srv/app/a /proc/1/root/srv/app/b\n",
        "ln -s -- /proc/self/root /srv/app/root\n",
        "ln -s -- /srv/app/a /proc/self/cwd/link\n",
    ] {
        assert_eq!(reason(src), Reason::DataToCodePath, "{src:?}");
    }
    // Reading it is not writing it.
    assert!(parse(b"cat -- /proc/meminfo > /srv/app/meminfo\n").is_ok());
}

fn changes_mode_or_owner(name: &str) -> bool {
    matches!(name, "chmod" | "chown" | "chgrp")
}

#[test]
fn the_mode_and_owner_of_a_directory_above_are_judged_without_recursion() {
    let mut seen = 0;
    for (name, form) in FORMS {
        if !changes_mode_or_owner(name) {
            continue;
        }
        seen += 1;
        for path in [
            "/",
            "/etc",
            "/etc/",
            "/usr/share",
            "/var/lib",
            "/run",
            "/usr",
            "/var",
            "/var/run",
        ] {
            let src = script(form, path);
            assert_eq!(
                reason(&src),
                Reason::WriteAboveProtectedPath,
                "{name}: {src:?}"
            );
        }
        // Above a code path only: accepted, with the strong flag.
        for path in ["/usr/local", "/usr/lib", "/lib", "/var/spool", "/etc/apt"] {
            let src = script(form, path);
            let e = fx(&src);
            assert!(e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
            // Listed as the path itself: nothing below it changes.
            assert!(!e.flags.contains(&Flag::RecursiveWrite), "{name}: {src:?}");
            assert!(e.writes.iter().all(|w| w.scope == Scope::Exact));
        }
        for path in ["/srv/app", "/var/backups/app", "/opt", "/etc/app"] {
            let src = script(form, path);
            let e = fx(&src);
            assert!(!e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
        }
    }
    assert_eq!(seen, 3);
    // Through a variable and a loop word.
    for src in [
        "d=/etc\nchmod 0777 -- \"$d\"\n",
        "for d in /srv/app /var/lib; do\n  chown 'app:app' -- \"$d\"\ndone\n",
        "chgrp app -- /srv/app /usr/share\n",
    ] {
        assert_eq!(reason(src), Reason::WriteAboveProtectedPath, "{src:?}");
    }
    // A hand-built tree.
    let mut t = parse(b"chmod 0755 -- /srv/a\n").unwrap();
    let Statement::List(a) = &mut t.body[0] else {
        panic!()
    };
    let Command::Simple(s) = &mut a.first.commands[0] else {
        panic!()
    };
    let Some(Arg::Value(v)) = s.args.last_mut() else {
        panic!()
    };
    v.parts = vec![Part::Lit("/etc".to_string())];
    assert_eq!(effects(&t), Err(Reason::WriteAboveProtectedPath));
}

#[test]
fn the_unbounded_code_is_stable() {
    assert_eq!(Reason::WritePathUnbounded.code(), "write_path_unbounded");
    assert_eq!(Reason::WritePathUnbounded.kind(), Kind::Unsupported);
    let at = |r: Reason| Reason::ALL.iter().position(|x| *x == r).unwrap();
    assert_eq!(
        at(Reason::WritePathDotDot) + 1,
        at(Reason::WritePathUnbounded)
    );
}

/// A function `f` that writes `{}` in each way, for the calls that follow.
const WRITERS: &[(&str, &str)] = &[
    ("touch", "touch -- {}"),
    (">", "cat -- /srv/app/a > {}"),
    ("2>>", "cat -- /srv/app/a 2>> {}"),
    ("tee", "tee -a -- {} < /srv/app/a"),
    ("chmod", "chmod 0600 -- {}"),
    ("rm", "rm -f -- {}"),
    ("rm -r", "rm -rf -- {}"),
    ("mv", "mv -T -- {} /srv/backup/moved"),
    ("exit >", "exit 0 > {}"),
];

fn writer(form: &str, value: &str, rest: &str) -> String {
    format!("f() {{\n  {}\n}}\n{rest}", form.replace("{}", value))
}

#[test]
fn the_arguments_of_a_function_are_judged_where_it_writes() {
    for (name, form) in WRITERS {
        for (value, calls) in [
            ("\"$1\"", "f /etc/sudoers.d/app\n"),
            // One call of several.
            (
                "\"$1\"",
                "f /srv/app/out\nf /etc/pam.d/app\nf /srv/app/other\n",
            ),
            ("\"${2}\"", "f /srv/app/out /root/.ssh/authorized_keys\n"),
            // The argument is a part of the path.
            ("\"/etc/$1/app\"", "f app\nf sudoers.d\n"),
            ("\"$1/$2\"", "f /srv/app out\nf /etc sudoers\n"),
            // The argument is made of a variable.
            ("\"$1\"", "d=/etc/pezate\nf \"$d/pezate.toml\"\n"),
            (
                "\"$1\"",
                "for p in /srv/app/out /var/lib/pezate/state; do\n  f \"$p\"\ndone\n",
            ),
            // An option-shaped argument is one too.
            ("\"$1\"", "f --to=/run/pezate/.ssh/x\n"),
        ] {
            let src = writer(form, value, calls);
            assert_eq!(
                reason(&src),
                Reason::WriteToProtectedPath,
                "{name}: {src:?}"
            );
        }
        // Harmless arguments: accepted, and still known only at run time.
        let src = writer(form, "\"$1\"", "f /srv/app/out\nf /var/log/app/x\n");
        let e = fx(&src);
        assert!(e.flags.contains(&Flag::DynamicPath), "{name}: {src:?}");
        assert!(!e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
        assert!(
            e.writes.iter().all(|w| w.path == ValRef::Dynamic
                || w.path == ValRef::Lit("/srv/backup/moved".to_string())),
            "{name}: {src:?}"
        );
        // A code path among the arguments: the strong flag.
        let src = writer(form, "\"$1\"", "f /srv/app/out\nf /etc/cron.d/app\n");
        let e = fx(&src);
        assert!(e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
        // `..` among them.
        let src = writer(form, "\"$1\"", "f /srv/app/../out\n");
        assert_eq!(reason(&src), Reason::WritePathDotDot, "{name}: {src:?}");
    }
}

#[test]
fn arguments_are_followed_through_locals_and_calls() {
    for src in [
        // Through a local variable.
        "f() {\n  local p=\"$1\"\n  touch -- \"$p\"\n}\nf /etc/sudoers.d/app\n",
        "f() {\n  local d=\"$1\"\n  local p=\"$d/app\"\n  rm -f -- \"$p\"\n}\nf /etc/pam.d\n",
        // Every argument.
        "f() {\n  rm -f -- \"$@\"\n}\nf /srv/app/a /srv/app/b /etc/sudoers.d/app\n",
        "f() {\n  local p=x\n  for p in \"$@\"; do\n    touch -- \"$p\"\n  done\n}\nf /srv/app/a /etc/pam.d/app\n",
        // Passed on to another function, by position and all at once.
        "g() {\n  touch -- \"$1\"\n}\nf() {\n  g \"$2\"\n}\nf /srv/app/a /etc/sudoers.d/app\n",
        "g() {\n  touch -- \"$2\"\n}\nf() {\n  g \"$@\"\n}\nf /srv/app/a /etc/sudoers.d/app\n",
        "g() {\n  touch -- \"$3\"\n}\nf() {\n  g /srv/app/a \"$@\"\n}\nf /srv/app/b /etc/sudoers.d/app\n",
        "g() {\n  touch -- \"$2\"\n}\nf() {\n  g \"$@\" /etc/sudoers.d/app\n}\nf /srv/app/b\n",
        // Called from a command substitution.
        "f() {\n  touch -- \"$1\"\n}\nx=\"$(f /etc/sudoers.d/app)\"\n",
        // A call inside a condition.
        "f() {\n  touch -- \"$1\"\n}\nif f /etc/sudoers.d/app; then\n  true\nfi\n",
    ] {
        assert_eq!(reason(src), Reason::WriteToProtectedPath, "{src:?}");
    }
    // Only the position that is written counts, and only the function
    // that is called.
    for src in [
        "f() {\n  cat -- \"$1\" > \"$2\"\n}\nf /etc/pam.d/app /srv/backup/pam-app\n",
        "g() {\n  cat -- \"$1\"\n}\nf() {\n  touch -- \"$1\"\n}\ng /etc/sudoers.d/app\nf /srv/app/a\n",
        "g() {\n  touch -- \"$1\"\n}\nf() {\n  g \"$2\"\n}\nf /etc/sudoers.d/app /srv/app/a\n",
    ] {
        let e = fx(src);
        assert!(e.flags.contains(&Flag::DynamicPath), "{src:?}");
    }
    // The reason points at the command that writes.
    let src = "f() {\n  true\n  touch -- \"$1\"\n}\nf /etc/sudoers.d/app\n";
    let e = parse(src.as_bytes()).unwrap_err();
    assert_eq!((e.pos.line, e.pos.column), (3, 3));
}

#[test]
fn recursive_writes_moves_and_modes_reach_above_through_arguments() {
    for src in [
        "f() {\n  rm -rf -- \"$1\"\n}\nf /srv/app/old\nf /var/lib\n",
        "f() {\n  mv -T -- \"$1\" /srv/backup/moved\n}\nf /etc\n",
        "f() {\n  chown 'app:app' -- \"$1\"\n}\nf /usr/share\n",
        "f() {\n  chmod -R 'go-w' -- \"$@\"\n}\nf /srv/app /run\n",
    ] {
        assert_eq!(reason(src), Reason::WriteAboveProtectedPath, "{src:?}");
    }
    // Not recursive, not a mode: the directory above is not the path.
    let e = fx("f() {\n  touch -- \"$1\"\n}\nf /etc\n");
    assert!(e.flags.contains(&Flag::DynamicPath));
}

#[test]
fn the_literals_of_a_variable_also_set_at_run_time_are_judged() {
    for src in [
        "p=/etc/sudoers.d/app\np=\"$(cat -- /srv/app/name)\"\ntouch -- \"$p\"\n",
        // The literal comes after the write.
        "p=\"$(cat -- /srv/app/name)\"\ncat -- /srv/app/a > \"$p\"\np=/etc/pam.d/app\n",
        // Built from another variable that is known.
        "d=/etc/sudoers.d\np=\"$(cat -- /srv/app/name)\"\np=\"$d/app\"\nrm -f -- \"$p\"\n",
        // One part known, the path as a whole set twice.
        "n=\"$(id -u)\"\nfor p in \"/srv/app/$n\" /etc/pezate/x; do\n  touch -- \"$p\"\ndone\n",
    ] {
        assert_eq!(reason(src), Reason::WriteToProtectedPath, "{src:?}");
    }
    // Nothing known of it: flagged as before.
    let e = fx("p=\"$(cat -- /srv/app/name)\"\ntouch -- \"$p\"\ntouch -- \"/srv/app/$p\"\n");
    assert_eq!(e.flags, [Flag::Substitution, Flag::DynamicPath]);
    // A variable extended from a start read at run time has no
    // candidate: it is not built from itself in any way that can be
    // listed, and stays dynamic.
    let e = fx("p=\"$(cat -- /srv/app/name)\"\np=\"$p/out\"\ntouch -- \"$p\"\n");
    assert!(e.flags.contains(&Flag::DynamicPath));
}

#[test]
fn more_values_than_are_listed_are_all_judged() {
    // 70 loop words: more than MAX_RESOLVED, so the value is dynamic.
    let words = |last: &str| {
        let mut w: Vec<String> = (0..70).map(|k| format!("/srv/app/f{k}")).collect();
        w.push(last.to_string());
        w.join(" ")
    };
    let src = format!(
        "for f in {}; do\n  rm -f -- \"$f\"\ndone\n",
        words("/srv/app/z")
    );
    let e = fx(&src);
    assert!(e.flags.contains(&Flag::DynamicPath));
    assert!(!e.flags.contains(&Flag::WriteToCodePath));
    let src = format!(
        "for f in {}; do\n  rm -f -- \"$f\"\ndone\n",
        words("/etc/sudoers.d/app")
    );
    assert_eq!(reason(&src), Reason::WriteToProtectedPath);
    let src = format!(
        "for f in {}; do\n  cat -- /srv/app/a > \"$f\"\ndone\n",
        words("/usr/local/bin/app")
    );
    assert!(fx(&src).flags.contains(&Flag::WriteToCodePath));
    // Two lists multiplied: 70 x 2 names.
    let src = format!(
        "for d in {}; do\n  for n in a authorized_keys; do\n    touch -- \"$d/$n\"\n  done\ndone\n",
        words("/home/app/.ssh")
    );
    assert_eq!(reason(&src), Reason::WriteToProtectedPath);
}

#[test]
fn a_written_value_that_cannot_be_listed_is_unsupported() {
    for src in [
        // Built from itself, from a literal start: no end.
        "p=/srv/app\nwhile true; do\n  p=\"$p/a\"\n  touch -- \"$p\"\ndone\n",
        "p=/srv/app\nq=x\nwhile true; do\n  q=\"$p/a\"\n  p=\"$q\"\n  cat -- /srv/app/a > \"$p\"\ndone\n",
        // And what is built from such a value.
        "p=/srv/app\nwhile true; do\n  p=\"$p/a\"\n  q=\"$p.bak\"\n  rm -f -- \"$q\"\ndone\n",
    ] {
        assert_eq!(reason(src), Reason::WritePathUnbounded, "{src:?}");
    }
    // Reading it is flagged as before.
    let e = fx("p=/srv/app\nwhile true; do\n  p=\"$p/a\"\n  cat -- \"$p\"\ndone\n");
    assert!(e.flags.contains(&Flag::DynamicRead));
    // Too many strings: 70 x 70 products.
    let list = |pre: &str| {
        (0..70)
            .map(|k| format!("{pre}{k}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let src = format!(
        "for d in {}; do\n  for n in {}; do\n    touch -- \"$d/$n\"\n  done\ndone\n",
        list("/srv/app/d"),
        list("n")
    );
    assert_eq!(reason(&src), Reason::WritePathUnbounded);
    // 70 x 50 can be listed.
    let src = format!(
        "for d in {}; do\n  for n in {}; do\n    touch -- \"$d/$n\"\n  done\ndone\n",
        list("/srv/app/d"),
        (0..50)
            .map(|k| format!("n{k}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    assert!(fx(&src).flags.contains(&Flag::DynamicPath));
}

#[test]
fn effects_judge_candidates_in_hand_built_trees() {
    // Swap the argument of the call for a protected path.
    let mut t = parse(b"f() {\n  touch -- \"$1\"\n}\nf /srv/app/a\n").unwrap();
    let Statement::List(a) = &mut t.body[0] else {
        panic!()
    };
    let Command::Call(c) = &mut a.first.commands[0] else {
        panic!()
    };
    let Some(Arg::Value(v)) = c.args.last_mut() else {
        panic!()
    };
    v.parts = vec![Part::Lit("/etc/sudoers.d/app".to_string())];
    assert_eq!(effects(&t), Err(Reason::WriteToProtectedPath));
    // `"$@"` inside a word is not a form the parser gives: no list.
    let mut t = parse(b"f() {\n  touch -- \"$1\"\n}\nf /srv/app/a\n").unwrap();
    let Statement::List(a) = &mut t.functions[0].body[0] else {
        panic!()
    };
    let Command::Simple(s) = &mut a.first.commands[0] else {
        panic!()
    };
    let Some(Arg::Value(v)) = s.args.last_mut() else {
        panic!()
    };
    v.parts = vec![Part::Lit("/srv/".to_string()), Part::AllArgs];
    assert_eq!(effects(&t), Err(Reason::WritePathUnbounded));
}

#[test]
fn a_long_chain_of_variables_is_followed() {
    // 400 locals, each a copy of the one before, from the argument.
    let mut src = String::from("f() {\n  local v0=\"$1\"\n");
    for k in 1..400 {
        src.push_str(&format!("  local v{k}=\"$v{}\"\n", k - 1));
    }
    src.push_str("  touch -- \"$v399\"\n}\n");
    let bad = format!("{src}f /srv/app/a\nf /etc/sudoers.d/app\n");
    assert_eq!(reason(&bad), Reason::WriteToProtectedPath);
    let good = format!("{src}f /srv/app/a\nf /srv/app/b\n");
    assert!(fx(&good).flags.contains(&Flag::DynamicPath));
}

/// Sets `n` to a string read at run time.
const READ_NAME: &str = "n=\"$(cat -- /srv/app/name)\"\n";

/// A script that reads `n` at run time, then writes `value` with `form`.
fn run_time(form: &str, value: &str) -> String {
    format!("{READ_NAME}{}", script(form, value))
}

#[test]
fn the_known_head_of_a_run_time_path_is_judged() {
    for (name, form) in FORMS.iter().chain(TREE_FORMS).chain(MOVE_T) {
        // The head is in a protected path, or may be completed to one.
        for value in [
            "\"/etc/sudoers.d/$n\"",
            "\"/etc/sudoers.d/app-$n\"",
            "\"/etc/sudoers.d/$n/x\"",
            "\"/run/pezate/$n\"",
            "\"/var/run/pezate-exec/$n\"",
            "\"/home/u/.ssh/$n\"",
            "\"/proc/$n\"",
            "\"/etc/app/../sudoers.d/$n\"",
            "\"/etc//pam.d/./$n\"",
            "\"/etc/sudo$n\"",
            "\"/etc/sudoers$n\"",
            "\"/etc/sudoers.d$n\"",
            "\"/etc/p$n\"",
            "\"/var/lib/pez$n\"",
            "\"/var/lib/pezate-x$n\"",
            "\"/usr/share/polkit$n\"",
            "\"/home/u/.s$n\"",
            "\"/srv/app/.ssh$n\"",
            "\"/pro$n\"",
        ] {
            let src = run_time(form, value);
            assert_eq!(
                reason(&src),
                Reason::WriteToProtectedPath,
                "{name}: {src:?}"
            );
        }
        // `..` in the head.
        let src = run_time(form, "\"/srv/app/../x/$n\"");
        assert_eq!(reason(&src), Reason::WritePathDotDot, "{name}: {src:?}");
        // A code path: the strong flag, for a write of the path alone.
        for value in [
            "\"/etc/cron.d/$n\"",
            "\"/etc/cron.d/app$n\"",
            "\"/usr/local/bin/$n\"",
            "\"/etc/systemd/system/$n.service\"",
        ] {
            let src = run_time(form, value);
            if reaches_below(name) {
                assert_eq!(reason(&src), Reason::WritePathRunTime, "{name}: {src:?}");
                continue;
            }
            let e = fx(&src);
            assert!(e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
            assert!(e.flags.contains(&Flag::DynamicPath), "{name}: {src:?}");
        }
        // A head that names nothing listed.
        for value in [
            "\"/srv/app/$n\"",
            "\"/srv/app/releases/$n/config\"",
            "\"/etc/app/$n\"",
            "\"/var/lib/app/$n\"",
            "\"/etc/app/sudoers.d-$n\"",
        ] {
            let src = run_time(form, value);
            if reaches_below(name) {
                assert_eq!(reason(&src), Reason::WritePathRunTime, "{name}: {src:?}");
                continue;
            }
            let e = fx(&src);
            assert!(!e.flags.contains(&Flag::WriteToCodePath), "{name}: {src:?}");
            assert!(e.flags.contains(&Flag::DynamicPath), "{name}: {src:?}");
        }
    }
}

/// The move whose source may be known only at run time: without `-T`
/// the name it gets in the destination is not known.
const MOVE_T: &[(&str, &str)] = &[("mv -T", "mv -T -- {} /srv/backup/moved\n")];

#[test]
fn a_head_above_a_protected_path_is_judged_for_writes_that_reach_below() {
    let reach = |name: &str| name == "mv" || changes_mode_or_owner(name);
    // A start that a code path may complete: the strong flag.
    let src = run_time("touch -- {}\n", "\"/etc/cro$n\"");
    assert!(fx(&src).flags.contains(&Flag::WriteToCodePath));
    for value in [
        "\"/etc/$n\"",
        "\"/$n\"",
        "\"/var/li$n\"",
        "\"/usr/share/$n\"",
    ] {
        for (name, form) in TREE_FORMS.iter().chain(MOVE_T) {
            let src = run_time(form, value);
            assert_eq!(
                reason(&src),
                Reason::WriteAboveProtectedPath,
                "{name}: {src:?}"
            );
        }
        for (name, form) in FORMS {
            let src = run_time(form, value);
            let name = name.split(' ').next().unwrap();
            if reach(name) {
                assert_eq!(
                    reason(&src),
                    Reason::WriteAboveProtectedPath,
                    "{name}: {src:?}"
                );
            } else {
                // Not a listed path by name: flagged as known only at
                // run time.
                let e = fx(&src);
                assert!(e.flags.contains(&Flag::DynamicPath), "{name}: {src:?}");
            }
        }
    }
    // Above a code path only: no listed path names the head, and the
    // write is refused for the part read at run time.
    for (name, form) in TREE_FORMS.iter().chain(MOVE_T) {
        let src = run_time(form, "\"/usr/local/$n\"");
        assert_eq!(reason(&src), Reason::WritePathRunTime, "{name}: {src:?}");
    }
}

#[test]
fn the_head_is_followed_through_variables_and_arguments() {
    for src in [
        // The head in a variable that only holds literals.
        "d=/etc/sudoers.d\ntouch -- \"$d/$n\"\n",
        "for d in /srv/app /etc/pam.d; do\n  touch -- \"$d/$n\"\ndone\n",
        // The whole path in a variable.
        "q=\"/etc/sudoers.d/$n\"\ntouch -- \"$q\"\n",
        "q=\"/etc/sudoers.d/$n\"\nr=\"$q.bak\"\nrm -f -- \"$r\"\n",
        "d=/etc\nq=\"$d/pam.d/$n\"\ncat -- /srv/app/a > \"$q\"\n",
        // A variable that holds a harmless literal as well.
        "q=/srv/app/out\nq=\"/etc/sudoers.d/$n\"\ntouch -- \"$q\"\n",
        // Through the arguments of a function.
        "f() {\n  touch -- \"$1\"\n}\nf \"/etc/sudoers.d/$n\"\n",
        "f() {\n  touch -- \"/etc/sudoers.d/$1\"\n}\nf \"$n\"\n",
        "f() {\n  local p=\"$1/$2\"\n  touch -- \"$p\"\n}\nf /etc/pam.d \"$n\"\n",
        "f() {\n  rm -f -- \"$@\"\n}\nf /srv/app/a \"/etc/sudoers.d/$n\"\n",
        "g() {\n  touch -- \"$1\"\n}\nf() {\n  g \"/etc/sudoers.d/$1\"\n}\nf \"$n\"\n",
        // The run-time part is itself a variable set from a variable.
        "m=\"$n\"\ntouch -- \"/etc/sudoers.d/$m\"\n",
        "m=\"$n\"\nm=\"$m.d\"\ntouch -- \"/etc/sudoers.d/$m\"\n",
    ] {
        let src = format!("{READ_NAME}{src}");
        assert_eq!(reason(&src), Reason::WriteToProtectedPath, "{src:?}");
    }
    // Other parts read at run time.
    for src in [
        "k=$((1 + 1))\ntouch -- \"/etc/sudoers.d/$k\"\n",
        "f() {\n  touch -- \"/etc/sudoers.d/$#\"\n}\nf a\n",
        "touch -- \"/etc/sudoers.d/$?\"\n",
    ] {
        assert_eq!(reason(src), Reason::WriteToProtectedPath, "{src:?}");
    }
    // Only what stands before the first part read at run time is a
    // head; a harmless head stays harmless whatever follows.
    for src in [
        "touch -- \"/srv/app/$n/etc/sudoers.d\"\n",
        "d=/srv/app\ntouch -- \"$d/$n\"\n",
        "m=\"$n\"\nm=\"$m/x\"\ntouch -- \"$m\"\n",
        "f() {\n  touch -- \"/srv/app/$1\"\n}\nf \"$n\"\nf sudoers\n",
    ] {
        let src = format!("{READ_NAME}{src}");
        let e = fx(&src);
        assert!(e.flags.contains(&Flag::DynamicPath), "{src:?}");
    }
    // The rejection points at the command that writes.
    let src = format!("{READ_NAME}q=\"/etc/sudoers.d/$n\"\ntrue\ntouch -- \"$q\"\n");
    let e = parse(src.as_bytes()).unwrap_err();
    assert_eq!((e.pos.line, e.pos.column), (4, 1));
}

#[test]
fn heads_that_cannot_be_listed_are_unsupported() {
    // Text put before an open value by its own variable: no last head.
    for src in [
        "p=\"/srv/a$n\"\np=\"x$p\"\ntouch -- \"$p\"\n",
        "p=\"/srv/a$n\"\nq=\"x$p\"\np=\"y$q\"\nrm -f -- \"$q\"\n",
    ] {
        let src = format!("{READ_NAME}{src}");
        assert_eq!(reason(&src), Reason::WritePathUnbounded, "{src:?}");
    }
    // Text put after it changes no head.
    let src = format!("{READ_NAME}p=\"/srv/a$n\"\np=\"$p/x\"\ntouch -- \"$p\"\n");
    assert!(fx(&src).flags.contains(&Flag::DynamicPath));
}

#[test]
fn every_head_of_a_value_is_judged() {
    // A value read entirely at run time, or one with a shorter start,
    // given to the same variable or parameter hides no other start.
    for src in [
        "q=\"/etc/sudoers.d/$n\"\nq=\"$n\"\ntouch -- \"$q\"\n",
        "q=\"$n\"\nq=\"/etc/sudoers.d/$n\"\ntouch -- \"$q\"\n",
        "q=\"/etc/sudoers.d/$n\"\nq=\"$(cat -- /srv/app/other)\"\nrm -f -- \"$q\"\n",
        "q=\"/etc/sudoers.d/$n\"\nq=\"$n\"\ncat -- /srv/app/a > \"$q\"\n",
        "q=\"/etc/sudoers.d/$n\"\nif test -e /srv/app/m; then\n  q=\"$n\"\nfi\ntouch -- \"$q\"\n",
        "q=\"/etc/sudoers.d/$n\"\nq=\"$n\"\nr=\"$q.bak\"\ntouch -- \"$r\"\n",
        "for q in \"$n\" \"/etc/pam.d/$n\"; do\n  rm -f -- \"$q\"\ndone\n",
        // A shorter start that passes on its own.
        "q=\"/etc/$n\"\nq=\"/etc/sudoers.d/$n\"\ntouch -- \"$q\"\n",
        "q=\"/$n\"\nq=\"/etc/sudoers.d/$n\"\ntouch -- \"$q\"\n",
        "q=\"/srv/app/$n\"\nq=\"/srv/app/.ssh/$n\"\ntouch -- \"$q\"\n",
        "q=\"/e$n\"\nq=\"/etc/sudo$n\"\ntouch -- \"$q\"\n",
        // Through the arguments of a function, and "$@".
        "f() {\n  touch -- \"$1\"\n}\nf \"$n\"\nf \"/etc/sudoers.d/$n\"\n",
        "f() {\n  touch -- \"$1\"\n}\nf \"/etc/sudoers.d/$n\"\nf \"/etc/$n\"\n",
        "f() {\n  rm -f -- \"$@\"\n}\nf \"$n\" \"/etc/sudoers.d/$n\"\n",
        "f() {\n  local p=\"$1\"\n  touch -- \"$p\"\n}\nf \"$n\"\nf \"/run/pezate/$n\"\n",
        // The start in a variable with two values.
        "for d in \"\" /etc/sudoers.d; do\n  touch -- \"$d/$n\"\ndone\n",
    ] {
        let src = format!("{READ_NAME}{src}");
        assert_eq!(reason(&src), Reason::WriteToProtectedPath, "{src:?}");
    }
    // The other codes of a start are kept as well.
    for (src, want) in [
        (
            "q=\"$n\"\nq=\"/srv/app/../x/$n\"\ntouch -- \"$q\"\n",
            Reason::WritePathDotDot,
        ),
        (
            "q=\"$n\"\nq=\"work/$n\"\ntouch -- \"$q\"\n",
            Reason::WritePathRelative,
        ),
        (
            "q=\"/srv/$n\"\nq=\"/srv/app/../x/$n\"\ntouch -- \"$q\"\n",
            Reason::WritePathDotDot,
        ),
    ] {
        let src = format!("{READ_NAME}{src}");
        assert_eq!(reason(&src), want, "{src:?}");
    }
    // And the strong flag of a code path.
    for src in [
        "q=\"/etc/cron.d/$n\"\nq=\"$n\"\ntouch -- \"$q\"\n",
        "q=\"/etc/$n\"\nq=\"/etc/cron.d/$n\"\ntouch -- \"$q\"\n",
        "f() {\n  touch -- \"$1\"\n}\nf \"$n\"\nf \"/usr/local/bin/$n\"\n",
    ] {
        let src = format!("{READ_NAME}{src}");
        let e = fx(&src);
        assert!(e.flags.contains(&Flag::WriteToCodePath), "{src:?}");
        assert!(e.flags.contains(&Flag::DynamicPath), "{src:?}");
    }
    // A variable that puts text before its own value read entirely at
    // run time has no last start, as with any other start.
    let src = format!("{READ_NAME}p=\"$n\"\np=\"/srv/app/$p\"\ntouch -- \"$p\"\n");
    assert_eq!(reason(&src), Reason::WritePathUnbounded);
    // Harmless starts stay harmless together.
    let src = format!("{READ_NAME}q=\"/srv/app/$n\"\nq=\"$n\"\nq=\"/srv/$n\"\ntouch -- \"$q\"\n");
    let e = fx(&src);
    assert!(!e.flags.contains(&Flag::WriteToCodePath));
    assert!(e.flags.contains(&Flag::DynamicPath));
}

#[test]
fn effects_judge_heads_in_hand_built_trees() {
    let mut t = parse(format!("{READ_NAME}mv -T -- /srv/a/x /srv/b\n").as_bytes()).unwrap();
    let set = |t: &mut Script, to: &str| {
        let Statement::List(a) = &mut t.body[1] else {
            panic!()
        };
        let Command::Simple(s) = &mut a.first.commands[0] else {
            panic!()
        };
        let n = s.args.len();
        let Arg::Value(v) = &mut s.args[n - 2] else {
            panic!()
        };
        v.parts = vec![Part::Lit(to.to_string()), Part::Var(crate::ast::VarId(0))];
    };
    assert!(effects(&t).is_ok());
    set(&mut t, "/srv/a/");
    assert_eq!(effects(&t), Err(Reason::WritePathRunTime));
    set(&mut t, "/etc/sudoers.d/");
    assert_eq!(effects(&t), Err(Reason::WriteToProtectedPath));
    set(&mut t, "/etc/");
    assert_eq!(effects(&t), Err(Reason::WriteAboveProtectedPath));
}

/// `a` set to 16 bytes, then `steps` variables each twice the one
/// before; the name of the last one.
fn doubling_chain(steps: usize) -> (String, String) {
    let mut src = String::from("v0=/srv/app/abcdefg\n");
    for k in 1..=steps {
        src.push_str(&format!("v{k}=\"$v{}$v{}\"\n", k - 1, k - 1));
    }
    (src, format!("v{steps}"))
}

#[test]
fn a_value_over_the_byte_bound_is_dynamic() {
    use crate::MAX_RESOLVED_BYTES;
    // 16 bytes doubled 12 times is the bound exactly: still listed.
    let (chain, last) = doubling_chain(12);
    let e = fx(&format!("{chain}cat -- \"${last}\"\n"));
    assert_eq!(e.reads.len(), 1);
    assert!(
        matches!(&e.reads[0].path, ValRef::Lit(s) if s.len() == MAX_RESOLVED_BYTES),
        "{:?}",
        e.flags
    );
    assert!(!e.flags.contains(&Flag::DynamicRead));
    // One step more is over it: known only at run time.
    for steps in [13, 14, 20, 200] {
        let (chain, last) = doubling_chain(steps);
        let e = fx(&format!("{chain}cat -- \"${last}\"\n"));
        assert_eq!(e.reads[0].path, ValRef::Dynamic, "{steps}");
        assert!(e.flags.contains(&Flag::DynamicRead), "{steps}");
        // Written, it cannot be listed.
        for (name, form) in FORMS.iter().chain(TREE_FORMS).chain(MOVE_T) {
            let src = format!("{chain}{}", script(form, &format!("\"${last}\"")));
            assert_eq!(reason(&src), Reason::WritePathUnbounded, "{steps} {name}");
        }
        // The variables below the bound are still listed.
        let e = fx(&format!("{chain}cat -- \"$v1\"\n"));
        assert_eq!(
            e.reads[0].path,
            ValRef::Lit("/srv/app/abcdefg/srv/app/abcdefg".to_string())
        );
    }
    // Many strings that are long together: 8 times 8 of them.
    let both = |len: usize| -> String {
        // One assignment a line: a line holds at most 4096 bytes.
        let a: String = (0..8)
            .map(|k| format!("a=/srv/app/{k}{}\n", "x".repeat(len)))
            .collect();
        format!("{a}for b in 0 1 2 3 4 5 6 7; do\n  cat -- \"$a/$b\"\ndone\n")
    };
    let e = fx(&both(2000));
    assert!(e.flags.contains(&Flag::DynamicRead));
    let e = fx(&both(900));
    assert!(!e.flags.contains(&Flag::DynamicRead));
    assert_eq!(e.reads.len(), 64);
}

/// `count` variables that each hold about 48 KiB, and one small one.
fn many_long_variables(count: usize) -> String {
    let (mut src, last) = doubling_chain(10);
    for k in 0..count {
        src.push_str(&format!("w{k}=\"${last}${last}${last}\"\n"));
    }
    src.push_str("s=/srv/app/out\n");
    src
}

#[test]
fn the_too_large_code_is_stable() {
    let r = Reason::ResolvedValuesTooLarge;
    assert_eq!(r.code(), "resolved_values_too_large");
    assert_eq!(r.kind(), Kind::Refused);
    assert_eq!(Reason::from_code("resolved_values_too_large"), Some(r));
    let at = |r: Reason| Reason::ALL.iter().position(|x| *x == r).unwrap();
    assert_eq!(at(Reason::WritePathRelative) + 1, at(r));
    assert_eq!(at(r) + 1, Reason::ALL.len());
}

#[test]
fn a_script_whose_variables_hold_too_much_together_is_refused() {
    // Under the bound for all of them: resolved as before.
    let few = many_long_variables(8);
    let e = fx(&format!("{few}cat -- \"$s\"\ntouch -- \"$s\"\n"));
    assert_eq!(e.reads[0].path, ValRef::Lit("/srv/app/out".to_string()));
    assert!(writes(&e, "/srv/app/out"));
    // 20 of them are just under 1 MiB, 21 are over it.
    let e = fx(&format!("{}cat -- \"$s\"\n", many_long_variables(20)));
    assert_eq!(e.reads[0].path, ValRef::Lit("/srv/app/out".to_string()));
    // Over it the script is refused as a whole, whatever it does with
    // the values: nothing is left to read as known only at run time.
    for count in [21, 40] {
        let many = many_long_variables(count);
        for rest in [
            "",
            "true\n",
            "cat -- \"$s\"\n",
            "touch -- \"$s\"\n",
            "touch -- /srv/app/out\n",
            "f() {\n  touch -- \"$1\"\n}\nf /srv/app/out\n",
            // What would lose its flag with the values dynamic.
            "k=/etc/shadow\ncat -- \"$k\"\n",
            "k='curl=8.5.0-2'\napt-get install -y -- \"$k\"\n",
        ] {
            let src = format!("{many}{rest}");
            let e = parse(src.as_bytes()).unwrap_err();
            assert_eq!(e.reason, Reason::ResolvedValuesTooLarge, "{count} {rest:?}");
            // Given at the start of the script.
            assert_eq!((e.pos.offset, e.pos.line, e.pos.column), (0, 1, 1));
        }
    }
    // The flags that the refusal keeps from being dropped.
    let few = many_long_variables(2);
    let e = fx(&format!("{few}k=/etc/shadow\ncat -- \"$k\"\n"));
    assert!(e.flags.contains(&Flag::SensitiveRead));
    assert!(!e.flags.contains(&Flag::DynamicRead));
    let e = fx(&format!(
        "{few}k='curl=8.5.0-2'\napt-get install -y -- \"$k\"\n"
    ));
    assert!(e.flags.contains(&Flag::VersionPinned));
}

#[test]
fn effects_refuse_too_large_values_in_hand_built_trees() {
    // A tree that the parser accepted, just under the bound, with one
    // short value made 60000 bytes long by hand.
    let few = many_long_variables(20);
    let mut t = parse(format!("{few}cat -- \"$s\"\n").as_bytes()).unwrap();
    assert!(effects(&t).is_ok());
    let at = t.body.len() - 2;
    let Statement::List(a) = &mut t.body[at] else {
        panic!()
    };
    let Command::Assign(list) = &mut a.first.commands[0] else {
        panic!()
    };
    list[0].value.parts = vec![Part::Lit(format!("/srv/app/{}", "x".repeat(60_000)))];
    assert_eq!(effects(&t), Err(Reason::ResolvedValuesTooLarge));
}

/// A variable `p` with 64 strings of about 800 bytes, then `again`
/// times an assignment that builds all of them once more.
fn rebuilt_values(again: usize) -> String {
    let mut src = String::new();
    for k in 0..64 {
        src.push_str(&format!("p=/srv/app/{k:02}{}\n", "x".repeat(790)));
    }
    for _ in 0..again {
        src.push_str("q=\"$p\"\n");
    }
    src
}

#[test]
fn the_work_of_resolving_the_variables_is_bounded() {
    // A few assignments that build long values: resolved.
    let few = rebuilt_values(8);
    let e = fx(&format!("{few}cat -- \"$p\"\n"));
    assert_eq!(e.reads.len(), 64);
    assert!(!e.flags.contains(&Flag::DynamicRead));
    // Hundreds of them hold no more bytes, but building them is more
    // work than the bound: the script is turned away whatever it does
    // with the values, so no flag of a known value is lost.
    let many = rebuilt_values(560);
    assert!(many.len() < crate::MAX_INPUT_BYTES);
    for tail in [
        "cat -- \"$p\"\n",
        "touch -- \"$q\"\n",
        "q=/etc/sudoers.d/app\ntouch -- \"$q\"\n",
        "cat -- /etc/shadow\n",
    ] {
        assert_eq!(
            reason(&format!("{many}{tail}")),
            Reason::ResolvedValuesTooLarge,
            "{tail}"
        );
    }
}

#[test]
fn a_value_passed_back_through_many_variables_is_resolved() {
    // Each variable is set from the next one inside a loop, and the
    // last one gets a second value after it: the value reaches the
    // first variable only one assignment at a time.
    let count = 400;
    let mut src = String::new();
    for k in 0..=count {
        src.push_str(&format!("v{k}=/srv/app/first\n"));
    }
    src.push_str("while test -e /srv/app/marker; do\n");
    for k in 0..count {
        src.push_str(&format!("  v{k}=\"$v{}\"\n", k + 1));
    }
    src.push_str(&format!("done\nv{count}=/srv/app/second\ncat -- \"$v0\"\n"));
    let e = fx(&src);
    let paths: Vec<&ValRef> = e.reads.iter().map(|r| &r.path).collect();
    assert_eq!(
        paths,
        [
            &ValRef::Lit("/srv/app/first".to_string()),
            &ValRef::Lit("/srv/app/second".to_string())
        ]
    );
}

#[test]
fn the_run_time_code_is_stable() {
    assert_eq!(Reason::WritePathRunTime.code(), "write_path_run_time");
    assert_eq!(Reason::WritePathRunTime.kind(), Kind::Refused);
    assert_eq!(
        Reason::from_code("write_path_run_time"),
        Some(Reason::WritePathRunTime)
    );
    let at = |r: Reason| Reason::ALL.iter().position(|x| *x == r).unwrap();
    assert_eq!(
        at(Reason::WritePathUnbounded) + 1,
        at(Reason::WritePathRunTime)
    );
}

/// Whether the form reaches below the path it writes, or decides who
/// may replace it: a recursive write, a move, a change of mode or
/// owner.
fn reaches_below(name: &str) -> bool {
    let tool = name.split(' ').next().unwrap();
    name.contains("-R") || name == "rm -r" || tool == "mv" || changes_mode_or_owner(tool)
}

#[test]
fn a_path_read_entirely_at_run_time_is_refused_where_the_write_reaches_below() {
    for (name, form) in FORMS.iter().chain(TREE_FORMS).chain(MOVE_T) {
        for (value, rest) in [
            ("\"$n\"", ""),
            // Text after it fixes nothing.
            ("\"$n/old\"", ""),
            ("\"$n$n\"", ""),
            // Through another variable.
            ("\"$m\"", "m=\"$n\"\n"),
            ("\"$m\"", "m=\"$n\"\nm=\"$m/old\"\n"),
            // A variable that holds a literal as well.
            ("\"$m\"", "m=/srv/app/old\nm=\"$n\"\n"),
            (
                "\"$m\"",
                "m=/srv/x\nfor m in /srv/app/old \"$n\"; do\n  true\ndone\n",
            ),
            // Arithmetic.
            ("\"$k\"", "k=$((1 + 1))\n"),
        ] {
            let src = format!("{READ_NAME}{rest}{}", script(form, value));
            if reaches_below(name) {
                assert_eq!(reason(&src), Reason::WritePathRunTime, "{name}: {src:?}");
            } else {
                let e = fx(&src);
                assert!(e.flags.contains(&Flag::DynamicPath), "{name}: {src:?}");
            }
        }
    }
    // Through the arguments of a function, and "$@".
    for (name, form) in WRITERS {
        let src = format!("{READ_NAME}{}", writer(form, "\"$1\"", "f \"$n\"\n"));
        if reaches_below(name) {
            assert_eq!(reason(&src), Reason::WritePathRunTime, "{name}: {src:?}");
            // One call with a literal does not make the other known.
            let src = format!(
                "{READ_NAME}{}",
                writer(form, "\"$1\"", "f /srv/app/old\nf \"$n\"\n")
            );
            assert_eq!(reason(&src), Reason::WritePathRunTime, "{name}: {src:?}");
        } else {
            assert!(fx(&src).flags.contains(&Flag::DynamicPath), "{name}");
        }
    }
    for src in [
        "f() {\n  rm -rf -- \"$@\"\n}\nf /srv/app/old \"$n\"\n",
        "g() {\n  chmod 0644 -- \"$2\"\n}\nf() {\n  g \"$@\"\n}\nf /srv/app/a \"$n\"\n",
        "f() {\n  local p=\"$1\"\n  chown 'app:app' -- \"$p\"\n}\nf \"$n\"\n",
        "f() {\n  rm -rf -- \"$?\"\n}\nf\n",
    ] {
        let src = format!("{READ_NAME}{src}");
        assert_eq!(reason(&src), Reason::WritePathRunTime, "{src:?}");
    }
    // The rejection points at the command.
    let src = format!("{READ_NAME}true\nrm -rf -- \"$n\"\n");
    let e = parse(src.as_bytes()).unwrap_err();
    assert_eq!(
        (e.reason, e.pos.line, e.pos.column),
        (Reason::WritePathRunTime, 3, 1)
    );
}

#[test]
fn a_harmless_start_does_not_let_a_run_time_path_reach_below() {
    // The text read at run time may hold `..` and leave the directory
    // written before it.
    const CHANGES: &[(&str, &str)] = &[
        ("chmod", "chmod 0644 -- {}\n"),
        ("chown", "chown 'app:app' -- {}\n"),
        ("chgrp", "chgrp app -- {}\n"),
    ];
    for (name, form) in TREE_FORMS.iter().chain(MOVE_T).chain(CHANGES) {
        for (value, rest) in [
            ("\"/srv/app/releases/$n\"", ""),
            ("\"/srv/app/releases/$n/old\"", ""),
            ("\"/srv/app/releases/v$n\"", ""),
            ("\"$d/$n\"", "d=/srv/app/releases\n"),
            ("\"$m\"", "m=\"/srv/app/releases/$n\"\n"),
            ("\"$m\"", "m=/srv/app/old\nm=\"/srv/app/releases/$n\"\n"),
            ("\"/srv/app/releases/$k\"", "k=$((1 + 1))\n"),
            ("\"/srv/app/releases/$?\"", ""),
        ] {
            let src = format!("{READ_NAME}{rest}{}", script(form, value));
            assert_eq!(reason(&src), Reason::WritePathRunTime, "{name}: {src:?}");
        }
    }
    // Through the arguments of a function, and "$@".
    for src in [
        "f() {\n  rm -rf -- \"/srv/app/releases/$1\"\n}\nf \"$n\"\n",
        "f() {\n  rm -rf -- \"$1\"\n}\nf /srv/app/old\nf \"/srv/app/releases/$n\"\n",
        "f() {\n  chown -R 'app:app' -- \"$@\"\n}\nf /srv/app/a \"/srv/app/$n\"\n",
        "f() {\n  local p=\"/srv/app/$1\"\n  mv -T -- \"$p\" /srv/backup/moved\n}\nf \"$n\"\n",
    ] {
        let src = format!("{READ_NAME}{src}");
        assert_eq!(reason(&src), Reason::WritePathRunTime, "{src:?}");
    }
    // The rejection points at the command.
    let src = format!("{READ_NAME}true\nrm -rf -- \"/srv/app/releases/$n\"\n");
    let e = parse(src.as_bytes()).unwrap_err();
    assert_eq!(
        (e.reason, e.pos.line, e.pos.column),
        (Reason::WritePathRunTime, 3, 1)
    );
    // A write of the path alone is still judged by its start.
    for form in ["rm -f -- {}\n", "touch -- {}\n", "mkdir -p -- {}\n"] {
        let src = run_time(form, "\"/srv/app/releases/$n\"");
        let e = fx(&src);
        assert!(e.flags.contains(&Flag::DynamicPath), "{src:?}");
    }
    // A positional parameter that only gets arguments written in the
    // script is judged on each of them, as before.
    for (name, form) in WRITERS {
        let src = writer(form, "\"$1\"", "f /srv/app/old\nf /srv/app/older\n");
        let e = fx(&src);
        assert!(e.flags.contains(&Flag::DynamicPath), "{name}: {src:?}");
    }
}

#[test]
fn effects_refuse_a_run_time_path_in_hand_built_trees() {
    let src = format!("{READ_NAME}rm -f -- \"$n\"\n");
    let mut t = parse(src.as_bytes()).unwrap();
    assert!(effects(&t).is_ok());
    let Statement::List(a) = &mut t.body[1] else {
        panic!()
    };
    let Command::Simple(s) = &mut a.first.commands[0] else {
        panic!()
    };
    s.args[0] = Arg::Flag("-rf".to_string());
    assert_eq!(effects(&t), Err(Reason::WritePathRunTime));
}

#[test]
fn the_relative_code_is_stable() {
    assert_eq!(Reason::WritePathRelative.code(), "write_path_relative");
    assert_eq!(Reason::WritePathRelative.kind(), Kind::Refused);
    assert_eq!(
        Reason::from_code("write_path_relative"),
        Some(Reason::WritePathRelative)
    );
    let at = |r: Reason| Reason::ALL.iter().position(|x| *x == r).unwrap();
    assert_eq!(
        at(Reason::WritePathRunTime) + 1,
        at(Reason::WritePathRelative)
    );
}

#[test]
fn a_relative_written_path_is_refused() {
    for (name, form) in FORMS.iter().chain(TREE_FORMS).chain(MOVE_FORMS) {
        for path in [
            "app.stamp",
            "etc/sudoers",
            "etc/sudoers.d/app",
            "etc/cron.d/app",
            "run/pezate/x",
            "./app.stamp",
            "srv/app/",
            "-",
        ] {
            let src = script(form, path);
            assert_eq!(reason(&src), Reason::WritePathRelative, "{name}: {src:?}");
        }
        // Through a variable, and one relative string among several.
        let src = format!("p=etc/pam.d/app\n{}", script(form, "\"$p\""));
        assert_eq!(reason(&src), Reason::WritePathRelative, "{name}: {src:?}");
        let src = format!("d=etc\n{}", script(form, "\"$d/sudoers\""));
        assert_eq!(reason(&src), Reason::WritePathRelative, "{name}: {src:?}");
        // The lists and `..` are asked first.
        let src = script(form, ".ssh/authorized_keys");
        assert_eq!(
            reason(&src),
            Reason::WriteToProtectedPath,
            "{name}: {src:?}"
        );
        let src = script(form, "../etc/app");
        assert_eq!(reason(&src), Reason::WritePathDotDot, "{name}: {src:?}");
    }
    let src = "for p in /srv/app/a app.b; do\n  touch -- \"$p\"\ndone\n";
    let e = parse(src.as_bytes()).unwrap_err();
    assert_eq!(
        (e.reason, e.pos.line, e.pos.column),
        (Reason::WritePathRelative, 2, 3)
    );
}

#[test]
fn relative_candidates_and_heads_are_refused() {
    for (name, form) in WRITERS {
        // An argument of a function.
        let src = writer(form, "\"$1\"", "f /srv/app/out\nf etc/sudoers\n");
        assert_eq!(reason(&src), Reason::WritePathRelative, "{name}: {src:?}");
        // A head: relative whatever is read at run time.
        let src = format!("{READ_NAME}{}", writer(form, "\"etc/$n\"", "f\n"));
        assert_eq!(reason(&src), Reason::WritePathRelative, "{name}: {src:?}");
        let src = format!("{READ_NAME}{}", writer(form, "\"$1\"", "f \"app-$n\"\n"));
        assert_eq!(reason(&src), Reason::WritePathRelative, "{name}: {src:?}");
    }
    assert_eq!(
        reason("f() {\n  rm -f -- \"$@\"\n}\nf /srv/app/out app.stamp\n"),
        Reason::WritePathRelative
    );
    assert_eq!(reason("touch -- .\n"), Reason::WritePathRelative);
    // A literal of a variable that is also set at run time.
    let src = "p=app.out\np=\"$(cat -- /srv/app/name)\"\ntouch -- \"$p\"\n";
    assert_eq!(reason(src), Reason::WritePathRelative);
}

#[test]
fn relative_destinations_are_unchecked() {
    for src in [
        "cp -- /srv/app/a b\n",
        "cp -rT -- /srv/app/a srv/b\n",
        "cp -a -- /srv/app/a etc\n",
        "mv -- /srv/app/a b\n",
        "mv -T -- /srv/app/a etc/app\n",
        "ln -s -- /srv/app/a link\n",
        "ln -sfT -- /srv/app/releases/2 current\n",
        "d=backup\ncp -- /srv/app/a \"$d/a\"\n",
        "for d in /srv/backup backup; do\n  cp -- /srv/app/a \"$d\"\ndone\n",
        "cat > out <<'EOF'\nx\nEOF\n",
        "tee -- etc/app.conf > /dev/null <<'EOF'\nx\nEOF\n",
    ] {
        assert_eq!(reason(src), Reason::DataPathUnchecked, "{src:?}");
    }
    // The lists are asked first.
    assert_eq!(
        reason("cp -- /srv/app/a .ssh/authorized_keys\n"),
        Reason::DataToCodePath
    );
    // A relative source of a copy is read, not written.
    assert!(parse(b"cp -- a /srv/app/a\n").is_ok());
    // The source of a move is written.
    assert_eq!(reason("mv -T -- a /srv/app/a\n"), Reason::WritePathRelative);
}

#[test]
fn the_empty_string_names_no_file() {
    // A variable that holds the empty string before it is set.
    let e = fx("f() {\n  local p=''\n  for p in \"$@\"; do\n    rm -f -- \"$p\"\n  done\n}\nf /srv/app/a\n");
    assert!(e.flags.contains(&Flag::DynamicPath));
    let e = fx("p=''\nfor p in /srv/app/a /srv/app/b; do\n  rm -rf -- \"$p\"\ndone\n");
    assert!(writes(&e, "") && writes(&e, "/srv/app/a"));
    assert!(e.flags.contains(&Flag::RelativePath));
    // What is built on it is judged as written.
    assert_eq!(
        reason("d=''\ntouch -- \"$d/etc/sudoers\"\n"),
        Reason::WriteToProtectedPath
    );
    assert_eq!(
        reason("d=''\ntouch -- \"${d}etc/app\"\n"),
        Reason::WritePathRelative
    );
    // As the destination of a copy or the target of a link it is not
    // an absolute path.
    for src in [
        "cp -- /srv/app/a ''\n",
        "ln -s -- /srv/app/a ''\n",
        "ln -s -- '' /srv/app/a\n",
    ] {
        assert_eq!(reason(src), Reason::DataPathUnchecked, "{src:?}");
    }
}

#[test]
fn effects_refuse_relative_paths_in_hand_built_trees() {
    let mut t = parse(b"mv -T -- /srv/a /srv/b\n").unwrap();
    v_set(&mut t, "srv/a");
    assert_eq!(effects(&t), Err(Reason::WritePathRelative));
    let mut t = parse(b"cp -T -- /srv/b /srv/a\n").unwrap();
    let Statement::List(a) = &mut t.body[0] else {
        panic!()
    };
    let Command::Simple(s) = &mut a.first.commands[0] else {
        panic!()
    };
    let n = s.args.len();
    s.args[n - 1] = Arg::Value(Value {
        parts: vec![Part::Lit("srv/a".to_string())],
    });
    assert_eq!(effects(&t), Err(Reason::DataPathUnchecked));
}
