// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use super::*;

const TEMPLATE: &str = include_str!("../../../packaging/polkit-1/pezate-config.rules.in");
const CONFIG: &str = "[allow]\nunits = [\"nginx.service\", \"getty@tty1.service\"]\n";

struct Fake {
    euid: u32,
    crash_on: Option<&'static str>,
    /// The `config_sha256` of the executor's answer; `None` for an
    /// answer with none. This fake executor always answers, runs no
    /// procedure and has no terminal (`tests_executor_restart.rs` has
    /// the other cases).
    executor: Option<&'static str>,
}

impl System for Fake {
    fn euid(&self) -> u32 {
        self.euid
    }
    fn now(&self) -> Option<u64> {
        Some(1_790_000_000)
    }
    fn before_rename(&self, name: &str) -> Result<(), Error> {
        if self.crash_on == Some(name) {
            Err(Error::new("crash"))
        } else {
            Ok(())
        }
    }
    fn executor_status(&self) -> Option<executor_restart::Status> {
        Some(executor_restart::Status {
            config_sha256: self.executor.map(str::to_string),
            running: false,
        })
    }
}

const ROOT: Fake = Fake {
    euid: 0,
    crash_on: None,
    executor: None,
};

fn ids() -> (u32, u32) {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata("/proc/self").unwrap();
    (m.uid(), m.gid())
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mkdir(p: &Path) {
    std::fs::create_dir_all(p).unwrap();
    chmod(p, 0o755);
}

fn put(p: &Path, content: &str) {
    std::fs::write(p, content).unwrap();
    chmod(p, 0o644);
}

struct Env {
    base: PathBuf,
    paths: Paths,
}

impl Env {
    fn new(tag: &str) -> Env {
        let base = std::env::temp_dir().join(format!("pezate-ca-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        mkdir(&base);
        for d in ["etc/pezate", "share", "rules.d", "needrestart"] {
            mkdir(&base.join(d));
        }
        put(&base.join("etc/pezate/pezate.toml"), CONFIG);
        put(&base.join("share/pezate-config.rules.in"), TEMPLATE);
        let (uid, gid) = ids();
        put(
            &base.join("group"),
            &format!("root:x:0:\npezate-notify:x:{gid}:\n"),
        );
        let s = |p: &str| base.join(p).to_str().unwrap().to_string();
        let paths = Paths {
            config_dir: s("etc/pezate"),
            config_name: "pezate.toml".to_string(),
            applied_name: "polkit-applied".to_string(),
            template_dir: s("share"),
            template_name: "pezate-config.rules.in".to_string(),
            rules_dir: s("rules.d"),
            rules_name: "50-pezate.rules".to_string(),
            healthcheck_dir: s("etc/pezate/healthcheck.d"),
            needrestart_dir: s("needrestart"),
            needrestart_name: "pezate.conf".to_string(),
            group_file: s("group"),
            passwd_file: s("passwd"),
            login_defs_file: s("login.defs"),
            owner: uid,
            group: gid,
        };
        Env { base, paths }
    }

    /// Write a health-check profile file, making the directory first.
    fn profile(&self, name: &str, text: &str) {
        let d = self.p("etc/pezate/healthcheck.d");
        if !d.exists() {
            mkdir(&d);
        }
        put(&d.join(format!("{name}.toml")), text);
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.base.join(rel)
    }

    fn run(&self, opts: Options) -> Result<Report, Error> {
        self.run_with(opts, &ROOT)
    }

    fn run_with(&self, opts: Options, sys: &Fake) -> Result<Report, Error> {
        let mut out = Vec::new();
        run(opts, &self.paths, sys, &mut out)
    }

    /// Every file below the base, with its content.
    fn snapshot(&self) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        fn walk(d: &Path, acc: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
            let mut entries: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.path());
            for e in entries {
                let ft = e.file_type().unwrap();
                if ft.is_dir() {
                    acc.push((e.path(), None));
                    walk(&e.path(), acc);
                } else if ft.is_file() {
                    acc.push((e.path(), Some(std::fs::read(e.path()).unwrap())));
                } else {
                    acc.push((e.path(), None));
                }
            }
        }
        let mut acc = Vec::new();
        walk(&self.base, &mut acc);
        acc
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn apply() -> Options {
    Options::default()
}

fn code(r: Result<Report, Error>) -> &'static str {
    r.unwrap_err().code
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// The JSON array assigned to `var <name> = ...;` in generated rules.
fn js_array(rules: &str, name: &str) -> Vec<String> {
    let prefix = format!("var {name} = ");
    let lines: Vec<&str> = rules
        .lines()
        .filter_map(|l| l.trim().strip_prefix(prefix.as_str()))
        .collect();
    assert_eq!(lines.len(), 1, "one assignment of {name}");
    let json = lines[0].strip_suffix(';').unwrap();
    serde_json::from_str(json).unwrap()
}

// --- command line -----------------------------------------------------

#[test]
fn arguments_are_checked() {
    let a = |v: &[&str]| -> Vec<OsString> { v.iter().map(OsString::from).collect() };
    assert_eq!(
        parse_args(&a(&[])).unwrap(),
        Command::Apply(Options::default())
    );
    assert_eq!(parse_args(&a(&["--help"])).unwrap(), Command::Help);
    assert_eq!(
        parse_args(&a(&["--needrestart-list-only", "--dry-run"])).unwrap(),
        Command::Apply(Options {
            dry_run: true,
            needrestart_list_only: true,
            only_if_unchanged: false,
        })
    );
    for bad in [
        &["--config-dir", "/tmp"][..],
        &["--dry-run", "--dry-run"],
        &["--help", "--dry-run"],
        &["-n"],
        &["apply"],
        &["--dry-run=yes"],
    ] {
        assert_eq!(parse_args(&a(bad)).unwrap_err().code, "usage", "{bad:?}");
    }
    assert_eq!(exit_code("usage"), 2);
}

#[test]
fn every_code_has_a_distinct_nonzero_status_group() {
    for (c, n) in CODES {
        assert!(*n >= 2, "{c}");
    }
    let mut names: Vec<&str> = CODES.iter().map(|(c, _)| *c).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), CODES.len());
}

// --- root -------------------------------------------------------------

#[test]
fn refuses_non_root_and_writes_nothing() {
    let e = Env::new("nonroot");
    let before = e.snapshot();
    let r = e.run_with(
        apply(),
        &Fake {
            euid: 1000,
            crash_on: None,
            executor: None,
        },
    );
    assert_eq!(code(r), "not_root");
    assert_eq!(exit_code("not_root"), 3);
    assert_eq!(e.snapshot(), before);
}

// --- template ---------------------------------------------------------

#[test]
fn shipped_template_has_this_builds_version() {
    assert_eq!(template::version(TEMPLATE).unwrap(), TEMPLATE_VERSION);
}

#[test]
fn template_version_mismatch_is_refused() {
    let t = TEMPLATE.replace("pezate-template-version: 3", "pezate-template-version: 4");
    assert_eq!(
        template::fill(&t, &[], &[]).unwrap_err().code,
        "template_version_mismatch"
    );
    let none = TEMPLATE.replace("pezate-template-version: 3", "version 3");
    assert_eq!(
        template::fill(&none, &[], &[]).unwrap_err().code,
        "template_no_version"
    );
    let twice = format!("{TEMPLATE}\n// pezate-template-version: 1\n");
    assert_eq!(
        template::fill(&twice, &[], &[]).unwrap_err().code,
        "template_no_version"
    );
    // Through the whole run as well.
    let e = Env::new("tver");
    put(&e.p("share/pezate-config.rules.in"), &t);
    assert_eq!(code(e.run(apply())), "template_version_mismatch");
    assert!(!e.p("rules.d/50-pezate.rules").exists());
}

#[test]
fn placeholder_missing_or_twice_is_refused() {
    let missing = TEMPLATE.replace(template::UNITS, "[]");
    let twice = TEMPLATE.replace(
        template::HEALTHCHECK_UNITS,
        &format!(
            "{} || {}",
            template::HEALTHCHECK_UNITS,
            template::HEALTHCHECK_UNITS
        ),
    );
    let units_twice = format!("{TEMPLATE}\nvar X = {};\n", template::UNITS);
    let stop_missing = TEMPLATE.replace(template::STOP_UNITS, "[]");
    let stop_twice = format!("{TEMPLATE}\nvar X = {};\n", template::STOP_UNITS);
    for t in [&missing, &twice, &units_twice, &stop_missing, &stop_twice] {
        assert_eq!(
            template::fill(t, &[], &[]).unwrap_err().code,
            "template_placeholder_count"
        );
    }
    let unknown = format!("{TEMPLATE}\nvar X = @PEZATE_OTHER@;\n");
    assert_eq!(
        template::fill(&unknown, &[], &[]).unwrap_err().code,
        "template_unknown_placeholder"
    );
}

#[test]
fn leftover_placeholder_is_refused() {
    // A valid unit name that spells a placeholder: it is not replaced
    // again (one pass), and the leftover check refuses the result.
    let sneaky = strings(&["x@PEZATE_HEALTHCHECK_UNITS@.service"]);
    pezate_plan_model::check_unit_name(&sneaky[0]).unwrap();
    assert_eq!(
        template::fill(TEMPLATE, &sneaky, &[]).unwrap_err().code,
        "leftover_placeholder"
    );
    let other = strings(&["a@PEZATE_X.service"]);
    assert_eq!(
        template::fill(TEMPLATE, &other, &[]).unwrap_err().code,
        "leftover_placeholder"
    );
}

#[test]
fn bad_characters_are_refused() {
    for bad in [
        "a\".service",
        "a'.service",
        "a\\.service",
        "a\n.service",
        "a\t.service",
        "a b.service",
        "a\u{7f}.service",
        "a\u{2028}.service",
    ] {
        assert!(template::check_chars(bad).is_err(), "{bad:?}");
        let r = template::fill(TEMPLATE, &strings(&[bad]), &[]);
        assert!(
            matches!(r.unwrap_err().code, "bad_unit_name" | "bad_value"),
            "{bad:?}"
        );
    }
    let long = format!("pezate-healthcheck@{}.service", "a".repeat(65));
    for bad in [
        "",
        "web",
        "pezate-healthcheck@.service",
        "pezate-healthcheck@-web.service",
        "pezate-healthcheck@Web.service",
        "pezate-healthcheck@w\".service",
        "pezate-healthcheck@w.x.service",
        "pezate-healthcheck-net@w/x.service",
        "pezate-healthcheck@web.socket",
        "pezate-healthcheck-netx@web.service",
        "pezate-rollback@web.service",
        "nginx.service",
        &long,
    ] {
        assert_eq!(
            template::fill(TEMPLATE, &[], &strings(&[bad]))
                .unwrap_err()
                .code,
            "bad_healthcheck_profile",
            "{bad:?}"
        );
    }
    // The configuration's own validation refuses them first.
    let e = Env::new("badchars");
    put(
        &e.p("etc/pezate/pezate.toml"),
        "[allow]\nunits = [\"a\\\"b.service\"]\n",
    );
    let err = e.run(apply()).unwrap_err();
    assert_eq!(err.code, "config_invalid");
    assert_eq!(err.detail, Some("bad_unit_name"));
    assert!(!e.p("rules.d/50-pezate.rules").exists());
}

#[test]
fn generated_rules_hold_exactly_the_configuration() {
    let units = strings(&["nginx.service", "getty@tty1.service"]);
    let profiles = strings(&[
        "pezate-healthcheck@web.service",
        "pezate-healthcheck-net@db_2.service",
    ]);
    let rules = template::fill(TEMPLATE, &units, &profiles).unwrap();
    assert!(!rules.contains("@PEZATE_"));
    assert_eq!(js_array(&rules, "ALLOWED_UNITS"), units);
    // getty@tty1 is a console login: restart and reload, never stop.
    let stop = strings(&["nginx.service"]);
    assert_eq!(js_array(&rules, "STOP_UNITS"), stop);
    assert_eq!(js_array(&rules, "HEALTHCHECK_UNITS"), profiles);
    // Only the three placeholders changed (replaced back on their own
    // lines: the comments hold example arrays too).
    let assign =
        |name: &str, v: &[String]| format!("var {name} = {};", serde_json::to_string(v).unwrap());
    let back = rules
        .replace(
            &assign("ALLOWED_UNITS", &units),
            &format!("var ALLOWED_UNITS = {};", template::UNITS),
        )
        .replace(
            &assign("STOP_UNITS", &stop),
            &format!("var STOP_UNITS = {};", template::STOP_UNITS),
        )
        .replace(
            &assign("HEALTHCHECK_UNITS", &profiles),
            &format!("var HEALTHCHECK_UNITS = {};", template::HEALTHCHECK_UNITS),
        );
    assert_eq!(back, TEMPLATE);
    // Empty lists are empty arrays.
    let empty = template::fill(TEMPLATE, &[], &[]).unwrap();
    assert!(js_array(&empty, "ALLOWED_UNITS").is_empty());
    assert!(js_array(&empty, "STOP_UNITS").is_empty());
    assert!(js_array(&empty, "HEALTHCHECK_UNITS").is_empty());
}

#[test]
fn protected_units_are_allowed_but_not_stop_units() {
    let units = strings(&[
        "nginx.service",
        "ssh.service",
        "sshd.service",
        "ssh.socket",
        "nftables.service",
        "firewalld.service",
        "NetworkManager.service",
        "getty@tty1.service",
        "autovt@tty2.service",
        "serial-getty@ttyS0.service",
        "sshd@1-10.0.0.1:22-10.0.0.2:5000.service",
        "postgresql.service",
        "php8.2-fpm.service",
    ]);
    let rules = template::fill(TEMPLATE, &units, &[]).unwrap();
    // Restart and reload: every allowed unit, in its order.
    assert_eq!(js_array(&rules, "ALLOWED_UNITS"), units);
    // Stop: only the units that are not protected, in their order.
    let want = strings(&["nginx.service", "postgresql.service", "php8.2-fpm.service"]);
    assert_eq!(js_array(&rules, "STOP_UNITS"), want);
    assert_eq!(template::stop_units(&units), want);
}

#[test]
fn stop_units_follow_the_executors_function() {
    // The split is exactly is_protected_stop_unit, including its case
    // folding (systemd names are case-sensitive, but a near-miss of a
    // protected name is kept out of the stop list rather than let
    // through) and its template matching.
    let units = strings(&[
        "SSH.service",
        "Getty@tty3.service",
        "getty@.service",
        "ssh.timer",
        "sshd-keygen.service",
        "nftables-extra.service",
        "mygetty@tty1.service",
    ]);
    let stop = template::stop_units(&units);
    for u in &units {
        assert_eq!(
            stop.contains(u),
            !pezate_unit_policy::is_protected_stop_unit(u),
            "{u}"
        );
    }
    assert_eq!(
        stop,
        strings(&[
            "ssh.timer",
            "sshd-keygen.service",
            "nftables-extra.service",
            "mygetty@tty1.service",
        ])
    );
}

#[test]
fn short_unit_names_never_reach_the_rules() {
    // polkit compares the unit name exactly (`ALLOWED_UNITS.indexOf`), so
    // the generated lists must hold full names only. A short name (one
    // that systemctl would complete with `unit_full_name`) is refused,
    // alone or next to its own full name, and is never written in place
    // of it.
    for short in [
        "nginx",
        "ssh",
        "sshd",
        "getty@tty1",
        "app.b",
        "nginx.Service",
    ] {
        let full = pezate_unit_policy::unit_full_name(short);
        assert_ne!(full, short, "{short:?}");
        assert!(
            pezate_plan_model::check_unit_name(short).is_err(),
            "{short:?}"
        );
        for units in [
            vec![short],
            vec!["nginx.service", short],
            vec![short, &full],
        ] {
            assert_eq!(
                template::fill(TEMPLATE, &strings(&units), &[])
                    .unwrap_err()
                    .code,
                "bad_unit_name",
                "{units:?}"
            );
        }
        // From the configuration file: refused before any rules exist.
        let e = Env::new("shortname");
        put(
            &e.p("etc/pezate/pezate.toml"),
            &format!("[allow]\nunits = [\"nginx.service\", \"{short}\"]\n"),
        );
        let err = e.run(apply()).unwrap_err();
        assert_eq!(err.code, "config_invalid", "{short:?}");
        assert_eq!(err.detail, Some("bad_unit_name"), "{short:?}");
        assert!(!e.p("rules.d/50-pezate.rules").exists(), "{short:?}");
    }
    // A health-check unit without its suffix is refused too.
    for short in ["pezate-healthcheck@web", "pezate-healthcheck-net@db"] {
        assert!(
            template::fill(TEMPLATE, &[], &strings(&[short])).is_err(),
            "{short:?}"
        );
    }
}

#[test]
fn the_lists_judge_a_unit_and_its_short_name_the_same() {
    // Every name the rules can hold is already its own full name, so
    // completing it changes nothing ...
    for u in [
        "nginx.service",
        "ssh.socket",
        "apt-daily.timer",
        "x.path",
        "a.target",
        "a.mount.service",
        "a.target.service",
        "getty@tty1.service",
    ] {
        pezate_plan_model::check_unit_name(u).unwrap();
        assert_eq!(pezate_unit_policy::unit_full_name(u), u, "{u}");
    }
    // ... and the stop split gives a service the same answer under its
    // short name and its full name, whether it is protected or not.
    let units = strings(&[
        "nginx.service",
        "ssh.service",
        "sshd.service",
        "SSH.service",
        "getty@tty1.service",
        "openvpn.service",
        "NetworkManager.service",
        "postgresql.service",
        "mygetty@tty1.service",
        "sshd-keygen.service",
    ]);
    let rules = template::fill(TEMPLATE, &units, &[]).unwrap();
    let allowed = js_array(&rules, "ALLOWED_UNITS");
    let stop = js_array(&rules, "STOP_UNITS");
    assert_eq!(allowed, units);
    for u in &units {
        let short = u.strip_suffix(".service").unwrap();
        assert_eq!(pezate_unit_policy::unit_full_name(short), *u, "{u}");
        let protected = pezate_unit_policy::is_protected_stop_unit(u);
        assert_eq!(
            pezate_unit_policy::is_protected_stop_unit(short),
            protected,
            "{u}"
        );
        assert_eq!(stop.contains(u), !protected, "{u}");
        // The short name itself is in neither list.
        assert!(!allowed.iter().any(|a| a == short), "{u}");
        assert!(!stop.iter().any(|a| a == short), "{u}");
    }
    assert_eq!(
        stop,
        strings(&[
            "nginx.service",
            "postgresql.service",
            "mygetty@tty1.service",
            "sshd-keygen.service",
        ])
    );
}

#[test]
fn no_entry_of_the_protected_list_reaches_the_stop_list() {
    // Every entry, a template entry as an instance and as the template,
    // put into allow.units: all of them in ALLOWED_UNITS, none in
    // STOP_UNITS.
    let mut units = Vec::new();
    for e in pezate_unit_policy::PROTECTED_STOP_UNITS {
        match e.split_once(pezate_unit_policy::PROTECTED_TEMPLATE_MARK) {
            Some((name, ty)) => {
                units.push(format!("{name}@x1.{ty}"));
                units.push(format!("{name}@.{ty}"));
            }
            None => units.push(e.to_string()),
        }
    }
    let rules = template::fill(TEMPLATE, &units, &[]).unwrap();
    assert_eq!(js_array(&rules, "ALLOWED_UNITS"), units);
    assert!(js_array(&rules, "STOP_UNITS").is_empty());
}

#[test]
fn template_code_holds_no_copy_of_the_protected_list() {
    // The names and their matching live only in Rust: no entry (a
    // template entry as its `name@`) and no lowercasing or template matching in the
    // template's code (its comments may give examples).
    let code: String = TEMPLATE
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for e in pezate_unit_policy::PROTECTED_STOP_UNITS {
        let name = match e.split_once(pezate_unit_policy::PROTECTED_TEMPLATE_MARK) {
            Some((name, _)) => format!("{name}@"),
            None => e.to_string(),
        };
        assert!(!code.contains(&name), "{e}");
    }
    for never in [
        pezate_unit_policy::PROTECTED_TEMPLATE_MARK,
        "toLowerCase",
        "startsWith",
        "endsWith",
        "match(",
        "RegExp",
    ] {
        assert!(!code.contains(never), "{never}");
    }
    // stop is granted only through STOP_UNITS.
    assert!(code.contains("verb === \"stop\" && STOP_UNITS.indexOf(unit) >= 0"));
    assert!(code.contains("var UNIT_VERBS = [\"restart\", \"reload\"];"));
    assert_eq!(code.matches("\"stop\"").count(), 1);
}

// --- writing ----------------------------------------------------------

#[test]
fn writes_rules_and_record_with_matching_hashes() {
    let e = Env::new("good");
    let report = e.run(apply()).unwrap();
    let rules = std::fs::read(e.p("rules.d/50-pezate.rules")).unwrap();
    let record = std::fs::read(e.p("etc/pezate/polkit-applied")).unwrap();
    let rules_text = String::from_utf8(rules.clone()).unwrap();
    assert_eq!(
        js_array(&rules_text, "ALLOWED_UNITS"),
        strings(&["nginx.service", "getty@tty1.service"])
    );
    assert_eq!(
        js_array(&rules_text, "STOP_UNITS"),
        strings(&["nginx.service"])
    );
    assert!(js_array(&rules_text, "HEALTHCHECK_UNITS").is_empty());
    let a = PolkitApplied::parse(&record).unwrap();
    assert_eq!(a, report.applied);
    assert_eq!(a.template_version, TEMPLATE_VERSION);
    assert_eq!(a.rules_sha256, pezate_plan_model::hash_bytes(&rules));
    let cfg = pezate_config::parse(CONFIG.as_bytes()).unwrap();
    assert_eq!(
        a.rules_input_sha256,
        pezate_config::applied::rules_input_sha256(&cfg).unwrap()
    );
    assert_eq!(
        a.config_input_sha256,
        pezate_config::applied::config_input_sha256(&cfg).unwrap()
    );
    // The recorded rules input holds exactly the stop list filled in.
    let filled = pezate_config::applied::rules_input(
        &cfg.allow.units,
        &js_array(&rules_text, "STOP_UNITS"),
        &[],
    )
    .unwrap();
    assert_eq!(
        a.rules_input_sha256,
        pezate_plan_model::hash_bytes(filled.as_bytes())
    );
    assert_eq!(a.applied_at, 1_790_000_000);
    assert!(a.matches(&cfg));
    // A comment and an unrelated setting do not need a new apply.
    let edited = format!("# edited\n{CONFIG}packages = [\"nginx\"]\n");
    assert!(a.matches(&pezate_config::parse(edited.as_bytes()).unwrap()));
    for f in ["rules.d/50-pezate.rules", "etc/pezate/polkit-applied"] {
        let mode = std::fs::metadata(e.p(f)).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o644, "{f}");
    }
    // No temporary file is left, and no needrestart file without the flag.
    assert_eq!(std::fs::read_dir(e.p("rules.d")).unwrap().count(), 1);
    assert_eq!(std::fs::read_dir(e.p("needrestart")).unwrap().count(), 0);
    // A second run replaces the files.
    put(&e.p("etc/pezate/pezate.toml"), "[allow]\nunits = []\n");
    let again = e.run(apply()).unwrap();
    let rules = std::fs::read_to_string(e.p("rules.d/50-pezate.rules")).unwrap();
    assert!(js_array(&rules, "ALLOWED_UNITS").is_empty());
    assert!(!again.applied.matches(&cfg));
}

#[test]
fn symlink_target_is_refused() {
    let e = Env::new("symlink");
    put(&e.p("elsewhere"), "old");
    symlink(e.p("elsewhere"), e.p("rules.d/50-pezate.rules")).unwrap();
    assert_eq!(code(e.run(apply())), "target_is_symlink");
    assert_eq!(std::fs::read_to_string(e.p("elsewhere")).unwrap(), "old");
    assert!(!e.p("etc/pezate/polkit-applied").exists());
    // The same for the record, and for a link at a directory.
    let e = Env::new("symlink2");
    symlink(e.p("elsewhere"), e.p("etc/pezate/polkit-applied")).unwrap();
    assert_eq!(code(e.run(apply())), "target_is_symlink");
    assert!(!e.p("rules.d/50-pezate.rules").exists());
    let e = Env::new("symlink3");
    std::fs::remove_dir(e.p("rules.d")).unwrap();
    mkdir(&e.p("real.d"));
    symlink(e.p("real.d"), e.p("rules.d")).unwrap();
    assert_eq!(code(e.run(apply())), "link_in_path");
    assert_eq!(std::fs::read_dir(e.p("real.d")).unwrap().count(), 0);
}

#[test]
fn non_regular_target_is_refused() {
    let e = Env::new("nonreg");
    mkdir(&e.p("rules.d/50-pezate.rules"));
    assert_eq!(code(e.run(apply())), "target_not_regular");
    assert!(!e.p("etc/pezate/polkit-applied").exists());
}

/// The applied record for [`CONFIG`] at the test clock, byte for byte as
/// release 0.5.0 writes it (format 2; the format string of its
/// `PolkitApplied::render`, with the values of its own code for this
/// input).
const GOLDEN_RECORD_0_5_0: &str = "pezate-polkit-applied: 2\n\
     template-version: 3\n\
     rules-input-sha256: @RULES_INPUT@\n\
     config-input-sha256: @CONFIG_INPUT@\n\
     rules-sha256: @RULES@\n\
     applied-at: 1790000000\n";

/// The output of a write, line by line as release 0.5.0 prints it (its
/// `write_prepared`: the two paths, the hash of the rules, its reload
/// hint and its executor hint, as literals).
fn golden_output_0_5_0(e: &Env, rules_sha256: &str) -> String {
    format!(
        "wrote {}\n\
         wrote {}\n\
         rules {rules_sha256}\n\
         if polkit does not pick up the new rules by itself, reload it: systemctl reload \
         polkit (or restart it if reload is not supported)\n",
        e.p("rules.d/50-pezate.rules").to_str().unwrap(),
        e.p("etc/pezate/polkit-applied").to_str().unwrap(),
    )
}

/// A root-owned rules directory, as on Ubuntu (`root:<polkitd group>
/// 0750`, here the test's own group) and with 0755: the record and the
/// output are exactly those of release 0.5.0 (format 2, no
/// `rules-dir-owner` line), so that release can still read the record.
/// (Release 0.5.0 also always ended with a line on the executor's
/// restart; it is now printed only when the executor is stale, which
/// the executor's answer here, with no hash, does not say.)
#[test]
fn rules_dir_root_shape_writes_the_format_2_record_of_0_5_0() {
    for (tag, mode) in [("rd-root-0750", 0o750), ("rd-root-0755", 0o755)] {
        let e = Env::new(tag);
        chmod(&e.p("rules.d"), mode);
        let mut out = Vec::new();
        let report = run(apply(), &e.paths, &ROOT, &mut out).unwrap();
        assert_eq!(report.applied.rules_dir_owner, None, "{mode:o}");

        let rules = std::fs::read(e.p("rules.d/50-pezate.rules")).unwrap();
        let rules_sha256 = pezate_plan_model::hash_bytes(&rules);
        let cfg = pezate_config::parse(CONFIG.as_bytes()).unwrap();
        let golden = GOLDEN_RECORD_0_5_0
            .replace(
                "@RULES_INPUT@",
                &pezate_config::applied::rules_input_sha256(&cfg).unwrap(),
            )
            .replace(
                "@CONFIG_INPUT@",
                &pezate_config::applied::config_input_sha256(&cfg).unwrap(),
            )
            .replace("@RULES@", &rules_sha256);
        let bytes = std::fs::read(e.p("etc/pezate/polkit-applied")).unwrap();
        assert_eq!(String::from_utf8(bytes).unwrap(), golden, "{mode:o}");
        assert!(!golden.contains('@'));
        assert_eq!(record(&e), report.applied);

        let out = String::from_utf8(out).unwrap();
        assert_eq!(out, golden_output_0_5_0(&e, &rules_sha256), "{mode:o}");
        assert!(!out.contains("rules-dir-owner"));

        // A dry run shows the same record, without the line either.
        let dry = Options {
            dry_run: true,
            ..apply()
        };
        let mut out = Vec::new();
        run(dry, &e.paths, &ROOT, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains(&format!("\n{golden}=== ")), "{mode:o}");
        assert!(!out.contains("rules-dir-owner"));
    }
}

/// The record and the output keep the shape only for a polkitd-owned
/// rules directory (Debian 12): format 3 and the `rules-dir-owner:
/// polkitd` line after the hash of the rules. (A test cannot make a
/// directory owned by another uid, so the shape is set on what
/// [`prepare`] made.)
#[test]
fn rules_dir_polkitd_shape_is_recorded_and_printed() {
    use pezate_config::applied::RulesDirOwner;
    assert_eq!(recorded_rules_dir_owner(RulesDirOwner::Root), None);
    assert_eq!(
        recorded_rules_dir_owner(RulesDirOwner::Polkitd),
        Some(RulesDirOwner::Polkitd)
    );

    let e = Env::new("rd-polkitd");
    let cfg = pezate_config::parse(CONFIG.as_bytes()).unwrap();
    let config_dir = fsio::open_dir(&e.paths.config_dir, e.paths.owner).unwrap();
    let mut p = prepare(&cfg, apply(), &e.paths, &config_dir, 1_790_000_000).unwrap();
    p.applied.rules_dir_owner = recorded_rules_dir_owner(RulesDirOwner::Polkitd);
    p.outputs[1].content = p.applied.render();
    let mut out = Vec::new();
    write_prepared(
        &p,
        &config_dir,
        &e.paths,
        &ROOT,
        &mut out,
        "sha256:x",
        false,
    )
    .unwrap();

    let text = std::fs::read_to_string(e.p("etc/pezate/polkit-applied")).unwrap();
    assert!(text.starts_with("pezate-polkit-applied: 3\n"));
    assert!(text.ends_with("\nrules-dir-owner: polkitd\n"));
    assert_eq!(record(&e), p.applied);
    let out = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.starts_with("rules sha256:"))
        .unwrap();
    assert_eq!(lines[at + 1], format!("{RULES_DIR_OWNER_LINE}polkitd"));
    assert_eq!(lines[at + 1], "rules-dir-owner: polkitd");
    assert_eq!(lines[at + 2], RELOAD_HINT);
}

/// A record of format 3 with either shape, as a newer release wrote it,
/// is still read and accepted by `--only-if-unchanged`.
#[test]
fn a_format_3_record_is_still_read() {
    use pezate_config::applied::RulesDirOwner;
    for owner in [RulesDirOwner::Root, RulesDirOwner::Polkitd] {
        let e = Env::new("rd-read3");
        e.run(apply()).unwrap();
        let three = PolkitApplied {
            rules_dir_owner: Some(owner),
            ..record(&e)
        };
        put(&e.p("etc/pezate/polkit-applied"), &three.render());
        assert_eq!(record(&e), three);
        let again = Options {
            only_if_unchanged: true,
            ..apply()
        };
        e.run(again).unwrap();
        // Rewritten by this release: format 2 for the root-owned test
        // directory.
        assert_eq!(record(&e).rules_dir_owner, None);
    }
}

/// A rules directory writable by its group is refused with the code of
/// this place, and nothing is written.
#[test]
fn rules_dir_group_writable_is_refused_with_its_own_code() {
    for mode in [0o770, 0o757] {
        let e = Env::new("rd-0770");
        chmod(&e.p("rules.d"), mode);
        let before = e.snapshot();
        let err = e.run(apply()).unwrap_err();
        assert_eq!(err.code, "rules_dir_wrong_mode", "{mode:o}");
        assert_eq!(err.exit_code(), 6);
        assert_eq!(e.snapshot(), before);
        chmod(&e.p("rules.d"), 0o755);
    }
}

/// The parent of the rules directory (`/etc/polkit-1`) must not be
/// writable by group or others.
#[test]
fn polkit_dir_group_writable_is_refused_with_its_own_code() {
    for mode in [0o775, 0o757] {
        let e = Env::new("rd-parent");
        chmod(&e.base, mode);
        let before = e.snapshot();
        let err = e.run(apply()).unwrap_err();
        chmod(&e.base, 0o755);
        assert_eq!(err.code, "polkit_dir_writable_by_others", "{mode:o}");
        assert_eq!(err.exit_code(), 6);
        assert_eq!(e.snapshot(), before);
    }
}

/// A link for the rules directory is still refused as a link.
#[test]
fn rules_dir_link_is_refused() {
    let e = Env::new("rd-link");
    std::fs::rename(e.p("rules.d"), e.p("rules.real")).unwrap();
    symlink(e.p("rules.real"), e.p("rules.d")).unwrap();
    assert_eq!(code(e.run(apply())), "link_in_path");
    assert!(!e.p("etc/pezate/polkit-applied").exists());
}

#[test]
fn missing_rules_dir_is_refused_not_created() {
    let e = Env::new("nodir");
    std::fs::remove_dir(e.p("rules.d")).unwrap();
    assert_eq!(code(e.run(apply())), "rules_dir_missing");
    assert!(!e.p("rules.d").exists());
    assert!(!e.p("etc/pezate/polkit-applied").exists());
}

#[test]
fn inputs_must_be_owned_and_not_writable_by_others() {
    let e = Env::new("owner");
    chmod(&e.p("etc/pezate/pezate.toml"), 0o666);
    assert_eq!(code(e.run(apply())), "writable_by_others");
    chmod(&e.p("etc/pezate/pezate.toml"), 0o644);
    chmod(&e.p("rules.d"), 0o777);
    // The rules directory has its own code (see rules_dir).
    assert_eq!(code(e.run(apply())), "rules_dir_wrong_mode");
    chmod(&e.p("rules.d"), 0o755);
    let mut paths = e.paths.clone();
    paths.owner += 1;
    let mut out = Vec::new();
    assert_eq!(
        run(apply(), &paths, &ROOT, &mut out).unwrap_err().code,
        "wrong_owner"
    );
    std::fs::remove_file(e.p("etc/pezate/pezate.toml")).unwrap();
    assert_eq!(code(e.run(apply())), "config_not_found");
    symlink(
        e.p("share/pezate-config.rules.in"),
        e.p("etc/pezate/pezate.toml"),
    )
    .unwrap();
    assert_eq!(code(e.run(apply())), "link_in_path");
}

#[test]
fn crash_before_rename_leaves_the_old_file() {
    let e = Env::new("crash");
    put(&e.p("rules.d/50-pezate.rules"), "old rules\n");
    put(&e.p("etc/pezate/polkit-applied"), "old record\n");
    let r = e.run_with(
        apply(),
        &Fake {
            euid: 0,
            crash_on: Some("50-pezate.rules"),
            executor: None,
        },
    );
    assert_eq!(code(r), "crash");
    assert_eq!(
        std::fs::read_to_string(e.p("rules.d/50-pezate.rules")).unwrap(),
        "old rules\n"
    );
    assert_eq!(
        std::fs::read_to_string(e.p("etc/pezate/polkit-applied")).unwrap(),
        "old record\n"
    );
    // The temporary file is gone.
    assert_eq!(std::fs::read_dir(e.p("rules.d")).unwrap().count(), 1);
    // A crash at the record: new rules, old record, which the executor
    // sees as "not applied" and so starts nothing new.
    let r = e.run_with(
        apply(),
        &Fake {
            euid: 0,
            crash_on: Some("polkit-applied"),
            executor: None,
        },
    );
    assert_eq!(code(r), "crash");
    assert_ne!(
        std::fs::read_to_string(e.p("rules.d/50-pezate.rules")).unwrap(),
        "old rules\n"
    );
    let rec = std::fs::read(e.p("etc/pezate/polkit-applied")).unwrap();
    assert!(PolkitApplied::parse(&rec).is_err());
}

#[test]
fn dry_run_writes_nothing() {
    let e = Env::new("dry");
    let before = e.snapshot();
    let mut out = Vec::new();
    let opts = Options {
        dry_run: true,
        needrestart_list_only: true,
        only_if_unchanged: false,
    };
    let report = run(opts, &e.paths, &ROOT, &mut out).unwrap();
    assert_eq!(e.snapshot(), before);
    let text = String::from_utf8(out).unwrap();
    assert_eq!(report.outputs.len(), 3);
    for o in &report.outputs {
        assert!(text.contains(&format!("would write {}", o.path)));
        assert!(text.contains(&o.content));
    }
    assert!(text.contains("nothing was changed"));
    // Dry run still checks the targets.
    std::fs::remove_dir(e.p("rules.d")).unwrap();
    assert_eq!(code(e.run(opts)), "rules_dir_missing");
}

#[test]
fn needrestart_file_only_when_asked() {
    let e = Env::new("nr");
    e.run(Options {
        dry_run: false,
        needrestart_list_only: true,
        only_if_unchanged: false,
    })
    .unwrap();
    let conf = std::fs::read_to_string(e.p("needrestart/pezate.conf")).unwrap();
    assert_eq!(conf, NEEDRESTART_CONF);
    let code_lines: Vec<&str> = conf
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
        .collect();
    assert_eq!(code_lines, ["$nrconf{restart} = 'l';"]);
    assert!(conf.is_ascii());
    let mode = std::fs::metadata(e.p("needrestart/pezate.conf"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o644);
    // Missing needrestart: refused, and nothing is written at all.
    let e = Env::new("nr2");
    std::fs::remove_dir(e.p("needrestart")).unwrap();
    let r = e.run(Options {
        dry_run: false,
        needrestart_list_only: true,
        only_if_unchanged: false,
    });
    assert_eq!(code(r), "needrestart_not_installed");
    assert!(!e.p("rules.d/50-pezate.rules").exists());
    assert!(!e.p("needrestart").exists());
}

/// pezate.toml never holds a secret, whatever its mode: the old way
/// (a 0640 file) is gone, and the refusal names the code.
#[test]
fn a_secret_in_the_configuration_is_refused_like_the_executor() {
    let e = Env::new("secret");
    put(
        &e.p("etc/pezate/pezate.toml"),
        "[notify]\nslack_webhook = \"https://hooks.example.invalid/x\"\n",
    );
    let before = e.snapshot();
    assert_eq!(
        e.run(apply()).unwrap_err(),
        Error {
            code: "config_invalid",
            detail: Some("secret_in_config"),
            field: Some("notify.slack_webhook"),
            profile: None,
        }
    );
    chmod(&e.p("etc/pezate/pezate.toml"), 0o640);
    assert_eq!(
        e.run(apply()).unwrap_err().detail,
        Some("config_not_world_readable")
    );
    assert_eq!(e.snapshot(), before, "nothing written");
}

/// Design 6.2-7: the old key `snapshot.allow_without_snapshot` is
/// `replaced_key`, whatever its value, and nothing is written; the
/// refusal keeps the codes first and adds the hint that names
/// `backend = "none"`.
#[test]
fn a_replaced_key_is_refused_with_the_hint() {
    for v in ["true", "false"] {
        let e = Env::new(&format!("replaced-{v}"));
        put(
            &e.p("etc/pezate/pezate.toml"),
            &format!("[snapshot]\nallow_without_snapshot = {v}\n"),
        );
        let before = e.snapshot();
        let err = e.run(apply()).unwrap_err();
        assert_eq!(
            err,
            Error {
                code: "config_invalid",
                detail: Some("replaced_key"),
                field: Some("snapshot.allow_without_snapshot"),
                profile: None,
            }
        );
        assert_eq!(
            format!("refused: {err}"),
            format!(
                "refused: config_invalid (replaced_key, snapshot.allow_without_snapshot): {}",
                pezate_config::REPLACED_KEYS[0].1
            )
        );
        assert!(err.to_string().contains("backend = \"none\""));
        assert_eq!(e.snapshot(), before, "nothing written");
    }
    // Without a hint, the output is as before.
    let plain = Error {
        code: "config_invalid",
        detail: Some("bad_toml"),
        field: None,
        profile: None,
    };
    assert_eq!(plain.to_string(), "config_invalid (bad_toml)");
    assert_eq!(Error::new("not_root").to_string(), "not_root");
    // A detail of another code is not read as a configuration code.
    let other = Error {
        code: "healthcheck_profile_invalid",
        detail: Some("replaced_key"),
        field: Some("snapshot.allow_without_snapshot"),
        profile: None,
    };
    assert_eq!(other.config_hint(), None);
}

/// A mode group or others cannot read is refused before anything is
/// generated, as the executor refuses to start with it.
#[test]
fn a_configuration_others_cannot_read_is_refused() {
    for mode in [0o640, 0o600, 0o604, 0o400] {
        let e = Env::new("mode");
        chmod(&e.p("etc/pezate/pezate.toml"), mode);
        let before = e.snapshot();
        let r = e.run(apply());
        assert_eq!(
            r.unwrap_err(),
            Error {
                code: "config_invalid",
                detail: Some(CONFIG_NOT_WORLD_READABLE),
                field: None,
                profile: None,
            },
            "{mode:o}"
        );
        assert_eq!(e.snapshot(), before, "{mode:o}: nothing written");
    }
    for mode in [0o644, 0o444] {
        let e = Env::new("mode-ok");
        chmod(&e.p("etc/pezate/pezate.toml"), mode);
        assert!(e.run(apply()).is_ok(), "{mode:o}");
    }
}

#[test]
fn a_refused_unit_is_refused_before_anything_is_written() {
    for unit in [
        "systemd-journald.service",
        "dbus.socket",
        "auditd.service",
        "pezated-exec.service",
    ] {
        let e = Env::new("refunit");
        put(
            &e.p("etc/pezate/pezate.toml"),
            &format!("[allow]\nunits = [\"nginx.service\", \"{unit}\"]\n"),
        );
        let before = e.snapshot();
        for opts in [
            apply(),
            Options {
                dry_run: true,
                needrestart_list_only: false,
                only_if_unchanged: false,
            },
            Options {
                dry_run: false,
                needrestart_list_only: true,
                only_if_unchanged: false,
            },
        ] {
            let r = e.run(opts);
            assert_eq!(
                r.unwrap_err(),
                Error {
                    code: "config_invalid",
                    detail: Some("unit_refused"),
                    field: Some("allow.units"),
                    profile: None,
                },
                "{unit}"
            );
            assert_eq!(e.snapshot(), before, "{unit}: nothing is written");
        }
    }
}

#[test]
fn a_write_ends_with_the_reload_hint_and_a_dry_run_does_not() {
    let e = Env::new("hint");
    let mut out = Vec::new();
    run(apply(), &e.paths, &ROOT, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    // The executor's answer has no hash: the reload hint is last, and
    // nothing is said about the executor (not known to be stale).
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[lines.len() - 1], RELOAD_HINT);
    assert!(!text.contains(EXECUTOR_RESTART_LINE));
    let mut out = Vec::new();
    let dry = Options {
        dry_run: true,
        needrestart_list_only: false,
        only_if_unchanged: false,
    };
    run(dry, &e.paths, &ROOT, &mut out).unwrap();
    assert!(!String::from_utf8(out).unwrap().contains(RELOAD_HINT));
}

/// After a write, the restart line is printed last exactly when the
/// executor loaded another configuration than the one on disk (the
/// condition of `executor_config_stale` in `pezate status`); never with
/// `--dry-run`.
#[test]
fn the_restart_line_follows_a_write_when_the_executor_is_stale() {
    assert_eq!(
        EXECUTOR_RESTART_LINE,
        "The executor still uses the previous settings. When no procedure is running \
         (pezate status), run: sudo systemctl restart pezated-exec"
    );
    assert!(EXECUTOR_RESTART_LINE.is_ascii());
    let e = Env::new("restart-line");
    let current = pezate_plan_model::config_hash::sha256(CONFIG.as_bytes());
    let older = pezate_plan_model::config_hash::sha256(b"[allow]\n");
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    let with = |executor: Option<&'static str>, opts: Options| {
        let mut out = Vec::new();
        let sys = Fake {
            euid: 0,
            crash_on: None,
            executor,
        };
        run(opts, &e.paths, &sys, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    // Stale: the line is last, after the reload hint.
    let text = with(Some(leak(older.clone())), apply());
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[lines.len() - 2], RELOAD_HINT);
    assert_eq!(lines[lines.len() - 1], EXECUTOR_RESTART_LINE);
    // The same configuration, a hash of another form, or an answer
    // with no hash: not stale, no line.
    for executor in [Some(leak(current.clone())), Some("sha256:x"), None] {
        let text = with(executor, apply());
        assert!(!text.contains(EXECUTOR_RESTART_LINE), "{executor:?}");
        assert!(text.ends_with(&format!("{RELOAD_HINT}\n")), "{executor:?}");
    }
    // A dry run writes nothing and says nothing of the executor.
    let dry = Options {
        dry_run: true,
        needrestart_list_only: false,
        only_if_unchanged: false,
    };
    assert!(!with(Some(leak(older)), dry).contains(EXECUTOR_RESTART_LINE));
    // The rule itself, as pezate status's.
    assert_eq!(executor_line(None, &current), None);
    assert_eq!(executor_line(Some(&current), &current), None);
    let other = pezate_plan_model::config_hash::sha256(b"");
    assert_eq!(
        executor_line(Some(&other), &current),
        Some(EXECUTOR_RESTART_LINE)
    );
}

/// The restart line is in the six tables, keeping the command and
/// `pezate status`.
#[test]
fn the_restart_line_is_translated() {
    use pezate_i18n::Lang;
    for lang in [Lang::Zh, Lang::Fr, Lang::De, Lang::Es, Lang::Ja, Lang::Ko] {
        let t = crate::setup_texts::shown(lang, EXECUTOR_RESTART_LINE);
        assert_ne!(t, EXECUTOR_RESTART_LINE, "{lang:?}");
        assert!(
            t.contains("(pezate status)") || t.contains("pezate status"),
            "{lang:?}"
        );
        assert!(
            t.ends_with("sudo systemctl restart pezated-exec"),
            "{lang:?}: {t}"
        );
    }
}

/// The request, the socket and the answer's limit are pezate-ipc's own;
/// only a well-formed version 1 answer gives a status, and only a hash
/// of the right form is kept from it.
#[test]
fn the_status_request_is_the_executors_and_only_its_hash_is_read() {
    use executor_restart::{status_of_answer, Status};
    let config_sha256_of_status =
        |answer: &[u8]| status_of_answer(answer).and_then(|s| s.config_sha256);
    let want = pezate_ipc::encode_request(&pezate_ipc::AdminRequest::Status {}).unwrap();
    assert_eq!(STATUS_REQUEST, &want[..]);
    assert_eq!(EXECUTOR_ADMIN_SOCKET, pezate_ipc::ADMIN_SOCKET);
    assert_eq!(MAX_STATUS_ANSWER, pezate_ipc::MAX_RESPONSE);
    let h = pezate_plan_model::config_hash::sha256(b"x");
    let ok = format!(r#"{{"v":1,"ok":true,"result":{{"config_sha256":"{h}","paused":false}}}}"#);
    assert_eq!(
        config_sha256_of_status(format!("{ok}\n").as_bytes()),
        Some(h.clone())
    );
    for bad in [
        String::new(),
        "not json".to_string(),
        ok.replace(r#""v":1"#, r#""v":2"#),
        ok.replace(r#""ok":true"#, r#""ok":false"#),
        ok.replace(&h, "sha256:x"),
        ok.replace(r#""config_sha256""#, r#""other""#),
        r#"{"v":1,"ok":false,"error":{"code":"executor_busy","detail":""}}"#.to_string(),
    ] {
        assert_eq!(config_sha256_of_status(bad.as_bytes()), None, "{bad}");
    }
    let long = vec![b' '; MAX_STATUS_ANSWER + 1];
    assert_eq!(config_sha256_of_status(&long), None);
    // Whether a procedure is running or rolling back is the answer's
    // `running`: there and not null. Its value is not read.
    let status = |text: &str| status_of_answer(text.as_bytes());
    let idle = Status {
        config_sha256: Some(h.clone()),
        running: false,
    };
    assert_eq!(status(&ok), Some(idle.clone()));
    assert_eq!(
        status(&ok.replace(r#""paused":false"#, r#""running":null"#)),
        Some(idle.clone())
    );
    for running in [r#""p-1""#, "\"\"", "1", "true", "{}"] {
        let text = ok.replace(r#""paused":false"#, &format!(r#""running":{running}"#));
        assert_eq!(
            status(&text),
            Some(Status {
                running: true,
                ..idle.clone()
            }),
            "{running}"
        );
    }
    // An answer with no hash, or one of another form, is still an
    // answer; no answer, a refusal and a result that is no object are
    // none.
    let no_hash = Status {
        config_sha256: None,
        running: false,
    };
    assert_eq!(
        status(r#"{"v":1,"ok":true,"result":{}}"#),
        Some(no_hash.clone())
    );
    assert_eq!(status(&ok.replace(&h, "sha256:x")), Some(no_hash));
    for none in [
        "",
        r#"{"v":1,"ok":true}"#,
        r#"{"v":1,"ok":true,"result":[]}"#,
        r#"{"v":1,"ok":false,"error":{"code":"executor_busy","detail":""}}"#,
    ] {
        assert_eq!(status(none), None, "{none}");
    }
    // The executor's own answer, as pezate-ipc encodes it: `running`
    // holds the procedure running or rolling back, and is left out when
    // there is none.
    let mut e: pezate_ipc::ExecStatus = serde_json::from_value(serde_json::json!({
        "version": "0", "host_id": "", "paused": false,
        "log": {"file": "audit.jsonl", "seq": null, "hash": ""},
    }))
    .unwrap();
    e.config_sha256 = Some(h.clone());
    assert_eq!(
        status_of_answer(&pezate_ipc::encode_ok(e.clone()).unwrap()),
        Some(idle.clone())
    );
    e.running = Some("p-1".to_string());
    assert_eq!(
        status_of_answer(&pezate_ipc::encode_ok(e).unwrap()),
        Some(Status {
            running: true,
            ..idle
        })
    );
}

// --- what is linked -----------------------------------------------------

/// The path dependencies (normal and build, any target) of the crate in
/// `dir`, by package name.
fn path_deps(dir: &Path) -> Vec<(String, PathBuf)> {
    let text = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap();
    let doc: toml::Table = toml::from_str(&text).unwrap();
    let mut tables: Vec<&toml::Table> = Vec::new();
    for key in ["dependencies", "build-dependencies"] {
        if let Some(t) = doc.get(key).and_then(|v| v.as_table()) {
            tables.push(t);
        }
    }
    if let Some(targets) = doc.get("target").and_then(|v| v.as_table()) {
        for t in targets.values().filter_map(|v| v.as_table()) {
            for key in ["dependencies", "build-dependencies"] {
                if let Some(d) = t.get(key).and_then(|v| v.as_table()) {
                    tables.push(d);
                }
            }
        }
    }
    let mut out = Vec::new();
    for t in tables {
        for (name, spec) in t {
            let Some(spec) = spec.as_table() else {
                continue;
            };
            assert!(
                spec.get("workspace").is_none(),
                "{name}: workspace dependencies are not followed by this test"
            );
            if let Some(path) = spec.get("path").and_then(|p| p.as_str()) {
                let pkg = spec.get("package").and_then(|p| p.as_str()).unwrap_or(name);
                out.push((pkg.to_string(), dir.join(path)));
            }
        }
    }
    out
}

/// Root takes only the fixed writer from the setup proposal's crate:
/// no code of this binary names the proposal's reader or merge.
#[test]
fn only_the_setup_writer_is_used() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut uses = 0;
    for e in std::fs::read_dir(&src).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if name.starts_with("tests") || !name.ends_with(".rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("use pezate_setup_proposal"), "{name}");
        for (i, _) in text.match_indices("pezate_setup_proposal::") {
            let rest = &text[i + "pezate_setup_proposal::".len()..];
            assert!(rest.starts_with("write_toml"), "{name}: {}", &rest[..20]);
            uses += 1;
        }
    }
    assert!(uses > 0);
}

#[test]
fn links_only_the_config_and_plan_model_checks() {
    // pezate-healthcheck: only its library, which holds the profile rules
    // (checked just below); the launcher's running code is in its binary.
    const ALLOWED: &[&str] = &[
        "pezate-config",
        "pezate-plan-model",
        // The refused-path list that pezate-plan-model re-exports; no
        // dependencies of its own.
        "pezate-path-policy",
        "pezate-pkgver",
        "pezate-healthcheck",
        "pezate-unit-policy",
        // openat2 with the component walk on ENOSYS (RestrictSUIDSGID=yes);
        // it links rustix only (checked just below).
        "pezate-safe-open",
        // --from-setup: the structural diff (no I/O, no network, no AI
        // code) and the escaping it shows values with (no dependencies).
        "pezate-config-diff",
        "pezate-render",
        // --from-setup: Signer::parse and the service users (no I/O).
        "pezate-approval",
        // --from-setup: the setup's fixed writer of pezate.toml (no I/O,
        // no network, no AI code); only write_toml is called.
        "pezate-setup-proposal",
        // --from-setup: the built-in translation tables of the root
        // screen (standard library only, nothing read at run time).
        "pezate-i18n",
        // --from-setup: the review sent to the setup's draw-only role
        // and the one payload that answers it: the types and their
        // frames only (no I/O of its own, no terminal, no AI code; it
        // links pezate-render only). Never pezate-review-read, the
        // paging state (tests/linked_crates.rs).
        "pezate-review",
    ];
    let me = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut seen: std::collections::BTreeSet<String> = Default::default();
    let mut todo = vec![me.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for (name, path) in path_deps(&dir) {
            if seen.insert(name) {
                todo.push(path);
            }
        }
    }
    let extra: Vec<&String> = seen
        .iter()
        .filter(|n| !ALLOWED.contains(&n.as_str()))
        .collect();
    assert!(
        extra.is_empty(),
        "pezate-config-apply runs as root and may link only {ALLOWED:?} \
        ; it also links: {extra:?}"
    );
    assert!(seen.contains("pezate-config"));
    // pezate-safe-open: rustix and nothing else, of any kind.
    let so = me.join("../pezate-safe-open");
    let so_doc: toml::Table =
        toml::from_str(&std::fs::read_to_string(so.join("Cargo.toml")).unwrap()).unwrap();
    let deps: Vec<&String> = so_doc
        .get("dependencies")
        .and_then(|v| v.as_table())
        .map(|t| t.keys().collect())
        .unwrap_or_default();
    assert_eq!(deps, ["rustix"]);
    for key in ["build-dependencies", "dev-dependencies", "target"] {
        assert!(so_doc.get(key).is_none(), "pezate-safe-open has [{key}]");
    }
    // The health-check library starts no program and opens no socket.
    let hc = me.join("../pezate-healthcheck/src");
    for f in ["lib.rs", "profile.rs"] {
        let src = std::fs::read_to_string(hc.join(f)).unwrap();
        for bad in [
            "std::process",
            "Command::new",
            "TcpStream",
            "UdpSocket",
            "UnixStream",
            "mod http",
            "mod launch",
        ] {
            assert!(!src.contains(bad), "{f} uses {bad}");
        }
    }
}

/// `pezate-unit-policy` was allowed here on the condition that it links
/// nothing: no dependency of any kind, for any target.
#[test]
fn unit_policy_has_no_dependencies() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../pezate-unit-policy");
    let text = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap();
    let doc: toml::Table = toml::from_str(&text).unwrap();
    const KEYS: [&str; 3] = ["dependencies", "build-dependencies", "dev-dependencies"];
    let non_empty = |t: &toml::Table, key: &str| {
        t.get(key)
            .and_then(|v| v.as_table())
            .is_some_and(|d| !d.is_empty())
    };
    for key in KEYS {
        assert!(!non_empty(&doc, key), "pezate-unit-policy has [{key}]");
    }
    if let Some(targets) = doc.get("target").and_then(|v| v.as_table()) {
        for (name, t) in targets {
            let t = t.as_table().unwrap();
            for key in KEYS {
                assert!(
                    !non_empty(t, key),
                    "pezate-unit-policy has [target.{name}.{key}]"
                );
            }
        }
    }
    assert!(path_deps(&dir).is_empty());
}

// --- --only-if-unchanged (the upgrade path) ----------------------------

fn upgrade() -> Options {
    Options {
        only_if_unchanged: true,
        ..Options::default()
    }
}

fn record(e: &Env) -> PolkitApplied {
    PolkitApplied::parse(&std::fs::read(e.p("etc/pezate/polkit-applied")).unwrap()).unwrap()
}

#[test]
fn only_if_unchanged_flag_combinations() {
    let a = |v: &[&str]| -> Vec<OsString> { v.iter().map(OsString::from).collect() };
    assert_eq!(
        parse_args(&a(&["--only-if-unchanged"])).unwrap(),
        Command::Apply(upgrade())
    );
    assert_eq!(
        parse_args(&a(&["--dry-run", "--only-if-unchanged"])).unwrap(),
        Command::Apply(Options {
            dry_run: true,
            ..upgrade()
        })
    );
    for bad in [
        &["--only-if-unchanged", "--needrestart-list-only"][..],
        &[
            "--needrestart-list-only",
            "--only-if-unchanged",
            "--dry-run",
        ],
        &["--only-if-unchanged", "--only-if-unchanged"],
        &["--help", "--only-if-unchanged"],
    ] {
        assert_eq!(parse_args(&a(bad)).unwrap_err().code, "usage", "{bad:?}");
    }
    // run() refuses the combination too, before reading anything.
    let e = Env::new("oiu-combo");
    e.run(apply()).unwrap();
    let before = e.snapshot();
    let r = e.run(Options {
        needrestart_list_only: true,
        ..upgrade()
    });
    assert_eq!(code(r), "usage");
    assert_eq!(e.snapshot(), before);
}

#[test]
fn only_if_unchanged_refusals_have_status_8_and_a_hint() {
    for c in [
        "not_applied_before",
        "applied_invalid",
        "config_changed_since_apply",
    ] {
        assert_eq!(exit_code(c), 8, "{c}");
        assert!(hint(c).unwrap().contains("sudo pezate-config-apply"), "{c}");
    }
    assert_eq!(hint("io"), None);
}

#[test]
fn only_if_unchanged_without_a_record_is_refused() {
    let e = Env::new("oiu-missing");
    let before = e.snapshot();
    for opts in [
        upgrade(),
        Options {
            dry_run: true,
            ..upgrade()
        },
    ] {
        assert_eq!(code(e.run(opts)), "not_applied_before");
        assert_eq!(e.snapshot(), before);
    }
}

#[test]
fn only_if_unchanged_with_an_invalid_record_is_refused() {
    let e = Env::new("oiu-invalid");
    put(&e.p("rules.d/50-pezate.rules"), "old rules\n");
    for bad in ["old record\n".to_string(), "x".repeat(2000)] {
        put(&e.p("etc/pezate/polkit-applied"), &bad);
        let before = e.snapshot();
        assert_eq!(code(e.run(upgrade())), "applied_invalid");
        assert_eq!(e.snapshot(), before);
    }
}

#[test]
fn only_if_unchanged_reads_the_record_with_the_input_checks() {
    let e = Env::new("oiu-checks");
    e.run(apply()).unwrap();
    chmod(&e.p("etc/pezate/polkit-applied"), 0o666);
    assert_eq!(code(e.run(upgrade())), "writable_by_others");
    std::fs::remove_file(e.p("etc/pezate/polkit-applied")).unwrap();
    put(&e.p("real-record"), "x\n");
    symlink(e.p("real-record"), e.p("etc/pezate/polkit-applied")).unwrap();
    assert_eq!(code(e.run(upgrade())), "link_in_path");
    std::fs::remove_file(e.p("etc/pezate/polkit-applied")).unwrap();
    mkdir(&e.p("etc/pezate/polkit-applied"));
    assert_eq!(code(e.run(upgrade())), "not_regular");
}

#[test]
fn only_if_unchanged_refuses_a_changed_config_and_writes_nothing() {
    let e = Env::new("oiu-changed");
    e.run(apply()).unwrap();
    // The administrator adds a unit but has not applied it yet.
    put(
        &e.p("etc/pezate/pezate.toml"),
        "[allow]\nunits = [\"nginx.service\", \"getty@tty1.service\", \"ssh.service\"]\n",
    );
    let before = e.snapshot();
    for opts in [
        upgrade(),
        Options {
            dry_run: true,
            ..upgrade()
        },
    ] {
        assert_eq!(code(e.run(opts)), "config_changed_since_apply");
        assert_eq!(e.snapshot(), before);
    }
    let rules = std::fs::read_to_string(e.p("rules.d/50-pezate.rules")).unwrap();
    assert!(!js_array(&rules, "ALLOWED_UNITS").contains(&"ssh.service".to_string()));
    // Removing a unit is a change as well: the administrator decides.
    put(&e.p("etc/pezate/pezate.toml"), "[allow]\nunits = []\n");
    assert_eq!(code(e.run(upgrade())), "config_changed_since_apply");
}

#[test]
fn only_if_unchanged_rewrites_when_only_the_template_changed() {
    let e = Env::new("oiu-template");
    e.run(apply()).unwrap();
    // A record from an older template, for the same configuration.
    let old = PolkitApplied {
        template_version: TEMPLATE_VERSION + 7,
        rules_sha256: pezate_plan_model::hash_bytes(b"old rules\n"),
        applied_at: 1,
        ..record(&e)
    };
    put(&e.p("etc/pezate/polkit-applied"), &old.render());
    put(&e.p("rules.d/50-pezate.rules"), "old rules\n");
    // A dry run shows it and changes nothing.
    let before = e.snapshot();
    let mut out = Vec::new();
    let dry = Options {
        dry_run: true,
        ..upgrade()
    };
    let report = run(dry, &e.paths, &ROOT, &mut out).unwrap();
    assert_eq!(e.snapshot(), before);
    assert_eq!(report.outputs.len(), 2);
    // The real run rewrites both files.
    let report = e.run(upgrade()).unwrap();
    let rules = std::fs::read(e.p("rules.d/50-pezate.rules")).unwrap();
    assert_ne!(rules, b"old rules\n");
    let now = record(&e);
    assert_eq!(now, report.applied);
    assert_eq!(now.template_version, TEMPLATE_VERSION);
    assert_eq!(now.rules_input_sha256, old.rules_input_sha256);
    assert_eq!(now.config_input_sha256, old.config_input_sha256);
    assert_eq!(now.rules_sha256, pezate_plan_model::hash_bytes(&rules));
    assert_eq!(now.applied_at, 1_790_000_000);
    assert!(now.matches(&pezate_config::parse(CONFIG.as_bytes()).unwrap()));
}

/// A later build protects one more name: same allow.units, another stop
/// list. The record's rules input no longer matches (the executor sees
/// the rules as outdated), its config input still does, so the upgrade
/// rewrites the rules by itself.
#[test]
fn only_if_unchanged_rewrites_when_only_the_stop_list_changed() {
    let e = Env::new("oiu-stop");
    e.run(apply()).unwrap();
    let cfg = pezate_config::parse(CONFIG.as_bytes()).unwrap();
    // As if the build that applied had not protected getty@: its stop
    // list held every allowed unit.
    let earlier =
        pezate_config::applied::rules_input(&cfg.allow.units, &cfg.allow.units, &[]).unwrap();
    let old = PolkitApplied {
        rules_input_sha256: pezate_plan_model::hash_bytes(earlier.as_bytes()),
        rules_sha256: pezate_plan_model::hash_bytes(b"old rules\n"),
        applied_at: 1,
        ..record(&e)
    };
    assert_ne!(old.rules_input_sha256, record(&e).rules_input_sha256);
    assert!(!old.matches(&cfg));
    put(&e.p("etc/pezate/polkit-applied"), &old.render());
    put(&e.p("rules.d/50-pezate.rules"), "old rules\n");
    let report = e.run(upgrade()).unwrap();
    let rules = std::fs::read_to_string(e.p("rules.d/50-pezate.rules")).unwrap();
    assert_eq!(js_array(&rules, "STOP_UNITS"), strings(&["nginx.service"]));
    let now = record(&e);
    assert_eq!(now, report.applied);
    assert_eq!(now.config_input_sha256, old.config_input_sha256);
    assert_ne!(now.rules_input_sha256, old.rules_input_sha256);
    assert!(now.matches(&cfg));
}

#[test]
fn only_if_unchanged_allows_a_comment_only_edit() {
    let e = Env::new("oiu-comment");
    e.run(apply()).unwrap();
    let first = record(&e);
    put(
        &e.p("etc/pezate/pezate.toml"),
        &format!("# reviewed again\n{CONFIG}# end\n"),
    );
    e.run(upgrade()).unwrap();
    assert_eq!(record(&e).rules_input_sha256, first.rules_input_sha256);
    assert_eq!(record(&e).config_input_sha256, first.config_input_sha256);
}

#[test]
fn packaging_readme_lists_every_exit_code() {
    let readme = include_str!("../../../packaging/README");
    let start = readme.find("pezate-config-apply exit codes").unwrap();
    let section = &readme[start..];
    // The header, a blank line, then the list up to the next blank line.
    let section = &section[section.find("\n\n").unwrap() + 2..];
    let section = &section[..section.find("\n\n").unwrap_or(section.len())];
    // Entries: "  <status>  <codes>", continued on lines indented further.
    let mut entries: Vec<(u8, String)> = Vec::new();
    for line in section.lines() {
        let digits: String = line
            .strip_prefix("  ")
            .unwrap_or("")
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(n) = digits.parse::<u8>() {
            entries.push((n, line.to_string()));
        } else if let Some(last) = entries.last_mut() {
            last.1.push_str(line);
        }
    }
    for (c, n) in CODES {
        let found: Vec<u8> = entries
            .iter()
            .filter(|(_, text)| {
                text.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
                    .any(|w| w == *c)
            })
            .map(|(k, _)| *k)
            .collect();
        assert_eq!(found, vec![*n], "{c} in packaging/README");
    }
    assert!(readme.contains("--only-if-unchanged"));
}

#[test]
fn configured_profiles_become_exact_healthcheck_units() {
    let e = Env::new("hcunits");
    e.profile("nginx", "command = [\"/usr/sbin/nginx\", \"-t\"]\n");
    e.profile("api", HTTP_PROFILE);
    let cfg_text = format!(
        "{CONFIG}\n[healthcheck]\nprofiles = [\"nginx\", \"api\"]\nnet_profiles = [\"api\"]\n"
    );
    put(&e.p("etc/pezate/pezate.toml"), &cfg_text);
    let report = e.run(apply()).unwrap();
    let rules = std::fs::read_to_string(e.p("rules.d/50-pezate.rules")).unwrap();
    assert_eq!(
        js_array(&rules, "HEALTHCHECK_UNITS"),
        strings(&[
            "pezate-healthcheck@nginx.service",
            "pezate-healthcheck-net@api.service"
        ])
    );
    let cfg = pezate_config::parse(cfg_text.as_bytes()).unwrap();
    assert!(report.applied.matches(&cfg));
    // Moving a profile to the network unit needs a new apply.
    let moved = cfg_text.replace("net_profiles = [\"api\"]", "net_profiles = [\"nginx\"]");
    assert!(!report
        .applied
        .matches(&pezate_config::parse(moved.as_bytes()).unwrap()));
}

const HTTP_PROFILE: &str =
    "net = true\nhttp = { port = 8080, path = \"/health\", expect_status = 200 }\n";

#[test]
fn configured_profiles_need_valid_files() {
    let cfg = format!(
        "{CONFIG}\n[healthcheck]\nprofiles = [\"nginx\", \"api\"]\nnet_profiles = [\"api\"]\n"
    );
    let refused = |e: &Env, detail: &'static str, profile: &str| {
        let before = e.snapshot();
        for opts in [
            apply(),
            Options {
                dry_run: true,
                ..apply()
            },
        ] {
            let err = e.run(opts).unwrap_err();
            assert_eq!(
                err,
                Error {
                    code: "healthcheck_profile_invalid",
                    detail: Some(detail),
                    field: None,
                    profile: Some(profile.to_string()),
                }
            );
            assert_eq!(err.exit_code(), 4);
            assert_eq!(
                err.to_string(),
                format!("healthcheck_profile_invalid ({detail}, profile {profile})")
            );
        }
        assert_eq!(e.snapshot(), before, "nothing is written");
        assert!(!e.p("rules.d/50-pezate.rules").exists());
    };
    // No directory at all.
    let e = Env::new("hcfiles");
    put(&e.p("etc/pezate/pezate.toml"), &cfg);
    refused(&e, "profile_dir_unreadable", "nginx");
    // A missing file, then an invalid one.
    e.profile("nginx", "command = [\"/usr/sbin/nginx\", \"-t\"]\n");
    refused(&e, "profile_missing", "api");
    e.profile(
        "api",
        "net = true\nhttp = { port = 0, path = \"/\", expect_status = 200 }\n",
    );
    refused(&e, "bad_port", "api");
    // Writable by others.
    e.profile("api", HTTP_PROFILE);
    chmod(&e.p("etc/pezate/healthcheck.d/api.toml"), 0o666);
    refused(&e, "profile_writable_by_others", "api");
    chmod(&e.p("etc/pezate/healthcheck.d/api.toml"), 0o644);
    // Not readable by others: the units read it as a dynamic user.
    for mode in [0o600, 0o640] {
        chmod(&e.p("etc/pezate/healthcheck.d/api.toml"), mode);
        refused(&e, "profile_not_world_readable", "api");
    }
    chmod(&e.p("etc/pezate/healthcheck.d/api.toml"), 0o444);
    e.run(Options {
        dry_run: true,
        ..apply()
    })
    .unwrap();
    chmod(&e.p("etc/pezate/healthcheck.d/api.toml"), 0o644);
    // The form must agree with net_profiles, both ways.
    put(
        &e.p("etc/pezate/pezate.toml"),
        &cfg.replace(
            "net_profiles = [\"api\"]",
            "net_profiles = [\"api\", \"nginx\"]",
        ),
    );
    refused(&e, "net_does_not_match_config", "nginx");
    put(
        &e.p("etc/pezate/pezate.toml"),
        &cfg.replace("net_profiles = [\"api\"]", "net_profiles = []"),
    );
    refused(&e, "net_does_not_match_config", "api");
    // All good.
    put(&e.p("etc/pezate/pezate.toml"), &cfg);
    e.run(apply()).unwrap();
    // Without profiles the directory is never looked at.
    let e = Env::new("hcnone");
    e.run(apply()).unwrap();
}

#[test]
fn ca_file_is_checked_as_the_launcher_reads_it() {
    let cfg = format!("{CONFIG}\n[healthcheck]\nprofiles = [\"api\"]\nnet_profiles = [\"api\"]\n");
    let e = Env::new("hcca");
    put(&e.p("etc/pezate/pezate.toml"), &cfg);
    let with_ca = |path: &str| {
        e.profile(
            "api",
            &format!(
                "net = true\nhttp = {{ port = 8443, path = \"/health\", expect_status = 200, \
                 tls = {{ server_name = \"app.internal.example\", ca_file = \"{path}\" }} }}\n"
            ),
        );
    };
    let refused = |detail: &'static str| {
        let before = e.snapshot();
        let err = e.run(apply()).unwrap_err();
        assert_eq!(
            err,
            Error {
                code: "healthcheck_profile_invalid",
                detail: Some(detail),
                field: None,
                profile: Some("api".to_string()),
            }
        );
        assert_eq!(e.snapshot(), before, "nothing is written");
    };
    // Outside the profile directory: refused by the profile rules.
    with_ca("/etc/ssl/certs/internal.pem");
    refused("ca_file_outside_profile_dir");
    // The real path; the file lives below the directory that stands for
    // /etc/pezate/healthcheck.d.
    with_ca("/etc/pezate/healthcheck.d/ca/internal.pem");
    // Missing, first without its directory, then without the file.
    refused("ca_file_missing");
    let ca_dir = e.p("etc/pezate/healthcheck.d/ca");
    mkdir(&ca_dir);
    refused("ca_file_missing");
    // A symlink to a good file.
    let ca = ca_dir.join("internal.pem");
    let real = ca_dir.join("real.pem");
    put(&real, PEM);
    symlink(&real, &ca).unwrap();
    refused("ca_file_not_regular");
    std::fs::remove_file(&ca).unwrap();
    // Not readable by the launcher's throw-away user.
    put(&ca, PEM);
    chmod(&ca, 0o600);
    refused("ca_file_not_world_readable");
    // Writable by others.
    chmod(&ca, 0o666);
    refused("ca_file_writable_by_others");
    // Not PEM (only its boundaries are checked, nothing is decoded).
    for text in [
        "not pem",
        "-----BEGIN CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n",
    ] {
        put(&ca, text);
        refused("ca_file_not_pem");
    }
    // 0644 and PEM boundaries are accepted.
    put(&ca, PEM);
    e.run(apply()).unwrap();
    assert!(e.p("rules.d/50-pezate.rules").exists());
}

/// The PEM boundaries of a certificate (RFC 7468); the body is not decoded.
const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

/// A host that ran pezate-config-apply with template version 1 or 2 (a
/// record of format 1) and has not changed its configuration: the
/// upgrade's --only-if-unchanged rewrites the rules by itself, because the
/// old rules input hash is the config input hash of today.
#[test]
fn upgrade_from_template_v1_rewrites_by_itself() {
    // The record versions 1 and 2 wrote (format 1, five lines): its input
    // form had no stop list, and for version 1 no health-check profiles.
    let v1_input = r#"{"units":["nginx.service","getty@tty1.service"],"healthcheck_profiles":[]}"#;
    let v1_hash = pezate_plan_model::hash_bytes(v1_input.as_bytes());
    for (version, name) in [(1, "v1upgrade-1"), (2, "v1upgrade-2")] {
        let e = Env::new(name);
        let text = format!(
            "pezate-polkit-applied: 1\ntemplate-version: {version}\n\
             rules-input-sha256: {v1_hash}\nrules-sha256: {}\napplied-at: 1700000000\n",
            pezate_plan_model::hash_bytes(b"old rules")
        );
        put(&e.p("etc/pezate/polkit-applied"), &text);
        let v1 = PolkitApplied::parse(text.as_bytes()).unwrap();
        let cfg = pezate_config::parse(CONFIG.as_bytes()).unwrap();
        // The executor sees outdated rules until the rewrite.
        assert!(!v1.matches(&cfg));
        let report = e.run(upgrade()).unwrap();
        assert_eq!(report.applied.template_version, TEMPLATE_VERSION);
        assert_eq!(report.applied.config_input_sha256, v1_hash);
        assert_ne!(report.applied.rules_input_sha256, v1_hash);
        assert!(report.applied.matches(&cfg));
        let record = std::fs::read(e.p("etc/pezate/polkit-applied")).unwrap();
        assert_eq!(PolkitApplied::parse(&record).unwrap(), report.applied);
    }
}

// --- the webhook's secret files ----------------------------------------

const WEBHOOK_CONFIG: &str = "[notify]\nwebhook = true\nallowed_hosts = [\"hooks.example.org\"]\n";

/// A good webhook setup: notify.d 0750, both files 0640, our own ids.
fn webhook_files(e: &Env) {
    let d = e.p("etc/pezate/notify.d");
    mkdir(&d);
    chmod(&d, 0o750);
    secret(
        e,
        "webhook.url",
        "https://hooks.example.org/services/x\n",
        0o640,
    );
    secret(e, "webhook.key", &"ab".repeat(32), 0o640);
}

fn secret(e: &Env, name: &str, text: &str, mode: u32) {
    let p = e.p("etc/pezate/notify.d").join(name);
    std::fs::write(&p, text).unwrap();
    chmod(&p, mode);
}

fn webhook_err(e: &Env) -> (&'static str, Option<&'static str>, Option<&'static str>) {
    let err = e.run(apply()).unwrap_err();
    (err.code, err.detail, err.field)
}

#[test]
fn a_good_webhook_setup_applies() {
    let e = Env::new("hookok");
    put(&e.p("etc/pezate/pezate.toml"), WEBHOOK_CONFIG);
    webhook_files(&e);
    e.run(apply()).unwrap();
}

#[test]
fn a_broken_webhook_setup_is_refused_and_writes_nothing() {
    const U: Option<&str> = Some("notify.webhook_url_file");
    const K: Option<&str> = Some("notify.webhook_key_file");
    let e = Env::new("hookbad");
    put(&e.p("etc/pezate/pezate.toml"), WEBHOOK_CONFIG);
    // No files at all.
    let before = e.snapshot();
    assert_eq!(webhook_err(&e), ("config_invalid", Some("not_found"), U));
    assert_eq!(e.snapshot(), before, "nothing written");
    webhook_files(&e);
    for (name, text, mode, detail, field) in [
        (
            "webhook.key",
            "ab".repeat(31),
            0o640,
            "notify_key_too_short",
            K,
        ),
        (
            "webhook.key",
            "ab".repeat(32),
            0o644,
            "secret_file_too_open",
            K,
        ),
        (
            "webhook.url",
            "https://other.example.org/\n".to_string(),
            0o640,
            "notify_host_not_allowed",
            U,
        ),
        (
            "webhook.url",
            "https://hooks.example.org:8443/\n".to_string(),
            0o640,
            "notify_url_port",
            U,
        ),
        (
            "webhook.url",
            "https://u@hooks.example.org/\n".to_string(),
            0o640,
            "notify_url_userinfo",
            U,
        ),
    ] {
        webhook_files(&e);
        secret(&e, name, &text, mode);
        let before = e.snapshot();
        assert_eq!(
            webhook_err(&e),
            ("config_invalid", Some(detail), field),
            "{name} {text:?} {mode:o}"
        );
        assert_eq!(e.snapshot(), before, "nothing written");
    }
    webhook_files(&e);
    // The group is looked up in the group file.
    let (_, gid) = ids();
    put(
        &e.p("group"),
        &format!("pezate-notify:x:{}:\n", gid.wrapping_add(1)),
    );
    assert_eq!(
        webhook_err(&e),
        ("config_invalid", Some("secret_file_wrong_group"), U)
    );
    put(&e.p("group"), "root:x:0:\n");
    assert_eq!(
        webhook_err(&e),
        ("config_invalid", Some("no_notify_group"), None)
    );
    // The configuration itself: hosts are required.
    put(&e.p("etc/pezate/pezate.toml"), "[notify]\nwebhook = true\n");
    assert_eq!(
        webhook_err(&e),
        (
            "config_invalid",
            Some("webhook_without_allowed_hosts"),
            Some("notify.allowed_hosts")
        )
    );
}

#[test]
fn the_webhook_files_are_not_read_when_it_is_off_or_on_upgrade() {
    let e = Env::new("hookoff");
    // Off: no files needed.
    put(
        &e.p("etc/pezate/pezate.toml"),
        "[notify]\nallowed_hosts = [\"hooks.example.org\"]\n",
    );
    e.run(apply()).unwrap();
    // On, files missing: the upgrade path still refreshes the rules.
    put(&e.p("etc/pezate/pezate.toml"), WEBHOOK_CONFIG);
    webhook_files(&e);
    e.run(apply()).unwrap();
    std::fs::remove_file(e.p("etc/pezate/notify.d/webhook.key")).unwrap();
    e.run(upgrade()).unwrap();
}

/// The fallback note: one line, only when the component walk was used,
/// naming the shared code.
#[test]
fn fallback_note_only_when_the_walk_was_used() {
    assert_eq!(fallback_note(false), None);
    let note = fallback_note(true).unwrap();
    assert!(note.starts_with(&format!("note: {}: ", pezate_safe_open::FALLBACK_CODE)));
    assert!(!note.contains('\n') && note.is_ascii());
}

const AI_ENDPOINT_CONFIG: &str = "[allow]\nunits = [\"nginx.service\"]\n\n[ai]\n\
endpoint = \"https://api.example.invalid/v1\"\nmodel = \"m\"\n";

/// ai.d (0700) and, with `key`, a synthetic key file (0600) below the
/// test's /etc/pezate, owned by the test's own uid and gid.
fn ai_dir(e: &Env, key: bool) -> PathBuf {
    let d = e.p("etc/pezate/ai.d");
    std::fs::create_dir_all(&d).unwrap();
    chmod(&d, 0o700);
    let k = d.join("api-key");
    if key {
        std::fs::write(&k, "synthetic-test-value").unwrap();
        chmod(&k, 0o600);
    }
    k
}

fn codes(r: &Report) -> Vec<&'static str> {
    r.warnings.iter().map(|w| w.code).collect()
}

/// Without [ai] and without a key there is nothing to say.
#[test]
fn no_ai_setup_gives_no_warning() {
    let e = Env::new("ai-none");
    assert!(e.run(apply()).unwrap().warnings.is_empty());
    ai_dir(&e, false);
    assert!(e.run(apply()).unwrap().warnings.is_empty());
}

/// A refused [ai] is a warning with the check's code and field; the
/// rules are still written and the run still succeeds.
#[test]
fn a_refused_ai_setting_is_a_warning_not_a_refusal() {
    let e = Env::new("ai-refused");
    for (ai, code, field) in [
        (
            "provider = \"anthropic\"",
            "ai_provider_not_supported",
            "ai.provider",
        ),
        (
            "endpoint = \"https://api.example.invalid:8443/v1\"",
            "ai_endpoint_port",
            "ai.endpoint",
        ),
        ("timeout_sec = 5", "bad_timeout", "ai.timeout_sec"),
    ] {
        put(
            &e.p("etc/pezate/pezate.toml"),
            &format!("{CONFIG}\n[ai]\n{ai}\n"),
        );
        let r = e.run(apply()).unwrap();
        assert_eq!(
            r.warnings,
            [Warning {
                code: AI_CONFIG_REFUSED,
                detail: Some(code),
                field: Some(field),
            }],
            "{ai}"
        );
        assert!(e.p("rules.d/50-pezate.rules").exists());
        let line = r.warnings[0].to_string();
        assert!(line.starts_with("ai_config_refused: the [ai] settings are refused"));
        assert!(line.ends_with(&format!(" ({code}, {field})")), "{line}");
        // The value itself is never printed.
        assert!(!line.contains("example.invalid") && !line.contains("anthropic"));
    }
}

/// An endpoint without a key file is told; with the key it is not, and
/// a key file is fine at 0600 and 0400.
#[test]
fn an_endpoint_without_a_key_is_told() {
    let e = Env::new("ai-nokey");
    put(&e.p("etc/pezate/pezate.toml"), AI_ENDPOINT_CONFIG);
    assert_eq!(codes(&e.run(apply()).unwrap()), [AI_KEY_NOT_PLACED]);
    let k = ai_dir(&e, false);
    assert_eq!(codes(&e.run(apply()).unwrap()), [AI_KEY_NOT_PLACED]);
    std::fs::write(&k, "synthetic-test-value").unwrap();
    for mode in [0o600, 0o400] {
        chmod(&k, mode);
        assert!(e.run(apply()).unwrap().warnings.is_empty(), "{mode:o}");
    }
    // The dry run says the same.
    std::fs::remove_file(&k).unwrap();
    let dry = Options {
        dry_run: true,
        ..Options::default()
    };
    assert_eq!(codes(&e.run(dry).unwrap()), [AI_KEY_NOT_PLACED]);
}

/// A key file or directory with another mode, type or group is told,
/// with or without an endpoint; the run still succeeds.
#[test]
fn a_bad_key_file_mode_is_told() {
    let e = Env::new("ai-mode");
    let k = ai_dir(&e, true);
    for mode in [
        0o640, 0o604, 0o644, 0o660, 0o4600, 0o200, 0o000, 0o700, 0o500,
    ] {
        chmod(&k, mode);
        assert_eq!(
            codes(&e.run(apply()).unwrap()),
            [AI_KEY_FILE_MODE],
            "{mode:o}"
        );
    }
    chmod(&k, 0o600);
    for mode in [0o750, 0o755, 0o711] {
        chmod(&e.p("etc/pezate/ai.d"), mode);
        assert_eq!(
            codes(&e.run(apply()).unwrap()),
            [AI_KEY_FILE_MODE],
            "{mode:o}"
        );
    }
    chmod(&e.p("etc/pezate/ai.d"), 0o700);
    assert!(e.run(apply()).unwrap().warnings.is_empty());
    // A link in place of the key is never followed.
    std::fs::remove_file(&k).unwrap();
    let elsewhere = e.p("elsewhere");
    std::fs::write(&elsewhere, "x").unwrap();
    chmod(&elsewhere, 0o600);
    symlink(&elsewhere, &k).unwrap();
    put(&e.p("etc/pezate/pezate.toml"), AI_ENDPOINT_CONFIG);
    assert_eq!(codes(&e.run(apply()).unwrap()), [AI_KEY_FILE_MODE]);
    // Another group than the outputs' (root in production).
    std::fs::remove_file(&k).unwrap();
    std::fs::write(&k, "x").unwrap();
    chmod(&k, 0o600);
    let mut other = e.paths.clone();
    other.group = other.group.wrapping_add(1);
    // Asked directly: a whole run with this group would stop at the
    // parent of the rules directory (polkit_dir_wrong_owner) first.
    let cfg = pezate_config::parse(AI_ENDPOINT_CONFIG.as_bytes()).unwrap();
    let w: Vec<&str> = ai_warnings(&cfg, &other).iter().map(|w| w.code).collect();
    assert_eq!(w, [AI_KEY_FILE_MODE]);
    let mut out = Vec::new();
    assert_eq!(
        run(apply(), &other, &ROOT, &mut out).unwrap_err().code,
        "polkit_dir_wrong_owner"
    );
}

/// Runs [`run`] in a thread with a deadline: a run that opened a FIFO
/// in place of the key file would block there (no writer).
fn run_within(e: &Env) -> Report {
    let paths = e.paths.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = tx.send(run(apply(), &paths, &ROOT, &mut out));
    });
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the run blocked: the key file was opened")
        .unwrap()
}

/// The key file is never opened. A file of mode 0000 would make an open
/// fail for anyone but root, and a FIFO would block an open for reading:
/// both are told as a bad mode, at once, from their type and mode alone.
#[test]
fn the_key_file_is_never_opened() {
    let e = Env::new("ai-noopen");
    put(&e.p("etc/pezate/pezate.toml"), AI_ENDPOINT_CONFIG);
    let k = ai_dir(&e, true);
    chmod(&k, 0o000);
    assert_eq!(codes(&run_within(&e)), [AI_KEY_FILE_MODE]);
    std::fs::remove_file(&k).unwrap();
    let dir = rustix::fs::open(
        e.p("etc/pezate/ai.d").as_path(),
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    rustix::fs::mknodat(
        &dir,
        "api-key",
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    assert_eq!(codes(&run_within(&e)), [AI_KEY_FILE_MODE]);
}

/// The warnings change nothing else: with the same configuration, the
/// bytes written (each output file, the record, standard output) and the
/// exit status are the same whether the key is missing, has a bad mode,
/// or is placed (no warning), in a real run and a dry run.
#[test]
fn the_warnings_change_no_byte_and_no_exit_status() {
    let e = Env::new("ai-same");
    put(&e.p("etc/pezate/pezate.toml"), AI_ENDPOINT_CONFIG);
    let written = ["rules.d/50-pezate.rules", "etc/pezate/polkit-applied"];
    let one = |opts: Options| {
        for w in written {
            let _ = std::fs::remove_file(e.p(w));
        }
        let mut out = Vec::new();
        let r = run(opts, &e.paths, &ROOT, &mut out).unwrap();
        let files: Vec<Option<Vec<u8>>> =
            written.iter().map(|w| std::fs::read(e.p(w)).ok()).collect();
        let warnings = codes(&r);
        ((r.exit_code(), r.outputs, r.applied, out, files), warnings)
    };
    let dry = || Options {
        dry_run: true,
        ..Options::default()
    };
    // No key: told.
    let (missing, w) = one(apply());
    assert_eq!(w, [AI_KEY_NOT_PLACED]);
    let (missing_dry, w) = one(dry());
    assert_eq!(w, [AI_KEY_NOT_PLACED]);
    // A bad mode: told.
    let k = ai_dir(&e, true);
    chmod(&k, 0o644);
    let (bad, w) = one(apply());
    assert_eq!(w, [AI_KEY_FILE_MODE]);
    let (bad_dry, w) = one(dry());
    assert_eq!(w, [AI_KEY_FILE_MODE]);
    // Placed: nothing to tell.
    chmod(&k, 0o600);
    let (fine, w) = one(apply());
    assert!(w.is_empty(), "{w:?}");
    let (fine_dry, w) = one(dry());
    assert!(w.is_empty(), "{w:?}");
    assert_eq!(missing, fine);
    assert_eq!(bad, fine);
    assert_eq!(missing_dry, fine_dry);
    assert_eq!(bad_dry, fine_dry);
    assert_eq!(fine.0, 0);
    assert!(fine.4.iter().all(Option::is_some));
    assert!(fine_dry.4.iter().all(Option::is_none));
}

#[test]
fn the_ai_warning_sentences_are_fixed_ascii() {
    for (i, (code, text)) in AI_WARNINGS.iter().enumerate() {
        assert!(!AI_WARNINGS[..i].iter().any(|(c, _)| c == code));
        assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
        assert_eq!(text.trim(), *text);
    }
    let w = Warning {
        code: AI_KEY_FILE_MODE,
        detail: None,
        field: None,
    };
    assert_eq!(
        w.to_string(),
        format!("ai_key_file_mode: {}", AI_WARNINGS[1].1)
    );
}

/// A missing `[host] protection_level`, or no `[host]` at all, is the
/// documented way to declare nothing: no warning.
#[test]
fn a_missing_protection_level_gives_no_warning() {
    let e = Env::new("pl-missing");
    for host in ["", "\n[host]\n"] {
        put(&e.p("etc/pezate/pezate.toml"), &format!("{CONFIG}{host}"));
        let r = e.run(apply()).unwrap();
        assert!(r.warnings.is_empty(), "{host:?}: {:?}", r.warnings);
    }
}

/// Each of the four names gives no warning, whether pezate applies
/// changes at that level or not.
#[test]
fn a_valid_protection_level_gives_no_warning() {
    let e = Env::new("pl-valid");
    for level in ["PL0", "PL1", "PL2", "PL3"] {
        put(
            &e.p("etc/pezate/pezate.toml"),
            &format!("{CONFIG}\n[host]\nprotection_level = \"{level}\"\n"),
        );
        let r = e.run(apply()).unwrap();
        assert!(r.warnings.is_empty(), "{level}: {:?}", r.warnings);
    }
}

/// A value that is not one of the four names is told with its fixed
/// sentence, never with the value; the rules are still written.
#[test]
fn a_bad_protection_level_is_a_warning_not_a_refusal() {
    let e = Env::new("pl-bad");
    for value in [
        "\"PL4\"",
        "\"pl1\"",
        "\" PL1\"",
        "\"PL1 \"",
        "\"\"",
        "\"PLX9\"",
        "1",
        "true",
        "[\"PL1\"]",
    ] {
        for w in ["rules.d/50-pezate.rules", "etc/pezate/polkit-applied"] {
            let _ = std::fs::remove_file(e.p(w));
        }
        put(
            &e.p("etc/pezate/pezate.toml"),
            &format!("{CONFIG}\n[host]\nprotection_level = {value}\n"),
        );
        let r = e
            .run(apply())
            .unwrap_or_else(|err| panic!("{value}: {err:?}"));
        assert_eq!(codes(&r), [BAD_PROTECTION_LEVEL], "{value}");
        assert_eq!(r.exit_code(), 0);
        assert!(e.p("rules.d/50-pezate.rules").exists(), "{value}");
        assert!(e.p("etc/pezate/polkit-applied").exists(), "{value}");
        let line = r.warnings[0].to_string();
        assert_eq!(
            line,
            format!("bad_protection_level: {}", HOST_WARNINGS[0].1)
        );
        assert!(!line.contains("PLX9") && !line.contains("pl1"), "{line}");
    }
}

/// With the AI warnings, the protection level warning comes last.
#[test]
fn a_bad_protection_level_comes_after_the_ai_warnings() {
    let e = Env::new("pl-order");
    put(
        &e.p("etc/pezate/pezate.toml"),
        &format!("{AI_ENDPOINT_CONFIG}\n[host]\nprotection_level = \"PL4\"\n"),
    );
    let r = e.run(apply()).unwrap();
    assert_eq!(codes(&r), [AI_KEY_NOT_PLACED, BAD_PROTECTION_LEVEL]);
}

/// The protection level warning changes nothing else: the bytes written
/// (each output file, the record, standard output) and the exit status
/// are the same with a bad value, no value, and each of the four names,
/// in a real run and a dry run.
#[test]
fn the_protection_level_warning_changes_no_byte_and_no_exit_status() {
    let e = Env::new("pl-same");
    let written = ["rules.d/50-pezate.rules", "etc/pezate/polkit-applied"];
    let one = |host: &str, opts: Options| {
        put(&e.p("etc/pezate/pezate.toml"), &format!("{CONFIG}{host}"));
        for w in written {
            let _ = std::fs::remove_file(e.p(w));
        }
        let mut out = Vec::new();
        let r = run(opts, &e.paths, &ROOT, &mut out).unwrap();
        let files: Vec<Option<Vec<u8>>> =
            written.iter().map(|w| std::fs::read(e.p(w)).ok()).collect();
        let warnings = codes(&r);
        ((r.exit_code(), r.outputs, r.applied, out, files), warnings)
    };
    let dry = || Options {
        dry_run: true,
        ..Options::default()
    };
    let (fine, w) = one("", apply());
    assert!(w.is_empty(), "{w:?}");
    let (fine_dry, w) = one("", dry());
    assert!(w.is_empty(), "{w:?}");
    assert_eq!(fine.0, 0);
    assert!(fine.4.iter().all(Option::is_some));
    assert!(fine_dry.4.iter().all(Option::is_none));
    let bad = "\n[host]\nprotection_level = \"PL4\"\n";
    let (got, w) = one(bad, apply());
    assert_eq!(w, [BAD_PROTECTION_LEVEL]);
    assert_eq!(got, fine);
    let (got, w) = one(bad, dry());
    assert_eq!(w, [BAD_PROTECTION_LEVEL]);
    assert_eq!(got, fine_dry);
    for level in ["PL0", "PL1", "PL2", "PL3"] {
        let host = format!("\n[host]\nprotection_level = \"{level}\"\n");
        let (got, w) = one(&host, apply());
        assert!(w.is_empty(), "{level}: {w:?}");
        assert_eq!(got, fine, "{level}");
        let (got, w) = one(&host, dry());
        assert!(w.is_empty(), "{level}: {w:?}");
        assert_eq!(got, fine_dry, "{level}");
    }
}

#[test]
fn the_host_warning_sentences_are_fixed_ascii() {
    for (i, (code, text)) in HOST_WARNINGS.iter().enumerate() {
        assert!(!HOST_WARNINGS[..i].iter().any(|(c, _)| c == code));
        assert!(!AI_WARNINGS.iter().any(|(c, _)| c == code));
        assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
        assert_eq!(text.trim(), *text);
    }
    assert_eq!(BAD_PROTECTION_LEVEL, "bad_protection_level");
    let text = HOST_WARNINGS[0].1;
    assert!(text.contains("not one of \"PL0\", \"PL1\", \"PL2\" or \"PL3\""));
    assert!(text.contains("treated as Protect-2"));
    assert!(text.contains("changes are not applied"));
}

/// A `[snapshot] retain_days` above the rollback helper's window is a
/// warning, never a refusal: the rules are written, the exit status is 0,
/// and the warning comes after the one about `[host]`. Up to the window,
/// no warning.
#[test]
fn a_retain_days_above_the_window_is_a_warning_not_a_refusal() {
    let e = Env::new("retain-days");
    for days in [8, 14, 365] {
        for w in ["rules.d/50-pezate.rules", "etc/pezate/polkit-applied"] {
            let _ = std::fs::remove_file(e.p(w));
        }
        put(
            &e.p("etc/pezate/pezate.toml"),
            &format!("{CONFIG}\n[snapshot]\nretain_days = {days}\n"),
        );
        let r = e
            .run(apply())
            .unwrap_or_else(|err| panic!("{days}: {err:?}"));
        assert_eq!(codes(&r), [RETAIN_DAYS_ROUNDED], "{days}");
        assert_eq!(r.exit_code(), 0);
        assert!(e.p("rules.d/50-pezate.rules").exists(), "{days}");
        assert!(e.p("etc/pezate/polkit-applied").exists(), "{days}");
        let line = r.warnings[0].to_string();
        assert_eq!(
            line,
            format!("retain_days_rounded: {}", SNAPSHOT_WARNINGS[0].1)
        );
        // The value itself is never printed.
        assert!(!line.contains(&format!(" {days}")), "{line}");
    }
    for days in [1, 7] {
        put(
            &e.p("etc/pezate/pezate.toml"),
            &format!("{CONFIG}\n[snapshot]\nretain_days = {days}\n"),
        );
        let r = e.run(apply()).unwrap();
        assert!(r.warnings.is_empty(), "{days}: {:?}", r.warnings);
    }
    put(
        &e.p("etc/pezate/pezate.toml"),
        &format!("{CONFIG}\n[snapshot]\nretain_days = 30\n[host]\nprotection_level = \"PL4\"\n"),
    );
    let r = e.run(apply()).unwrap();
    assert_eq!(codes(&r), [BAD_PROTECTION_LEVEL, RETAIN_DAYS_ROUNDED]);
}

#[test]
fn the_snapshot_warning_sentence_is_fixed_ascii_and_names_the_limit() {
    assert_eq!(RETAIN_DAYS_ROUNDED, "retain_days_rounded");
    assert_eq!(SNAPSHOT_WARNINGS.len(), 1);
    let (code, text) = SNAPSHOT_WARNINGS[0];
    assert_eq!(code, RETAIN_DAYS_ROUNDED);
    for others in [AI_WARNINGS, HOST_WARNINGS, from_setup::SETUP_WARNINGS] {
        assert!(!others.iter().any(|(c, _)| *c == code));
    }
    assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
    assert_eq!(text.trim(), text);
    let max = pezate_config::RETAIN_DAYS_MAX;
    assert!(text.contains(&format!("more than {max}, so it is read as {max}:")));
    assert!(text.contains(&format!("at most {max} days old")));
    assert!(text.contains(&format!("from 1 to {max}")));
}

// The executor's restart after a write.
#[path = "tests_executor_restart.rs"]
mod executor_restart_tests;
