// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The files in `packaging/` agree with what the programs check: the
//! tmpfiles.d directories with the daemon's start-up checks, the polkit
//! plan-id pattern with `is_plan_id`, and the units' key lines.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use pezated_exec::Kind;

const SYSUSERS: &str = include_str!("../../../packaging/sysusers.d/pezate.conf");
const TMPFILES: &str = include_str!("../../../packaging/tmpfiles.d/pezate.conf");
const EXEC_UNIT: &str = include_str!("../../../packaging/systemd/pezated-exec.service");
const PLAN_UNIT: &str = include_str!("../../../packaging/systemd/pezated-plan.service");
const PLAN_UNIT_PATH: &str = "packaging/systemd/pezated-plan.service";
const COLLECT_UNIT: &str = include_str!("../../../packaging/systemd/pezated-collect.service");
const FETCH_UNIT: &str = include_str!("../../../packaging/systemd/pezate-fetch.service");
const FETCH_TIMER: &str = include_str!("../../../packaging/systemd/pezate-fetch.timer");
const ROLLBACK_UNIT: &str = include_str!("../../../packaging/systemd/pezate-rollback@.service");
const HOLD_UNIT: &str = include_str!("../../../packaging/systemd/pezate-hold@.service");
const DIFF_SAVE_UNIT: &str =
    include_str!("../../../packaging/systemd/pezate-diffbackup-save@.service");
const DIFF_RESTORE_UNIT: &str =
    include_str!("../../../packaging/systemd/pezate-diffbackup-restore@.service");
const POSTRM: &str = include_str!("../../../packaging/deb/postrm");
const HOLD_LIB: &str = include_str!("../../pezate-hold/src/lib.rs");
const HOLD_STORE: &str = include_str!("../../pezate-hold/src/store.rs");
const HOLD_USED: &str = include_str!("../../pezate-hold/src/used.rs");
const HOLD_RESULT: &str = include_str!("../../pezate-hold/src/result.rs");
const DIFF_LIB: &str = include_str!("../../pezate-diffbackup/src/lib.rs");
const DIFF_STORE: &str = include_str!("../../pezate-diffbackup/src/store.rs");
const DIFF_GPGV_HOME: &str = include_str!("../../pezate-diffbackup/src/gpgv_home.rs");
const DIFF_BOOT_LIST: &str = include_str!("../../pezate-diffbackup/src/boot_list.rs");
const ROLLBACK_BOOTFILES: &str = include_str!("../../pezate-rollback-host/src/bootfiles.rs");
const SETUP_LIB: &str = include_str!("../../pezate-setup-root/src/lib.rs");
const HC_UNIT: &str = include_str!("../../../packaging/systemd/pezate-healthcheck@.service");
const HC_NET_UNIT: &str =
    include_str!("../../../packaging/systemd/pezate-healthcheck-net@.service");
const NOTIFY_UNIT: &str = include_str!("../../../packaging/systemd/pezate-notify.service");
const NOTIFY_PATH: &str = include_str!("../../../packaging/systemd/pezate-notify.path");
const NOTIFY_TIMER: &str = include_str!("../../../packaging/systemd/pezate-notify.timer");
const AUDIT_UNIT: &str = include_str!("../../../packaging/systemd/pezated-audit.service");
const AUDIT_PATH: &str = include_str!("../../../packaging/systemd/pezated-audit.path");
const AUDIT_TIMER: &str = include_str!("../../../packaging/systemd/pezated-audit.timer");
const SCAN_UNIT: &str = include_str!("../../../packaging/systemd/pezate-scan.service");
const SCAN_TIMER: &str = include_str!("../../../packaging/systemd/pezate-scan.timer");
const POSTINST: &str = include_str!("../../../packaging/deb/postinst");
const PRERM: &str = include_str!("../../../packaging/deb/prerm");
const POLKIT_FIXED: &str = include_str!("../../../packaging/polkit-1/pezate-fixed.rules");
const POLKIT_TEMPLATE: &str = include_str!("../../../packaging/polkit-1/pezate-config.rules.in");
const POLKIT_DENY: &str = include_str!("../../../packaging/polkit-1/pezate-deny.rules");
const README: &str = include_str!("../../../packaging/README");
const MAN_PEZATE: &str = include_str!("../../../man/pezate.1");
const RENDER_HEADING: &str = include_str!("../../pezate-render/src/heading.rs");
const SERVER_RS: &str = include_str!("../src/server.rs");

const EXEC_USER: &str = "pezate-exec";
const STATE_DIR: &str = "/var/lib/pezate-exec";
const LOG_DIR: &str = "/var/log/pezate-exec";

/// One `d` line of the tmpfiles.d file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dir {
    path: String,
    mode: u32,
    user: String,
    group: String,
}

fn words(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

fn dirs() -> Vec<Dir> {
    TMPFILES
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let w = words(l);
            assert_eq!(w.len(), 6, "six fields: {l}");
            assert_eq!(w[0], "d", "only d lines: {l}");
            assert_eq!(w[5], "-", "no age: {l}");
            assert_eq!(w[2].len(), 4, "four-digit mode: {l}");
            Dir {
                path: w[1].to_string(),
                mode: u32::from_str_radix(w[2], 8).unwrap(),
                user: w[3].to_string(),
                group: w[4].to_string(),
            }
        })
        .collect()
}

fn dir(path: &str) -> Dir {
    dirs()
        .into_iter()
        .find(|d| d.path == path)
        .unwrap_or_else(|| panic!("no tmpfiles.d line for {path}"))
}

/// The group each socket's directory must have: the same names `main.rs`
/// looks up for `SocketSpec::dir_group`.
fn socket_group(k: Kind) -> &'static str {
    match k {
        Kind::Plan => "pezate",
        Kind::Admin => "pezate-admin",
        Kind::Audit => "pezate-audit",
    }
}

#[test]
fn socket_directories_pass_the_start_up_check() {
    let run = dir(pezate_ipc::RUNTIME_DIR);
    // check_runtime_dir: owned by the executor, mode & 0o022 == 0.
    assert_eq!(run.user, EXEC_USER);
    assert_eq!(run.mode & 0o022, 0);
    // Clients must be able to pass through it.
    assert_eq!(run.mode & 0o001, 0o001);
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        let path = format!("{}/{}", pezate_ipc::RUNTIME_DIR, k.dir());
        assert_eq!(
            Path::new(k.default_path()).parent(),
            Some(Path::new(&path)),
            "{k:?} socket lives in its directory"
        );
        let d = dir(&path);
        // check_socket_dir: owner, exact group, mode & 0o027 == 0, and
        // setgid, so the socket gets the directory's group.
        assert_eq!(d.user, EXEC_USER, "{path}");
        assert_eq!(d.group, socket_group(k), "{path}");
        assert_eq!(d.mode & 0o027, 0, "{path}");
        assert_eq!(d.mode & 0o2000, 0o2000, "{path} setgid");
        // The group must be able to reach the socket inside.
        assert_eq!(d.mode & 0o010, 0o010, "{path}");
    }
}

/// The rollback tombstones: written only by the root helper, read by the
/// executor's group, closed to everyone else.
#[test]
fn tombstone_directories_are_root_with_the_executor_group() {
    for path in [
        "/var/lib/pezate-runner",
        "/var/lib/pezate-runner/rolled_back",
    ] {
        let d = dir(path);
        assert_eq!(d.user, "root", "{path}");
        assert_eq!(d.group, EXEC_USER, "{path}");
        assert_eq!(d.mode, 0o750, "{path}");
    }
    // A rollback must start without that mount.
    assert!(!ROLLBACK_UNIT.contains("RequiresMountsFor=/var/lib/pezate-runner"));
}

#[test]
fn tmpfiles_has_the_lines_the_server_documents() {
    let have: BTreeSet<Vec<&str>> = TMPFILES.lines().map(words).collect();
    let documented: Vec<Vec<&str>> = SERVER_RS
        .lines()
        .filter_map(|l| l.strip_prefix("//! "))
        .filter(|l| l.starts_with("d /run/pezate-exec"))
        .map(words)
        .collect();
    assert_eq!(documented.len(), 4, "server.rs documents four lines");
    for line in documented {
        assert!(have.contains(&line), "missing in tmpfiles.d: {line:?}");
    }
}

/// The socket directories are setgid, so that each socket (0660) gets
/// the group of its directory: the planner, the people and the auditor
/// reach exactly their own socket.
#[test]
fn socket_directories_are_setgid() {
    for (path, group) in [
        ("/run/pezate-exec/plan", "pezate"),
        ("/run/pezate-exec/admin", "pezate-admin"),
        ("/run/pezate-exec/audit", "pezate-audit"),
    ] {
        let d = dir(path);
        assert_eq!(d.user, EXEC_USER, "{path}");
        assert_eq!(d.group, group, "{path}");
        assert_eq!(d.mode, 0o2750, "{path}");
    }
}

#[test]
fn state_and_rollback_directories() {
    let state = dir(STATE_DIR);
    assert_eq!(state.user, EXEC_USER);
    assert_eq!(
        state.mode & 0o077,
        0,
        "StateFile wants no group or other access"
    );

    // The real check, on a directory made with the same mode.
    let tmp = std::env::temp_dir().join(format!("pezate-packaging-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir(&tmp).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(state.mode)).unwrap();
    let me = std::fs::metadata("/proc/self")
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
        .unwrap();
    let ok = pezate_exec_host::state::StateFile::new(&tmp, "state.json", me);
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(ok.is_ok(), "StateFile::new accepts mode {:o}", state.mode);

    let rb_path = pezated_exec::rollback::result_dir(Path::new(STATE_DIR));
    assert_eq!(rb_path, Path::new(pezated_exec::rollback::RESULT_DIR));
    let rb = dir(pezated_exec::rollback::RESULT_DIR);
    assert_eq!(rb.user, "root");
    assert_eq!(rb.group, EXEC_USER);
    assert_eq!(rb.mode, pezated_exec::rollback::DIR_MODE);
}

/// The notifier's state stays its own; its status for `pezate status`
/// is in a separate directory that everyone may read and only it may
/// write.
#[test]
fn notifier_status_is_apart_from_its_state() {
    let state = dir("/var/lib/pezate-notify");
    assert_eq!(state.user, "pezate-notify");
    assert_eq!(state.mode, 0o700, "the state directory stays closed");
    let st = dir("/run/pezate-notify-status");
    assert_eq!(st.user, "pezate-notify");
    assert_eq!(st.group, "pezate-notify");
    assert_eq!(st.mode, 0o755);
    // From tmpfiles.d, not removed by systemd when a oneshot run ends.
    assert!(key(NOTIFY_UNIT, "RuntimeDirectory").is_empty());
}

/// The notification spool: the executor owns it and writes 0640 files;
/// the setgid bit gives them the notifier's group, which the executor is
/// not a member of. The same check as notify.rs makes at write time.
#[test]
fn notify_spool_gives_files_the_notifier_group() {
    let d = dir("/run/pezate-exec/notify");
    assert_eq!(d.user, EXEC_USER);
    assert_eq!(d.group, "pezate-notify");
    assert_eq!(
        d.mode & 0o2000,
        0o2000,
        "setgid, so files get pezate-notify"
    );
    assert_eq!(d.mode & 0o027, 0, "the check in notify.rs");
    assert_eq!(d.mode & 0o050, 0o050, "the group can list and read");
    assert_eq!(pezated_exec::notify::SPOOL_MODE & 0o040, 0o040);
    assert_eq!(pezated_exec::notify::SPOOL_MODE & 0o007, 0);
    // The notifier is in no group but its own.
    assert!(service_users().contains("pezate-notify"));
    assert!(!SYSUSERS
        .lines()
        .map(words)
        .any(|w| w.first() == Some(&"m") && w.get(1) == Some(&"pezate-notify")));
}

/// The base of gpgv's home directories for the security-update check:
/// the path the code uses, owned by the executor and exactly 0700 (the
/// mode the gpgv call checks before each run), below the runtime
/// directory the executor's unit lets it write under ProtectSystem=strict.
#[test]
fn gpgv_home_base_is_the_executors_own() {
    let path = pezate_apt_index::gpgv::GPGV_HOMEDIR;
    assert_eq!(path, "/run/pezate-exec/gpgv");
    let lines: Vec<Vec<&str>> = TMPFILES
        .lines()
        .map(words)
        .filter(|w| w.get(1) == Some(&path))
        .collect();
    assert_eq!(
        lines,
        [vec!["d", path, "0700", EXEC_USER, EXEC_USER, "-"]],
        "exactly one tmpfiles.d line"
    );
    assert!(path.starts_with(&format!("{}/", pezate_ipc::RUNTIME_DIR)));
    assert!(key(EXEC_UNIT, "ReadWritePaths")
        .iter()
        .any(|v| v.split_whitespace().any(|p| p == pezate_ipc::RUNTIME_DIR)));
}

#[test]
fn log_directory_gives_files_the_admin_group() {
    let d = dir(LOG_DIR);
    assert_eq!(d.user, EXEC_USER);
    assert_eq!(d.group, "pezate-admin");
    assert_eq!(d.mode & 0o2000, 0o2000, "setgid, so files get pezate-admin");
    assert_eq!(d.mode & 0o027, 0);
    assert_eq!(d.mode & 0o050, 0o050, "the group can list and read");
    assert_eq!(pezated_exec::audit::LOG_MODE & 0o040, 0o040);
}

#[test]
fn every_tmpfiles_owner_is_made_by_sysusers() {
    let mut users = BTreeSet::new();
    let mut groups = BTreeSet::new();
    for l in SYSUSERS.lines() {
        let w = words(l);
        match w.first() {
            Some(&"u") => {
                users.insert(w[1]);
                groups.insert(w[1]);
            }
            Some(&"g") => {
                groups.insert(w[1]);
            }
            Some(&"m") => {}
            Some(t) if t.starts_with('#') => {}
            None => {}
            Some(other) => panic!("unexpected sysusers line type {other}: {l}"),
        }
    }
    let want: BTreeSet<&str> = [
        "pezate-exec",
        "pezate",
        "pezate-collect",
        "pezate-audit",
        "pezate-notify",
        "pezate-scan",
        "pezate-setup",
        "pezate-gpgv",
    ]
    .into();
    assert_eq!(users, want);
    assert!(groups.contains("pezate-admin"));
    assert!(!users.contains("pezate-admin"));
    for d in dirs() {
        assert!(d.user == "root" || users.contains(d.user.as_str()), "{d:?}");
        assert!(
            d.group == "root" || groups.contains(d.group.as_str()),
            "{d:?}"
        );
    }
}

/// The collector's directories come from tmpfiles.d, owned by its user
/// and group. The planner (in that group) can read feeds/ and nothing
/// else: input/ holds raw notices whose free text must never reach it.
#[test]
fn collector_directories() {
    for (path, mode) in [
        ("/var/lib/pezate-collect", 0o751),
        ("/var/lib/pezate-collect/feeds", 0o750),
        ("/var/lib/pezate-collect/input", 0o700),
        ("/var/lib/pezate-collect/input/ubuntu-osv", 0o700),
        ("/var/lib/pezate-collect/input/crates-io-osv", 0o700),
        ("/var/lib/pezate-collect/fetch", 0o700),
        ("/var/lib/pezate-collect/status", 0o755),
    ] {
        let d = dir(path);
        assert_eq!(d.user, "pezate-collect", "{path}");
        assert_eq!(d.group, "pezate-collect", "{path}");
        assert_eq!(d.mode, mode, "{path}");
    }
    // Below the top directory, the group can read feeds/ and status/,
    // and others only status/ (collect-status.json holds no advisory
    // content). Others may pass through the top directory but not list it.
    // The scanner's OSV index directory is the one place below it with
    // another group: pezate-scan reads lang-osv.idx there, and cannot
    // write.
    let index = dir("/var/lib/pezate-collect/scan-index");
    assert_eq!(index.user, "pezate-collect");
    assert_eq!(index.group, "pezate-scan");
    assert_eq!(index.mode, 0o2750);
    let collector = |bit: u32| -> Vec<String> {
        dirs()
            .into_iter()
            .filter(|d| d.path.starts_with("/var/lib/pezate-collect/") && d.mode & bit != 0)
            .map(|d| d.path)
            .collect()
    };
    assert_eq!(
        collector(0o040),
        [
            "/var/lib/pezate-collect/feeds",
            "/var/lib/pezate-collect/status",
            "/var/lib/pezate-collect/scan-index"
        ]
    );
    assert_eq!(collector(0o004), ["/var/lib/pezate-collect/status"]);
    assert_eq!(dir("/var/lib/pezate-collect").mode & 0o007, 0o001);
}

/// The only supplementary group: the planner in pezate-collect, to read
/// the feeds.
#[test]
fn only_the_planner_has_a_supplementary_group() {
    let m: Vec<Vec<&str>> = SYSUSERS
        .lines()
        .map(words)
        .filter(|w| w.first() == Some(&"m"))
        .collect();
    assert_eq!(m, [vec!["m", "pezate", "pezate-collect"]]);
}

/// `^<literal>[<class>]{m,n}$`, the only regular expression form the
/// polkit rules use. Parsed here so the test runs the very pattern text.
struct Pattern {
    prefix: String,
    class: Vec<(u8, u8)>,
    min: usize,
    max: usize,
}

impl Pattern {
    fn parse(re: &str) -> Pattern {
        let body = re
            .strip_prefix('^')
            .and_then(|r| r.strip_suffix('$'))
            .expect("anchored");
        let open = body.find('[').expect("a class");
        let prefix = body[..open].to_string();
        assert!(prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        let close = body.find(']').expect("class end");
        let inner = &body.as_bytes()[open + 1..close];
        let mut class = Vec::new();
        let mut i = 0;
        while i < inner.len() {
            if i + 2 < inner.len() && inner[i + 1] == b'-' {
                class.push((inner[i], inner[i + 2]));
                i += 3;
            } else {
                class.push((inner[i], inner[i]));
                i += 1;
            }
        }
        let q = body[close + 1..]
            .strip_prefix('{')
            .and_then(|r| r.strip_suffix('}'))
            .expect("a {m,n} quantifier");
        let (min, max) = q.split_once(',').expect("m,n");
        Pattern {
            prefix,
            class,
            min: min.parse().unwrap(),
            max: max.parse().unwrap(),
        }
    }

    fn matches(&self, s: &str) -> bool {
        let Some(rest) = s.strip_prefix(self.prefix.as_str()) else {
            return false;
        };
        let n = rest.chars().count();
        n >= self.min
            && n <= self.max
            && rest.chars().all(|c| {
                u8::try_from(u32::from(c))
                    .is_ok_and(|b| self.class.iter().any(|&(lo, hi)| lo <= b && b <= hi))
            })
    }
}

fn js_string(src: &str, name: &str) -> String {
    let line = src
        .lines()
        .find_map(|l| l.trim().strip_prefix(&format!("var {name} = \"")))
        .unwrap_or_else(|| panic!("var {name}"));
    line.strip_suffix("\";")
        .expect("string literal")
        .to_string()
}

fn plan_id_pattern() -> Pattern {
    let line = POLKIT_FIXED
        .lines()
        .find_map(|l| l.trim().strip_prefix("var PLAN_ID = /"))
        .expect("var PLAN_ID");
    Pattern::parse(
        line.strip_suffix("/;")
            .expect("regex literal without flags"),
    )
}

#[test]
fn polkit_plan_id_pattern_agrees_with_is_plan_id() {
    let p = plan_id_pattern();
    let mut samples: Vec<String> = [
        "",
        "p",
        "pp",
        "pp-",
        "pp--",
        "pp-1",
        "pp-a",
        "pp-A",
        "pp-_",
        "pp-.",
        "pp-a/b",
        "pp-a b",
        "pp-a\n",
        "\npp-a",
        "PP-a",
        "qp-a",
        "pp_a",
        "pp-\u{e9}",
        "pp-a\u{0}",
        "pp-a.service",
        "pp-20261122-0001",
        "xpp-a",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for n in 58..=66 {
        samples.push(format!("pp-{}", "a".repeat(n)));
        samples.push(format!("pp-{}", "-".repeat(n)));
    }
    // Every string of up to 5 characters over a small alphabet.
    let alphabet = ['p', '-', 'a', '0', 'Z', '_', '@', '.'];
    let mut level = vec![String::new()];
    for _ in 0..5 {
        let mut next = Vec::new();
        for s in &level {
            for c in alphabet {
                next.push(format!("{s}{c}"));
            }
        }
        samples.extend(next.iter().cloned());
        level = next;
    }
    let mut accepted = 0;
    for s in &samples {
        let want = pezate_plan_model::is_plan_id(s);
        assert_eq!(p.matches(s), want, "{s:?}");
        accepted += usize::from(want);
    }
    assert!(accepted > 10 && accepted < samples.len());
}

#[test]
fn polkit_rollback_unit_name_matches_the_executor() {
    let prefix = js_string(POLKIT_FIXED, "ROLLBACK_PREFIX");
    let suffix = js_string(POLKIT_FIXED, "ROLLBACK_SUFFIX");
    let unit = pezate_exec_host::systemd_actions::RollbackUnit::for_plan("pp-1").unwrap();
    assert_eq!(unit.as_str(), format!("{prefix}pp-1{suffix}"));
    // Health-check units are matched whole, from the list the
    // configuration gives (pezate-config-apply fills it).
    assert!(POLKIT_TEMPLATE.contains("HEALTHCHECK_UNITS.indexOf(unit) >= 0"));
    for net in [false, true] {
        let hc = pezate_exec_host::systemd_actions::healthcheck_unit("web", net).unwrap();
        let cfg = pezate_config::HealthcheckProfile {
            name: "web".into(),
            net,
        };
        assert_eq!(hc, cfg.unit(), "executor and rules agree");
    }
}

/// The string elements of `var <name> = ["a", "b"];` in the rules.
fn js_array(src: &str, name: &str) -> Vec<String> {
    let line = src
        .lines()
        .find_map(|l| l.trim().strip_prefix(&format!("var {name} = [")))
        .unwrap_or_else(|| panic!("var {name}"));
    let inner = line.strip_suffix("];").expect("array literal");
    inner
        .split(", ")
        .map(|e| {
            e.strip_prefix('"')
                .and_then(|e| e.strip_suffix('"'))
                .expect("string element")
                .to_string()
        })
        .collect()
}

#[test]
fn polkit_check_units_match_the_executor() {
    let units = js_array(POLKIT_FIXED, "CHECK_UNITS");
    let fixed: Vec<String> = pezate_exec_host::systemd_actions::FixedUnit::ALL
        .iter()
        .map(|u| u.as_str().to_string())
        .collect();
    assert_eq!(units, fixed);
    assert_eq!(units, ["pezate-fetch.service", "pezate-scan.service"]);
    for u in &units {
        assert!(!u.contains('@') && !u.contains('*'), "{u}");
        assert!(u.ends_with(".service"), "{u}");
    }
    // The units are shipped, and the timers check reads too.
    assert!(FETCH_UNIT.contains("ExecStart=/usr/libexec/pezate/pezate-fetch\n"));
    assert!(SCAN_UNIT.contains("ExecStart=/usr/libexec/pezate/pezated-scan\n"));
    assert!(FETCH_TIMER.contains("WantedBy=timers.target"));
    assert!(SCAN_TIMER.contains("WantedBy=timers.target"));
}

/// The `org.freedesktop.systemd1.manage-units` branch of the fixed rules,
/// as code lines, up to its closing brace.
fn manage_units_branch() -> Vec<String> {
    let lines = code(POLKIT_FIXED, "//");
    let start = lines
        .iter()
        .position(|l| l == "if (action.id === \"org.freedesktop.systemd1.manage-units\") {")
        .expect("the manage-units branch");
    let end = lines[start..]
        .iter()
        .position(|l| l == "return polkit.Result.NOT_HANDLED;")
        .expect("its end")
        + start;
    lines[start + 1..=end].to_vec()
}

/// What the fixed rules answer for pezate-exec and manage-units, modelled
/// on the branch [`manage_units_branch`] checks line by line: YES only for
/// the verb start and a rollback, hold, diff-backup save or diff-backup
/// restore instance or a check unit.
fn fixed_grants_start(verb: &str, unit: &str) -> bool {
    let plan_id = plan_id_pattern();
    let instance = |prefix: &str, suffix: &str| {
        let p = js_string(POLKIT_FIXED, prefix);
        let s = js_string(POLKIT_FIXED, suffix);
        unit.strip_prefix(p.as_str())
            .and_then(|r| r.strip_suffix(s.as_str()))
            .is_some_and(|id| plan_id.matches(id))
    };
    let check_units = js_array(POLKIT_FIXED, "CHECK_UNITS");
    verb == "start"
        && (instance("ROLLBACK_PREFIX", "ROLLBACK_SUFFIX")
            || instance("HOLD_PREFIX", "HOLD_SUFFIX")
            || instance("DIFF_SAVE_PREFIX", "DIFF_SAVE_SUFFIX")
            || instance("DIFF_RESTORE_PREFIX", "DIFF_RESTORE_SUFFIX")
            || check_units.iter().any(|u| u == unit))
}

#[test]
fn polkit_grants_the_check_units_start_and_nothing_else() {
    // The branch is exactly five start grants, then NOT_HANDLED: the
    // model below is this text.
    let want = [
        "if (action.lookup(\"verb\") === \"start\" &&",
        "isRollbackUnit(action.lookup(\"unit\"))) {",
        "return polkit.Result.YES;",
        "}",
        "if (action.lookup(\"verb\") === \"start\" &&",
        "isHoldUnit(action.lookup(\"unit\"))) {",
        "return polkit.Result.YES;",
        "}",
        "if (action.lookup(\"verb\") === \"start\" &&",
        "isDiffSaveUnit(action.lookup(\"unit\"))) {",
        "return polkit.Result.YES;",
        "}",
        "if (action.lookup(\"verb\") === \"start\" &&",
        "isDiffRestoreUnit(action.lookup(\"unit\"))) {",
        "return polkit.Result.YES;",
        "}",
        "if (action.lookup(\"verb\") === \"start\" &&",
        "isCheckUnit(action.lookup(\"unit\"))) {",
        "return polkit.Result.YES;",
        "}",
        "return polkit.Result.NOT_HANDLED;",
    ];
    assert_eq!(manage_units_branch(), want);
    let c = code(POLKIT_FIXED, "//").join("\n");
    assert_eq!(
        c.matches("CHECK_UNITS").count(),
        2,
        "declared and read once"
    );
    assert_eq!(
        c.matches("isCheckUnit(").count(),
        2,
        "defined and used once"
    );
    for unit in ["pezate-fetch.service", "pezate-scan.service"] {
        assert!(fixed_grants_start("start", unit), "{unit}");
        // No other verb, as systemd names them for manage-units.
        for verb in [
            "restart",
            "reload",
            "stop",
            "try-restart",
            "reload-or-restart",
            "reload-or-try-restart",
            "kill",
            "reset-failed",
            "set-property",
            "Start",
            "",
        ] {
            assert!(!fixed_grants_start(verb, unit), "{verb} {unit}");
        }
    }
    // Only the two names, whole: no alias, template, instance, other
    // type, missing suffix, or other pezate unit.
    for unit in [
        "pezate-fetch",
        "pezate-scan",
        "pezate-fetch.timer",
        "pezate-scan.timer",
        "pezate-fetch@.service",
        "pezate-fetch@x.service",
        "pezate-scan@pp-1.service",
        "pezate-fetch.service.d",
        "pezate-fetch.service ",
        " pezate-fetch.service",
        "PEZATE-FETCH.SERVICE",
        "pezate-fetch-alias.service",
        "fetch.service",
        "pezate-fetch.servic",
        "pezated-collect.service",
        "pezated-plan.service",
        "pezated-exec.service",
        "pezate-notify.service",
        "pezate-healthcheck@web.service",
        "pezate-fetch.service,pezate-scan.service",
        "",
    ] {
        assert!(!fixed_grants_start("start", unit), "{unit:?}");
    }
    // The rollback and hold grants are unchanged by it.
    assert!(fixed_grants_start("start", "pezate-rollback@pp-1.service"));
    assert!(fixed_grants_start("start", "pezate-hold@pp-1.service"));
    assert!(!fixed_grants_start("stop", "pezate-rollback@pp-1.service"));
}

/// The non-comment lines of a file.
fn code(src: &str, comment: &str) -> Vec<String> {
    src.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(comment))
        .map(str::to_string)
        .collect()
}

fn action_ids(src: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for l in code(src, "//") {
        let mut rest = l.as_str();
        while let Some(i) = rest.find("\"org.") {
            let tail = &rest[i + 1..];
            let end = tail.find('"').expect("closed string");
            ids.insert(tail[..end].to_string());
            rest = &tail[end..];
        }
    }
    ids
}

#[test]
fn polkit_rules_grant_only_the_expected_actions() {
    let fixed = action_ids(POLKIT_FIXED);
    // Of PackageKit, only system-update (UpdatePackages, only-trusted).
    let want: BTreeSet<String> = [
        "org.freedesktop.packagekit.system-update".to_string(),
        "org.freedesktop.systemd1.manage-units".to_string(),
    ]
    .into();
    assert_eq!(fixed, want);
    let fixed_code = code(POLKIT_FIXED, "//").join("\n");
    for never in [
        "package-install",
        "package-reinstall",
        "package-downgrade",
        "package-remove",
        "system-trust-signing-key",
        "package-eula-accept",
        "system-sources-configure",
        "packagekit.\"",
        "indexOf(\"org.freedesktop.packagekit",
        "startsWith",
        "endsWith",
        "includes(",
        "test(action.lookup(\"unit\"))",
    ] {
        assert!(!fixed_code.contains(never), "{never}");
    }
    // indexOf only as the whole-name match of the check units, in
    // isCheckUnit: an element of a fixed array, after a string check.
    assert_eq!(fixed_code.matches("indexOf(").count(), 1);
    assert!(fixed_code.contains(
        "function isCheckUnit(unit) {\nif (typeof unit !== \"string\") {\nreturn false;\n}\nreturn CHECK_UNITS.indexOf(unit) >= 0;\n}"
    ));
    // Every manage-units grant is for the verb start.
    assert_eq!(fixed_code.matches("action.lookup(\"verb\")").count(), 5);
    assert_eq!(
        fixed_code
            .matches("action.lookup(\"verb\") === \"start\" &&")
            .count(),
        5
    );
    // The grant is an exact comparison of the action id, after the user
    // check.
    let user = fixed_code.find("subject.user !== EXEC_USER").unwrap();
    let pk = fixed_code
        .find("action.id === \"org.freedesktop.packagekit.system-update\"")
        .unwrap();
    assert!(user < pk);
    let template = action_ids(POLKIT_TEMPLATE);
    assert_eq!(
        template,
        ["org.freedesktop.systemd1.manage-units".to_string()].into()
    );
    for src in [POLKIT_FIXED, POLKIT_TEMPLATE] {
        assert_eq!(js_string(src, "EXEC_USER"), EXEC_USER);
        let c = code(src, "//").join("\n");
        assert!(!c.contains("manage-unit-files"));
        assert!(!c.contains("reload-daemon"));
        assert!(
            !c.contains("Result.NO;"),
            "never NO, only YES or NOT_HANDLED"
        );
        assert!(!c.contains("subject.isInGroup"));
    }
    // Each placeholder exactly once, and nothing else looks like one.
    for name in [
        "PEZATE_ALLOWED_UNITS",
        "PEZATE_STOP_UNITS",
        "PEZATE_HEALTHCHECK_UNITS",
    ] {
        assert_eq!(POLKIT_TEMPLATE.matches(&format!("@{name}@")).count(), 1);
    }
    assert_eq!(POLKIT_TEMPLATE.matches("@PEZATE_").count(), 3);
    assert!(!POLKIT_FIXED.contains("@PEZATE_"));
}

/// The template grants restart and reload for the allow-list, and stop
/// only for the stop list that pezate-config-apply computes with
/// pezate-unit-policy; the template's version is the one
/// this build accepts.
#[test]
fn polkit_template_grants_stop_only_for_the_stop_list() {
    let c = code(POLKIT_TEMPLATE, "//").join("\n");
    assert!(c.contains("var ALLOWED_UNITS = @PEZATE_ALLOWED_UNITS@;"));
    assert!(c.contains("var STOP_UNITS = @PEZATE_STOP_UNITS@;"));
    assert!(c.contains("var UNIT_VERBS = [\"restart\", \"reload\"];"));
    assert!(c.contains("UNIT_VERBS.indexOf(verb) >= 0 && ALLOWED_UNITS.indexOf(unit) >= 0"));
    assert!(c.contains("verb === \"stop\" && STOP_UNITS.indexOf(unit) >= 0"));
    // "stop" occurs once, in that comparison; STOP_UNITS is read only
    // there, and ALLOWED_UNITS never next to "stop".
    assert_eq!(c.matches("\"stop\"").count(), 1);
    assert_eq!(c.matches("STOP_UNITS.indexOf").count(), 1);
    assert_eq!(c.matches("ALLOWED_UNITS.indexOf").count(), 1);
    // No copy of the protected list or of its matching in the rules.
    for e in pezate_unit_policy::PROTECTED_STOP_UNITS {
        let name = match e.split_once(pezate_unit_policy::PROTECTED_TEMPLATE_MARK) {
            Some((name, _)) => format!("{name}@"),
            None => e.to_string(),
        };
        assert!(!c.contains(&name), "{e}");
    }
    assert!(!c.contains("toLowerCase"));
    let version: Vec<&str> = POLKIT_TEMPLATE
        .lines()
        .filter_map(|l| l.strip_prefix("// pezate-template-version: "))
        .collect();
    assert_eq!(
        version,
        [pezate_config::applied::TEMPLATE_VERSION.to_string()]
    );
    assert_eq!(pezate_config::applied::TEMPLATE_VERSION, 3);
}

/// The units that read feeds or AI answers have a memory limit, so that a
/// larger input than expected cannot take the memory of the whole host.
#[test]
fn feed_and_plan_units_have_a_memory_limit() {
    for (name, u, max) in [
        ("pezated-collect", COLLECT_UNIT, "1G"),
        ("pezate-fetch", FETCH_UNIT, "1G"),
        ("pezated-plan", PLAN_UNIT, "768M"),
        ("pezated-scan", SCAN_UNIT, "1G"),
    ] {
        assert_eq!(key(u, "MemoryMax"), [max], "{name}");
        assert_eq!(
            key(u, "MemorySwapMax"),
            ["0"],
            "{name}: the limit must not spill to swap"
        );
    }
}

fn unit_lines(src: &str) -> Vec<String> {
    code(src, "#")
}

fn has(src: &str, line: &str) -> bool {
    unit_lines(src).iter().any(|l| l == line)
}

fn key(src: &str, k: &str) -> Vec<String> {
    let p = format!("{k}=");
    unit_lines(src)
        .iter()
        .filter_map(|l| l.strip_prefix(&p).map(str::to_string))
        .collect()
}

#[test]
fn executor_unit_key_lines() {
    let u = EXEC_UNIT;
    assert!(has(u, "User=pezate-exec"));
    assert!(has(u, "Group=pezate-exec"));
    assert!(has(u, "UnsetEnvironment=DBUS_SYSTEM_BUS_ADDRESS"));
    assert!(has(u, "ExecStart=/usr/libexec/pezate/pezated-exec"));
    assert!(has(u, "Restart=on-failure"));
    assert!(has(u, "NoNewPrivileges=yes"));
    assert!(has(u, "CapabilityBoundingSet="));
    assert!(has(u, "[Install]"));
    for k in [
        "WatchdogSec",
        "RuntimeDirectory",
        "StateDirectory",
        "LogsDirectory",
        "SupplementaryGroups",
        "PrivateNetwork",
        "PrivateUsers",
        "DynamicUser",
    ] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
    let rw: BTreeSet<String> = key(u, "ReadWritePaths")
        .iter()
        .flat_map(|v| v.split_whitespace().map(str::to_string))
        .collect();
    let want: BTreeSet<String> = [STATE_DIR, LOG_DIR, pezate_ipc::RUNTIME_DIR]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(rw, want);
    assert_eq!(key(u, "RestrictAddressFamilies"), ["AF_UNIX"]);
}

#[test]
fn executor_unit_restarts_only_on_transient_failures() {
    // Exit statuses that may pass by themselves: anything not listed (1),
    // host or filesystem setup (11), a failed write (14), the core (15).
    let transient: BTreeSet<u8> = [1, 11, 14, 15].into();
    let all: BTreeSet<u8> = pezated_exec::codes::CODES.iter().map(|c| c.1).collect();
    let want: BTreeSet<u8> = all.difference(&transient).copied().collect();
    let got: BTreeSet<u8> = key(EXEC_UNIT, "RestartPreventExitStatus")
        .iter()
        .flat_map(|v| v.split_whitespace().map(|n| n.parse::<u8>().unwrap()))
        .collect();
    assert_eq!(got, want, "a new exit status needs a decision here");
}

#[test]
fn planner_and_rollback_units() {
    assert!(has(PLAN_UNIT, "User=pezate"));
    assert!(has(PLAN_UNIT, "Type=oneshot"));
    assert!(!has(PLAN_UNIT, "[Install]"));
    assert!(key(PLAN_UNIT, "RuntimeDirectory").is_empty());

    assert!(has(ROLLBACK_UNIT, "User=root"));
    assert!(has(ROLLBACK_UNIT, "Type=oneshot"));
    assert!(has(
        ROLLBACK_UNIT,
        "ExecStart=/usr/libexec/pezate/pezate-rollback %i"
    ));
    assert!(!has(ROLLBACK_UNIT, "[Install]"), "static template");
    for u in [EXEC_UNIT, PLAN_UNIT, ROLLBACK_UNIT] {
        assert!(key(u, "WatchdogSec").is_empty());
    }
}

/// The rollback unit sees / read-only except /.snapshots (snapper rollback
/// needs it writable for the default-subvolume switch, and the helper's
/// own checks read through it) and the helper's two state directories,
/// and nothing in it can mount or remount to undo that view.
#[test]
fn rollback_unit_sandbox() {
    let u = ROLLBACK_UNIT;
    assert_eq!(key(u, "ProtectSystem"), ["strict"]);
    assert_eq!(
        key(u, "ReadWritePaths"),
        ["/.snapshots -/var/lib/pezate-exec/rollback -/var/lib/pezate-runner/rolled_back"]
    );
    assert_eq!(key(u, "ReadOnlyPaths"), ["/run"]);
    // "~" inverts only at the start of a list, so the deny is its own line.
    assert_eq!(key(u, "SystemCallFilter"), ["@system-service", "~@mount"]);
    assert!(key(u, "SystemCallFilter")
        .iter()
        .flat_map(|v| v.split_whitespace())
        .all(|w| w != "@mount"));
    assert_eq!(key(u, "SystemCallErrorNumber"), ["EPERM"]);
    assert_eq!(key(u, "RestrictNamespaces"), ["yes"]);
}

/// The planner reads its advisories from the collector's feed directory,
/// and nothing in its sandbox hides that directory or the feeds' owner.
/// The model endpoint's key reaches the planner only through systemd:
/// one LoadCredential= line from a root-only, package-owned directory,
/// never through the environment or SetCredential=.
#[test]
fn planner_gets_the_ai_key_as_a_credential() {
    const BUILD_TEST_DEB: &str = include_str!("../../../packaging/build-test-deb.sh");
    let u = PLAN_UNIT;
    assert_eq!(
        key(u, "LoadCredential"),
        ["ai-api-key:/etc/pezate/ai.d/api-key"]
    );
    // A missing key file skips the run (an unmet condition) instead of
    // failing it with 243/CREDENTIALS: the same path, in [Unit].
    let cred = key(u, "LoadCredential");
    let cred_path = cred[0].split_once(':').map(|(_, p)| p.to_string());
    assert_eq!(
        key(u, "ConditionPathExists").into_iter().next(),
        cred_path,
        "ConditionPathExists= names the LoadCredential= file"
    );
    assert_eq!(key(u, "ConditionPathExists").len(), 1);
    let cond = u.find("\nConditionPathExists=").unwrap();
    let unit_start = u.find("\n[Unit]\n").unwrap();
    let service_start = u.find("\n[Service]\n").unwrap();
    assert!(unit_start < cond && cond < service_start, "in [Unit]");
    for k in [
        "SetCredential",
        "SetCredentialEncrypted",
        "Environment",
        "EnvironmentFile",
    ] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
    assert!(BUILD_TEST_DEB.contains("\nd 0700 /etc/pezate/ai.d\n"));
    assert!(README.contains("  /etc/pezate/ai.d/ 0700 root:root\n"));
    assert!(!dirs().iter().any(|d| d.path.starts_with("/etc/")));
    assert!(POSTRM.contains("/etc/pezate/ai.d"));
    // No core dump holds the key, and the TLS trust comes only from the
    // system's store: nothing in the unit points OpenSSL elsewhere.
    assert_eq!(key(u, "LimitCORE"), ["0"]);
    for v in ["SSL_CERT_FILE", "SSL_CERT_DIR", "OPENSSL_CONF"] {
        assert!(!u.contains(v), "{v} in the planner unit");
    }
}

/// The planner never reaches the local, metadata or private addresses:
/// the fetcher's deny list exactly, the resolver stub opened, and no
/// empty IPAddress line (an empty line clears the list before it).
#[test]
fn planner_unit_denies_the_fetcher_list() {
    let u = PLAN_UNIT;
    assert_eq!(key(u, "IPAddressDeny"), key(FETCH_UNIT, "IPAddressDeny"));
    assert_eq!(key(u, "IPAddressAllow"), ["127.0.0.53/32"]);
    // The one constant `pezate status` compares the values in effect with.
    use pezate_plan_model::planner_unit as au;
    assert_eq!(key(u, "IPAddressDeny"), [au::IP_ADDRESS_DENY.join(" ")]);
    assert_eq!(key(u, "IPAddressAllow"), [au::IP_ADDRESS_ALLOW.join(" ")]);
    assert!(PLAN_UNIT_PATH.ends_with(au::PLANNER_UNIT));
    assert_eq!(key(u, "IPAddressDeny").len(), 1);
    // The whole IPv6 link-local range, not only systemd's fe80::/64.
    assert!(key(u, "IPAddressDeny")[0]
        .split_whitespace()
        .any(|w| w == "fe80::/10"));
    assert!(key(u, "PrivateNetwork").is_empty());
    for k in ["IPAddressDeny", "IPAddressAllow"] {
        assert!(key(u, k).iter().all(|v| !v.trim().is_empty()), "empty {k}=");
    }
    assert_eq!(
        key(u, "RestrictAddressFamilies"),
        ["AF_UNIX AF_INET AF_INET6"]
    );
}

#[test]
fn planner_unit_reads_the_collector_feeds() {
    let u = PLAN_UNIT;
    let exec = key(u, "ExecStart");
    assert_eq!(exec.len(), 1);
    let args: Vec<&str> = exec[0].split_whitespace().collect();
    assert_eq!(
        args,
        [
            "/usr/libexec/pezate/pezated-plan",
            "--feed-dir",
            "/var/lib/pezate-collect/feeds"
        ]
    );
    // The release and the collector's uid are found on the host, and
    // --advisories cannot be used with --feed-dir.
    for a in ["--advisories", "--release", "--feed-owner", "--os-release"] {
        assert!(!args.contains(&a), "{a}");
    }
    // The feed directory is the collector's (tmpfiles.d) and readable by
    // the planner through the group pezate-collect (sysusers.d).
    for (path, group_bits) in [
        ("/var/lib/pezate-collect", 0o010),
        ("/var/lib/pezate-collect/feeds", 0o050),
    ] {
        let d = dir(path);
        assert_eq!(
            (d.user.as_str(), d.group.as_str()),
            ("pezate-collect", "pezate-collect"),
            "{path}"
        );
        assert_eq!(d.mode & group_bits, group_bits, "{path}");
    }
    assert!(SYSUSERS
        .lines()
        .any(|l| words(l) == ["m", "pezate", "pezate-collect"]));
    assert!(has(u, "User=pezate"));
    assert!(key(u, "SupplementaryGroups").is_empty());
    // Read-only, but visible: ProtectSystem=strict leaves /var/lib readable,
    // and no path setting hides /var/lib/pezate-collect.
    assert!(has(u, "ProtectSystem=strict"));
    // Only the scanner's full facts are hidden; nothing covers the feeds.
    assert_eq!(
        key(u, "InaccessiblePaths"),
        [
            "-/var/lib/pezate-scan/admin",
            "-/run/dbus/system_bus_socket -/var/run/dbus/system_bus_socket"
        ]
    );
    for k in [
        "TemporaryFileSystem",
        "BindPaths",
        "BindReadOnlyPaths",
        "RootDirectory",
        "RootImage",
    ] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
    // Read-only is not hidden: /run only, never the feeds.
    assert_eq!(key(u, "ReadOnlyPaths"), ["/run"]);
    assert!(!has(u, "ProtectSystem=full"));
    assert_eq!(key(u, "ReadWritePaths"), ["/var/lib/pezate"]);
    // A user namespace would show the feeds' owner as nobody, and the
    // planner refuses feeds not owned by the collector's uid.
    assert!(
        key(u, "PrivateUsers").is_empty(),
        "PrivateUsers= must not be set"
    );
}

/// The offline collector has no network at all: the kernel enforces what
/// a dependency check cannot (the standard library's sockets).
#[test]
fn collector_unit_has_no_network() {
    let u = COLLECT_UNIT;
    // A successful run (exit 0, or 4 during a first fill) starts the
    // planner, which may then be started as often as the collector.
    assert_eq!(key(u, "OnSuccess"), ["pezated-plan.service"]);
    assert_eq!(key(PLAN_UNIT, "StartLimitBurst"), key(u, "StartLimitBurst"));
    assert_eq!(
        key(PLAN_UNIT, "StartLimitIntervalSec"),
        key(u, "StartLimitIntervalSec")
    );
    assert!(has(u, "User=pezate-collect"));
    assert!(has(u, "Group=pezate-collect"));
    assert!(has(u, "Type=oneshot"));
    assert!(!has(u, "[Install]"), "started by its timer");
    // Exit 4 (first fill not finished) is waiting, not a failure; 1 and
    // 2 stay failures. It runs after every fetch, so its start limit is
    // the fetcher's.
    assert_eq!(key(u, "SuccessExitStatus"), ["4"]);
    assert!(key(u, "Restart").is_empty());
    assert_eq!(key(u, "StartLimitIntervalSec"), ["1h"]);
    assert_eq!(
        key(u, "StartLimitBurst"),
        key(FETCH_UNIT, "StartLimitBurst")
    );
    // No socket family at all, and the system bus socket hidden as well
    // (PrivateNetwork=yes does not cover a socket reached by a path).
    assert_eq!(key(u, "RestrictAddressFamilies"), ["none"]);
    assert_eq!(key(u, "IPAddressDeny"), ["any"]);
    assert_eq!(key(u, "PrivateNetwork"), ["yes"]);
    assert!(key(u, "IPAddressAllow").is_empty());
    assert_eq!(
        key(u, "InaccessiblePaths"),
        ["-/run/dbus/system_bus_socket -/var/run/dbus/system_bus_socket"]
    );
    assert!(has(u, "NoNewPrivileges=yes"));
    assert!(has(u, "CapabilityBoundingSet="));
    let exec = key(u, "ExecStart");
    assert_eq!(exec.len(), 1);
    assert!(exec[0].starts_with("/usr/libexec/pezate/pezated-collect "));
    assert!(service_users().contains("pezate-collect"));
    // Its directories come from tmpfiles.d, not from systemd.
    for k in ["StateDirectory", "StateDirectoryMode", "DynamicUser"] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
    assert_eq!(key(u, "ReadWritePaths"), ["/var/lib/pezate-collect"]);
    assert!(has(u, "ProtectSystem=strict"));

    // No such timer is shipped: pezate-fetch.timer starts the fetcher,
    // and the fetcher starts the collector. Hints must not name it.
    for (name, text) in [
        ("packaging/README", README),
        ("man/pezate.1", MAN_PEZATE),
        ("pezate-render heading.rs", RENDER_HEADING),
    ] {
        assert!(
            !text.contains("pezated-collect.timer"),
            "{name}: the fetcher starts the collector, there is no collector timer"
        );
    }
}

/// The fetcher has the network the collector lacks, parses nothing, and
/// starts the collector after every run, failed or not.
#[test]
fn fetcher_units() {
    let u = FETCH_UNIT;
    assert!(has(u, "User=pezate-collect"));
    assert!(has(u, "Group=pezate-collect"));
    // exec, not oneshot: oneshot may not use RestartForceExitStatus=.
    assert!(has(u, "Type=exec"));
    assert!(!has(u, "[Install]"), "started by its timer");
    assert_eq!(key(u, "ExecStart"), ["/usr/libexec/pezate/pezate-fetch"]);
    assert_eq!(key(u, "OnSuccess"), ["pezated-collect.service"]);
    assert_eq!(key(u, "OnFailure"), ["pezated-collect.service"]);
    assert_eq!(key(u, "UMask"), ["0077"]);
    assert!(has(u, "ProtectSystem=strict"));
    // First fill: exit 3 = more to fetch, counted as success, started
    // again after 30 s (the fetcher keeps 5 minutes between fill runs);
    // any other code ends the run until the timer.
    assert_eq!(key(u, "SuccessExitStatus"), ["3"]);
    assert_eq!(key(u, "RestartForceExitStatus"), ["3"]);
    assert_eq!(key(u, "RestartSec"), ["30s"]);
    assert!(key(u, "Restart").is_empty(), "only exit 3 restarts");
    assert_eq!(key(u, "StartLimitIntervalSec"), ["1h"]);
    assert_eq!(key(u, "StartLimitBurst"), ["15"]);
    assert_eq!(key(u, "RuntimeMaxSec"), ["30min"]);
    assert!(key(u, "TimeoutStartSec").is_empty());
    assert_eq!(
        key(u, "ReadWritePaths"),
        ["/var/lib/pezate-collect/input /var/lib/pezate-collect/fetch"]
    );
    for k in [
        "StateDirectory",
        "DynamicUser",
        "SupplementaryGroups",
        "PrivateNetwork",
    ] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
    // The same network lines as the notifier, and the bus hidden.
    for k in [
        "RestrictAddressFamilies",
        "IPAddressAllow",
        "InaccessiblePaths",
    ] {
        assert_eq!(key(u, k), key(NOTIFY_UNIT, k), "{k}");
    }
    // The notifier's deny list, and no private addresses either: the
    // fetcher only reaches public sources.
    let words_of = |unit: &str| -> Vec<String> {
        key(unit, "IPAddressDeny")
            .iter()
            .flat_map(|v| v.split_whitespace().map(str::to_string).collect::<Vec<_>>())
            .collect()
    };
    let fetch_deny = words_of(u);
    for a in words_of(NOTIFY_UNIT) {
        assert!(fetch_deny.contains(&a), "fetch lacks {a}");
    }
    for a in [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
    ] {
        assert!(fetch_deny.contains(&a.to_string()), "fetch lacks {a}");
        assert!(
            !words_of(NOTIFY_UNIT).contains(&a.to_string()),
            "notify has {a}"
        );
    }
    assert!(README.contains("\nName resolution\n"));
    assert!(has(u, "NoNewPrivileges=yes"));
    assert!(has(u, "CapabilityBoundingSet="));
    assert!(has(u, "UnsetEnvironment=DBUS_SYSTEM_BUS_ADDRESS"));

    assert!(has(FETCH_TIMER, "OnCalendar=hourly"));
    assert!(has(FETCH_TIMER, "Unit=pezate-fetch.service"));
    assert!(has(FETCH_TIMER, "WantedBy=timers.target"));
    // The fetcher spreads its requests itself (fixed per host); a second
    // random delay in the timer would stack on it.
    assert!(key(FETCH_TIMER, "RandomizedDelaySec").is_empty());
    assert!(README.contains("pezate-fetch.timer, pezate-notify.path"));
}

/// The notifier: started by its path unit on a change of the executor's
/// spool or the collector's status file; no network, no system bus, and
/// no user namespace, which would hide the owners it checks.
#[test]
fn notifier_units() {
    let u = NOTIFY_UNIT;
    assert!(has(u, "User=pezate-notify"));
    assert!(has(u, "Group=pezate-notify"));
    assert!(has(u, "Type=oneshot"));
    assert!(!has(u, "[Install]"), "started by its path unit");
    assert_eq!(key(u, "ExecStart"), ["/usr/libexec/pezate/pezate-notify"]);
    assert_eq!(key(u, "UMask"), ["0077"]);
    // IP only, never to the local and metadata addresses; only the
    // resolver stub is opened.
    assert_eq!(key(u, "RestrictAddressFamilies"), ["AF_INET AF_INET6"]);
    assert!(key(u, "PrivateNetwork").is_empty());
    assert_eq!(key(u, "IPAddressAllow"), ["127.0.0.53/32"]);
    let deny = key(u, "IPAddressDeny");
    assert_eq!(deny.len(), 1);
    let deny: Vec<&str> = deny[0].split_whitespace().collect();
    for a in [
        "localhost",
        "link-local",
        "multicast",
        "0.0.0.0/8",
        "240.0.0.0/4",
        "::/128",
        "fd00:ec2::254/128",
        "169.254.169.254/32",
    ] {
        assert!(deny.contains(&a), "IPAddressDeny lacks {a}");
    }
    assert!(!deny.contains(&"any"));
    assert_eq!(
        key(u, "InaccessiblePaths"),
        ["-/run/dbus/system_bus_socket -/var/run/dbus/system_bus_socket"]
    );
    assert!(has(u, "UnsetEnvironment=DBUS_SYSTEM_BUS_ADDRESS"));
    assert!(has(u, "NoNewPrivileges=yes"));
    assert!(has(u, "CapabilityBoundingSet="));
    assert!(has(u, "ProtectSystem=strict"));
    assert_eq!(
        key(u, "ReadWritePaths"),
        ["/var/lib/pezate-notify /run/pezate-notify-status"]
    );
    for k in [
        "PrivateUsers",
        "StateDirectory",
        "DynamicUser",
        "SupplementaryGroups",
    ] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
    let d = dir("/var/lib/pezate-notify");
    assert_eq!(
        (d.user.as_str(), d.group.as_str()),
        ("pezate-notify", "pezate-notify")
    );
    assert_eq!(d.mode & 0o077, 0);

    let p = NOTIFY_PATH;
    assert_eq!(
        key(p, "PathChanged"),
        [
            "/run/pezate-exec/notify",
            "/var/lib/pezate-collect/status/collect-status.json",
            "/var/lib/pezate/status/plan-status.json"
        ]
    );
    assert!(key(p, "DirectoryNotEmpty").is_empty());
    assert!(has(p, "Unit=pezate-notify.service"));
    assert!(has(p, "WantedBy=paths.target"));
    let tm = NOTIFY_TIMER;
    assert!(has(tm, "Unit=pezate-notify.service"));
    assert!(has(tm, "OnUnitInactiveSec=1min"));
    // The start limit counts the timer's starts too: one start a minute
    // must stay well under the burst in its window.
    assert_eq!(key(NOTIFY_UNIT, "StartLimitIntervalSec"), ["10min"]);
    assert_eq!(key(NOTIFY_UNIT, "StartLimitBurst"), ["60"]);
    assert!(has(tm, "WantedBy=timers.target"));
    assert!(README.contains("pezate-notify.path and pezate-notify.timer"));
    // The notifier can reach both: the spool through its group, the
    // status file as anyone.
    assert_eq!(dir("/run/pezate-exec").mode & 0o001, 0o001);
    assert_eq!(dir("/run/pezate-exec/notify").group, "pezate-notify");
    assert_eq!(dir("/var/lib/pezate-collect").mode & 0o001, 0o001);
    assert_eq!(dir("/var/lib/pezate-collect/status").mode & 0o005, 0o005);
}

/// The planner and the notifier read /run/pezate-exec/host_id, which the
/// executor writes at start: nothing may hide /run/pezate-exec from them.
#[test]
fn readers_of_host_id_can_reach_it() {
    assert_eq!(dir("/run/pezate-exec").mode & 0o005, 0o005);
    for u in [PLAN_UNIT, NOTIFY_UNIT] {
        assert!(u.contains("/run/pezate-exec/host_id"));
        assert!(has(u, "ProtectSystem=strict"));
        for k in ["InaccessiblePaths", "TemporaryFileSystem"] {
            for v in key(u, k) {
                assert!(!v.contains("/run/pezate-exec"), "{k}={v}");
                assert!(!v.split_whitespace().any(|p| p == "/run" || p == "-/run"));
            }
        }
        assert!(!u.contains("/etc/pezate/host_id"), "old path");
    }
}

/// /etc/pezate/notify.d is the package's own (not tmpfiles.d), closed to
/// others, and pezate.toml is no place for secrets any more: the planner
/// and the notifier read it too.
#[test]
fn notifier_secrets_directory() {
    assert!(README.contains("  /etc/pezate/notify.d/ 0750 root:pezate-notify\n"));
    assert!(!dirs().iter().any(|d| d.path.starts_with("/etc/")));
    assert!(!README.contains("root:pezate-exec 0640"));
    assert!(!SYSUSERS.contains("root:pezate-exec 0640"));
    assert!(service_users().contains("pezate-notify"));
}

/// The planner's status/ is world-readable for the notifier; the top
/// directory lets others pass but not list, and plans/ stays closed.
#[test]
fn planner_status_directory() {
    for (path, mode) in [
        ("/var/lib/pezate", 0o751),
        ("/var/lib/pezate/plans", 0o750),
        ("/var/lib/pezate/status", 0o755),
    ] {
        let d = dir(path);
        assert_eq!(
            (d.user.as_str(), d.group.as_str()),
            ("pezate", "pezate"),
            "{path}"
        );
        assert_eq!(d.mode, mode, "{path}");
    }
    let open: Vec<String> = dirs()
        .into_iter()
        .filter(|d| d.path.starts_with("/var/lib/pezate/") && d.mode & 0o004 != 0)
        .map(|d| d.path)
        .collect();
    assert_eq!(open, ["/var/lib/pezate/status"]);
    // Files the planner makes anywhere else below /var/lib/pezate (its
    // audit log, plans, anything an AI answer leads it to keep) get no
    // access for others: only plan-status.json is made 0644 on purpose.
    assert_eq!(key(PLAN_UNIT, "UMask"), ["0027"]);
    assert!(key(NOTIFY_PATH, "PathChanged")
        .contains(&"/var/lib/pezate/status/plan-status.json".to_string()));
}

/// The users the sysusers.d file makes (`u` lines).
fn service_users() -> BTreeSet<String> {
    SYSUSERS
        .lines()
        .map(words)
        .filter(|w| w.first() == Some(&"u"))
        .map(|w| w[1].to_string())
        .collect()
}

/// The polkit rules files, by installed name, in the order polkit reads
/// them (file name order).
fn polkit_install_names() -> Vec<String> {
    let mut names: Vec<String> = README
        .lines()
        .filter_map(|l| l.trim().strip_prefix("-> /usr/share/polkit-1/rules.d/"))
        .map(str::to_string)
        .collect();
    let generated = README
        .lines()
        .filter_map(|l| l.trim().strip_prefix("/etc/polkit-1/rules.d/"))
        .find_map(|l| l.split_whitespace().next())
        .expect("the generated rules file is named");
    names.push(generated.to_string());
    names.sort();
    names
}

#[test]
fn polkit_deny_file_refuses_the_rest_for_every_service_user() {
    let c = code(POLKIT_DENY, "//").join("\n");
    let line = c
        .lines()
        .find_map(|l| l.trim().strip_prefix("var SERVICE_USERS = "))
        .expect("var SERVICE_USERS");
    let listed: BTreeSet<String> =
        serde_json::from_str::<Vec<String>>(line.strip_suffix(';').expect("ends with ;"))
            .unwrap()
            .into_iter()
            .collect();
    assert_eq!(listed, service_users(), "every sysusers user is covered");
    // And the health-check units' dynamic user, by its fixed name.
    let line = c
        .lines()
        .find_map(|l| l.trim().strip_prefix("var DYNAMIC_USERS = "))
        .expect("var DYNAMIC_USERS");
    let dynamic: Vec<String> =
        serde_json::from_str(line.strip_suffix(';').expect("ends with ;")).unwrap();
    for u in [HC_UNIT, HC_NET_UNIT] {
        assert_eq!(key(u, "User"), dynamic);
        assert!(has(u, "DynamicUser=yes"));
    }
    assert!(c.contains("DYNAMIC_USERS.indexOf(subject.user) >= 0"));
    assert!(POLKIT_DENY.contains("61184..65519"));
    assert!(POLKIT_DENY.contains("Verify on"));
    assert!(c.contains("return polkit.Result.NO;"));
    assert!(!c.contains("Result.YES"));
    assert!(!c.contains("action.id"), "refuses whatever the action");
}

#[test]
fn polkit_files_are_read_grants_first_deny_last() {
    let names = polkit_install_names();
    assert_eq!(
        names,
        [
            "49-pezate-fixed.rules",
            "50-pezate.rules",
            "90-pezate-deny.rules"
        ]
    );
    // The grants come before the deny file, so their YES is returned first.
    let deny = names.iter().position(|n| n == "90-pezate-deny.rules");
    assert_eq!(deny, Some(names.len() - 1));
    assert!(README.contains("0644"));
}

/// The test package's postinst prints only the refusal code of
/// pezate-config-apply, never the rest of its stderr: the code is taken
/// with a pattern of lowercase letters, digits and underscores, and every code
/// pezate-config-apply has fits that pattern.
#[test]
fn test_deb_postinst_prints_only_codes() {
    const POSTINST: &str = include_str!("../../../packaging/deb/postinst");
    const APPLY: &str = include_str!("../../pezate-config-apply/src/lib.rs");
    let filter = r"sed -n 's/.*refused: \([a-z0-9_]*\).*/\1/p'";
    assert_eq!(POSTINST.matches(filter).count(), 2);
    let mut codes = 0;
    let start = APPLY.find("pub const CODES").unwrap();
    let end = start + APPLY[start..].find("];").unwrap();
    for line in APPLY[start..end].lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("(\"") {
            if let Some((code, _)) = rest.split_once("\",") {
                assert!(
                    !code.is_empty()
                        && code
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                    "{code}"
                );
                codes += 1;
            }
        }
    }
    assert!(codes > 10, "found {codes} codes");
}

/// The postinst writes the root runner's host id after the directories
/// exist and before anything is started, copies the executor's id when
/// the executor has state, and gives the file the mode the runner checks.
#[test]
fn test_deb_postinst_writes_the_runner_host_id() {
    assert!(POSTINST.contains("RUNNER_HOST_ID=/var/lib/pezate-runner/host_id"));
    assert!(POSTINST.contains("EXEC_STATE=/var/lib/pezate-exec/state.json"));
    assert!(POSTINST.contains("EXEC_HOST_ID=/run/pezate-exec/host_id"));
    assert!(POSTINST.contains("chmod 0644"));
    assert!(POSTINST.contains("chown root:root"));
    let tmpfiles = POSTINST
        .find("systemd-tmpfiles --create")
        .expect("tmpfiles");
    let step = POSTINST
        .find("\nrunner_host_id\n")
        .expect("the step is run");
    let enable = POSTINST.find("systemctl enable --now").expect("enable");
    assert!(tmpfiles < step, "after the directories");
    assert!(step < enable, "before anything is started");
    // The state file is the one the executor loads.
    assert_eq!(pezated_exec::audit::STATE_NAME, "state.json");
    // A new id is made only where the executor has no state; with state
    // the only way is the copy, so an id is never made anew there.
    let body = &POSTINST[POSTINST.find("\nrunner_host_id() {").expect("function")..];
    let body = &body[..body.find("\n}\n").expect("end")];
    let keep = body.find("return 0").expect("an existing file is kept");
    let no_state = body
        .find(r#"if [ ! -e "$EXEC_STATE" ] && [ ! -L "$EXEC_STATE" ]; then"#)
        .expect("the no-state branch");
    let urandom = body.find("/dev/urandom").expect("urandom");
    let copy = body.find("elif ! new=$(exec_host_id); then").expect("copy");
    assert!(keep < no_state && no_state < urandom && urandom < copy);
    assert_eq!(POSTINST.matches("/dev/urandom").count(), 1);
}

/// The path the postinst writes is the one the runner and the executor
/// read.
#[test]
fn runner_host_id_path_is_the_packaged_one() {
    assert_eq!(
        pezate_exec_host::runner_host_id::RUNNER_HOST_ID_FILE,
        "/var/lib/pezate-runner/host_id"
    );
    assert_eq!(pezate_exec_host::runner_host_id::MODE, 0o644);
    assert_eq!(pezate_exec_host::runner_host_id::OWNER, 0);
}

/// The text of the shell function `name` in `src`, from its first line
/// to its closing brace.
fn sh_function(src: &str, name: &str) -> String {
    let start = src
        .find(&format!("\n{name}() {{\n"))
        .unwrap_or_else(|| panic!("{name} is defined"))
        + 1;
    let len = src[start..].find("\n}\n").expect("end of the function") + 3;
    src[start..start + len].to_string()
}

/// Runs the function `name` of `src` with sh on `file` and the user
/// pezate-setup, as root would but in a temporary directory: chown is a
/// shell function that records its arguments in `file`.chown (a user
/// cannot give a file to root). Returns the exit code.
fn run_cron_deny(src: &str, name: &str, file: &Path) -> Option<i32> {
    let script = format!(
        "chown() {{ printf '%s\\n' \"$*\" >> \"$CHOWN_LOG\"; }}\n{}\n{name} \"$1\" pezate-setup\n",
        sh_function(src, name)
    );
    std::process::Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg("sh")
        .arg(file)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("CHOWN_LOG", format!("{}.chown", file.display()))
        .status()
        .unwrap()
        .code()
}

/// The postinst lists pezate-setup in /etc/cron.deny at every configure,
/// after the user exists, and touches neither cron.allow nor the files
/// of at (another package's configuration, Debian Policy 10.7.4); the
/// postrm removes the line on purge only. Neither fails the script.
#[test]
fn deb_scripts_list_the_setup_user_in_cron_deny() {
    assert!(SYSUSERS
        .lines()
        .any(|l| words(l).get(..2) == Some(&["u", "pezate-setup"][..])));
    for src in [POSTINST, POSTRM] {
        let code = sh_code(src).join("\n");
        for f in ["cron.allow", "at.deny", "at.allow"] {
            assert!(!code.contains(f), "{f}");
        }
        assert!(!code.contains("sed -i"));
    }
    let add = sh_function(POSTINST, "cron_deny_add");
    assert!(add.contains(r#"grep -qx -- "$2" "$1""#));
    assert!(add.contains(r#"printf '%s\n' "$2" >> "$1""#));
    assert!(add.contains("chown root:root"));
    assert!(add.contains("chmod 0644"));
    let call = POSTINST
        .find("\ncron_deny_add /etc/cron.deny pezate-setup ||\n")
        .expect("the postinst calls it");
    assert!(POSTINST.find("\nsystemd-sysusers ").unwrap() < call);
    assert!(POSTINST.find("\nif [ \"$1\" != configure ]; then").unwrap() < call);
    let remove = sh_function(POSTRM, "cron_deny_remove");
    assert!(remove.contains(r#"grep -vx -- "$2" "$1" > "$tmp""#));
    assert!(remove.contains(r#"mv -f -T -- "$tmp" "$1""#));
    assert!(remove.contains("--reference"));
    let call = POSTRM
        .find("\n    cron_deny_remove /etc/cron.deny pezate-setup ||\n")
        .expect("the postrm calls it");
    let purge = POSTRM.find("\nif [ \"$1\" = purge ]; then\n").unwrap();
    assert!(purge < call);
    assert!(
        !POSTRM[purge..call].contains("\nfi\n"),
        "inside the purge branch"
    );
    assert_eq!(POSTRM.matches("cron_deny_remove").count(), 2);
    assert_eq!(POSTINST.matches("cron_deny_add").count(), 2);
}

/// The two functions on files in a temporary directory standing in for
/// /etc.
#[test]
fn cron_deny_add_and_remove_on_files() {
    let dir = std::env::temp_dir().join(format!("pezate-cron-deny-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("cron.deny");
    let read = |p: &Path| std::fs::read_to_string(p).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    let clear = || {
        for e in std::fs::read_dir(&dir).unwrap() {
            std::fs::remove_file(e.unwrap().path()).unwrap();
        }
    };
    let chown_log = dir.join("cron.deny.chown");
    let tmp = dir.join("cron.deny.pezate-tmp");
    let add = |f: &Path| run_cron_deny(POSTINST, "cron_deny_add", f);
    let remove = |f: &Path| run_cron_deny(POSTRM, "cron_deny_remove", f);

    // Absent: made with only the line, root:root 0644; twice adds once.
    assert_eq!(add(&f), Some(0));
    assert_eq!(read(&f), "pezate-setup\n");
    assert_eq!(mode(&f), 0o644);
    assert_eq!(read(&chown_log), format!("root:root -- {}\n", f.display()));
    assert_eq!(add(&f), Some(0));
    assert_eq!(read(&f), "pezate-setup\n");

    // Present without the line: appended once, the rest, the mode and the
    // owner kept.
    clear();
    std::fs::write(&f, "alice\npezate-setup2\n").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
    for _ in 0..2 {
        assert_eq!(add(&f), Some(0));
    }
    assert_eq!(read(&f), "alice\npezate-setup2\npezate-setup\n");
    assert_eq!(mode(&f), 0o640);
    assert!(!chown_log.exists(), "an existing file keeps its owner");
    // A last line without its newline.
    std::fs::write(&f, "alice").unwrap();
    assert_eq!(add(&f), Some(0));
    assert_eq!(read(&f), "alice\npezate-setup\n");

    // Present with the line: unchanged.
    std::fs::write(&f, "pezate-setup\nbob\n").unwrap();
    assert_eq!(add(&f), Some(0));
    assert_eq!(read(&f), "pezate-setup\nbob\n");

    // Purge removes only that line; the mode and the owner are taken.
    clear();
    std::fs::write(&f, "alice\npezate-setup\n pezate-setup\nbob\n").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(remove(&f), Some(0));
    assert_eq!(read(&f), "alice\n pezate-setup\nbob\n");
    assert_eq!(mode(&f), 0o640);
    assert!(read(&chown_log).contains(&format!("--reference={}", f.display())));
    assert!(!tmp.exists());
    // Without the line, and absent: nothing changes.
    clear();
    std::fs::write(&f, "alice\n").unwrap();
    assert_eq!(remove(&f), Some(0));
    assert_eq!(read(&f), "alice\n");
    std::fs::remove_file(&f).unwrap();
    assert_eq!(remove(&f), Some(0));
    assert!(!f.exists());

    // Only our line: the file is removed. A blank line is something else.
    assert_eq!(add(&f), Some(0));
    assert_eq!(remove(&f), Some(0));
    assert!(!f.exists() && !tmp.exists());
    clear();
    std::fs::write(&f, "\npezate-setup\n").unwrap();
    assert_eq!(remove(&f), Some(0));
    assert_eq!(read(&f), "\n");

    // A symlink is neither written through nor replaced.
    clear();
    let target = dir.join("target");
    std::fs::write(&target, "alice\npezate-setup\n").unwrap();
    std::os::unix::fs::symlink(&target, &f).unwrap();
    assert_eq!(add(&f), Some(1));
    assert_eq!(remove(&f), Some(1));
    assert_eq!(read(&target), "alice\npezate-setup\n");
    assert!(std::fs::symlink_metadata(&f)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!tmp.exists());
    std::fs::write(&target, "alice\n").unwrap();
    assert_eq!(add(&f), Some(1));
    assert_eq!(read(&target), "alice\n");

    std::fs::remove_dir_all(&dir).unwrap();
}

/// The test package's prerm refuses removal in the middle of a run.
#[test]
fn test_deb_prerm_refuses_during_a_run() {
    const PRERM: &str = include_str!("../../../packaging/deb/prerm");
    // The executor's marker read with plain shell: the executor binary is
    // never run as root, and the state file is never parsed here.
    assert!(!PRERM.contains("/usr/libexec/pezate/pezated-exec"));
    assert!(PRERM.contains("answer=$(exec_busy) || rc=$?"));
    assert!(PRERM.contains(&format!(
        "BUSY_MARKER=/var/lib/pezate-exec/{}",
        pezated_exec::busy::MARKER_NAME
    )));
    assert!(PRERM.contains(r#"[ "$size" -gt 32 ]"#));
    assert_eq!(pezated_exec::busy::MAX_MARKER, 32);
    assert!(PRERM.contains("dd if=\"$BUSY_MARKER\" iflag=nofollow,nonblock bs=33 count=1"));
    // Every line the executor writes is known here, and nothing else.
    use pezate_ipc::State;
    use pezated_exec::busy::Marker;
    for m in [
        Marker::Idle,
        Marker::Busy(State::Running),
        Marker::Busy(State::Verifying),
        Marker::Busy(State::RollingBack),
        Marker::Busy(State::AwaitingReboot),
    ] {
        let line = std::str::from_utf8(m.bytes()).unwrap();
        let word = line.strip_suffix('\n').unwrap();
        assert!(
            PRERM.contains(&format!("\"{word}\"")) || PRERM.contains(&format!("{word})")),
            "{word}"
        );
    }
    // A state file newer than the marker is unknown.
    assert!(PRERM.contains("newer_than \"$EXEC_STATE\" \"$BUSY_MARKER\""));
    // Every configure removes the marker, after the directories exist and
    // before anything is started.
    let rm = POSTINST
        .find("rm -f -- /var/lib/pezate-exec/busy")
        .expect("rm");
    assert!(POSTINST.find("systemd-tmpfiles --create").unwrap() < rm);
    assert!(rm < POSTINST.find("systemctl enable --now").unwrap());
    assert!(
        !PRERM.contains("pezate status --json"),
        "the socket is not asked"
    );
    assert!(PRERM.contains("systemctl is-active --quiet pezated-exec.service"));
    assert!(PRERM.contains("exit 1"));
    // The one way out, and it is said.
    assert_eq!(PRERM.matches("PEZATE_FORCE_REMOVE").count(), 4);
    // Only fixed words reach the terminal: the marker's word is printed
    // only after it matched one of them.
    assert_eq!(PRERM.matches(r#"echo "$word""#).count(), 1);
    assert!(!PRERM.contains(r#"echo "$size""#));
}

/// The planner's and the collector's --os-release-root and
/// --os-release-owner exist for tests only; no unit passes them, so the
/// real /etc/os-release (or /usr/lib/os-release) owned by root is read.
#[test]
fn no_unit_passes_test_only_os_release_options() {
    for u in [
        EXEC_UNIT,
        PLAN_UNIT,
        COLLECT_UNIT,
        FETCH_UNIT,
        ROLLBACK_UNIT,
        HOLD_UNIT,
        DIFF_SAVE_UNIT,
        DIFF_RESTORE_UNIT,
        HC_UNIT,
        HC_NET_UNIT,
        NOTIFY_UNIT,
        AUDIT_UNIT,
        SCAN_UNIT,
    ] {
        for l in unit_lines(u) {
            assert!(!l.contains("os-release-root"), "{l}");
            assert!(!l.contains("os-release-owner"), "{l}");
        }
    }
}

/// The executor reads host facts from inside its sandbox (/proc/net, the
/// uid of file owners, which subvolume a path is on). The code assumes
/// the namespaces below and knows which paths the sandbox hides; a key
/// added or changed here would skew those facts without a sign, so the
/// set is fixed and a change needs the code checked first.
#[test]
fn executor_namespaces_are_fixed() {
    let u = EXEC_UNIT;
    for k in [
        "PrivateUsers",
        "PrivateNetwork",
        "PrivatePIDs",
        "PrivateIPC",
        "NetworkNamespacePath",
        "IPCNamespacePath",
        "JoinsNamespaceOf",
        "RootDirectory",
        "RootImage",
        "BindPaths",
        "BindReadOnlyPaths",
        "TemporaryFileSystem",
        "InaccessiblePaths",
    ] {
        assert!(
            key(u, k).is_empty(),
            "{k}= in pezated-exec.service skews host facts"
        );
    }
    // /run read-only hides nothing: the same view ProtectSystem=strict
    // is documented to give (systemd.exec(5)), stated on its own line.
    assert_eq!(key(u, "ReadOnlyPaths"), ["/run"]);
    // The hidden or private paths the code knows about: /home and
    // /root (ProtectHome), /tmp and /var/tmp (PrivateTmp), and a
    // read-only view of / except its own state (ProtectSystem=strict).
    assert_eq!(key(u, "ProtectHome"), ["yes"]);
    assert_eq!(key(u, "PrivateTmp"), ["yes"]);
    assert_eq!(key(u, "ProtectSystem"), ["strict"]);
    assert_eq!(key(u, "ProtectProc"), ["invisible"]);
}

/// The auditor: one run per start as pezate-audit, no network but the
/// executor's Unix socket, writing only its own state, the other parts'
/// state, sockets and secrets hidden; started by the notice and a timer.
#[test]
fn auditor_units() {
    let u = AUDIT_UNIT;
    assert!(has(u, "Type=oneshot"));
    assert!(has(u, "User=pezate-audit"));
    assert!(has(u, "Group=pezate-audit"));
    assert!(!has(u, "[Install]"), "static");
    // --ai none is the default: no model, every script step goes to the
    // second review. Recorded answers are for tests only.
    assert_eq!(key(u, "ExecStart"), ["/usr/libexec/pezate/pezated-audit"]);
    assert!(!u.contains("--ai"));
    assert!(!u.contains("recordings"));
    assert!(key(u, "LoadCredential").is_empty(), "no model key yet");
    assert_eq!(key(u, "PrivateNetwork"), ["yes"]);
    assert_eq!(key(u, "RestrictAddressFamilies"), ["AF_UNIX"]);
    assert!(has(u, "ProtectSystem=strict"));
    assert_eq!(key(u, "ReadWritePaths"), ["/var/lib/pezate-audit"]);
    let hidden: BTreeSet<String> = key(u, "InaccessiblePaths")
        .iter()
        .flat_map(|v| {
            v.split_whitespace()
                .map(|p| p.trim_start_matches('-').to_string())
        })
        .collect();
    for p in [
        "/var/lib/pezate",
        "/var/lib/pezate-collect",
        "/var/lib/pezate-exec",
        "/var/lib/pezate-notify",
        "/var/lib/pezate-fixed",
        "/var/lib/pezate-scan",
        "/run/pezate-exec/plan",
        "/run/pezate-exec/admin",
        "/run/pezate-exec/notify",
        "/etc/pezate/notify.d",
    ] {
        assert!(hidden.contains(p), "{p} hidden");
    }
    // Its own socket directory stays reachable.
    for p in &hidden {
        assert!(
            !"/run/pezate-exec/audit/audit.sock".starts_with(p.as_str()),
            "{p}"
        );
        assert!(
            !"/var/lib/pezate-audit/".starts_with(&format!("{p}/")),
            "{p}"
        );
    }
    assert!(key(u, "PrivateUsers").is_empty());
    assert_eq!(key(u, "StartLimitIntervalSec"), ["1min"]);
    assert_eq!(key(u, "StartLimitBurst"), ["30"]);

    // The state directory, closed to everyone else; the socket directory
    // reached through the group.
    let d = dir("/var/lib/pezate-audit");
    assert_eq!(
        (d.user.as_str(), d.group.as_str()),
        ("pezate-audit", "pezate-audit")
    );
    assert_eq!(d.mode, 0o700);
    let a = dir("/run/pezate-exec/audit");
    assert_eq!(a.group, "pezate-audit");
    assert_eq!(a.mode & 0o050, 0o050);

    assert_eq!(
        key(AUDIT_PATH, "PathChanged"),
        ["/run/pezate-exec/audit/notice"]
    );
    assert!(has(AUDIT_PATH, "Unit=pezated-audit.service"));
    assert!(has(AUDIT_PATH, "WantedBy=paths.target"));
    assert!(has(AUDIT_TIMER, "Unit=pezated-audit.service"));
    assert!(has(AUDIT_TIMER, "OnBootSec=5min"));
    assert!(has(AUDIT_TIMER, "OnUnitInactiveSec=2min"));
    assert!(has(AUDIT_TIMER, "AccuracySec=10s"));
    assert!(has(AUDIT_TIMER, "WantedBy=timers.target"));

    // Enabled on the first install and on the upgrade that brings it;
    // stopped and disabled on removal.
    for unit in ["pezated-audit.path", "pezated-audit.timer"] {
        assert!(
            POSTINST
                .lines()
                .any(|l| l.starts_with("UNITS_FIRST=") && l.contains(unit)),
            "{unit}"
        );
        assert!(
            POSTINST
                .lines()
                .any(|l| l.starts_with("AUDIT_UNITS=") && l.contains(unit)),
            "{unit}"
        );
        assert!(
            PRERM
                .lines()
                .any(|l| l.contains("disable --now") && l.contains(unit)),
            "{unit}"
        );
    }
    assert!(PRERM
        .lines()
        .any(|l| l.contains("systemctl stop") && l.contains("pezated-audit.service")));
    assert!(POSTINST.contains("[ -d /var/lib/pezate-audit ] || audit_new=yes"));
    assert!(README.contains("pezated-audit.path and pezated-audit.timer"));
}

/// The discovery scanner: one run per start as pezate-scan, read-only
/// everywhere but its state, no network, no user namespace (it checks
/// owners), the same limits for its ELF child; three output directories,
/// one per reader; a daily timer.
#[test]
fn scanner_units() {
    let u = SCAN_UNIT;
    assert!(has(u, "Type=oneshot"));
    assert!(has(u, "User=pezate-scan"));
    assert!(has(u, "Group=pezate-scan"));
    assert!(!has(u, "[Install]"), "static");
    assert_eq!(key(u, "ExecStart"), ["/usr/libexec/pezate/pezated-scan"]);
    assert_eq!(key(u, "SuccessExitStatus"), ["2"]);
    assert_eq!(key(u, "TimeoutStartSec"), ["20min"]);
    assert!(has(u, "ProtectSystem=strict"));
    assert_eq!(key(u, "ReadWritePaths"), ["/var/lib/pezate-scan"]);
    assert_eq!(key(u, "ProtectHome"), ["read-only"]);
    assert!(key(u, "PrivateUsers").is_empty(), "owners must stay real");
    assert_eq!(key(u, "PrivateNetwork"), ["yes"]);
    // No socket family at all: the ELF parser child uses pipes.
    assert_eq!(key(u, "RestrictAddressFamilies"), ["none"]);
    assert_eq!(key(u, "SystemCallFilter"), ["@system-service"]);
    assert_eq!(key(u, "MemoryMax").len(), 1);
    assert_eq!(key(u, "TasksMax").len(), 1);
    let hidden: BTreeSet<String> = key(u, "InaccessiblePaths")
        .iter()
        .flat_map(|v| {
            v.split_whitespace()
                .map(|p| p.trim_start_matches('-').to_string())
        })
        .collect();
    for p in [
        "/var/lib/pezate",
        "/var/lib/pezate-exec",
        "/var/lib/pezate-audit",
        "/var/lib/pezate-collect/feeds",
        "/var/lib/pezate-collect/input",
        "/var/lib/pezate-collect/fetch",
        "/var/lib/pezate-notify",
        "/var/lib/pezate-fixed",
        "/run/pezate-exec/plan",
        "/run/pezate-exec/admin",
        "/run/pezate-exec/audit",
        "/run/pezate-exec/notify",
        "/etc/pezate/notify.d",
        "/etc/pezate/signers.d",
    ] {
        assert!(hidden.contains(p), "{p} hidden");
    }
    for p in &hidden {
        assert!(
            !"/var/lib/pezate-scan/".starts_with(&format!("{p}/")),
            "{p}"
        );
        // pezate.toml itself stays readable.
        assert!(
            !"/etc/pezate/pezate.toml".starts_with(&format!("{p}/")),
            "{p}"
        );
    }

    // One directory per reader; the readers' groups come from setgid.
    let top = dir("/var/lib/pezate-scan");
    assert_eq!(
        (top.user.as_str(), top.group.as_str(), top.mode),
        ("pezate-scan", "pezate-scan", 0o751)
    );
    for (path, group, mode) in [
        ("/var/lib/pezate-scan/admin", "pezate-admin", 0o2750),
        ("/var/lib/pezate-scan/plan", "pezate", 0o2750),
        ("/var/lib/pezate-scan/status", "pezate-scan", 0o755),
    ] {
        let d = dir(path);
        assert_eq!(
            (d.user.as_str(), d.group.as_str(), d.mode),
            ("pezate-scan", group, mode),
            "{path}"
        );
    }
    // The planner reads the summary and never the full facts.
    assert!(key(PLAN_UNIT, "InaccessiblePaths").iter().any(|v| v
        .split_whitespace()
        .any(|p| p == "-/var/lib/pezate-scan/admin")));

    assert!(has(SCAN_TIMER, "OnCalendar=daily"));
    assert!(has(SCAN_TIMER, "RandomizedDelaySec=1h"));
    assert!(has(SCAN_TIMER, "Persistent=true"));
    assert!(has(SCAN_TIMER, "Unit=pezate-scan.service"));
    assert!(has(SCAN_TIMER, "WantedBy=timers.target"));

    // Enabled on the first install and on the upgrade that brings it;
    // stopped and disabled on removal.
    assert!(POSTINST
        .lines()
        .any(|l| l.starts_with("UNITS_FIRST=") && l.contains("pezate-scan.timer")));
    assert!(POSTINST
        .lines()
        .any(|l| l.starts_with("SCAN_UNITS=") && l.contains("pezate-scan.timer")));
    assert!(POSTINST.contains("[ -d /var/lib/pezate-scan ] || scan_new=yes"));
    assert!(PRERM
        .lines()
        .any(|l| l.contains("disable --now") && l.contains("pezate-scan.timer")));
    assert!(PRERM
        .lines()
        .any(|l| l.contains("systemctl stop") && l.contains("pezate-scan.service")));
    assert!(README.contains("sudo systemctl start pezate-scan.service"));
}

/// snapper and btrfs-progs are recommended, not required: on a host
/// without them pezate still makes and shows plans, status and integrity
/// checks, and the rollback helper stops with a fixed code when btrfs is
/// missing. sudo is recommended too: the setup started by a user other
/// than root runs it, and stops with sudo_not_found without it. The
/// Recommends line comes from packaging/deb-target.sh, the same for
/// every target for now.
#[test]
fn test_package_recommends_snapper_and_btrfs() {
    const CONTROL: &str = include_str!("../../../packaging/deb/control.in");
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let line = |k: &str| {
        CONTROL
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap_or_default()
            .to_string()
    };
    assert_eq!(line("Recommends: "), "@RECOMMENDS@");
    for target in [
        None,
        Some("deb12"),
        Some("deb13"),
        Some("ubuntu24.04"),
        Some("ubuntu26.04"),
    ] {
        assert_eq!(
            deb_target(target, "recommends"),
            (Some(0), "snapper, btrfs-progs, sudo\n".to_string()),
            "{target:?}"
        );
    }
    let depends: Vec<&str> = sh_code(BUILD)
        .into_iter()
        .filter(|l| l.starts_with("depends="))
        .collect();
    assert_eq!(depends.len(), 1, "{depends:?}");
    assert!(!depends[0].contains("snapper") && !depends[0].contains("btrfs"));
    // sudo is needed only when a user other than root starts the setup.
    assert!(!depends[0].contains("sudo"));
}

/// Runs packaging/deb-target.sh FIELD with PEZATE_DEB_TARGET set to
/// `target` (None: unset). Returns the exit code and stdout.
fn deb_target(target: Option<&str>, field: &str) -> (Option<i32>, String) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/deb-target.sh");
    let mut c = std::process::Command::new("sh");
    c.arg(&script)
        .arg(field)
        .env_clear()
        .env("PATH", "/usr/bin:/bin");
    if let Some(t) = target {
        c.env("PEZATE_DEB_TARGET", t);
    }
    let out = c.output().unwrap();
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

const DEB_TARGET: &str = include_str!("../../../packaging/deb-target.sh");

/// The four releases of one build differ only in their control data:
/// the version suffix (the target name), the suite, the archive keyring
/// and the Recommends line. Unset or empty means ubuntu24.04, the
/// release of the packages so far, so their control data stays the same.
/// The target is never read from the build system.
#[test]
fn deb_target_names_suffix_suite_and_keyring() {
    let want = [
        ("deb12", "bookworm", "debian-archive-keyring"),
        ("deb13", "trixie", "debian-archive-keyring"),
        ("ubuntu24.04", "noble", "ubuntu-keyring"),
        ("ubuntu26.04", "resolute", "ubuntu-keyring"),
    ];
    for (target, suite, keyring) in want {
        for (field, value) in [("target", target), ("suite", suite), ("keyring", keyring)] {
            assert_eq!(
                deb_target(Some(target), field),
                (Some(0), format!("{value}\n")),
                "{target} {field}"
            );
        }
    }
    for unset in [None, Some("")] {
        for (field, value) in [
            ("target", "ubuntu24.04"),
            ("suite", "noble"),
            ("keyring", "ubuntu-keyring"),
        ] {
            assert_eq!(
                deb_target(unset, field),
                (Some(0), format!("{value}\n")),
                "{unset:?} {field}"
            );
        }
    }
    // Refusals: exit 2, nothing on stdout.
    for bad in [
        "debian12",
        "deb11",
        "deb14",
        "Deb12",
        "deb12 ",
        " deb12",
        "ubuntu24.4",
        "ubuntu24.10",
        "ubuntu22.04",
        "noble",
        "bookworm",
        "ubuntu",
        "debian",
        "$(id)",
        "deb12\nubuntu24.04",
    ] {
        assert_eq!(
            deb_target(Some(bad), "target"),
            (Some(2), String::new()),
            "{bad:?}"
        );
        assert_eq!(
            deb_target(Some(bad), "keyring"),
            (Some(2), String::new()),
            "{bad:?}"
        );
    }
    for field in ["", "Suite", "version", "depends"] {
        assert_eq!(
            deb_target(None, field),
            (Some(2), String::new()),
            "{field:?}"
        );
    }
    // Not from the build system: no os-release, no dpkg or lsb_release.
    let code = sh_code(DEB_TARGET);
    for w in ["os-release", "lsb_release", "dpkg", "uname", "hostname"] {
        assert!(!code.iter().any(|l| l.contains(w)), "{w}");
    }
    assert!(code.contains(&"target=${PEZATE_DEB_TARGET:-ubuntu24.04}"));
    assert!(DEB_TARGET.contains("Written from the documentation only:"));
    // The test script reads the keyring and Recommends from it, after
    // the flavor checks and before anything is packed, and fills them in.
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let build = sh_code(BUILD);
    let at = |l: &str| {
        build
            .iter()
            .position(|x| *x == l)
            .unwrap_or_else(|| panic!("{l}"))
    };
    let keyring = at("keyring=$(sh packaging/deb-target.sh keyring)");
    let recommends = at("recommends=$(sh packaging/deb-target.sh recommends)");
    let case_end = at(r#"*) echo "unknown PEZATE_DEB_FLAVOR" >&2; exit 2 ;;"#) + 1;
    assert_eq!(build[case_end], "esac");
    assert_eq!((keyring, recommends), (case_end + 1, case_end + 2));
    assert!(recommends < at("root=$out/root"));
    let depends = build
        .iter()
        .find(|l| l.starts_with("depends="))
        .expect("depends=");
    assert!(depends.contains(", gpgv, $keyring, "), "{depends}");
    assert!(BUILD.contains(r#"-e "s|@RECOMMENDS@|$_recommends|""#));
    // install.sh builds for its own system, checked to be Ubuntu 24.04.
    assert!(INSTALL.contains("PEZATE_DEB_FLAVOR=local PEZATE_DEB_TARGET=ubuntu24.04 "));
}

/// The executor applies updates only through PackageKit, so the test
/// package depends on it, and nothing in the package enables or starts
/// packagekitd (D-Bus starts it on demand).
#[test]
fn test_package_depends_on_packagekit() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let depends = BUILD
        .lines()
        .find(|l| l.starts_with("depends="))
        .expect("depends= line");
    assert!(depends.contains(", packagekit,"), "{depends}");
    for script in [POSTINST, PRERM, POSTRM] {
        assert!(!script.contains("packagekit"));
    }
}

/// The CLI and the executor ship in the same package from one build: the
/// CLI refuses an executor answer with fields it does not know, so they
/// must not be upgraded apart.
#[test]
fn cli_and_executor_ship_in_one_package() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let libexec = BUILD
        .lines()
        .find(|l| l.starts_with("LIBEXEC_BINS="))
        .expect("LIBEXEC_BINS= line");
    assert!(libexec.contains("pezated-exec"), "{libexec}");
    assert!(BUILD.contains(r#"f 0755 "$rel/pezate" /usr/bin/pezate"#));
    assert!(sh_code(BUILD).contains(&"sh packaging/build-bins.sh"));
    assert_eq!(BUILD.matches("dpkg-deb --root-owner-group").count(), 1);
}

/// Test-only programs (examples, such as pezate-term's term_probe) are
/// never in the package: the builds build `--bins` only, and every
/// binary the package installs from the build is one of the shipped
/// names.
#[test]
fn no_example_or_test_program_is_packaged() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    const BINS: &str = include_str!("../../../packaging/build-bins.sh");
    const RELEASE: &str = include_str!("../../../packaging/build-release-deb.sh");
    for (name, src) in [
        ("build-test-deb.sh", BUILD),
        ("build-bins.sh", BINS),
        ("build-release-deb.sh", RELEASE),
    ] {
        for code in sh_code(src) {
            for banned in [
                "term_probe",
                "examples",
                "--example",
                "--all-targets",
                "--tests",
            ] {
                assert!(!code.contains(banned), "{name}: {code}");
            }
            if code.starts_with("cargo build") {
                assert!(code.contains("--bins"), "{name}: {code}");
            }
        }
    }
    let shipped: BTreeSet<&str> = BUILD
        .lines()
        .find_map(|l| l.strip_prefix("LIBEXEC_BINS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("LIBEXEC_BINS= line")
        .split_whitespace()
        .chain(["pezate", "pezate-config-apply"])
        .collect();
    assert!(!shipped.contains("term_probe"));
    // Every file the package takes from the build directory.
    let mut from_build = 0;
    for code in sh_code(BUILD) {
        let Some(rest) = code.strip_prefix("f 0755 \"$rel/") else {
            continue;
        };
        let name = rest.split('"').next().expect("a quoted path");
        from_build += 1;
        assert!(
            name == "$b" || shipped.contains(name),
            "packaged from the build: {name}"
        );
    }
    assert_eq!(from_build, 3, "the f lines that take files from $rel");
    // `$b` runs over LIBEXEC_BINS only.
    assert!(sh_code(BUILD)
        .iter()
        .any(|l| l.starts_with("for b in $LIBEXEC_BINS; do")));
}

/// The README's list of the binaries in /usr/libexec/pezate/ is exactly
/// LIBEXEC_BINS, the names the package installs there.
#[test]
fn readme_lists_every_libexec_binary() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let shipped: BTreeSet<&str> = BUILD
        .lines()
        .find_map(|l| l.strip_prefix("LIBEXEC_BINS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("LIBEXEC_BINS= line")
        .split_whitespace()
        .collect();
    let start = README
        .find("The binaries go to /usr/libexec/pezate/ (")
        .expect("the README lists the libexec binaries");
    let rest = &README[start..];
    let open = rest.find('(').expect("(");
    let close = rest.find(')').expect(")");
    let listed: BTreeSet<&str> = rest[open + 1..close]
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .collect();
    assert_eq!(listed, shipped);
}

/// needrestart must never restart a pezate unit: the one line of the
/// conffile, exactly, and the test package installs it as a conffile.
#[test]
fn needrestart_never_restarts_the_executor() {
    const NR: &str = include_str!("../../../packaging/needrestart/pezate.conf");
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let code: Vec<&str> = NR
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        code,
        [r"$nrconf{override_rc}->{qr(^pezated?-[a-z0-9\@_.-]*\.service$)} = 0;"]
    );
    // The same pattern, by hand: every service unit of the package (with
    // a plan id for the templates) matches, other names do not.
    let matches = |name: &str| -> bool {
        let rest = name
            .strip_prefix("pezated-")
            .or_else(|| name.strip_prefix("pezate-"));
        match rest.and_then(|r| r.strip_suffix(".service")) {
            Some(mid) => mid
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"@_.-".contains(&b)),
            None => false,
        }
    };
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let name = e.unwrap().file_name().into_string().unwrap();
        if let Some(stem) = name.strip_suffix("@.service") {
            assert!(matches(&format!("{stem}@pp-abc-123.service")), "{name}");
            n += 1;
        } else if name.ends_with(".service") {
            assert!(matches(&name), "{name}");
            n += 1;
        }
    }
    assert!(n >= 8, "{n} service units");
    // And through Perl itself, as needrestart reads it (the hand-written
    // match above cannot see Perl's interpolation in qr()). Skipped
    // where perl is missing.
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/needrestart/pezate.conf");
    let script = r#"our %nrconf; do $ARGV[0]; die $@ if $@; my ($re) = keys %{$nrconf{override_rc}}; die "not 0" if $nrconf{override_rc}{$re} != 0; for my $n (@ARGV[1..$#ARGV]) { my ($want, $name) = split /=/, $n, 2; print "$name\n" if ($name =~ $re) != ($want eq "y") }"#;
    let names = [
        "y=pezated-exec.service",
        "y=pezate-rollback@pp-abc-123.service",
        "y=pezate-hold@pp-abc-123.service",
        "y=pezate-healthcheck-net@web_1.service",
        "y=pezate-fixed-sshd@pp-abc_1.service",
        "n=ssh.service",
        "n=pezate.service",
        "n=pezatex-exec.service",
    ];
    if let Ok(out) = std::process::Command::new("perl")
        .arg("-e")
        .arg(script)
        .arg(&file)
        .args(names)
        .output()
    {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "wrong: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    for other in [
        "ssh.service",
        "pezate.service",
        "pezatex-exec.service",
        "pezated-exec.socket",
    ] {
        assert!(!matches(other), "{other}");
    }
    assert!(BUILD.contains("/etc/needrestart/conf.d/pezate.conf"));
    assert!(BUILD.contains("DEBIAN/conffiles"));
}

/// The executor's start limit: a failing start stops, a few restarts by
/// hand do not.
#[test]
fn executor_start_limit() {
    assert_eq!(key(EXEC_UNIT, "StartLimitIntervalSec"), ["10min"]);
    assert_eq!(key(EXEC_UNIT, "StartLimitBurst"), ["5"]);
}

/// The executor waits for the mounts of its state and log directories
/// (a nofail mount is not ordered before local-fs.target).
#[test]
fn executor_requires_mounts_for_its_directories() {
    assert_eq!(
        key(EXEC_UNIT, "RequiresMountsFor"),
        ["/var/lib/pezate-exec /var/log/pezate-exec"]
    );
}

/// Every unit with ProtectSystem=strict also states /run read-only on a
/// line of its own (ReadOnlyPaths=/run, with no "-": /run always
/// exists), and reopens below /run only what is listed here, by name
/// (systemd.exec(5): ReadWritePaths= nested inside ReadOnlyPaths=). The
/// units are read from the directory, so a new unit is held to it too.
#[test]
fn strict_units_state_run_read_only() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
    let reopened: BTreeMap<&str, &[&str]> = [
        ("pezated-exec.service", &["/run/pezate-exec"][..]),
        ("pezate-notify.service", &["/run/pezate-notify-status"][..]),
        (
            "pezate-diffbackup-save@.service",
            &["/run/pezate-diffbackup"][..],
        ),
    ]
    .into_iter()
    .collect();
    let mut strict = 0;
    let mut seen = BTreeSet::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        let u = std::fs::read_to_string(&path).unwrap();
        let protect = key(&u, "ProtectSystem");
        if protect.is_empty() {
            continue;
        }
        // The restore unit has none; no unit has a weaker value.
        assert_eq!(protect, ["strict"], "{name}");
        strict += 1;
        assert_eq!(key(&u, "ReadOnlyPaths"), ["/run"], "{name}");
        // Nothing takes /run itself, or all of /, back.
        let rw: Vec<String> = key(&u, "ReadWritePaths")
            .iter()
            .flat_map(|v| v.split_whitespace())
            .map(|p| p.trim_start_matches(['-', '+']).to_string())
            .collect();
        let below_run: Vec<&str> = rw
            .iter()
            .map(String::as_str)
            .filter(|p| {
                *p == "/" || *p == "/run" || p.starts_with("/run/") || p.starts_with("/var/run")
            })
            .collect();
        let want = reopened.get(name.as_str()).copied().unwrap_or(&[]);
        assert_eq!(below_run, want, "{name}");
        for k in ["BindPaths", "TemporaryFileSystem"] {
            assert!(key(&u, k).is_empty(), "{k}= in {name}");
        }
        if reopened.contains_key(name.as_str()) {
            seen.insert(name);
        }
    }
    assert_eq!(strict, 12);
    assert_eq!(seen.len(), reopened.len());
}

/// Every service unit keeps RestrictSUIDSGID=yes, so that no service,
/// least of all the root ones, can create a setuid or setgid file. Under
/// it systemd answers openat2 with ENOSYS; the code then walks the path
/// one step at a time with the same checks, never drops this line. The
/// health-check units have DynamicUser=yes, which implies
/// RestrictSUIDSGID=yes; they state it as well. The one exception is the
/// diff-backup restore unit: dpkg there installs packages again, with
/// their setuid and setgid files (diffbackup_restore_unit).
#[test]
fn every_service_restricts_suid_sgid() {
    for (name, u) in [
        ("pezated-exec", EXEC_UNIT),
        ("pezated-plan", PLAN_UNIT),
        ("pezated-collect", COLLECT_UNIT),
        ("pezate-fetch", FETCH_UNIT),
        ("pezate-rollback@", ROLLBACK_UNIT),
        ("pezate-hold@", HOLD_UNIT),
        ("pezate-diffbackup-save@", DIFF_SAVE_UNIT),
        ("pezate-healthcheck@", HC_UNIT),
        ("pezate-healthcheck-net@", HC_NET_UNIT),
        ("pezate-notify", NOTIFY_UNIT),
        ("pezated-audit", AUDIT_UNIT),
        ("pezate-scan", SCAN_UNIT),
    ] {
        assert_eq!(key(u, "RestrictSUIDSGID"), ["yes"], "{name}");
    }
}

/// The two health-check templates: one run as a throw-away user with no
/// rights, no path opened for writing by the unit (no ReadWritePaths=, no
/// directory of its own, /run read-only by its own line), and either no
/// network or loopback only. This is not "nothing is writable": the
/// private /tmp and /var/tmp and what ProtectSystem=strict leaves out
/// follow the user's own rights.
#[test]
fn healthcheck_units() {
    use pezate_exec_host::systemd_actions::HEALTHCHECK_DEADLINE;
    for (u, net) in [(HC_UNIT, false), (HC_NET_UNIT, true)] {
        for line in [
            "Type=oneshot",
            "ExecStart=/usr/libexec/pezate/pezate-healthcheck %i",
            "DynamicUser=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "SystemCallFilter=@system-service",
            "TimeoutStartSec=60",
            "UMask=0077",
            "IPAddressDeny=any",
            "UnsetEnvironment=DBUS_SYSTEM_BUS_ADDRESS",
            "User=pezate-healthcheck",
            "InaccessiblePaths=-/run/dbus/system_bus_socket -/var/run/dbus/system_bus_socket",
        ] {
            assert!(has(u, line), "{line} (net {net})");
        }
        // %i only: the launcher refuses escapes instead of unescaping them.
        assert!(unit_lines(u).iter().all(|l| !l.contains("%I")));
        assert_eq!(key(u, "ExecStart").len(), 1);
        assert_eq!(key(u, "StartLimitIntervalSec").len(), 1);
        assert_eq!(key(u, "StartLimitBurst").len(), 1);
        for k in [
            "Group",
            "PrivateUsers",
            "ReadWritePaths",
            "BindPaths",
            "StateDirectory",
            "RuntimeDirectory",
            "LogsDirectory",
            "CacheDirectory",
            "ConfigurationDirectory",
            "SupplementaryGroups",
            "ExecStartPre",
            "ExecStartPost",
            "ExecStopPost",
            "Restart",
            "EnvironmentFile",
        ] {
            assert!(key(u, k).is_empty(), "{k}= must not be set (net {net})");
        }
        assert_eq!(key(u, "ReadOnlyPaths"), ["/run"], "net {net}");
        assert!(!has(u, "[Install]"), "static template");
        // The unit tells the launcher which it is.
        let env = format!(
            "{}={}",
            pezate_healthcheck::NET_ENV,
            if net { "1" } else { "0" }
        );
        assert_eq!(key(u, "Environment"), [env]);
        // systemd ends a hung check, with its stop, before the executor
        // stops waiting.
        let secs = |k: &str| -> u64 { key(u, k)[0].parse().unwrap() };
        assert!(
            Duration::from_secs(secs("TimeoutStartSec") + secs("TimeoutStopSec"))
                < HEALTHCHECK_DEADLINE
        );
    }
    assert_eq!(key(HC_UNIT, "PrivateNetwork"), ["yes"]);
    assert!(key(HC_UNIT, "IPAddressAllow").is_empty());
    assert_eq!(key(HC_UNIT, "RestrictAddressFamilies"), ["AF_UNIX"]);
    // The dynamic user is never a static one.
    assert!(!service_users().contains("pezate-healthcheck"));
    assert!(!SYSUSERS.contains("pezate-healthcheck"));
    assert!(key(HC_NET_UNIT, "PrivateNetwork").is_empty());
    assert_eq!(key(HC_NET_UNIT, "IPAddressAllow"), ["localhost"]);
    // No AF_UNIX: the unit shares the host's namespace, where it would
    // reach the host's abstract sockets.
    assert_eq!(
        key(HC_NET_UNIT, "RestrictAddressFamilies"),
        ["AF_INET AF_INET6"]
    );
    assert_eq!(key(HC_NET_UNIT, "RestrictNetworkInterfaces"), ["lo"]);
    // The file names are the templates of the unit names the executor
    // starts.
    for (file, net) in [
        ("pezate-healthcheck@.service", false),
        ("pezate-healthcheck-net@.service", true),
    ] {
        let unit = pezate_plan_model::healthcheck_unit_name("x", net).unwrap();
        assert_eq!(unit.replacen("@x.", "@.", 1), file);
        assert!(README.contains(&format!("systemd/{file}")), "{file}");
    }
    // The launcher's exit status for a bad profile is the one the
    // executor counts as "not run".
    assert_eq!(
        i32::from(pezate_healthcheck::EXIT_SETUP),
        pezate_exec_host::systemd_actions::LAUNCHER_EXIT_SETUP
    );
    // The profile directory is the package's (shipped empty, 0755
    // root:root), never tmpfiles.d's: tmpfiles.d is for /run and /var only.
    assert!(dirs()
        .iter()
        .all(|d| d.path.starts_with("/run/") || d.path.starts_with("/var/")));
    for d in ["/etc/pezate", pezate_healthcheck::PROFILE_DIR] {
        assert!(
            README.contains(&format!("{d}/ 0755 root:root")),
            "README: {d}"
        );
    }
}

const RELEASE_BUILD: &str = include_str!("../../../packaging/build-release-deb.sh");
const RELEASE_YML: &str = include_str!("../../../.github/workflows/release.yml");
/// actions/upload-artifact v7.0.2, the commit of that tag in the
/// official repository (git ls-remote).
const UPLOAD_ARTIFACT: &str = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9";

/// Lines of a shell script without comments.
fn sh_code(src: &str) -> Vec<&str> {
    src.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// The release package is built by the shared build script (one locked
/// build of every binary, the root-run helpers in their own cargo runs),
/// and its files come from the test script, so the two packages cannot
/// ship different file lists.
#[test]
fn release_deb_builds_once_and_reuses_the_test_file_list() {
    let code = sh_code(RELEASE_BUILD);
    assert!(!code.iter().any(|l| l.starts_with("cargo build")));
    let builds: Vec<&&str> = code
        .iter()
        .filter(|l| l.contains("build-bins.sh"))
        .collect();
    assert_eq!(builds, [&"sh packaging/build-bins.sh"]);
    assert!(RELEASE_BUILD.contains("PEZATE_DEB_FLAVOR=release"));
    assert!(RELEASE_BUILD.contains("sh packaging/build-test-deb.sh --no-build"));
    // No packaging of its own: no second dpkg-deb or file list.
    assert!(!code.iter().any(|l| l.contains("dpkg-deb")));
    assert!(!code.iter().any(|l| l.starts_with("install ")));
    // The test script knows the release flavor and its wording.
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    assert!(BUILD.contains(r#"summary="preview""#));
    assert!(BUILD.contains(r#"summary="test build""#));
    const CONTROL: &str = include_str!("../../../packaging/deb/control.in");
    assert!(CONTROL.contains("human approval (@SUMMARY@)"));
    assert!(CONTROL.contains(" @NOTE@"));
    assert!(!CONTROL.contains("test build"));
    // Licence files under /usr/share/doc/pezate/.
    assert!(BUILD.contains("f 0644 LICENSE /usr/share/doc/pezate/copyright"));
    assert!(BUILD.contains("f 0644 NOTICE /usr/share/doc/pezate/NOTICE"));
}

/// The settings that make two builds of one commit give the same bytes.
#[test]
fn release_deb_is_built_reproducibly() {
    let code = sh_code(RELEASE_BUILD);
    let line = |p: &str| -> &str {
        code.iter()
            .find(|l| l.starts_with(p))
            .unwrap_or_else(|| panic!("no line starting with {p}"))
    };
    assert_eq!(
        line("SOURCE_DATE_EPOCH="),
        "SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)"
    );
    let rustflags = line("RUSTFLAGS=");
    for dir in ["$cargo_home", "$top", "$target"] {
        assert!(
            rustflags.contains(&format!("--remap-path-prefix={dir}=")),
            "{dir}: {rustflags}"
        );
    }
    assert!(code
        .iter()
        .any(|l| l.starts_with("export") && l.contains("SOURCE_DATE_EPOCH")));
    assert!(code.contains(&"export RUSTFLAGS"));
    assert!(code
        .iter()
        .any(|l| l.starts_with("export") && l.contains("PEZATE_BUILD_COMMIT")));
    assert!(code.contains(&"umask 022"));
    // The shared part: fixed owners, one xz thread, no du.
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let build = sh_code(BUILD);
    assert!(build.contains(&"umask 022"));
    assert!(BUILD.contains("dpkg-deb --root-owner-group -Zxz --threads-max=1 --build"));
    assert!(BUILD.contains("gzip -9n"));
    assert!(
        !build.iter().any(|l| l.contains("du -")),
        "du depends on the file system"
    );
}

/// The tag must look like vX.Y.Z and equal the Cargo version; checked by
/// running the script, which stops before any build.
#[test]
fn release_deb_rejects_a_tag_that_is_not_the_cargo_version() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/build-release-deb.sh");
    let cargo = env!("CARGO_PKG_VERSION");
    let run = |tag: &str| {
        std::process::Command::new("sh")
            .arg(&script)
            .arg(tag)
            // Even in a local trial the tag must match.
            .env("PEZATE_RELEASE_LOCAL", "1")
            .env_remove("PEZATE_RELEASE_TAG")
            .output()
            .unwrap()
    };
    let (x, y, z) = {
        let v: Vec<u64> = cargo.split('.').map(|p| p.parse().unwrap()).collect();
        (v[0], v[1], v[2])
    };
    for tag in [
        format!("v{x}.{y}.{}", z + 1),
        format!("v{}.{y}.{z}", x + 1),
        cargo.to_string(),
        format!("v{cargo}-rc1"),
        format!("v{cargo}.0"),
        format!("v{cargo} "),
        String::new(),
    ] {
        let out = run(&tag);
        assert_eq!(out.status.code(), Some(2), "{tag:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("release tag"), "{tag:?}: {err}");
    }
    // The comparison is against the workspace version, read from Cargo.toml.
    assert!(RELEASE_BUILD.contains(r#"if [ "$tag" != "v$cargo_version" ]; then"#));
    assert!(RELEASE_BUILD
        .contains(r#"deb_version=$(sh packaging/deb-release-version.sh "$cargo_version")"#));
    // Outside a local trial the tag must exist and point at HEAD.
    assert!(RELEASE_BUILD.contains(r#"if [ "$tagged" != "$commit" ]; then"#));
}

const DEB_RELEASE_VERSION: &str = include_str!("../../../packaging/deb-release-version.sh");

/// The Debian version of a release package is
/// <upstream>-1~<target>.<N> (deb-version(7)): the suffix names the
/// release it was made for (packaging/deb-target.sh), so one repository
/// can carry the same upstream version in one suite per release. The
/// target comes from PEZATE_DEB_TARGET, unset meaning ubuntu24.04, and
/// never from the build system. Checked by running
/// deb-release-version.sh.
#[test]
fn release_deb_version_names_the_target() {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/deb-release-version.sh");
    let run = |upstream: &str, target: Option<&str>, revision: Option<&str>| {
        let mut c = std::process::Command::new("sh");
        c.arg(&script)
            .arg(upstream)
            .env_clear()
            .env("PATH", "/usr/bin:/bin");
        if let Some(t) = target {
            c.env("PEZATE_DEB_TARGET", t);
        }
        if let Some(r) = revision {
            c.env("PEZATE_DEB_REVISION", r);
        }
        let out = c.output().unwrap();
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };
    // Unset and empty: the Ubuntu 24.04 version of the packages so far.
    for t in [None, Some(""), Some("ubuntu24.04")] {
        assert_eq!(
            run("0.5.0", t, None),
            (
                Some(0),
                "0.5.0-1~ubuntu24.04.1\n".to_string(),
                String::new()
            ),
            "{t:?}"
        );
    }
    for (t, want) in [
        ("deb12", "0.5.0-1~deb12.1\n"),
        ("deb13", "0.5.0-1~deb13.1\n"),
        ("ubuntu26.04", "0.5.0-1~ubuntu26.04.1\n"),
    ] {
        assert_eq!(
            run("0.5.0", Some(t), None),
            (Some(0), want.to_string(), String::new()),
            "{t}"
        );
    }
    assert_eq!(run("0.5.0", None, Some("2")).1, "0.5.0-1~ubuntu24.04.2\n");
    assert_eq!(
        run("0.5.0", Some("deb13"), Some("12")).1,
        "0.5.0-1~deb13.12\n"
    );
    assert_eq!(run("1.0.0", None, Some("")).1, "1.0.0-1~ubuntu24.04.1\n");
    // Refusals: exit 2, nothing on stdout.
    let refused = |upstream: &str, target: Option<&str>, revision: Option<&str>, why: &str| {
        let (code, out, err) = run(upstream, target, revision);
        assert_eq!(
            (code, out.as_str()),
            (Some(2), ""),
            "{upstream:?} {target:?} {revision:?}"
        );
        assert!(err.contains(why), "{err}");
    };
    for t in [
        "debian12",
        "deb11",
        "ubuntu24.4",
        "ubuntu22.04",
        "noble",
        "Ubuntu24.04",
        "$(id)",
    ] {
        refused("0.5.0", Some(t), None, "PEZATE_DEB_TARGET must be one of");
    }
    for r in ["0", "01", "1a", "-1", "1.1", "~1", " 1"] {
        refused("0.5.0", None, Some(r), "PEZATE_DEB_REVISION");
    }
    for u in ["v0.5.0", "0.5", "0.5.0-1", "0.5.0~rc1", ""] {
        refused(u, None, None, "upstream version");
    }
    // One argument only: the os-release file of the old form is refused.
    let out = std::process::Command::new("sh")
        .arg(&script)
        .args(["0.5.0", "/etc/os-release"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    // The order deb-version(7) gives these versions, checked with
    // dpkg --compare-versions where dpkg is installed: a revision, a
    // later release of the same family, the plain revision and a later
    // upstream version each sort higher.
    let debian = [
        "0.5.0-1~deb12.1",
        "0.5.0-1~deb12.2",
        "0.5.0-1~deb13.1",
        "0.5.0-1",
        "0.5.1-1~deb12.1",
    ];
    let ubuntu = [
        "0.5.0-1~ubuntu24.04.1",
        "0.5.0-1~ubuntu24.04.2",
        "0.5.0-1~ubuntu24.04.12",
        "0.5.0-1~ubuntu26.04.1",
        "0.5.0-1",
        "0.5.1-1~ubuntu24.04.1",
    ];
    let have_dpkg = std::process::Command::new("dpkg")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if have_dpkg {
        for list in [&debian[..], &ubuntu[..]] {
            for w in list.windows(2) {
                let lt = std::process::Command::new("dpkg")
                    .args(["--compare-versions", w[0], "lt", w[1]])
                    .status()
                    .unwrap();
                assert!(lt.success(), "{} < {}", w[0], w[1]);
            }
        }
    }
    // Neither script reads the build system's release.
    let code = sh_code(DEB_RELEASE_VERSION);
    assert!(code.contains(&r#"target=$(sh "$(dirname "$0")/deb-target.sh" target) ||"#));
    assert!(!code
        .iter()
        .any(|l| l.starts_with(". ") || l.starts_with("source ") || l.contains("eval")));
    assert!(DEB_RELEASE_VERSION.contains("Written from the documentation only: deb-version(7),"));
    let release = sh_code(RELEASE_BUILD);
    for w in ["os-release", "osfile", "lsb_release"] {
        assert!(!release.iter().any(|l| l.contains(w)), "{w}");
        assert!(!code.iter().any(|l| l.contains(w)), "{w}");
    }
    // The version before any build.
    let at = |p: &str| RELEASE_BUILD.find(p).unwrap_or_else(|| panic!("{p}"));
    assert!(at("deb_version=$(") < at("\nsh packaging/build-bins.sh"));
    // The release workflow builds on Debian 12 and packs once per
    // target, in this order, so it expects each target's version inside
    // its package, and renames the file to the asset name, where each
    // "~" is written as "." (GitHub renames asset names with special
    // characters), before anything is hashed.
    const TARGETS: &str = "deb12 deb13 ubuntu24.04 ubuntu26.04";
    const PACK: &str = include_str!("../../../packaging/build-release-targets.sh");
    assert!(PACK.contains(&format!("\nTARGETS=\"{TARGETS}\"\n")));
    assert!(RELEASE_YML.contains("    runs-on: ubuntu-24.04\n"));
    assert!(RELEASE_YML.contains("      image: debian:bookworm@sha256:"));
    assert!(RELEASE_YML.contains(&format!("          for t in {TARGETS}; do\n")));
    assert!(RELEASE_YML.contains(r#"test "$(dpkg-deb -f "$a0" Version)" = "${TAG#v}-1~$t.1""#));
    assert!(RELEASE_YML.contains(r#"test "$(dpkg-deb -f "$a" Version)" = "${TAG#v}-1~$t.1""#));
    assert!(RELEASE_YML.contains(r#"asset=$(basename "$a0" | tr '~' '.')"#));
    // Exactly one .deb per target in each build, checked before the
    // first "ls".
    for d in ["deb-a", "deb-b"] {
        let one = format!(
            r#"test "$(find "$RUNNER_TEMP/{d}/$t" -maxdepth 1 -name '*.deb' | wc -l)" -eq 1"#
        );
        let at = RELEASE_YML.find(&one).expect("one .deb check");
        assert!(at < RELEASE_YML.find(r#"a0=$(ls "#).unwrap());
    }
    assert!(RELEASE_YML.contains(r#"test "$(basename "$a")" = "pezate_${TAG#v}-1.$t.1_amd64.deb""#));
    assert!(!RELEASE_YML.contains("-1~ubuntu24.04.1_amd64"));
    let at = |p: &str| {
        RELEASE_YML
            .find(p)
            .unwrap_or_else(|| panic!("release.yml: {p}"))
    };
    assert!(at(r#"mv -- "$a0" "#) < at(r#"sha256sum "$a" "$b""#));
    assert!(at(r#"mv -- "$b0" "#) < at(r#"cmp "$a" "$b""#));
    // The publishing notes name the assets in the same form.
    assert!(README.contains("pezate_X.Y.Z-1.<target>.N_amd64.deb"));
    assert!(README.contains("pezate_X.Y.Z-1.<target>.N_amd64.spdx.json"));
    assert!(!README.contains("pezate_X.Y.Z-1~ubuntu"));
    assert!(!README.contains("pezate_X.Y.Z-1_amd64"));
    assert!(!README.contains("(to be confirmed)"));
}

/// Only the package version carries the Ubuntu suffix: `pezate --version`
/// and the version the daemons report come from Cargo.toml, and nothing
/// the build compiles sees the Debian version.
#[test]
fn deb_version_suffix_does_not_reach_the_binaries() {
    // The Debian version is not exported to the build: only the commit
    // and SOURCE_DATE_EPOCH are.
    let release = sh_code(RELEASE_BUILD);
    let exports: Vec<&&str> = release.iter().filter(|l| l.starts_with("export")).collect();
    assert!(!exports.is_empty());
    for l in &exports {
        assert!(
            !l.contains("deb_version") && !l.contains("PEZATE_DEB"),
            "{l}"
        );
    }
    // It is handed only to the packaging step, after the build.
    let uses: Vec<&&str> = release
        .iter()
        .filter(|l| l.contains("$deb_version"))
        .collect();
    assert_eq!(
        uses,
        [
            &r#"deb=$(PEZATE_DEB_FLAVOR=release PEZATE_DEB_VERSION="$deb_version" PEZATE_DEB_OUT="$out" \"#
        ]
    );
    // `pezate --version` uses the Cargo version.
    const CLI: &str = include_str!("../../../crates/pezate-cli/src/lib.rs");
    assert!(CLI.contains(
        "        env!(\"CARGO_PKG_VERSION\"),\n        option_env!(\"PEZATE_BUILD_COMMIT\"),\n"
    ));
    // No source file reads the package version or its suffix (the
    // integration tests, which check the packaging, are left out).
    let top = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut stack = vec![top.join("crates")];
    let mut seen = 0;
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n != "tests") {
                    stack.push(p);
                }
            } else if p.extension().is_some_and(|x| x == "rs") {
                let text = std::fs::read_to_string(&p).unwrap();
                seen += 1;
                for w in ["PEZATE_DEB_", "~ubuntu", "deb-release-version"] {
                    assert!(!text.contains(w), "{p:?}: {w}");
                }
            }
        }
    }
    assert!(seen > 50, "{seen}");
}

/// The release workflow: tags only, read-only token, only the pinned
/// checkout and upload-artifact actions, a Debian 12 container pinned
/// by digest, two builds compared byte for byte.
#[test]
fn release_workflow_is_minimal() {
    let lines: Vec<&str> = RELEASE_YML
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    let text = lines.join("\n");
    assert!(
        text.contains("on:\n  push:\n    tags: [\"v*\"]\n"),
        "{text}"
    );
    assert!(!text.contains("branches"));
    assert!(!text.contains("pull_request"));
    assert!(!text.contains("workflow_dispatch"));
    // One permissions block, read-only.
    assert_eq!(text.matches("permissions:").count(), 1);
    assert!(text.contains("permissions:\n  contents: read\n"));
    assert!(!text.contains("write"));
    // The actions used: the checkout pinned in ci.yml (the same commit)
    // and upload-artifact, each pinned to a full commit SHA. Nothing else.
    let uses = |src: &str| -> BTreeSet<String> {
        src.lines()
            .filter_map(|l| l.trim().strip_prefix("- uses: "))
            .chain(src.lines().filter_map(|l| l.trim().strip_prefix("uses: ")))
            .map(|u| u.split_whitespace().next().unwrap().to_string())
            .collect()
    };
    let checkout = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262";
    assert!(uses(CI_YML).contains(checkout));
    let release_uses = uses(&text);
    assert_eq!(
        release_uses,
        BTreeSet::from([checkout.to_string(), UPLOAD_ARTIFACT.to_string()])
    );
    for u in &release_uses {
        let (name, sha) = u.split_once('@').unwrap();
        assert!(name.starts_with("actions/"), "{u}");
        assert_eq!(sha.len(), 40, "{u}");
        assert!(
            sha.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "{u}"
        );
    }
    // Each action used once.
    assert_eq!(text.matches("uses: ").count(), 2);
    assert!(text.contains("persist-credentials: false"));
    assert!(text.contains("timeout-minutes:"));
    // One job, in the debian:bookworm image pinned by the digest of its
    // manifest (64 lowercase hex digits), never by a tag alone.
    assert_eq!(text.matches("container:").count(), 1);
    let images: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.trim().strip_prefix("image: "))
        .collect();
    assert_eq!(images.len(), 1, "{images:?}");
    let digest = images[0]
        .strip_prefix("debian:bookworm@sha256:")
        .expect("the image is debian:bookworm pinned by digest");
    assert_eq!(digest.len(), 64, "{digest}");
    assert!(digest
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    // Two builds into separate target directories, each built once and
    // packed for every target, then cmp.
    assert_eq!(
        text.matches("sh packaging/build-release-targets.sh")
            .count(),
        2
    );
    assert!(!text.contains("sh packaging/build-release-deb.sh"));
    assert!(text.contains("CARGO_TARGET_DIR=\"$RUNNER_TEMP/target-a\""));
    assert!(text.contains("CARGO_TARGET_DIR=\"$RUNNER_TEMP/target-b\""));
    assert!(text.contains("cmp \"$a\" \"$b\""));
    // The tag is annotated; github context only through env.
    assert!(text.contains("test \"$(git cat-file -t \"refs/tags/$TAG\")\" = tag"));
    assert!(!lines.iter().any(|l| l.contains("${{")
        && !l.trim_start().starts_with("TAG:")
        && !l.trim_start().starts_with("PEZATE_RELEASE_TAG:")
        && !l.trim_start().starts_with("group:")
        && l.trim() != "ref: ${{ github.sha }}"));
    // The checkout takes the pushed commit, so the annotated tag object
    // fetched with the full history is not replaced by a plain ref.
    assert_eq!(text.matches("ref: ${{ github.sha }}").count(), 1);
    let checkout = text.find("uses: actions/checkout@").unwrap();
    let check_tag = text.find("name: Check the tag").unwrap();
    let r = text.find("ref: ${{ github.sha }}").unwrap();
    assert!(checkout < r && r < check_tag);
    // One step before the checkout: it checks the image and the apt
    // settings and installs git (so that the checkout keeps .git) from
    // the Debian archive, and nothing else.
    let steps = text.find("    steps:\n").unwrap();
    let checkout_line = text[..checkout].rfind('\n').unwrap();
    let before = &text[steps..checkout_line];
    assert_eq!(before.matches("\n      - ").count(), 1, "{before}");
    assert!(
        before.contains("\n      - name: Check the image and install git (before the checkout)\n")
    );
    let installs: Vec<&str> = before
        .lines()
        .map(str::trim)
        .filter(|l| l.contains("apt-get install"))
        .collect();
    assert_eq!(
        installs,
        ["apt-get install -y --no-install-recommends git ca-certificates"]
    );
    assert!(before.contains(r#"if [ "$id" != debian ] || [ "$ver" != 12 ]; then"#));
    assert!(before.contains("git config --global --add safe.directory \"$GITHUB_WORKSPACE\""));
    assert!(!before.contains("curl") && !before.contains("sources.list.d/"));
    // The apt search hides no read error (grep exits 2 on one), also
    // stops on a setting of the trusted keyrings, and the step logs the
    // keyrings apt trusts and the versions of what it installed.
    assert!(!before.contains("2>/dev/null"), "{before}");
    assert!(before.contains(r#"if [ "$rc" -gt 1 ]; then"#));
    assert!(before.contains("keys='dir::etc::trusted|"));
    assert!(before.contains(r#"apt_search "$keys" /etc/apt/apt.conf /etc/apt/apt.conf.d"#));
    assert!(before.contains(r#"grep -qx 'Dir::Etc::trustedparts "trusted.gpg.d";'"#));
    assert!(before.contains("ls -lA /etc/apt/trusted.gpg.d"));
    assert!(before.contains(r#"sha256sum -- "$@""#));
    assert!(before.contains(r"dpkg-query -W -f='${Package} ${Version}\n' git ca-certificates"));
    // The tag check is the first step after the checkout: nothing is
    // read or run from the tree before the tag is tied to the commit.
    let next_step = checkout
        + text[checkout..]
            .find("\n      - ")
            .expect("release.yml: no step after the checkout");
    assert!(
        text[next_step..].starts_with("\n      - name: Check the tag\n"),
        "release.yml: the step after the checkout is not Check the tag"
    );
    assert!(text.contains("fetch-depth: 0"));
    // Each failed tag check says which one failed, once, and without the
    // tag name: it comes from the ref name and is kept out of workflow
    // commands.
    let step_end = check_tag
        + 1
        + text[check_tag + 1..]
            .find("\n      - ")
            .expect("release.yml: no step after Check the tag");
    let step = &text[check_tag..step_end];
    for sentence in [
        "echo \"::error::the tag name is not of the form vX.Y.Z\"\n            exit 1\n",
        "echo \"::error::the tag is not an annotated tag: create it with git tag -a\"\n            exit 1\n",
        "echo \"::error::the tag does not point at the commit being built\"\n            exit 1\n",
    ] {
        assert_eq!(step.matches(sentence).count(), 1, "{sentence}\n{step}");
    }
    assert_eq!(step.matches("::error::").count(), 3, "{step}");
    for l in step.lines().filter(|l| l.contains("::error::")) {
        assert!(!l.contains("$TAG") && !l.contains("${{"), "{l}");
    }
    assert!(step
        .contains("if ! printf '%s\\n' \"$TAG\" | grep -Eqx 'v[0-9]+\\.[0-9]+\\.[0-9]+'; then\n"));
    assert!(step.contains(
        "if ! test \"$(git rev-parse \"refs/tags/$TAG^{commit}\")\" = \"$(git rev-parse HEAD)\"; then\n"
    ));
}

/// Lines of the release workflow without comments.
fn release_yml_code() -> Vec<&'static str> {
    RELEASE_YML
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect()
}

/// The published packages of build A, their SBOMs, install_pezate.sh and
/// SHA256SUMS are uploaded, once, after the two builds were compared: a fixed artifact name, 7 days, an error when nothing is
/// found, and still only a read-only token.
#[test]
fn release_workflow_uploads_build_a_after_the_comparison() {
    let lines = release_yml_code();
    let text = lines.join("\n");
    let pos = |needle: &str| -> usize {
        text.find(needle)
            .unwrap_or_else(|| panic!("release.yml: no {needle}"))
    };
    let upload = pos(&format!("uses: {UPLOAD_ARTIFACT}"));
    assert!(pos("cmp \"$a\" \"$b\"") < pos("> SHA256SUMS"));
    assert!(pos("> SHA256SUMS") < upload);
    assert!(pos("CARGO_TARGET_DIR=\"$RUNNER_TEMP/target-b\"") < upload);
    // The upload is the last step.
    assert!(!text[upload..].contains("- name:") && !text[upload..].contains("run:"));
    // Its inputs, exactly.
    let with: Vec<&str> = text[upload..]
        .lines()
        .skip(2)
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(
        with,
        [
            "name: pezate-release-debs",
            "path: ~/pezate-artifact/",
            "if-no-files-found: error",
            "retention-days: 7",
        ]
    );
    assert!(text[upload..].lines().nth(1).unwrap().trim() == "with:");
    // Only the published .debs of build A, their SBOMs, the filled
    // install_pezate.sh and SHA256SUMS, which lists the other 2n + 1 by
    // their bare names.
    assert!(text.contains("cp \"$a\" \"$HOME/pezate-artifact/\""));
    assert!(text.contains("cp \"$RUNNER_TEMP/sbom/$sbom\" \"$HOME/pezate-artifact/\""));
    assert!(
        text.contains("cp \"$RUNNER_TEMP/install/install_pezate.sh\" \"$HOME/pezate-artifact/\"")
    );
    assert!(text
        .contains("sha256sum -- pezate_*.deb pezate_*.spdx.json install_pezate.sh > SHA256SUMS"));
    assert!(text.contains("test \"$(wc -l < SHA256SUMS)\" -eq $((2 * count + 1))"));
    // SHA256SUMS is in the text form of sha256sum(1) ("<hash>  <name>"):
    // no line asks for the binary form or the BSD-style tag form.
    for l in lines.iter().filter(|l| l.contains("sha256sum")) {
        for flag in [" -b", "--binary", "--tag"] {
            assert!(!l.contains(flag), "release.yml: {flag} in {l}");
        }
    }
    assert!(text.contains("test \"$(ls -A | wc -l)\" -eq $((2 * count + 2))"));
    assert!(text.contains("a=$(ls \"$RUNNER_TEMP/deb-a/$t\"/pezate_*.deb)"));
    // The token stays read-only, also per job.
    assert_eq!(text.matches("permissions:").count(), 1);
    assert!(text.contains("permissions:\n  contents: read\n"));
    assert!(!text.contains("write"));
    assert!(!text.contains("id-token"));
    // The upload runs only when every step before it passed: no
    // condition and no ignored failure anywhere in the job, and the
    // staged files are checked before it.
    assert!(!text.contains("if:"), "release.yml has a step condition");
    assert!(!text.contains("continue-on-error"));
    assert!(pos("sha256sum -c SHA256SUMS") < upload);
    assert!(pos("test \"$(ls -A | wc -l)\" -eq $((2 * count + 2))") < upload);
    // Every staged name is A-Z a-z 0-9 . _ - only, so GitHub keeps it
    // as it is when it becomes a release asset.
    let names = pos("for n in *; do");
    assert!(pos("> SHA256SUMS") < names && names < pos("sha256sum -c SHA256SUMS"));
    assert!(text[names..].contains(
        "if ! printf '%s\\n' \"$n\" | grep -Eqx '[A-Za-z0-9._-]+'; then\n              echo \"::error::"
    ));
}

/// The artifact holds the packages of PEZATE_PUBLISHED_TARGETS only:
/// a non-empty list of distinct targets, each one of the four that are
/// built (packaging/build-release-targets.sh). All four are still built,
/// compared and checked; the stage step alone reads the list, refuses
/// an empty one, a duplicate or an unknown name, and computes the counts
/// from it: 2n + 2 files and 2n + 1 lines of SHA256SUMS for n targets.
#[test]
fn release_workflow_publishes_a_subset_of_the_built_targets() {
    const PACK: &str = include_str!("../../../packaging/build-release-targets.sh");
    let built_line = PACK
        .lines()
        .find_map(|l| l.strip_prefix("TARGETS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("TARGETS in build-release-targets.sh");
    let built: Vec<&str> = built_line.split_whitespace().collect();
    assert_eq!(built.len(), 4, "{built:?}");
    let lines = release_yml_code();
    let text = lines.join("\n");
    // One definition, in the workflow env, a quoted list.
    let defs: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.strip_prefix("  PEZATE_PUBLISHED_TARGETS: \""))
        .collect();
    assert_eq!(defs.len(), 1, "{defs:?}");
    let list = defs[0].strip_suffix('"').expect("quoted list");
    let published: Vec<&str> = list.split_whitespace().collect();
    assert!(!published.is_empty());
    let unique: BTreeSet<&str> = published.iter().copied().collect();
    assert_eq!(unique.len(), published.len(), "duplicate in {list}");
    for t in &published {
        assert!(built.contains(t), "{t} is not a built target");
    }
    assert!(text.find("PEZATE_PUBLISHED_TARGETS:").unwrap() < text.find("jobs:").unwrap());
    // The stage step checks the list against the same four targets.
    let pos = |needle: &str| -> usize {
        text.find(needle)
            .unwrap_or_else(|| panic!("release.yml: no {needle}"))
    };
    let stage = pos("- name: Stage the published packages of build A");
    let upload = pos(&format!("uses: {UPLOAD_ARTIFACT}"));
    let step = &text[stage..upload];
    assert!(step.contains(&format!("          built=\"{built_line}\"\n")));
    assert!(step.contains("case \" $built \" in"));
    assert!(step.contains("is listed twice"));
    assert!(step.contains("if [ \"$count\" -eq 0 ]; then"));
    // Only the stage step reads the list; the other loops cover the four.
    assert_eq!(
        text.matches("for t in $PEZATE_PUBLISHED_TARGETS; do")
            .count(),
        2
    );
    assert_eq!(
        step.matches("for t in $PEZATE_PUBLISHED_TARGETS; do")
            .count(),
        2
    );
    assert_eq!(
        text.matches(&format!("for t in {built_line}; do")).count(),
        2
    );
    assert!(pos(&format!("for t in {built_line}; do")) < stage);
    // The fill step passes the same list to fill-install-script.sh, so
    // install_pezate.sh refuses the releases that are not published;
    // nothing else reads it.
    assert_eq!(text.matches("$PEZATE_PUBLISHED_TARGETS").count(), 3);
    let fill = pos("- name: Fill in install_pezate.sh");
    let fill_step = &text[fill..stage];
    assert_eq!(
        fill_step.matches("\"$PEZATE_PUBLISHED_TARGETS\"").count(),
        1
    );
    assert!(fill_step.contains("sh packaging/fill-install-script.sh "));
    let mkdir = pos("mkdir \"$HOME/pezate-artifact\"");
    assert!(pos("if [ \"$count\" -eq 0 ]; then") < mkdir);
    // The counts follow the number of targets.
    assert!(step.contains("test \"$(ls -A | wc -l)\" -eq $((2 * count + 2))\n"));
    assert!(step.contains("test \"$(wc -l < SHA256SUMS)\" -eq $((2 * count + 1))\n"));
    assert!(step.contains("count=$((count + 1))"));
}

/// The shell lines of "Publishing a release by hand" in packaging/README
/// that check the uploaded release assets: the block indented by 12
/// spaces right after the lines that say to run it with `sh -eu`.
fn release_asset_check_lines() -> Vec<&'static str> {
    let marker = "(set tag, notes, key and fpr_file\n          first):\n";
    let start = README.find(marker).expect("README: no release asset check");
    README[start + marker.len()..]
        .lines()
        .take_while(|l| l.starts_with("            "))
        .map(str::trim)
        .collect()
}

/// A stand-in for gh on PATH: the release is a directory of assets,
/// every call is logged, an upload can rename (tr) or alter the .deb,
/// and publishing leaves a marker file. Written from the gh manual
/// (gh release create, upload, view --json, download --dir, edit
/// --draft), not from gh's source.
const FAKE_GH: &str = r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$GH_LOG"
case "$1 $2" in
"release create")
    case " $* " in *" --draft "*) ;; *) exit 9 ;; esac ;;
"release upload")
    shift 3
    for f in "$@"; do
        n=$(printf '%s' "$f" | tr "$GH_TR_FROM" "$GH_TR_TO")
        cp "$f" "$GH_ASSETS/$n"
        case "$n" in *.deb) [ -z "$GH_ALTER" ] || printf x >> "$GH_ASSETS/$n" ;; esac
    done ;;
"release view")
    ls -A "$GH_ASSETS" ;;
"release download")
    [ "$4" = --dir ] && [ -d "$5" ] || exit 9
    cp "$GH_ASSETS"/* "$5"/ ;;
"release edit")
    [ "$4" = --draft=false ] || exit 9
    : > "$GH_PUBLISHED" ;;
*) exit 9 ;;
esac
"#;

/// A stand-in for gpg on PATH, written from gpg(1) and the GnuPG DETAILS
/// file, not from GnuPG's source: --show-keys --with-colons prints the
/// records in $GPG_COLONS for the one key file it knows ($GPG_BINKEY,
/// anything else is unreadable), and --dearmor --output drops the
/// armor lines. Both need an existing --homedir. Calls are logged.
const FAKE_GPG: &str = r#"#!/bin/sh
set -eu
printf 'gpg %s\n' "$*" >> "$GPG_LOG"
home= out= mode= file=
while [ $# -gt 0 ]; do
    case "$1" in
    --homedir) home=$2; shift ;;
    --output) out=$2; shift ;;
    --batch | --no-autostart | --with-colons) ;;
    --show-keys) mode=show ;;
    --dearmor) mode=dearmor ;;
    -*) exit 9 ;;
    *) file=$1 ;;
    esac
    shift
done
[ -d "$home" ] && [ -f "$file" ] || exit 9
case "$mode" in
show) cmp -s "$file" "$GPG_BINKEY" || exit 2; cat "$GPG_COLONS" ;;
dearmor) [ -n "$out" ] || exit 9; sed '/^-----/d' "$file" > "$out" ;;
*) exit 9 ;;
esac
"#;

/// A stand-in for gpgv on PATH, written from gpgv(1): `gpgv --homedir
/// DIR --keyring FILE SIG DATA` exits 0 only for a good signature. The
/// home must exist and be empty, the keyring must be the binary key
/// ($GPG_BINKEY), and the stand-in signature is "sig " followed by the
/// sha256 of DATA; anything else fails like a bad signature.
const FAKE_GPGV: &str = r#"#!/bin/sh
set -eu
printf 'gpgv %s\n' "$*" >> "$GPG_LOG"
[ $# -eq 6 ] && [ "$1" = --homedir ] && [ -d "$2" ] && [ -z "$(ls -A "$2")" ] || exit 9
[ "$3" = --keyring ] && cmp -s "$4" "$GPG_BINKEY" || exit 2
[ "$(cat "$5")" = "sig $(sha256sum < "$6" | cut -c1-64)" ] || exit 1
"#;

/// The sha256 of `data` in hex, from sha256sum(1) reading stdin.
fn sha256_hex(data: &[u8]) -> String {
    use std::io::Write;
    let mut p = std::process::Command::new("sha256sum")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    p.stdin.take().unwrap().write_all(data).unwrap();
    let out = p.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()[..64].to_string()
}

/// Publishing by hand: the check refuses to start without SHA256SUMS.asc
/// or with a release key file whose one primary key (no subkey) does not
/// have the fingerprint of packaging/release-key.fingerprint. The release
/// starts as a draft of 2n + 3 assets for n published targets (n .debs,
/// n SBOMs, install_pezate.sh, SHA256SUMS and SHA256SUMS.asc; with one
/// target or four), and it is published (the last line)
/// only after the asset names GitHub lists are exactly SHA256SUMS's names
/// plus SHA256SUMS and SHA256SUMS.asc, the SHA256SUMS downloaded back is
/// the artifact's, each downloaded asset has the sha256 it lists, and
/// gpgv, with an empty home and only the checked key, finds the
/// downloaded signature good. Run with stand-ins for gh, gpg and gpgv: a
/// renamed (a character rewritten), extra or altered asset, a missing
/// SHA256SUMS.asc, a bad signature, another fingerprint or a subkey stop
/// it before publishing, with a non-zero status. A SHA256SUMS in the
/// binary form ("<hash> *<name>") and an armored key still pass. The
/// temporary directory is gone afterwards, whether it passed or not. The
/// workflow itself still creates no release and signs nothing.
#[test]
fn release_publishing_checks_the_uploaded_assets_before_publishing() {
    let lines = release_asset_check_lines();
    let pos = |prefix: &str| -> usize {
        lines
            .iter()
            .position(|l| l.starts_with(prefix))
            .unwrap_or_else(|| panic!("README check: no {prefix}"))
    };
    let key = pos("key=");
    let fpr_file = pos("fpr_file=");
    let asc = pos("[ -s SHA256SUMS.asc ] || { echo ");
    let fpr_lines = pos("[ \"$(wc -l < \"$fpr_file\")\" -eq 1 ]");
    let fpr_hex = pos("grep -Eqx '[0-9A-F]{40}' \"$fpr_file\"");
    let mktemp = pos("w=$(mktemp -d)");
    let trap = pos("trap 'rm -rf -- \"$w\"' EXIT");
    let homes = pos("mkdir -m 700 \"$w/g\" \"$w/k\"");
    let dearmor =
        pos("case \"$first\" in \"-----BEGIN PGP PUBLIC KEY BLOCK-----\") gpg --homedir \"$w/k\" ");
    let show = pos(
        "gpg --homedir \"$w/k\" --batch --no-autostart --show-keys --with-colons \"$w/key.gpg\" > \"$w/colons\"",
    );
    let rules = pos("awk -F: '$1 ~ /^(sub|sec|ssb|crt|crs)$/ { bad = 1 }");
    let fpr_cmp = pos("cmp \"$w/fpr\" \"$fpr_file\"");
    let create = pos("gh release create \"$tag\" --draft ");
    let upload = pos("gh release upload \"$tag\" ");
    let names = pos(
        "{ awk '{sub(/^[*]/, \"\", $2); print $2}' SHA256SUMS; echo SHA256SUMS; echo SHA256SUMS.asc; }",
    );
    let debs_counted = pos("n=$(grep -c '_amd64[.]deb$' SHA256SUMS)");
    let count = pos("[ \"$(wc -l < \"$w/want\")\" -eq $((2 * n + 3)) ]");
    assert_eq!(debs_counted + 1, count);
    let view = pos("gh release view \"$tag\" --json assets --jq '.assets[].name'");
    let diff = pos("diff \"$w/want\" \"$w/got\"");
    let download = pos("gh release download \"$tag\" --dir \"$w/dl\"");
    let cmp = pos("cmp SHA256SUMS \"$w/dl/SHA256SUMS\"");
    let sums = pos("(cd \"$w/dl\" && sha256sum --strict -c SHA256SUMS)");
    let gpgv = pos(
        "gpgv --homedir \"$w/g\" --keyring \"$w/key.gpg\" \"$w/dl/SHA256SUMS.asc\" \"$w/dl/SHA256SUMS\"",
    );
    let publish = pos("gh release edit \"$tag\" --draft=false");
    assert_eq!(lines[key], "key=/path/to/release-key.gpg");
    assert_eq!(
        lines[fpr_file],
        "fpr_file=/path/to/pezate/packaging/release-key.fingerprint"
    );
    // Nothing is created before the signature file and the key checks.
    assert!(key < asc && fpr_file < asc);
    assert_eq!(asc, fpr_file + 1, "the .asc check comes first");
    assert!(asc < fpr_lines && fpr_lines < fpr_hex && fpr_hex < mktemp);
    assert_eq!(trap, mktemp + 1, "the trap follows mktemp");
    assert!(trap < homes && homes < dearmor && dearmor < show && show < rules);
    assert!(rules < fpr_cmp && fpr_cmp < create);
    assert!(create < upload && upload < names);
    assert!(lines[upload].ends_with(" install_pezate.sh SHA256SUMS SHA256SUMS.asc"));
    assert!(names < count && count < diff && view < diff && diff < download);
    assert!(download < cmp && cmp < sums && sums < gpgv && gpgv < publish);
    assert_eq!(gpgv + 1, publish, "gpgv right before publishing");
    assert_eq!(publish, lines.len() - 1, "publishing is the last line");
    assert_eq!(lines.iter().filter(|l| l.contains("--draft")).count(), 2);
    assert_eq!(lines.iter().filter(|l| l.contains("trap")).count(), 1);
    assert_eq!(lines.iter().filter(|l| l.starts_with("gpgv ")).count(), 1);
    assert!(!lines.iter().any(|l| l.starts_with("rm ")));
    assert!(README.contains("never\n          publish a draft that failed it."));
    // gh finds a draft by its tag; the REST endpoint by tag does not.
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains("checked with gh 2.76.2, so use that version or later"));
    assert!(readme.contains("returns only published releases"));
    // The workflow makes no release, signs nothing and stays read-only.
    let yml = release_yml_code().join("\n");
    assert!(!yml.contains("gh release") && !yml.contains("gh api"));
    assert!(!yml.contains("write"));
    // The apt keyring paths (/etc/apt/trusted.gpg and trusted.gpg.d),
    // whose sha256 the first step logs, are the only "gpg" allowed.
    let unsigned = yml
        .replace("/etc/apt/trusted.gpg", "")
        .replace("\"trusted.gpg.d\";", "")
        .replace("\"trusted.gpg\";", "");
    assert!(!unsigned.contains("gpg") && !yml.contains("SHA256SUMS.asc"));

    // Run it.
    let tmp = std::env::temp_dir().join(format!("pezate-asset-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let bin = tmp.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for (name, text) in [("gh", FAKE_GH), ("gpg", FAKE_GPG), ("gpgv", FAKE_GPGV)] {
        std::fs::write(bin.join(name), text).unwrap();
        std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // A stand-in for the binary public key (gpg --export), and the
    // pinned fingerprint (made up).
    let binkey = tmp.join("pub.bin");
    std::fs::write(&binkey, b"stand-in binary key\n").unwrap();
    let fpr = "0123456789ABCDEF0123456789ABCDEF01234567";
    let other = "76543210FEDCBA9876543210FEDCBA9876543210";
    let pinned = tmp.join("release-key.fingerprint");
    std::fs::write(&pinned, format!("{fpr}\n")).unwrap();
    // The packages of the artifact and their SBOMs: all four targets,
    // or only one (as while PEZATE_PUBLISHED_TARGETS is "ubuntu24.04").
    let debs_of = |targets: &[&str]| -> Vec<String> {
        targets
            .iter()
            .map(|t| format!("pezate_0.5.0-1.{t}.1_amd64"))
            .collect()
    };
    let four = debs_of(&["deb12", "deb13", "ubuntu24.04", "ubuntu26.04"]);
    let one = debs_of(&["ubuntu24.04"]);
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    #[derive(Clone, Copy, Default)]
    struct Case {
        renamed: bool,
        alter: bool,
        extra: bool,
        binary: bool,
        armored: bool,
        no_asc: bool,
        bad_sig: bool,
        other_fpr: bool,
        subkey: bool,
        one_target: bool,
        drop_sbom: bool,
    }
    // -> (published, gh was called, gpgv was called)
    let run = |name: &str, c: Case| -> (bool, bool, bool) {
        let dir = tmp.join(name);
        let art = dir.join("art");
        let assets = dir.join("assets");
        let scratch = dir.join("scratch");
        for d in [&art, &assets, &scratch] {
            std::fs::create_dir_all(d).unwrap();
        }
        let debs = if c.one_target { &one } else { &four };
        let mut names = Vec::new();
        for d in debs {
            std::fs::write(art.join(format!("{d}.deb")), format!("{d}\n")).unwrap();
            names.push(format!("{d}.deb"));
        }
        for d in debs.iter().skip(usize::from(c.drop_sbom)) {
            std::fs::write(art.join(format!("{d}.spdx.json")), b"{}\n").unwrap();
            names.push(format!("{d}.spdx.json"));
        }
        std::fs::write(art.join("install_pezate.sh"), b"#!/bin/sh\n").unwrap();
        names.push("install_pezate.sh".to_string());
        let sums = std::process::Command::new("sha256sum")
            .args(if c.binary { &["--binary"][..] } else { &[][..] })
            .arg("--")
            .args(&names)
            .current_dir(&art)
            .output()
            .unwrap();
        assert!(sums.status.success());
        let text = String::from_utf8(sums.stdout.clone()).unwrap();
        for l in text.lines() {
            // sha256sum(1): "<hash>  <name>" (text) or "<hash> *<name>"
            // (binary).
            let sep = if c.binary { " *" } else { "  " };
            assert_eq!(l.get(64..66), Some(sep), "{name}: {l}");
        }
        std::fs::write(art.join("SHA256SUMS"), &sums.stdout).unwrap();
        if !c.no_asc {
            // The stand-in signature: "sig " and the sha256 of the
            // signed file, or of something else for a bad one.
            let signed: &[u8] = if c.bad_sig { b"other\n" } else { &sums.stdout };
            let sig = format!("sig {}\n", sha256_hex(signed));
            std::fs::write(art.join("SHA256SUMS.asc"), sig).unwrap();
        }
        let pubkey = dir.join(if c.armored { "pub.asc" } else { "pub.gpg" });
        if c.armored {
            let armored = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\
                           stand-in binary key\n\
                           -----END PGP PUBLIC KEY BLOCK-----\n";
            std::fs::write(&pubkey, armored).unwrap();
        } else {
            std::fs::copy(&binkey, &pubkey).unwrap();
        }
        // gpg --with-colons records (GnuPG DETAILS): field 1 the type,
        // field 2 the validity, field 10 of "fpr" the fingerprint.
        let mut colons = format!(
            "pub:-:255:22:89ABCDEF01234567:1795900000:::-:::scSC:::::ed25519:::0:\n\
             fpr:::::::::{}:\n\
             uid:-::::1795900000::0000::Release Key::::::::::0:\n",
            if c.other_fpr { other } else { fpr }
        );
        if c.subkey {
            colons.push_str(&format!(
                "sub:-:255:18:FEDCBA9876543210:1795900000::::::e:::::cv25519::\n\
                 fpr:::::::::{other}:\n"
            ));
        }
        std::fs::write(dir.join("colons"), colons).unwrap();
        // The README's lines, with the two paths pointed at the test's
        // files.
        let body: Vec<String> = lines
            .iter()
            .map(|l| {
                if l.starts_with("key=") {
                    format!("key={}", pubkey.display())
                } else if l.starts_with("fpr_file=") {
                    format!("fpr_file={}", pinned.display())
                } else {
                    l.to_string()
                }
            })
            .collect();
        let script = dir.join("check.sh");
        std::fs::write(&script, body.join("\n") + "\n").unwrap();
        if c.extra {
            std::fs::write(assets.join("notes.txt"), b"x\n").unwrap();
        }
        let out = std::process::Command::new("sh")
            .arg("-eu")
            .arg(&script)
            .current_dir(&art)
            .env("PATH", &path)
            .env("TMPDIR", &scratch)
            .env("GH_LOG", dir.join("gh.log"))
            .env("GH_ASSETS", &assets)
            .env("GH_PUBLISHED", dir.join("published"))
            .env("GH_TR_FROM", "_")
            .env("GH_TR_TO", if c.renamed { "-" } else { "_" })
            .env("GH_ALTER", if c.alter { "1" } else { "" })
            .env("GPG_LOG", dir.join("gpg.log"))
            .env("GPG_BINKEY", &binkey)
            .env("GPG_COLONS", dir.join("colons"))
            .output()
            .unwrap();
        let published = dir.join("published").exists();
        assert_eq!(out.status.success(), published, "{name}: {out:?}");
        // The check made its directory under TMPDIR, and the trap
        // removed it on exit, also after a failure.
        let left: Vec<_> = std::fs::read_dir(&scratch).unwrap().collect();
        assert!(left.is_empty(), "{name}: left in TMPDIR: {left:?}");
        let gpg_log = std::fs::read_to_string(dir.join("gpg.log")).unwrap_or_default();
        let gpgv: Vec<&str> = gpg_log.lines().filter(|l| l.starts_with("gpgv ")).collect();
        if published {
            // 2n + 3 assets, and gpgv checked the pair downloaded back.
            assert_eq!(
                std::fs::read_dir(&assets).unwrap().count(),
                2 * debs.len() + 3,
                "{name}"
            );
            assert_eq!(gpgv.len(), 1, "{name}");
            assert!(
                gpgv[0].contains("/dl/SHA256SUMS.asc "),
                "{name}: {}",
                gpgv[0]
            );
            assert!(gpgv[0].ends_with("/dl/SHA256SUMS"), "{name}: {}", gpgv[0]);
        }
        (published, dir.join("gh.log").exists(), !gpgv.is_empty())
    };
    let ok = Case::default();
    assert_eq!(run("ok", ok), (true, true, true));
    // One published target: five assets.
    let one_target = Case {
        one_target: true,
        ..ok
    };
    assert_eq!(run("one-target", one_target), (true, true, true));
    // A .deb without its SBOM does not have the 2n + 3 names.
    assert_eq!(
        run(
            "no-sbom",
            Case {
                drop_sbom: true,
                ..ok
            }
        ),
        (false, true, false)
    );
    assert_eq!(
        run(
            "one-target-no-sbom",
            Case {
                drop_sbom: true,
                ..one_target
            }
        ),
        (false, true, false)
    );
    assert_eq!(
        run("binary", Case { binary: true, ..ok }),
        (true, true, true)
    );
    assert_eq!(
        run(
            "armored",
            Case {
                armored: true,
                ..ok
            }
        ),
        (true, true, true)
    );
    assert_eq!(
        run(
            "renamed",
            Case {
                renamed: true,
                ..ok
            }
        ),
        (false, true, false)
    );
    assert_eq!(
        run("altered", Case { alter: true, ..ok }),
        (false, true, false)
    );
    assert_eq!(
        run("extra", Case { extra: true, ..ok }),
        (false, true, false)
    );
    let binary_altered = Case {
        alter: true,
        binary: true,
        ..ok
    };
    assert_eq!(run("binary-altered", binary_altered), (false, true, false));
    // Refused before anything is created on GitHub.
    assert_eq!(
        run("no-asc", Case { no_asc: true, ..ok }),
        (false, false, false)
    );
    let other_fpr = Case {
        other_fpr: true,
        ..ok
    };
    assert_eq!(run("other-fingerprint", other_fpr), (false, false, false));
    assert_eq!(
        run("subkey", Case { subkey: true, ..ok }),
        (false, false, false)
    );
    // The upload and the sha256 check pass; gpgv, last, stops it.
    assert_eq!(
        run(
            "bad-signature",
            Case {
                bad_sig: true,
                ..ok
            }
        ),
        (false, true, true)
    );
    std::fs::remove_dir_all(&tmp).unwrap();
}

const CI_YML: &str = include_str!("../../../.github/workflows/ci.yml");

/// The release workflow installs and generates nothing for the license
/// texts: it takes the committed packaging/THIRD_PARTY_NOTICES, checks
/// first that it is tracked and not empty, and the build script reads it
/// from there.
#[test]
fn release_workflow_uses_the_committed_notices() {
    let text = release_yml_code().join("\n");
    assert!(
        !text.contains("cargo install"),
        "release.yml installs a tool"
    );
    assert!(
        !text.contains("cargo about"),
        "release.yml runs cargo-about"
    );
    assert!(!text.contains("cargo-about"));
    assert!(!text.contains("PEZATE_RELEASE_THIRD_PARTY"));
    let pos = |needle: &str| -> usize {
        text.find(needle)
            .unwrap_or_else(|| panic!("release.yml: no {needle}"))
    };
    let check = pos("git ls-files --error-unmatch packaging/THIRD_PARTY_NOTICES");
    assert!(text.contains("[ ! -s packaging/THIRD_PARTY_NOTICES ]"));
    // Early: right after the tag check, before any install and both
    // builds.
    assert!(pos("name: Check the tag") < check);
    assert!(check < pos("name: Install build dependencies"));
    assert!(check < pos("sh packaging/install-release-rust.sh"));
    assert!(check < pos("CARGO_TARGET_DIR=\"$RUNNER_TEMP/target-a\""));
    // The fetch is still the last network step; both builds and the
    // SBOM's cargo metadata run offline.
    assert_eq!(text.matches("CARGO_NET_OFFLINE: \"true\"").count(), 3);
    assert!(pos("cargo fetch --locked") < pos("CARGO_NET_OFFLINE"));
}

/// A tag build refuses a container image pinned by an all-zero
/// placeholder digest, in a step of release.yml (which runs on tags
/// only), before anything is installed or built. Nothing here checks
/// the digest itself, so a placeholder never turns main red.
#[test]
fn release_workflow_refuses_a_placeholder_image_digest() {
    let text = release_yml_code().join("\n");
    let pos = |needle: &str| -> usize {
        text.find(needle)
            .unwrap_or_else(|| panic!("release.yml: no {needle}"))
    };
    let guard = pos("name: Check that the container image is not pinned by a placeholder digest");
    assert!(pos("name: Check the repository key fingerprint") < guard);
    assert!(guard < pos("name: Install build dependencies"));
    assert!(text.contains("grep -Eqx 'debian:bookworm@sha256:[0-9a-f]{64}'"));
    assert!(text.contains("grep -Eqx 'debian:bookworm@sha256:0{64}'"));
    assert!(README.contains("not an all-zero placeholder"));
}

/// check-release-targets.sh looks for ELF files in the whole unpacked
/// package (find -type f, links not followed), not in a fixed list of
/// directories; install-release-rust.sh removes its downloads also when
/// it is interrupted or terminated.
#[test]
fn release_target_scripts_scan_all_and_clean_up() {
    const CHECK: &str = include_str!("../../../packaging/check-release-targets.sh");
    assert!(CHECK.contains("\nfind \"$x/root\" -type f > \"$x/files\"\n"));
    assert!(CHECK.contains("done < \"$x/files\"\n"));
    assert!(!CHECK.contains("/usr/libexec/pezate/*"));
    assert!(!CHECK.contains(" -L ") && !CHECK.contains("-follow"));
    const RUST: &str = include_str!("../../../packaging/install-release-rust.sh");
    assert!(RUST
        .contains("\ntrap 'rm -rf \"$work\"' EXIT\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n"));
}

/// The lines of one job of ci.yml, from its key to the next job (the
/// comments dropped).
fn ci_job(name: &str) -> String {
    let lines: Vec<&str> = CI_YML
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    let start = lines
        .iter()
        .position(|l| *l == format!("  {name}:"))
        .unwrap_or_else(|| panic!("ci.yml: no job {name}"));
    let end = lines[start + 1..]
        .iter()
        .position(|l| l.len() > 2 && l.starts_with("  ") && !l.starts_with("   "))
        .map_or(lines.len(), |i| start + 1 + i);
    lines[start..end].join("\n")
}

/// The CI job that checks packaging/THIRD_PARTY_NOTICES against
/// Cargo.lock: read-only token, no secret, cargo-about at one exact
/// version with its lock file, generated offline exactly as packaging/
/// README says, compared byte for byte; when it differs, it says to
/// regenerate and commit and keeps the generated file as an artifact.
/// It never writes to the repository.
#[test]
fn ci_checks_the_committed_notices() {
    let job = ci_job("third-party-notices");
    let pos = |needle: &str| -> usize {
        job.find(needle)
            .unwrap_or_else(|| panic!("third-party-notices: no {needle}"))
    };
    // Token: contents: read and nothing else, set on the job too.
    assert_eq!(job.matches("permissions:").count(), 1);
    assert!(job.contains("    permissions:\n      contents: read\n"));
    assert!(!job.contains("write"));
    assert!(!job.contains("id-token"));
    assert!(!job.contains("secrets."));
    assert!(!CI_YML.contains("secrets."));
    assert!(CI_YML.contains("\npermissions:\n  contents: read\n"));
    // CI is not started by every push to main (the monthly allowance);
    // it runs nightly, on pull requests and by hand.
    let triggers: Vec<&str> = CI_YML
        .lines()
        .skip_while(|l| *l != "on:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' '))
        .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
        .map(str::trim)
        .collect();
    assert_eq!(
        triggers,
        ["schedule:", "pull_request:", "workflow_dispatch:"]
    );
    // Never commits or pushes.
    for bad in [
        "git commit",
        "git push",
        "git add",
        "persist-credentials: true",
    ] {
        assert!(!job.contains(bad), "{bad}");
    }
    assert!(job.contains("persist-credentials: false"));
    // Only the pinned checkout and upload-artifact, once each.
    let uses: Vec<&str> = job
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix("- uses: ")
                .or_else(|| l.strip_prefix("uses: "))
        })
        .map(|u| u.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(
        uses,
        [
            "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
            UPLOAD_ARTIFACT
        ]
    );
    // cargo-about: one exact version, locked.
    let installs: Vec<&str> = job
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("cargo install"))
        .collect();
    assert_eq!(
        installs,
        ["cargo install --locked --features cli cargo-about --version 0.9.3"]
    );
    // Fetch, then generate offline with the packaging/ configuration.
    let generate = pos("cargo about generate --frozen --workspace --fail");
    assert!(pos("cargo fetch --locked") < generate);
    assert_eq!(job.matches("CARGO_NET_OFFLINE: \"true\"").count(), 1);
    assert!(pos("cargo fetch --locked") < pos("CARGO_NET_OFFLINE: \"true\""));
    assert!(pos("CARGO_NET_OFFLINE: \"true\"") < generate);
    assert!(job.contains("-c packaging/about.toml"));
    assert!(job.contains("packaging/about.hbs"));
    // The comparison with the committed file, and the message.
    let cmp = pos("cmp packaging/THIRD_PARTY_NOTICES \"$HOME/pezate-notices/THIRD_PARTY_NOTICES\"");
    assert!(generate < cmp);
    assert!(job.contains("if [ ! -f packaging/THIRD_PARTY_NOTICES ]; then"));
    assert!(job.contains(
        "packaging/THIRD_PARTY_NOTICES is out of date with Cargo.lock: regenerate it with cargo-about 0.9.3 (see packaging/README) and commit it"
    ));
    assert_eq!(job.matches("exit 1").count(), 2);
    // The upload: after the comparison, only when it failed, short-lived.
    let upload = pos(&format!("uses: {UPLOAD_ARTIFACT}"));
    assert!(cmp < upload);
    assert!(job.contains("if: failure() && steps.compare.outcome == 'failure'"));
    assert!(job.contains("id: compare"));
    let with: Vec<&str> = job[upload..]
        .lines()
        .skip(2)
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(
        with,
        [
            "name: third-party-notices",
            "path: ~/pezate-notices/THIRD_PARTY_NOTICES",
            "if-no-files-found: error",
            "retention-days: 7",
        ]
    );
    // The same cargo-about command as packaging/README gives.
    assert!(README.contains("cargo install --locked --features cli cargo-about --version 0.9.3"));
    assert!(README.contains("cargo fetch --locked"));
    assert!(README.contains("CARGO_NET_OFFLINE=true cargo about generate --frozen"));
    assert!(README.contains("-o packaging/THIRD_PARTY_NOTICES packaging/about.hbs"));
}

/// The licenses cargo-about may pick are the ones ci/check.sh allows
/// (without the LLVM exception, which is not a license), and the
/// template prints no build-machine path.
#[test]
fn cargo_about_config_matches_the_license_allow_list() {
    const ABOUT: &str = include_str!("../../../packaging/about.toml");
    const HBS: &str = include_str!("../../../packaging/about.hbs");
    const CHECK: &str = include_str!("../../../ci/check.sh");
    let allowed: BTreeSet<String> = CHECK
        .split("spdx_allowed='")
        .nth(1)
        .and_then(|r| r.split('\'').next())
        .expect("spdx_allowed in ci/check.sh")
        .split_whitespace()
        .filter(|w| *w != "llvm-exception")
        .map(str::to_string)
        .collect();
    let list = ABOUT
        .split("accepted = [")
        .nth(1)
        .and_then(|r| r.split(']').next())
        .expect("accepted = [ ... ]");
    let accepted: Vec<String> = list
        .split(',')
        .map(|w| w.trim().trim_matches('"'))
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    assert_eq!(accepted.first().map(String::as_str), Some("Apache-2.0"));
    let lower: BTreeSet<String> = accepted.iter().map(|a| a.to_lowercase()).collect();
    assert_eq!(lower.len(), accepted.len(), "duplicates: {accepted:?}");
    assert_eq!(lower, allowed);
    assert!(ABOUT.contains("ignore-dev-dependencies = true"));
    assert!(ABOUT.contains("ignore-build-dependencies = true"));
    assert!(HBS.contains("{{{text}}}"));
    assert!(!HBS.contains("source_path}}"));
}

/// A release package ships THIRD_PARTY_NOTICES, taken from the
/// committed packaging/THIRD_PARTY_NOTICES: without it the release script
/// stops before any build, unless it is a local trial. Test and local
/// packages ship the committed file when there is one. The file lands at
/// /usr/share/doc/pezate/THIRD_PARTY_NOTICES, 0644, in every flavor.
#[test]
fn release_deb_requires_third_party_notices() {
    let top = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = top.join("packaging/build-release-deb.sh");
    let tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    // Run only while the file is not in the tree: with it, the script
    // would go on to the tag check and possibly build.
    if !top.join("packaging/THIRD_PARTY_NOTICES").exists() {
        let out = std::process::Command::new("sh")
            .arg(&script)
            .arg(&tag)
            .env_remove("PEZATE_RELEASE_TAG")
            .env_remove("PEZATE_RELEASE_LOCAL")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("packaging/THIRD_PARTY_NOTICES not found"),
            "{err}"
        );
        assert!(
            err.contains("a release package needs THIRD_PARTY_NOTICES"),
            "{err}"
        );
    }
    let code = sh_code(RELEASE_BUILD);
    // The committed file, no override from the environment.
    assert!(code.contains(&"if [ -f packaging/THIRD_PARTY_NOTICES ]; then"));
    assert!(code.contains(&"third_party=$top/packaging/THIRD_PARTY_NOTICES"));
    assert!(!RELEASE_BUILD.contains("PEZATE_RELEASE_THIRD_PARTY"));
    // The check comes before any build.
    let check = RELEASE_BUILD
        .find("if [ -f packaging/THIRD_PARTY_NOTICES ]; then")
        .unwrap();
    assert!(check < RELEASE_BUILD.find("\nsh packaging/build-bins.sh").unwrap());
    // A local trial without it only warns (not run: it would build).
    assert!(RELEASE_BUILD.contains(
        "warning: packaging/THIRD_PARTY_NOTICES not found: this local trial ships no THIRD_PARTY_NOTICES"
    ));
    // The release script hands the file (with the NOTICE files appended)
    // to the shared file list, which installs it 0644.
    assert!(RELEASE_BUILD.contains(
        r#"PEZATE_DEB_THIRD_PARTY="$pkg_third_party" sh packaging/build-test-deb.sh --no-build"#
    ));
    assert!(RELEASE_BUILD.contains("cargo metadata --format-version 1 --locked"));
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let build = sh_code(BUILD);
    let installs: Vec<&str> = build
        .iter()
        .copied()
        .filter(|l| l.starts_with("f ") && l.contains("THIRD_PARTY_NOTICES"))
        .collect();
    assert_eq!(
        installs,
        [r#"f 0644 "$third_party" /usr/share/doc/pezate/THIRD_PARTY_NOTICES"#]
    );
    // Release flavor: the file from the release script; other flavors:
    // the committed file when it is there, none otherwise.
    assert!(build.contains(&r#"if [ "${PEZATE_DEB_FLAVOR:-test}" = release ]; then"#));
    assert!(build.contains(&"third_party=${PEZATE_DEB_THIRD_PARTY:-}"));
    assert!(build.contains(&"elif [ -f packaging/THIRD_PARTY_NOTICES ]; then"));
    assert!(build.contains(&"third_party=packaging/THIRD_PARTY_NOTICES"));
    assert!(build.contains(&r#"if [ -n "$third_party" ]; then"#));
    // install.sh tells which case it built, from the same file.
    assert!(INSTALL.contains("if [ -f packaging/THIRD_PARTY_NOTICES ]; then"));
    assert_eq!(INSTALL.matches(r#"say "$notices""#).count(), 2);
    assert!(!INSTALL.contains("It has no THIRD_PARTY_NOTICES:"));
}

const INSTALL: &str = include_str!("../../../install.sh");

/// Lines of install.sh that run something: no comments, and no text it
/// only prints (say/die with a quoted string).
fn install_commands() -> Vec<&'static str> {
    sh_code(INSTALL)
        .into_iter()
        .filter(|l| !l.starts_with("say \"") && !l.starts_with("die \""))
        .collect()
}

/// install.sh never runs as root, and uses root exactly once: `sudo
/// apt-get install` of the .deb by its absolute path, with no -E and no
/// environment. Every other sudo is text it prints.
#[test]
fn install_sh_uses_root_once_for_apt_get_install() {
    let code = sh_code(INSTALL);
    let refuse = code
        .iter()
        .position(|l| *l == r#"if [ "$(id -u)" -eq 0 ]; then"#)
        .expect("root check");
    // The root check comes before anything else runs.
    let first = |p: &str| code.iter().position(|l| l.contains(p)).unwrap();
    for later in [
        "while [ $# -gt 0 ]",
        "mktemp -d",
        "sh packaging/build-bins.sh",
        "dpkg-query",
    ] {
        assert!(refuse < first(later), "{later}");
    }
    assert!(code[refuse + 1].starts_with("die \"do not run this as root"));
    // sudo in command position: only the one apt-get install.
    let runs: Vec<&str> = install_commands()
        .into_iter()
        .filter(|l| {
            let l = l.trim_start_matches("if ").trim_start_matches("! ");
            l.starts_with("sudo ")
                || [
                    "$(sudo",
                    "`sudo",
                    "| sudo",
                    "; sudo",
                    "&& sudo",
                    "|| sudo",
                    "then sudo",
                ]
                .iter()
                .any(|p| l.contains(p))
        })
        .collect();
    assert_eq!(runs, [r#"if ! sudo apt-get install "$deb"; then"#]);
    for bad in [
        "sudo -",
        "--preserve-env",
        "sudo env",
        "sudo sh",
        "sudo bash",
    ] {
        assert!(!INSTALL.contains(bad), "{bad}");
    }
    // The .deb is in the private directory and the path is absolute.
    assert!(code.contains(&r#"deb="$work/out/pezate_${version}_${arch}.deb""#));
    assert!(code.contains(
        &r#"case "$deb" in /*) ;; *) die "the build directory is not absolute: $work" ;; esac"#
    ));
}

/// No downloads, no rustup, no eval, no apt sources or keys, and the
/// build packages are only checked, never installed.
#[test]
fn install_sh_fetches_and_changes_nothing_else() {
    let code = install_commands();
    let words = |l: &str| -> Vec<String> {
        l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .map(str::to_string)
            .collect()
    };
    for l in &code {
        for w in words(l) {
            for bad in [
                "curl",
                "wget",
                "rustup",
                "eval",
                "exec",
                "source",
                "add-apt-repository",
                "apt-key",
            ] {
                assert_ne!(w, bad, "{l}");
            }
        }
        for bad in [
            "sources.list",
            "/etc/apt",
            "trusted.gpg",
            "apt-get update",
            "dpkg -i",
            "cargo install",
        ] {
            assert!(!l.contains(bad), "{l}");
        }
        // Only apt-get install of the .deb; other apt-get commands are
        // printed for the user, not run.
        if l.contains("apt-get") {
            assert_eq!(*l, r#"if ! sudo apt-get install "$deb"; then"#);
        }
        // Nothing is placed by hand: the package does it. dpkg-deb only
        // reads the fields of the built package.
        assert!(!l.starts_with("install "), "{l}");
        if l.contains("dpkg-deb") {
            assert_eq!(*l, r#"fields=$(dpkg-deb -f "$deb" Depends Recommends)"#);
        }
    }
    // The missing packages are printed as one command.
    assert!(INSTALL.contains(r#"say "  sudo apt-get install $missing""#));
    assert!(INSTALL.contains(r#"st=$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null || true)"#));
    // The workspace rust-version is read, not hard-coded.
    assert!(INSTALL
        .contains(r#"msrv=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)"#));
    assert!(!INSTALL.contains("1.85"));
}

/// One locked build by the shared build script, as the invoking user,
/// with the target directory in a private mktemp -d directory that is
/// removed at the end; then the shared file list of build-test-deb.sh
/// with the local flavor.
#[test]
fn install_sh_builds_locked_in_a_private_directory() {
    let code = sh_code(INSTALL);
    assert!(!install_commands().iter().any(|l| l.contains("cargo build")));
    let builds: Vec<&str> = install_commands()
        .into_iter()
        .filter(|l| l.contains("build-bins.sh"))
        .collect();
    assert_eq!(builds, ["sh packaging/build-bins.sh"]);
    assert!(code.contains(&r#"work=$(mktemp -d "$tmp_parent/pezate-install.XXXXXXXXXX")"#));
    assert!(code.contains(&r#"chmod 0700 "$work""#));
    // Before sudo, apt's _apt may pass through and read the package;
    // nobody else may write there.
    let at = |want: &str| code.iter().position(|l| l.contains(want));
    let open = at(r#"chmod 0711 "$work" "$work/out""#).expect("0711");
    assert!(code.contains(&r#"chmod 0644 "$deb""#));
    assert!(at(r#"chmod 0700 "$work""#).unwrap() < open);
    assert!(open < at(r#"sudo apt-get install "$deb""#).unwrap());
    assert!(code.contains(&"CARGO_TARGET_DIR=$work/target"));
    assert!(code.contains(&"trap cleanup EXIT"));
    assert!(code.contains(&r#"rm -rf "$work""#));
    // /tmp only as the default of TMPDIR, the parent mktemp(1) uses.
    let tmp: Vec<&str> = install_commands()
        .into_iter()
        .filter(|l| l.contains("/tmp"))
        .collect();
    assert_eq!(tmp, ["tmp_parent=${TMPDIR:-/tmp}"]);
    assert!(INSTALL.contains("PEZATE_DEB_FLAVOR=local"));
    assert!(INSTALL.contains("sh packaging/build-test-deb.sh --no-build"));
    assert!(code
        .iter()
        .any(|l| l.starts_with("export") && l.contains("PEZATE_BUILD_COMMIT")));
    // A dirty tree only with --allow-dirty.
    assert!(INSTALL.contains(r#"[ "$allow_dirty" = yes ] ||"#));
}

/// The parent of the private directory is not a shared directory
/// without the sticky bit; just before sudo the .deb is checked to be
/// the user's own and not a link, and the variables set for the build
/// are removed. The remap flags go in CARGO_ENCODED_RUSTFLAGS.
#[test]
fn install_sh_guards_the_deb_until_sudo() {
    let code = sh_code(INSTALL);
    let pos = |p: &str| {
        code.iter()
            .position(|l| *l == p)
            .unwrap_or_else(|| panic!("{p}"))
    };
    let sticky =
        pos(r#"if [ $((0$tmp_mode & 022)) -ne 0 ] && [ $((0$tmp_mode & 01000)) -eq 0 ]; then"#);
    let mktemp = pos(r#"work=$(mktemp -d "$tmp_parent/pezate-install.XXXXXXXXXX")"#);
    assert!(sticky < mktemp);
    let sudo = pos(r#"if ! sudo apt-get install "$deb"; then"#);
    for check in [
        r#"[ ! -d "$work" ] || [ -L "$work" ] || [ ! -O "$work" ] ||"#,
        r#"[ ! -f "$deb" ] || [ -L "$deb" ] || [ ! -O "$deb" ]; then"#,
        "unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_DIR PEZATE_BUILD_COMMIT SOURCE_DATE_EPOCH RUSTC RUSTUP_AUTO_INSTALL",
        "PATH=$orig_path",
    ] {
        let at = pos(check);
        assert!(at < sudo, "{check}");
        assert!(at > pos("sh packaging/build-bins.sh"), "{check}");
    }
    // One source of extra rustc flags, robust to spaces in paths.
    assert!(code.contains(&"unset RUSTFLAGS"));
    assert!(code.contains(&"export CARGO_TARGET_DIR CARGO_ENCODED_RUSTFLAGS"));
    assert!(!code.iter().any(|l| l.starts_with("RUSTFLAGS=")));
    assert!(INSTALL.contains(r#"CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo${us}--remap-path-prefix=$top=/build/pezate${us}"#));
}

/// A fake source tree and fake build tools, to run install.sh up to the
/// point where it would build: it stops at the Enter prompt (standard
/// input is not a terminal) or earlier. Nothing is built or installed:
/// the fake cargo and rustc only answer --version, and sudo is never
/// reached. None when the host cannot run it (no dpkg, not Ubuntu 24.04
/// amd64, or root).
struct FakeInstall {
    dir: std::path::PathBuf,
}

impl FakeInstall {
    fn new(name: &str, tool_version: &str) -> Option<FakeInstall> {
        let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        let arch = std::process::Command::new("dpkg")
            .arg("--print-architecture")
            .output()
            .ok()?;
        let uid = std::process::Command::new("id").arg("-u").output().ok()?;
        if !os.lines().any(|l| l == "ID=ubuntu")
            || !os.lines().any(|l| l == r#"VERSION_ID="24.04""#)
            || arch.stdout != b"amd64\n"
            || uid.stdout == b"0\n"
        {
            return None;
        }
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("pezate-install-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["src/packaging", "bin", "home", "tmp"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::fs::set_permissions(dir.join("tmp"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let src = dir.join("src");
        std::fs::write(src.join("install.sh"), INSTALL).unwrap();
        std::fs::write(
            src.join("Cargo.toml"),
            format!("version = \"0.0.0\"\nrust-version = \"{}\"\n", msrv()),
        )
        .unwrap();
        std::fs::write(src.join("Cargo.lock"), "").unwrap();
        std::fs::write(src.join("packaging/build-test-deb.sh"), "exit 1\n").unwrap();
        let tool = |name: &str, body: &str| {
            let p = dir.join("bin").join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let ran = dir.join("ran");
        for t in ["cargo", "rustc"] {
            tool(
                t,
                &format!(
                    "if [ \"$1\" = --version ]; then echo '{t} {tool_version} (fake)'; exit 0; fi\n\
                     echo \"$0 $*\" >> '{}'; exit 1",
                    ran.display()
                ),
            );
        }
        // Every build package is installed except those in FAKE_MISSING;
        // pezate is not installed.
        tool(
            "dpkg-query",
            "for a; do last=$a; done\n\
             [ \"$last\" != pezate ] || exit 1\n\
             case \" ${FAKE_MISSING:-} \" in *\" $last \"*) exit 1 ;; esac\n\
             printf 'install ok installed'",
        );
        Some(FakeInstall { dir })
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String, String) {
        let mut cmd = std::process::Command::new("sh");
        cmd.arg(self.dir.join("src/install.sh"))
            .args(args)
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.dir.join("bin").display()),
            )
            .env("HOME", self.dir.join("home"))
            .env("TMPDIR", self.dir.join("tmp"))
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        // Nothing but --version ever reached the fake tools.
        assert!(!self.dir.join("ran").exists(), "a build tool was run");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

impl Drop for FakeInstall {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The workspace rust-version, as install.sh reads it.
fn msrv() -> String {
    const WORKSPACE: &str = include_str!("../../../Cargo.toml");
    WORKSPACE
        .lines()
        .find_map(|l| l.strip_prefix("rust-version = \""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("rust-version")
        .to_string()
}

/// Without a new enough toolchain, or with a build package missing,
/// install.sh prints one apt-get command and stops with 1, before it
/// makes a directory or builds anything.
#[test]
fn install_sh_without_a_toolchain_prints_the_apt_command() {
    let Some(fake) = FakeInstall::new("notool", "1.0.0") else {
        return;
    };
    let (code, out, err) = fake.run(&["--no-install"], &[("FAKE_MISSING", "libssl-dev")]);
    assert_eq!(code, Some(1), "{out}{err}");
    let minor: String = msrv().split('.').take(2).collect::<Vec<_>>().join(".");
    let ubuntu_rust = std::fs::read_dir("/usr/lib")
        .map(|d| {
            d.flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("rust-"))
        })
        .unwrap_or(false);
    if ubuntu_rust {
        assert!(out.contains("libssl-dev"), "{out}");
    } else {
        assert!(out.contains("No Rust toolchain of at least"), "{out}");
        assert!(
            out.contains(&format!(
                "  sudo apt-get install cargo-{minor} rustc-{minor} libssl-dev\n"
            )),
            "{out}"
        );
    }
    assert!(!out.contains("install.sh will:"), "{out}");
    assert_eq!(std::fs::read_dir(fake.dir.join("tmp")).unwrap().count(), 0);
}

/// The plan names the cargo configuration files and the build variables
/// of the user that the build uses, never their values, and the ones
/// install.sh replaces. A line inside a multi-line value is not taken
/// for a variable.
#[test]
fn install_sh_lists_the_cargo_configuration_by_name() {
    let Some(fake) = FakeInstall::new("config", "99.0.0") else {
        return;
    };
    let tree_config = fake.dir.join("src/.cargo/config.toml");
    let cargo_home = fake.dir.join("cargo-home");
    std::fs::create_dir_all(tree_config.parent().unwrap()).unwrap();
    std::fs::create_dir_all(&cargo_home).unwrap();
    std::fs::write(&tree_config, "").unwrap();
    std::fs::write(cargo_home.join("config.toml"), "").unwrap();
    let cargo_home_s = cargo_home.display().to_string();
    let (code, out, err) = fake.run(
        &["--no-install"],
        &[
            ("CARGO_HOME", &cargo_home_s),
            ("RUSTC_WRAPPER", "/valuemark-1/wrapper"),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
                "valuemark-2",
            ),
            ("CARGO_ENCODED_RUSTFLAGS", "valuemark-3"),
            ("RUSTFLAGS", "valuemark-4"),
            ("FAKE_MULTILINE", "x\nCARGO_BUILD_FAKE=valuemark-5"),
        ],
    );
    assert_eq!(code, Some(1), "{out}{err}");
    assert!(err.contains("standard input is not a terminal"), "{err}");
    assert!(out.contains("install.sh will:"), "{out}");
    assert!(
        out.contains(
            "  The build runs in your environment and uses these (variables by name only):\n"
        ),
        "{out}"
    );
    for f in [&tree_config, &cargo_home.join("config.toml")] {
        assert!(
            out.contains(&format!("    cargo configuration: {}\n", f.display())),
            "{out}"
        );
    }
    assert!(
        out.contains("    environment: CARGO_HOME CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER RUSTC_WRAPPER\n"),
        "{out}"
    );
    assert!(
        out.contains("  For the build, install.sh sets these itself, replacing yours: CARGO_ENCODED_RUSTFLAGS RUSTFLAGS\n"),
        "{out}"
    );
    // Values are never shown.
    assert!(
        !out.contains("valuemark") && !err.contains("valuemark"),
        "{out}{err}"
    );
    assert!(!out.contains("CARGO_BUILD_FAKE"), "{out}");
    // The private directory is removed when it stops.
    assert_eq!(std::fs::read_dir(fake.dir.join("tmp")).unwrap().count(), 0);

    // Without any of these, the plan says so.
    std::fs::remove_file(&tree_config).unwrap();
    let (code, out, _) = fake.run(&["--no-install"], &[]);
    assert_eq!(code, Some(1));
    assert!(
        out.contains("  The build runs in your environment; no cargo configuration file or build variable was found.\n"),
        "{out}"
    );
}

/// A TMPDIR that other users can write to without the sticky bit is
/// refused before the private directory is made; with the sticky bit it
/// is used.
#[test]
fn install_sh_refuses_a_shared_tmpdir_without_sticky_bit() {
    let Some(fake) = FakeInstall::new("sticky", "99.0.0") else {
        return;
    };
    let shared = fake.dir.join("shared");
    std::fs::create_dir(&shared).unwrap();
    let shared_s = shared.display().to_string();
    for (mode, refused) in [
        (0o777, true),
        (0o770, true),
        (0o1777, false),
        (0o755, false),
    ] {
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
        let (code, out, err) = fake.run(&["--no-install"], &[("TMPDIR", &shared_s)]);
        assert_eq!(code, Some(1), "{mode:o}: {out}{err}");
        assert_eq!(
            err.contains("has no sticky bit"),
            refused,
            "{mode:o}: {err}"
        );
        assert_eq!(
            out.contains("install.sh will:"),
            !refused,
            "{mode:o}: {out}"
        );
        assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0, "{mode:o}");
    }
}

/// os-release is read line by line, never sourced; only Ubuntu 24.04
/// on amd64.
#[test]
fn install_sh_reads_os_release_without_sourcing_it() {
    let code = sh_code(INSTALL);
    assert!(code.contains(&r#"done < "$osfile""#));
    assert!(!code
        .iter()
        .any(|l| l.starts_with(". ") || l.contains("; . ")));
    assert!(code.contains(&r#"if [ "$os_id" != ubuntu ] || [ "$os_version" != 24.04 ]; then"#));
    assert!(code.contains(&"arch=$(dpkg --print-architecture)"));
    assert!(code.contains(
        &r#"[ "$arch" = amd64 ] || die "this preview supports amd64 only; this system is $arch""#
    ));
    assert!(code.contains(&"set -eu"));
    // It says it cannot verify itself, before it does anything.
    let note = code
        .iter()
        .position(|l| l.contains("cannot verify itself"))
        .unwrap();
    assert!(note < code.iter().position(|l| l.contains("mktemp -d")).unwrap());
    assert!(INSTALL.contains("git tag -v vX.Y.Z"));
    // Only the signed tag verifies the source; the release hashes cover
    // the release assets, not the source tree.
    assert!(code[note].contains("the release hashes do not cover the source"));
    assert!(!INSTALL.contains("published release hashes"));
}

/// The local version: built in install.sh, checked by build-test-deb.sh.
#[test]
fn local_package_version_pattern() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    assert!(INSTALL.contains(r#"stamp=$(date -u -d "@$epoch" +%Y%m%d%H%M%S)"#));
    assert!(INSTALL.contains(r#"version="${base}~local${stamp}""#));
    assert!(INSTALL.contains(r#"version="${version}.g$(printf '%s' "$commit" | cut -c1-12)""#));
    assert!(INSTALL.contains(r#"version="${version}.dirty""#));
    assert!(BUILD.contains(r#"rest=${version#"$base~local"}"#));
    assert!(BUILD.contains(r"grep -Eqx '[0-9]{14}(\.g[0-9a-f]{12})?(\.dirty)?'"));
    assert!(BUILD.contains(r#"summary="local build from source""#));
}

/// build-test-deb.sh refuses a local version that is not one, before it
/// looks for binaries (exit 2), and takes a good one (then exit 1: no
/// binaries in an empty target directory). Skipped without dpkg.
#[test]
fn local_flavor_checks_the_version() {
    if std::process::Command::new("dpkg")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/build-test-deb.sh");
    let tmp = std::env::temp_dir().join(format!("pezate-local-flavor-{}", std::process::id()));
    std::fs::create_dir_all(tmp.join("target")).unwrap();
    let cargo = env!("CARGO_PKG_VERSION");
    let run = |v: &str| {
        std::process::Command::new("sh")
            .arg(&script)
            .arg("--no-build")
            .env("PEZATE_DEB_FLAVOR", "local")
            .env("PEZATE_DEB_VERSION", v)
            .env("PEZATE_DEB_OUT", tmp.join("out"))
            .env("CARGO_TARGET_DIR", tmp.join("target"))
            .output()
            .unwrap()
    };
    for good in [
        format!("{cargo}~local20261125080000"),
        format!("{cargo}~local20261125080000.g0123456789ab"),
        format!("{cargo}~local20261125080000.g0123456789ab.dirty"),
        format!("{cargo}~local20261125080000.dirty"),
    ] {
        let out = run(&good);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{good}: {err}");
        assert!(err.contains("missing"), "{good}: {err}");
    }
    for bad in [
        format!("{cargo}-1"),
        format!("{cargo}~test+20261125080000.g0123456789ab"),
        format!("{cargo}~local"),
        format!("{cargo}~local2026112508000"),
        format!("{cargo}~local20261125080000.g0123456789"),
        format!("{cargo}~local20261125080000.g0123456789AB"),
        format!("{cargo}~local20261125080000-1"),
        format!("{cargo}.1~local20261125080000"),
        format!("9{cargo}~local20261125080000"),
        String::new(),
    ] {
        let out = run(&bad);
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
    }
    std::fs::remove_dir_all(&tmp).unwrap();
}

/// A local build sorts below the official package of its version and
/// above the previous release, so apt replaces it with an official
/// package (Debian Policy 5.6.12, checked by dpkg itself). Skipped
/// without dpkg.
#[test]
fn local_version_sorts_below_the_release() {
    let cmp = |a: &str, op: &str, b: &str| -> Option<bool> {
        std::process::Command::new("dpkg")
            .args(["--compare-versions", a, op, b])
            .status()
            .ok()
            .map(|s| s.success())
    };
    let cargo = env!("CARGO_PKG_VERSION");
    let v: Vec<u64> = cargo.split('.').map(|p| p.parse().unwrap()).collect();
    let local = format!("{cargo}~local20261125080000.g0123456789ab");
    let Some(true) = cmp(&local, "lt", &format!("{cargo}-1")) else {
        assert!(
            cmp("1", "lt", "2").is_none(),
            "dpkg present but {local} >= {cargo}-1"
        );
        return;
    };
    for (op, other) in [
        ("lt", cargo.to_string()),
        ("lt", format!("{}.{}.{}-1", v[0], v[1], v[2] + 1)),
        ("lt", format!("{}.{}.0-1", v[0], v[1] + 1)),
        ("lt", format!("{cargo}~local20261125080001.g0000000000ff")),
        ("lt", format!("{local}.dirty")),
        ("gt", format!("{cargo}~local20261125075959.gffffffffffff")),
        ("gt", format!("{cargo}~local20261125080000")),
    ] {
        assert_eq!(cmp(&local, op, &other), Some(true), "{local} {op} {other}");
    }
    if v[2] > 0 {
        let prev = format!("{}.{}.{}-1", v[0], v[1], v[2] - 1);
        assert_eq!(cmp(&local, "gt", &prev), Some(true), "{prev}");
    }
}

/// The time stamp in the test and local versions is the commit time, not
/// the build clock: an older commit built later must not get a higher
/// version than a newer commit, and a rebuild of one commit keeps its
/// version.
#[test]
fn package_version_time_is_the_commit_time() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    for (name, src) in [("build-test-deb.sh", BUILD), ("install.sh", INSTALL)] {
        let code = sh_code(src);
        // No date of the build clock anywhere: every `date` takes "@epoch".
        for l in code.iter().filter(|l| l.contains("date ")) {
            assert!(
                l.contains(r#"date -u -d "@$epoch" +%Y%m%d%H%M%S"#),
                "{name}: {l}"
            );
        }
        assert!(
            code.iter()
                .any(|l| l.contains("epoch=$(git log -1 --format=%ct HEAD")),
            "{name}"
        );
    }
    assert!(
        BUILD.contains(r#"version="${base}~test+$(date -u -d "@$epoch" +%Y%m%d%H%M%S).g${rev}""#)
    );
    assert!(INSTALL.contains("SOURCE_DATE_EPOCH=$epoch"));
}

const BUILD_BINS: &str = include_str!("../../../packaging/build-bins.sh");

/// The crates in ROOT_CRATES of packaging/build-bins.sh, from its one
/// definition.
fn root_crates() -> Vec<&'static str> {
    let defs: Vec<&str> = sh_code(BUILD_BINS)
        .into_iter()
        .filter(|l| l.starts_with("ROOT_CRATES="))
        .collect();
    assert_eq!(defs.len(), 1, "ROOT_CRATES is defined once: {defs:?}");
    let value = defs[0]
        .strip_prefix("ROOT_CRATES=\"")
        .and_then(|v| v.strip_suffix('"'))
        .expect("ROOT_CRATES=\"...\"");
    let crates: Vec<&str> = value.split_whitespace().collect();
    assert!(!crates.is_empty());
    crates
}

/// `cargo metadata` of the workspace, locked, offline when the crates are
/// already fetched.
fn cargo_metadata(extra: &[&str]) -> serde_json::Value {
    let top = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let run = |offline: bool| {
        let mut cmd = std::process::Command::new(&cargo);
        cmd.current_dir(&top)
            .args(["metadata", "--format-version", "1", "--locked"])
            .args(extra);
        if offline {
            cmd.arg("--offline");
        }
        cmd.output().expect("run cargo metadata")
    };
    let mut out = run(true);
    if !out.status.success() {
        out = run(false);
    }
    assert!(
        out.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("cargo metadata JSON")
}

/// The binary target names of a workspace package.
fn bin_names(meta: &serde_json::Value, package: &str) -> Vec<String> {
    let pkg = meta["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == package)
        .unwrap_or_else(|| panic!("no package {package}"));
    pkg["targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["kind"].as_array().unwrap().iter().any(|k| k == "bin"))
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

/// No package script runs a bare workspace build: the one workspace
/// build is in build-bins.sh and leaves out every root-run crate, which
/// is then built in its own cargo run with its sha256 recorded, and
/// build-test-deb.sh checks that record before packing.
#[test]
fn root_run_crates_are_built_in_their_own_cargo_run() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    for (name, src) in [
        ("build-test-deb.sh", BUILD),
        ("install.sh", INSTALL),
        ("build-release-deb.sh", RELEASE_BUILD),
    ] {
        let code = sh_code(src);
        assert!(
            !code.iter().any(|l| l.starts_with("cargo build")),
            "{name} runs cargo build itself"
        );
        assert!(
            !code
                .iter()
                .filter(|l| !l.starts_with("say \""))
                .any(|l| l.contains("cargo build --release --locked --workspace --bins")),
            "{name}"
        );
    }
    let _ = root_crates();
    let code = sh_code(BUILD_BINS);
    let builds: Vec<&str> = code
        .iter()
        .copied()
        .filter(|l| l.starts_with("cargo build"))
        .collect();
    assert_eq!(
        builds,
        [
            "cargo build --release --locked --workspace --bins $excludes",
            r#"cargo build --release --locked -p "$c" --bins \"#,
        ]
    );
    assert!(code.contains(&r#"for c in $ROOT_CRATES; do excludes="$excludes --exclude $c"; done"#));
    assert!(code.contains(&r#"record="$rel/root-bins.sha256""#));
    assert!(code.contains(&r#"rm -f "$record" "$record.new""#));
    // build-test-deb.sh reads the crates from build-bins.sh, not a copy.
    let test_code = sh_code(BUILD);
    assert!(test_code.contains(&r#"record="$rel/root-bins.sha256""#));
    assert!(test_code.contains(&"for c in $(sh packaging/build-bins.sh --list-root-crates); do"));
    assert!(!BUILD.contains("ROOT_CRATES="));
    assert!(!INSTALL.contains("ROOT_CRATES="));
    assert!(!RELEASE_BUILD.contains("ROOT_CRATES="));
    // The check comes before the first file is packed.
    let check = BUILD
        .find(r#"[ "$now" = "$sum" ] ||"#)
        .expect("sha256 check");
    assert!(check < BUILD.find(r#"rm -rf "$root""#).unwrap());
}

/// Every root-run crate ships its binaries in /usr/libexec/pezate, or is
/// pezate-config-apply in /usr/sbin (run by root by hand and from the
/// package scripts, with no unit), and every unit that runs as root
/// (User=root, or a service with no User=) runs a binary of a root-run
/// crate.
#[test]
fn root_units_run_binaries_of_root_run_crates() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let libexec: Vec<&str> = BUILD
        .lines()
        .find_map(|l| l.strip_prefix("LIBEXEC_BINS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("LIBEXEC_BINS= line")
        .split_whitespace()
        .collect();
    let meta = cargo_metadata(&["--no-deps"]);
    let mut root_bins = Vec::new();
    for c in root_crates() {
        let bins = bin_names(&meta, c);
        assert!(!bins.is_empty(), "{c} has no binary");
        for b in bins {
            assert!(
                libexec.contains(&b.as_str()) || b == "pezate-config-apply",
                "{c}: {b} not in LIBEXEC_BINS"
            );
            root_bins.push(b);
        }
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
    let mut root_units = Vec::new();
    for e in std::fs::read_dir(&dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if !name.ends_with(".service") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let users = key(&text, "User");
        if !(users.is_empty() || users.iter().any(|u| u == "root")) {
            continue;
        }
        let execs = key(&text, "ExecStart");
        assert!(!execs.is_empty(), "{name}: no ExecStart=");
        for x in execs {
            let prog = x
                .trim_start_matches(['@', '-', ':', '+', '!'])
                .split_whitespace()
                .next()
                .unwrap_or("");
            let bin = prog.strip_prefix("/usr/libexec/pezate/").unwrap_or(prog);
            assert!(
                root_bins.iter().any(|b| b == bin),
                "{name} runs {prog} as root, which is not a binary of ROOT_CRATES"
            );
        }
        root_units.push(name);
    }
    root_units.sort();
    assert_eq!(
        root_units,
        [
            "pezate-diffbackup-restore@.service",
            "pezate-diffbackup-save@.service",
            "pezate-hold@.service",
            "pezate-rollback@.service"
        ]
    );
    let crates = root_crates();
    assert!(crates.contains(&"pezate-hold"), "{crates:?}");
    assert_eq!(bin_names(&meta, "pezate-hold"), ["pezate-hold"]);
    assert!(crates.contains(&"pezate-diffbackup"), "{crates:?}");
    assert_eq!(bin_names(&meta, "pezate-diffbackup"), ["pezate-diffbackup"]);
    // The setup launcher has two binaries, both run by root and both
    // shipped; neither has a unit (root starts it through sudo).
    assert!(crates.contains(&"pezate-setup-root"), "{crates:?}");
    let mut setup = bin_names(&meta, "pezate-setup-root");
    setup.sort();
    assert_eq!(setup, SETUP_BINS);
}

/// The normal dependency closure of each root-run crate leaves out the
/// executor and its IPC: what runs as root links none of it.
#[test]
fn root_run_crates_do_not_depend_on_the_executor() {
    const FORBIDDEN: [&str; 4] = [
        "pezated-exec",
        "pezate-exec",
        "pezate-exec-host",
        "pezate-ipc",
    ];
    // The hold helper checks an approval the executor hands it, so it
    // must link none of the executor's code, nothing that talks to the
    // AI, and not the setup proposal; pezate-approval is allowed.
    const HOLD_FORBIDDEN: [&str; 4] = [
        "pezated-exec",
        "pezate-exec-host",
        "pezate-ai-client",
        "pezate-setup-proposal",
    ];
    // The setup launcher holds the API key in memory and carries the
    // bytes of the AI role and the front without reading them: it links
    // none of the executor, the AI client or the setup proposal.
    const SETUP_FORBIDDEN: [&str; 4] = [
        "pezated-exec",
        "pezate-exec-host",
        "pezate-ai-client",
        "pezate-setup-proposal",
    ];
    // The diff-backup helper checks an approval and a resolution the
    // executor hands it, like the hold helper: none of the executor
    // daemon, nothing that talks to the AI, not the setup proposal.
    const DIFF_FORBIDDEN: [&str; 4] = [
        "pezated-exec",
        "pezate-exec-host",
        "pezate-ai-client",
        "pezate-setup-proposal",
    ];
    let meta = cargo_metadata(&[]);
    let nodes = meta["resolve"]["nodes"].as_array().unwrap();
    // Every forbidden name is a workspace package, so a rename cannot
    // make a check pass by matching nothing.
    for n in FORBIDDEN
        .iter()
        .chain(&HOLD_FORBIDDEN)
        .chain(&SETUP_FORBIDDEN)
        .chain(&DIFF_FORBIDDEN)
    {
        assert!(
            meta["packages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == *n && p["source"].is_null()),
            "{n} is not a workspace package"
        );
    }
    let name_of = |id: &str| -> String {
        meta["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id)
            .map(|p| p["name"].as_str().unwrap().to_string())
            .unwrap_or_default()
    };
    for c in root_crates() {
        let start = meta["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == c && p["source"].is_null())
            .and_then(|p| p["id"].as_str())
            .unwrap_or_else(|| panic!("no workspace package {c}"))
            .to_string();
        let mut seen = BTreeSet::from([start.clone()]);
        let mut todo = vec![start];
        while let Some(id) = todo.pop() {
            let node = nodes.iter().find(|n| n["id"] == id.as_str()).unwrap();
            for d in node["deps"].as_array().unwrap() {
                let normal = d["dep_kinds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|k| k["kind"].is_null());
                let pkg = d["pkg"].as_str().unwrap().to_string();
                if normal && seen.insert(pkg.clone()) {
                    todo.push(pkg);
                }
            }
        }
        let names: BTreeSet<String> = seen.iter().map(|id| name_of(id)).collect();
        let extra: &[&str] = match c {
            "pezate-hold" => &HOLD_FORBIDDEN,
            "pezate-setup-root" => &SETUP_FORBIDDEN,
            "pezate-diffbackup" => &DIFF_FORBIDDEN,
            _ => &[],
        };
        let bad: Vec<&String> = names
            .iter()
            .filter(|n| FORBIDDEN.contains(&n.as_str()) || extra.contains(&n.as_str()))
            .collect();
        assert!(bad.is_empty(), "{c} depends on {bad:?}");
        if c == "pezate-hold" {
            // The walk sees the helper's own dependencies, or it proves
            // nothing: the approval checks are allowed and linked.
            assert!(names.contains("pezate-approval"), "{names:?}");
        }
        if c == "pezate-diffbackup" {
            // Likewise, with no exception: what it shares with the
            // executor comes from pezate-plan-input, which is seen.
            assert!(names.contains("pezate-approval"), "{names:?}");
            assert!(names.contains("pezate-plan-input"), "{names:?}");
        }
        if c == "pezate-setup-root" {
            // Likewise: its own allowed dependencies are seen.
            assert!(names.contains("pezate-safe-open"), "{names:?}");
            assert!(names.contains("rustix"), "{names:?}");
        }
    }
}

/// A `pub const NAME: &str = "...";` or `pub const NAME: u32 = 0o...;`
/// of a source file, as written.
fn rs_const(src: &str, name: &str) -> String {
    let p = format!("pub const {name}: ");
    let line = src
        .lines()
        .find_map(|l| l.trim().strip_prefix(&p))
        .unwrap_or_else(|| panic!("pub const {name}"));
    let (_, v) = line.split_once(" = ").expect("a value");
    v.strip_suffix(';')
        .expect("one line")
        .trim_matches('"')
        .to_string()
}

fn octal(v: &str) -> u32 {
    u32::from_str_radix(v.strip_prefix("0o").expect("octal"), 8).unwrap()
}

/// The hold helper's four directories, as pezate-hold checks them: its
/// own store and the used approvals root:root 0700, the executor's input
/// its own 0700, the results root:pezate-exec 0750.
#[test]
fn hold_directories_match_the_helper() {
    let input = rs_const(HOLD_LIB, "INPUT_DIR");
    let result = rs_const(HOLD_LIB, "RESULT_DIR");
    let store = rs_const(HOLD_LIB, "STORE_DIR");
    let used = format!("/var/lib/pezate-runner/{}", rs_const(HOLD_USED, "USED_DIR"));
    assert_eq!(input, "/var/lib/pezate-exec/hold-input");
    assert_eq!(result, "/var/lib/pezate-exec/hold");
    assert_eq!(store, "/var/lib/pezate-hold");
    assert_eq!(used, "/var/lib/pezate-runner/hold-used");
    // The helper wants these modes exactly.
    assert_eq!(octal(&rs_const(HOLD_STORE, "DIR_MODE")), 0o700);
    assert_eq!(octal(&rs_const(HOLD_USED, "DIR_MODE")), 0o700);
    assert_eq!(octal(&rs_const(HOLD_RESULT, "FILE_MODE")), 0o640);
    for (path, mode, user, group) in [
        (store.as_str(), 0o700, "root", "root"),
        (input.as_str(), 0o700, EXEC_USER, EXEC_USER),
        (result.as_str(), 0o750, "root", EXEC_USER),
        (used.as_str(), 0o700, "root", "root"),
    ] {
        let d = dir(path);
        assert_eq!(
            (d.mode, d.user.as_str(), d.group.as_str()),
            (mode, user, group),
            "{path}"
        );
    }
    // Each exactly once, and nothing else of the helper's.
    let hold: Vec<String> = dirs()
        .into_iter()
        .map(|d| d.path)
        .filter(|p| p.contains("hold"))
        .collect();
    assert_eq!(hold, [store, input, result, used]);
    // The README lists each one with its mode and owner, and names
    // hold-used again among the runner's directories.
    for line in [
        "  /var/lib/pezate-hold/              0700 root:root\n",
        "  /var/lib/pezate-exec/hold-input/   0700 pezate-exec:pezate-exec\n",
        "  /var/lib/pezate-exec/hold/         0750 root:pezate-exec\n",
        "  /var/lib/pezate-runner/hold-used/  0700 root:root\n",
    ] {
        assert!(README.contains(line), "README: {line}");
    }
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains(
        "/var/lib/pezate-runner and its rolled_back/ (0750, root, group pezate-exec) and its hold-used/ (0700, root:root:"
    ));
}

/// The hold helper's unit: root, one shot, static, no network, exactly
/// two capabilities, and a read-only system but for four paths, each of
/// which may be missing.
#[test]
fn hold_unit() {
    let u = HOLD_UNIT;
    assert!(has(u, "User=root"));
    assert!(has(u, "Type=oneshot"));
    assert_eq!(key(u, "ExecStart"), ["/usr/libexec/pezate/pezate-hold %i"]);
    assert!(!has(u, "[Install]"), "static template");
    assert!(!u.contains("\n[Install]"));
    assert_eq!(key(u, "TimeoutStartSec"), ["10min"]);
    assert_eq!(key(u, "UMask"), ["0077"]);
    assert_eq!(key(u, "StartLimitIntervalSec"), ["0"]);
    assert_eq!(
        key(u, "CapabilityBoundingSet"),
        ["CAP_DAC_READ_SEARCH CAP_CHOWN"]
    );
    assert_eq!(key(u, "AmbientCapabilities"), [""]);
    assert_eq!(key(u, "ProtectSystem"), ["strict"]);
    assert_eq!(
        key(u, "ReadWritePaths"),
        ["-/var/lib/pezate-hold -/var/lib/pezate-exec/hold -/var/lib/dpkg -/var/lib/pezate-runner/hold-used"]
    );
    // The writable paths are the helper's own.
    let rw: Vec<String> = key(u, "ReadWritePaths")[0]
        .split_whitespace()
        .map(|p| p.strip_prefix('-').expect("leading -").to_string())
        .collect();
    assert_eq!(rw[0], rs_const(HOLD_LIB, "STORE_DIR"));
    assert_eq!(rw[1], rs_const(HOLD_LIB, "RESULT_DIR"));
    assert_eq!(rw[2], rs_const(HOLD_LIB, "DPKG_DIR"));
    assert_eq!(
        rw[3],
        format!("/var/lib/pezate-runner/{}", rs_const(HOLD_USED, "USED_DIR"))
    );
    assert!(!rw.contains(&rs_const(HOLD_LIB, "INPUT_DIR")), "read only");
    // No network.
    assert_eq!(key(u, "PrivateNetwork"), ["yes"]);
    assert_eq!(key(u, "RestrictAddressFamilies"), ["AF_UNIX"]);
    assert_eq!(key(u, "IPAddressDeny"), ["any"]);
    for (k, v) in [
        ("NoNewPrivileges", "yes"),
        ("UnsetEnvironment", "DBUS_SYSTEM_BUS_ADDRESS"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateDevices", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("RestrictNamespaces", "yes"),
        ("SystemCallArchitectures", "native"),
        ("SystemCallFilter", "@system-service"),
        ("SystemCallErrorNumber", "EPERM"),
        ("ProtectProc", "invisible"),
        ("ProcSubset", "pid"),
    ] {
        assert_eq!(key(u, k), [v], "{k}");
    }
    for k in [
        "ExecStartPre",
        "ExecStartPost",
        "Environment",
        "EnvironmentFile",
        "RuntimeDirectory",
        "StateDirectory",
        "LogsDirectory",
        "SupplementaryGroups",
        "RequiresMountsFor",
        "WatchdogSec",
        "IPAddressAllow",
    ] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
}

/// The fixed polkit rules let pezate-exec start pezate-hold@<plan id>,
/// with the same plan-id pattern as the rollback units, and nothing else
/// on it: verb start only, in a function of its own that matches the
/// rollback one but for its names.
#[test]
fn polkit_hold_unit_is_start_only() {
    assert_eq!(js_string(POLKIT_FIXED, "HOLD_PREFIX"), "pezate-hold@");
    assert_eq!(js_string(POLKIT_FIXED, "HOLD_SUFFIX"), ".service");
    let c = code(POLKIT_FIXED, "//").join("\n");
    let body = |name: &str| -> String {
        let start = c
            .find(&format!("function {name}(unit) {{"))
            .unwrap_or_else(|| panic!("function {name}"));
        let rest = &c[start..];
        let last = rest.find("return PLAN_ID.test(").expect("last line");
        let end = last + rest[last..].find('\n').expect("end of line");
        rest[..end].to_string()
    };
    assert_eq!(
        body("isHoldUnit")
            .replace("isHoldUnit", "isRollbackUnit")
            .replace("HOLD_", "ROLLBACK_"),
        body("isRollbackUnit")
    );
    assert!(body("isHoldUnit").contains("PLAN_ID.test("));
    // Defined once and used once, behind verb start.
    assert_eq!(c.matches("isHoldUnit(").count(), 2);
    assert!(c.contains(
        "if (action.lookup(\"verb\") === \"start\" &&\nisHoldUnit(action.lookup(\"unit\"))) {\nreturn polkit.Result.YES;"
    ));
    // Only start, for the four templates and the two check units
    // (polkit_grants_the_check_units_start_and_nothing_else): no other
    // verb in the fixed rules.
    assert_eq!(c.matches("=== \"start\"").count(), 5);
    for verb in ["\"stop\"", "\"restart\"", "\"reload\"", "\"kill\""] {
        assert!(!c.contains(verb), "{verb}");
    }
    // The YES for the unit comes after the user check.
    let user = c.find("subject.user !== EXEC_USER").unwrap();
    assert!(user < c.find("isHoldUnit(action.lookup").unwrap());
    // The plan-id pattern the units share is the one the helper and the
    // executor accept (polkit_plan_id_pattern_agrees_with_is_plan_id).
    let p = plan_id_pattern();
    let prefix = js_string(POLKIT_FIXED, "HOLD_PREFIX");
    let suffix = js_string(POLKIT_FIXED, "HOLD_SUFFIX");
    let is_hold = |unit: &str| -> bool {
        unit.strip_prefix(prefix.as_str())
            .and_then(|r| r.strip_suffix(suffix.as_str()))
            .is_some_and(|id| p.matches(id))
    };
    assert!(is_hold("pezate-hold@pp-20261129-0001.service"));
    for no in [
        "pezate-hold@.service",
        "pezate-hold@pp-a.socket",
        "pezate-hold@PP-a.service",
        "pezate-hold@pp-a\\x2d.service",
        "pezate-hold.service",
        "pezate-holdx@pp-a.service",
        "pezate-rollback@pp-a.service",
    ] {
        assert!(!is_hold(no), "{no}");
    }
    // The template the unit name is made from is shipped.
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/systemd")
        .join(format!("{prefix}{suffix}"));
    assert!(path.is_file(), "{}", path.display());
}

/// On remove the prerm says, in one fixed sentence, that pezate's holds
/// stay; it reads nothing from the hold record and never runs apt-mark.
/// Purge keeps the hold record and the used approvals, and says so.
#[test]
fn hold_record_on_remove_and_purge() {
    const SENTENCE: &str = "pezate: packages held by pezate stay held after removal; see them with: apt-mark showhold, release with: sudo apt-mark unhold <name>";
    let prerm = sh_code(PRERM);
    assert!(prerm.contains(&"HOLD_RECORD=/var/lib/pezate-hold/held.json"));
    assert!(prerm.contains(
        &r#"if [ "$1" = remove ] && [ ! -L "$HOLD_RECORD" ] && [ -f "$HOLD_RECORD" ] && [ -s "$HOLD_RECORD" ]; then"#
    ));
    assert!(prerm.contains(&format!("echo \"{SENTENCE}\" >&2").as_str()));
    assert_eq!(PRERM.matches(SENTENCE).count(), 1);
    // The record is only tested, never read, and apt-mark never runs from
    // a package script.
    assert_eq!(
        prerm.iter().filter(|l| l.contains("HOLD_RECORD")).count(),
        2
    );
    for script in [POSTINST, PRERM, POSTRM] {
        let code = sh_code(script);
        assert!(
            !code
                .iter()
                .any(|l| l.contains("apt-mark") && !l.starts_with("echo \"")),
            "apt-mark is never run"
        );
        assert!(!code
            .iter()
            .any(|l| l.contains("held.json") && !l.starts_with("HOLD_RECORD=")));
    }
    // Purge deletes neither, and names both in its one "kept:" line.
    let postrm = sh_code(POSTRM);
    for path in ["/var/lib/pezate-hold", "/var/lib/pezate-runner"] {
        assert!(
            !postrm
                .iter()
                .any(|l| (l.starts_with("rm ") || l.starts_with("rmdir ")) && l.contains(path)),
            "{path}"
        );
    }
    // (The remove branch has its own "kept:" line for the diff-backup
    // copies, remove_names_the_kept_diffbackup_store.)
    let kept: Vec<&str> = sh_if_block(POSTRM, "purge")
        .into_iter()
        .map(str::trim)
        .filter(|l| l.starts_with("echo \"pezate: kept: "))
        .collect();
    assert_eq!(kept.len(), 1);
    assert!(kept[0].contains("/var/lib/pezate-hold and /var/lib/pezate-runner/hold-used"));
    // The README says the same.
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains(SENTENCE), "README quotes the sentence");
    assert!(readme.contains("/var/lib/pezate-hold (the record of the packages pezate holds) and /var/lib/pezate-runner/hold-used"));
}

/// The two binaries of the crate pezate-setup-root, sorted.
const SETUP_BINS: [&str; 2] = ["pezate-setup-lower", "pezate-setup-root"];

/// The fields of one sysusers.d `u` line: type, name, id, GECOS (without
/// its quotes), home, shell. sysusers.d(5): a field with spaces is
/// quoted.
fn sysusers_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line.trim();
    while !rest.is_empty() {
        if let Some(q) = rest.strip_prefix('"') {
            let end = q.find('"').expect("closing quote");
            out.push(q[..end].to_string());
            rest = q[end + 1..].trim_start();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            out.push(rest[..end].to_string());
            rest = rest[end..].trim_start();
        }
    }
    out
}

/// The user of the diff-backup helper's gpgv child: one "u" line with
/// the default id, home and shell (a system id, / and /usr/sbin/nologin,
/// sysusers.d(5)), its own group only, a member of no other group, and
/// refused everything by the polkit deny rules like every service user
/// (polkit_deny_file_refuses_the_rest_for_every_service_user). The name
/// is the helper's GPGV_USER. The uid "-" of a "u" line makes a group of
/// the same name (sysusers.d(5)), which is the group of the helper's
/// runtime directory and of nothing else the package makes.
#[test]
fn gpgv_user_has_no_home_no_groups_and_no_shell() {
    let user = "pezate-gpgv";
    assert_eq!(rs_const(DIFF_GPGV_HOME, "GPGV_USER"), user);
    let lines: Vec<Vec<String>> = SYSUSERS
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(sysusers_fields)
        .collect();
    let mine: Vec<&Vec<String>> = lines
        .iter()
        .filter(|w| w.iter().skip(1).any(|f| f == user))
        .collect();
    assert_eq!(
        mine,
        [&vec![
            "u".to_string(),
            user.to_string(),
            "-".to_string(),
            "pezate signature checks".to_string(),
            "-".to_string(),
            "-".to_string(),
        ]],
        "one u line, no g or m line names it"
    );
    assert!(service_users().contains(user));
    assert!(POLKIT_DENY.contains(&format!("\"{user}\"")));
    // It owns nothing the package makes; its group is the group of
    // the runtime directory only.
    for d in dirs() {
        assert!(d.user != user, "{d:?}");
        assert_eq!(
            d.group == user,
            d.path == rs_const(DIFF_GPGV_HOME, "RUN_DIR"),
            "{d:?}"
        );
    }
}

/// The group of /run/pezate-diffbackup exists before systemd-tmpfiles
/// needs it: the postinst applies the package's sysusers.d file, then,
/// on the next line, its tmpfiles.d file, each once.
#[test]
fn postinst_makes_the_users_before_the_directories() {
    let sysusers = "\nsystemd-sysusers /usr/lib/sysusers.d/pezate.conf\n";
    let check = "check_accounts || exit 1\n";
    let tmpfiles = "systemd-tmpfiles --create /usr/lib/tmpfiles.d/pezate.conf\n";
    let code = sh_code(POSTINST).join("\n");
    assert_eq!(code.matches("systemd-sysusers").count(), 1);
    assert_eq!(code.matches("systemd-tmpfiles").count(), 1);
    // The accounts are checked between the two, before tmpfiles gives
    // anything to them (postinst_refuses_accounts_sysusers_did_not_make).
    let lines = format!("{sysusers}{check}{tmpfiles}");
    assert_eq!(POSTINST.matches(&lines).count(), 1, "{lines}");
    // The gpgv user's line is a "u" line whose uid is "-", so its group
    // has its name and is made with it.
    let line: Vec<String> = SYSUSERS
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(sysusers_fields)
        .find(|w| w.get(1).map(String::as_str) == Some("pezate-gpgv"))
        .expect("the gpgv user");
    assert_eq!((line[0].as_str(), line[2].as_str()), ("u", "-"));
    assert_eq!(dir("/run/pezate-diffbackup").group, "pezate-gpgv");
}

/// The setup user is made exactly as pezate-setup-root checks it: its
/// name, home and shell are the constants of the crate, the id is left
/// to sysusers (a system id), its group of the same name is the only
/// one, and it is a member of no other group.
#[test]
fn setup_user_matches_the_launcher() {
    let user = rs_const(SETUP_LIB, "SETUP_USER");
    let home = rs_const(SETUP_LIB, "SETUP_HOME");
    let shell = rs_const(SETUP_LIB, "SETUP_SHELL");
    assert_eq!(user, "pezate-setup");
    assert_eq!(home, "/");
    assert_eq!(shell, "/usr/sbin/nologin");
    let lines: Vec<Vec<String>> = SYSUSERS
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(sysusers_fields)
        .collect();
    let mine: Vec<&Vec<String>> = lines
        .iter()
        .filter(|w| w.iter().skip(1).any(|f| *f == user))
        .collect();
    assert_eq!(
        mine,
        [&vec![
            "u".to_string(),
            user.clone(),
            "-".to_string(),
            "pezate setup (unprivileged children)".to_string(),
            home,
            shell,
        ]],
        "one u line, no g or m line names it"
    );
    assert!(service_users().contains(&user));
}

/// Both setup binaries are shipped by the one LIBEXEC_BINS loop, root:root
/// 0755, with no special case, and nothing gives them a setuid or setgid
/// bit: they are run by root (sudo, then pezate-setup-root), never by a
/// person directly.
#[test]
fn setup_binaries_are_root_0755_without_setuid() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let code = sh_code(BUILD);
    let libexec: Vec<&str> = code
        .iter()
        .find_map(|l| l.strip_prefix("LIBEXEC_BINS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("LIBEXEC_BINS")
        .split_whitespace()
        .collect();
    for b in SETUP_BINS {
        assert!(libexec.contains(&b), "{b} not in LIBEXEC_BINS");
        // Named only in LIBEXEC_BINS, so the loop below installs it.
        assert_eq!(
            code.iter().filter(|l| l.contains(b)).count(),
            1,
            "{b} has a special case in build-test-deb.sh"
        );
        assert!(!INSTALL.contains(b), "install.sh installs {b} itself");
    }
    let lp = code
        .iter()
        .position(|l| *l == "for b in $LIBEXEC_BINS; do")
        .expect("the LIBEXEC_BINS install loop");
    assert_eq!(code[lp + 1], r#"f 0755 "$rel/$b" "/usr/libexec/pezate/$b""#);
    assert!(code.contains(&r#"f() { install -D -m "$1" "$2" "$root$3"; }"#));
    // Every file of the package is root:root.
    assert!(code
        .iter()
        .any(|l| l.starts_with("dpkg-deb --root-owner-group ")));

    // No packaging script sets a setuid or setgid bit on anything: no
    // symbolic s mode, no numeric mode with 4000 or 2000, and no
    // dpkg-statoverride.
    let top = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut scripts = vec![top.join("install.sh")];
    for dir in ["packaging", "packaging/deb"] {
        for e in std::fs::read_dir(top.join(dir)).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if p.is_file()
                && (name.ends_with(".sh")
                    || ["postinst", "prerm", "postrm"].contains(&name.as_str()))
            {
                scripts.push(p);
            }
        }
    }
    assert!(scripts.len() >= 8, "{scripts:?}");
    for p in &scripts {
        let text = std::fs::read_to_string(p).unwrap();
        for l in sh_code(&text) {
            assert!(!l.contains("dpkg-statoverride"), "{p:?}: {l}");
            let w = words(l);
            let sets_mode = w.iter().any(|t| {
                matches!(*t, "chmod" | "install" | "/usr/bin/install" | "f" | "d")
                    || t.starts_with("-m")
                    || t.starts_with("--mode")
            });
            if !sets_mode {
                continue;
            }
            for t in w {
                let t = t
                    .trim_start_matches("--mode=")
                    .trim_start_matches("-m")
                    .trim_matches('"');
                if t.len() == 4 && t.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                    // The first of four digits: 4 setuid, 2 setgid.
                    assert_eq!((t.as_bytes()[0] - b'0') & 6, 0, "{p:?}: {l}");
                }
                let symbolic = t.split(',').any(|part| {
                    part.split_once(['+', '=']).is_some_and(|(who, what)| {
                        who.bytes().all(|b| b"ugoa".contains(&b))
                            && !what.is_empty()
                            && what.bytes().all(|b| b"rwxXst".contains(&b))
                            && what.contains('s')
                    })
                });
                assert!(!symbolic, "{p:?}: {l}");
            }
        }
    }
    // Neither has a unit, a polkit grant or a tmpfiles.d line.
    for (name, src) in [
        ("tmpfiles.d", TMPFILES),
        ("49-pezate-fixed.rules", POLKIT_FIXED),
        ("pezate-config.rules.in", POLKIT_TEMPLATE),
    ] {
        assert!(!src.contains("pezate-setup"), "{name}");
    }
    let dir = top.join("packaging/systemd");
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("pezate-setup"), "{p:?}");
    }
}

/// The setup inspector is shipped by the one LIBEXEC_BINS loop, root:root
/// 0755 like the other binaries, at the path pezate-setup-root starts it
/// from (through pezate-setup-lower). It runs as pezate-setup, never as
/// root, so it is not a root-run crate. The setuid and setgid scan, and
/// the absence of a unit, polkit grant or tmpfiles.d line, are in
/// setup_binaries_are_root_0755_without_setuid.
#[test]
fn setup_inspect_is_shipped_0755_and_not_root_run() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    const BIN: &str = "pezate-setup-inspect";
    let code = sh_code(BUILD);
    let libexec: Vec<&str> = code
        .iter()
        .find_map(|l| l.strip_prefix("LIBEXEC_BINS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("LIBEXEC_BINS")
        .split_whitespace()
        .collect();
    assert_eq!(libexec.iter().filter(|b| **b == BIN).count(), 1);
    // Named only in LIBEXEC_BINS, so the loop installs it.
    assert_eq!(
        code.iter().filter(|l| l.contains(BIN)).count(),
        1,
        "{BIN} has a special case in build-test-deb.sh"
    );
    let lp = code
        .iter()
        .position(|l| *l == "for b in $LIBEXEC_BINS; do")
        .expect("the LIBEXEC_BINS install loop");
    assert_eq!(code[lp + 1], r#"f 0755 "$rel/$b" "/usr/libexec/pezate/$b""#);
    assert!(!INSTALL.contains(BIN), "install.sh installs {BIN} itself");
    // The path the launcher starts is the path the package installs.
    assert!(SETUP_LIB.contains(&format!("inspect: \"/usr/libexec/pezate/{BIN}\"")));
    // Not root-run: built with the workspace, not in its own cargo run.
    assert!(!root_crates().contains(&BIN));
    let meta = cargo_metadata(&["--no-deps"]);
    assert_eq!(bin_names(&meta, BIN), [BIN]);
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains("/usr/libexec/pezate/pezate-setup-inspect Started by pezate-setup-lower (from pezate-setup-root) only, as the user pezate-setup"));
    assert!(readme.contains("pezate-setup-inspect is not a root-run crate"));
}

/// The setup's AI part is shipped like the inspector: by the one
/// LIBEXEC_BINS loop, root:root 0755, at the path pezate-setup-root
/// starts it from (through pezate-setup-lower). It runs as pezate-setup,
/// never as root, so it is not a root-run crate, and its one binary is
/// the only one of its crate.
#[test]
fn setup_ai_is_shipped_0755_and_not_root_run() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    const BIN: &str = "pezate-setup-ai";
    let code = sh_code(BUILD);
    let libexec: Vec<&str> = code
        .iter()
        .find_map(|l| l.strip_prefix("LIBEXEC_BINS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("LIBEXEC_BINS")
        .split_whitespace()
        .collect();
    assert_eq!(libexec.iter().filter(|b| **b == BIN).count(), 1);
    // Named only in LIBEXEC_BINS, so the loop installs it.
    assert_eq!(
        code.iter().filter(|l| l.contains(BIN)).count(),
        1,
        "{BIN} has a special case in build-test-deb.sh"
    );
    let lp = code
        .iter()
        .position(|l| *l == "for b in $LIBEXEC_BINS; do")
        .expect("the LIBEXEC_BINS install loop");
    assert_eq!(code[lp + 1], r#"f 0755 "$rel/$b" "/usr/libexec/pezate/$b""#);
    assert!(!INSTALL.contains(BIN), "install.sh installs {BIN} itself");
    // The path the launcher starts is the path the package installs.
    assert!(SETUP_LIB.contains(&format!("ai: \"/usr/libexec/pezate/{BIN}\"")));
    // Not root-run: built with the workspace, not in its own cargo run.
    assert!(!root_crates().contains(&BIN));
    let meta = cargo_metadata(&["--no-deps"]);
    assert_eq!(bin_names(&meta, BIN), [BIN]);
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains("/usr/libexec/pezate/pezate-setup-ai Started by pezate-setup-lower (from pezate-setup-root) only, as the user pezate-setup"));
    assert!(readme.contains("pezate-setup-front and pezate-setup-ai are not root-run crates"));
}

/// The setup's terminal part is shipped like the inspector and the AI
/// part: by the one LIBEXEC_BINS loop, root:root 0755, at the path
/// pezate-setup-root starts it from (through pezate-setup-lower). It runs
/// as pezate-setup, never as root, so it is not a root-run crate, and its
/// one binary is the only one of its crate.
#[test]
fn setup_front_is_shipped_0755_and_not_root_run() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    const BIN: &str = "pezate-setup-front";
    let code = sh_code(BUILD);
    let libexec: Vec<&str> = code
        .iter()
        .find_map(|l| l.strip_prefix("LIBEXEC_BINS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("LIBEXEC_BINS")
        .split_whitespace()
        .collect();
    assert_eq!(libexec.iter().filter(|b| **b == BIN).count(), 1);
    // Named only in LIBEXEC_BINS, so the loop installs it.
    assert_eq!(
        code.iter().filter(|l| l.contains(BIN)).count(),
        1,
        "{BIN} has a special case in build-test-deb.sh"
    );
    let lp = code
        .iter()
        .position(|l| *l == "for b in $LIBEXEC_BINS; do")
        .expect("the LIBEXEC_BINS install loop");
    assert_eq!(code[lp + 1], r#"f 0755 "$rel/$b" "/usr/libexec/pezate/$b""#);
    assert!(!INSTALL.contains(BIN), "install.sh installs {BIN} itself");
    // The path the launcher starts is the path the package installs.
    assert!(SETUP_LIB.contains(&format!("front: \"/usr/libexec/pezate/{BIN}\"")));
    // Not root-run: built with the workspace, not in its own cargo run.
    assert!(!root_crates().contains(&BIN));
    let meta = cargo_metadata(&["--no-deps"]);
    assert_eq!(bin_names(&meta, BIN), [BIN]);
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains("/usr/libexec/pezate/pezate-setup-front Started by pezate-setup-lower (from pezate-setup-root) only, as the user pezate-setup"));
    assert!(readme.contains("pezate-setup-front and pezate-setup-ai are not root-run crates"));
}

/// The setup's draw-only part is shipped like the front and the AI
/// part: by the one LIBEXEC_BINS loop, root:root 0755, at the path
/// pezate-setup-root starts it from (through pezate-setup-lower). It runs
/// as pezate-setup, never as root, so it is not a root-run crate, and its
/// one binary is the only one of its crate.
#[test]
fn setup_draw_is_shipped_0755_and_not_root_run() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    const BIN: &str = "pezate-setup-draw";
    let code = sh_code(BUILD);
    let libexec: Vec<&str> = code
        .iter()
        .find_map(|l| l.strip_prefix("LIBEXEC_BINS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("LIBEXEC_BINS")
        .split_whitespace()
        .collect();
    assert_eq!(libexec.iter().filter(|b| **b == BIN).count(), 1);
    // Named only in LIBEXEC_BINS, so the loop installs it.
    assert_eq!(
        code.iter().filter(|l| l.contains(BIN)).count(),
        1,
        "{BIN} has a special case in build-test-deb.sh"
    );
    let lp = code
        .iter()
        .position(|l| *l == "for b in $LIBEXEC_BINS; do")
        .expect("the LIBEXEC_BINS install loop");
    assert_eq!(code[lp + 1], r#"f 0755 "$rel/$b" "/usr/libexec/pezate/$b""#);
    assert!(!INSTALL.contains(BIN), "install.sh installs {BIN} itself");
    // The path the launcher starts is the path the package installs.
    assert!(SETUP_LIB.contains(&format!("draw: \"/usr/libexec/pezate/{BIN}\"")));
    // Not root-run: built with the workspace, not in its own cargo run.
    assert!(!root_crates().contains(&BIN));
    let meta = cargo_metadata(&["--no-deps"]);
    assert_eq!(bin_names(&meta, BIN), [BIN]);
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains("/usr/libexec/pezate/pezate-setup-draw Started by pezate-setup-lower (from pezate-setup-root) only, as the user pezate-setup"));
    assert!(readme.contains("pezate-setup-draw is not a root-run crate"));
}

/// No test double is shipped: no binary the package installs (the
/// LIBEXEC_BINS loop and the other binary lines of build-test-deb.sh) has
/// "fake", "mock", "test", "stub" or "standin" in its name (the scenario
/// tests' stand-ins are built on the test host only).
#[test]
fn no_test_double_binary_is_shipped() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let code = sh_code(BUILD);
    let mut names: Vec<&str> = code
        .iter()
        .find_map(|l| l.strip_prefix("LIBEXEC_BINS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("LIBEXEC_BINS")
        .split_whitespace()
        .collect();
    let libexec = names.len();
    // Every binary taken from the build: f 0755 "$rel/<name>" <path>.
    for l in &code {
        if let Some(rest) = l.strip_prefix(r#"f 0755 "$rel/"#) {
            let name = rest.split('"').next().unwrap();
            if name != "$b" {
                names.push(name);
            }
        }
    }
    assert!(names.len() >= libexec + 2, "{names:?}");
    for n in &names {
        let lower = n.to_ascii_lowercase();
        for bad in [
            "fake", "mock", "test", "stub", "standin", "stand-in", "stand_in",
        ] {
            assert!(!lower.contains(bad), "the package ships {n}");
        }
    }
}

/// No package script deletes a system user: pezate-setup, like the
/// other users, stays after purge.
#[test]
fn no_package_script_deletes_users() {
    for script in [POSTINST, PRERM, POSTRM] {
        for l in sh_code(script) {
            for cmd in ["userdel", "deluser", "groupdel", "delgroup"] {
                assert!(!words(l).contains(&cmd), "{l}");
            }
        }
    }
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains("like the other pezate users it is kept on purge"));
}

/// Fails when this test binary was built from another checkout that
/// shared the target directory: cargo judges freshness by file times, so
/// it can run a binary built elsewhere, which then reads that checkout's
/// files (or none, once it is removed).
#[test]
fn test_binary_was_built_from_this_checkout() {
    if let Ok(now) = std::env::var("CARGO_MANIFEST_DIR") {
        assert_eq!(
            now,
            env!("CARGO_MANIFEST_DIR"),
            "stale test binary from another checkout; rebuild with a target directory of its own"
        );
    }
}

/// No shipped service sees inside the people's home directories: every
/// .service in packaging/systemd sets ProtectHome=yes, so a key a person
/// keeps under their home (an approval key, say) is out of reach of every
/// pezate unit. The scanner alone reads them (read-only), as it inspects
/// the files there. A new unit without the line fails here.
#[test]
fn every_shipped_service_hides_home_directories() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
    let mut seen = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if !name.ends_with(".service") {
            continue;
        }
        seen += 1;
        let text = std::fs::read_to_string(&path).unwrap();
        let values: Vec<&str> = text
            .lines()
            .filter_map(|l| l.strip_prefix("ProtectHome="))
            .collect();
        let want = if name == "pezate-scan.service" {
            "read-only"
        } else {
            "yes"
        };
        assert_eq!(values, [want], "{name}");
    }
    assert!(
        seen >= 11,
        "only {seen} services found in {}",
        dir.display()
    );
}

/// Runs `fill_control` of build-test-deb.sh in sh on `template` with the
/// seven values. Returns the exit code and the output.
fn run_fill_control(template: &str, values: [&str; 7]) -> (Option<i32>, String) {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let script = format!(
        "{}\n{}\nprintf '%s' \"$T\" | fill_control \"$@\"\n",
        sh_function(BUILD, "sed_repl"),
        sh_function(BUILD, "fill_control")
    );
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg("sh")
        .args(values)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("T", template)
        .output()
        .unwrap();
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

/// The control template is filled through `fill_control`, which keeps
/// "|", "&" and "\" of a value (an alternative dependency "a | b",
/// Debian Policy 5.6.10) and refuses a value with a newline.
#[test]
fn fill_control_keeps_special_characters() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    assert!(BUILD.contains(
        "\nfill_control \"$version\" \"$arch\" \"$size\" \"$depends\" \"$summary\" \"$note\" \"$recommends\" \\\n    < packaging/deb/control.in > \"$root/DEBIAN/control\"\n"
    ));
    assert_eq!(BUILD.matches("packaging/deb/control.in").count(), 1);
    let template = "V: @VERSION@\nA: @ARCH@\nS: @SIZE@\nDepends: @DEPENDS@\n\
                    Recommends: @RECOMMENDS@\nD: x (@SUMMARY@)\n @NOTE@\n";
    let (code, out) = run_fill_control(
        template,
        [
            "a&b",
            "back\\slash",
            "12",
            "libc6 (>= 2.34) | libfoo",
            "test build",
            "Note.",
            "sudo-rs | sudo",
        ],
    );
    assert_eq!(code, Some(0));
    assert_eq!(
        out,
        "V: a&b\nA: back\\slash\nS: 12\nDepends: libc6 (>= 2.34) | libfoo\n\
         Recommends: sudo-rs | sudo\nD: x (test build)\n Note.\n"
    );
    for i in 0..7 {
        let mut values = ["1", "2", "3", "4", "5", "6", "7"];
        values[i] = "a\nb";
        let (code, out) = run_fill_control(template, values);
        assert_eq!(code, Some(1), "value {i}");
        assert_eq!(out, "", "value {i}");
    }
    let (code, _) = run_fill_control(template, ["1", "2", "3", "4", "5", "ends\n", "7"]);
    assert_eq!(code, Some(1));
    let (code, _) = run_fill_control(template, ["1", "2", "3", "4", "5", "6", "ends\n"]);
    assert_eq!(code, Some(1));
}

/// The lines of the `if [ "$1" = <word> ]; then` block of a package
/// script, from that line to the first `fi` at the start of a line.
fn sh_if_block<'a>(src: &'a str, word: &str) -> Vec<&'a str> {
    let head = format!("if [ \"$1\" = {word} ]; then");
    let lines: Vec<&str> = src.lines().collect();
    let start = lines
        .iter()
        .position(|l| *l == head)
        .unwrap_or_else(|| panic!("{head}"));
    let end = lines[start..]
        .iter()
        .position(|l| *l == "fi")
        .expect("its fi")
        + start;
    lines[start..=end].to_vec()
}

const AUTO_DIR: &str = "/etc/pezate/auto-approval";
const AUTO_POLICY_RM: &str =
    "rm -f /etc/pezate/auto-approval/policy.json /etc/pezate/auto-approval/policy.json.sig";

/// The executor checks the archive's signed InRelease with gpgv against
/// the archive keyring before it applies an update without a person, so
/// the package depends on both (the control file's Depends is the
/// depends= line of the build script). The keyring package is the one
/// of the target (ubuntu-keyring or debian-archive-keyring, see
/// deb_target_names_suffix_suite_and_keyring).
#[test]
fn test_package_depends_on_gpgv_and_the_archive_keyring() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    const CONTROL: &str = include_str!("../../../packaging/deb/control.in");
    assert_eq!(
        CONTROL
            .lines()
            .filter(|l| l.starts_with("Depends:"))
            .collect::<Vec<_>>(),
        ["Depends: @DEPENDS@"]
    );
    let depends: Vec<&str> = sh_code(BUILD)
        .into_iter()
        .filter(|l| l.starts_with("depends="))
        .collect();
    assert_eq!(depends.len(), 1, "{depends:?}");
    let names: Vec<&str> = depends[0]
        .trim_end_matches('"')
        .split(", ")
        .map(|d| d.split_whitespace().next().unwrap_or(""))
        .collect();
    for want in ["gpgv", "$keyring"] {
        assert_eq!(
            names.iter().filter(|n| **n == want).count(),
            1,
            "{want} in {depends:?}"
        );
    }
}

/// The CLI signs approvals with /usr/bin/ssh-keygen, the hold helper
/// runs /usr/bin/apt-mark, and the setup runs /usr/sbin/usermod and
/// /usr/bin/gpasswd for the pezate-admin group; openssh-client, apt and
/// passwd are not Essential, so the fixed Depends names each of them
/// once (Debian Policy 3.5).
#[test]
fn test_package_depends_on_non_essential_programs() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let depends: Vec<&str> = sh_code(BUILD)
        .into_iter()
        .filter(|l| l.starts_with("depends="))
        .collect();
    assert_eq!(depends.len(), 1, "{depends:?}");
    let names: Vec<&str> = depends[0]
        .trim_end_matches('"')
        .split(", ")
        .map(|d| d.split_whitespace().next().unwrap_or(""))
        .collect();
    for want in ["openssh-client", "apt", "passwd"] {
        assert_eq!(
            names.iter().filter(|n| **n == want).count(),
            1,
            "{want} in {depends:?}"
        );
    }
}

/// The release package gets the same Depends, directories, units,
/// tmpfiles and maintainer scripts as the test package: the release
/// script writes no control file or file list of its own, and in the
/// shared test script the flavor only picks the version, the wording,
/// the output directory and the THIRD_PARTY_NOTICES file.
#[test]
fn release_deb_has_the_test_depends_and_file_list() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let release = sh_code(RELEASE_BUILD);
    for word in [
        "depends=",
        "Depends",
        "control",
        "DEBIAN",
        "tmpfiles",
        "systemd",
        "postinst",
        "prerm",
        "postrm",
        "/etc/pezate",
    ] {
        assert!(
            !release.iter().any(|l| l.contains(word)),
            "build-release-deb.sh: {word}"
        );
    }
    assert!(!release.iter().any(|l| l.starts_with("d ")));
    let code = sh_code(BUILD);
    // The flavor is read in two places only.
    let flavor: Vec<&&str> = code
        .iter()
        .filter(|l| l.contains("PEZATE_DEB_FLAVOR"))
        .collect();
    assert_eq!(
        flavor,
        [
            &r#"case "${PEZATE_DEB_FLAVOR:-test}" in"#,
            &r#"*) echo "unknown PEZATE_DEB_FLAVOR" >&2; exit 2 ;;"#,
            &r#"if [ "${PEZATE_DEB_FLAVOR:-test}" = release ]; then"#,
        ]
    );
    let at = |l: &str| {
        code.iter()
            .position(|x| *x == l)
            .unwrap_or_else(|| panic!("{l}"))
    };
    // The end of the flavor case, and the THIRD_PARTY_NOTICES branch.
    let case_end = at(r#"*) echo "unknown PEZATE_DEB_FLAVOR" >&2; exit 2 ;;"#) + 1;
    assert_eq!(code[case_end], "esac");
    let tp_if = at(r#"if [ "${PEZATE_DEB_FLAVOR:-test}" = release ]; then"#);
    let tp_end = tp_if
        + code[tp_if..]
            .iter()
            .position(|l| *l == "fi")
            .expect("its fi");
    // Every line that makes Depends, a directory, a unit, tmpfiles or a
    // maintainer script comes after the case and outside that branch.
    let shared: Vec<usize> = code
        .iter()
        .enumerate()
        .filter(|(_, l)| {
            l.starts_with("depends=")
                || l.starts_with("d 0")
                || l.contains("@DEPENDS@")
                || l.contains("packaging/tmpfiles.d/")
                || l.starts_with("for u in packaging/systemd/")
                || l.starts_with("for s in postinst prerm")
                || l.starts_with("fill_version ")
        })
        .map(|(i, _)| i)
        .collect();
    assert!(shared.len() >= 10, "{shared:?}");
    for i in shared {
        assert!(i > case_end, "{}", code[i]);
        assert!(!(tp_if..=tp_end).contains(&i), "{}", code[i]);
    }
}

/// No unit hands a program its settings through the environment: the
/// keyring path and the gpgv home are constants of the code, never set by
/// a unit. The only Environment= lines are the fixed network flag of the
/// two health-check templates; no unit reads an EnvironmentFile= or
/// passes the manager's environment on.
#[test]
fn no_unit_sets_environment_but_the_healthcheck_flag() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
    let mut seen = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let text = std::fs::read_to_string(&path).unwrap();
        seen += 1;
        let want: &[&str] = match name.as_str() {
            "pezate-healthcheck@.service" => &["PEZATE_HEALTHCHECK_NET=0"],
            "pezate-healthcheck-net@.service" => &["PEZATE_HEALTHCHECK_NET=1"],
            _ => &[],
        };
        assert_eq!(key(&text, "Environment"), want, "{name}");
        for k in ["EnvironmentFile", "PassEnvironment"] {
            assert!(key(&text, k).is_empty(), "{name}: {k}=");
        }
        for word in ["GNUPGHOME", "keyring"] {
            assert!(!text.contains(word), "{name}: {word}");
        }
    }
    assert!(seen >= 17, "only {seen} units found in {}", dir.display());
    assert!(key(EXEC_UNIT, "Environment").is_empty());
}

/// Purge deletes the signed auto-approval policy and then its directory,
/// so a reinstall starts with manual approval; remove keeps both.
#[test]
fn purge_removes_the_auto_approval_policy() {
    let purge = sh_if_block(POSTRM, "purge");
    let purge_code: Vec<&str> = purge.iter().map(|l| l.trim()).collect();
    assert!(purge_code.contains(&AUTO_POLICY_RM), "{purge:?}");
    // Deleted only there, and no other file in the directory.
    assert_eq!(POSTRM.matches(AUTO_POLICY_RM).count(), 1);
    assert_eq!(
        sh_code(POSTRM)
            .iter()
            .filter(|l| l.contains(AUTO_DIR))
            .count(),
        2,
        "the rm and the rmdir"
    );
    for l in sh_code(POSTRM) {
        if l.contains(AUTO_DIR) {
            assert!(!l.contains("rm -r") && !l.contains('*'), "{l}");
        }
    }
    // The directory goes after its files and before /etc/pezate itself.
    let rmdir = purge_code
        .iter()
        .find(|l| l.starts_with("rmdir "))
        .expect("rmdir in the purge block");
    let w = words(rmdir);
    let auto = w.iter().position(|x| *x == AUTO_DIR).expect("rmdir of it");
    let top = w
        .iter()
        .position(|x| *x == "/etc/pezate")
        .expect("/etc/pezate");
    assert!(auto < top, "{rmdir}");
    let rm_at = purge_code
        .iter()
        .position(|l| *l == AUTO_POLICY_RM)
        .unwrap();
    let rmdir_at = purge_code.iter().position(|l| l == rmdir).unwrap();
    assert!(rm_at < rmdir_at);
    // Neither the prerm nor the postinst touches the policy.
    for script in [PRERM, POSTINST] {
        assert!(!script.contains(AUTO_DIR));
        assert!(!script.contains("policy.json"));
    }
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains(
        "Purge deletes the signed auto-approval policy, /etc/pezate/auto-approval/policy.json and policy.json.sig, and then the directory; remove keeps them."
    ));
}

/// The package owns /etc/pezate/auto-approval (root:root 0755, shipped
/// empty, in the package's file list, never through tmpfiles.d) and ships
/// no policy: by default there is none, and nothing there is a conffile.
#[test]
fn auto_approval_directory_is_shipped_0755() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let code = sh_code(BUILD);
    assert_eq!(
        code.iter()
            .filter(|l| l.contains(AUTO_DIR))
            .collect::<Vec<_>>(),
        [&"d 0755 /etc/pezate/auto-approval"]
    );
    assert!(code.contains(&"d() { install -d -m \"$1\" \"$root$2\"; }"));
    // The parent comes first.
    let at = |l: &str| code.iter().position(|x| *x == l).unwrap();
    assert!(at("d 0755 /etc/pezate") < at("d 0755 /etc/pezate/auto-approval"));
    assert!(!code.iter().any(|l| l.contains("policy.json")));
    assert!(!dirs().iter().any(|d| d.path.starts_with(AUTO_DIR)));
    let packaging = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging");
    let mut stack = vec![packaging];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let n = p.file_name().unwrap().to_string_lossy().to_string();
                assert!(!n.starts_with("policy.json"), "{}", p.display());
            }
        }
    }
    // The README lists it among the package's directories under /etc.
    assert!(README.contains("  /etc/pezate/auto-approval/ 0755 root:root\n"));
}

/// Seconds of a systemd time span as units write it (systemd.time(7)):
/// one or more "<number><unit>" terms, a bare number being seconds. Only
/// the units h, min, s and ms are known here; any other form panics.
fn timespan_secs(v: &str) -> u64 {
    let mut total = 0;
    let terms: Vec<&str> = v.split_whitespace().collect();
    assert!(!terms.is_empty(), "empty time span");
    for t in terms {
        let digits = t.bytes().take_while(u8::is_ascii_digit).count();
        assert!(digits > 0, "time span {v:?}");
        let n: u64 = t[..digits].parse().unwrap();
        total += match &t[digits..] {
            "" | "s" => n,
            "ms" => n / 1000,
            "min" => n * 60,
            "h" => n * 3600,
            other => panic!("unit {other:?} in time span {v:?}"),
        };
    }
    total
}

#[test]
fn timespan_secs_reads_unit_values() {
    assert_eq!(timespan_secs("30min"), 1800);
    assert!(timespan_secs("30min") > 25 * 60);
    assert!(timespan_secs("25min") <= 25 * 60);
    assert!(timespan_secs("20min") <= 25 * 60);
    assert_eq!(timespan_secs("1h 5min"), 3900);
    assert_eq!(timespan_secs("90"), 90);
    assert_eq!(timespan_secs("10s"), 10);
}

/// The keys both diff-backup templates share: root without User=, one
/// shot, static, no network, the plan id the only thing taken from the
/// unit, and the fixed first argument.
fn diffbackup_common(u: &str, verb: &str) {
    // Root by systemd's default, not by User=: with User=root, systemd 255
    // left CAP_SETUID out of the helper's working sets on a test host.
    for k in ["User", "Group", "DynamicUser"] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
    assert!(u.contains(
        "# No User= on purpose: a system service runs as root when User= is not\n\
         # set (systemd.exec(5)). On a test host with systemd 255, User=root left\n\
         # CAP_SETUID out of the helper's permitted and effective sets, so the\n\
         # child that runs gpgv could not drop to pezate-gpgv and every save was\n\
         # refused."
    ));
    assert!(has(u, "Type=oneshot"));
    assert_eq!(
        key(u, "ExecStart"),
        [format!("/usr/libexec/pezate/pezate-diffbackup {verb} %i")]
    );
    assert!(
        !has(u, "[Install]") && !u.contains("\n[Install]"),
        "static template"
    );
    assert_eq!(key(u, "StartLimitIntervalSec"), ["0"]);
    assert_eq!(key(u, "PrivateNetwork"), ["yes"]);
    assert_eq!(key(u, "IPAddressDeny"), ["any"]);
    assert_eq!(key(u, "RestrictAddressFamilies"), ["AF_UNIX"]);
    assert_eq!(key(u, "ProtectHome"), ["yes"]);
    for k in [
        "ExecStartPre",
        "ExecStartPost",
        "ExecStop",
        "Environment",
        "EnvironmentFile",
        "PassEnvironment",
        "RuntimeDirectory",
        "RuntimeDirectoryMode",
        "StateDirectory",
        "LogsDirectory",
        "CacheDirectory",
        "ConfigurationDirectory",
        "SupplementaryGroups",
        "IPAddressAllow",
        "Restart",
        "WatchdogSec",
    ] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
    // The verb and %i only: no option of the helper, no %I.
    assert!(unit_lines(u).iter().all(|l| !l.contains("--")), "no option");
    assert!(unit_lines(u).iter().all(|l| !l.contains("%I")));
}

/// The save template: a read-only system but for four paths, each of
/// which may be missing, exactly five capabilities (the two the hold
/// helper has, CAP_SETUID and CAP_SETGID to start gpgv as pezate-gpgv,
/// and CAP_FOWNER), no new privileges, and /proc, /boot and dracut's
/// paths left readable.
#[test]
fn diffbackup_save_unit() {
    let u = DIFF_SAVE_UNIT;
    diffbackup_common(u, "save");
    assert_eq!(
        key(u, "ExecStart"),
        ["/usr/libexec/pezate/pezate-diffbackup save %i"]
    );
    assert!(!u.contains("by-hand"));
    assert_eq!(key(u, "UMask"), ["0077"]);
    assert_eq!(key(u, "TimeoutStartSec"), ["10min"]);
    assert_eq!(key(u, "ProtectSystem"), ["strict"]);
    assert_eq!(
        key(u, "ReadWritePaths"),
        ["-/var/lib/pezate-diffbackup -/var/lib/pezate-exec/diff -/run/pezate-diffbackup -/var/lib/dpkg/lock-frontend"]
    );
    for p in key(u, "ReadWritePaths")[0].split_whitespace() {
        assert!(p.starts_with('-'), "{p}");
    }
    assert!(!key(u, "ReadWritePaths")[0].contains("diff-input"));
    assert_eq!(
        key(u, "CapabilityBoundingSet"),
        ["CAP_DAC_READ_SEARCH CAP_CHOWN CAP_SETUID CAP_SETGID CAP_FOWNER"]
    );
    assert_eq!(key(u, "AmbientCapabilities"), [""]);
    // The helper reads its gpgv child's /proc/<pid>/status, and reads
    // /boot and dracut's paths (boot_list.rs): none is hidden.
    for k in [
        "ProtectProc",
        "ProcSubset",
        "InaccessiblePaths",
        "TemporaryFileSystem",
        "BindPaths",
        "BindReadOnlyPaths",
    ] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
    // dracut's paths come from the executor's gate (bootfiles.rs), which
    // the helper reuses; /usr/lib/dracut is never read.
    assert!(DIFF_BOOT_LIST.contains("dracut_host"));
    for p in [
        "etc/dracut.conf",
        "etc/dracut.conf.d",
        "usr/local/sbin/dracut",
    ] {
        assert!(ROLLBACK_BOOTFILES.contains(&format!("\"{p}\"")), "{p}");
    }
    for (k, v) in [
        ("NoNewPrivileges", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateDevices", "yes"),
        ("ProtectHome", "yes"),
        ("SystemCallArchitectures", "native"),
    ] {
        assert_eq!(key(u, k), [v], "{k}");
    }
    for k in ["Group", "DynamicUser"] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
}

/// The restore template: dpkg and the packages' maintainer scripts run
/// under it, so no read-only system and no setuid guard, but no network
/// and the capability bounding set without the listed ones.
#[test]
fn diffbackup_restore_unit() {
    let u = DIFF_RESTORE_UNIT;
    diffbackup_common(u, "restore");
    assert_eq!(
        key(u, "ExecStart"),
        ["/usr/libexec/pezate/pezate-diffbackup restore %i"]
    );
    assert!(!u.contains("by-hand"));
    assert!(key(u, "ExecStart").iter().all(|x| !x.contains("--by-hand")));
    assert_eq!(key(u, "TimeoutStartSec"), ["30min"]);
    // The helper kills dpkg after 25 minutes: the unit must wait longer,
    // so that the helper, not systemd, ends a dpkg run that hangs.
    let timeout = key(u, "TimeoutStartSec");
    assert!(
        timespan_secs(&timeout[0]) > 25 * 60,
        "TimeoutStartSec={} is not longer than 25min",
        timeout[0]
    );
    // The maintainer scripts inherit the umask; the helper sets its own
    // files' modes.
    assert_eq!(key(u, "UMask"), ["0022"]);
    assert_eq!(key(u, "KillMode"), ["control-group"]);
    for k in [
        "ProtectSystem",
        "ReadWritePaths",
        "RestrictSUIDSGID",
        "NoNewPrivileges",
        "AmbientCapabilities",
    ] {
        assert!(key(u, k).is_empty(), "{k}= must not be set");
    }
    assert_eq!(
        key(u, "CapabilityBoundingSet"),
        ["~CAP_SYS_MODULE CAP_SYS_BOOT CAP_SYS_RAWIO CAP_SYS_PTRACE CAP_SYS_TIME CAP_MAC_ADMIN CAP_BPF"]
    );
}

/// The diff-backup helper's four directories, as pezate-diffbackup
/// checks them (its path constants, read from its source like the hold
/// helper's): its store root:root 0700, the executor's input its own
/// 0700, the results root:pezate-exec 0750, and its runtime directory
/// root:pezate-gpgv 0710 (gpgv_home.rs RUN_DIR, BASE_MODE, GPGV_USER),
/// in which it makes <plan id>/gpgv itself. None has a setuid, setgid or
/// sticky bit, since the helper checks st_mode & 0o7777. Each tmpfiles.d
/// line exactly once, nothing else of the helper's there, and the save unit may write
/// the store, the results and the runtime directory but not the input.
/// No unit makes a directory of its own (no RuntimeDirectory=,
/// diffbackup_common).
#[test]
fn diffbackup_directories_match_the_helper() {
    let store = rs_const(DIFF_LIB, "STORE_DIR");
    let input = rs_const(DIFF_LIB, "INPUT_DIR");
    let result = rs_const(DIFF_LIB, "RESULT_DIR");
    assert_eq!(store, "/var/lib/pezate-diffbackup");
    assert_eq!(input, "/var/lib/pezate-exec/diff-input");
    assert_eq!(result, "/var/lib/pezate-exec/diff");
    let run = rs_const(DIFF_GPGV_HOME, "RUN_DIR");
    assert_eq!(run, "/run/pezate-diffbackup");
    let gpgv_user = rs_const(DIFF_GPGV_HOME, "GPGV_USER");
    assert_eq!(gpgv_user, "pezate-gpgv");
    let base_mode = octal(&rs_const(DIFF_GPGV_HOME, "BASE_MODE"));
    assert_eq!(base_mode, 0o710);
    assert_eq!(rs_const(DIFF_GPGV_HOME, "GPGV_DIR"), "gpgv");
    assert_eq!(rs_const(DIFF_LIB, "EXEC_USER"), EXEC_USER);
    // The helper wants the store's mode exactly.
    assert_eq!(octal(&rs_const(DIFF_STORE, "DIR_MODE")), 0o700);
    for (path, mode, user, group) in [
        (store.as_str(), 0o700, "root", "root"),
        (input.as_str(), 0o700, EXEC_USER, EXEC_USER),
        (result.as_str(), 0o750, "root", EXEC_USER),
        (run.as_str(), base_mode, "root", gpgv_user.as_str()),
    ] {
        let d = dir(path);
        assert_eq!(
            (d.mode, d.user.as_str(), d.group.as_str()),
            (mode, user, group),
            "{path}"
        );
        // tmpfiles.d(5) sets the whole mode field, and the helper compares
        // st_mode & 0o7777: no setuid, setgid or sticky bit on any of them.
        assert_eq!(d.mode & 0o7000, 0, "no special mode bits: {path}");
    }
    let diff: Vec<String> = dirs()
        .into_iter()
        .map(|d| d.path)
        .filter(|p| p.contains("diff"))
        .collect();
    assert_eq!(
        diff,
        [store.clone(), input.clone(), result.clone(), run.clone()]
    );
    // The unit's writable paths are the helper's store and results and
    // dpkg's front-end lock it opens for writing, each with "-".
    let rw = key(DIFF_SAVE_UNIT, "ReadWritePaths");
    let lock = "/var/lib/dpkg/lock-frontend";
    assert!(DIFF_LIB.contains(&format!("lock_frontend: PathBuf::from(\"{lock}\"),")));
    assert_eq!(rw, [format!("-{store} -{result} -{run} -{lock}")]);
    assert!(!rw[0].contains(&input));
}

/// The fixed polkit rules let pezate-exec start the two diff-backup
/// templates with a plan id, verb start only, each in a function of its
/// own that matches the rollback one but for its names.
#[test]
fn polkit_diffbackup_units_are_start_only() {
    let c = code(POLKIT_FIXED, "//").join("\n");
    let body = |name: &str| -> String {
        let start = c
            .find(&format!("function {name}(unit) {{"))
            .unwrap_or_else(|| panic!("function {name}"));
        let rest = &c[start..];
        let last = rest.find("return PLAN_ID.test(").expect("last line");
        let end = last + rest[last..].find('\n').expect("end of line");
        rest[..end].to_string()
    };
    let p = plan_id_pattern();
    for (func, consts, template, other) in [
        (
            "isDiffSaveUnit",
            "DIFF_SAVE_",
            "pezate-diffbackup-save@",
            "pezate-diffbackup-restore@",
        ),
        (
            "isDiffRestoreUnit",
            "DIFF_RESTORE_",
            "pezate-diffbackup-restore@",
            "pezate-diffbackup-save@",
        ),
    ] {
        assert_eq!(
            body(func)
                .replace(func, "isRollbackUnit")
                .replace(consts, "ROLLBACK_"),
            body("isRollbackUnit"),
            "{func}"
        );
        // Defined once and used once, behind verb start, after the user
        // check.
        assert_eq!(c.matches(&format!("{func}(")).count(), 2, "{func}");
        assert!(c.contains(&format!(
            "if (action.lookup(\"verb\") === \"start\" &&\n{func}(action.lookup(\"unit\"))) {{\nreturn polkit.Result.YES;"
        )));
        let user = c.find("subject.user !== EXEC_USER").unwrap();
        assert!(user < c.find(&format!("{func}(action.lookup")).unwrap());
        let prefix = js_string(POLKIT_FIXED, &format!("{consts}PREFIX"));
        let suffix = js_string(POLKIT_FIXED, &format!("{consts}SUFFIX"));
        assert_eq!((prefix.as_str(), suffix.as_str()), (template, ".service"));
        let matches = |unit: &str| -> bool {
            unit.strip_prefix(prefix.as_str())
                .and_then(|r| r.strip_suffix(suffix.as_str()))
                .is_some_and(|id| p.matches(id))
        };
        let good = format!("{template}pp-20261129-0001.service");
        assert!(matches(&good));
        assert!(fixed_grants_start("start", &good));
        for verb in ["stop", "restart", "reload", "kill", "reset-failed", ""] {
            assert!(!fixed_grants_start(verb, &good), "{verb} {good}");
        }
        for no in [
            format!("{template}.service"),
            format!("{template}pp-a.socket"),
            format!("{template}PP-a.service"),
            format!("{template}pp-a\\x2d.service"),
            format!("{other}pp-a.service"),
            "pezate-diffbackup@pp-a.service".to_string(),
            "pezate-diffbackup-save.service".to_string(),
        ] {
            assert!(!matches(&no), "{no}");
            if !no.starts_with(other) {
                assert!(!fixed_grants_start("start", &no), "{no}");
            }
        }
        // The template is shipped.
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/systemd")
            .join(format!("{prefix}{suffix}"));
        assert!(path.is_file(), "{}", path.display());
    }
    // Still no PackageKit install right for the helper.
    assert!(!c.contains("package-install"));
}

/// Neither diff-backup template may be stopped through allow.units.
#[test]
fn diffbackup_units_are_protected_from_stop() {
    for u in [
        "pezate-diffbackup-save@.service",
        "pezate-diffbackup-save@pp-1.service",
        "pezate-diffbackup-restore@.service",
        "pezate-diffbackup-restore@pp-1.service",
    ] {
        assert!(pezate_unit_policy::is_protected_stop_unit(u), "{u}");
    }
}

/// The package scripts never start or restart a diff-backup unit: a
/// one-shot template started at configure would copy or roll back on
/// its own. The postinst never names them. The one stop is the prerm's
/// stop of the save instances, by its fixed pattern.
#[test]
fn package_scripts_never_start_the_diffbackup_units() {
    assert!(!POSTINST.contains("diffbackup"));
    assert!(!POSTRM.contains("pezate-diffbackup-"));
    let mut stops = Vec::new();
    for script in [POSTINST, PRERM, POSTRM] {
        for l in sh_code(script) {
            if l.contains("diffbackup") && l.contains("systemctl") && !l.starts_with("echo ") {
                if l.contains("systemctl stop") {
                    stops.push(l);
                } else {
                    assert!(l.contains("systemctl is-active --quiet"), "{l}");
                }
            }
        }
    }
    assert_eq!(stops, [SAVE_STOP_LINE]);
}

/// The prerm's check for a running diff-backup unit. A Type=oneshot unit
/// is "activating" while it runs, so `is-active` (only "active") would
/// miss it: every ACTIVE state with a job in progress is listed.
const DIFF_RUNNING_FN: &str = "diffbackup_running() {\n    [ -n \"$(systemctl list-units --plain --legend=no --state=activating,active,deactivating,reloading \"$1\")\" ]\n}\n";
/// The same check for the restore refusal, with three answers: 0 running,
/// 1 not running, 2 list-units failed (a remove is refused: fails closed).
const DIFF_RESTORE_RUNNING_FN: &str = "diffbackup_restore_running() {\n    out=$(systemctl list-units --plain --legend=no --state=activating,active,deactivating,reloading \"$1\") || return 2\n    [ -n \"$out\" ] || return 1\n}\n";
/// What the fake systemctl prints to stderr when list-units fails.
const LIST_FAILED: &str = "Failed to list units: fake failure\n";
/// The arguments the check passes, as the fake systemctl logs them.
const LIST_RESTORE: &str = "list-units --plain --legend=no --state=activating,active,deactivating,reloading pezate-diffbackup-restore@*\n";
const LIST_SAVE: &str = "list-units --plain --legend=no --state=activating,active,deactivating,reloading pezate-diffbackup-save@*.service\n";

/// A systemctl shell function for the prerm blocks: it records its
/// arguments in $LOG. list-units of the restore or the save pattern
/// prints one unit line when $RESTORE or $SAVE holds an ACTIVE state
/// given in --state= (empty: no unit in memory); the stops return
/// $EXEC_STOP and $SAVE_STOP. $LIST_FAIL "restore", "save" or "both"
/// makes list-units of that pattern print nothing on stdout, one line on
/// stderr and exit 1, as a systemctl that cannot reach the manager.
const FAKE_SYSTEMCTL: &str = "systemctl() {\n\
     printf '%s\\n' \"$*\" >> \"$LOG\"\n\
     case \"$*\" in\n\
     'list-units --plain --legend=no --state=activating,active,deactivating,reloading pezate-diffbackup-restore@*') st=$RESTORE u=pezate-diffbackup-restore@p1.service k=restore ;;\n\
     'list-units --plain --legend=no --state=activating,active,deactivating,reloading pezate-diffbackup-save@*.service') st=$SAVE u=pezate-diffbackup-save@p1.service k=save ;;\n\
     'stop pezated-exec.service') return \"$EXEC_STOP\" ;;\n\
     'stop pezate-diffbackup-save@*.service') return \"$SAVE_STOP\" ;;\n\
     *) return 99 ;;\n\
     esac\n\
     case ${LIST_FAIL:-} in \"$k\"|both) echo 'Failed to list units: fake failure' >&2; return 1 ;; esac\n\
     case $st in activating|active|deactivating|reloading) printf '%s loaded %s start x\\n' \"$u\" \"$st\" ;; esac\n\
     return 0\n\
     }\n";

/// The prerm checks both diff-backup patterns with functions that list
/// the units in every state with a job in progress: the save pattern
/// with one that takes a failed list-units as "not running", the restore
/// pattern with one that takes it as running.
#[test]
fn prerm_checks_diffbackup_units_in_every_running_state() {
    assert_eq!(sh_function(PRERM, "diffbackup_running"), DIFF_RUNNING_FN);
    assert_eq!(
        sh_function(PRERM, "diffbackup_restore_running"),
        DIFF_RESTORE_RUNNING_FN
    );
    assert!(!PRERM.contains("is-active --quiet 'pezate-diffbackup"));
    assert_eq!(PRERM.matches("diffbackup_running '").count(), 1);
    assert_eq!(PRERM.matches("diffbackup_restore_running '").count(), 1);
    assert!(PRERM.find(DIFF_RUNNING_FN).unwrap() < PRERM.find(&diffbackup_prerm_block()).unwrap());
    assert!(
        PRERM.find(DIFF_RESTORE_RUNNING_FN).unwrap()
            < PRERM.find(&diffbackup_prerm_block()).unwrap()
    );
}

/// The prerm block that refuses a remove while a restore runs.
fn diffbackup_prerm_block() -> String {
    let head = "if [ \"$1\" = remove ] && [ -d /run/systemd/system ]; then\n    restore_rc=0\n";
    let start = PRERM.find(head).expect("the refusal block");
    let len = PRERM[start..].find("\nfi\n").expect("its fi") + 4;
    PRERM[start..start + len].to_string()
}

const DIFF_REFUSAL: &str = "pezate: not removing: pezate is rolling back a plan by installing the earlier package versions again (pezate-diffbackup-restore); wait until it ends (see: pezate status) and try again";
/// The refusal when list-units for the restore pattern fails.
const DIFF_UNKNOWN_REFUSAL: &str = "pezate: not removing: pezate cannot tell whether it is rolling back a plan (systemctl list-units failed), and removing it during a rollback could leave the rollback unfinished; check with: systemctl list-units 'pezate-diffbackup-restore@*' and try again";

/// The restore refusal block, exactly: status 0 refuses with
/// DIFF_REFUSAL, 1 goes on, any other status with DIFF_UNKNOWN_REFUSAL.
fn expected_restore_block() -> String {
    format!(
        "if [ \"$1\" = remove ] && [ -d /run/systemd/system ]; then\n    restore_rc=0\n    diffbackup_restore_running 'pezate-diffbackup-restore@*' || restore_rc=$?\n    case $restore_rc in\n        0)\n            echo \"{DIFF_REFUSAL}\" >&2\n            exit 1\n            ;;\n        1) ;;\n        *)\n            echo \"{DIFF_UNKNOWN_REFUSAL}\" >&2\n            exit 1\n            ;;\n    esac\nfi\n"
    )
}

/// While a restore runs, the prerm refuses a remove (dpkg runs the prerm
/// with "remove" before a purge too) with one fixed sentence, and never
/// an upgrade or a failed upgrade. A list-units that fails refuses a
/// remove too (fails closed). The block is run with sh and a systemctl
/// function that records its arguments.
#[test]
fn prerm_refuses_a_remove_only_while_a_restore_runs() {
    let block = diffbackup_prerm_block();
    assert!(block.contains(
        "    diffbackup_restore_running 'pezate-diffbackup-restore@*' || restore_rc=$?\n"
    ));
    assert!(block.contains(&format!(
        "        0)\n            echo \"{DIFF_REFUSAL}\" >&2\n            exit 1\n"
    )));
    assert!(block.contains(&format!(
        "        *)\n            echo \"{DIFF_UNKNOWN_REFUSAL}\" >&2\n            exit 1\n"
    )));
    assert_eq!(block, expected_restore_block());
    assert_eq!(PRERM.matches(DIFF_REFUSAL).count(), 1);
    assert_eq!(PRERM.matches(DIFF_UNKNOWN_REFUSAL).count(), 1);
    assert!(!block.contains("PEZATE_FORCE_REMOVE"));
    assert_eq!(PRERM.matches("pezate-diffbackup-restore@").count(), 3);
    // A block of its own at the top level, not inside another branch.
    let at = PRERM.find(&block).unwrap();
    assert!(PRERM[..at].ends_with("\n\n# Never remove the package while the diff-backup helper is installing the\n# earlier package versions again (pezate-diffbackup-restore@<plan id>):\n# its dpkg run and its record would be left in the middle. Only on\n# \"remove\": dpkg runs the prerm with \"remove\" before a purge as well\n# (Debian Policy 6.5 and 6.6), and never refuses an \"upgrade\" or a\n# \"failed-upgrade\" here, so an upgrade can always go on. The check is\n# diffbackup_restore_running (above): the unit is Type=oneshot, so it is\n# \"activating\" while it runs. A list-units that fails refuses too, with a\n# fixed sentence of its own; the forced removal above does not apply. The\n# status is taken with \"|| restore_rc=$?\" so that set -e does not end\n# the script on a non-zero status.\n"));
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains(DIFF_REFUSAL), "README quotes the sentence");
    assert!(readme.contains("It never refuses an upgrade."));

    let tmp = std::env::temp_dir().join(format!("pezate-prerm-diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir(&tmp).unwrap();
    let log = tmp.join("systemctl.log");
    // The run does not depend on this machine's init: the directory test
    // is taken as true.
    let body = block.replace("[ -d /run/systemd/system ]", "true");
    let script = format!("{FAKE_SYSTEMCTL}{DIFF_RESTORE_RUNNING_FN}{body}exit 0\n");
    let run_with = |arg: &str, restore: &str, fail: &str| -> (Option<i32>, String, String) {
        let _ = std::fs::remove_file(&log);
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .arg("sh")
            .arg(arg)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("LOG", &log)
            .env("RESTORE", restore)
            .env("SAVE", "")
            .env("LIST_FAIL", fail)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).to_string(),
            std::fs::read_to_string(&log).unwrap_or_default(),
        )
    };
    let run = |arg: &str, restore: &str| run_with(arg, restore, "");
    // A running oneshot restore is "activating"; every state with a job
    // in progress refuses, and no other state does.
    let refused: Vec<_> = ["activating", "active", "deactivating", "reloading"]
        .iter()
        .map(|st| (*st, run("remove", st)))
        .collect();
    let gone: Vec<_> = ["inactive", "failed", ""]
        .iter()
        .map(|st| (*st, run("remove", st)))
        .collect();
    let others: Vec<_> = ["upgrade", "failed-upgrade", "deconfigure"]
        .iter()
        .map(|a| (*a, run(a, "activating")))
        .collect();
    // list-units fails: a remove is refused with the same sentence, an
    // upgrade is not checked at all.
    let unknown: Vec<_> = ["inactive", ""]
        .iter()
        .map(|st| (*st, run_with("remove", st, "restore")))
        .collect();
    let unknown_others: Vec<_> = ["upgrade", "failed-upgrade", "deconfigure"]
        .iter()
        .map(|a| (*a, run_with(a, "", "both")))
        .collect();
    let _ = std::fs::remove_dir_all(&tmp);
    for (st, r) in refused {
        assert_eq!(
            r,
            (
                Some(1),
                format!("{DIFF_REFUSAL}\n"),
                LIST_RESTORE.to_string()
            ),
            "{st}"
        );
    }
    for (st, r) in gone {
        assert_eq!(
            r,
            (Some(0), String::new(), LIST_RESTORE.to_string()),
            "{st}"
        );
    }
    for (a, r) in others {
        assert_eq!(r, (Some(0), String::new(), String::new()), "{a}");
    }
    for (st, r) in unknown {
        assert_eq!(
            r,
            (
                Some(1),
                format!("{LIST_FAILED}{DIFF_UNKNOWN_REFUSAL}\n"),
                LIST_RESTORE.to_string()
            ),
            "{st}"
        );
    }
    for (a, r) in unknown_others {
        assert_eq!(r, (Some(0), String::new(), String::new()), "{a}");
    }
}

/// The prerm's one stop of a diff-backup unit: every save instance, by
/// the fixed pattern only.
const SAVE_STOP_LINE: &str = "if ! systemctl stop 'pezate-diffbackup-save@*.service'; then";
/// The executor's stop, before it.
const EXEC_STOP_LINE: &str = "if ! systemctl stop pezated-exec.service; then";
const SAVE_EXEC_STOP_FAILED: &str = "pezate: not going on with the $1: could not stop the executor (pezated-exec.service) while pezate is copying the current package versions (pezate-diffbackup-save); see: systemctl status pezated-exec.service and try again";
const SAVE_STOP_FAILED: &str = "pezate: not going on with the $1: could not stop the copy of the current package versions (pezate-diffbackup-save); see: systemctl status 'pezate-diffbackup-save@*.service' and try again";
const SAVE_STOPPED: &str = "pezate: stopped the executor and the copy of the current package versions (pezate-diffbackup-save); the plan was not applied. Start the executor again with: sudo systemctl start pezated-exec.service";

/// The prerm block that stops the save instances.
fn save_stop_prerm_block() -> String {
    let head = "case \"$1\" in\n    remove|upgrade|deconfigure)\n";
    let start = PRERM.find(head).expect("the save stop block");
    let len = PRERM[start..].find("\nesac\n").expect("its esac") + 6;
    PRERM[start..start + len].to_string()
}

/// On remove, upgrade and deconfigure, while a save instance is active,
/// the prerm stops the executor first and then the save instances, by
/// the fixed pattern and only under systemd; a stop that fails ends the
/// prerm with exit 1 and a fixed sentence. The restore refusal before
/// it is unchanged.
#[test]
fn prerm_stops_the_executor_then_the_save_units() {
    let block = save_stop_prerm_block();
    let code = sh_code(&block);
    let pos = |l: &str| {
        code.iter()
            .position(|c| *c == l)
            .unwrap_or_else(|| panic!("{l}"))
    };
    let gate = pos("if [ -d /run/systemd/system ] &&");
    assert_eq!(
        code[gate + 1],
        "diffbackup_running 'pezate-diffbackup-save@*.service'; then"
    );
    let exec_stop = pos(EXEC_STOP_LINE);
    let save_stop = pos(SAVE_STOP_LINE);
    assert!(gate < exec_stop && exec_stop < save_stop);
    // Each failed stop refuses with its sentence, then exit 1.
    for (at, sentence) in [
        (exec_stop, SAVE_EXEC_STOP_FAILED),
        (save_stop, SAVE_STOP_FAILED),
    ] {
        assert_eq!(code[at + 1], format!("echo \"{sentence}\" >&2"));
        assert_eq!(code[at + 2], "exit 1");
        assert_eq!(code[at + 3], "fi");
        assert_eq!(PRERM.matches(sentence).count(), 1);
    }
    assert_eq!(PRERM.matches(SAVE_STOPPED).count(), 1);
    assert!(!block.contains("|| true"));
    assert!(!block.contains("PEZATE_FORCE_REMOVE"));
    assert!(!block.contains("restore"));
    // Only the save pattern is stopped, never another diff-backup unit.
    assert_eq!(
        sh_code(PRERM)
            .iter()
            .filter(|l| l.contains("systemctl stop") && l.contains("diffbackup"))
            .count(),
        1
    );
    assert_eq!(
        PRERM
            .matches("systemctl stop 'pezate-diffbackup-save@*.service'")
            .count(),
        1
    );
    // After the restore refusal, before the executor's disable at remove.
    let at = PRERM.find(&block).unwrap();
    assert!(PRERM.find(&diffbackup_prerm_block()).unwrap() < at);
    assert!(at < PRERM.find("systemctl disable --now").unwrap());
    // The restore refusal, exactly.
    assert_eq!(diffbackup_prerm_block(), expected_restore_block());
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains(
        "first the executor (pezated-exec.service) and then every pezate-diffbackup-save@*.service"
    ));

    // Run the restore refusal and this block with sh and a systemctl
    // function that records its arguments and answers per call.
    let tmp = std::env::temp_dir().join(format!("pezate-prerm-save-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir(&tmp).unwrap();
    let log = tmp.join("systemctl.log");
    let body = format!("{}\n{}", diffbackup_prerm_block(), block)
        .replace("[ -d /run/systemd/system ]", "true");
    let script =
        format!("{FAKE_SYSTEMCTL}{DIFF_RUNNING_FN}{DIFF_RESTORE_RUNNING_FN}{body}exit 0\n");
    let run_with =
        |arg: &str, restore: &str, save: &str, exec_stop: &str, save_stop: &str, fail: &str| {
            let _ = std::fs::remove_file(&log);
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .arg("sh")
                .arg(arg)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C")
                .env("LOG", &log)
                .env("PEZATE_FORCE_REMOVE", "1")
                .env("RESTORE", restore)
                .env("SAVE", save)
                .env("EXEC_STOP", exec_stop)
                .env("SAVE_STOP", save_stop)
                .env("LIST_FAIL", fail)
                .output()
                .unwrap();
            (
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).to_string(),
                std::fs::read_to_string(&log).unwrap_or_default(),
            )
        };
    let run = |arg: &str, restore: &str, save: &str, exec_stop: &str, save_stop: &str| {
        run_with(arg, restore, save, exec_stop, save_stop, "")
    };
    let is_restore = LIST_RESTORE;
    let is_save = LIST_SAVE;
    let stops = "stop pezated-exec.service\nstop pezate-diffbackup-save@*.service\n";
    // A running oneshot copy is "activating"; every state with a job in
    // progress counts. A restore or a copy that is "inactive", "failed"
    // or not in memory counts as not running.
    let running = ["activating", "active", "deactivating", "reloading"];
    let not_running = ["inactive", "failed", ""];
    let removed: Vec<_> = running
        .iter()
        .flat_map(|st| not_running.map(|r| ((r, *st), run("remove", r, st, "0", "0"))))
        .collect();
    let upgraded: Vec<_> = ["upgrade", "deconfigure"]
        .iter()
        .flat_map(|a| running.map(|st| ((*a, st), run(a, "", st, "0", "0"))))
        .collect();
    let idle: Vec<_> = not_running
        .iter()
        .map(|st| (*st, run("remove", st, st, "0", "0")))
        .collect();
    let idle_upgrade: Vec<_> = ["upgrade", "deconfigure"]
        .iter()
        .flat_map(|a| not_running.map(|st| ((*a, st), run(a, "activating", st, "0", "0"))))
        .collect();
    let exec_failed = run("remove", "inactive", "activating", "1", "0");
    let save_failed = run("remove", "inactive", "activating", "0", "1");
    let save_failed_upgrade = run("upgrade", "inactive", "activating", "0", "5");
    let restoring = run("remove", "activating", "activating", "0", "0");
    let others: Vec<_> = ["failed-upgrade", "abort-upgrade", "abort-remove"]
        .iter()
        .map(|a| (*a, run(a, "activating", "activating", "1", "1")))
        .collect();
    // list-units fails. On an upgrade or a deconfigure the save check
    // takes it as "not running": no exit 1 and nothing stopped, even
    // with a copy running and both stops set to fail.
    let unknown_upgrade: Vec<_> = ["upgrade", "deconfigure"]
        .iter()
        .flat_map(|a| {
            ["", "activating"].map(|st| ((*a, st), run_with(a, "", st, "1", "1", "both")))
        })
        .collect();
    // On a remove where only the save listing fails, the restore check
    // passes and the save check takes the failure as "not running", as
    // before: nothing is stopped here (the remove block after it
    // disables and stops the executor).
    let unknown_save = run_with("remove", "inactive", "activating", "1", "1", "save");
    // On a remove where both fail, the restore check refuses first.
    let unknown_both = run_with("remove", "inactive", "activating", "0", "0", "both");
    let _ = std::fs::remove_dir_all(&tmp);

    for (st, r) in removed {
        assert_eq!(
            r,
            (
                Some(0),
                String::new(),
                format!("{is_restore}{is_save}{stops}")
            ),
            "{st:?}"
        );
    }
    for (st, r) in upgraded {
        assert_eq!(
            r,
            (
                Some(0),
                format!("{SAVE_STOPPED}\n"),
                format!("{is_save}{stops}")
            ),
            "{st:?}"
        );
    }
    for (st, r) in idle {
        assert_eq!(
            r,
            (Some(0), String::new(), format!("{is_restore}{is_save}")),
            "{st}"
        );
    }
    for (st, r) in idle_upgrade {
        assert_eq!(r, (Some(0), String::new(), is_save.to_string()), "{st:?}");
    }
    // The executor's stop failed: the saves are not stopped either.
    assert_eq!(
        exec_failed,
        (
            Some(1),
            format!("{}\n", SAVE_EXEC_STOP_FAILED.replace("$1", "remove")),
            format!("{is_restore}{is_save}stop pezated-exec.service\n")
        )
    );
    assert_eq!(
        save_failed,
        (
            Some(1),
            format!("{}\n", SAVE_STOP_FAILED.replace("$1", "remove")),
            format!("{is_restore}{is_save}{stops}")
        )
    );
    assert_eq!(
        save_failed_upgrade,
        (
            Some(1),
            format!("{}\n", SAVE_STOP_FAILED.replace("$1", "upgrade")),
            format!("{is_save}{stops}")
        )
    );
    // A restore still refuses a remove, PEZATE_FORCE_REMOVE=1 or not,
    // and nothing is stopped.
    assert_eq!(
        restoring,
        (Some(1), format!("{DIFF_REFUSAL}\n"), is_restore.to_string())
    );
    for (a, r) in others {
        assert_eq!(r, (Some(0), String::new(), String::new()), "{a}");
    }
    for (a, r) in unknown_upgrade {
        assert_eq!(
            r,
            (Some(0), LIST_FAILED.to_string(), is_save.to_string()),
            "{a:?}"
        );
    }
    assert_eq!(
        unknown_save,
        (
            Some(0),
            LIST_FAILED.to_string(),
            format!("{is_restore}{is_save}")
        )
    );
    assert_eq!(
        unknown_both,
        (
            Some(1),
            format!("{LIST_FAILED}{DIFF_UNKNOWN_REFUSAL}\n"),
            is_restore.to_string()
        )
    );
}

/// Purge deletes the diff-backup helper's copies; remove keeps them.
#[test]
fn purge_removes_the_diffbackup_store() {
    let purge: Vec<&str> = sh_if_block(POSTRM, "purge")
        .iter()
        .map(|l| l.trim())
        .collect();
    assert!(purge.contains(&"rm -rf /var/lib/pezate-diffbackup"));
    assert_eq!(
        sh_code(POSTRM)
            .iter()
            .filter(|l| l.starts_with("rm") && l.contains("/var/lib/pezate-diffbackup"))
            .count(),
        1
    );
    // Nothing of the executor's goes with it.
    for l in sh_code(POSTRM) {
        if l.starts_with("rm ") {
            assert!(!l.contains("/var/lib/pezate-exec"), "{l}");
        }
    }
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains("Purge deletes /var/lib/pezate-diffbackup"));
}

/// The line a remove prints when the diff-backup copies are kept.
const DIFF_KEPT: &str = "pezate: kept: /var/lib/pezate-diffbackup (copies of earlier package versions and of configuration files, which may hold secrets); purge removes it";

/// Runs the whole postrm with `arg` in sh, every absolute path under
/// /etc, /var and /run moved below `root`. Returns the exit code and
/// stderr, with `root` taken out again.
fn run_postrm_in(root: &Path, arg: &str) -> (Option<i32>, String) {
    run_script_in(&postrm_as_built(root), "postrm", root, &[arg], None, &[])
}

/// The postrm as the build fills it (a version in PKG_VERSION), with
/// the owner of its marker directory the owner of `root`, the user
/// running the test.
fn postrm_as_built(root: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    let me = std::fs::metadata(root).unwrap();
    let (version, owner) = ("\nPKG_VERSION=@VERSION@\n", "\nPKG_STATE_OWNER=0:0\n");
    assert_eq!(POSTRM.matches(version).count(), 1);
    assert_eq!(POSTRM.matches(owner).count(), 1);
    POSTRM
        .replace(version, "\nPKG_VERSION=0.5.0-1~deb12.1\n")
        .replace(
            owner,
            &format!("\nPKG_STATE_OWNER={}:{}\n", me.uid(), me.gid()),
        )
}

/// Runs the package script `src` (named `name`) with `args` in sh, every
/// absolute path under /etc, /var, /run and /usr/share moved below
/// `root`. With `bin`, that directory comes first in PATH (stand-ins for
/// programs a user cannot run as root would). `vars` are set in the
/// otherwise empty environment. Returns the exit code and stderr, with
/// `root` taken out again.
fn run_script_in(
    src: &str,
    name: &str,
    root: &Path,
    args: &[&str],
    bin: Option<&Path>,
    vars: &[(&str, String)],
) -> (Option<i32>, String) {
    let r = root.display().to_string();
    let mut script = src.to_string();
    let moved = ["/etc/", "/var/", "/run/", "/usr/share/"];
    for d in moved {
        for before in [" ", "="] {
            script = script.replace(&format!("{before}{d}"), &format!("{before}{r}{d}"));
        }
    }
    // No absolute path outside the root is left in the code, in any
    // form (after a space, a quote, an equals sign or anything else):
    // every /etc/, /var/, /run/ and /usr/share/ must follow the root.
    for l in sh_code(&script) {
        for d in moved {
            for (i, _) in l.match_indices(d) {
                assert!(l[..i].ends_with(&r), "{l}");
            }
        }
    }
    let path = match bin {
        Some(b) => format!("{}:/usr/bin:/bin", b.display()),
        None => "/usr/bin:/bin".to_string(),
    };
    let mut cmd = std::process::Command::new("sh");
    cmd.arg("-c")
        .arg(script)
        .arg(name)
        .args(args)
        .env_clear()
        .env("PATH", path)
        .env("LC_ALL", "C");
    for (k, v) in vars {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stderr).unwrap().replace(&r, ""),
    )
}

/// A remove keeps /var/lib/pezate-diffbackup and, when it is a
/// directory, says so in one "kept:" line on stderr. Purge and upgrade
/// never print it (Debian Policy 6.5: postrm remove, purge, upgrade).
#[test]
fn remove_names_the_kept_diffbackup_store() {
    let code = sh_code(POSTRM);
    let head = r#"if [ "$1" = remove ] && [ -d /var/lib/pezate-diffbackup ]; then"#;
    let i = code.iter().position(|l| *l == head).expect("the guard");
    assert_eq!(code[i + 1], format!("echo \"{DIFF_KEPT}\" >&2"));
    assert_eq!(code[i + 2], "fi");
    assert_eq!(POSTRM.matches(DIFF_KEPT).count(), 1);
    assert!(!sh_if_block(POSTRM, "purge")
        .iter()
        .any(|l| l.contains(DIFF_KEPT)));
    let readme = README.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(readme.contains(DIFF_KEPT), "README quotes the line");

    let root = std::env::temp_dir().join(format!("pezate-postrm-kept-{}", std::process::id()));
    let store = root.join("var/lib/pezate-diffbackup");
    let copy = store.join("copy");
    let fresh = || {
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(&copy, "x").unwrap();
    };
    // Remove with the directory: the line, and the copies stay.
    fresh();
    assert_eq!(
        run_postrm_in(&root, "remove"),
        (Some(0), format!("{DIFF_KEPT}\n"))
    );
    assert!(copy.is_file());
    // Remove without it: nothing is printed and the script still ends 0.
    std::fs::remove_dir_all(&store).unwrap();
    assert_eq!(run_postrm_in(&root, "remove"), (Some(0), String::new()));
    // Upgrade: silent, nothing removed.
    fresh();
    assert_eq!(run_postrm_in(&root, "upgrade"), (Some(0), String::new()));
    assert!(copy.is_file());
    // Purge: the store goes, and only the purge "kept:" line is printed.
    let (rc, err) = run_postrm_in(&root, "purge");
    assert_eq!(rc, Some(0));
    assert!(!err.contains(DIFF_KEPT), "{err}");
    assert!(err.contains("pezate: kept: /var/log/pezate-exec"), "{err}");
    assert!(!store.exists());
    std::fs::remove_dir_all(&root).unwrap();
}

/// The helper is a root-run crate built in its own cargo run
/// (ROOT_CRATES of build-bins.sh), named once in LIBEXEC_BINS of
/// build-test-deb.sh and nowhere else there, so the one install loop
/// ships it root:root 0755 (dpkg-deb --root-owner-group) with no setuid
/// or setgid bit (setup_binaries_are_root_0755_without_setuid checks that
/// no packaging script sets one). No sudoers.d file is shipped for it, or
/// at all: only the executor starts it, through its units and polkit.
#[test]
fn diffbackup_binary_is_a_root_crate_shipped_0755() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    assert!(root_crates().contains(&"pezate-diffbackup"));
    assert!(!BUILD_BINS.contains("TODO"));
    let code = sh_code(BUILD);
    let libexec: Vec<&str> = code
        .iter()
        .find_map(|l| l.strip_prefix("LIBEXEC_BINS=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("LIBEXEC_BINS")
        .split_whitespace()
        .collect();
    assert_eq!(
        libexec
            .iter()
            .filter(|b| **b == "pezate-diffbackup")
            .count(),
        1
    );
    assert_eq!(
        code.iter().filter(|l| l.contains("diffbackup")).count(),
        1,
        "pezate-diffbackup has a special case in build-test-deb.sh"
    );
    let lp = code
        .iter()
        .position(|l| *l == "for b in $LIBEXEC_BINS; do")
        .expect("the LIBEXEC_BINS install loop");
    assert_eq!(code[lp + 1], r#"f 0755 "$rel/$b" "/usr/libexec/pezate/$b""#);
    assert!(code
        .iter()
        .any(|l| l.starts_with("dpkg-deb --root-owner-group ")));
    assert!(!INSTALL.contains("pezate-diffbackup"));
    // No sudoers.d file: none in packaging/, and no script names one.
    let top = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut stack = vec![top.join("packaging")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            assert!(!n.contains("sudoers"), "{}", p.display());
            if let Ok(text) = std::fs::read_to_string(&p) {
                if n.ends_with(".sh") || ["postinst", "prerm", "postrm"].contains(&n.as_str()) {
                    for l in sh_code(&text) {
                        assert!(!l.contains("sudoers"), "{}: {l}", p.display());
                    }
                }
            }
        }
    }
}

/// The release package ships the two diff-backup templates, their
/// tmpfiles lines and the prerm and postrm branches the same way as the
/// test package: through the shared file list of build-test-deb.sh
/// (every file in packaging/systemd/, the one tmpfiles file, the three
/// maintainer scripts), never named by the release script.
#[test]
fn release_deb_ships_the_diffbackup_units_like_the_test_deb() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    const TMPFILES: &str = include_str!("../../../packaging/tmpfiles.d/pezate.conf");
    assert!(!RELEASE_BUILD.contains("diffbackup"));
    let code = sh_code(BUILD);
    assert!(code.contains(&"for u in packaging/systemd/*; do"));
    assert!(
        code.contains(&"f 0644 packaging/tmpfiles.d/pezate.conf /usr/lib/tmpfiles.d/pezate.conf")
    );
    assert!(code.contains(&"for s in postinst prerm; do"));
    assert!(code.contains(&r#"fill_version "$version" packaging/deb/postrm > "$tmp/postrm""#));
    // Not named one by one, so no flavor can leave them out: only the
    // binary, in LIBEXEC_BINS (diffbackup_binary_is_a_root_crate_shipped_0755).
    let named: Vec<&&str> = code.iter().filter(|l| l.contains("diffbackup")).collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(named[0].starts_with("LIBEXEC_BINS=\""));
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
    for u in [
        "pezate-diffbackup-save@.service",
        "pezate-diffbackup-restore@.service",
    ] {
        assert!(dir.join(u).is_file(), "{u}");
    }
    assert!(TMPFILES.contains("/var/lib/pezate-diffbackup"));
    assert!(PRERM.contains("pezate-diffbackup-restore@"));
    assert!(POSTRM.contains("/var/lib/pezate-diffbackup"));
}

/// The value of the shell assignment `name=` in `src` (one line, the
/// quotes taken off).
fn sh_var(src: &str, name: &str) -> String {
    let line = src
        .lines()
        .find(|l| l.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("{name} is set"));
    line[name.len() + 1..].trim_matches('"').to_string()
}

/// The users and the group the postinst checks are those of the
/// sysusers.d file: every "u" line, the one "g" line, and the one "m"
/// line, which the check allows as the only membership.
#[test]
fn postinst_checks_the_accounts_of_the_sysusers_file() {
    let lines: Vec<Vec<String>> = SYSUSERS
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(sysusers_fields)
        .collect();
    let of = |t: &str| -> Vec<String> {
        lines
            .iter()
            .filter(|w| w[0] == t)
            .map(|w| w[1].clone())
            .collect()
    };
    let users: Vec<String> = sh_var(POSTINST, "PEZATE_USERS")
        .split(' ')
        .map(str::to_string)
        .collect();
    assert_eq!(users, of("u"));
    assert_eq!(vec![sh_var(POSTINST, "ADMIN_GROUP")], of("g"));
    let m: Vec<&Vec<String>> = lines.iter().filter(|w| w[0] == "m").collect();
    assert_eq!(m.len(), 1);
    assert_eq!(
        (m[0][1].as_str(), m[0][2].as_str()),
        ("pezate", "pezate-collect")
    );
    let check = sh_function(POSTINST, "check_accounts");
    assert!(check.contains(r#"!($1 == "pezate-collect" && mem[i] == "pezate")"#));
    assert!(check.contains(r#"[ "$u" != pezate-collect ] || want=pezate"#));
    // The same exception in id -G, and none for primary groups.
    assert!(check.contains(r#"[ "$u" != pezate ] || want="$gid $collect_gid""#));
    assert!(check.contains(r#"-v groups="$our_groups" '"#));
    // The lowest system id is Debian Policy 9.2.2's, the same as the
    // setup launcher's.
    assert_eq!(sh_var(POSTINST, "SYSTEM_ID_MIN"), "100");
    assert!(SETUP_LIB.contains("pub const SYSTEM_IDS: std::ops::RangeInclusive<u32> = 100..=999;"));
    assert_eq!(sh_var(POSTINST, "LOGIN_DEFS"), "/etc/login.defs");
}

/// The good accounts: system ids, primary groups of their own names,
/// nologin, and only the planner in pezate-collect.
const GOOD_PASSWD: &str = "\
pezate-exec:x:990:990:pezate executor:/:/usr/sbin/nologin
pezate:x:989:989:pezate planner:/:/usr/sbin/nologin
pezate-collect:x:988:988:pezate collector:/:/usr/sbin/nologin
pezate-audit:x:987:987:pezate plan auditor:/:/usr/sbin/nologin
pezate-notify:x:986:986:pezate notifier:/:/usr/sbin/nologin
pezate-scan:x:985:985:pezate discovery scanner:/:/usr/sbin/nologin
pezate-gpgv:x:984:984:pezate signature checks:/:/usr/sbin/nologin
pezate-setup:x:983:983:pezate setup:/:/usr/sbin/nologin
";
const GOOD_GROUP: &str = "\
root:x:0:
sudo:x:27:alice
pezate-admin:x:991:alice,bob
pezate-exec:x:990:
pezate:x:989:
pezate-collect:x:988:pezate
pezate-audit:x:987:
pezate-notify:x:986:
pezate-scan:x:985:
pezate-gpgv:x:984:
pezate-setup:x:983:
alice:x:1000:
";

/// getent(1) for the passwd and group databases, from the files named
/// by PASSWD_FILE and GROUP_FILE: the first entry by name, or by number
/// (uid or gid) for a key of digits, or the whole database without a
/// key. Exits 2 when the key is not there.
const GETENT_STUB: &str = r#"getent() {
    case $1 in
        passwd) f=$PASSWD_FILE ;;
        group) f=$GROUP_FILE ;;
        *) return 1 ;;
    esac
    if [ -z "$2" ]; then
        cat "$f"
        return
    fi
    case $2 in
        *[!0-9]*) col=1 ;;
        *) col=3 ;;
    esac
    awk -F: -v k="$2" -v c="$col" '$c == k { print; found = 1; exit } END { exit !found }' "$f" || return 2
}
"#;

/// id(1) -G for a user name: its passwd gid and the gid of every group
/// that lists it as a member, from PASSWD_FILE and GROUP_FILE. A line
/// "<user>:<answer>" in ID_ANSWERS answers instead (a name service whose
/// groups getent cannot list), "<user>:FAIL" fails.
const ID_STUB: &str = r#"id() {
    [ "$1" = -G ] || return 1
    if [ -n "$ID_ANSWERS" ] && [ -f "$ID_ANSWERS" ] && l=$(grep -m1 "^$2:" "$ID_ANSWERS"); then
        [ "${l#*:}" != FAIL ] || return 1
        printf '%s\n' "${l#*:}"
        return 0
    fi
    pw=$(grep -m1 "^$2:" "$PASSWD_FILE") || return 1
    awk -F: -v u="$2" -v g="$(printf '%s\n' "$pw" | cut -d: -f4)" '
        BEGIN { out = g }
        { n = split($4, m, ","); for (i = 1; i <= n; i++) if (m[i] == u) out = out " " $3 }
        END { print out }' "$GROUP_FILE"
}
"#;

/// Runs the postinst's check_accounts with sh on the given passwd,
/// group and login.defs (None: no login.defs). Returns the exit code
/// and stderr.
fn run_check_accounts(
    dir: &Path,
    passwd: &str,
    group: &str,
    login_defs: Option<&str>,
) -> (Option<i32>, String) {
    run_check_accounts_id(dir, passwd, group, login_defs, "")
}

/// As run_check_accounts, with `id_answers` ("<user>:<id -G answer>"
/// lines) taking the place of what id -G finds in passwd and group.
fn run_check_accounts_id(
    dir: &Path,
    passwd: &str,
    group: &str,
    login_defs: Option<&str>,
    id_answers: &str,
) -> (Option<i32>, String) {
    std::fs::write(dir.join("passwd"), passwd).unwrap();
    std::fs::write(dir.join("group"), group).unwrap();
    std::fs::write(dir.join("id-answers"), id_answers).unwrap();
    let defs = dir.join("login.defs");
    let _ = std::fs::remove_file(&defs);
    if let Some(d) = login_defs {
        std::fs::write(&defs, d).unwrap();
    }
    let mut script = String::new();
    for v in ["PEZATE_USERS", "ADMIN_GROUP", "SYSTEM_ID_MIN"] {
        script.push_str(&format!("{v}=\"{}\"\n", sh_var(POSTINST, v)));
    }
    script.push_str("LOGIN_DEFS=\"$TEST_LOGIN_DEFS\"\n");
    for f in [
        "plain_decimal",
        "login_defs_value",
        "sys_id_max",
        "system_id",
        "account_bad",
        "id_set",
        "check_accounts",
    ] {
        script.push_str(&sh_function(POSTINST, f));
    }
    script.push_str(GETENT_STUB);
    script.push_str(ID_STUB);
    script.push_str("check_accounts\n");
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(script)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("PASSWD_FILE", dir.join("passwd"))
        .env("GROUP_FILE", dir.join("group"))
        .env("ID_ANSWERS", dir.join("id-answers"))
        .env("TEST_LOGIN_DEFS", &defs)
        .output()
        .unwrap();
    (out.status.code(), String::from_utf8(out.stderr).unwrap())
}

/// systemd-sysusers keeps a user or group that already exists
/// (sysusers.d(5)), so the postinst checks them itself: a system uid
/// and gid (100 up to login.defs(5) SYS_UID_MAX / SYS_GID_MAX, whose
/// default is UID_MIN - 1 / GID_MIN - 1, never below 999), a primary
/// group of the user's name, a nologin shell, no members in the users'
/// own groups but the planner in pezate-collect, and no pezate user in
/// any other group. Anything else is refused with one line per problem.
#[test]
fn postinst_refuses_accounts_sysusers_did_not_make() {
    let dir = std::env::temp_dir().join(format!("pezate-accounts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |p: &str, g: &str, d: Option<&str>| run_check_accounts(&dir, p, g, d);
    let refused = "pezate: not configuring: users or groups with pezate's names already exist";
    let with = |s: &str, from: &str, to: &str| {
        assert!(s.contains(from), "{from}");
        s.replace(from, to)
    };

    // As sysusers makes them: accepted, silently. /sbin/nologin too.
    assert_eq!(run(GOOD_PASSWD, GOOD_GROUP, None), (Some(0), String::new()));
    let sbin = with(
        GOOD_PASSWD,
        "pezate-scan:x:985:985:pezate discovery scanner:/:/usr/sbin/nologin",
        "pezate-scan:x:985:985:pezate discovery scanner:/:/sbin/nologin",
    );
    assert_eq!(run(&sbin, GOOD_GROUP, None).0, Some(0));

    // A person's account named pezate: uid and gid 1000, a shell, its
    // group a person's.
    let person = with(
        GOOD_PASSWD,
        "pezate:x:989:989:pezate planner:/:/usr/sbin/nologin",
        "pezate:x:1000:1000:Pat:/home/pezate:/bin/bash",
    );
    let group = with(GOOD_GROUP, "pezate:x:989:", "pezate:x:1000:");
    let (rc, err) = run(&person, &group, None);
    assert_eq!(rc, Some(1));
    assert!(err.contains("pezate: the user pezate does not have a system uid (100-999, login.defs SYS_UID_MAX)\n"), "{err}");
    assert!(
        err.contains("pezate: the primary group of the user pezate is not a system gid"),
        "{err}"
    );
    assert!(
        err.contains("pezate: the user pezate does not have the shell /usr/sbin/nologin\n"),
        "{err}"
    );
    assert!(err.contains(refused), "{err}");
    assert!(
        err.ends_with("then run: sudo dpkg --configure pezate\n"),
        "{err}"
    );

    // Ids below the dynamic system range, and root.
    for uid in ["0", "50", "99", "x", "", "0990"] {
        let p = with(
            GOOD_PASSWD,
            "pezate-exec:x:990:990:",
            &format!("pezate-exec:x:{uid}:990:"),
        );
        let (rc, err) = run(&p, GOOD_GROUP, None);
        assert_eq!(rc, Some(1), "{uid}");
        assert!(
            err.contains("the user pezate-exec does not have a system uid"),
            "{uid}: {err}"
        );
    }

    // A primary group that is not the user's own.
    let p = with(
        GOOD_PASSWD,
        "pezate-audit:x:987:987:",
        "pezate-audit:x:987:986:",
    );
    let (rc, err) = run(&p, GOOD_GROUP, None);
    assert_eq!(rc, Some(1));
    assert!(
        err.contains("the primary group of the user pezate-audit is not the group pezate-audit"),
        "{err}"
    );

    // The setup user: exactly home / and /usr/sbin/nologin.
    for (home, shell) in [
        ("/", "/sbin/nologin"),
        ("/home/x", "/usr/sbin/nologin"),
        ("/", "/bin/sh"),
    ] {
        let p = with(
            GOOD_PASSWD,
            "pezate-setup:x:983:983:pezate setup:/:/usr/sbin/nologin",
            &format!("pezate-setup:x:983:983:pezate setup:{home}:{shell}"),
        );
        let (rc, err) = run(&p, GOOD_GROUP, None);
        assert_eq!(rc, Some(1), "{home} {shell}");
        assert!(
            err.contains(
                "the user pezate-setup does not have the home / and the shell /usr/sbin/nologin"
            ),
            "{err}"
        );
    }

    // A person in the planner's group, and the planner missing from
    // pezate-collect.
    let g = with(GOOD_GROUP, "pezate:x:989:\n", "pezate:x:989:alice\n");
    let (rc, err) = run(GOOD_PASSWD, &g, None);
    assert_eq!(rc, Some(1));
    assert!(
        err.contains("pezate: the group pezate has other members than pezate adds (none)\n"),
        "{err}"
    );
    let g = with(
        GOOD_GROUP,
        "pezate-collect:x:988:pezate",
        "pezate-collect:x:988:pezate,alice",
    );
    let (rc, err) = run(GOOD_PASSWD, &g, None);
    assert_eq!(rc, Some(1));
    assert!(
        err.contains("the group pezate-collect has other members than pezate adds (pezate)"),
        "{err}"
    );

    // A pezate user in another group: pezate-admin, sudo, a group of
    // an odd name (not printed as it is).
    for (from, to, said) in [
        (
            "pezate-admin:x:991:alice,bob",
            "pezate-admin:x:991:alice,pezate-exec,bob",
            "the user pezate-exec is a member of the group pezate-admin",
        ),
        (
            "sudo:x:27:alice",
            "sudo:x:27:alice,pezate",
            "the user pezate is a member of the group sudo",
        ),
        (
            "root:x:0:",
            "root:x:0:pezate-gpgv",
            "the user pezate-gpgv is a member of the group root",
        ),
        (
            "alice:x:1000:",
            "al\u{1b}[2Jice:x:1000:pezate-notify",
            "the user pezate-notify is a member of the group (a group with an unusual name)",
        ),
        (
            "pezate-scan:x:985:",
            "pezate-scan:x:985:pezate-scan",
            "the user pezate-scan is a member of the group pezate-scan",
        ),
    ] {
        let g = with(GOOD_GROUP, from, to);
        let (rc, err) = run(GOOD_PASSWD, &g, None);
        assert_eq!(rc, Some(1), "{to}");
        assert!(err.contains(&format!("pezate: {said}\n")), "{err}");
        assert!(!err.contains('\u{1b}'), "{err}");
    }

    // pezate-admin: present, with a system gid.
    let g = with(GOOD_GROUP, "pezate-admin:x:991:alice,bob\n", "");
    let (rc, err) = run(GOOD_PASSWD, &g, None);
    assert_eq!(rc, Some(1));
    assert!(
        err.contains("the group pezate-admin does not exist"),
        "{err}"
    );
    let g = with(GOOD_GROUP, "pezate-admin:x:991:", "pezate-admin:x:1001:");
    let (rc, err) = run(GOOD_PASSWD, &g, None);
    assert_eq!(rc, Some(1));
    assert!(
        err.contains("the group pezate-admin does not have a system gid"),
        "{err}"
    );

    // A missing user.
    let p = with(
        GOOD_PASSWD,
        "pezate-gpgv:x:984:984:pezate signature checks:/:/usr/sbin/nologin\n",
        "",
    );
    let (rc, err) = run(&p, GOOD_GROUP, None);
    assert_eq!(rc, Some(1));
    assert!(err.contains("the user pezate-gpgv does not exist"), "{err}");

    // login.defs: SYS_UID_MAX and SYS_GID_MAX raise the bound; UID_MIN
    // and GID_MIN - 1 when those are unset; never below 999; a value
    // that is not a plain decimal number is ignored; the smallest of a
    // repeated setting counts.
    let high = with(
        GOOD_PASSWD,
        "pezate-exec:x:990:990:",
        "pezate-exec:x:1500:1500:",
    );
    let high_g = with(GOOD_GROUP, "pezate-exec:x:990:", "pezate-exec:x:1500:");
    for (defs, ok) in [
        ("SYS_UID_MAX 1999\nSYS_GID_MAX 1999\n", true),
        ("  SYS_UID_MAX\t1999\nSYS_GID_MAX 1999\n", true),
        ("UID_MIN 2000\nGID_MIN 2000\n", true),
        ("#SYS_UID_MAX 1999\nSYS_GID_MAX 1999\n", false),
        ("SYS_UID_MAX 1999x\nSYS_GID_MAX 1999\n", false),
        ("SYS_UID_MAX 01999\nSYS_GID_MAX 1999\n", false),
        (
            "SYS_UID_MAX 1999\nSYS_UID_MAX 1200\nSYS_GID_MAX 1999\n",
            false,
        ),
        ("UID_MIN 1000\nGID_MIN 1000\n", false),
    ] {
        let (rc, err) = run(&high, &high_g, Some(defs));
        assert_eq!(rc, Some(if ok { 0 } else { 1 }), "{defs}: {err}");
    }
    let (rc, err) = run(
        GOOD_PASSWD,
        GOOD_GROUP,
        Some("SYS_UID_MAX 500\nSYS_GID_MAX 500\n"),
    );
    assert_eq!((rc, err.as_str()), (Some(0), ""), "never below 999");

    std::fs::remove_dir_all(&dir).unwrap();
}

/// An account whose primary group is one of the pezate users' own
/// groups gets what that group may read (the notifier's secrets, for
/// one) without being listed as a member, so check_accounts looks at
/// the primary gid of every account the passwd database lists. Only the
/// owner of a group may have it as its primary group; the planner is in
/// pezate-collect only as a supplementary member, and pezate-admin, the
/// group for people, may be anyone's.
#[test]
fn postinst_refuses_a_primary_group_intruder() {
    let dir = std::env::temp_dir().join(format!("pezate-primary-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |p: &str, g: &str| run_check_accounts(&dir, p, g, None);
    let person =
        |gid: &str| format!("{GOOD_PASSWD}alice:x:1000:{gid}:Alice:/home/alice:/bin/bash\n");

    // A person in their own group, or with pezate-admin as primary group.
    assert_eq!(run(&person("1000"), GOOD_GROUP), (Some(0), String::new()));
    assert_eq!(run(&person("991"), GOOD_GROUP), (Some(0), String::new()));

    // A person with a pezate user's own group as primary group.
    for (gid, group) in [
        ("990", "pezate-exec"),
        ("989", "pezate"),
        ("988", "pezate-collect"),
        ("986", "pezate-notify"),
        ("983", "pezate-setup"),
    ] {
        let (rc, err) = run(&person(gid), GOOD_GROUP);
        assert_eq!(rc, Some(1), "{gid}");
        assert!(
            err.contains(&format!(
                "pezate: the account alice has the group {group} as its primary group\n"
            )),
            "{err}"
        );
        assert!(err.contains("pezate: not configuring:"), "{err}");
    }

    // A name that is not printed as it is, and a gid with a leading zero
    // (read as a number).
    let odd = format!("{GOOD_PASSWD}al\u{1b}[2Jice:x:1000:0986::/:/bin/sh\n");
    let (rc, err) = run(&odd, GOOD_GROUP);
    assert_eq!(rc, Some(1));
    assert!(
        err.contains("pezate: the account (an account with an unusual name) has the group pezate-notify as its primary group\n"),
        "{err}"
    );
    assert!(!err.contains('\u{1b}'), "{err}");

    // The planner with pezate-collect as its primary group instead of as
    // a supplementary one.
    let p = GOOD_PASSWD.replace(
        "pezate:x:989:989:pezate planner:",
        "pezate:x:989:988:pezate planner:",
    );
    let (rc, err) = run(&p, GOOD_GROUP);
    assert_eq!(rc, Some(1));
    assert!(
        err.contains(
            "pezate: the account pezate has the group pezate-collect as its primary group\n"
        ),
        "{err}"
    );
    assert!(
        err.contains("pezate: the primary group of the user pezate is not the group pezate\n"),
        "{err}"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

/// A second account or group with a pezate uid or gid: getent by number
/// returns the first one listed, which must be pezate's, and the
/// listings show any other one, wherever it is listed.
#[test]
fn postinst_refuses_accounts_sharing_pezate_ids() {
    let dir = std::env::temp_dir().join(format!("pezate-shared-ids-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |p: &str, g: &str| run_check_accounts(&dir, p, g, None);
    let intruder = "intruder:x:989:1000::/home/intruder:/bin/bash\n";

    // Listed first: the lookup by number and the listing both say so.
    let first = format!("{intruder}{GOOD_PASSWD}");
    let (rc, err) = run(&first, GOOD_GROUP);
    assert_eq!(rc, Some(1));
    assert!(
        err.contains("pezate: getent passwd 989 does not return the user pezate (another account has its uid)\n"),
        "{err}"
    );
    assert!(
        err.contains("pezate: the account intruder has the uid 989 of the user pezate\n"),
        "{err}"
    );
    // Listed after: the listing.
    let after = format!("{GOOD_PASSWD}{intruder}");
    let (rc, err) = run(&after, GOOD_GROUP);
    assert_eq!(rc, Some(1));
    assert!(!err.contains("getent passwd 989"), "{err}");
    assert!(
        err.contains("pezate: the account intruder has the uid 989 of the user pezate\n"),
        "{err}"
    );

    // A group with the gid of a pezate user's group, or of pezate-admin.
    for (gid, group) in [("986", "pezate-notify"), ("991", "pezate-admin")] {
        let other = format!("other:x:{gid}:\n");
        let g = format!("{other}{GOOD_GROUP}");
        let (rc, err) = run(GOOD_PASSWD, &g);
        assert_eq!(rc, Some(1), "{gid}");
        assert!(
            err.contains(&format!(
                "pezate: getent group {gid} does not return the group {group} (another group has its gid)\n"
            )),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "pezate: the group other has the gid {gid} of the group {group}\n"
            )),
            "{err}"
        );
        let g = format!("{GOOD_GROUP}{other}");
        let (rc, err) = run(GOOD_PASSWD, &g);
        assert_eq!(rc, Some(1), "{gid}");
        assert!(!err.contains("getent group"), "{err}");
        assert!(
            err.contains(&format!(
                "pezate: the group other has the gid {gid} of the group {group}\n"
            )),
            "{err}"
        );
    }

    std::fs::remove_dir_all(&dir).unwrap();
}

/// id -G of each pezate user (every group a name service gives it, also
/// one that getent cannot list) must be exactly its own group, and
/// pezate-collect for the planner, in any order.
#[test]
fn postinst_compares_id_groups_of_the_pezate_users() {
    let dir = std::env::temp_dir().join(format!("pezate-id-groups-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |answers: &str| run_check_accounts_id(&dir, GOOD_PASSWD, GOOD_GROUP, None, answers);

    for ok in [
        "",
        "pezate:988 989\n",
        "pezate:989 988 989\n",
        "pezate-scan:985\n",
    ] {
        assert_eq!(run(ok), (Some(0), String::new()), "{ok}");
    }
    for (answers, said) in [
        (
            "pezate-exec:990 27\n",
            "the user pezate-exec is in other groups than pezate gives it (id -G pezate-exec)",
        ),
        (
            "pezate:989\n",
            "the user pezate is in other groups than pezate gives it (id -G pezate)",
        ),
        (
            "pezate-notify:986 991\n",
            "the user pezate-notify is in other groups than pezate gives it (id -G pezate-notify)",
        ),
        (
            "pezate-audit:987 x\n",
            "the user pezate-audit is in other groups than pezate gives it (id -G pezate-audit)",
        ),
        (
            "pezate-audit:FAIL\n",
            "could not list the groups of the user pezate-audit (id -G pezate-audit)",
        ),
    ] {
        let (rc, err) = run(answers);
        assert_eq!(rc, Some(1), "{answers}");
        assert!(err.contains(&format!("pezate: {said}\n")), "{err}");
        assert!(err.contains("pezate: not configuring:"), "{err}");
    }

    std::fs::remove_dir_all(&dir).unwrap();
}

/// Writes an executable stand-in `name` into `bin`.
fn stub(bin: &Path, name: &str, body: &str) {
    let p = bin.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A reinstall after "remove" is called "configure <removed version>",
/// as an upgrade is (Debian Policy 6.5); the postrm's marker of the
/// remove, holding that version, makes it enable the units as a first
/// install does, while an upgrade keeps the administrator's choice and
/// names a disabled or masked executor. The marker is trusted only in a
/// directory that is not a symlink, owned by PKG_STATE_OWNER with mode
/// 0700, and only when it is one line holding exactly the version being
/// configured. Purge and every configure delete it. The whole postinst
/// and postrm run in a temporary root with stand-ins for systemctl,
/// systemd-sysusers, systemd-tmpfiles, getent, id and chown, and the
/// owner set to the user running the test.
#[test]
fn reinstall_after_remove_enables_the_units_and_upgrade_keeps_them() {
    use std::os::unix::fs::MetadataExt;
    let base = std::env::temp_dir().join(format!("pezate-reinstall-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    let bin = base.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let me = std::fs::metadata(&base).unwrap();
    let owner = format!("{}:{}", me.uid(), me.gid());
    let log = base.join("systemctl.log");
    stub(
        &bin,
        "systemctl",
        "printf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\ncase $1 in is-enabled) echo \"$IS_ENABLED\"; [ \"$IS_ENABLED\" = enabled ]; exit ;; esac\nexit 0\n",
    );
    stub(&bin, "systemd-sysusers", "exit 0\n");
    stub(&bin, "systemd-tmpfiles", "exit 0\n");
    stub(&bin, "chown", "exit 0\n");
    stub(&bin, "getent", &format!("{GETENT_STUB}getent \"$@\"\n"));
    stub(&bin, "id", &format!("{ID_STUB}id \"$@\"\n"));
    std::fs::write(base.join("passwd"), GOOD_PASSWD).unwrap();
    std::fs::write(base.join("group"), GOOD_GROUP).unwrap();

    // The scripts as built: the owner the user running the test, and the
    // postrm with a version (with an epoch) filled in.
    let version = "1:0.5.0-1~deb12.1";
    let set_owner = |src: &str, to: &str| {
        let from = "\nPKG_STATE_OWNER=0:0\n";
        assert_eq!(src.matches(from).count(), 1);
        src.replace(from, &format!("\nPKG_STATE_OWNER={to}\n"))
    };
    let set_version = |src: &str, v: &str| {
        let from = "\nPKG_VERSION=@VERSION@\n";
        assert_eq!(src.matches(from).count(), 1);
        src.replace(from, &format!("\nPKG_VERSION={v}\n"))
    };
    let postinst_src = set_owner(POSTINST, &owner);
    let postrm_src = set_version(&set_owner(POSTRM, &owner), version);

    let fresh = || {
        let _ = std::fs::remove_dir_all(&root);
        for d in [
            "etc/pezate/notify.d",
            "var/lib/pezate-runner",
            "var/lib/pezate-exec",
            "var/lib/pezate-audit",
            "var/lib/pezate-scan",
            "run/systemd/system",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let _ = std::fs::remove_file(&log);
    };
    let vars = |enabled: &str| {
        vec![
            ("SYSTEMCTL_LOG", log.display().to_string()),
            ("IS_ENABLED", enabled.to_string()),
            ("PASSWD_FILE", base.join("passwd").display().to_string()),
            ("GROUP_FILE", base.join("group").display().to_string()),
        ]
    };
    let postinst_with = |src: &str, old: &str, enabled: &str| {
        let _ = std::fs::remove_file(&log);
        run_script_in(
            src,
            "postinst",
            &root,
            &["configure", old],
            Some(&bin),
            &vars(enabled),
        )
    };
    let postinst = |old: &str, enabled: &str| postinst_with(&postinst_src, old, enabled);
    let postrm_with = |src: &str, arg: &str| {
        run_script_in(src, "postrm", &root, &[arg], Some(&bin), &vars("enabled"))
    };
    let postrm = |arg: &str| postrm_with(&postrm_src, arg);
    let calls = || std::fs::read_to_string(&log).unwrap_or_default();
    let units = sh_var(POSTINST, "UNITS_FIRST");
    let enable_all = format!("enable --now {units}\n");
    let state = root.join("var/lib/pezate-package");
    let mark = state.join("removed");
    let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;
    let not_enabled = "pezate: pezated-exec.service is not enabled, so no plan is applied; to enable it: sudo systemctl enable --now pezated-exec.service (if it is masked, first: sudo systemctl unmask pezated-exec.service)\n";
    let masked = "pezate: pezated-exec.service is masked, so no plan is applied; to start it: sudo systemctl unmask pezated-exec.service, then sudo systemctl enable --now pezated-exec.service\n";
    let review = "pezate: review /etc/pezate/pezate.toml, then run: sudo pezate-config-apply\n";
    let not_using = |v: &str| {
        format!("pezate: not using /var/lib/pezate-package/removed (it must name the version {v} and be in a directory owned by root:root with mode 0700, not a symlink); if pezate was removed before this install, enable its units with: sudo systemctl enable --now {units}\n")
    };
    let could_not = format!("pezate: could not write /var/lib/pezate-package/removed (its directory must be owned by root:root with mode 0700, not a symlink); after installing pezate again, enable its units with: sudo systemctl enable --now {units}\n");
    // A trusted directory with the marker `content`, as root would leave.
    let marker = |content: &[u8]| {
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&mark, content).unwrap();
    };

    // First install: every unit enabled and started.
    fresh();
    let (rc, err) = postinst("", "enabled");
    assert_eq!((rc, err.as_str()), (Some(0), review));
    assert!(calls().contains(&enable_all), "{}", calls());

    // Upgrade: nothing enabled; a disabled or masked executor is named
    // once and left so; an enabled one is not.
    let (rc, err) = postinst("0.5.0", "disabled");
    assert_eq!((rc, err.as_str()), (Some(0), not_enabled));
    assert!(!calls().contains("enable --now"), "{}", calls());
    assert!(calls().contains("is-enabled pezated-exec.service\n"));
    for m in ["masked", "masked-runtime"] {
        let (rc, err) = postinst("0.5.0", m);
        assert_eq!((rc, err.as_str()), (Some(0), masked), "{m}");
        assert!(!calls().contains("enable --now"), "{}", calls());
        assert!(!calls().contains("unmask"), "{}", calls());
    }
    let (rc, err) = postinst("0.5.0", "enabled");
    assert_eq!((rc, err.as_str()), (Some(0), ""));
    assert!(!calls().contains("enable --now"), "{}", calls());

    // Remove leaves the marker, root's only, holding the removed version;
    // the reinstall with that version enables everything again and
    // deletes the marker.
    let (rc, err) = postrm("remove");
    assert_eq!((rc, err.as_str()), (Some(0), ""));
    assert_eq!(
        std::fs::read_to_string(&mark).unwrap(),
        format!("{version}\n")
    );
    assert_eq!(mode(&state), 0o700);
    assert_eq!(mode(&mark), 0o600);
    // A second remove (dpkg retrying) keeps one marker.
    assert_eq!(postrm("remove"), (Some(0), String::new()));
    assert_eq!(
        std::fs::read_to_string(&mark).unwrap(),
        format!("{version}\n")
    );
    let (rc, err) = postinst(version, "disabled");
    assert_eq!((rc, err.as_str()), (Some(0), review));
    assert!(calls().contains(&enable_all), "{}", calls());
    assert!(!mark.exists() && !state.exists());
    // dpkg-reconfigure afterwards: an upgrade again.
    let (rc, err) = postinst(version, "disabled");
    assert_eq!((rc, err.as_str()), (Some(0), not_enabled));
    assert!(!calls().contains("enable --now"));

    // A marker of another version is not used, is named, and is deleted.
    assert_eq!(postrm("remove"), (Some(0), String::new()));
    let (rc, err) = postinst("0.4.0", "disabled");
    assert_eq!(
        (rc, err),
        (Some(0), format!("{}{not_enabled}", not_using("0.4.0")))
    );
    assert!(!calls().contains("enable --now"));
    assert!(!mark.exists() && !state.exists());

    // Anything but the version and one newline is not a marker.
    let long = format!("1{}", "0".repeat(64));
    for bad in [
        String::new(),
        version.to_string(),
        format!("{version}\n\n"),
        format!("{version}\nx\n"),
        format!("{version}\r\n"),
        format!(" {version}\n"),
        format!("{version} \n"),
        format!("{version}\0\n"),
        format!("x{version}\n"),
        "0.5.0;reboot\n".to_string(),
        "0.5.0/../x\n".to_string(),
        "\n".to_string(),
        format!("{long}\n"),
    ] {
        marker(bad.as_bytes());
        let (rc, err) = postinst(version, "disabled");
        assert_eq!(
            (rc, err),
            (Some(0), format!("{}{not_enabled}", not_using(version))),
            "{bad:?}"
        );
        assert!(!calls().contains("enable --now"), "{bad:?}");
        assert!(!state.exists(), "{bad:?}");
    }
    // The longest version that is still one.
    let longest = format!("1{}", "0".repeat(63));
    marker(format!("{longest}\n").as_bytes());
    let (rc, err) = postinst(&longest, "disabled");
    assert_eq!((rc, err.as_str()), (Some(0), review));

    // A directory of another mode, or of another owner or group: the
    // marker is neither used nor deleted, and a remove does not write
    // one there.
    for m in [0o755, 0o750, 0o711, 0o1700, 0o2700] {
        fresh();
        marker(format!("{version}\n").as_bytes());
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(m)).unwrap();
        let (rc, err) = postinst(version, "disabled");
        assert_eq!(
            (rc, err),
            (Some(0), format!("{}{not_enabled}", not_using(version))),
            "{m:o}"
        );
        assert!(!calls().contains("enable --now"), "{m:o}");
        assert!(mark.is_file(), "{m:o}");
        std::fs::remove_file(&mark).unwrap();
        assert_eq!(postrm("remove"), (Some(0), could_not.clone()), "{m:o}");
        assert!(!mark.exists(), "{m:o}");
        // Purge leaves a directory it does not trust alone.
        std::fs::write(&mark, format!("{version}\n")).unwrap();
        assert_eq!(postrm("purge").0, Some(0));
        assert!(mark.is_file(), "{m:o}");
    }
    let (uid, gid) = (me.uid(), me.gid());
    for other in [format!("{}:{gid}", uid + 1), format!("{uid}:{}", gid + 1)] {
        fresh();
        marker(format!("{version}\n").as_bytes());
        let (rc, err) = postinst_with(&set_owner(POSTINST, &other), version, "disabled");
        assert_eq!(
            (rc, err),
            (Some(0), format!("{}{not_enabled}", not_using(version))),
            "{other}"
        );
        assert!(!calls().contains("enable --now"), "{other}");
        assert!(mark.is_file(), "{other}");
        std::fs::remove_file(&mark).unwrap();
        let src = set_version(&set_owner(POSTRM, &other), version);
        assert_eq!(postrm_with(&src, "remove"), (Some(0), could_not.clone()));
        assert!(!mark.exists(), "{other}");
    }

    // A postrm whose version was not filled in (or is not a plain one)
    // writes no marker and says so.
    for src in [
        set_owner(POSTRM, &owner),
        set_version(&set_owner(POSTRM, &owner), "0.5.0_x"),
        set_version(&set_owner(POSTRM, &owner), "v0.5.0"),
        set_version(&set_owner(POSTRM, &owner), &long),
    ] {
        fresh();
        assert_eq!(postrm_with(&src, "remove"), (Some(0), could_not.clone()));
        assert!(!mark.exists());
    }

    // Purge after remove deletes the marker and its directory; upgrade
    // leaves none.
    fresh();
    assert_eq!(postrm("remove").0, Some(0));
    assert!(mark.is_file());
    let (rc, _) = postrm("purge");
    assert_eq!(rc, Some(0));
    assert!(!mark.exists() && !state.exists());
    fresh();
    assert_eq!(postrm("upgrade"), (Some(0), String::new()));
    assert!(!state.exists());

    // A symlink in the marker's place is neither written through nor
    // read: the remove says so, and the configure is an upgrade.
    fresh();
    let elsewhere = base.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(elsewhere.join("removed"), format!("{version}\n")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &state).unwrap();
    assert_eq!(postrm("remove"), (Some(0), could_not.clone()));
    let (rc, err) = postinst(version, "disabled");
    assert_eq!(
        (rc, err),
        (Some(0), format!("{}{not_enabled}", not_using(version)))
    );
    assert!(!calls().contains("enable --now"));
    assert!(
        elsewhere.join("removed").is_file(),
        "not deleted through the link"
    );
    assert_eq!(postrm("purge").0, Some(0));
    assert!(elsewhere.join("removed").is_file());
    std::fs::remove_file(&state).unwrap();
    // A marker that is a symlink to a file is not a marker either.
    fresh();
    marker(b"");
    std::fs::remove_file(&mark).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("removed"), &mark).unwrap();
    let (rc, err) = postinst(version, "disabled");
    assert_eq!(
        (rc, err),
        (Some(0), format!("{}{not_enabled}", not_using(version)))
    );
    assert!(!calls().contains("enable --now"));
    assert!(elsewhere.join("removed").is_file());

    // A refused account stops the configure before any directory or
    // unit is touched, and keeps the marker for the configure that
    // follows the fix.
    fresh();
    assert_eq!(postrm("remove").0, Some(0));
    let g = GOOD_GROUP.replace("pezate:x:989:\n", "pezate:x:989:alice\n");
    std::fs::write(base.join("group"), g).unwrap();
    let (rc, err) = postinst(version, "disabled");
    assert_eq!(rc, Some(1));
    assert!(err.contains("pezate: not configuring:"), "{err}");
    assert!(!calls().contains("enable"), "{}", calls());
    assert!(!root.join("var/lib/pezate-runner/host_id").exists());
    assert!(mark.is_file());
    std::fs::write(base.join("group"), GOOD_GROUP).unwrap();
    let (rc, err) = postinst(version, "disabled");
    assert_eq!((rc, err.as_str()), (Some(0), review));
    assert!(calls().contains(&enable_all), "{}", calls());

    std::fs::remove_dir_all(&base).unwrap();
}

/// The postrm and the postinst read the marker with the same rules: the
/// same version check and the same trusted directory, the same owner,
/// and the same longest version; the postrm names the same units the
/// postinst enables on a first install.
#[test]
fn postrm_and_postinst_agree_on_the_marker() {
    for f in ["valid_version", "pkg_state_trusted"] {
        assert_eq!(sh_function(POSTRM, f), sh_function(POSTINST, f), "{f}");
    }
    for v in [
        "PKG_STATE_DIR",
        "REMOVED_MARK",
        "PKG_STATE_OWNER",
        "VERSION_MAX",
    ] {
        assert_eq!(sh_var(POSTRM, v), sh_var(POSTINST, v), "{v}");
    }
    assert_eq!(sh_var(POSTINST, "PKG_STATE_OWNER"), "0:0");
    assert_eq!(sh_var(POSTINST, "VERSION_MAX"), "64");
    assert_eq!(sh_var(POSTRM, "PKG_VERSION"), "@VERSION@");
    let units = sh_var(POSTINST, "UNITS_FIRST");
    assert!(POSTRM.contains(&format!("sudo systemctl enable --now {units}\" >&2")));
}

/// Runs the prerm's exec_busy with stat replaced by a function that
/// prints SIZE for %s, TS for the state file's %.9Y and TB for the
/// marker's, on a marker that holds "idle". Returns the answer and the
/// status.
fn run_exec_busy(dir: &Path, size: &str, ts: &str, tb: &str) -> (String, Option<i32>) {
    std::fs::write(dir.join("busy"), "idle\n").unwrap();
    std::fs::write(dir.join("state.json"), "{}").unwrap();
    let d = dir.display();
    let mut script = format!(
        "EXEC_DIR='{d}'\nEXEC_STATE='{d}/state.json'\nBUSY_MARKER='{d}/busy'\nEXEC_USER=pezate-exec\n"
    );
    script.push_str(
        r#"stat() {
    case $2 in
        %U) echo pezate-exec ;;
        %s) printf '%s\n' "$SIZE" ;;
        %.9Y) case $4 in *state.json) printf '%s\n' "$TS" ;; *) printf '%s\n' "$TB" ;; esac ;;
    esac
}
"#,
    );
    for f in ["stat_time", "newer_than", "exec_busy"] {
        script.push_str(&sh_function(PRERM, f));
    }
    script.push_str("exec_busy\n");
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(script)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("SIZE", size)
        .env("TS", ts)
        .env("TB", tb)
        .output()
        .unwrap();
    (
        String::from_utf8(out.stdout)
            .unwrap()
            .trim_end()
            .to_string(),
        out.status.code(),
    )
}

/// The prerm compares the marker's size and the two mtimes only as
/// plain decimal numbers (stat -c %s, and stat -c %.9Y: seconds, a dot,
/// nine digits). Anything else answers unknown, which refuses the
/// removal while the executor runs (fails closed), where test(1) would
/// otherwise fail the comparison and read the marker as current.
#[test]
fn prerm_fails_closed_on_stat_values_that_are_not_numbers() {
    let dir = std::env::temp_dir().join(format!("pezate-prerm-stat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |s: &str, ts: &str, tb: &str| run_exec_busy(&dir, s, ts, tb);
    let idle = ("idle".to_string(), Some(0));
    let older = ("unknown marker_older_than_state".to_string(), Some(2));

    // Numbers: the marker newer than or as new as the state is read.
    assert_eq!(run("5", "100.000000000", "100.000000001"), idle);
    assert_eq!(run("5", "100.000000001", "100.000000001"), idle);
    assert_eq!(run("5", "99.999999999", "100.000000000"), idle);
    assert_eq!(
        run("5", "1767225600.000000000", "1767225600.000000000"),
        idle
    );
    assert_eq!(run("5", "100.000000002", "100.000000001"), older);
    assert_eq!(run("5", "101.000000000", "100.999999999"), older);

    // Times that are not seconds, a dot and nine digits.
    for bad in [
        "",
        "abc",
        "100",
        "100.",
        ".000000000",
        "100.5",
        "100.0000000001",
        "-1.000000000",
        "+1.000000000",
        "1.000000000.0",
        "1e3.000000000",
        " 100.000000000",
        "100.000000000 ",
        "0x10.000000000",
        "1234567890123456.000000000",
        "100,000000000",
    ] {
        assert_eq!(run("5", bad, "100.000000000"), older, "state {bad:?}");
        assert_eq!(run("5", "100.000000000", bad), older, "marker {bad:?}");
    }

    // A size that is not a plain decimal number.
    for bad in ["", "abc", "5x", "-5", " 5", "5.0"] {
        assert_eq!(
            run(bad, "100.000000000", "100.000000001"),
            ("unknown marker_unreadable".to_string(), Some(2)),
            "{bad:?}"
        );
    }
    assert_eq!(
        run("12345678901", "100.000000000", "100.000000001"),
        ("unknown marker_invalid".to_string(), Some(2))
    );
    // Sizes that are numbers but not the line's.
    assert_eq!(
        run("6", "100.000000000", "100.000000001"),
        ("unknown marker_invalid".to_string(), Some(2))
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

/// Runs `fill_version` of build-test-deb.sh in sh on `script` (written
/// to a file in `dir`) with `version`. Returns the exit code and stdout.
fn run_fill_version(dir: &Path, script: &str, version: &str) -> (Option<i32>, String) {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let file = dir.join("postrm");
    std::fs::write(&file, script).unwrap();
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "{}fill_version \"$1\" \"$2\"\n",
            sh_function(BUILD, "fill_version")
        ))
        .arg("sh")
        .arg(version)
        .arg(&file)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

/// The package's postrm gets the version in its one line
/// PKG_VERSION=@VERSION@, so that its marker of a remove names the
/// removed version (packaging/README "Removal and purge"). A version
/// that is not plain, or longer than the postrm accepts, and a script
/// without exactly one such line stop the build.
#[test]
fn build_fills_the_postrm_version() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let code = sh_code(BUILD);
    assert!(code.contains(&"for s in postinst prerm; do"));
    assert!(code.contains(&r#"fill_version "$version" packaging/deb/postrm > "$tmp/postrm""#));
    assert!(code.contains(&r#"install -m 0755 "$tmp/postrm" "$root/DEBIAN/postrm""#));
    assert_eq!(sh_var(POSTRM, "VERSION_MAX"), "64");
    assert!(BUILD.contains(r#"[ "${#1}" -le 64 ]"#));

    let dir = std::env::temp_dir().join(format!("pezate-fill-version-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let longest = format!("1{}", "0".repeat(63));
    for v in [
        "0.5.1~test+20261204010101.g0123456789ab",
        "0.5.1~local20261125080000.g0123456789ab.dirty",
        "0.5.1-1~deb12.1",
        "1:0.5.0-1~ubuntu24.04.1",
        longest.as_str(),
    ] {
        let (rc, out) = run_fill_version(&dir, POSTRM, v);
        assert_eq!(rc, Some(0), "{v}");
        assert_eq!(
            out,
            POSTRM.replace("\nPKG_VERSION=@VERSION@\n", &format!("\nPKG_VERSION={v}\n")),
            "{v}"
        );
    }
    let long = format!("1{}", "0".repeat(64));
    for v in [
        "",
        "v0.5.1",
        "0.5.1|x",
        "0.5.1&",
        "0.5.1\\1",
        "0.5.1 x",
        "0.5.1\nx",
        "0.5.1_1",
        long.as_str(),
    ] {
        assert_eq!(run_fill_version(&dir, POSTRM, v).0, Some(1), "{v:?}");
    }
    for script in [
        "#!/bin/sh\nexit 0\n".to_string(),
        POSTRM.replace(
            "\nPKG_VERSION=@VERSION@\n",
            "\nPKG_VERSION=@VERSION@\nPKG_VERSION=@VERSION@\n",
        ),
        POSTRM.replace("\nPKG_VERSION=@VERSION@\n", "\n PKG_VERSION=@VERSION@\n"),
    ] {
        assert_eq!(run_fill_version(&dir, &script, "0.5.1").0, Some(1));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// dpkg gives each unpacked file to the user and group the data archive
/// names, which would be an existing account's when a name is a pezate
/// one, before the postinst checks the accounts. dpkg-deb
/// --root-owner-group writes root/root, and the build checks that every
/// entry is root/root by name and 0/0 by number (a stand-in dpkg-deb
/// prints a tar made with GNU tar). Skipped without GNU tar.
#[test]
fn build_refuses_data_not_owned_by_root() {
    const BUILD: &str = include_str!("../../../packaging/build-test-deb.sh");
    let code = sh_code(BUILD);
    let pack = code
        .iter()
        .position(|l| l.starts_with("dpkg-deb --root-owner-group "))
        .expect("dpkg-deb --root-owner-group");
    assert_eq!(code[pack + 1], r#"if ! check_data_owners "$deb"; then"#);
    assert!(code[pack + 2..pack + 6].contains(&r#"rm -f "$deb""#));
    assert!(code[pack + 2..pack + 6].contains(&"exit 1"));

    let gnu = std::process::Command::new("tar")
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("GNU tar"))
        .unwrap_or(false);
    if !gnu {
        return;
    }
    let dir = std::env::temp_dir().join(format!("pezate-data-owners-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let tree = dir.join("tree");
    std::fs::create_dir_all(tree.join("usr/bin")).unwrap();
    std::fs::write(tree.join("usr/bin/pezate"), "x").unwrap();
    let tmp = dir.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    stub(
        &bin,
        "dpkg-deb",
        "[ \"$1\" = --fsys-tarfile ] && cat \"$2\"\n",
    );
    let check = |owner: &str, group: &str| -> Option<i32> {
        let tar = dir.join("data.tar");
        let made = std::process::Command::new("tar")
            .arg("-cf")
            .arg(&tar)
            .arg(format!("--owner={owner}"))
            .arg(format!("--group={group}"))
            .arg("-C")
            .arg(&tree)
            .arg(".")
            .status()
            .unwrap();
        assert!(made.success());
        let script = format!(
            "tmp='{}'\n{}check_data_owners \"$1\"\n",
            tmp.display(),
            sh_function(BUILD, "check_data_owners")
        );
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .arg("sh")
            .arg(&tar)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        // The listing is not left behind.
        assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
        out.status.code()
    };
    assert_eq!(check("root:0", "root:0"), Some(0));
    for (owner, group) in [
        ("pezate:989", "pezate:989"),
        ("pezate-exec:0", "root:0"),
        ("root:0", "pezate-notify:0"),
        ("root:989", "root:0"),
        ("root:0", "root:986"),
    ] {
        assert_eq!(check(owner, group), Some(1), "{owner} {group}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
