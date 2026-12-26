// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The binary end to end with a real audit log, and the dependency rule:
//! nothing the collector links is a network client.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::process::Command;

use common::Dir;

/// The binary over the test's directories. The fixtures are the USN
/// database, so the setting `usn-db` is `on` here, by its environment
/// variable (an argument or a later `.env` wins over it); the default,
/// `off`, is tested with the variable removed.
fn command(d: &Dir) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pezated-collect"));
    c.env_clear()
        .env("PEZATE_COLLECT_USN_DB", "on")
        .arg("--input-dir")
        .arg(d.input())
        .arg("--feed-dir")
        .arg(d.feeds())
        .arg("--status-dir")
        .arg(d.status())
        .arg("--fetch-state-dir")
        .arg(d.fetch())
        .arg("--audit-log")
        .arg(d.0.join("audit.jsonl"))
        .arg("--audit-genesis")
        .arg(d.0.join("genesis"))
        .arg("--os-release-root")
        .arg(common::noble_root(&d.0))
        .arg("--os-release-owner")
        .arg(common::me().to_string())
        .arg("--distro-info-dir")
        .arg(common::fixture("distro-info"))
        .args(["--now", "2026-11-22T03:00:00Z"]);
    c
}

fn genesis(d: &Dir) -> String {
    pezated_collect::audit::read_genesis(&d.0.join("genesis")).unwrap()
}

fn events(d: &Dir) -> Vec<String> {
    let bytes = std::fs::read(d.0.join("audit.jsonl")).unwrap();
    pezate_auditlog::verify(&bytes, Some(&genesis(d))).unwrap();
    bytes
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| {
            let v: serde_json::Value = serde_json::from_slice(l).unwrap();
            let k = v["event"].as_str().unwrap().to_string();
            assert!(pezated_collect::event_kind::is_known(&k), "{k}");
            k
        })
        .collect()
}

#[test]
fn binary_writes_feed_and_audit_log() {
    let d = Dir::new("bin-ok");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    let out = command(&d).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(d.feeds().join("ubuntu-usn.json").is_file());
    assert_eq!(
        events(&d),
        [
            "audit_genesis_created",
            "collect_started",
            "source_read",
            "feed_written",
            "os_support_checked",
            "collect_status_written"
        ]
    );

    // A refused source: exit 2, the feed kept, the code logged.
    d.put("too-deep.json");
    let out = command(&d).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("too_deep"));
    assert_eq!(
        events(&d),
        [
            "audit_genesis_created",
            "collect_started",
            "source_read",
            "feed_written",
            "os_support_checked",
            "collect_status_written",
            "collect_started",
            "source_refused",
            "os_support_checked",
            "collect_status_written"
        ]
    );
}

/// The audit lines' `data` of the last run's `source_refused`.
fn last_refusal(d: &Dir) -> serde_json::Value {
    let bytes = std::fs::read(d.0.join("audit.jsonl")).unwrap();
    bytes
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice::<serde_json::Value>(l).unwrap())
        .rfind(|v| v["event"] == "source_refused")
        .unwrap()["data"]
        .clone()
}

/// The `last_result` of the one source in the status file.
fn last_result(d: &Dir) -> String {
    let bytes = std::fs::read(d.status().join("collect-status.json")).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    v["sources"][0]["last_result"].as_str().unwrap().to_string()
}

/// A USN database whose feed is over `MAX_FEED_BYTES`: one notice with
/// `MAX_RECORD_CVES` CVEs and enough binary packages that the CVE list,
/// copied into every record, makes the feed too large. The input itself
/// is small and within every reading limit.
fn oversized_usn() -> Vec<u8> {
    use pezate_plan_model::feed::{MAX_FEED_BYTES, MAX_RECORD_CVES};
    let cves: Vec<String> = (0..MAX_RECORD_CVES)
        .map(|i| format!("CVE-2026-{}", 100_000 + i))
        .collect();
    // Each record holds the CVE list (about 18 bytes a CVE); 10% over.
    let per_record = MAX_RECORD_CVES * 18;
    let packages = MAX_FEED_BYTES / per_record * 11 / 10;
    assert!(packages <= pezated_collect::usn::MAX_BINARIES);
    let binaries: serde_json::Map<String, serde_json::Value> = (0..packages)
        .map(|i| {
            (
                format!("pkg{i:05}"),
                serde_json::json!({"pocket": "security", "version": "1.0-1ubuntu0.1"}),
            )
        })
        .collect();
    let db = serde_json::json!({
        "USN-9000-1": {
            "id": "USN-9000-1",
            "cves": cves,
            "timestamp": 1792454400,
            "title": "Synthetic notice whose feed is over the feed size limit",
            "releases": {"noble": {"binaries": binaries}}
        }
    });
    serde_json::to_vec(&db).unwrap()
}

/// A feed over the size limit is a refusal of the data, not a failure:
/// exit 2, the old feed kept, `source_refused` with `too_large` in the
/// audit log and as the status file's `last_result`.
#[test]
fn binary_refuses_an_oversized_feed_with_status_2() {
    let d = Dir::new("bin-too-large");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    assert!(command(&d).output().unwrap().status.success());
    let before = std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap();

    std::fs::write(d.input().join("ubuntu-usn.json"), oversized_usn()).unwrap();
    d.fetch_record("2026-11-22T03:00:00Z");
    let out = command(&d).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("ubuntu-usn: refused: too_large"), "{err}");
    assert_eq!(
        std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
        before,
        "the old feed is kept"
    );
    assert!(!d.feeds().join(".os-support.json.tmp").exists());
    assert!(!d.status().join(".collect-status.json.tmp").exists());
    assert_eq!(
        events(&d)[6..],
        [
            "collect_started",
            "source_read",
            "source_refused",
            "os_support_checked",
            "collect_status_written"
        ]
    );
    let refusal = last_refusal(&d);
    assert_eq!(refusal["source"], "ubuntu-usn");
    assert_eq!(refusal["code"], "too_large");
    assert!(refusal.get("error").is_none());
    let input = std::fs::read(d.input().join("ubuntu-usn.json")).unwrap();
    assert_eq!(
        refusal["sha256"],
        pezate_plan_model::hash_bytes(&input).as_str()
    );
    assert_eq!(last_result(&d), "too_large");
}

/// A feed directory that cannot be written to is a failure on this host:
/// exit 1, `feed_failed`, the old feed kept.
#[test]
fn binary_fails_with_status_1_when_the_feed_cannot_be_written() {
    if common::me() == 0 {
        // root writes through the mode bits; nothing to check.
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let d = Dir::new("bin-feed-unwritable");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    assert!(command(&d).output().unwrap().status.success());
    let before = std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap();
    let perm = std::fs::metadata(d.feeds()).unwrap().permissions();
    std::fs::set_permissions(d.feeds(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let out = command(&d).output().unwrap();
    std::fs::set_permissions(d.feeds(), perm).unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    // The OS support fact cannot be written either, which ends the run.
    assert!(err.contains("tmp_failed"), "{err}");
    assert_eq!(
        std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
        before
    );
    // The feed's `feed_failed`, then the OS support fact's.
    assert_eq!(
        events(&d)[6..],
        [
            "collect_started",
            "source_read",
            "feed_failed",
            "feed_failed"
        ]
    );
    let bytes = std::fs::read(d.0.join("audit.jsonl")).unwrap();
    let line = bytes
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .nth(8)
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(line).unwrap();
    assert_eq!(
        v["data"],
        serde_json::json!({"source": "ubuntu-usn", "code": "tmp_failed"})
    );
}

/// The first start creates the genesis and logs it first; a second start
/// keeps it and continues the chain.
#[test]
fn binary_creates_genesis_on_first_start_only() {
    let d = Dir::new("bin-genesis");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    assert!(!d.0.join("genesis").exists());
    let out = command(&d).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let g = genesis(&d);
    assert!(pezate_plan_model::is_sha256(&g), "{g}");
    assert_ne!(g, format!("sha256:{}", "0".repeat(64)));
    let bytes = std::fs::read(d.0.join("audit.jsonl")).unwrap();
    let first: serde_json::Value =
        serde_json::from_slice(bytes.split(|&b| b == b'\n').next().unwrap()).unwrap();
    assert_eq!(first["event"], "audit_genesis_created");
    assert_eq!(first["prev"], g.as_str());
    assert_eq!(first["data"]["genesis"], g.as_str());

    let out = command(&d).output().unwrap();
    assert!(out.status.success());
    assert_eq!(genesis(&d), g, "the second start keeps the genesis");
    let ev = events(&d);
    assert_eq!(
        ev.iter().filter(|e| *e == "audit_genesis_created").count(),
        1
    );
    assert_eq!(ev.len(), 11);

    // Another directory gets another genesis.
    let d2 = Dir::new("bin-genesis-2");
    d2.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    assert!(command(&d2).output().unwrap().status.success());
    assert_ne!(genesis(&d2), g);
}

/// A deleted log must not start a new chain: the genesis alone is refused,
/// and so is the log alone. Nothing is created or changed.
#[test]
fn binary_refuses_log_or_genesis_alone() {
    let d = Dir::new("bin-missing");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    assert!(command(&d).output().unwrap().status.success());
    let g = genesis(&d);
    let log = d.0.join("audit.jsonl");
    let saved = std::fs::read(&log).unwrap();

    std::fs::remove_file(&log).unwrap();
    let out = command(&d).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("log_missing"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!log.exists(), "no new log");
    assert_eq!(genesis(&d), g);

    // An empty log with the genesis is a cut log too.
    std::fs::write(&log, b"").unwrap();
    std::fs::set_permissions(&log, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let out = command(&d).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("log_missing"));

    std::fs::write(&log, &saved).unwrap();
    std::fs::remove_file(d.0.join("genesis")).unwrap();
    let out = command(&d).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("genesis_missing"));
    assert!(!d.0.join("genesis").exists(), "no new genesis");
    assert_eq!(std::fs::read(&log).unwrap(), saved);
    assert!(!d.feeds().join(".os-support.json.tmp").exists());
    assert!(!d.status().join(".collect-status.json.tmp").exists());
}

/// Under systemd every append is followed by the log head on stderr.
#[test]
fn binary_copies_the_log_head_to_the_journal() {
    let d = Dir::new("bin-journal");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    let out = command(&d).env("JOURNAL_STREAM", "1:1").output().unwrap();
    assert!(out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    let heads: Vec<&str> = err
        .lines()
        .filter(|l| l.starts_with("<6>pezated-collect audit_head "))
        .collect();
    assert_eq!(heads.len(), 6, "{err}");
    assert!(
        heads[0].starts_with("<6>pezated-collect audit_head file=audit.jsonl seq=0 hash=sha256:")
    );
    assert!(heads[0].ends_with(" event=audit_genesis_created"));
    // The last head is the last line's hash.
    let bytes = std::fs::read(d.0.join("audit.jsonl")).unwrap();
    let s = pezate_auditlog::verify(&bytes, Some(&genesis(&d))).unwrap();
    let last = s.last_hash.unwrap();
    assert_eq!(
        heads[5],
        format!(
            "<6>pezated-collect audit_head file=audit.jsonl seq=5 hash={last} event=collect_status_written"
        )
    );

    // Supported: no warning.
    assert!(!err.contains("os_support status="), "{err}");

    // Without JOURNAL_STREAM there is no such line.
    let out = command(&d).output().unwrap();
    assert!(!String::from_utf8_lossy(&out.stderr).contains("audit_head"));
}

#[test]
fn binary_needs_input_dir() {
    let d = Dir::new("bin-args");
    let out = command(&d)
        .env_clear()
        .args(["--input-dir"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let out = Command::new(env!("CARGO_BIN_EXE_pezated-collect"))
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--input-dir is required"));
}

/// Walk the resolved dependency graph from `pezated-collect` (`cargo
/// metadata`, all features, every target; normal and build dependencies,
/// as the installed program is built from them) and refuse any HTTP, TLS
/// or async network crate. Dev-dependencies are not followed: the
/// collector's tests use the planner, which links the HTTPS client, but
/// the collector itself never does.
#[test]
fn links_no_network_client() {
    const FORBIDDEN: &[&str] = &[
        "attohttpc",
        "curl",
        "curl-sys",
        "h2",
        "http",
        "hyper",
        "isahc",
        "mio",
        "native-tls",
        "openssl",
        "openssl-sys",
        "reqwest",
        "rustls",
        "socket2",
        "tokio",
        "ureq",
        "webpki",
    ];
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--all-features",
            "--locked",
            "--offline",
        ])
        .arg("--manifest-path")
        .arg(&manifest)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut name_of = std::collections::BTreeMap::<String, String>::new();
    for p in v["packages"].as_array().unwrap() {
        name_of.insert(
            p["id"].as_str().unwrap().to_string(),
            p["name"].as_str().unwrap().to_string(),
        );
    }
    let mut deps = std::collections::BTreeMap::<String, Vec<String>>::new();
    for n in v["resolve"]["nodes"].as_array().unwrap() {
        let list = n["deps"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| {
                // `kind` is null for a normal dependency, "build" or "dev"
                // otherwise.
                d["dep_kinds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|k| k["kind"].is_null() || k["kind"] == "build")
            })
            .map(|d| d["pkg"].as_str().unwrap().to_string())
            .collect();
        deps.insert(n["id"].as_str().unwrap().to_string(), list);
    }
    let ids_of = |name: &str| -> Vec<String> {
        name_of
            .iter()
            .filter(|(_, n)| n.as_str() == name)
            .map(|(id, _)| id.clone())
            .collect()
    };
    let walk = |name: &str| -> std::collections::BTreeSet<String> {
        let mut seen = std::collections::BTreeSet::new();
        let mut todo = ids_of(name);
        assert_eq!(todo.len(), 1, "{name} is not exactly one package");
        let mut names = std::collections::BTreeSet::new();
        while let Some(id) = todo.pop() {
            if !seen.insert(id.clone()) {
                continue;
            }
            names.insert(name_of[&id].clone());
            todo.extend(deps.get(&id).cloned().unwrap_or_default());
        }
        names
    };
    let seen = walk("pezated-collect");
    for n in &seen {
        assert!(
            !FORBIDDEN.contains(&n.as_str()),
            "pezated-collect depends on {n}"
        );
    }
    assert!(
        seen.contains("pezate-plan-model") && seen.len() > 5,
        "{seen:?}"
    );
    // The walk sees a network client where there is one, so it cannot
    // pass by finding nothing: the planner links openssl.
    assert!(walk("pezated-plan").contains("openssl"));
    // And it does not follow dev-dependencies.
    assert!(!seen.contains("pezated-plan"), "{seen:?}");
}

/// The dependency walk cannot see the standard library's sockets, so the
/// collector's own source must not name them either. (The systemd unit
/// also takes the network away: `PrivateNetwork=yes`.)
#[test]
fn source_uses_no_std_sockets() {
    const FORBIDDEN: &[&str] = &[
        "std::net",
        "TcpStream",
        "TcpListener",
        "UdpSocket",
        "ToSocketAddrs",
    ];
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut files = 0;
    let mut todo = vec![std::path::PathBuf::from(src)];
    while let Some(p) = todo.pop() {
        for e in std::fs::read_dir(&p).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                todo.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            files += 1;
            for word in FORBIDDEN {
                assert!(!text.contains(word), "{} names {word}", path.display());
            }
        }
    }
    assert!(files >= 6, "{files}");
}

#[test]
fn log_missing_tells_how_to_repair() {
    assert!(pezated_collect::audit::LOG_MISSING_HINT.contains("removing the genesis"));
    assert!(pezated_collect::audit::LOG_MISSING_HINT.is_ascii());
}

/// A first start leaves the genesis and the audit log readable by the
/// collector alone (0600), and the feed readable by its group (0640), so
/// the planner in that group reads the feed and nothing else.
#[test]
fn binary_first_start_file_modes() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    let d = Dir::new("bin-modes");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    let out = command(&d).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mode(&d.0.join("genesis")), 0o600);
    assert_eq!(mode(&d.0.join("audit.jsonl")), 0o600);
    assert_eq!(mode(&d.feeds().join("ubuntu-usn.json")), 0o640);
    assert_eq!(mode(&d.feeds().join("os-support.json")), 0o640);
    assert_eq!(pezated_collect::audit::AUDIT_FILE_MODE, 0o600);
    assert_eq!(pezated_collect::write::FEED_MODE, 0o640);
}

/// The OS support fact on every run: supported writes no warning; near
/// the end one warning line goes to stderr, with the journal priority
/// under systemd; a missing table is `unknown` and the run still succeeds.
#[test]
fn binary_writes_os_support_and_warns() {
    let d = Dir::new("bin-os");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    let out = command(&d).output().unwrap();
    assert!(out.status.success());
    let fact = std::fs::read(d.feeds().join("os-support.json")).unwrap();
    let fact = pezate_plan_model::os_support::OsSupport::parse(&fact).unwrap();
    assert_eq!(
        (
            fact.status.as_str(),
            fact.release.as_deref(),
            fact.checked.as_str()
        ),
        ("supported", Some("noble"), "2026-11-22")
    );

    // 2029-04-01 is within the default 90 days of 2029-05-31.
    let out = command(&d)
        .args(["--now", "2029-04-01T00:00:00Z"])
        .env("JOURNAL_STREAM", "1:1")
        .output()
        .unwrap();
    assert!(out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    let warn: Vec<&str> = err.lines().filter(|l| l.contains(" os_support ")).collect();
    assert_eq!(
        warn,
        ["<4>pezated-collect os_support status=ending_soon os=ubuntu release=noble eol=2029-05-31"],
        "{err}"
    );

    let out = command(&d)
        .args(["--now", "2029-06-01T00:00:00Z"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr)
        .contains("pezated-collect os_support status=ended os=ubuntu"));

    let out = command(&d)
        .arg("--distro-info-dir")
        .arg(d.0.join("none"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("os_support status="));
    let fact = std::fs::read(d.feeds().join("os-support.json")).unwrap();
    let fact = pezate_plan_model::os_support::OsSupport::parse(&fact).unwrap();
    assert_eq!(
        (fact.status.as_str(), fact.reason.as_deref()),
        ("unknown", Some("table_missing"))
    );
    let bytes = std::fs::read(d.0.join("audit.jsonl")).unwrap();
    let last: serde_json::Value = serde_json::from_slice(
        bytes
            .split(|&b| b == b'\n')
            .rfind(|l| l.windows(18).any(|w| w == b"os_support_checked"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(last["event"], "os_support_checked");
    assert_eq!(last["data"]["status"], "unknown");
    assert_eq!(last["data"]["reason"], "table_missing");
    assert_eq!(last["data"]["file"], "os-support.json");
}

/// `--warn-days` (or its environment variable) sets the window; a value
/// outside 1 to 730 is a setup error.
#[test]
fn binary_warn_days_setting() {
    let d = Dir::new("bin-warn");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    // 2029-03-01 is 91 days before 2029-05-31: outside the default 90.
    let at = ["--now", "2029-03-01T00:00:00Z"];
    let out = command(&d).args(at).output().unwrap();
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("os_support status="));
    let out = command(&d)
        .args(at)
        .args(["--warn-days", "91"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("os_support status=ending_soon"));
    let out = command(&d)
        .args(at)
        .env("PEZATE_COLLECT_WARN_DAYS", "120")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("os_support status=ending_soon"));
    let bytes = std::fs::read(d.0.join("audit.jsonl")).unwrap();
    let last: serde_json::Value = serde_json::from_slice(
        bytes
            .split(|&b| b == b'\n')
            .rfind(|l| l.windows(18).any(|w| w == b"os_support_checked"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(last["data"]["warn_days"], 120);

    let before = std::fs::read(d.0.join("audit.jsonl")).unwrap();
    for bad in ["0", "731", "-1", "+5", "", "9x", "99999"] {
        let out = command(&d).args(["--warn-days", bad]).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{bad:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--warn-days must be"),
            "{bad:?}"
        );
    }
    let out = command(&d)
        .env("PEZATE_COLLECT_WARN_DAYS", "1000")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    // Refused before the audit log is opened: nothing is written.
    assert_eq!(std::fs::read(d.0.join("audit.jsonl")).unwrap(), before);
    for ok in ["1", "730"] {
        assert!(command(&d)
            .args(["--warn-days", ok])
            .output()
            .unwrap()
            .status
            .success());
    }
}

/// `--usn-db off` (or its environment variable, or no setting at all:
/// `off` is the default) never reads the USN database: with no OSV input
/// the run is refused (exit 2) with the OSV input's code and says which
/// input; a value other than `on` or `off` is a setup error before the
/// audit log is opened.
#[test]
fn binary_usn_db_setting() {
    let d = Dir::new("bin-usn-db");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    assert!(command(&d).output().unwrap().status.success());
    let feed = std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap();
    for off in [
        command(&d).args(["--usn-db", "off"]).output().unwrap(),
        command(&d)
            .env("PEZATE_COLLECT_USN_DB", "off")
            .output()
            .unwrap(),
        command(&d)
            .env_remove("PEZATE_COLLECT_USN_DB")
            .output()
            .unwrap(),
    ] {
        assert_eq!(off.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&off.stderr)
                .contains("ubuntu-usn: refused: fetch_manifest_missing (input ubuntu-osv)"),
            "{}",
            String::from_utf8_lossy(&off.stderr)
        );
        assert_eq!(
            std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
            feed
        );
    }
    let ev = events(&d);
    assert!(!ev[ev.len() - 4..].contains(&"source_read".to_string()));
    let before = std::fs::read(d.0.join("audit.jsonl")).unwrap();
    for bad in ["", "On", "OFF", "yes", "off "] {
        let out = command(&d).args(["--usn-db", bad]).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{bad:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--usn-db must be on or off"));
    }
    assert_eq!(std::fs::read(d.0.join("audit.jsonl")).unwrap(), before);
    assert!(command(&d)
        .args(["--usn-db", "on"])
        .output()
        .unwrap()
        .status
        .success());
}

/// The host's release is read first: an unknown codename is a
/// refusal of the data (exit 2, `release_unknown`), an os-release that
/// cannot be used is a fault of the host (exit 1).
/// Neither writes a feed; both still write the OS support fact and the
/// status file, which names the code.
#[test]
fn binary_exit_status_for_the_host_release() {
    let d = Dir::new("bin-release");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    assert!(command(&d).output().unwrap().status.success());
    let feed = std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap();
    let root = |name: &str, bytes: &[u8]| {
        let r = d.0.join(name);
        std::fs::create_dir_all(&r).unwrap();
        common::os_root(&r, bytes)
    };
    let cases: [(&str, &[u8], i32, &str); 4] = [
        (
            "zesty",
            b"ID=ubuntu\nVERSION_CODENAME=zesty\n",
            2,
            "release_unknown",
        ),
        ("none", b"ID=ubuntu\n", 2, "release_unknown"),
        (
            "broken",
            b"ID=ubuntu\nVERSION_CODENAME=noble\nVERSION_CODENAME=jammy\n",
            1,
            "os_release_malformed",
        ),
        ("missing", b"", 1, "os_release_missing"),
    ];
    for (name, bytes, code, result) in cases {
        let r = root(name, bytes);
        if name == "missing" {
            std::fs::remove_file(r.join("etc/os-release")).unwrap();
        }
        let out = command(&d)
            .arg("--os-release-root")
            .arg(&r)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{name}: {err}");
        assert!(err.contains(result), "{name}: {err}");
        assert_eq!(
            std::fs::read(d.feeds().join("ubuntu-usn.json")).unwrap(),
            feed,
            "{name}"
        );
        assert_eq!(last_result(&d), result, "{name}");
        let ev = events(&d);
        assert_eq!(
            ev[ev.len() - 4..],
            [
                "collect_started",
                "release_refused",
                "os_support_checked",
                "collect_status_written"
            ],
            "{name}"
        );
    }
    // Back on noble: written again.
    assert!(command(&d).output().unwrap().status.success());
    assert_eq!(last_result(&d), "written");
}

/// Every file a run may change, with its bytes (`None` when missing):
/// the audit log and genesis, the feeds and their temporary files, the
/// status file.
fn snapshot(d: &Dir) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
    let mut paths = vec![
        d.0.join("audit.jsonl"),
        d.0.join("genesis"),
        d.status().join("collect-status.json"),
    ];
    let mut names: Vec<_> = std::fs::read_dir(d.feeds())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    names.sort();
    paths.extend(names);
    paths
        .into_iter()
        .map(|p| {
            let b = std::fs::read(&p).ok();
            (p, b)
        })
        .collect()
}

/// A run while another holds `collect.lock` (here the test, through its
/// own open file) changes nothing: no feed, no removal of a leftover
/// temporary file, no audit line, the status file unchanged; it prints
/// the fixed line and exits 3. Once the lock is let go, a run takes it
/// and lets it go again.
#[test]
fn binary_does_nothing_while_another_run_holds_the_lock() {
    use pezated_collect::lock::{self, Lock};
    use std::os::unix::fs::PermissionsExt;

    // The first run of all, busy: not even the genesis is made.
    let d = Dir::new("bin-lock-first");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    let held = lock::take(&d.0, common::me()).unwrap();
    assert!(matches!(held, Lock::Held(_)));
    let out = command(&d).output().unwrap();
    assert_eq!(out.status.code(), Some(i32::from(lock::EXIT_BUSY)));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!("{}\n", lock::BUSY_LINE)
    );
    assert!(out.stdout.is_empty());
    assert!(!d.0.join("audit.jsonl").exists());
    assert!(!d.0.join("genesis").exists());
    assert!(!d.feeds().join("ubuntu-usn.json").exists());
    assert!(!d.status().join("collect-status.json").exists());
    drop(held);

    // After a normal run: a source that would be refused (a new audit
    // line, a new status file), and a leftover temporary file that a run
    // would remove.
    let d = Dir::new("bin-lock");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    let out = command(&d).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The run took the lock (the file is there, 0600) and let it go.
    let mode = std::fs::metadata(d.0.join(lock::LOCK_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, lock::LOCK_MODE);
    let held = lock::take(&d.0, common::me()).unwrap();
    assert!(matches!(held, Lock::Held(_)));
    d.put("too-deep.json");
    // Every run writes the OS support fact and the status file.
    std::fs::write(d.feeds().join(".os-support.json.tmp"), b"another run's").unwrap();
    std::fs::write(d.status().join(".collect-status.json.tmp"), b"another").unwrap();
    let before = snapshot(&d);
    let tmp_status = std::fs::read(d.status().join(".collect-status.json.tmp")).unwrap();
    let out = command(&d)
        .args(["--now", "2026-11-23T03:00:00Z"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(i32::from(lock::EXIT_BUSY)));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!("{}\n", lock::BUSY_LINE)
    );
    assert_eq!(snapshot(&d), before);
    assert_eq!(
        std::fs::read(d.status().join(".collect-status.json.tmp")).unwrap(),
        tmp_status
    );
    assert_eq!(events(&d).len(), 6);
    drop(held);

    // Let go: the next run goes on, refuses the source (exit 2), removes
    // the leftover temporary file and lets go of the lock again.
    let out = command(&d)
        .args(["--now", "2026-11-23T03:00:00Z"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!d.feeds().join(".os-support.json.tmp").exists());
    assert!(!d.status().join(".collect-status.json.tmp").exists());
    assert_eq!(events(&d).len(), 10);
    assert!(matches!(
        lock::take(&d.0, common::me()).unwrap(),
        Lock::Held(_)
    ));
}

/// A state directory others can write is refused before anything is
/// opened: exit 1, no audit log.
#[test]
fn binary_refuses_a_state_directory_others_can_write() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dir::new("bin-lock-dir");
    d.fetched("ubuntu-usn.json", "2026-11-22T03:00:00Z");
    std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o777)).unwrap();
    let out = command(&d).output().unwrap();
    std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("state directory"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("dir_writable"));
    assert!(!d.0.join("audit.jsonl").exists());
    assert!(!d.0.join(pezated_collect::lock::LOCK_FILE).exists());
}
