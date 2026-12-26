// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The recorded model answer of the VM scenario
//! `s02-ub24-os-nginx-default-upgrade-rollback`, filled in the way
//! `ci/scenarios/lib/guest.sh` fills it, must still be accepted by the
//! current planner. A change of the procedure format then fails here, in a
//! unit test, and not first on a VM.
//!
//! The run follows `phase_plan` of guest.sh: the collector's feed made from
//! the scenario's `ubuntu-usn.json`, a `--write-request` run with the plan
//! id only, the template filled under the request's key, then a normal run
//! with the request's `created_at` as `--now` and the same plan id.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pezate_ipc::{Empty, PlanRequest};
use pezate_plan_model::collect_status::{CollectStatus, COLLECT_STATUS_SCHEMA};
use pezate_plan_model::feed::{Feed, FeedRecord, FEED_SCHEMA, UBUNTU_USN};

const CASE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../ci/scenarios/cases/s02-ub24-os-nginx-default-upgrade-rollback"
);
/// guest.sh: `PLAN_ID=pp-20261122-0001`.
const PLAN_ID: &str = "pp-20261122-0001";
const HOST: &str = "0123456789abcdef0123456789abcdef";
/// nginx as on an Ubuntu 24.04 image (synthetic; the guest reads the real
/// one from dpkg), and the modified test build the scenario offers, with
/// the `+pezatetest1` suffix the scenario README describes.
const FROM: &str = "1.24.0-2ubuntu7.5";
const TO: &str = "1.24.0-2ubuntu7.5+pezatetest1";

/// The scenario's package database: nginx at the old version, with the
/// packages it comes with.
const DPKG_STATUS: &str = "\
Package: nginx
Status: install ok installed
Architecture: amd64
Version: 1.24.0-2ubuntu7.5
Description: synthetic test entry

Package: nginx-common
Status: install ok installed
Architecture: all
Version: 1.24.0-2ubuntu7.5

Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.39-0ubuntu8.6
";

fn case(name: &str) -> PathBuf {
    Path::new(CASE).join(name)
}

fn my_uid() -> u32 {
    std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap())
}

fn text(o: &Output) -> String {
    format!(
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// `YYYY-MM-DD` and `HH:MM:SS` for seconds since 1970 (Howard Hinnant's
/// civil-from-days).
fn civil(secs: i64) -> (String, String) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        format!("{y:04}-{m:02}-{d:02}"),
        format!("{:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60),
    )
}

fn timestamp(secs: i64) -> String {
    let (d, t) = civil(secs);
    format!("{d}T{t}Z")
}

/// Seconds since 1970 for `YYYY-MM-DDTHH:MM:SSZ`.
fn parse_time(s: &str) -> i64 {
    assert_eq!(s.len(), 20, "{s}");
    let n = |r: std::ops::Range<usize>| s[r].parse::<i64>().unwrap();
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    let (hh, mm, ss) = (n(11..13), n(14..16), n(17..19));
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss
}

fn clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .try_into()
        .unwrap()
}

/// What `fill` in guest.sh substitutes (`TARGET_PACKAGE=nginx`).
#[derive(Default)]
struct Fill {
    now: String,
    expires: String,
    host_id: String,
    inventory_hash: String,
}

/// `fill` of guest.sh: the same placeholders, by plain text replacement.
fn fill(template: &str, f: &Fill) -> String {
    template
        .replace("@FROM:nginx@", FROM)
        .replace("@TO:nginx@", TO)
        .replace("@NOW@", &f.now)
        .replace("@EXPIRES@", &f.expires)
        .replace("@HOST_ID@", &f.host_id)
        .replace("@PLAN_ID@", PLAN_ID)
        .replace("@INVENTORY_HASH@", &f.inventory_hash)
}

/// What the collector writes for the filled notices (`usn::normalise`):
/// one record per notice, release and binary package, sorted by release,
/// package and id, the notice's timestamp as a UTC date, and the SHA-256
/// of the input file.
fn feed_from_usn(usn: &[u8]) -> Vec<u8> {
    let doc: serde_json::Value = serde_json::from_slice(usn).unwrap();
    let mut records = Vec::new();
    for (key, n) in doc.as_object().unwrap() {
        let mut cves: Vec<String> = n["cves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        cves.sort();
        cves.dedup();
        let (published, _) = civil(n["timestamp"].as_i64().unwrap());
        for (release, r) in n["releases"].as_object().unwrap() {
            for (package, b) in r["binaries"].as_object().unwrap() {
                records.push(FeedRecord {
                    id: key.clone(),
                    published: published.clone(),
                    cves: cves.clone(),
                    release: release.clone(),
                    package: package.clone(),
                    fixed: b["version"].as_str().unwrap().to_string(),
                });
            }
        }
    }
    records.sort_by(|a, b| (&a.release, &a.package, &a.id).cmp(&(&b.release, &b.package, &b.id)));
    Feed {
        schema: FEED_SCHEMA.into(),
        source: UBUNTU_USN.into(),
        input_sha256: pezate_plan_model::hash_bytes(usn),
        records,
    }
    .encode(pezate_pkgver::Format::Deb)
    .unwrap()
}

fn put(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("pezated-plan-s02-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["rec", "out", "status", "feeds"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
            // Set whatever the umask: the planner refuses these when group
            // or others can write them.
            std::fs::set_permissions(dir.join(d), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(dir.join("feeds"), std::fs::Permissions::from_mode(0o750))
            .unwrap();
        put(&dir.join("host_id"), format!("{HOST}\n").as_bytes(), 0o644);
        // No genesis and no audit log: the first run creates both.
        put(&dir.join("dpkg-status"), DPKG_STATUS.as_bytes(), 0o644);
        std::fs::create_dir_all(dir.join("os-root/etc")).unwrap();
        put(
            &dir.join("os-root/etc/os-release"),
            b"NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
            0o644,
        );
        Env { dir }
    }

    /// The planner as its shipped unit runs it (`--feed-dir`, the release
    /// from os-release), with this test's paths and owners.
    fn planner(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_pezated-plan"));
        let d = &self.dir;
        c.env_clear()
            .current_dir(d)
            .arg("--config")
            .arg(case("pezate.toml"))
            .arg("--dpkg-status")
            .arg(d.join("dpkg-status"))
            .arg("--osrelease")
            .arg(d.join("no-osrelease"))
            .arg("--feed-dir")
            .arg(d.join("feeds"))
            .arg("--feed-owner")
            .arg(my_uid().to_string())
            .arg("--os-release-root")
            .arg(d.join("os-root"))
            .arg("--os-release-owner")
            .arg(my_uid().to_string())
            .arg("--collect-status")
            .arg(d.join("collect-status.json"))
            .arg("--host-id")
            .arg(d.join("host_id"))
            .arg("--host-id-owner")
            .arg(my_uid().to_string())
            .arg("--audit-log")
            .arg(d.join("audit.jsonl"))
            .arg("--audit-genesis")
            .arg(d.join("genesis"))
            .arg("--status-dir")
            .arg(d.join("status"))
            .arg("--scan-summary")
            .arg(d.join("scan").join("scan-summary.json"))
            .arg("--scan-owner")
            .arg(my_uid().to_string())
            .env("PEZATE_PLAN_PLAN_ID", PLAN_ID);
        c
    }

    fn events(&self) -> Vec<String> {
        let log = std::fs::read(self.dir.join("audit.jsonl")).unwrap();
        log.split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| {
                let v: serde_json::Value = serde_json::from_slice(l).unwrap();
                v["event"].as_str().unwrap().to_string()
            })
            .collect()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn scenario_s02_recorded_answer_is_accepted() {
    let env = Env::new();
    let d = env.dir.clone();

    // prepare: the collector's feed from the filled notices, and its
    // status file, fresh.
    let usn = fill(
        &std::fs::read_to_string(case("ubuntu-usn.json")).unwrap(),
        &Fill::default(),
    );
    assert!(!usn.contains('@'), "unfilled placeholder in the notices");
    put(
        &d.join("feeds").join("ubuntu-usn.json"),
        &feed_from_usn(usn.as_bytes()),
        0o640,
    );
    let collected = timestamp(clock());
    // From JSON, so optional fields added to the status format later keep
    // their defaults here.
    let status: CollectStatus = serde_json::from_value(serde_json::json!({
        "schema": COLLECT_STATUS_SCHEMA,
        "written": collected,
        "sources": [{
            "source": UBUNTU_USN,
            "last_attempt": collected,
            "last_success": collected,
            "last_result": "written",
            "records": 1,
            "newest_published": null,
        }],
    }))
    .unwrap();
    put(
        &d.join("collect-status.json"),
        &status.encode().unwrap(),
        0o644,
    );

    // plan, first run: the request, from the clock, with the plan id.
    let req_path = d.join("request.json");
    let out = env
        .planner()
        .env("PEZATE_PLAN_WRITE_REQUEST", &req_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "write-request: {}", text(&out));
    let req: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&req_path).unwrap()).unwrap();
    let now = req["created_at"].as_str().unwrap().to_string();
    let key = req["request_key"].as_str().unwrap().to_string();
    assert!(!key.is_empty() && key.bytes().all(|b| b.is_ascii_hexdigit()));
    let filled = Fill {
        expires: timestamp(parse_time(&now) + 24 * 3600),
        now: now.clone(),
        host_id: HOST.into(),
        inventory_hash: req["inventory_hash"].as_str().unwrap().to_string(),
    };
    let recording = fill(
        &std::fs::read_to_string(case("answer.tmpl.json")).unwrap(),
        &filled,
    );
    assert!(
        !recording.contains('@'),
        "unfilled placeholder in the answer"
    );
    put(
        &d.join("rec").join(format!("{key}.json")),
        recording.as_bytes(),
        0o644,
    );

    // plan, second run: the recording found, the plan submitted to a
    // stand-in for the executor.
    std::env::set_current_dir(&d).unwrap();
    let listener = UnixListener::bind("plan.sock").unwrap();
    let executor = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut line = Vec::new();
        BufReader::new(&mut s).read_until(b'\n', &mut line).unwrap();
        let req: PlanRequest = pezate_ipc::parse_request(&line).unwrap();
        s.write_all(&pezate_ipc::encode_ok(Empty {}).unwrap())
            .unwrap();
        req
    });
    let out = env
        .planner()
        .env("PEZATE_PLAN_RECORDINGS", d.join("rec"))
        .env("PEZATE_PLAN_NOW", &now)
        .arg("--out-dir")
        .arg(d.join("out"))
        .arg("--socket")
        .arg("plan.sock")
        .output()
        .unwrap();
    let refused = std::fs::read_to_string(d.join("out").join(format!("{PLAN_ID}.refused.json")));
    assert!(
        out.status.success(),
        "submit: {}\nrefusal: {refused:?}\nevents: {:?}",
        text(&out),
        env.events()
    );
    let PlanRequest::Submit {
        plan,
        config_sha256,
        planner_audit_genesis,
        ..
    } = executor.join().unwrap()
    else {
        panic!("not a submit");
    };
    // The genesis value of the planner's chain, made by the first
    // run and kept by the second.
    assert_eq!(
        planner_audit_genesis,
        Some(pezate_auditlog::read_genesis(&d.join("genesis")).unwrap())
    );
    // The hash of the configuration the planner read.
    assert_eq!(
        config_sha256,
        Some(pezate_plan_model::hash_bytes(
            &std::fs::read(case("pezate.toml")).unwrap()
        ))
    );
    let plan: serde_json::Value = serde_json::from_str(&plan).unwrap();
    assert_eq!(plan["plan_id"], PLAN_ID);
    assert_eq!(plan["steps"][1]["to"], TO);

    // The planner's audit events of both runs, in order, for comparison
    // with expect.json (whose audit_in_order is the executor's log).
    assert_eq!(
        env.events(),
        [
            "audit_genesis_created",
            "feed_read",
            "request_written",
            "fixed_sources",
            "feed_read",
            "fixed_sources",
            "apt_lists_read",
            "model_backend",
            "model_request",
            "model_response",
            "plan_status_written",
            "plan_made",
            "plan_submitted",
        ]
    );
}
