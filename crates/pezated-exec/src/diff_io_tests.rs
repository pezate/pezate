// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The diff backup's input and results on disk.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use pezate_exec::diff::{RestoreResult, SaveInput, SaveResult};
use pezate_exec_host::systemd::SystemdError;
use pezate_exec_host::systemd_actions::{DiffUnit, JobResult};

use crate::diff_io::{self, DiffPlace, DiffStarter};

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!("pezate-diff-io-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join("diff-input")).unwrap();
        std::fs::create_dir_all(p.join("diff")).unwrap();
        std::fs::set_permissions(p.join("diff"), std::fs::Permissions::from_mode(0o750)).unwrap();
        Tmp(p)
    }
    fn place(&self) -> DiffPlace {
        let m = std::fs::metadata(&self.0).unwrap();
        DiffPlace {
            owner: m.uid(),
            ..DiffPlace::below(&self.0, m.gid())
        }
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn input() -> SaveInput {
    SaveInput {
        plan_id: "pp-1".into(),
        procedure: b"{}".to_vec(),
        stage1: b"{\"a\":1}".to_vec(),
        stage1_sig: b"sig".to_vec(),
        resolution: b"{\"changes\":[]}".to_vec(),
    }
}

/// Writes the result the helper would, then ends with `job`.
struct Fake {
    dir: PathBuf,
    job: Result<JobResult, &'static str>,
    write: Option<(String, Vec<u8>, u32)>,
    started: Vec<String>,
}

impl DiffStarter for Fake {
    fn start(&mut self, unit: &DiffUnit) -> Result<JobResult, SystemdError> {
        self.started.push(unit.as_str().to_string());
        if let Some((name, bytes, mode)) = &self.write {
            let p = self.dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(*mode)).unwrap();
        }
        self.job.map_err(|code| SystemdError { code })
    }
}

fn save_result(at: &str) -> Vec<u8> {
    SaveResult {
        v: 1,
        plan_id: "pp-1".into(),
        code: "saved".into(),
        detail: None,
        words: Vec::new(),
        ledger_sha256: Some("ab".repeat(32)),
        debs: 1,
        conffiles: 1,
        kept_none: Vec::new(),
        at: at.into(),
    }
    .to_bytes()
    .unwrap()
}

/// The input is written whole, 0600 in a 0700 directory, and read back
/// as written; written again it replaces the files.
#[test]
fn the_input_is_written_for_the_helper() {
    let t = Tmp::new("in");
    let place = t.place();
    diff_io::write_input(&place, &input()).unwrap();
    let dir = place.input_dir.join("pp-1");
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    for (name, want) in [
        ("procedure.json", &b"{}"[..]),
        ("stage1.json", b"{\"a\":1}"),
        ("stage1.sig", b"sig"),
        ("resolution.json", b"{\"changes\":[]}"),
    ] {
        let p = dir.join(name);
        assert_eq!(std::fs::read(&p).unwrap(), want);
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
    let mut again = input();
    again.stage1_sig = b"other".to_vec();
    diff_io::write_input(&place, &again).unwrap();
    assert_eq!(std::fs::read(dir.join("stage1.sig")).unwrap(), b"other");
    let names: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert_eq!(names.len(), 4, "no temporary file is left");
    // A link where the plan's directory goes is not followed.
    let t2 = Tmp::new("in-link");
    let place2 = t2.place();
    std::os::unix::fs::symlink(&t2.0, place2.input_dir.join("pp-1")).unwrap();
    assert_eq!(
        diff_io::write_input(&place2, &input()).unwrap_err().code,
        diff_io::INPUT_FAILED
    );
    assert!(diff_io::write_input(
        &place,
        &SaveInput {
            plan_id: "../x".into(),
            ..input()
        }
    )
    .is_err());
}

/// Only a fresh result of the right shape, owner and mode is taken.
#[test]
fn only_a_fresh_strict_result_is_taken() {
    let t = Tmp::new("res");
    let place = t.place();
    let fake = |write: Option<(String, Vec<u8>, u32)>, job| Fake {
        dir: place.result_dir.clone(),
        job,
        write,
        started: Vec::new(),
    };
    let ok = (
        "pp-1.save.result".to_string(),
        save_result("2026-11-21T04:00:00Z"),
        0o640,
    );
    let mut f = fake(Some(ok.clone()), Ok(JobResult::Done));
    let r = diff_io::save(&mut f, &place, &input(), "2026-11-21T04:00:00Z").unwrap();
    assert_eq!(r.code, "saved");
    assert_eq!(f.started, ["pezate-diffbackup-save@pp-1.service"]);
    // Older than the start: stale.
    let mut f = fake(Some(ok.clone()), Ok(JobResult::Done));
    assert_eq!(
        diff_io::save(&mut f, &place, &input(), "2026-11-21T04:00:01Z")
            .unwrap_err()
            .code,
        diff_io::RESULT_STALE
    );
    // Mode other than 0640, another plan's bytes, garbage: invalid.
    for (bytes, mode) in [
        (save_result("2026-11-21T04:00:00Z"), 0o644),
        (b"{}".to_vec(), 0o640),
        (vec![b'x'; 5000], 0o640),
    ] {
        let mut f = fake(
            Some(("pp-1.save.result".into(), bytes, mode)),
            Ok(JobResult::Done),
        );
        assert_eq!(
            diff_io::save(&mut f, &place, &input(), "2026-11-21T04:00:00Z")
                .unwrap_err()
                .code,
            diff_io::RESULT_INVALID
        );
    }
    std::fs::remove_file(place.result_dir.join("pp-1.save.result")).unwrap();
    // No result, a job that timed out or was cancelled, a start refused.
    for (job, code) in [
        (Ok(JobResult::Done), diff_io::RESULT_MISSING),
        (Ok(JobResult::Timeout), diff_io::TIMEOUT),
        (Ok(JobResult::Canceled), diff_io::JOB_INCOMPLETE),
        (Err("deadline_exceeded"), diff_io::TIMEOUT),
        (Err("access_denied"), diff_io::START_FAILED),
    ] {
        let mut f = fake(None, job);
        assert_eq!(
            diff_io::save(&mut f, &place, &input(), "2026-11-21T04:00:00Z")
                .unwrap_err()
                .code,
            code
        );
    }
    // The restore reads its own file.
    let rr = RestoreResult {
        v: 1,
        plan_id: "pp-1".into(),
        code: "restored".into(),
        detail: None,
        words: Vec::new(),
        by_hand: false,
        uid: None,
        sudo_uid: None,
        ledger_sha256: Some("ab".repeat(32)),
        packages: 1,
        conffiles_written: 1,
        conffiles_kept: 0,
        verified: true,
        names: Vec::new(),
        journal: true,
        at: "2026-11-21T04:00:00Z".into(),
    };
    let mut f = fake(
        Some(("pp-1.restore.result".into(), rr.to_bytes().unwrap(), 0o640)),
        Ok(JobResult::Failed),
    );
    let got = diff_io::restore(&mut f, &place, "pp-1", "2026-11-21T04:00:00Z").unwrap();
    assert!(got.verified);
    assert_eq!(f.started, ["pezate-diffbackup-restore@pp-1.service"]);
    // A group-writable result directory is refused.
    std::fs::set_permissions(&place.result_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(
        diff_io::read_result_bytes(&place, "pp-1", "restore"),
        Err("dir_invalid")
    );
}
