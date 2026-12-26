// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

use super::json::Strict;
use super::*;

fn request() -> Request {
    Request {
        model: "test-model".into(),
        system: "system".into(),
        user: "user".into(),
        max_output_tokens: 4096,
    }
}

/// A temporary directory, removed with its contents on drop, also when
/// the test panics.
struct TmpDir(std::path::PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for TmpDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TmpDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

/// A fresh, empty directory for recordings.
fn temp_dir() -> TmpDir {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "pezate-model-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    // Whatever the umask: the directory must not be writable by others.
    chmod(&d, 0o755);
    TmpDir(d)
}

fn record(dir: &Path, req: &Request, text: &str, input: u64, output: u64) {
    let body = json!({"text": text, "input_tokens": input, "output_tokens": output});
    let path = dir.join(format!("{}.json", request_key(req).unwrap()));
    std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();
    chmod(&path, 0o600);
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// This process's uid, as the owner of the files it makes.
fn me() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

fn code(r: &mut Recorded, req: &Request) -> &'static str {
    r.complete(req).unwrap_err().code
}

#[test]
fn key_is_stable_hex() {
    let req = request();
    let k = request_key(&req).unwrap();
    assert_eq!(k.len(), 64);
    assert!(k
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(k, request_key(&request()).unwrap());
    let mut other = request();
    other.max_output_tokens = 1;
    assert_ne!(k, request_key(&other).unwrap());
}

#[test]
fn recorded_answer() {
    let req = request();
    let dir = temp_dir();
    record(&dir, &req, "answer", 12, 34);
    let resp = Recorded::new(&*dir).complete(&req).unwrap();
    assert_eq!(
        resp,
        Response {
            text: "answer".into(),
            input_tokens: 12,
            output_tokens: 34,
        }
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_recording() {
    let req = request();
    let dir = temp_dir();
    let e = Recorded::new(&*dir).complete(&req).unwrap_err();
    assert_eq!(e.code, "no_recording");
    // So is a missing directory.
    assert_eq!(
        code(&mut Recorded::new(dir.join("missing")), &req),
        "no_recording"
    );
    // A recording for another request does not answer this one.
    let mut other = req.clone();
    other.model = "other-model".into();
    record(&dir, &other, "x", 1, 1);
    assert_eq!(
        Recorded::new(&*dir).complete(&req).unwrap_err().code,
        "no_recording"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bad_recording() {
    let req = request();
    let dir = temp_dir();
    let path = dir.join(format!("{}.json", request_key(&req).unwrap()));
    for body in [
        r#"{"text":"x","input_tokens":1,"output_tokens":1,"extra":1}"#,
        r#"{"text":"x","input_tokens":-1,"output_tokens":1}"#,
        r#"{"text":"x","text":"y","input_tokens":1,"output_tokens":1}"#,
        "not json",
    ] {
        std::fs::write(&path, body).unwrap();
        chmod(&path, 0o600);
        assert_eq!(
            Recorded::new(&*dir).complete(&req).unwrap_err().code,
            "bad_recording",
            "{body}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recording_not_a_file() {
    let req = request();
    let dir = temp_dir();
    let path = dir.join(format!("{}.json", request_key(&req).unwrap()));
    // A link to a good recording is refused, not followed.
    let target = dir.join("target.json");
    std::fs::write(
        &target,
        r#"{"text":"x","input_tokens":1,"output_tokens":1}"#,
    )
    .unwrap();
    chmod(&target, 0o600);
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert_eq!(code(&mut Recorded::new(&*dir), &req), "recording_not_file");
    std::fs::remove_file(&path).unwrap();
    // A FIFO is opened without blocking and refused.
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path.as_path(),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    assert_eq!(code(&mut Recorded::new(&*dir), &req), "recording_not_file");
    std::fs::remove_file(&path).unwrap();
    // A directory in place of the file.
    std::fs::create_dir(&path).unwrap();
    assert_eq!(code(&mut Recorded::new(&*dir), &req), "recording_not_file");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recording_dir_is_not_followed() {
    let req = request();
    let dir = temp_dir();
    let real = dir.join("real");
    std::fs::create_dir(&real).unwrap();
    chmod(&real, 0o755);
    record(&real, &req, "answer", 1, 1);
    assert_eq!(Recorded::new(&real).complete(&req).unwrap().text, "answer");
    // The same directory through a link, as the last component and as an
    // earlier one, is refused.
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(
        code(&mut Recorded::new(&link), &req),
        "recording_link_in_path"
    );
    std::fs::create_dir(real.join("sub")).unwrap();
    chmod(&real.join("sub"), 0o755);
    record(&real.join("sub"), &req, "answer", 1, 1);
    assert_eq!(
        code(&mut Recorded::new(link.join("sub")), &req),
        "recording_link_in_path"
    );
    // `..` is refused; `.` and doubled slashes are not components.
    assert_eq!(
        code(&mut Recorded::new(real.join("sub/..")), &req),
        "bad_recording_dir"
    );
    let dotted = format!("{}/./sub//", real.display());
    assert_eq!(Recorded::new(dotted).complete(&req).unwrap().text, "answer");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recording_owner_and_mode() {
    let req = request();
    let dir = temp_dir();
    let path = dir.join(format!("{}.json", request_key(&req).unwrap()));
    record(&dir, &req, "answer", 1, 1);
    // The expected owner, given or by default, reads it.
    assert_eq!(
        Recorded::new(&*dir)
            .owner(me())
            .complete(&req)
            .unwrap()
            .text,
        "answer"
    );
    assert_eq!(Recorded::new(&*dir).complete(&req).unwrap().text, "answer");
    // Another expected owner (the auditor passes 0) refuses the
    // directory, which is checked first.
    let other = if me() == 0 { 1 } else { 0 };
    assert_eq!(
        code(&mut Recorded::new(&*dir).owner(other), &req),
        "recording_dir_wrong_owner"
    );
    assert_eq!(
        code(&mut Recorded::new(&*dir).owner(me().wrapping_add(1)), &req),
        "recording_dir_wrong_owner"
    );
    // A file of another owner in a good directory: only root can make one.
    if me() == 0 {
        std::os::unix::fs::chown(&path, Some(1), None).unwrap();
        assert_eq!(
            code(&mut Recorded::new(&*dir), &req),
            "recording_wrong_owner"
        );
        std::os::unix::fs::chown(&path, Some(0), None).unwrap();
    }
    // Writable by group or by others.
    for mode in [0o620, 0o602, 0o666] {
        chmod(&path, mode);
        assert_eq!(
            code(&mut Recorded::new(&*dir), &req),
            "recording_writable",
            "{mode:o}"
        );
    }
    // Readable by group and others is fine.
    chmod(&path, 0o644);
    assert_eq!(Recorded::new(&*dir).complete(&req).unwrap().text, "answer");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recording_dir_owner_and_mode() {
    let req = request();
    let dir = temp_dir();
    record(&dir, &req, "answer", 1, 1);
    // Writable by group or by others, also with the sticky bit.
    for mode in [0o775, 0o757, 0o777, 0o1777, 0o770] {
        chmod(&dir, mode);
        assert_eq!(
            code(&mut Recorded::new(&*dir), &req),
            "recording_dir_writable",
            "{mode:o}"
        );
    }
    // Checked before the file, so a missing recording in such a
    // directory is not hidden as `no_recording`.
    let mut other = req.clone();
    other.model = "other-model".into();
    assert_eq!(
        code(&mut Recorded::new(&*dir), &other),
        "recording_dir_writable"
    );
    // Readable by group and others is fine, and so is 0700.
    for mode in [0o755, 0o750, 0o700] {
        chmod(&dir, mode);
        assert_eq!(Recorded::new(&*dir).complete(&req).unwrap().text, "answer");
    }
    // The directory of the wrong owner, with or without its file.
    let wrong = me().wrapping_add(1);
    assert_eq!(
        code(&mut Recorded::new(&*dir).owner(wrong), &req),
        "recording_dir_wrong_owner"
    );
    assert_eq!(
        code(&mut Recorded::new(&*dir).owner(wrong), &other),
        "recording_dir_wrong_owner"
    );
    // A missing directory is still `no_recording`, whoever is expected.
    assert_eq!(
        code(&mut Recorded::new(dir.join("missing")).owner(wrong), &req),
        "no_recording"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn owner_and_mode_rule() {
    let ok = owned_and_closed(7, 0o100644, 7, "a", "b");
    assert_eq!(ok, Ok(()));
    assert_eq!(
        owned_and_closed(8, 0o100644, 7, "a", "b").unwrap_err().code,
        "a"
    );
    assert_eq!(
        owned_and_closed(7, 0o100664, 7, "a", "b").unwrap_err().code,
        "b"
    );
    assert_eq!(
        owned_and_closed(7, 0o100646, 7, "a", "b").unwrap_err().code,
        "b"
    );
    // The owner is named before the mode.
    assert_eq!(
        owned_and_closed(8, 0o100666, 7, "a", "b").unwrap_err().code,
        "a"
    );
}

#[test]
fn recording_too_large() {
    let req = request();
    let dir = temp_dir();
    let path = dir.join(format!("{}.json", request_key(&req).unwrap()));
    std::fs::write(&path, vec![b' '; MAX_RECORDING + 1]).unwrap();
    chmod(&path, 0o600);
    assert_eq!(
        Recorded::new(&*dir).complete(&req).unwrap_err().code,
        "recording_too_large"
    );
    // Exactly the cap is read (and is then not JSON).
    std::fs::write(&path, vec![b' '; MAX_RECORDING]).unwrap();
    assert_eq!(
        Recorded::new(&*dir).complete(&req).unwrap_err().code,
        "bad_recording"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_json() {
    assert_eq!(json::check(r#" {"a":[1]} "#, 2), Ok(()));
    assert_eq!(json::check(r#"{"a":[1]}"#, 1), Err(Strict::TooDeep));
    assert_eq!(
        json::check(r#"{"a":1,"a":2}"#, 2),
        Err(Strict::DuplicateKey)
    );
    assert_eq!(json::check("{} {}", 2), Err(Strict::Multiple));
    assert_eq!(json::check("{} x", 2), Err(Strict::Trailing));
    assert_eq!(json::check("nope", 2), Err(Strict::Syntax));
}
