// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The request file written by `pezated-plan --write-request <path>`.
//!
//! In that mode the planner does everything up to building the model
//! request, writes it to `<path>` and stops: no recording is looked up and
//! no model is called. A test harness (or a person recording a real
//! model's answer) reads the file, gets an answer for `request`, and stores
//! it as `<recordings>/<request_key>.json`; a normal run with the same
//! inputs, `--now` and `--plan-id` then finds that recording.
//!
//! **The file holds host information**: the host id and the host's
//! package inventory (the installed packages and versions in the facts
//! inside `request`). Treat it like the host's package list. Only files
//! made on synthetic or throwaway test machines may be used as test data
//! in a public repository.
//!
//! The file is one JSON object in the canonical form (keys sorted, no
//! whitespace, no trailing newline). Its keys are stable:
//!
//! | key | value |
//! |---|---|
//! | `schema` | always [`REQUEST_FILE_SCHEMA`] (`plan_request/v1`) |
//! | `planner_version` | the version of `pezated-plan` that built it |
//! | `plan_id` | the plan id in the request's header (pass it back as `--plan-id`) |
//! | `created_at` | the request header's `created_at`, `YYYY-MM-DDTHH:MM:SSZ` (pass it back as `--now`) |
//! | `inventory_hash` | `sha256:...` of the package database read |
//! | `request_key` | [`crate::request_key`] of `request`: 64 lowercase hex, the recording's file name without `.json` |
//! | `request` | the request object: `model`, `system`, `user`, `max_output_tokens` |
//!
//! Because the file is canonical, the bytes of its `request` member are
//! exactly the canonical bytes that are hashed into `request_key`.
//!
//! Example (`system` and `user` shortened):
//!
//! ```json
//! {"created_at":"2026-11-22T03:00:00Z","inventory_hash":"sha256:1881...","plan_id":"pp-20261122-0001","planner_version":"0.0.0","request":{"max_output_tokens":8192,"model":"test-model","system":"You are the planner of pezate, ...","user":"Write one procedure/v1 ..."},"request_key":"5f0c...","schema":"plan_request/v1"}
//! ```
//!
//! The file is written by [`write_new`]: never over an existing name
//! and never through a symlink.

use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::{Facts, Request};

/// The `schema` value of a request file.
pub const REQUEST_FILE_SCHEMA: &str = "plan_request/v1";

/// The mode of a written request file: owner read and write, group read.
pub const REQUEST_FILE_MODE: u32 = 0o640;

#[derive(Serialize)]
struct RequestFile<'a> {
    schema: &'static str,
    planner_version: &'static str,
    plan_id: &'a str,
    created_at: &'a str,
    inventory_hash: &'a str,
    request_key: &'a str,
    request: &'a Request,
}

/// The canonical bytes of the request file for `req`, built from `facts`,
/// whose key is `key` (see [`crate::request_key`]).
pub fn encode(facts: &Facts, req: &Request, key: &str) -> Result<Vec<u8>, &'static str> {
    let doc = RequestFile {
        schema: REQUEST_FILE_SCHEMA,
        planner_version: env!("CARGO_PKG_VERSION"),
        plan_id: &facts.header.plan_id,
        created_at: &facts.header.created_at,
        inventory_hash: &facts.header.inventory_hash,
        request_key: key,
        request: req,
    };
    pezate_plan_model::canonical_of(&doc).map_err(|_| "serialize")
}

/// Write `bytes` to a new file at `path` with mode [`REQUEST_FILE_MODE`],
/// atomically.
///
/// The bytes go to a temporary file in the same directory (created with
/// `O_CREAT | O_EXCL`, which never follows a symlink), which is synced and
/// then linked to `path`. Linking, unlike renaming, fails when `path`
/// already exists, so an existing file, directory or symlink (dangling or
/// not) at `path` is refused (`exists`) and never replaced or followed;
/// there is no option to overwrite. The temporary name is then removed and
/// the directory synced. Directories above `path` are used as given.
///
/// Stable error codes: `bad_path`, `exists`, `write_failed`, `link_failed`.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let name = path.file_name().ok_or("bad_path")?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    match fs::symlink_metadata(path) {
        Ok(_) => return Err("exists"),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err("write_failed"),
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}.{nanos:09}.tmp", std::process::id()));
    let tmp = dir.join(tmp_name);

    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(REQUEST_FILE_MODE)
        .open(&tmp)
        .and_then(|mut f| {
            // The umask may have narrowed the mode; set it exactly.
            f.set_permissions(fs::Permissions::from_mode(REQUEST_FILE_MODE))?;
            f.write_all(bytes)?;
            f.sync_all()
        });
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("write_failed");
    }
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err("exists"),
        Err(_) => return Err("link_failed"),
    }
    fs::File::open(&dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| "write_failed")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn write_new_refuses_paths_without_a_name() {
        for p in ["", "/", "..", "a/.."] {
            assert_eq!(write_new(Path::new(p), b"x"), Err("bad_path"), "{p:?}");
        }
    }

    #[test]
    fn write_new_writes_once() {
        let d = std::env::temp_dir().join(format!("pezated-plan-rf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let p = d.join("r.json");
        write_new(&p, b"{}").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"{}");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
            REQUEST_FILE_MODE
        );
        assert_eq!(write_new(&p, b"[]"), Err("exists"));
        assert_eq!(fs::read(&p).unwrap(), b"{}");
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        fs::remove_dir_all(&d).unwrap();
    }
}
