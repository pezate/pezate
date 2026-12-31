// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading `/proc` (proc(5)): which processes belong to a uid, whether a
//! process is not dumpable and not traced, and which program it runs.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// The four ids of the `Uid:` line of `/proc/<pid>/status` (real,
/// effective, saved set, file system), or `None` when the text has no
/// such line in that form.
pub fn status_uids(status: &str) -> Option<[u32; 4]> {
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let mut ids = line.split_ascii_whitespace().map(|s| s.parse::<u32>().ok());
    let out = [ids.next()??, ids.next()??, ids.next()??, ids.next()??];
    if ids.next().is_some() {
        return None;
    }
    Some(out)
}

/// The pids under `proc` (a `/proc` mount) whose `status` names `uid` as
/// any of its four user ids, `except` left out. A process that goes away
/// while it is read is skipped; a `status` that cannot be read for another
/// reason, or that has no readable `Uid:` line, counts as a match (the
/// caller then refuses rather than miss a process).
pub fn uid_pids(proc: &Path, uid: u32, except: Option<u32>) -> io::Result<Vec<u32>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(proc)? {
        let e = e?;
        let Some(pid) = e.file_name().to_str().and_then(|n| {
            (!n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
                .then(|| n.parse::<u32>().ok())
                .flatten()
        }) else {
            continue;
        };
        if Some(pid) == except {
            continue;
        }
        match std::fs::read_to_string(e.path().join("status")) {
            Ok(s) => match status_uids(&s) {
                Some(ids) if !ids.contains(&uid) => {}
                _ => out.push(pid),
            },
            Err(err) if matches!(err.raw_os_error(), Some(2 | 3)) => {}
            Err(_) => out.push(pid),
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// The pid of the `TracerPid:` line of `/proc/<pid>/status` (proc(5):
/// the process tracing this one, 0 when it is not traced), or `None`
/// when the text has no such line in that form.
pub fn status_tracer(status: &str) -> Option<u32> {
    let line = status.lines().find_map(|l| l.strip_prefix("TracerPid:"))?;
    let mut fields = line.split_ascii_whitespace();
    let pid = fields.next()?.parse::<u32>().ok()?;
    if fields.next().is_some() {
        return None;
    }
    Some(pid)
}

/// Whether process `pid` runs as `uid` (all four ids), is not dumpable
/// and is not traced. proc(5): the files in `/proc/<pid>` are owned by
/// root when the process's dumpable attribute is not 1, and by its
/// effective uid otherwise. So for a process of a non-root uid, a
/// root-owned `status` means `PR_SET_DUMPABLE` is 0. `root` is the owner
/// that means "not dumpable" (0 in production; tests give their own uid).
///
/// The attribute stops a new attach by a process of the same uid
/// (ptrace(2)), not a tracer that attached before it was cleared: the
/// `TracerPid:` line must say 0 as well ([`status_tracer`]; a text
/// without the line does not pass).
pub fn not_dumpable(proc: &Path, pid: u32, uid: u32, root: u32) -> bool {
    if uid == root {
        return false;
    }
    let status = proc.join(pid.to_string()).join("status");
    let Ok(meta) = std::fs::metadata(&status) else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(&status) else {
        return false;
    };
    meta.uid() == root && status_uids(&text) == Some([uid; 4]) && status_tracer(&text) == Some(0)
}

/// Whether `/proc/<pid>/exe` names exactly `program` (proc(5): the link
/// to the executed file; a file deleted since shows ` (deleted)` and does
/// not match). Tells the helper `pezate-setup-lower` before its exec apart
/// from the part it executes.
pub fn runs(proc: &Path, pid: u32, program: &str) -> bool {
    std::fs::read_link(proc.join(pid.to_string()).join("exe"))
        .is_ok_and(|p| p.as_os_str() == std::ffi::OsStr::new(program))
}
