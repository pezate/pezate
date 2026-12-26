// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-config-apply --auto-policy` started with a descriptor open
//! other than 0, 1 and 2 refuses before anything else, as any user (the
//! check comes before the one of root). A file of this test is made
//! inheritable (its close-on-exec flag cleared with fcntl(2)) and the
//! program is started with it open. This file holds one test only, so no
//! other child of this process inherits that descriptor.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};

#[test]
fn an_inherited_descriptor_is_refused_first() {
    let f = std::fs::File::open("/dev/null").unwrap();
    rustix::io::fcntl_setfd(&f, rustix::io::FdFlags::empty()).unwrap();
    assert!(f.as_raw_fd() > 2);
    let out = Command::new(env!("CARGO_BIN_EXE_pezate-config-apply"))
        .arg("--auto-policy")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    drop(f);
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.starts_with("pezate-config-apply: refused: auto_fd_inherited\n"),
        "{err}"
    );
    assert!(err.contains("run it through sudo"), "{err}");
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
}
