// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn a_file_is_read_whole_and_a_missing_one_is_the_code_word() {
    let path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
    assert_eq!(read_accounts(path).unwrap(), std::fs::read(path).unwrap());
    let missing = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/no-such-file"));
    assert_eq!(read_accounts(missing), Err("users_unreadable"));
}

#[test]
fn the_ids_are_those_of_proc_self() {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata("/proc/self").unwrap();
    assert_eq!(my_uid(), Ok(m.uid()));
    assert_eq!(my_gid(), Ok(m.gid()));
}
