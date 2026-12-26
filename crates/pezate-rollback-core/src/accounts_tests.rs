// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The accounts: finding a user and a group in the files' bytes.

use super::*;

#[test]
fn accounts_are_read_from_the_files() {
    let passwd = b"root:x:0:0:root:/root:/bin/sh\npezate:x:990:990::/:/usr/sbin/nologin\n\
        dup:x:1:1::/:/bin/sh\ndup:x:2:2::/:/bin/sh\n";
    let groups = b"root:x:0:\npezate-admin:x:995:alice,bob\n";
    assert_eq!(user(passwd, "pezate"), Some((990, 990)));
    assert_eq!(user(passwd, "nosuch"), None);
    assert_eq!(user(passwd, "dup"), None);
    assert_eq!(group(groups, "pezate-admin"), Some(995));
    assert_eq!(group(groups, "pezate"), None);
}
