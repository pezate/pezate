// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn root_subvolume_bounds() {
    assert!(RootSubvolume::new(5, "/").is_some());
    assert!(RootSubvolume::new(256, "/@").is_some());
    assert!(RootSubvolume::new(u64::MAX - 255, "/a").is_some());
    let r = RootSubvolume::new(257, "/@/.snapshots/1/snapshot").unwrap();
    assert_eq!((r.id(), r.path()), (257, "/@/.snapshots/1/snapshot"));
    for (id, path) in [
        (0, "/@"),
        (4, "/@"),
        (6, "/@"),
        (255, "/@"),
        (u64::MAX - 254, "/@"),
        (u64::MAX, "/@"),
        (5, "/@"),
        (256, "/"),
        (256, "@"),
        (256, ""),
        (256, "/a\0b"),
    ] {
        assert!(RootSubvolume::new(id, path).is_none(), "{id} {path:?}");
    }
    let long = format!("/{}", "a".repeat(MAX_SUBVOL_PATH - 1));
    assert!(RootSubvolume::new(256, &long).is_some());
    assert!(RootSubvolume::new(256, &format!("{long}a")).is_none());
}
