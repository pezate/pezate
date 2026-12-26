// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

use super::*;
use crate::finish::{FINISH_NEEDS_SECS, FINISH_REREAD_SECS};

#[test]
fn budgets_add_up() {
    assert_eq!(budget_secs(0, 0, 0), Some(0));
    assert_eq!(budget_secs(3, 1, 1), Some(130));
    assert_eq!(budget_secs(u64::MAX, 1, 0), None);
    assert_eq!(budget_secs(1, u64::MAX, 0), None);
    assert_eq!(budget_secs(0, 0, u64::MAX), None);
}

#[test]
fn finish_time_is_one_change_and_the_rereads() {
    assert_eq!(FINISH_NEEDS_SECS, CHANGE_SECS + FINISH_REREAD_SECS);
    assert_eq!(FINISH_NEEDS_SECS, 90);
}

#[test]
fn block_reasons_are_distinct_words() {
    for (i, a) in BLOCK_REASONS.iter().enumerate() {
        assert!(a.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'));
        assert!(!BLOCK_REASONS[i + 1..].contains(a));
    }
}
