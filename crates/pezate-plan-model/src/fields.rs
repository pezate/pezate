// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Field checks shared by the collector's contracts (`feed`, `os_support`,
//! `collect_status`) and the notification payload (`notify`), so that
//! each can be compiled alone.

/// Longest release codename.
pub const MAX_RELEASE: usize = 32;

/// Release codenames: a lowercase ASCII letter, then lowercase letters and
/// digits, at most [`MAX_RELEASE`] bytes.
pub fn is_release(s: &str) -> bool {
    s.len() <= MAX_RELEASE
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// `YYYY-MM-DD` with a month of 1 to 12 and a day valid for that month.
pub fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| {
        b[r.clone()]
            .iter()
            .all(u8::is_ascii_digit)
            .then(|| s[r].parse::<u32>().ok())
            .flatten()
    };
    let (Some(y), Some(m), Some(d)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&d)
}

/// `YYYY-MM-DDTHH:MM:SSZ`: a valid date, hours 00 to 23, minutes and
/// seconds 00 to 59. Fixed width, so the text order is the time order.
pub fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20 || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return false;
    }
    let two = |i: usize, max: u8| {
        b[i].is_ascii_digit()
            && b[i + 1].is_ascii_digit()
            && (b[i] - b'0') * 10 + (b[i + 1] - b'0') <= max
    };
    s.get(..10).is_some_and(is_date) && two(11, 23) && two(14, 59) && two(17, 59)
}
