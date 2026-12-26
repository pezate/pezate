// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `Date` and `Valid-Until` value of a release file: RFC 2822 section
//! 3.3, in UTC, as the Debian repository format asks
//! (wiki.debian.org/DebianRepository/Format, "Date, Valid-Until").
//! Accepted, strictly: `[Www, ]D[D] Mon YYYY H[H]:M[M]:S[S] ZONE` with
//! ZONE one of `UTC`, `GMT`, `Z`, `+0000`, fields separated by one space.
//!
//! That document asks for zero-padded day, hour, minute and second and
//! says that clients should also accept values that are not zero-padded,
//! for historical compatibility. So one or two digits are accepted for
//! each, and a one-digit day or hour may be padded with one more space
//! instead of a zero (`23 Nov 2026  7:50:24 UTC`, as the Ubuntu 24.04
//! `noble-security` release file has it). Nothing else is: no other
//! extra space, no other zone.

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

fn num(s: &str, min_len: usize, max_len: usize) -> Option<i64> {
    if s.len() < min_len || s.len() > max_len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the given date (proleptic Gregorian), by
/// counting whole years and months.
fn days_since_epoch(y: i64, m: i64, d: i64) -> i64 {
    let mut days = 0i64;
    if y >= 1970 {
        for yy in 1970..y {
            days += if is_leap(yy) { 366 } else { 365 };
        }
    } else {
        for yy in y..1970 {
            days -= if is_leap(yy) { 366 } else { 365 };
        }
    }
    for mm in 1..m {
        days += days_in_month(y, mm);
    }
    days + d - 1
}

/// The fields of `s` split at single spaces, where an empty field (a
/// second space) is allowed only right before a field that starts with
/// exactly one digit (a space-padded day or hour); `None` otherwise.
fn unpad(s: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut pad = false;
    for f in s.split(' ') {
        if f.is_empty() {
            if pad || out.is_empty() {
                return None;
            }
            pad = true;
            continue;
        }
        if pad {
            let b = f.as_bytes();
            let one_digit = b[0].is_ascii_digit() && b.get(1).is_none_or(|c| !c.is_ascii_digit());
            if !one_digit {
                return None;
            }
            pad = false;
        }
        out.push(f);
    }
    if pad {
        return None;
    }
    Some(out)
}

/// Seconds since the epoch, or `None` when `s` is not of the accepted
/// form.
pub fn parse(s: &str) -> Option<i64> {
    let mut parts = unpad(s)?;
    if parts.len() == 6 {
        let dow = parts.remove(0).strip_suffix(',')?;
        if !DAYS.contains(&dow) {
            return None;
        }
    }
    let [d, mon, y, time, zone] = parts.as_slice() else {
        return None;
    };
    if !matches!(*zone, "UTC" | "GMT" | "Z" | "+0000") {
        return None;
    }
    let day = num(d, 1, 2)?;
    let month = MONTHS.iter().position(|m| m == mon)? as i64 + 1;
    let year = num(y, 4, 4)?;
    let t: Vec<&str> = time.split(':').collect();
    let [hh, mm, ss] = t.as_slice() else {
        return None;
    };
    let (hh, mm, ss) = (num(hh, 1, 2)?, num(mm, 1, 2)?, num(ss, 1, 2)?);
    if day < 1 || day > days_in_month(year, month) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    Some(days_since_epoch(year, month, day) * 86_400 + hh * 3600 + mm * 60 + ss)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::parse;

    #[test]
    fn known_instants() {
        assert_eq!(parse("Thu, 01 Jan 1970 00:00:00 UTC"), Some(0));
        assert_eq!(parse("1 Jan 1970 00:00:01 GMT"), Some(1));
        // 2000-03-01 is 11017 days after the epoch (30 years of which 8
        // leap years before 2000, plus Jan and Feb of a leap year).
        assert_eq!(
            parse("Wed, 01 Mar 2000 00:00:00 +0000"),
            Some((30 * 365 + 7 + 31 + 29) * 86_400)
        );
    }

    /// Not zero-padded, or space-padded, as the Debian repository format
    /// asks clients to accept.
    #[test]
    fn unpadded_forms() {
        let t = parse("Mon, 23 Nov 2026 07:50:24 UTC").unwrap();
        assert_eq!(parse("Mon, 23 Nov 2026  7:50:24 UTC"), Some(t));
        assert_eq!(parse("Mon, 23 Nov 2026 7:50:24 UTC"), Some(t));
        assert_eq!(parse("Mon, 23 Nov 2026 7:5:4 UTC"), Some(t - 45 * 60 - 20));
        let d = parse("Thu, 01 Jan 1970 00:00:00 UTC").unwrap();
        assert_eq!(parse("Thu,  1 Jan 1970 00:00:00 UTC"), Some(d));
        assert_eq!(parse(" 1 Jan 1970 00:00:00 UTC"), None);
    }

    #[test]
    fn refused_forms() {
        for s in [
            "",
            "Thu, 01 Jan 1970 00:00:00",
            "Thu, 01 Jan 1970 00:00:00 +0900",
            "Xyz, 01 Jan 1970 00:00:00 UTC",
            "Thu 01 Jan 1970 00:00:00 UTC",
            "30 Feb 2026 00:00:00 UTC",
            "01 Foo 2026 00:00:00 UTC",
            "01 Jan 26 00:00:00 UTC",
            "01 Jan 2026 24:00:00 UTC",
            "01  Jan 2026 01:00:00 UTC",
            "01 Jan  2026 01:00:00 UTC",
            "01 Jan 2026  11:00:00 UTC",
            "01 Jan 2026   1:00:00 UTC",
            "01 Jan 2026 1:00:00  UTC",
            " 01 Jan 2026 01:00:00 UTC",
            "01 Jan 2026 01:00:00 UTC ",
            "01 Jan 2026 001:00:00 UTC",
            "Thu,  01 Jan 1970 00:00:00 UTC",
        ] {
            assert_eq!(parse(s), None, "{s}");
        }
    }
}
