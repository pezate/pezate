// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Times as `YYYY-MM-DDTHH:MM:SSZ` (UTC) and seconds since 1970, and
//! the RFC 3339 times of the fetcher's manifest and of OSV records
//! ([`parse_rfc3339_utc`], shared with `pezate-fetch`).

use pezate_plan_model::collect_status::is_time;

/// Days since 1970 of a civil date (Howard Hinnant's days-from-civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DDTHH:MM:SSZ` for seconds since 1970 (Howard Hinnant's
/// civil-from-days).
pub fn format_time(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Seconds since 1970 of a valid `YYYY-MM-DDTHH:MM:SSZ`, or `None`.
pub fn parse_time(s: &str) -> Option<i64> {
    if !is_time(s) {
        return None;
    }
    let n = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let days = days_from_civil(n(0, 4)?, n(5, 7)?, n(8, 10)?);
    Some(days * 86_400 + n(11, 13)? * 3600 + n(14, 16)? * 60 + n(17, 19)?)
}

fn number(b: &[u8]) -> Option<i64> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

/// Seconds since 1970 and the nanoseconds of an RFC 3339 time in UTC,
/// in the one form read here: `YYYY-MM-DDTHH:MM:SS`, an optional `.`
/// and 1 to 9 digits, and `Z`. No offset, no lower-case `t` or `z`, no
/// leap second, no year before 1970; the day must exist in its month.
///
/// Defined here, once, for the fetcher (its OSV index and manifest) and
/// the collector (the manifest and OSV records).
pub fn parse_rfc3339_utc(b: &[u8]) -> Option<(u64, u32)> {
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b.last() != Some(&b'Z')
    {
        return None;
    }
    let year = number(&b[..4])?;
    let month = number(&b[5..7])?;
    let day = number(&b[8..10])?;
    let (h, mi, s) = (
        number(&b[11..13])?,
        number(&b[14..16])?,
        number(&b[17..19])?,
    );
    let frac = &b[19..b.len() - 1];
    let nanos = match frac {
        [] => 0,
        [b'.', digits @ ..] if (1..=9).contains(&digits.len()) => {
            let n = u32::try_from(number(digits)?).ok()?;
            let pad = u32::try_from(9 - digits.len()).ok()?;
            n.checked_mul(10u32.checked_pow(pad)?)?
        }
        _ => return None,
    };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if year < 1970 || !(1..=days_in_month).contains(&day) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let secs = days_from_civil(year, month, day) * 86_400 + h * 3600 + mi * 60 + s;
    Some((u64::try_from(secs).ok()?, nanos))
}

/// The UTC date, `YYYY-MM-DD`, of an HTTP date in the one form a
/// server must send, IMF-fixdate (RFC 9110 5.6.7):
/// `Sun, 06 Nov 1994 08:49:37 GMT`. The day name must be the date's,
/// the day must exist in its month, the time must be a time of day (a
/// leap second 60 is taken), and the year at least 1970. Anything else,
/// the two obsolete forms included, is `None`. Used for the
/// `Last-Modified` of a source of one file, which is its date.
pub fn http_date_day(s: &str) -> Option<String> {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let b = s.as_bytes();
    if b.len() != 29
        || &b[3..5] != b", "
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
        || b[19] != b':'
        || b[22] != b':'
        || &b[25..] != b" GMT"
    {
        return None;
    }
    let day = number(&b[5..7])?;
    let month = MONTHS.iter().position(|m| m.as_bytes() == &b[8..11])? as i64 + 1;
    let year = number(&b[12..16])?;
    let (h, mi, sec) = (
        number(&b[17..19])?,
        number(&b[20..22])?,
        number(&b[23..25])?,
    );
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if year < 1970 || !(1..=days_in_month).contains(&day) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    // 1970-01-01 was a Thursday.
    let name = DAYS[usize::try_from(days.rem_euclid(7)).ok()?];
    if name.as_bytes() != &b[..3] {
        return None;
    }
    Some(format!("{year:04}-{month:02}-{day:02}"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn round_trip() {
        assert_eq!(format_time(0), "1970-01-01T00:00:00Z");
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2026-11-24T03:00:00Z"), Some(1_795_489_200));
        for t in [
            "2000-02-29T23:59:59Z",
            "2026-11-24T03:00:00Z",
            "2100-03-01T00:00:00Z",
        ] {
            assert_eq!(format_time(parse_time(t).unwrap()), t);
        }
        assert_eq!(parse_time("2026-11-24 03:00:00Z"), None);
        assert_eq!(parse_time("2027-02-29T00:00:00Z"), None);
    }

    #[test]
    fn http_dates() {
        // The example of RFC 9110 5.6.7.
        let d = |s: &str| http_date_day(s);
        assert_eq!(
            d("Sun, 06 Nov 1994 08:49:37 GMT").as_deref(),
            Some("1994-11-06")
        );
        assert_eq!(
            d("Thu, 01 Jan 1970 00:00:00 GMT").as_deref(),
            Some("1970-01-01")
        );
        assert_eq!(
            d("Tue, 29 Feb 2028 23:59:60 GMT").as_deref(),
            Some("2028-02-29")
        );
        for bad in [
            // Not the date's day name.
            "Mon, 06 Nov 1994 08:49:37 GMT",
            // The two obsolete forms.
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 6 Nov 1994 08:49:37 GMT",
            "Sun, 06 nov 1994 08:49:37 GMT",
            "Wed, 29 Feb 2027 00:00:00 GMT",
            "Sun, 06 Nov 1994 24:00:00 GMT",
            "Wed, 31 Dec 1969 23:59:59 GMT",
            "",
        ] {
            assert_eq!(d(bad), None, "{bad}");
        }
    }
}
