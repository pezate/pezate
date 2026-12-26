// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The protocol's times, `YYYY-MM-DDTHH:MM:SSZ` (UTC, fixed width, so they
//! also compare as text), to and from seconds since 1970.

/// The latest time that can be written.
pub const MAX: &str = "9999-12-31T23:59:59Z";

fn digits(s: Option<&str>) -> Option<i64> {
    let s = s?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Days from 1970-01-01 to a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Seconds since 1970 of `YYYY-MM-DDTHH:MM:SSZ`; `None` for anything else.
pub fn parse(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let sep = [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'Z'),
    ];
    if b.len() != 20 || sep.iter().any(|&(i, c)| b.get(i) != Some(&c)) {
        return None;
    }
    let y = digits(s.get(0..4))?;
    let mo = digits(s.get(5..7))?;
    let d = digits(s.get(8..10))?;
    let h = digits(s.get(11..13))?;
    let mi = digits(s.get(14..16))?;
    let se = digits(s.get(17..19))?;
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || se > 59
    {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// `YYYY-MM-DDTHH:MM:SSZ` for seconds since 1970, clamped to 1970 and to
/// [`MAX`].
pub fn format(secs: i64) -> String {
    let max = parse(MAX).unwrap_or(i64::MAX);
    if secs >= max {
        return MAX.to_string();
    }
    let secs = secs.max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil date from days (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_strictness() {
        for (s, n) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2026-11-21T04:00:00Z", 1_795_233_600),
            ("2024-02-29T23:59:59Z", 1_709_251_199),
            ("2000-03-01T00:00:00Z", 951_868_800),
        ] {
            assert_eq!(parse(s), Some(n), "{s}");
            assert_eq!(format(n), s);
        }
        assert_eq!(format(parse(MAX).unwrap_or(0) + 300), MAX);
        assert_eq!(format(-5), "1970-01-01T00:00:00Z");
        for bad in [
            "",
            "2026-11-21T04:00:00",
            "2026-11-21 04:00:00Z",
            "2026-02-29T04:00:00Z",
            "2026-13-01T04:00:00Z",
            "2026-11-21T24:00:00Z",
            "2026-11-21T04:60:00Z",
            "+026-11-21T04:00:00Z",
            "2026-11-21T04:00:00Z ",
            "2O26-11-21T04:00:00Z",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }
}
