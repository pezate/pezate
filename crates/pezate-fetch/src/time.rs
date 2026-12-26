// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Times: the audit log's `YYYY-MM-DDTHH:MM:SSZ`, and the HTTP date and
//! `Retry-After` of a response.

/// Days since 1970-01-01 of a civil date (Howard Hinnant's
/// days-from-civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DDTHH:MM:SSZ` for seconds since 1970 (civil-from-days).
pub fn format_time(secs: u64) -> String {
    let secs = i64::try_from(secs).unwrap_or(i64::MAX / 2);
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

fn number(b: &[u8]) -> Option<i64> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

/// Seconds since 1970 of an HTTP date in the preferred form (IMF-fixdate,
/// `Sun, 06 Nov 1994 08:49:37 GMT`). The obsolete forms are not read.
pub fn parse_http_date(b: &[u8]) -> Option<u64> {
    const DAYS: [&[u8]; 7] = [b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat", b"Sun"];
    const MONTHS: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    if b.len() != 29
        || &b[3..5] != b", "
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
        || b[19] != b':'
        || b[22] != b':'
        || &b[25..] != b" GMT"
        || !DAYS.contains(&&b[..3])
    {
        return None;
    }
    let day = number(&b[5..7])?;
    let month = MONTHS.iter().position(|m| *m == &b[8..11])?;
    let year = number(&b[12..16])?;
    let (h, mi, s) = (
        number(&b[17..19])?,
        number(&b[20..22])?,
        number(&b[23..25])?,
    );
    if !(1..=31).contains(&day) || h > 23 || mi > 59 || s > 60 || year < 1970 {
        return None;
    }
    let month = i64::try_from(month).ok()? + 1;
    let secs = days_from_civil(year, month, day) * 86_400 + h * 3600 + mi * 60 + s;
    u64::try_from(secs).ok()
}

/// The RFC 3339 times of the index and the manifest, defined once in
/// the collector, which reads the manifest too.
pub use pezated_collect::time::parse_rfc3339_utc;

/// The delay a `Retry-After` value asks for at `now`, in seconds: a
/// number of seconds (at most 10 digits) or an HTTP date (a date in the
/// past is 0). `None` when it is neither.
pub fn retry_after(v: &[u8], now: u64) -> Option<u64> {
    if !v.is_empty() && v.len() <= 10 && v.iter().all(u8::is_ascii_digit) {
        return number(v).and_then(|n| u64::try_from(n).ok());
    }
    parse_http_date(v).map(|t| t.saturating_sub(now))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(format_time(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_time(784_111_777), "1994-11-06T08:49:37Z");
        assert_eq!(
            parse_http_date(b"Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date(b"Tue, 24 Nov 2026 03:25:00 GMT").map(format_time),
            Some("2026-11-24T03:25:00Z".to_string())
        );
        for bad in [
            &b"Sunday, 06-Nov-94 08:49:37 GMT"[..],
            b"Sun Nov  6 08:49:37 1994",
            b"Sun, 06 Nov 1994 08:49:37 UTC",
            b"Xyz, 06 Nov 1994 08:49:37 GMT",
            b"Sun, 06 Foo 1994 08:49:37 GMT",
            b"Sun, 36 Nov 1994 08:49:37 GMT",
            b"",
        ] {
            assert_eq!(
                parse_http_date(bad),
                None,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn rfc3339_times() {
        assert_eq!(
            parse_rfc3339_utc(b"2026-11-24T03:00:00Z"),
            Some((1_795_489_200, 0))
        );
        assert_eq!(
            parse_rfc3339_utc(b"2026-11-24T03:00:00.5Z"),
            Some((1_795_489_200, 500_000_000))
        );
        assert_eq!(
            parse_rfc3339_utc(b"2026-11-24T03:00:00.123456789Z"),
            Some((1_795_489_200, 123_456_789))
        );
        assert_eq!(
            parse_rfc3339_utc(b"2024-02-29T00:00:00Z").map(|t| format_time(t.0)),
            Some("2024-02-29T00:00:00Z".to_string())
        );
        for bad in [
            &b"2026-11-24T03:00:00"[..],
            b"2026-11-24T03:00:00+00:00",
            b"2026-11-24t03:00:00Z",
            b"2026-11-24T03:00:00z",
            b"2026-11-24 03:00:00Z",
            b"2026-11-24T03:00:00.Z",
            b"2026-11-24T03:00:00.1234567890Z",
            b"2026-11-24T03:00:60Z",
            b"2026-11-24T24:00:00Z",
            b"2026-11-31T03:00:00Z",
            b"2025-02-29T03:00:00Z",
            b"2026-13-01T03:00:00Z",
            b"2026-00-01T03:00:00Z",
            b"1969-12-31T23:59:59Z",
            b"+026-11-24T03:00:00Z",
            b"2026-11-24T03:00:0aZ",
            b"",
        ] {
            assert_eq!(
                parse_rfc3339_utc(bad),
                None,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn retry_after_values() {
        let now = 784_111_777;
        assert_eq!(retry_after(b"120", now), Some(120));
        assert_eq!(retry_after(b"0", now), Some(0));
        assert_eq!(
            retry_after(b"Sun, 06 Nov 1994 08:59:37 GMT", now),
            Some(600)
        );
        assert_eq!(retry_after(b"Sun, 06 Nov 1994 08:00:00 GMT", now), Some(0));
        assert_eq!(retry_after(b"-5", now), None);
        assert_eq!(retry_after(b"12345678901", now), None);
        assert_eq!(retry_after(b"soon", now), None);
    }
}
