// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Times as `YYYY-MM-DDTHH:MM:SSZ` (UTC) and seconds since 1970.
//!
//! TODO: `pezate-ipc` has the same reader (`utc`); the notifier does
//! not link that crate, so the few lines are repeated here.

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

fn num(s: &str, r: std::ops::Range<usize>) -> Option<i64> {
    let p = s.get(r)?;
    if !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p.parse().ok()
}

/// Days since 1970 of `YYYY-MM-DD`, if it is a valid date.
pub fn day_of(date: &str) -> Option<i64> {
    if !pezate_plan_model::collect_status::is_time(&format!("{date}T00:00:00Z")) {
        return None;
    }
    Some(days_from_civil(
        num(date, 0..4)?,
        num(date, 5..7)?,
        num(date, 8..10)?,
    ))
}

/// Seconds since 1970 of `YYYY-MM-DDTHH:MM:SSZ`, if it is a valid time.
pub fn parse(t: &str) -> Option<i64> {
    if !pezate_plan_model::collect_status::is_time(t) {
        return None;
    }
    let day = day_of(t.get(..10)?)?;
    Some(day * 86_400 + num(t, 11..13)? * 3600 + num(t, 14..16)? * 60 + num(t, 17..19)?)
}

/// `YYYY-MM-DDTHH:MM:SSZ` for seconds since 1970 (Howard Hinnant's
/// civil-from-days).
pub fn format(secs: i64) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        assert_eq!(parse("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse("2026-11-24T03:00:00Z"), Some(1_795_489_200));
        for s in [0, 951_782_400, 1_795_489_200, 4_102_444_799] {
            assert_eq!(parse(&format(s)), Some(s));
        }
        assert_eq!(day_of("2026-11-24"), Some(1_795_489_200 / 86_400));
        for bad in ["2026-02-30T00:00:00Z", "2026-11-24 03:00:00Z", ""] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(day_of("2026-13-01"), None);
    }
}
