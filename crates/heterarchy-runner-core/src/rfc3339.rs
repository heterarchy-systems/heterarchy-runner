//! RFC 3339 timestamp parsing without a date-time dependency.

/// `9999-12-31T23:59:59Z`, the last second RFC 3339 can express.
pub(crate) const MAX_RESET_TIMESTAMP_SEC: i64 = 253_402_300_799;

fn parse_ascii_i64(slice: &str) -> Option<i64> {
    if slice.is_empty() || !slice.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    slice.parse::<i64>().ok()
}

/// Pure-Rust RFC 3339 / ISO-8601 timestamp parser validating exact calendar
/// days-in-month (including leap years). When `allow_non_positive` is `false`,
/// restricts output to `1..=253_402_300_799` (rejecting epoch-0 / negative sentinels).
#[must_use]
pub(crate) fn parse_rfc3339_unix_sec(raw: &str, allow_non_positive: bool) -> Option<i64> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't'))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let year = parse_ascii_i64(trimmed.get(0..4)?)?;
    let month = parse_ascii_i64(trimmed.get(5..7)?)?;
    let day = parse_ascii_i64(trimmed.get(8..10)?)?;
    let hour = parse_ascii_i64(trimmed.get(11..13)?)?;
    let minute = parse_ascii_i64(trimmed.get(14..16)?)?;
    let second = parse_ascii_i64(trimmed.get(17..19)?)?;

    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut rest = trimmed.get(19..)?;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_end = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_end == 0 {
            return None;
        }
        rest = after_dot.get(frac_end..)?;
    }

    let tz_offset_sec = if rest.eq_ignore_ascii_case("z") {
        0
    } else {
        let sign = match rest.as_bytes().first()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let digits = rest.get(1..)?;
        let (tz_hour, tz_minute) = match digits.len() {
            5 => digits.split_once(':')?,
            4 => digits.split_at_checked(2)?,
            _ => return None,
        };
        let (tz_hour, tz_minute) = (parse_ascii_i64(tz_hour)?, parse_ascii_i64(tz_minute)?);
        if tz_hour > 23 || tz_minute > 59 {
            return None;
        }
        sign * (tz_hour * 3_600 + tz_minute * 60)
    };

    // Four-digit years keep every term far below `i64::MAX`.
    let unix_sec = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second
        - tz_offset_sec;
    (allow_non_positive || (1..=MAX_RESET_TIMESTAMP_SEC).contains(&unix_sec)).then_some(unix_sec)
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 31,
    }
}

const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_unix_sec_validates_calendar_days_and_offsets() {
        for (raw, allow_non_positive, expected) in [
            ("1970-01-01T00:00:00Z", false, None),
            ("1970-01-01T00:00:00Z", true, Some(0)),
            ("1970-01-01T09:00:00+09:00", false, None),
            ("1969-12-31T23:59:59Z", true, Some(-1)),
            ("1970-01-01T00:00:01Z", false, Some(1)),
            ("2026-11-22T09:00:00+09:00", false, Some(1_795_305_600)),
            ("2026-11-22T09:00:00+0900", false, Some(1_795_305_600)),
            ("2026-11-21T19:00:00-05:00", false, Some(1_795_305_600)),
            ("2026-11-22T00:00:00.500Z", false, Some(1_795_305_600)),
            ("2026-11-22T00:00:00", true, None),
            ("2026-11-22T00:00:00+24:00", true, None),
            ("2026-02-29T00:00:00Z", true, None),
            ("2026-04-31T00:00:00Z", true, None),
            ("2028-02-29T00:00:00Z", false, Some(1_835_395_200)),
        ] {
            assert_eq!(
                parse_rfc3339_unix_sec(raw, allow_non_positive),
                expected,
                "{raw}"
            );
        }
    }
}
