//! Wall-clock helpers without a date-time dependency.

/// Splits unix seconds into a UTC civil `(year, month, day)`.
fn civil(secs: i64) -> (i64, i64, i64) {
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Renders unix seconds as a `YYYY-MM-DD` UTC date.
pub fn iso_date(secs: i64) -> String {
    let (y, m, d) = civil(secs);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Renders unix seconds as an RFC 3339 UTC timestamp, `2026-11-21T14:02:11Z`.
pub fn rfc3339_utc(epoch_secs: i64) -> String {
    let rem = epoch_secs.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        iso_date(epoch_secs),
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// Local `(YYYY-MM-DD, HH-MM-SS)` for unix seconds, via `localtime_r`.
/// Falls back to UTC if the conversion fails.
pub fn local_date_time(epoch_secs: i64) -> (String, String) {
    let t: libc::time_t = epoch_secs as libc::time_t;
    // SAFETY: `tm` is plain data; `localtime_r` fills it and keeps no pointers.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ok = !unsafe { libc::localtime_r(&t, &mut tm) }.is_null();
    if !ok {
        let rem = epoch_secs.rem_euclid(86_400);
        return (
            iso_date(epoch_secs),
            format!("{:02}-{:02}-{:02}", rem / 3_600, rem % 3_600 / 60, rem % 60),
        );
    }
    (
        format!(
            "{:04}-{:02}-{:02}",
            i64::from(tm.tm_year) + 1900,
            tm.tm_mon + 1,
            tm.tm_mday
        ),
        format!("{:02}-{:02}-{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec),
    )
}

/// Current unix time in seconds.
pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_and_local_shape() {
        assert_eq!(rfc3339_utc(1_795_269_731), "2026-11-21T14:02:11Z");
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        let (d, t) = local_date_time(1_795_269_731);
        assert_eq!(d.len(), 10);
        assert_eq!(t.len(), 8);
        assert_eq!(&d[4..5], "-");
        assert_eq!(&t[2..3], "-");
        assert!(now_secs() > 1_700_000_000);
    }
}
