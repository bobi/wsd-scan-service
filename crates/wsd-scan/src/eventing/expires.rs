use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration as ChronoDuration, Months, NaiveDateTime, Utc};

pub(crate) fn format_iso8601_seconds(total_secs: u64) -> String {
    if total_secs > 0 && total_secs.is_multiple_of(3600) {
        format!("PT{}H", total_secs / 3600)
    } else if total_secs > 0 && total_secs.is_multiple_of(60) {
        format!("PT{}M", total_secs / 60)
    } else {
        format!("PT{total_secs}S")
    }
}

/// Parses a WS-Eventing `<wse:Expires>` value, which may be either a non-negative `xs:duration`
/// (e.g. `PT5M`, `P0Y0M0DT30H0M0S`, `P1DT2H3M4.5S`) or an `xs:dateTime`
/// (e.g. `2026-12-30T12:00:00Z`, `2004-07-01T00:00:00.000-00:00`).
pub(crate) fn parse_ws_expires(input: &str, base: DateTime<Utc>) -> Result<DateTime<Utc>> {
    let s = input.trim();
    if s.starts_with('-') {
        bail!("WS-Eventing Expires must not be negative: '{input}'");
    }
    if s.starts_with('P') {
        return add_xsd_duration(base, s);
    }

    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f") {
        return Ok(naive.and_utc());
    }

    bail!("Invalid WS-Eventing Expires value (expected xs:duration or xs:dateTime): '{input}'")
}

/// Adds a non-negative ISO 8601 / XML Schema `xs:duration` (`P[nY][nM][nD][T[nH][nM][n[.n]S]]`)
/// to `base`.
fn add_xsd_duration(base: DateTime<Utc>, input: &str) -> Result<DateTime<Utc>> {
    let Some(rest) = input.strip_prefix('P') else {
        bail!("Invalid ISO 8601 duration: '{input}'");
    };

    let mut in_time = false;
    let mut saw_time_component = false;
    let mut num_buf = String::new();
    let mut total_months: u32 = 0;
    let mut total_millis: f64 = 0.0;
    let mut parsed_any = false;

    for ch in rest.chars() {
        if ch == 'T' {
            if in_time || !num_buf.is_empty() {
                bail!("Invalid ISO 8601 duration: '{input}'");
            }
            in_time = true;
            continue;
        }
        if ch.is_ascii_digit() || ch == '.' {
            num_buf.push(ch);
            continue;
        }

        if num_buf.is_empty() {
            bail!("Missing number before '{ch}' in ISO 8601 duration '{input}'");
        }

        match (in_time, ch) {
            (false, 'Y') => {
                let years: u32 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid years in ISO 8601 duration '{input}'"))?;
                total_months = total_months
                    .checked_add(years.checked_mul(12).context("Duration years overflow")?)
                    .context("Duration months overflow")?;
            }
            (false, 'M') => {
                let months: u32 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid months in ISO 8601 duration '{input}'"))?;
                total_months = total_months
                    .checked_add(months)
                    .context("Duration months overflow")?;
            }
            (false, 'D') => {
                let days: u64 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid days in ISO 8601 duration '{input}'"))?;
                total_millis += (days as f64) * 86_400_000.0;
            }
            (false, 'W') => {
                let weeks: u64 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid weeks in ISO 8601 duration '{input}'"))?;
                total_millis += (weeks as f64) * 7.0 * 86_400_000.0;
            }
            (true, 'H') => {
                let hours: u64 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid hours in ISO 8601 duration '{input}'"))?;
                total_millis += (hours as f64) * 3_600_000.0;
                saw_time_component = true;
            }
            (true, 'M') => {
                let mins: u64 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid minutes in ISO 8601 duration '{input}'"))?;
                total_millis += (mins as f64) * 60_000.0;
                saw_time_component = true;
            }
            (true, 'S') => {
                let secs: f64 = num_buf
                    .parse()
                    .with_context(|| format!("Invalid seconds in ISO 8601 duration '{input}'"))?;
                total_millis += secs * 1_000.0;
                saw_time_component = true;
            }
            _ => bail!("Unsupported ISO 8601 duration unit '{ch}' in '{input}'"),
        }

        num_buf.clear();
        parsed_any = true;
    }

    if !parsed_any || !num_buf.is_empty() || (in_time && !saw_time_component) {
        bail!("Invalid ISO 8601 duration: '{input}'");
    }

    let with_months = if total_months > 0 {
        base.checked_add_months(Months::new(total_months))
            .ok_or_else(|| anyhow::anyhow!("Duration out of DateTime range: '{input}'"))?
    } else {
        base
    };

    with_months
        .checked_add_signed(ChronoDuration::milliseconds(total_millis.round() as i64))
        .ok_or_else(|| anyhow::anyhow!("Duration out of DateTime range: '{input}'"))
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn ws_expires_parses_durations_and_datetimes() {
        assert_eq!(format_iso8601_seconds(3600), "PT1H");
        assert_eq!(format_iso8601_seconds(300), "PT5M");
        assert_eq!(format_iso8601_seconds(45), "PT45S");

        let base = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();

        assert_eq!(
            (parse_ws_expires("PT1H", base).unwrap() - base).num_seconds(),
            3600
        );
        assert_eq!(
            (parse_ws_expires("PT30M", base).unwrap() - base).num_seconds(),
            1800
        );
        assert_eq!(
            (parse_ws_expires("P1DT2H3M4S", base).unwrap() - base).num_seconds(),
            93_784
        );
        // Canonical WSDScanService / WS-Eventing spec example
        assert_eq!(
            (parse_ws_expires("P0Y0M0DT30H0M0S", base).unwrap() - base).num_seconds(),
            30 * 3600
        );
        assert_eq!(
            parse_ws_expires("P1Y2M3DT4H5M6.5S", base).unwrap(),
            Utc.with_ymd_and_hms(2027, 3, 4, 4, 5, 6).unwrap()
                + ChronoDuration::milliseconds(500)
        );

        // xs:dateTime formats (RFC 3339 with Z, -00:00, offset, and naive UTC)
        assert_eq!(
            parse_ws_expires("2004-07-01T00:00:00.000-00:00", base).unwrap(),
            Utc.with_ymd_and_hms(2004, 7, 1, 0, 0, 0).unwrap()
        );
        assert_eq!(
            parse_ws_expires("2026-12-30T14:00:00+02:00", base).unwrap(),
            Utc.with_ymd_and_hms(2026, 12, 30, 12, 0, 0).unwrap()
        );
        assert_eq!(
            parse_ws_expires("2026-12-30T12:00:00", base).unwrap(),
            Utc.with_ymd_and_hms(2026, 12, 30, 12, 0, 0).unwrap()
        );

        // Reject negative and malformed values
        assert!(parse_ws_expires("-PT5M", base).is_err());
        assert!(parse_ws_expires("P", base).is_err());
        assert!(parse_ws_expires("PT", base).is_err());
        assert!(parse_ws_expires("P1DT", base).is_err());
        assert!(parse_ws_expires("invalid", base).is_err());
    }
}
