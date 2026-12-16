//! Pure, zero-dependency 5-field UTC Cron expression parser and next-run evaluator.
//!
//! Format: `<minute> <hour> <day_of_month> <month> <day_of_week>`
//! - `minute`: `0..=59`
//! - `hour`: `0..=23`
//! - `day_of_month`: `1..=31`
//! - `month`: `1..=12`
//! - `day_of_week`: `0..=6` (Sunday = `0`, `7` accepted as alias for Sunday)
//!
//! Supported tokens per field: `*`, `*/step`, `N`, `A-B`, `A-B/step`, and comma-separated lists.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum lookahead window when searching for a matching cron date (~8 years to cover
/// Gregorian century non-leap spans such as 2096-02-29 -> 2104-02-29).
const MAX_LOOKAHEAD_DAYS: i64 = 2_926;
/// Seconds per minute.
const SECS_PER_MINUTE: i64 = 60;
/// Seconds per day.
const SECS_PER_DAY: i64 = 86_400;

/// Validation errors when parsing a 5-field cron expression.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CronError {
    /// Expression was empty or contained control characters.
    #[error("cron expression must be non-empty printable ASCII")]
    InvalidCharacters,
    /// Expression did not contain exactly five whitespace-separated fields.
    #[error("cron expression must have exactly 5 fields (minute hour dom month dow), got {found}")]
    WrongFieldCount {
        /// Number of fields observed.
        found: usize,
    },
    /// A field token could not be parsed or violated field bounds.
    #[error("invalid cron field '{field}': {detail}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Safe parse failure reason.
        detail: String,
    },
}

/// Validated standard 5-field UTC cron expression stored as compact bitsets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CronExpr {
    raw: String,
    minutes: u64,
    hours: u32,
    days_of_month: u32,
    months: u16,
    days_of_week: u8,
    dom_wildcard: bool,
    dow_wildcard: bool,
}

impl From<CronExpr> for String {
    fn from(value: CronExpr) -> Self {
        value.raw
    }
}

impl TryFrom<String> for CronExpr {
    type Error = CronError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Whether value `7` wraps to `0` (Sunday alias in the day-of-week cron field).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldWrap {
    Exact,
    SundaySevenToZero,
}

impl CronExpr {
    /// Parses and validates a standard 5-field UTC cron expression.
    ///
    /// # Errors
    /// Returns [`CronError`] when the field count, syntax, step, or numeric bounds are invalid.
    pub fn parse(raw: &str) -> Result<Self, CronError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || !trimmed.is_ascii()
            || trimmed.bytes().any(|b| b.is_ascii_control())
        {
            return Err(CronError::InvalidCharacters);
        }
        let fields: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        if fields.len() != 5 {
            return Err(CronError::WrongFieldCount {
                found: fields.len(),
            });
        }
        let min_str = fields.first().copied().unwrap_or("");
        let hour_str = fields.get(1).copied().unwrap_or("");
        let day_of_month_str = fields.get(2).copied().unwrap_or("");
        let month_str = fields.get(3).copied().unwrap_or("");
        let weekday_str = fields.get(4).copied().unwrap_or("");

        let minutes = parse_field_u64("minute", min_str, 0, 59, FieldWrap::Exact)?;
        let hours_u64 = parse_field_u64("hour", hour_str, 0, 23, FieldWrap::Exact)?;
        let day_of_month_u64 =
            parse_field_u64("day_of_month", day_of_month_str, 1, 31, FieldWrap::Exact)?;
        let month_u64 = parse_field_u64("month", month_str, 1, 12, FieldWrap::Exact)?;
        let weekday_u64 = parse_field_u64(
            "day_of_week",
            weekday_str,
            0,
            7,
            FieldWrap::SundaySevenToZero,
        )?;

        let hours = u32::try_from(hours_u64).unwrap_or(0);
        let days_of_month = u32::try_from(day_of_month_u64).unwrap_or(0);
        let months = u16::try_from(month_u64).unwrap_or(0);
        let days_of_week = u8::try_from(weekday_u64).unwrap_or(0);

        let canonical =
            format!("{min_str} {hour_str} {day_of_month_str} {month_str} {weekday_str}");
        Ok(Self {
            raw: canonical,
            minutes,
            hours,
            days_of_month,
            months,
            days_of_week,
            dom_wildcard: day_of_month_str == "*",
            dow_wildcard: weekday_str == "*",
        })
    }

    /// Returns the normalized 5-field expression string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Converts a fixed east-of-UTC wall clock when a single expression can
    /// preserve its recurrence. Mixed day offsets require an unrestricted date.
    #[must_use]
    pub fn to_utc_from_east_hours(&self, offset: u32) -> Option<Self> {
        if offset >= 24 {
            return None;
        }
        let mut parts = self.raw.split_ascii_whitespace();
        let minute = parts.next()?;
        let _hours = parts.next()?;
        let dom = parts.next()?;
        let month = parts.next()?;
        let dow = parts.next()?;
        let previous = (0..offset).any(|h| bit_u32(self.hours, h));
        let same = (offset..24).any(|h| bit_u32(self.hours, h));
        let hours = (0_u32..24)
            .filter(|h| bit_u32(self.hours, h.saturating_add(offset).rem_euclid(24)))
            .map(|h| h.to_string())
            .collect::<Vec<_>>();
        let hours = if hours.len() == 24 {
            "*".to_owned()
        } else {
            hours.join(",")
        };
        let date = if !previous {
            format!("{dom} {month} {dow}")
        } else if self.dom_wildcard && self.months == 0x1ffe {
            if self.days_of_week == 0x7f {
                "* * *".to_owned()
            } else if same {
                return None;
            } else {
                let days = (0_u8..7)
                    .filter(|d| bit_u8(self.days_of_week, d.saturating_add(1).rem_euclid(7)))
                    .map(|d| d.to_string())
                    .collect::<Vec<_>>();
                format!("* * {}", days.join(","))
            }
        } else if !same && self.dow_wildcard && dom == "1" && month == "1" {
            "31 12 *".to_owned()
        } else {
            return None;
        };
        Self::parse(&format!("{minute} {hours} {date}")).ok()
    }

    /// Computes the earliest UTC Unix timestamp strictly greater than `after_unix` matching this
    /// expression, aligned to the start of the matching minute (`second == 0`).
    #[must_use]
    pub fn next_after(&self, after_unix: i64) -> Option<i64> {
        // Advance strictly past `after_unix` to the next whole minute boundary.
        let base_minute = after_unix.div_euclid(SECS_PER_MINUTE).checked_add(1)?;
        let start_day = base_minute.div_euclid(1_440);
        let start_min_of_day = u32::try_from(base_minute.rem_euclid(1_440)).ok()?;

        for day_offset in 0..=MAX_LOOKAHEAD_DAYS {
            let days_since_epoch = start_day.checked_add(day_offset)?;
            let (year, month, day) = civil_from_days(days_since_epoch);
            let _ = year;
            if !bit_u16(self.months, month) {
                continue;
            }
            let dow = weekday_from_days(days_since_epoch);
            if !self.matches_day(day, dow) {
                continue;
            }

            let min_start = if day_offset == 0 { start_min_of_day } else { 0 };
            let start_hour = min_start.div_euclid(60);
            let start_minute = min_start.rem_euclid(60);

            for hour in start_hour..24 {
                if !bit_u32(self.hours, hour) {
                    continue;
                }
                let m_begin = if hour == start_hour { start_minute } else { 0 };
                for minute in m_begin..60 {
                    if bit_u64(self.minutes, minute) {
                        let day_secs = days_since_epoch.checked_mul(SECS_PER_DAY)?;
                        let hour_secs = i64::from(hour).checked_mul(3_600)?;
                        let minute_secs = i64::from(minute).checked_mul(SECS_PER_MINUTE)?;
                        return day_secs.checked_add(hour_secs)?.checked_add(minute_secs);
                    }
                }
            }
        }
        None
    }

    /// Computes the exact global minimum interval in seconds between consecutive firings across
    /// the full calendar cycle (immune to short-window sampling bypasses such as `06:59 -> 07:00`).
    ///
    /// Returns `None` when the expression never matches any calendar date (for example `0 0 31 2 *`)
    /// or matches fewer than two occurrences within the lookahead cycle.
    #[must_use]
    pub fn min_interval_secs(&self, reference_unix: i64) -> Option<i64> {
        // Compute all matching minute-of-day offsets (0..1440) directly from the bitsets.
        let mut day_minutes: Vec<i64> = Vec::new();
        for hour in 0_u32..24 {
            if !bit_u32(self.hours, hour) {
                continue;
            }
            for minute in 0_u32..60 {
                if bit_u64(self.minutes, minute) {
                    let offset = i64::from(hour)
                        .saturating_mul(60)
                        .saturating_add(i64::from(minute));
                    day_minutes.push(offset);
                }
            }
        }
        let first_min = *day_minutes.first()?;
        let last_min = *day_minutes.last()?;

        // 1. Locate the first matching calendar day within the lookahead window.
        let start_day = reference_unix.div_euclid(SECS_PER_DAY);
        let first_matching_day = (0..=MAX_LOOKAHEAD_DAYS).find_map(|day_offset| {
            let day_num = start_day.checked_add(day_offset)?;
            self.matches_calendar_day(day_num).then_some(day_num)
        })?;

        // 2. Scan a full leap cycle starting from `first_matching_day` so sparse schedules such as
        // `0 0 29 2 *` (Feb 29 every 4 or 8 years) always find their exact minimum day gap.
        let mut prev_matching_day = first_matching_day;
        let mut min_day_gap: Option<i64> = None;
        for day_offset in 1..=MAX_LOOKAHEAD_DAYS {
            let day_num = first_matching_day.checked_add(day_offset)?;
            if !self.matches_calendar_day(day_num) {
                continue;
            }
            let gap = day_num.saturating_sub(prev_matching_day);
            min_day_gap = Some(match min_day_gap {
                Some(cur) => cur.min(gap),
                None => gap,
            });
            prev_matching_day = day_num;
            if gap == 1 {
                // Consecutive calendar days exist; no smaller day gap is possible.
                break;
            }
        }

        let mut min_gap_mins: Option<i64> = None;
        for pair in day_minutes.windows(2) {
            if let [earlier, later] = pair {
                let gap = later.saturating_sub(*earlier);
                min_gap_mins = Some(match min_gap_mins {
                    Some(cur) => cur.min(gap),
                    None => gap,
                });
            }
        }
        if let Some(day_gap) = min_day_gap {
            let wrap_gap = day_gap
                .saturating_mul(1_440)
                .saturating_sub(last_min)
                .saturating_add(first_min);
            min_gap_mins = Some(match min_gap_mins {
                Some(cur) => cur.min(wrap_gap),
                None => wrap_gap,
            });
        }

        min_gap_mins.map(|m| m.saturating_mul(SECS_PER_MINUTE))
    }

    const fn matches_calendar_day(&self, day_num: i64) -> bool {
        let (_year, month, day) = civil_from_days(day_num);
        if !bit_u16(self.months, month) {
            return false;
        }
        let weekday = weekday_from_days(day_num);
        self.matches_day(day, weekday)
    }

    const fn matches_day(&self, month_day: u32, weekday: u8) -> bool {
        let month_day_hit = bit_u32(self.days_of_month, month_day);
        let weekday_hit = bit_u8(self.days_of_week, weekday);
        match (self.dom_wildcard, self.dow_wildcard) {
            (true, true) => true,
            (false, true) => month_day_hit,
            (true, false) => weekday_hit,
            // Standard Vixie cron semantics: when both dom and dow are restricted, either match fires.
            (false, false) => month_day_hit || weekday_hit,
        }
    }
}

fn parse_field_u64(
    field: &'static str,
    raw: &str,
    min: u32,
    max: u32,
    wrap: FieldWrap,
) -> Result<u64, CronError> {
    let wrap_seven_to_zero = wrap == FieldWrap::SundaySevenToZero;
    if raw.is_empty() {
        return Err(CronError::InvalidField {
            field,
            detail: "empty field".to_owned(),
        });
    }
    let mut mask = 0_u64;
    for part in raw.split(',') {
        if part.is_empty() {
            return Err(CronError::InvalidField {
                field,
                detail: "empty list segment".to_owned(),
            });
        }
        let (range_part, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                let parsed_step =
                    rhs.parse::<u32>()
                        .map_err(|parse_err| CronError::InvalidField {
                            field,
                            detail: format!("invalid step '{rhs}': {parse_err}"),
                        })?;
                if parsed_step == 0 || parsed_step > max.saturating_sub(min).saturating_add(1) {
                    return Err(CronError::InvalidField {
                        field,
                        detail: format!("step '{parsed_step}' out of range"),
                    });
                }
                (lhs, parsed_step)
            }
            None => (part, 1),
        };

        let (start, end) = if range_part == "*" {
            let effective_max = if wrap_seven_to_zero { 6 } else { max };
            (min, effective_max)
        } else if let Some((a_raw, b_raw)) = range_part.split_once('-') {
            let a = parse_bound(field, a_raw, min, max)?;
            let b = parse_bound(field, b_raw, min, max)?;
            if a > b {
                return Err(CronError::InvalidField {
                    field,
                    detail: format!("range start {a} exceeds end {b}"),
                });
            }
            (a, b)
        } else {
            let single = parse_bound(field, range_part, min, max)?;
            if part.contains('/') {
                let effective_max = if wrap_seven_to_zero { 6 } else { max };
                (single, effective_max)
            } else {
                (single, single)
            }
        };

        let mut cur = start;
        while cur <= end {
            let normalized = if wrap_seven_to_zero && cur == 7 {
                0
            } else {
                cur
            };
            if let Some(bit) = 1_u64.checked_shl(normalized) {
                mask |= bit;
            }
            match cur.checked_add(step) {
                Some(next) => cur = next,
                None => break,
            }
        }
    }

    if mask == 0 {
        return Err(CronError::InvalidField {
            field,
            detail: "matched no values".to_owned(),
        });
    }
    Ok(mask)
}

fn parse_bound(field: &'static str, token: &str, min: u32, max: u32) -> Result<u32, CronError> {
    let val = token
        .parse::<u32>()
        .map_err(|parse_err| CronError::InvalidField {
            field,
            detail: format!("invalid integer '{token}': {parse_err}"),
        })?;
    if val < min || val > max {
        return Err(CronError::InvalidField {
            field,
            detail: format!("value {val} outside {min}..={max}"),
        });
    }
    Ok(val)
}

const fn bit_u64(mask: u64, idx: u32) -> bool {
    idx < 64 && ((mask >> idx) & 1) == 1
}

const fn bit_u32(mask: u32, idx: u32) -> bool {
    idx < 32 && ((mask >> idx) & 1) == 1
}

const fn bit_u16(mask: u16, idx: u32) -> bool {
    idx < 16 && ((mask >> idx) & 1) == 1
}

const fn bit_u8(mask: u8, idx: u8) -> bool {
    idx < 8 && ((mask >> idx) & 1) == 1
}

/// Howard Hinnant's proleptic Gregorian `civil_from_days` algorithm:
/// maps Unix epoch days (`1970-01-01 == 0`) to `(year, month 1..=12, day 1..=31)`.
const fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = doe
        .saturating_sub(doe.div_euclid(1_460))
        .saturating_add(doe.div_euclid(36_524))
        .saturating_sub(doe.div_euclid(146_096))
        .div_euclid(365);
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe.div_euclid(4))
            .saturating_sub(yoe.div_euclid(100)),
    );
    let mp = doy.saturating_mul(5).saturating_add(2).div_euclid(153);
    let d = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2).div_euclid(5))
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if m <= 2 { y.saturating_add(1) } else { y };
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "m is bounded to 1..=12 and d is bounded to 1..=31"
    )]
    (year, m as u32, d as u32)
}

/// Returns UTC day-of-week (`0` = Sunday .. `6` = Saturday); `1970-01-01` was Thursday (`4`).
const fn weekday_from_days(days_since_epoch: i64) -> u8 {
    let idx = days_since_epoch.saturating_add(4).rem_euclid(7);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "rem_euclid(7) is guaranteed in 0..=6"
    )]
    (idx as u8)
}

#[cfg(test)]
mod tests {
    use super::{CronError, CronExpr, civil_from_days, weekday_from_days};

    #[test]
    fn epoch_and_leap_day_calendar_math_are_exact() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(weekday_from_days(0), 4); // Thursday
        // 2024-02-29 is Unix day 19782 (Thursday).
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(weekday_from_days(19_782), 4);
    }

    #[test]
    fn parses_valid_cron_and_computes_next_fire_and_min_interval() {
        let every_15 = CronExpr::parse("*/15 * * * *").expect("every 15m");
        // 1970-01-01 00:00:00 UTC -> next is 00:15:00 (900)
        assert_eq!(every_15.next_after(0), Some(900));
        assert_eq!(every_15.next_after(900), Some(1_800));
        assert_eq!(every_15.min_interval_secs(0), Some(900));

        // 09:30 every Monday (dow = 1). 1970-01-01 is Thu -> next Mon is 1970-01-05 (day 4).
        let monday = CronExpr::parse("30 9 * * 1").expect("monday 09:30");
        let expected = 4 * 86_400 + 9 * 3_600 + 30 * 60;
        assert_eq!(monday.next_after(0), Some(expected));
        assert_eq!(monday.min_interval_secs(0), Some(7 * 86_400));

        // Sunday alias `7` maps to `0`. 1970-01-04 is day 3 (Sun).
        let sunday = CronExpr::parse("0 0 * * 7").expect("sunday alias");
        assert_eq!(sunday.next_after(0), Some(3 * 86_400));

        // Every minute cron reports 60s minimum interval.
        let fast = CronExpr::parse("* * * * *").expect("every min");
        assert_eq!(fast.min_interval_secs(0), Some(60));

        // Adversarial sampling-bypass regression: 06:59 -> 07:00 is 60s even after >24 sparse firings.
        let sneaky = CronExpr::parse("0,10,20,30,40,50,59 0,2,4,6,7 * * *").expect("sneaky cron");
        assert_eq!(sneaky.min_interval_secs(0), Some(60));

        // Cross-midnight wrap: 23:59 -> 00:00 is 60s on consecutive days.
        let midnight_wrap = CronExpr::parse("0,59 0,23 * * *").expect("midnight wrap");
        assert_eq!(midnight_wrap.min_interval_secs(0), Some(60));

        // Leap-day cron ("0 0 29 2 *") must compute exact 4-year gap (1461 days) from any reference date.
        let leap_day = CronExpr::parse("0 0 29 2 *").expect("leap day cron");
        assert!(leap_day.next_after(0).is_some());
        assert_eq!(leap_day.min_interval_secs(0), Some(1_461 * 86_400));
        // 2026-12-15 00:00:00 UTC -> next is 2028-02-29, following is 2032-02-29 (1461 days apart).
        let dec_2026 = 1_797_292_800;
        assert!(leap_day.next_after(dec_2026).is_some());
        assert_eq!(leap_day.min_interval_secs(dec_2026), Some(1_461 * 86_400));

        // Impossible dates return None cleanly without panicking.
        for impossible in ["0 0 31 2 *", "0 0 31 4 *", "0 0 30 2 *"] {
            let parsed = CronExpr::parse(impossible).expect("syntactically valid cron");
            assert_eq!(parsed.next_after(0), None);
            assert_eq!(parsed.min_interval_secs(0), None);
        }
    }

    #[test]
    fn shifted_weekdays_match_local_calendar_across_year_and_leap_boundaries() {
        for raw in [
            "30 1 * * 1",
            "0 0 * * 7",
            "59 0-7/2 * * 0,2-6/2",
            "15 2,7 * * */2",
            "0 0 1 1 *",
            "*/15 2,9 * * *",
        ] {
            let local = CronExpr::parse(raw).expect("valid");
            let utc = local.to_utc_from_east_hours(8).expect("exact shift");
            for mut now in [0, 1_704_038_400, 1_709_078_400, 1_735_603_200] {
                for _ in 0..12 {
                    let expected = local.next_after(now + 28_800).expect("local run") - 28_800;
                    assert_eq!(utc.next_after(now), Some(expected), "{raw}");
                    now = expected;
                }
            }
        }
        for raw in [
            "0 2,9 * * 1",
            "0 1 29 2 *",
            "0 1 1 * *",
            "0 1 * 1 1",
            "0 1 1 * 1",
        ] {
            assert!(
                CronExpr::parse(raw)
                    .expect("valid")
                    .to_utc_from_east_hours(8)
                    .is_none()
            );
        }
    }

    #[test]
    fn rejects_malformed_and_out_of_range_cron_expressions_fail_closed() {
        assert!(matches!(
            CronExpr::parse(""),
            Err(CronError::InvalidCharacters)
        ));
        assert!(matches!(
            CronExpr::parse("0 * * *"),
            Err(CronError::WrongFieldCount { found: 4 })
        ));
        assert!(matches!(
            CronExpr::parse("0 * * * * *"),
            Err(CronError::WrongFieldCount { found: 6 })
        ));
        assert!(matches!(
            CronExpr::parse("60 * * * *"),
            Err(CronError::InvalidField {
                field: "minute",
                ..
            })
        ));
        assert!(matches!(
            CronExpr::parse("*/0 * * * *"),
            Err(CronError::InvalidField {
                field: "minute",
                ..
            })
        ));
        assert!(matches!(
            CronExpr::parse("0 24 * * *"),
            Err(CronError::InvalidField { field: "hour", .. })
        ));
        assert!(matches!(
            CronExpr::parse("0 0 0 * *"),
            Err(CronError::InvalidField {
                field: "day_of_month",
                ..
            })
        ));
        assert!(matches!(
            CronExpr::parse("0 0 1 13 *"),
            Err(CronError::InvalidField { field: "month", .. })
        ));
        assert!(matches!(
            CronExpr::parse("0 0 * * 8"),
            Err(CronError::InvalidField {
                field: "day_of_week",
                ..
            })
        ));
        assert!(serde_json::from_str::<CronExpr>(r#""bad cron""#).is_err());
        assert!(serde_json::from_str::<CronExpr>(r#""*/10 * * * *""#).is_ok());
    }
}
