// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Five-field cron expressions in UTC (backup-restore.md §6 "Schedules and retention as built",
//! PD-765): `minute hour day-of-month month day-of-week`, with `*`, numbers, `a-b`, lists,
//! steps (`*/n`, `a-b/n`, `a/n` = `a-max/n`), month names `JAN`–`DEC` and day names `SUN`–`SAT`
//! (`0` and `7` are Sunday). When both day fields are restricted a day matches either (classic
//! cron); when one is `*` only the other counts.
//!
//! Times are whole minutes since the Unix epoch; [`Cron::latest_in`] walks minutes backwards,
//! which is bounded by the caller's window (a schedule looks back only to its last fire).

use crate::id::civil_from_days;

/// Minutes in five years: the horizon within which an expression must fire.
pub const HORIZON_MINUTES: i64 = 5 * 366 * 24 * 60;

/// A parsed expression: one bit per allowed value of each field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cron {
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    days_star: bool,
    weekdays_star: bool,
}

const MONTHS: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];
const DAYS: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

/// One field's bits; `names` map to `offset + index`.
fn field(text: &str, min: u32, max: u32, names: &[&str], offset: u32) -> Result<u64, String> {
    let value = |s: &str| -> Result<u32, String> {
        let upper = s.to_ascii_uppercase();
        if let Some(i) = names.iter().position(|n| *n == upper) {
            return Ok(offset + u32::try_from(i).unwrap_or(0));
        }
        let v: u32 = s.parse().map_err(|_| format!("{s:?} is not a number"))?;
        if (min..=max).contains(&v) {
            Ok(v)
        } else {
            Err(format!("{v} is outside {min}-{max}"))
        }
    };
    let mut bits = 0u64;
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step: u32 = s
                    .parse()
                    .map_err(|_| format!("step {s:?} is not a number"))?;
                if step == 0 {
                    return Err("a step of 0".into());
                }
                (r, step)
            }
            None => (part, 1),
        };
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (value(a)?, value(b)?)
        } else if part.contains('/') {
            (value(range)?, max)
        } else {
            let v = value(range)?;
            (v, v)
        };
        if lo > hi {
            return Err(format!("range {range:?} is reversed"));
        }
        let mut v = lo;
        while v <= hi {
            bits |= 1 << v;
            v += step;
        }
    }
    Ok(bits)
}

impl Cron {
    /// Parses `text` (module docs).
    ///
    /// # Errors
    /// Why the expression is malformed, or that it never fires within five years.
    pub fn parse(text: &str) -> Result<Self, String> {
        let fields: Vec<&str> = text.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = fields.as_slice() else {
            return Err(format!(
                "{text:?}: expected 5 fields (minute hour day-of-month month day-of-week)"
            ));
        };
        let wrap = |what: &str, r: Result<u64, String>| r.map_err(|e| format!("{what}: {e}"));
        let weekdays = wrap("day of week", field(weekday, 0, 7, &DAYS, 0))?;
        let cron = Self {
            minutes: wrap("minute", field(minute, 0, 59, &[], 0))?,
            hours: wrap("hour", field(hour, 0, 23, &[], 0))?,
            days: wrap("day of month", field(day, 1, 31, &[], 0))?,
            months: wrap("month", field(month, 1, 12, &MONTHS, 1))?,
            // `7` is Sunday too.
            weekdays: (weekdays | (weekdays >> 7)) & 0x7f,
            days_star: *day == "*",
            weekdays_star: *weekday == "*",
        };
        if cron.next_after(0).is_none() {
            return Err(format!("{text:?} never fires"));
        }
        Ok(cron)
    }

    /// Whether minute `m` (since the Unix epoch, UTC) matches.
    #[must_use]
    pub fn matches(&self, m: i64) -> bool {
        let days = m.div_euclid(1440);
        let in_day = m.rem_euclid(1440);
        let (hour, minute) = (in_day / 60, in_day % 60);
        let (_, month, day) = civil_from_days(days);
        // 1970-01-01 was a Thursday.
        let weekday = (days + 4).rem_euclid(7);
        let day_ok = self.days & (1 << day) != 0;
        let weekday_ok = self.weekdays & (1 << weekday) != 0;
        let date_ok = match (self.days_star, self.weekdays_star) {
            (true, true) => true,
            (false, true) => day_ok,
            (true, false) => weekday_ok,
            (false, false) => day_ok || weekday_ok,
        };
        date_ok
            && self.minutes & (1 << minute) != 0
            && self.hours & (1 << hour) != 0
            && self.months & (1 << month) != 0
    }

    /// The latest matching minute in `(after, at]`, if any.
    #[must_use]
    pub fn latest_in(&self, after: i64, at: i64) -> Option<i64> {
        // Walking from the end finds the latest first; `after` bounds the walk.
        let mut m = at;
        while m > after {
            if self.matches(m) {
                return Some(m);
            }
            m -= 1;
        }
        None
    }

    /// The first matching minute after `from`, within five years.
    #[must_use]
    pub fn next_after(&self, from: i64) -> Option<i64> {
        (from + 1..=from + HORIZON_MINUTES).find(|m| self.matches(*m))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-13 00:00 UTC (a Sunday), in minutes.
    const SUN_2026_12_13: i64 = 20_800 * 1440;

    #[test]
    fn tc_bkp_011_cron_fields_and_names() {
        let c = Cron::parse("0 2 * * SUN").unwrap();
        assert!(c.matches(SUN_2026_12_13 + 120));
        assert!(!c.matches(SUN_2026_12_13 + 121));
        assert!(!c.matches(SUN_2026_12_13 + 1440 + 120), "Monday");
        // 7 is Sunday too; lists, ranges, steps.
        assert_eq!(Cron::parse("0 2 * * 7").unwrap(), c);
        let c = Cron::parse("*/15 9-17 * * MON-FRI").unwrap();
        assert!(c.matches(SUN_2026_12_13 + 1440 + 9 * 60 + 45));
        assert!(!c.matches(SUN_2026_12_13 + 1440 + 9 * 60 + 46));
        assert!(!c.matches(SUN_2026_12_13 + 9 * 60), "Sunday");
        let c = Cron::parse("5,10 0 1 jan *").unwrap();
        // 2027-01-01 00:05.
        assert!(c.matches(SUN_2026_12_13 + 19 * 1440 + 5));
        // Both day fields restricted: either matches (13th, or any Monday).
        let c = Cron::parse("0 0 13 * MON").unwrap();
        assert!(c.matches(SUN_2026_12_13));
        assert!(c.matches(SUN_2026_12_13 + 1440));
        assert!(!c.matches(SUN_2026_12_13 + 2 * 1440));
        // `a/n` = `a-max/n`.
        let c = Cron::parse("30/10 * * * *").unwrap();
        assert!(c.matches(SUN_2026_12_13 + 50) && !c.matches(SUN_2026_12_13 + 20));
    }

    #[test]
    fn tc_bkp_011_cron_search() {
        let c = Cron::parse("0 * * * *").unwrap();
        let now = SUN_2026_12_13 + 125;
        assert_eq!(c.latest_in(now - 600, now), Some(SUN_2026_12_13 + 120));
        assert_eq!(
            c.latest_in(SUN_2026_12_13 + 120, now),
            None,
            "after is excluded"
        );
        assert_eq!(c.next_after(now), Some(SUN_2026_12_13 + 180));
        // 29 February only: fires within the horizon.
        assert!(Cron::parse("0 0 29 2 *").is_ok());
    }

    #[test]
    fn tc_bkp_011_cron_rejects_malformed_and_impossible() {
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5-1 * * * *",
            "x * * * *",
            "0 0 30 2 *",
        ] {
            assert!(Cron::parse(bad).is_err(), "{bad:?}");
        }
    }
}
