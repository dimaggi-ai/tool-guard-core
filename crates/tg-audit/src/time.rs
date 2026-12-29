use std::cmp::Ordering;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::Error;

/// Unix seconds for Go's zero time (0001-01-01T00:00:00Z).
const GO_ZERO_UNIX_SECS: i64 = -62_135_596_800;

/// Nanosecond-precision timestamp compatible with Go's time.Time RFC3339Nano JSON format.
#[derive(Debug, Clone, Copy)]
pub struct Timestamp {
    /// Seconds since 1970-01-01T00:00:00Z (UTC).
    secs: i64,
    /// Nanoseconds in 0..1_000_000_000.
    nanos: u32,
    /// Original timezone offset in seconds east of UTC (kept for wire round-trip).
    offset_secs: i32,
}

impl Default for Timestamp {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Timestamp {
    /// Go's zero time: 0001-01-01T00:00:00Z.
    pub const ZERO: Self = Self {
        secs: GO_ZERO_UNIX_SECS,
        nanos: 0,
        offset_secs: 0,
    };

    pub fn is_zero(&self) -> bool {
        self.secs == GO_ZERO_UNIX_SECS && self.nanos == 0
    }

    pub fn from_unix_utc(secs: i64, nanos: u32) -> Result<Self, Error> {
        if nanos >= 1_000_000_000 {
            return Err(Error::Timestamp(format!("nanos out of range: {nanos}")));
        }
        Ok(Self {
            secs,
            nanos,
            offset_secs: 0,
        })
    }

    pub fn now_utc() -> Self {
        let (secs, nanos) = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                let secs = -(d.as_secs() as i64);
                match d.subsec_nanos() {
                    0 => (secs, 0),
                    n => (secs - 1, 1_000_000_000 - n),
                }
            }
        };
        Self {
            secs,
            nanos,
            offset_secs: 0,
        }
    }

    pub fn unix_secs(&self) -> i64 {
        self.secs
    }

    pub fn subsec_nanos(&self) -> u32 {
        self.nanos
    }

    pub fn to_utc(self) -> Self {
        Self {
            offset_secs: 0,
            ..self
        }
    }

    /// Parses strict RFC3339 / RFC3339Nano matching Go's time.Time.UnmarshalJSON.
    pub fn parse_rfc3339(s: &str) -> Result<Self, Error> {
        let b = s.as_bytes();
        // Minimum length: YYYY-MM-DDTHH:MM:SSZ = 20 bytes.
        if b.len() < 20 {
            return Err(Error::Timestamp(format!("invalid RFC3339 timestamp {s:?}")));
        }
        let part = |start: usize, separator: u8| {
            if b[start - 1] != separator {
                return Err(Error::Timestamp(format!(
                    "expected '{}' in {s:?}",
                    separator as char
                )));
            }
            parse_digits(b, start, 2)
        };
        let year = parse_digits(b, 0, 4)?;
        let month = part(5, b'-')?;
        let day = part(8, b'-')?;
        let hour = part(11, b'T')?;
        let minute = part(14, b':')?;
        let second = part(17, b':')?;

        if !(1..=12).contains(&month) {
            return Err(Error::Timestamp(format!("month out of range in {s:?}")));
        }
        if !(1..=days_in_month(year as i32, month)).contains(&day) {
            return Err(Error::Timestamp(format!("day out of range in {s:?}")));
        }
        for (field, value, max) in [
            ("hour", hour, 23),
            ("minute", minute, 59),
            ("second", second, 59),
        ] {
            if value > max {
                return Err(Error::Timestamp(format!("{field} out of range in {s:?}")));
            }
        }

        let mut i = 19;
        let mut nanos: u32 = 0;
        if i < b.len() && b[i] == b'.' {
            i += 1;
            let frac_start = i;
            let mut scale: u32 = 100_000_000;
            while i < b.len() && b[i].is_ascii_digit() {
                if scale > 0 {
                    nanos += (b[i] - b'0') as u32 * scale;
                    scale /= 10;
                }
                i += 1;
            }
            if i == frac_start {
                return Err(Error::Timestamp(format!(
                    "empty fractional seconds in {s:?}"
                )));
            }
        }

        if i >= b.len() {
            return Err(Error::Timestamp(format!("missing timezone in {s:?}")));
        }
        let offset_secs: i32 = match b[i] {
            b'Z' => {
                if i + 1 != b.len() {
                    return Err(Error::Timestamp(format!("trailing bytes after Z in {s:?}")));
                }
                0
            }
            b'+' | b'-' => {
                let sign = if b[i] == b'+' { 1 } else { -1 };
                if i + 6 != b.len() || b[i + 3] != b':' {
                    return Err(Error::Timestamp(format!(
                        "invalid timezone offset in {s:?}"
                    )));
                }
                let tz_h = parse_digits(b, i + 1, 2)?;
                let tz_m = parse_digits(b, i + 4, 2)?;
                if tz_h > 23 || tz_m > 59 {
                    return Err(Error::Timestamp(format!(
                        "timezone offset out of range in {s:?}"
                    )));
                }
                sign * ((tz_h as i32) * 3600 + (tz_m as i32) * 60)
            }
            _ => {
                return Err(Error::Timestamp(format!(
                    "invalid timezone designator in {s:?}"
                )))
            }
        };

        let days = days_from_civil(year as i64, month, day);
        let local_secs =
            days * 86_400 + (hour as i64) * 3600 + (minute as i64) * 60 + (second as i64);
        let utc_secs = local_secs - (offset_secs as i64);

        Ok(Self {
            secs: utc_secs,
            nanos,
            offset_secs,
        })
    }

    /// Formats in UTC matching Go's t.UTC().Format(time.RFC3339Nano).
    pub fn format_rfc3339_utc(&self) -> String {
        format_rfc3339_parts(self.secs, self.nanos, 0)
    }

    /// Formats preserving the stored timezone offset (matching Go's time.Time.MarshalJSON).
    pub fn format_rfc3339(&self) -> String {
        format_rfc3339_parts(self.secs, self.nanos, self.offset_secs)
    }
}

impl PartialEq for Timestamp {
    fn eq(&self, other: &Self) -> bool {
        self.secs == other.secs && self.nanos == other.nanos
    }
}

impl Eq for Timestamp {}

impl PartialOrd for Timestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Timestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.secs
            .cmp(&other.secs)
            .then_with(|| self.nanos.cmp(&other.nanos))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_rfc3339_utc())
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.format_rfc3339())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(Timestamp::ZERO),
            Some(s) => Timestamp::parse_rfc3339(&s).map_err(serde::de::Error::custom),
        }
    }
}

fn parse_digits(b: &[u8], start: usize, len: usize) -> Result<u32, Error> {
    let mut val: u32 = 0;
    for &c in &b[start..start + len] {
        if !c.is_ascii_digit() {
            return Err(Error::Timestamp("non-digit in timestamp".to_string()));
        }
        val = val * 10 + (c - b'0') as u32;
    }
    Ok(val)
}

fn is_leap(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Proleptic Gregorian days since 1970-01-01 (civil calendar algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

fn format_rfc3339_parts(utc_secs: i64, nanos: u32, offset_secs: i32) -> String {
    let local_secs = utc_secs + offset_secs as i64;
    let days = local_secs.div_euclid(86_400);
    let secs_of_day = local_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);

    let mut out = String::with_capacity(35);
    if year < 0 {
        out.push('-');
        let abs_y = (-year) as u64;
        out.push_str(&format!("{abs_y:04}"));
    } else {
        out.push_str(&format!("{year:04}"));
    }
    out.push_str(&format!(
        "-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
    ));

    if nanos > 0 {
        let frac = format!("{nanos:09}");
        let trimmed = frac.trim_end_matches('0');
        out.push('.');
        out.push_str(trimmed);
    }

    if offset_secs == 0 {
        out.push('Z');
    } else {
        let sign = if offset_secs > 0 { '+' } else { '-' };
        let abs_off = offset_secs.unsigned_abs();
        let tz_h = abs_off / 3600;
        let tz_m = (abs_off % 3600) / 60;
        out.push_str(&format!("{sign}{tz_h:02}:{tz_m:02}"));
    }
    out
}
