//! Host-side doubles for the runtime seam, so handlers can be unit-tested with `cargo test`.
//!
//! These approximate JavaScript closely enough for logic tests. They are not the reference: the
//! HTTP contract suite (`services/contract-tests`) runs the real Worker on workerd and is what
//! judges byte-level behaviour.

use std::cell::Cell;

use crate::json::Raw;
use crate::runtime::{Field, JsonFields, Runtime};

/// A deterministic runtime: the clock starts at a fixed instant and moves one millisecond each
/// time it is read, and UUIDs count up.
pub struct TestRuntime {
    clock_ms: Cell<f64>,
    uuids: Cell<u64>,
}

/// 2026-01-01T00:00:00.000Z.
pub const EPOCH_MS: f64 = 1_767_225_600_000.0;

impl Default for TestRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl TestRuntime {
    pub fn new() -> Self {
        TestRuntime { clock_ms: Cell::new(EPOCH_MS), uuids: Cell::new(0) }
    }

    pub fn at(ms: f64) -> Self {
        TestRuntime { clock_ms: Cell::new(ms), uuids: Cell::new(0) }
    }

    pub fn advance(&self, ms: f64) {
        self.clock_ms.set(self.clock_ms.get() + ms);
    }

    fn tick(&self) -> f64 {
        let now = self.clock_ms.get();
        self.clock_ms.set(now + 1.0);
        now
    }
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(if month > 2 { month - 3 } else { month + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `new Date(ms).toISOString()` for dates in the common era.
pub fn iso_from_ms(ms: f64) -> String {
    let total = ms.floor() as i64;
    let (days, rem) = (total.div_euclid(86_400_000), total.rem_euclid(86_400_000));
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z", rem / 3_600_000, rem / 60_000 % 60, rem / 1000 % 60, rem % 1000)
}

/// `Date.parse` for the one format the stores write (`toISOString` output); NaN otherwise.
pub fn ms_from_iso(text: &str) -> f64 {
    let b = text.as_bytes();
    let shape = b.len() == 24
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'.',
            23 => *c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !shape {
        return f64::NAN;
    }
    let num = |range: std::ops::Range<usize>| text[range].parse::<i64>().unwrap_or(0);
    let days = days_from_civil(num(0..4), num(5..7) as u32, num(8..10) as u32);
    (days * 86_400_000 + num(11..13) * 3_600_000 + num(14..16) * 60_000 + num(17..19) * 1000 + num(20..23)) as f64
}

/// `decodeURIComponent`, or `decodeURI` when `keep_reserved` (which leaves `;/?:@&=+$,#` encoded).
fn percent_decode(text: &str, keep_reserved: bool) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            out.push(bytes[index]);
            index += 1;
            continue;
        }
        let hex = text.get(index + 1..index + 3)?;
        let byte = u8::from_str_radix(hex, 16).ok()?;
        if keep_reserved && b";/?:@&=+$,#".contains(&byte) {
            out.extend_from_slice(&bytes[index..index + 3]);
        } else {
            out.push(byte);
        }
        index += 3;
    }
    String::from_utf8(out).ok()
}

/// `JSON.stringify` for a parsed value. serde_json writes an integral float as `1.0`; JavaScript
/// writes `1`.
fn stringify(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() && f.fract() == 0.0 && f.abs() < 1e21 => format!("{f:.0}"),
            _ => n.to_string(),
        },
        serde_json::Value::Array(items) => crate::json::array(&items.iter().map(stringify).collect::<Vec<_>>()),
        serde_json::Value::Object(map) => {
            let mut out = crate::json::Object::new();
            for (key, item) in map {
                out.set(key, Raw::trusted(stringify(item)));
            }
            out.to_json()
        }
        other => other.to_string(),
    }
}

impl Runtime for TestRuntime {
    fn now_ms(&self) -> f64 {
        self.tick()
    }

    fn now_iso(&self) -> String {
        iso_from_ms(self.tick())
    }

    fn parse_date(&self, text: &str) -> f64 {
        ms_from_iso(text)
    }

    fn random_uuid(&self) -> String {
        let n = self.uuids.get() + 1;
        self.uuids.set(n);
        format!("00000000-0000-4000-8000-{n:012x}")
    }

    fn decode_uri(&self, text: &str) -> Option<String> {
        percent_decode(text, true)
    }

    fn decode_uri_component(&self, text: &str) -> Option<String> {
        percent_decode(text, false)
    }

    fn url_pathname(&self, pathname: &str) -> String {
        // The URL parser leaves percent signs alone; that is all the callers rely on.
        pathname.replace(' ', "%20")
    }

    fn json_normalize(&self, text: &str) -> Option<Raw> {
        serde_json::from_str::<serde_json::Value>(text).ok().map(|value| Raw::trusted(stringify(&value)))
    }

    fn json_fields(&self, text: &str, keys: &[&str]) -> JsonFields {
        match serde_json::from_str::<serde_json::Value>(text) {
            Err(_) => JsonFields::Invalid,
            Ok(serde_json::Value::Null) => JsonFields::Null,
            Ok(serde_json::Value::Object(map)) => JsonFields::Fields(
                keys.iter().map(|key| map.get(*key).map_or(Field::Absent, |value| Field::Value(Raw::trusted(stringify(value))))).collect(),
            ),
            Ok(_) => JsonFields::Fields(keys.iter().map(|_| Field::Absent).collect()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_round_trip() {
        assert_eq!(iso_from_ms(EPOCH_MS), "2026-01-01T00:00:00.000Z");
        assert_eq!(iso_from_ms(0.0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_from_ms(1_709_210_096_789.0), "2024-02-29T12:34:56.789Z");
        for ms in [0.0, EPOCH_MS, 1_709_210_096_789.0, 951_782_400_000.0] {
            assert_eq!(ms_from_iso(&iso_from_ms(ms)), ms);
        }
        assert!(ms_from_iso("not a date").is_nan());
        assert!(ms_from_iso("2026-01-01").is_nan());
    }

    #[test]
    fn clock_moves_forward_and_uuids_differ() {
        let rt = TestRuntime::new();
        let (a, b) = (rt.now_iso(), rt.now_iso());
        assert!(a < b);
        assert_ne!(rt.random_uuid(), rt.random_uuid());
    }

    #[test]
    fn json_double_keeps_order_and_reads_fields() {
        let rt = TestRuntime::new();
        assert_eq!(rt.json_normalize(r#" { "b" : 1.0 , "a" : [ 1.5, "x" ] } "#).unwrap().as_str(), r#"{"b":1,"a":[1.5,"x"]}"#);
        assert_eq!(rt.json_normalize("{"), None);
        assert_eq!(rt.json_fields("null", &["a"]), JsonFields::Null);
        assert_eq!(rt.json_fields("{", &["a"]), JsonFields::Invalid);
        assert_eq!(rt.json_fields("[]", &["a"]), JsonFields::Fields(vec![Field::Absent]));
        assert_eq!(
            rt.json_fields(r#"{"a":null,"c":{"k":1}}"#, &["a", "b", "c"]),
            JsonFields::Fields(vec![Field::Value(Raw::null()), Field::Absent, Field::Value(Raw::trusted(r#"{"k":1}"#))])
        );
    }
}
