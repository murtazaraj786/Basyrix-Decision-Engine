//! The seam to the JavaScript runtime.
//!
//! Anything whose exact behaviour is defined by JavaScript, and which a caller can observe, is
//! asked of the runtime instead of being approximated in Rust: timestamps, date parsing, URI
//! decoding, UUIDs and JSON normalisation. In a Worker these are the real built-ins
//! (`worker::WorkerRuntime`, compiled for `wasm32`); in host tests a double stands in
//! (`testing::TestRuntime`).

use crate::json::Raw;

/// One property read off a parsed JSON body: `body[key]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    /// `undefined`: the key is absent, or the body is not an object.
    Absent,
    Value(Raw),
    /// Present, but `JSON.stringify` threw on it (nesting too deep for the engine). The
    /// TypeScript handlers only fail at the point they serialise the value, so this is carried
    /// until then rather than failing the whole body.
    Unserialisable,
}

impl Field {
    pub fn value(&self) -> Option<&Raw> {
        match self {
            Field::Value(raw) => Some(raw),
            _ => None,
        }
    }

    /// `value === undefined`.
    pub fn is_absent(&self) -> bool {
        matches!(self, Field::Absent)
    }

    /// `value == null`: what the `??` operator falls back on.
    pub fn is_nullish(&self) -> bool {
        match self {
            Field::Absent => true,
            Field::Value(raw) => raw.is_null(),
            Field::Unserialisable => false,
        }
    }
}

/// The result of `const body = JSON.parse(text)` followed by reading properties off it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonFields {
    /// `JSON.parse` threw.
    Invalid,
    /// The body is `null`: reading a property off it throws a TypeError.
    Null,
    /// One entry per requested key, in order.
    Fields(Vec<Field>),
}

pub trait Runtime {
    /// `Date.now()`.
    fn now_ms(&self) -> f64;
    /// `new Date().toISOString()`: always millisecond precision with a `Z` suffix.
    fn now_iso(&self) -> String;
    /// `Date.parse(text)`; NaN when the text is not a date.
    fn parse_date(&self, text: &str) -> f64;
    /// `crypto.randomUUID()`.
    fn random_uuid(&self) -> String;
    /// `decodeURI(text)`; `None` when it throws.
    fn decode_uri(&self, text: &str) -> Option<String>;
    /// `decodeURIComponent(text)`; `None` when it throws.
    fn decode_uri_component(&self, text: &str) -> Option<String>;
    /// `const u = new URL("http://localhost"); u.pathname = pathname; return u.pathname`.
    fn url_pathname(&self, pathname: &str) -> String;
    /// `JSON.stringify(JSON.parse(text))`; `None` when either throws.
    fn json_normalize(&self, text: &str) -> Option<Raw>;
    /// `JSON.parse(text)`, then `JSON.stringify(body[key])` for each key.
    fn json_fields(&self, text: &str, keys: &[&str]) -> JsonFields;
}
