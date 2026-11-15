//! JSON carried as text, exactly as `JSON.stringify` wrote it.
//!
//! The TypeScript Workers parse a body with `JSON.parse`, pass values around as JavaScript
//! values and answer with `JSON.stringify`. Callers see the consequences: `1.0` comes back as
//! `1`, `1e21` as `1e+21`, integer-like keys move to the front, a duplicate key keeps its last
//! value. A Rust JSON model would re-derive each of those rules and get some of them subtly
//! wrong, so values here are never re-modelled. The runtime seam ([`crate::Runtime`]) has
//! JavaScript normalise the text once, and from then on a value is an opaque [`Raw`] fragment
//! that is copied into the response byte for byte. Rust only looks at what a handler has to
//! decide on: is it a string, is it nullish, is it truthy.

use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

use crate::Fault;

/// One complete JSON value in `JSON.stringify`'s output form (no insignificant whitespace).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Raw(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

impl Raw {
    /// Wraps text the caller knows is already in `JSON.stringify` form: it came from JavaScript.
    pub fn trusted(text: impl Into<String>) -> Self {
        Raw(text.into())
    }

    /// `JSON.stringify(value)` for a string.
    pub fn string(value: &str) -> Self {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for c in value.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\u{0008}' => out.push_str("\\b"),
                '\u{000C}' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c < '\u{0020}' => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        Raw(out)
    }

    pub fn bool(value: bool) -> Self {
        Raw(if value { "true" } else { "false" }.to_owned())
    }

    pub fn null() -> Self {
        Raw("null".to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn kind(&self) -> Kind {
        match self.0.as_bytes().first() {
            Some(b'"') => Kind::String,
            Some(b'{') => Kind::Object,
            Some(b'[') => Kind::Array,
            Some(b't' | b'f') => Kind::Bool,
            Some(b'n') => Kind::Null,
            _ => Kind::Number,
        }
    }

    pub fn is_null(&self) -> bool {
        self.kind() == Kind::Null
    }

    pub fn is_string(&self) -> bool {
        self.kind() == Kind::String
    }

    /// `Boolean(value)`. In stringify form the falsy values are exactly these four: `-0` and
    /// `0.0` are already written `0`, and JSON has no `NaN` or `undefined`.
    pub fn is_truthy(&self) -> bool {
        !matches!(self.0.as_str(), "false" | "null" | "0" | "\"\"")
    }

    /// The string this fragment encodes, or `None` when it is not a string. A string holding an
    /// unpaired surrogate (legal in JavaScript, not in Rust) also gives `None`.
    pub fn decode_string(&self) -> Option<String> {
        if !self.is_string() {
            return None;
        }
        serde_json::from_str::<String>(&self.0).ok()
    }

    /// `typeof value === "string" && value.trim() !== ""`. An unpaired surrogate is not
    /// whitespace, so a string Rust cannot decode is by definition not blank.
    pub fn is_non_blank_string(&self) -> bool {
        if !self.is_string() {
            return false;
        }
        match serde_json::from_str::<String>(&self.0) {
            Ok(text) => !crate::text::js_trim(&text).is_empty(),
            Err(_) => true,
        }
    }
}

impl fmt::Display for Raw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A JSON object whose keys keep their order, as a JavaScript object's do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Object(Vec<(String, Raw)>);

impl Object {
    pub fn new() -> Self {
        Object(Vec::new())
    }

    pub fn get(&self, key: &str) -> Option<&Raw> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Assignment: an existing key keeps its position (as `{ ...row, key: value }` does), a new
    /// key goes last.
    pub fn set(&mut self, key: &str, value: Raw) -> &mut Self {
        match self.0.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value,
            None => self.0.push((key.to_owned(), value)),
        }
        self
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(k, _)| k.as_str())
    }

    pub fn to_json(&self) -> String {
        let mut out = String::from("{");
        for (index, (key, value)) in self.0.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(Raw::string(key).as_str());
            out.push(':');
            out.push_str(value.as_str());
        }
        out.push('}');
        out
    }

    /// Reads one object from `JSON.stringify` output. Values are kept as text, never re-modelled.
    pub fn parse(text: &str) -> Result<Self, Fault> {
        serde_json::from_str::<Object>(text).map_err(|e| Fault::new(format!("unreadable JSON object: {e}")))
    }

    /// Reads an array of objects (a D1 result set) from `JSON.stringify` output.
    pub fn parse_array(text: &str) -> Result<Vec<Self>, Fault> {
        serde_json::from_str::<Vec<Object>>(text).map_err(|e| Fault::new(format!("unreadable JSON array: {e}")))
    }
}

impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Ordered;
        impl<'de> Visitor<'de> for Ordered {
            type Value = Object;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Object, A::Error> {
                let mut out = Object::new();
                while let Some((key, value)) = map.next_entry::<String, Box<RawValue>>()? {
                    out.set(&key, Raw(value.get().to_owned()));
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(Ordered)
    }
}

/// `JSON.stringify` of an array whose items are already serialised.
pub fn array(items: &[String]) -> String {
    format!("[{}]", items.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_escaped_as_json_stringify_escapes_them() {
        assert_eq!(Raw::string("plain").as_str(), r#""plain""#);
        assert_eq!(Raw::string("a\"b\\c").as_str(), r#""a\"b\\c""#);
        assert_eq!(Raw::string("\u{8}\u{c}\n\r\t").as_str(), r#""\b\f\n\r\t""#);
        assert_eq!(Raw::string("\u{0}\u{1f}\u{b}").as_str(), r#""\u0000\u001f\u000b""#);
        // Not escaped by JSON.stringify: DEL, the line separators, non-ASCII, the solidus.
        assert_eq!(Raw::string("\u{7f}\u{2028}\u{e9}\u{1f600}/<>&'").as_str(), "\"\u{7f}\u{2028}\u{e9}\u{1f600}/<>&'\"");
    }

    #[test]
    fn truthiness_matches_boolean() {
        for falsy in ["false", "null", "0", "\"\""] {
            assert!(!Raw::trusted(falsy).is_truthy(), "{falsy}");
        }
        for truthy in ["true", "1", "-1", "0.5", "\"0\"", "\"false\"", "\" \"", "[]", "{}", "1e-7"] {
            assert!(Raw::trusted(truthy).is_truthy(), "{truthy}");
        }
    }

    #[test]
    fn kinds() {
        assert_eq!(Raw::trusted("null").kind(), Kind::Null);
        assert_eq!(Raw::trusted("true").kind(), Kind::Bool);
        assert_eq!(Raw::trusted("-1.5e+21").kind(), Kind::Number);
        assert_eq!(Raw::trusted("\"x\"").kind(), Kind::String);
        assert_eq!(Raw::trusted("[1]").kind(), Kind::Array);
        assert_eq!(Raw::trusted("{}").kind(), Kind::Object);
    }

    #[test]
    fn blank_strings() {
        assert!(Raw::string("x").is_non_blank_string());
        assert!(!Raw::string("").is_non_blank_string());
        assert!(!Raw::string(" \t\n\u{a0}\u{feff}").is_non_blank_string());
        assert!(!Raw::trusted("7").is_non_blank_string());
        assert!(!Raw::trusted("null").is_non_blank_string());
        assert!(!Raw::trusted("[\"x\"]").is_non_blank_string());
        // An unpaired surrogate cannot be decoded into a Rust string, and is not whitespace.
        assert!(Raw::trusted(r#""\ud800""#).is_non_blank_string());
        assert_eq!(Raw::trusted(r#""\ud800""#).decode_string(), None);
        assert_eq!(Raw::trusted(r#""a\nb""#).decode_string().as_deref(), Some("a\nb"));
    }

    #[test]
    fn objects_keep_key_order_and_copy_values_verbatim() {
        let text = r#"{"id":"a","n":1e+21,"big":9007199254740992,"nested":{"2":"b","a":[1,{"z":null}]},"s":"\u0000é"}"#;
        let object = Object::parse(text).unwrap();
        assert_eq!(object.keys().collect::<Vec<_>>(), ["id", "n", "big", "nested", "s"]);
        assert_eq!(object.get("n").unwrap().as_str(), "1e+21");
        assert_eq!(object.to_json(), text);
    }

    #[test]
    fn deep_values_are_not_walked() {
        // serde_json's recursion limit must not apply to a value that is only carried.
        let deep = format!("{{\"w\":{}{}}}", "[".repeat(5000), "]".repeat(5000));
        let object = Object::parse(&deep).unwrap();
        assert_eq!(object.to_json(), deep);
    }

    #[test]
    fn unpaired_surrogates_inside_a_value_are_carried() {
        let text = r#"{"name":"\ud800","workflow":{"s":"\udc00x"}}"#;
        assert_eq!(Object::parse(text).unwrap().to_json(), text);
    }

    #[test]
    fn assignment_keeps_position_or_appends() {
        let mut object = Object::parse(r#"{"id":"a","name":"old","tenant_id":"t"}"#).unwrap();
        object.set("name", Raw::string("new")).set("extra", Raw::bool(true));
        assert_eq!(object.to_json(), r#"{"id":"a","name":"new","tenant_id":"t","extra":true}"#);
    }

    #[test]
    fn arrays_of_rows() {
        let rows = Object::parse_array(r#"[{"a":1},{"a":2,"b":null}]"#).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(array(&rows.iter().map(Object::to_json).collect::<Vec<_>>()), r#"[{"a":1},{"a":2,"b":null}]"#);
        assert_eq!(array(&[]), "[]");
        assert!(Object::parse("[]").is_err());
        assert!(Object::parse_array("{}").is_err());
    }
}
