//! A JSON value that keeps what JavaScript would keep: key order, and each number as the text
//! `JSON.stringify` wrote for it.
//!
//! Request bodies and feed downloads are normalised by JavaScript first (`JSON.stringify(JSON.parse
//! (text))`, see [`basyrix_http::Runtime::json_normalize`]), so integer-like keys are already in
//! the order `Object.values` visits them, duplicate keys are already resolved and numbers are
//! already in JavaScript's spelling. This module only reads that text and writes it back.
//!
//! One thing a Rust string cannot hold is an unpaired UTF-16 surrogate. A value containing one is
//! refused here (see "Not reproduced" in `docs/rust-migration.md`).

use basyrix_http::Raw;

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    /// The number as JavaScript writes it.
    Num(String),
    Str(String),
    Arr(Vec<Val>),
    Obj(Vec<(String, Val)>),
}

/// Deepest nesting read. Nothing this service reads is nested more than a few levels.
const MAX_DEPTH: usize = 256;

pub fn s(text: impl Into<String>) -> Val {
    Val::Str(text.into())
}

pub fn strs<I: IntoIterator<Item = T>, T: Into<String>>(items: I) -> Val {
    Val::Arr(items.into_iter().map(|t| Val::Str(t.into())).collect())
}

/// A JavaScript number as a value. Non-finite numbers serialise as `null`, as `JSON.stringify`
/// writes them.
pub fn num(value: f64) -> Val {
    if value.is_finite() {
        Val::Num(crate::text::js_num(value))
    } else {
        Val::Null
    }
}

/// Builds an object from `(key, value)` pairs, in order.
pub fn obj<const N: usize>(pairs: [(&str, Val); N]) -> Val {
    Val::Obj(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

impl Val {
    pub fn parse(text: &str) -> Option<Val> {
        let mut parser = Parser { bytes: text.as_bytes(), text, at: 0 };
        parser.space();
        let value = parser.value(0)?;
        parser.space();
        (parser.at == text.len()).then_some(value)
    }

    pub fn get(&self, key: &str) -> Option<&Val> {
        match self {
            Val::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// `value[key]` when that is a string.
    pub fn str_of(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Val::as_str)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Val]> {
        match self {
            Val::Arr(items) => Some(items),
            _ => None,
        }
    }

    /// The array at `key`, or nothing.
    pub fn arr_of(&self, key: &str) -> &[Val] {
        self.get(key).and_then(Val::as_arr).unwrap_or(&[])
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Val::Num(text) => text.parse().ok(),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Val::Null)
    }

    /// `Boolean(value)`.
    pub fn truthy(&self) -> bool {
        match self {
            Val::Null => false,
            Val::Bool(b) => *b,
            Val::Num(text) => text != "0",
            Val::Str(text) => !text.is_empty(),
            Val::Arr(_) | Val::Obj(_) => true,
        }
    }

    /// Assignment: an existing key keeps its place, a new key goes last.
    pub fn set(&mut self, key: &str, value: Val) {
        if let Val::Obj(pairs) = self {
            match pairs.iter_mut().find(|(k, _)| k == key) {
                Some(entry) => entry.1 = value,
                None => pairs.push((key.to_owned(), value)),
            }
        }
    }

    /// `JSON.stringify(value)`.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    pub fn write(&self, out: &mut String) {
        match self {
            Val::Null => out.push_str("null"),
            Val::Bool(true) => out.push_str("true"),
            Val::Bool(false) => out.push_str("false"),
            Val::Num(text) => out.push_str(text),
            Val::Str(text) => out.push_str(Raw::string(text).as_str()),
            Val::Arr(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Val::Obj(pairs) => {
                out.push('{');
                for (index, (key, value)) in pairs.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push_str(Raw::string(key).as_str());
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }
}

/// An object under construction, skipping what `JSON.stringify` skips (`undefined`).
#[derive(Default)]
pub struct Builder(Vec<(String, Val)>);

impl Builder {
    pub fn new() -> Self {
        Builder(Vec::new())
    }

    pub fn put(mut self, key: &str, value: Val) -> Self {
        self.0.push((key.to_owned(), value));
        self
    }

    /// `key: value` when there is one; an `undefined` property is not written.
    pub fn opt(self, key: &str, value: Option<Val>) -> Self {
        match value {
            Some(value) => self.put(key, value),
            None => self,
        }
    }

    pub fn done(self) -> Val {
        Val::Obj(self.0)
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    at: usize,
}

impl Parser<'_> {
    fn space(&mut self) {
        while matches!(self.bytes.get(self.at), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Option<()> {
        (self.bytes.get(self.at) == Some(&byte)).then(|| self.at += 1)
    }

    fn word(&mut self, word: &str, value: Val) -> Option<Val> {
        self.text[self.at..].starts_with(word).then(|| {
            self.at += word.len();
            value
        })
    }

    fn value(&mut self, depth: usize) -> Option<Val> {
        if depth > MAX_DEPTH {
            return None;
        }
        match *self.bytes.get(self.at)? {
            b'n' => self.word("null", Val::Null),
            b't' => self.word("true", Val::Bool(true)),
            b'f' => self.word("false", Val::Bool(false)),
            b'"' => self.string().map(Val::Str),
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.eat(b']').is_some() {
                    return Some(Val::Arr(items));
                }
                loop {
                    self.space();
                    items.push(self.value(depth + 1)?);
                    self.space();
                    if self.eat(b',').is_none() {
                        break;
                    }
                }
                self.eat(b']')?;
                Some(Val::Arr(items))
            }
            b'{' => {
                self.at += 1;
                let mut pairs: Vec<(String, Val)> = Vec::new();
                self.space();
                if self.eat(b'}').is_some() {
                    return Some(Val::Obj(pairs));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    self.space();
                    self.eat(b':')?;
                    self.space();
                    let value = self.value(depth + 1)?;
                    pairs.push((key, value));
                    self.space();
                    if self.eat(b',').is_none() {
                        break;
                    }
                }
                self.eat(b'}')?;
                Some(Val::Obj(pairs))
            }
            b'-' | b'0'..=b'9' => {
                let start = self.at;
                while matches!(self.bytes.get(self.at), Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')) {
                    self.at += 1;
                }
                let text = &self.text[start..self.at];
                text.parse::<f64>().ok().map(|_| Val::Num(text.to_owned()))
            }
            _ => None,
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.text.get(self.at..self.at + 4)?;
        self.at += 4;
        u32::from_str_radix(digits, 16).ok()
    }

    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let start = self.at;
            while !matches!(self.bytes.get(self.at)?, b'"' | b'\\') {
                self.at += 1;
            }
            out.push_str(&self.text[start..self.at]);
            if self.eat(b'"').is_some() {
                return Some(out);
            }
            self.at += 1;
            let escape = *self.bytes.get(self.at)?;
            self.at += 1;
            match escape {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{8}'),
                b'f' => out.push('\u{c}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let unit = self.hex4()?;
                    let code = if (0xD800..0xDC00).contains(&unit) {
                        // A high surrogate must be followed by an escaped low one.
                        if self.text.get(self.at..self.at + 2) != Some("\\u") {
                            return None;
                        }
                        self.at += 2;
                        let low = self.hex4()?;
                        if !(0xDC00..0xE000).contains(&low) {
                            return None;
                        }
                        0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                    } else {
                        unit
                    };
                    out.push(char::from_u32(code)?);
                }
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_stringify_output() {
        for text in [
            r#"{"2":"b","a":[1,1.5,1e+21,-0.5,{"z":null}],"s":"\u0000é😀\"\\","t":true,"f":false,"e":{},"l":[]}"#,
            "[]",
            "null",
            r#""x""#,
            "5e-324",
        ] {
            assert_eq!(Val::parse(text).unwrap().to_json(), text);
        }
    }

    #[test]
    fn reads_formatted_json_and_escapes() {
        let value = Val::parse(" { \"a\" : [ 1 , 2 ] ,\n \"b\" : \"\\u00e9\\ud83d\\ude00\\/\" } ").unwrap();
        assert_eq!(value.to_json(), "{\"a\":[1,2],\"b\":\"\u{e9}\u{1f600}/\"}");
    }

    #[test]
    fn refuses_what_it_cannot_hold() {
        for text in ["", "{", "[1,]", "{\"a\"}", "nul", "\"\\ud800\"", "\"\\ud800x\"", "\"\\udc00\"", "1 2", "'x'"] {
            assert_eq!(Val::parse(text), None, "{text}");
        }
        let deep = format!("{}{}", "[".repeat(400), "]".repeat(400));
        assert_eq!(Val::parse(&deep), None);
    }

    #[test]
    fn truthiness_and_builders() {
        assert!(!Val::Num("0".into()).truthy());
        assert!(Val::Num("0.5".into()).truthy());
        assert!(!s("").truthy());
        assert!(Val::Arr(vec![]).truthy());
        let built = Builder::new().put("a", s("x")).opt("b", None).opt("c", Some(num(2.0))).done();
        assert_eq!(built.to_json(), r#"{"a":"x","c":2}"#);
        assert_eq!(num(f64::NAN), Val::Null);
    }
}
