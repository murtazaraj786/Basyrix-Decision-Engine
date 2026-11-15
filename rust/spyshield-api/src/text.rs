//! String and number operations whose JavaScript definition differs from Rust's nearest
//! equivalent. Each is pinned to the TypeScript's output by `tests/vectors/pure.json`.

pub use basyrix_http::text::{is_js_line_terminator, is_js_whitespace, js_length, js_trim};

/// `String(number)`, which is also how `JSON.stringify` writes a finite number
/// (ECMA-262 Number::toString).
pub fn js_num(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value == 0.0 {
        return "0".to_owned();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.to_owned();
    }
    // Rust's `{:e}` gives the shortest digits that round-trip, which is what JavaScript uses.
    let formatted = format!("{:e}", value.abs());
    let (mantissa, exponent) = formatted.split_once('e').unwrap_or((&formatted, "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let k = digits.len() as i32;
    let n = exponent.parse::<i32>().unwrap_or(0) + 1;
    let mut out = String::new();
    if value < 0.0 {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(&digits);
        out.push_str(&"0".repeat((n - k) as usize));
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.push_str(&"0".repeat((-n) as usize));
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if n > 0 { '+' } else { '-' });
        out.push_str(&(n - 1).abs().to_string());
    }
    out
}

/// `value.slice(0, max)`, counting UTF-16 code units as JavaScript does. Where JavaScript would
/// cut between the two halves of a surrogate pair and keep a lone half, the whole character is
/// dropped: a Rust string cannot hold half of one.
pub fn js_prefix(value: &str, max: usize) -> &str {
    let mut units = 0;
    for (index, c) in value.char_indices() {
        units += c.len_utf16();
        if units > max {
            return &value[..index];
        }
    }
    value
}

/// ASCII-only lower-casing, exact for the strings a caller has already checked are ASCII.
pub fn is_ascii_alnum_lower(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

/// `text.replace(/[^a-z0-9]+/g, "_")`.
pub fn underscore_runs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_run = false;
    for c in text.chars() {
        if is_ascii_alnum_lower(c) {
            out.push(c);
            in_run = false;
        } else if !in_run {
            out.push('_');
            in_run = true;
        }
    }
    out
}

/// `text.split(/\r?\n/)`.
pub fn js_lines(text: &str) -> impl Iterator<Item = &str> {
    // Every piece but the last was followed by "\n"; a "\r" just before it belongs to the break.
    let last = text.matches('\n').count();
    text.split('\n').enumerate().map(move |(index, line)| if index < last { line.strip_suffix('\r').unwrap_or(line) } else { line })
}

/// `/^[a-z][a-z0-9+.-]*:\/\//i.test(text)`, returning where the match ends.
pub fn scheme_prefix(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if !bytes.first()?.is_ascii_alphabetic() {
        return None;
    }
    let mut index = 1;
    while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'+' | b'.' | b'-')) {
        index += 1;
    }
    text[index..].starts_with("://").then_some(index + 3)
}

/// The last path component: `path.split("/").filter(Boolean).pop()`.
pub fn basename(path: &str) -> Option<&str> {
    path.split('/').rfind(|part| !part.is_empty())
}

/// `[...a].sort()` order for two strings: by UTF-16 code unit.
pub fn js_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_counts_utf16_units() {
        assert_eq!(js_prefix("abcdef", 3), "abc");
        assert_eq!(js_prefix("abc", 10), "abc");
        assert_eq!(js_prefix("a\u{1f600}b", 3), "a\u{1f600}");
        // JavaScript would keep a lone high surrogate here.
        assert_eq!(js_prefix("a\u{1f600}b", 2), "a");
        assert_eq!(js_prefix("\u{e9}\u{e9}", 1), "\u{e9}");
    }

    #[test]
    fn lines_split_like_javascript() {
        assert_eq!(js_lines("a\r\nb\n\nc\r").collect::<Vec<_>>(), ["a", "b", "", "c\r"]);
        assert_eq!(js_lines("").collect::<Vec<_>>(), [""]);
        assert_eq!(js_lines("a\n").collect::<Vec<_>>(), ["a", ""]);
    }

    #[test]
    fn schemes_and_basenames() {
        assert_eq!(scheme_prefix("https://x"), Some(8));
        assert_eq!(scheme_prefix("a+b.c-d://"), Some(10));
        assert_eq!(scheme_prefix("1http://x"), None);
        assert_eq!(scheme_prefix("mailto:x"), None);
        assert_eq!(scheme_prefix(""), None);
        assert_eq!(basename("/a/b//"), Some("b"));
        assert_eq!(basename("//"), None);
        assert_eq!(underscore_runs("a  B-c"), "a_c");
    }
}
