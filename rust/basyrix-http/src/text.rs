//! String operations whose JavaScript definition differs from Rust's nearest equivalent.

/// The characters `String.prototype.trim()` removes and `\s` matches: ECMAScript WhiteSpace plus
/// LineTerminator. Rust's `char::is_whitespace` differs (it has U+0085 and lacks U+FEFF).
pub fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}' | '\u{000A}' | '\u{000B}' | '\u{000C}' | '\u{000D}' | '\u{0020}' | '\u{00A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}' | '\u{FEFF}'
    )
}

/// `.` in a JavaScript regex (no `s` flag) matches anything but these.
pub fn is_js_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// `String.prototype.trim()`.
pub fn js_trim(value: &str) -> &str {
    value.trim_matches(is_js_whitespace)
}

/// `String.prototype.length`: UTF-16 code units, not bytes or scalar values.
pub fn js_length(value: &str) -> usize {
    value.encode_utf16().count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_follows_ecmascript_not_unicode_white_space() {
        assert_eq!(js_trim(" \t\n\u{00a0}\u{feff}x y\u{2028}\u{3000}"), "x y");
        // U+0085 is White_Space in Unicode but not in ECMAScript; U+FEFF is the reverse.
        assert_eq!(js_trim("\u{0085}x\u{0085}"), "\u{0085}x\u{0085}");
        assert_eq!(js_trim("\u{feff}"), "");
        assert_eq!(js_trim("\u{200b}"), "\u{200b}");
    }

    #[test]
    fn length_counts_utf16_units() {
        assert_eq!(js_length("abc"), 3);
        assert_eq!(js_length("\u{e9}"), 1);
        assert_eq!(js_length("\u{1f600}"), 2);
    }
}
