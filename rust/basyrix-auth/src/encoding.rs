//! Base64 exactly as the TypeScript token code decodes it: `atob`, with its forgiving rules.
//!
//! A stricter decoder would reject tokens the TypeScript Workers accept (whitespace inside a
//! segment, non-canonical trailing bits), and sessions must verify identically on both.

use basyrix_http::text::js_length;

fn sextet(c: char) -> Option<u8> {
    match c {
        'A'..='Z' => Some(c as u8 - b'A'),
        'a'..='z' => Some(c as u8 - b'a' + 26),
        '0'..='9' => Some(c as u8 - b'0' + 52),
        '+' => Some(62),
        '/' => Some(63),
        _ => None,
    }
}

/// `atob(input)` as bytes: the WHATWG forgiving-base64 decode. `None` where `atob` throws.
pub fn atob(input: &str) -> Option<Vec<u8>> {
    let mut data: Vec<char> = input.chars().filter(|c| !matches!(c, '\t' | '\n' | '\u{000C}' | '\r' | ' ')).collect();
    if data.len().is_multiple_of(4) {
        for _ in 0..2 {
            if data.last() == Some(&'=') {
                data.pop();
            }
        }
    }
    if data.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in data {
        buffer = (buffer << 6) | u32::from(sextet(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    // Leftover bits (a non-canonical final character) are discarded, as the specification says.
    Some(out)
}

/// `base64urlDecode` from crypto.ts: map the URL alphabet back, pad to a multiple of four by the
/// string's length, then `atob`.
pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut padded = input.replace('-', "+").replace('_', "/");
    for _ in 0..(4 - js_length(input) % 4) % 4 {
        padded.push('=');
    }
    atob(&padded)
}

/// `new TextDecoder().decode(bytes)`: UTF-8 with replacement characters, minus a leading BOM.
pub fn text_decode(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.strip_prefix('\u{feff}').unwrap_or(&text).to_owned()
}

/// Lowercase hex, as `toHex` writes digests.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atob_decodes_padded_and_unpadded() {
        assert_eq!(atob("aGVsbG8=").as_deref(), Some(&b"hello"[..]));
        assert_eq!(atob("aGVsbG8").as_deref(), Some(&b"hello"[..]));
        assert_eq!(atob("").as_deref(), Some(&b""[..]));
        assert_eq!(atob("QQ==").as_deref(), Some(&b"A"[..]));
    }

    #[test]
    fn atob_is_forgiving_where_the_specification_says_so() {
        // ASCII whitespace anywhere is ignored.
        assert_eq!(atob(" aGVs\nbG8= \t").as_deref(), Some(&b"hello"[..]));
        // A non-canonical final character: the stray bits are dropped.
        assert_eq!(atob("QR").as_deref(), Some(&b"A"[..]));
    }

    #[test]
    fn atob_rejects_what_the_specification_rejects() {
        assert_eq!(atob("A"), None); // length 1 mod 4
        assert_eq!(atob("QUJDR"), None);
        assert_eq!(atob("aGVs-G8"), None); // URL alphabet is not base64
        assert_eq!(atob("a=bc"), None); // padding in the middle
        assert_eq!(atob("QQ==="), None);
        assert_eq!(atob("\u{e9}AAA"), None);
        assert_eq!(atob("QQ=\u{a0}="), None); // only ASCII whitespace is skipped
    }

    #[test]
    fn base64url_maps_the_alphabet_and_pads() {
        assert_eq!(base64url_decode("_-8").as_deref(), Some(&[0xff, 0xef][..]));
        assert_eq!(base64url_decode("eyJhIjoxfQ").as_deref(), Some(&br#"{"a":1}"#[..]));
        assert_eq!(base64url_decode("+/8=").as_deref(), Some(&[0xfb, 0xff][..]));
        assert_eq!(base64url_decode("A"), None);
        // Whitespace counts towards the length the padding is computed from, exactly as in the
        // TypeScript. "QUJD QUI" is 8 long and gets no padding; atob then drops the space.
        assert_eq!(base64url_decode("QUJD QUI").as_deref(), Some(&b"ABCAB"[..]));
        // "QUJD QQ" is 7 long and gets one "=", which atob then refuses: without the space the
        // data is 7 long, so the "=" is not trailing padding.
        assert_eq!(base64url_decode("QUJD QQ"), None);
    }

    #[test]
    fn text_decode_replaces_and_strips_bom() {
        assert_eq!(text_decode(b"\xef\xbb\xbf{}"), "{}");
        assert_eq!(text_decode(b"a\xffb"), "a\u{fffd}b");
    }

    #[test]
    fn hex() {
        assert_eq!(to_hex(&[0x00, 0x0f, 0xab]), "000fab");
    }
}
