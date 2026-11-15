//! The path Hono routes on, and the parameter value a handler reads.
//!
//! A port of `getPath`, `tryDecode` and `tryDecodeURIComponent` from Hono 4.13 (`utils/url.ts`),
//! which the TypeScript Workers run on. The rules are observable: `/automations/a%2Fb` routes
//! with the slash still encoded and then reports the id as `a/b`; a path with a malformed escape
//! is decoded piecewise rather than rejected. Error messages quote the decoded value, so the
//! Rust Workers have to derive exactly the same one.

use crate::runtime::Runtime;

fn is_hex(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

/// Hono's `tryDecode`: decode the whole string, or failing that, each run of `%XX` escapes that
/// decodes on its own, leaving the rest as written.
fn try_decode(value: &str, decoder: &dyn Fn(&str) -> Option<String>) -> String {
    if let Some(decoded) = decoder(value) {
        return decoded;
    }
    // value.replace(/(?:%[0-9A-Fa-f]{2})+/g, (match) => { try { return decoder(match) } catch { return match } })
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut index = 0;
    let mut literal_from = 0;
    while index < bytes.len() {
        if has_escape(bytes, index) {
            let start = index;
            while index < bytes.len() && has_escape(bytes, index) {
                index += 3;
            }
            out.push_str(&value[literal_from..start]);
            let run = &value[start..index];
            out.push_str(&decoder(run).unwrap_or_else(|| run.to_owned()));
            literal_from = index;
        } else {
            index += 1;
        }
    }
    out.push_str(&value[literal_from..]);
    out
}

/// `%` followed by two hex digits at `index`.
fn has_escape(bytes: &[u8], index: usize) -> bool {
    bytes[index] == b'%' && index + 2 < bytes.len() && is_hex(bytes[index + 1]) && is_hex(bytes[index + 2])
}

/// `/%(?![0-9A-Fa-f]{2})/`: a percent sign that does not start an escape.
fn has_stray_percent(value: &str) -> bool {
    let bytes = value.as_bytes();
    (0..bytes.len()).any(|i| bytes[i] == b'%' && !has_escape(bytes, i))
}

fn escape_stray_percents(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len() + 8);
    for (index, c) in value.char_indices() {
        out.push(c);
        if c == '%' && !has_escape(bytes, index) {
            out.push_str("25");
        }
    }
    out
}

/// Hono's `decodeURIWithPreservedPercent`: `decodeURI`, except that `%25` stays `%25`.
fn decode_uri_preserving_percent<R: Runtime>(rt: &R, value: &str) -> Option<String> {
    if value.contains("%25") {
        rt.decode_uri(&value.replace("%25", "%2525"))
    } else {
        rt.decode_uri(value)
    }
}

/// Hono's `getPath(request)`: what `c.req.path` returns and what routes are matched against.
/// `url` is the request URL exactly as the runtime reports it (`request.url`).
pub fn request_path<R: Runtime>(rt: &R, url: &str) -> String {
    let bytes = url.as_bytes();
    // url.indexOf("/", url.indexOf(":") + 4): the first slash after the scheme's "://".
    let after_scheme = url.find(':').map_or(3, |colon| colon + 4);
    let Some(start) = url.get(after_scheme..).and_then(|rest| rest.find('/')).map(|offset| after_scheme + offset) else {
        return String::new();
    };
    let decode = |value: &str| decode_uri_preserving_percent(rt, value);
    let mut index = start;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let end = url[index..].find(['?', '#']).map_or(url.len(), |offset| index + offset);
                let path = &url[start..end];
                let decoded = try_decode(path, &decode);
                if has_stray_percent(path) {
                    // Hono checks whether the decoded path survives a round trip through the
                    // URL parser, and if not, decodes again with the stray percents escaped.
                    let mut encoded = String::with_capacity(decoded.len());
                    for c in decoded.chars() {
                        match c {
                            '\\' => encoded.push_str("%5C"),
                            '\t' => encoded.push_str("%09"),
                            '\n' => encoded.push_str("%0A"),
                            '\r' => encoded.push_str("%0D"),
                            c => encoded.push(c),
                        }
                    }
                    if try_decode(&rt.url_pathname(&encoded), &decode) != decoded {
                        return try_decode(&escape_stray_percents(path), &decode);
                    }
                }
                return decoded;
            }
            b'?' | b'#' => break,
            _ => index += 1,
        }
    }
    url[start..index].to_owned()
}

/// Hono's `tryDecodeURIComponent`: what `c.req.param(name)` returns for a matched segment.
pub fn param<R: Runtime>(rt: &R, raw: &str) -> String {
    if raw.contains('%') {
        try_decode(raw, &|value: &str| rt.decode_uri_component(value))
    } else {
        raw.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestRuntime;

    fn path(url: &str) -> String {
        request_path(&TestRuntime::new(), url)
    }

    #[test]
    fn plain_paths_stop_at_the_query_or_fragment() {
        assert_eq!(path("http://127.0.0.1:8787/automations"), "/automations");
        assert_eq!(path("https://auto.basyrix.com/automations/abc/runs?x=1#y"), "/automations/abc/runs");
        assert_eq!(path("http://h/"), "/");
        assert_eq!(path("http://h/?q=%41"), "/");
        assert_eq!(path("http://h//automations"), "//automations");
        assert_eq!(path("http://h/automations/"), "/automations/");
    }

    #[test]
    fn escapes_are_decoded_as_decode_uri_does() {
        assert_eq!(path("http://h/automations/a%20b"), "/automations/a b");
        assert_eq!(path("http://h/%61utomations"), "/automations");
        assert_eq!(path("http://h/automations/%C3%A9?x=%20"), "/automations/\u{e9}");
        // Reserved characters stay encoded, so an encoded slash never creates a segment.
        assert_eq!(path("http://h/automations/a%2Fb/runs"), "/automations/a%2Fb/runs");
        assert_eq!(path("http://h/automations/a%3Fb"), "/automations/a%3Fb");
        // %25 is preserved, so a double-encoded value is decoded once, by the param step.
        assert_eq!(path("http://h/automations/a%252Fb"), "/automations/a%252Fb");
        assert_eq!(path("http://h/automations/100%25"), "/automations/100%25");
    }

    #[test]
    fn malformed_escapes_are_decoded_piecewise() {
        // Observed from Hono on workerd (services/contract-tests): the run that fails to decode
        // is left as written, runs that decode are decoded.
        assert_eq!(path("http://h/automations/%41%FF%42"), "/automations/%41%FF%42");
        assert_eq!(path("http://h/automations/%E9x%41"), "/automations/%E9xA");
        assert_eq!(path("http://h/automations/%FF/runs"), "/automations/%FF/runs");
        assert_eq!(path("http://h/automations/%E0%A4%A"), "/automations/%E0%A4%A");
        assert_eq!(path("http://h/automations/50%"), "/automations/50%");
        assert_eq!(path("http://h/automations/%zz"), "/automations/%zz");
    }

    #[test]
    fn params_are_decoded_as_components() {
        let rt = TestRuntime::new();
        assert_eq!(param(&rt, "abc"), "abc");
        assert_eq!(param(&rt, "a%2Fb"), "a/b");
        assert_eq!(param(&rt, "a%2fb"), "a/b");
        assert_eq!(param(&rt, "a%252Fb"), "a%2Fb");
        assert_eq!(param(&rt, "100%25"), "100%");
        assert_eq!(param(&rt, "a+b"), "a+b");
        assert_eq!(param(&rt, "%E0%A4%A"), "%E0%A4%A");
        assert_eq!(param(&rt, "%41%FF%42"), "%41%FF%42");
        assert_eq!(param(&rt, "%E9xA"), "%E9xA");
        assert_eq!(param(&rt, "50%"), "50%");
    }
}
