//! Outbound seams: HTTP (the internet and service bindings) and Worker secrets. Handlers are
//! written against these so they run on the host in tests and on workerd in production.
use basyrix_http::Fault;

pub struct Outbound {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// A Cloudflare service binding to call instead of the public internet.
    pub service: Option<&'static str>,
}
pub struct Resp {
    pub status: u16,
    pub body: String,
}
#[allow(async_fn_in_trait)] // Workers are single-threaded: these futures are never sent anywhere.
pub trait Net {
    async fn send(&self, o: &Outbound) -> Result<Resp, Fault>;
}
#[allow(async_fn_in_trait)]
pub trait Secrets {
    fn get(&self, name: &str) -> Option<String>;
    /// True when the Worker has the key used to seal stored delegated refresh tokens (`ACCESS_TOKEN_KEY`).
    fn can_seal(&self) -> bool;
    /// AES-256-GCM seal of `plain`, bound to `aad` so a sealed value cannot be moved to another row.
    /// The output is base64url of nonce then ciphertext and tag.
    async fn seal(&self, aad: &str, plain: &str) -> Result<String, Fault>;
    /// Opens with `ACCESS_TOKEN_KEY`, then with `ACCESS_TOKEN_KEY_PREVIOUS` if one is set. `stale` says the
    /// previous key was needed, so the value should be sealed again under the current one.
    async fn open(&self, aad: &str, sealed: &str) -> Result<Opened, Fault>;
}
pub const TOKEN_KEY: &str = "ACCESS_TOKEN_KEY";
pub const TOKEN_KEY_PREVIOUS: &str = "ACCESS_TOKEN_KEY_PREVIOUS";
pub struct Opened {
    pub plain: String,
    pub stale: bool,
}
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
pub fn b64url(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for k in 0..=c.len() {
            out.push(B64[((n >> (18 - 6 * k)) & 63) as usize] as char);
        }
    }
    out
}
/// Accepts the standard or URL-safe alphabet, with or without padding.
pub fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (vec![], 0u32, 0);
    for ch in text.trim_end_matches('=').chars() {
        let v = match ch {
            'A'..='Z' => ch as u32 - 65,
            'a'..='z' => ch as u32 - 71,
            '0'..='9' => ch as u32 + 4,
            '-' | '+' => 62,
            '_' | '/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}
/// Percent-decodes a query value (`+` is a space).
pub fn urldec(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        match b[i] {
            b'%' if i + 3 <= b.len() => {
                if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
/// Secrets are Worker secrets named `ACCESS_SECRET_*`. They are never stored in D1 or returned.
pub fn valid_secret_ref(r: &str) -> bool {
    r.strip_prefix("ACCESS_SECRET_").is_some_and(|rest| {
        (1..=48).contains(&rest.len()) && rest.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    })
}
/// A customer-supplied base URL (CIPP, Okta). https only, a real DNS name, nothing internal and
/// nothing on Basyrix or Cloudflare infrastructure, so a tenant cannot aim this Worker at them.
pub fn safe_base_url(url: &str) -> Option<String> {
    let rest = url.trim().strip_prefix("https://")?;
    let host = rest.trim_end_matches('/');
    if host.is_empty() || host.contains(['/', '?', '#', '@', ':', '\\', ' ']) {
        return None;
    }
    let host = host.to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    let dns = labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    let numeric_tld = labels.last().is_some_and(|l| l.chars().all(|c| c.is_ascii_digit()));
    let internal = [
        "local",
        "localhost",
        "internal",
        "lan",
        "corp",
        "home",
        "arpa",
        "workers.dev",
        "pages.dev",
        "basyrix.com",
        "cloudflare.com",
        "cloudflareaccess.com",
        "trycloudflare.com",
    ];
    if !dns || numeric_tld || internal.iter().any(|s| host == *s || host.ends_with(&format!(".{s}"))) {
        return None;
    }
    Some(format!("https://{host}"))
}
pub fn urlenc(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base64_and_percent_round_trip() {
        for sample in [&b""[..], b"a", b"ab", b"abc", b"\xff\xfe\xfd\x00", &[7u8; 32]] {
            assert_eq!(b64_decode(&b64url(sample)).unwrap(), sample);
        }
        assert_eq!(b64_decode("AQID").unwrap(), [1, 2, 3]);
        assert_eq!(b64_decode("+/8=").unwrap(), [0xfb, 0xff]);
        assert!(b64_decode("a b").is_none());
        assert_eq!(urldec("a%20b+c%2Fd%zz%4"), "a b c/d%zz%4");
        assert_eq!(urldec(&urlenc("0.AbC-d_e~f/g h")), "0.AbC-d_e~f/g h");
    }
    #[test]
    fn urls_and_secret_names() {
        assert_eq!(safe_base_url("https://Cipp.Example.com/").as_deref(), Some("https://cipp.example.com"));
        for bad in [
            "http://a.example.com",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://localhost",
            "https://a.b.internal",
            "https://evil.com@good.com",
            "https://x.workers.dev",
            "https://a.basyrix.com",
            "https://a.example.com:8443",
            "https://a.example.com/x",
            "https://1.2.3.4.5",
            "https://single",
        ] {
            assert!(safe_base_url(bad).is_none(), "{bad}");
        }
        assert!(
            valid_secret_ref("ACCESS_SECRET_CONTOSO_GRAPH")
                && !valid_secret_ref("JWT_SIGNING_SECRET")
                && !valid_secret_ref("ACCESS_SECRET_")
                && !valid_secret_ref("ACCESS_SECRET_a")
        );
        assert_eq!(urlenc("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
    }
}
