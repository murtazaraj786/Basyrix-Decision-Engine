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
pub trait Secrets {
    fn get(&self, name: &str) -> Option<String>;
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
