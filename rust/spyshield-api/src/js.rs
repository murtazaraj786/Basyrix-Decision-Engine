//! The seams this service adds to `basyrix_http::Runtime`: JavaScript built-ins whose exact
//! behaviour callers can observe, the network, and the per-isolate caches.
//!
//! The rule (docs/rust-migration.md, phase 2): where the TypeScript relies on `URL`, a regular
//! expression with backtracking, `Number()`, `Date`, `toLowerCase` on non-ASCII text or `Math`
//! trigonometry, the Worker calls the same built-in ([`crate::worker`], `wasm32` only). Host tests
//! use doubles ([`crate::testing`]) that the golden vectors hold to the TypeScript's output.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use basyrix_auth::{Crypto, TokenEnv};
use basyrix_http::{Db, Fault, Raw, Runtime};

use crate::iocs::IocIndex;

/// What the service reads off `new URL(text)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlParts {
    pub protocol: String,
    pub hostname: String,
    pub host: String,
    /// `url.toString()`.
    pub href: String,
}

/// The pattern `POST /spyshield/public/check-link` finds links with: `URL_RE` in
/// services/spyshield-api/src/index.ts, flags `gi`. The Worker runs it in JavaScript.
pub const URL_RE_SOURCE: &str = r#"\b(?:https?:\/\/|www\.)[^\s<>"')]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,24}(?:\/[^\s<>"')]*)?"#;

pub trait Js: Runtime {
    /// `new Date(ms).toISOString()`.
    fn iso_from_ms(&self, ms: f64) -> String;
    /// `Number(text)`.
    fn to_number(&self, text: &str) -> f64;
    /// `text.toLowerCase()`.
    fn lower(&self, text: &str) -> String;
    /// `text.toUpperCase()`.
    fn upper(&self, text: &str) -> String;
    /// `new URL(text)`; `None` when it throws.
    fn url(&self, text: &str) -> Option<UrlParts>;
    /// `text.match(URL_RE) ?? []`.
    fn find_urls(&self, text: &str) -> Vec<String>;
    /// Great-circle distance in metres, with `Math.sin`, `Math.cos`, `Math.asin` and `Math.sqrt`.
    fn haversine(&self, a_lat: f64, a_lon: f64, b_lat: f64, b_lon: f64) -> f64;
    /// `crypto.getRandomValues(new Uint8Array(count))`.
    fn random_bytes(&self, count: usize) -> Vec<u8>;
    /// `JSON.stringify(JSON.parse(text))`, or the message of the error `JSON.parse` threw.
    fn json_parse(&self, text: &str) -> Result<Raw, String>;
}

/// `text.toLowerCase()`, without a call into JavaScript for ASCII text.
pub fn lower<J: Js>(js: &J, text: &str) -> String {
    if text.is_ascii() {
        text.to_ascii_lowercase()
    } else {
        js.lower(text)
    }
}

/// A response from the network: the status, and the body as `response.text()` gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    pub status: u16,
    pub body: String,
}

impl Fetched {
    /// `response.ok`.
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

#[allow(async_fn_in_trait)] // Workers are single-threaded: these futures are never sent anywhere.
pub trait Net {
    /// Global `fetch(url, { method, headers, body })`. `Err` carries the message of the error it
    /// threw.
    async fn fetch(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&str>) -> Result<Fetched, String>;
    /// Whether both `SECOPS_PORTAL` and `SECOPS_INGEST_KEY` are set.
    fn secops_configured(&self) -> bool;
    /// `env.SECOPS_PORTAL.fetch("https://secops-portal" + path, ...)` with the ingest key.
    async fn secops_post(&self, path: &str, body: &str) -> Result<u16, String>;
    /// Lowercase hex HMAC-SHA-256 of `data` under the UTF-8 bytes of `secret`.
    async fn hmac_sha256_hex(&self, secret: &str, data: &str) -> Result<String, Fault>;
    /// One Web Crypto `deriveBits` call: PBKDF2-HMAC-SHA-256, 256 bits, `input` as the raw key.
    /// The EDR step-up chains these exactly as `deriveBits` in services/shared/auth/crypto.ts does.
    async fn pbkdf2_sha256(&self, input: &[u8], salt: &[u8], iterations: u32) -> Result<Vec<u8>, Fault>;
    /// HMAC-SHA-1 (TOTP, RFC 6238).
    async fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Fault>;
}

/// What one isolate remembers between requests, as the TypeScript's module-level variables do.
#[derive(Default)]
pub struct Isolate {
    /// `ready` in store.ts: the schema statements have run.
    pub schema_ready: Cell<bool>,
    /// `schemaReady` in malware.ts.
    pub malware_ready: Cell<bool>,
    /// `cached` in iocs.ts.
    pub index: RefCell<Option<Rc<IocIndex>>>,
    /// The EDR tables exist (`crate::edr::EDR_SCHEMA`).
    pub edr_ready: Cell<bool>,
}

/// Everything a request is served with.
pub trait Host {
    type Db: Db;
    type AuthDb: Db;
    type Crypto: Crypto;
    type Js: Js;
    type Net: Net;

    /// `env.SPYSHIELD_DB`.
    fn db(&self) -> &Self::Db;
    /// `env.AUTH_DB`.
    fn auth_db(&self) -> &Self::AuthDb;
    fn crypto(&self) -> &Self::Crypto;
    fn js(&self) -> &Self::Js;
    fn net(&self) -> &Self::Net;
    fn isolate(&self) -> &Isolate;
    fn token_env(&self) -> &TokenEnv;
}
