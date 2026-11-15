//! Host-side doubles for [`crate::js`]: the JavaScript built-ins, the network and D1 (a real
//! SQLite). The golden vectors (`tests/vectors/`) hold the built-in doubles to what the
//! TypeScript produced; the contract suite on workerd judges the real Worker.

use std::cell::{Cell, RefCell};

use basyrix_auth::testing::{FakeAuthDb, HostCrypto};
use basyrix_auth::TokenEnv;
use basyrix_http::testing::TestRuntime;
use basyrix_http::{Bind, Db, Fault, JsonFields, Object, Raw, Runtime};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::js::{Fetched, Host, Isolate, Js, Net, UrlParts};

/// The runtime double. `pinned` freezes the clock, as the vector generator does.
pub struct TestJs {
    pub rt: TestRuntime,
    pub pinned: Cell<Option<f64>>,
    random: Cell<u64>,
    url_re: regex::Regex,
}

impl Default for TestJs {
    fn default() -> Self {
        Self::new()
    }
}

impl TestJs {
    pub fn new() -> Self {
        // URL_RE with JavaScript's non-Unicode `\b` and case folding spelled out.
        let tail = r#"[^\s\u{FEFF}<>"')]"#;
        let pattern =
            format!(r"(?-u:\b)(?:(?i-u:https?)://|(?i-u:www)\.){tail}+|(?-u:\b)(?:(?i-u:[a-z0-9-])+\.)+(?i-u:[a-z]){{2,24}}(?:/{tail}*)?");
        TestJs {
            rt: TestRuntime::new(),
            pinned: Cell::new(None),
            random: Cell::new(0),
            url_re: regex::Regex::new(&pattern).expect("URL_RE"),
        }
    }

    pub fn pinned(ms: f64) -> Self {
        let js = Self::new();
        js.pinned.set(Some(ms));
        js
    }
}

impl Runtime for TestJs {
    fn now_ms(&self) -> f64 {
        self.pinned.get().unwrap_or_else(|| self.rt.now_ms())
    }
    fn now_iso(&self) -> String {
        self.pinned.get().map_or_else(|| self.rt.now_iso(), basyrix_http::testing::iso_from_ms)
    }
    fn parse_date(&self, text: &str) -> f64 {
        // Date-only ISO text is midnight UTC; a date with invalid fields is NaN.
        let b = text.as_bytes();
        if b.len() == 10 && b[4] == b'-' && b[7] == b'-' {
            let full = format!("{text}T00:00:00.000Z");
            let ms = self.rt.parse_date(&full);
            return if !ms.is_nan() && basyrix_http::testing::iso_from_ms(ms) == full { ms } else { f64::NAN };
        }
        self.rt.parse_date(text)
    }
    fn random_uuid(&self) -> String {
        self.rt.random_uuid()
    }
    fn decode_uri(&self, text: &str) -> Option<String> {
        self.rt.decode_uri(text)
    }
    fn decode_uri_component(&self, text: &str) -> Option<String> {
        self.rt.decode_uri_component(text)
    }
    fn url_pathname(&self, pathname: &str) -> String {
        self.rt.url_pathname(pathname)
    }
    fn json_normalize(&self, text: &str) -> Option<Raw> {
        self.rt.json_normalize(text)
    }
    fn json_fields(&self, text: &str, keys: &[&str]) -> JsonFields {
        self.rt.json_fields(text, keys)
    }
}

impl Js for TestJs {
    fn iso_from_ms(&self, ms: f64) -> String {
        basyrix_http::testing::iso_from_ms(ms)
    }

    fn to_number(&self, text: &str) -> f64 {
        let t = basyrix_http::text::js_trim(text);
        if t.is_empty() {
            return 0.0;
        }
        match t {
            "Infinity" | "+Infinity" => return f64::INFINITY,
            "-Infinity" => return f64::NEG_INFINITY,
            _ => {}
        }
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(hex, 16).map_or(f64::NAN, |n| n as f64);
        }
        if t.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-')) {
            t.parse().unwrap_or(f64::NAN)
        } else {
            f64::NAN
        }
    }

    fn lower(&self, text: &str) -> String {
        text.to_lowercase()
    }

    fn upper(&self, text: &str) -> String {
        text.to_uppercase()
    }

    fn url(&self, text: &str) -> Option<UrlParts> {
        let url = url::Url::parse(text).ok()?;
        let hostname = url.host_str().unwrap_or("").to_owned();
        let host = url.port().map_or_else(|| hostname.clone(), |port| format!("{hostname}:{port}"));
        Some(UrlParts { protocol: format!("{}:", url.scheme()), hostname, host, href: url.as_str().to_owned() })
    }

    fn find_urls(&self, text: &str) -> Vec<String> {
        self.url_re.find_iter(text).map(|m| m.as_str().to_owned()).collect()
    }

    fn haversine(&self, a_lat: f64, a_lon: f64, b_lat: f64, b_lon: f64) -> f64 {
        let rad = |d: f64| d * std::f64::consts::PI / 180.0;
        let (d_lat, d_lon) = (rad(b_lat - a_lat), rad(b_lon - a_lon));
        let h = (d_lat / 2.0).sin().powi(2) + rad(a_lat).cos() * rad(b_lat).cos() * (d_lon / 2.0).sin().powi(2);
        2.0 * 6_371_000.0 * h.sqrt().asin()
    }

    fn random_bytes(&self, count: usize) -> Vec<u8> {
        // Deterministic, and long-period enough that two tokens in one test never collide.
        (0..count)
            .map(|_| {
                let next = self.random.get().wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                self.random.set(next);
                (next >> 56) as u8
            })
            .collect()
    }

    fn json_parse(&self, text: &str) -> Result<Raw, String> {
        self.rt.json_normalize(text).ok_or_else(|| "Unexpected token in JSON".to_owned())
    }
}

/// One request the service sent out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

/// The network double: answers from `routes` (first URL prefix that matches), 404 otherwise, and
/// records everything sent.
#[derive(Default)]
pub struct TestNet {
    pub routes: RefCell<Vec<(String, Result<Fetched, String>)>>,
    pub sent: RefCell<Vec<Sent>>,
    /// `None`: SecOps is not configured. `Some(status)`: what the portal answers.
    pub secops: Cell<Option<u16>>,
    pub secops_sent: RefCell<Vec<(String, String)>>,
}

impl TestNet {
    pub fn route(&self, prefix: &str, status: u16, body: &str) {
        self.routes.borrow_mut().push((prefix.to_owned(), Ok(Fetched { status, body: body.to_owned() })));
    }
    pub fn fail(&self, prefix: &str, message: &str) {
        self.routes.borrow_mut().push((prefix.to_owned(), Err(message.to_owned())));
    }
}

impl Net for TestNet {
    async fn fetch(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&str>) -> Result<Fetched, String> {
        self.sent.borrow_mut().push(Sent {
            method: method.to_owned(),
            url: url.to_owned(),
            headers: headers.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
            body: body.map(str::to_owned),
        });
        let routes = self.routes.borrow();
        routes
            .iter()
            .find(|(prefix, _)| url.starts_with(prefix.as_str()))
            .map_or_else(|| Ok(Fetched { status: 404, body: String::new() }), |(_, answer)| answer.clone())
    }

    fn secops_configured(&self) -> bool {
        self.secops.get().is_some()
    }

    async fn secops_post(&self, path: &str, body: &str) -> Result<u16, String> {
        self.secops_sent.borrow_mut().push((path.to_owned(), body.to_owned()));
        self.secops.get().ok_or_else(|| "SecOps is not configured".to_owned())
    }

    async fn hmac_sha256_hex(&self, secret: &str, data: &str) -> Result<String, Fault> {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|e| Fault::new(e.to_string()))?;
        mac.update(data.as_bytes());
        Ok(basyrix_auth::encoding::to_hex(&mac.finalize().into_bytes()))
    }

    async fn pbkdf2_sha256(&self, input: &[u8], salt: &[u8], iterations: u32) -> Result<Vec<u8>, Fault> {
        // RFC 8018, one 32-byte block: what Web Crypto's deriveBits(..., 256) returns.
        let prf = |data: &[u8]| {
            let mut mac = Hmac::<Sha256>::new_from_slice(input).expect("HMAC key");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        };
        let mut block = salt.to_vec();
        block.extend_from_slice(&1u32.to_be_bytes());
        let mut u = prf(&block);
        let mut out = u.clone();
        for _ in 1..iterations {
            u = prf(&u);
            out.iter_mut().zip(&u).for_each(|(o, x)| *o ^= x);
        }
        Ok(out)
    }

    async fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Fault> {
        let mut mac = Hmac::<sha1::Sha1>::new_from_slice(key).map_err(|e| Fault::new(e.to_string()))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

/// D1 over an in-memory SQLite.
pub struct SqliteDb {
    pub conn: rusqlite::Connection,
    /// Every statement passed to `run`, `execute` or `batch`, in order.
    pub log: RefCell<Vec<String>>,
}

impl Default for SqliteDb {
    fn default() -> Self {
        SqliteDb { conn: rusqlite::Connection::open_in_memory().expect("sqlite"), log: RefCell::new(Vec::new()) }
    }
}

fn fault(error: rusqlite::Error) -> Fault {
    Fault::new(format!("D1_ERROR: {error}"))
}

fn sql_value(bind: &Bind) -> rusqlite::types::Value {
    use rusqlite::types::Value;
    match bind {
        Bind::Text(text) => Value::Text(text.clone()),
        Bind::Json(raw) => match raw.as_str() {
            "null" => Value::Null,
            "true" => Value::Integer(1),
            "false" => Value::Integer(0),
            text => match raw.decode_string() {
                Some(string) => Value::Text(string),
                None => text.parse::<i64>().map(Value::Integer).or_else(|_| text.parse::<f64>().map(Value::Real)).unwrap_or(Value::Null),
            },
        },
    }
}

impl SqliteDb {
    fn query(&self, sql: &str, binds: &[Bind]) -> Result<Vec<Object>, Fault> {
        use rusqlite::types::ValueRef;
        let mut statement = self.conn.prepare(sql).map_err(fault)?;
        let names: Vec<String> = statement.column_names().iter().map(|n| (*n).to_owned()).collect();
        let mut rows = statement.query(rusqlite::params_from_iter(binds.iter().map(sql_value))).map_err(fault)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(fault)? {
            let mut object = Object::new();
            for (i, name) in names.iter().enumerate() {
                let raw = match row.get_ref(i).map_err(fault)? {
                    ValueRef::Null | ValueRef::Blob(_) => Raw::null(),
                    ValueRef::Integer(n) => Raw::trusted(n.to_string()),
                    ValueRef::Real(n) => Raw::trusted(crate::text::js_num(n)),
                    ValueRef::Text(bytes) => Raw::string(&String::from_utf8_lossy(bytes)),
                };
                object.set(name, raw);
            }
            out.push(object);
        }
        Ok(out)
    }
}

impl Db for SqliteDb {
    async fn first(&self, sql: &str, binds: &[Bind]) -> Result<Option<Object>, Fault> {
        Ok(self.query(sql, binds)?.into_iter().next())
    }

    async fn all(&self, sql: &str, binds: &[Bind]) -> Result<Vec<Object>, Fault> {
        self.query(sql, binds)
    }

    async fn run(&self, sql: &str, binds: &[Bind]) -> Result<(), Fault> {
        self.execute(sql, binds).await.map(|_| ())
    }

    async fn execute(&self, sql: &str, binds: &[Bind]) -> Result<i64, Fault> {
        self.log.borrow_mut().push(sql.to_owned());
        let changes = self.conn.execute(sql, rusqlite::params_from_iter(binds.iter().map(sql_value))).map_err(fault)?;
        Ok(changes as i64)
    }
}

/// Everything a request is served with, on the host.
#[derive(Default)]
pub struct TestHost {
    pub db: SqliteDb,
    pub auth_db: FakeAuthDb,
    pub crypto: HostCrypto,
    pub js: TestJs,
    pub net: TestNet,
    pub isolate: Isolate,
    pub token_env: TokenEnv,
}

impl Host for TestHost {
    type Db = SqliteDb;
    type AuthDb = FakeAuthDb;
    type Crypto = HostCrypto;
    type Js = TestJs;
    type Net = TestNet;

    fn db(&self) -> &SqliteDb {
        &self.db
    }
    fn auth_db(&self) -> &FakeAuthDb {
        &self.auth_db
    }
    fn crypto(&self) -> &HostCrypto {
        &self.crypto
    }
    fn js(&self) -> &TestJs {
        &self.js
    }
    fn net(&self) -> &TestNet {
        &self.net
    }
    fn isolate(&self) -> &Isolate {
        &self.isolate
    }
    fn token_env(&self) -> &TokenEnv {
        &self.token_env
    }
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = u32::from(chunk[0]) << 16 | u32::from(*chunk.get(1).unwrap_or(&0)) << 8 | u32::from(*chunk.get(2).unwrap_or(&0));
        for index in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * index) & 63) as usize] as char);
        }
    }
    out
}

/// An HS256 session cookie as auth-api issued them before the ML-DSA profile: enough for a host
/// test to be a signed-in person. `claims` is the JSON payload.
pub fn session_cookie(secret: &str, claims: &str) -> String {
    let input = format!("{}.{}", base64url(br#"{"alg":"HS256","typ":"JWT"}"#), base64url(claims.as_bytes()));
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC key");
    mac.update(input.as_bytes());
    format!("{input}.{}", base64url(&mac.finalize().into_bytes()))
}
