//! The seams of [`crate::js`] on workerd, and the fetch handler both Shield Workers export.
//!
//! Compiled only for `wasm32`. Every built-in the TypeScript relied on (`URL`, the link regular
//! expression, `Number()`, case conversion, `Math`, `JSON`, Web Crypto) is the runtime's own.

use std::rc::Rc;

use basyrix_auth::worker::{token_env, WebCrypto};
use basyrix_auth::TokenEnv;
use basyrix_http::worker::{env_string, fault, raw_method, raw_url, WorkerRuntime, D1};
use basyrix_http::{Fault, JsonFields, Raw, Runtime};
use js_sys::{Array, Date, JsString, Math, Object, Promise, Reflect, RegExp, Uint8Array, JSON};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use worker::{console_error, Context, Env, Fetch, Headers, Method, RequestInit, Response};

use crate::js::{Fetched, Host, Isolate, Js, Net, UrlParts, URL_RE_SOURCE};
use crate::routes::{self, Body, Service};

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = importKey, catch)]
    fn import_key(format: &str, data: &Uint8Array, algorithm: &JsValue, extractable: bool, usages: &Array) -> Result<Promise, JsValue>;
    #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = deriveBits, catch)]
    fn derive_bits(algorithm: &JsValue, key: &JsValue, length: u32) -> Result<Promise, JsValue>;
    #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = sign, catch)]
    fn sign(algorithm: &JsValue, key: &JsValue, data: &Uint8Array) -> Result<Promise, JsValue>;
    #[wasm_bindgen(js_namespace = crypto, js_name = getRandomValues, catch)]
    fn get_random_values(array: &Uint8Array) -> Result<JsValue, JsValue>;
    /// `Number(text)`.
    #[wasm_bindgen(js_name = Number)]
    fn number(text: &str) -> f64;
}

/// `error instanceof Error ? error.message : String(error)`.
fn message(error: &JsValue) -> String {
    match error.dyn_ref::<js_sys::Error>() {
        Some(error) => error.message().into(),
        None => error.as_string().unwrap_or_else(|| format!("{error:?}")),
    }
}

pub struct WorkerJs;

impl Runtime for WorkerJs {
    fn now_ms(&self) -> f64 {
        WorkerRuntime.now_ms()
    }
    fn now_iso(&self) -> String {
        WorkerRuntime.now_iso()
    }
    fn parse_date(&self, text: &str) -> f64 {
        WorkerRuntime.parse_date(text)
    }
    fn random_uuid(&self) -> String {
        WorkerRuntime.random_uuid()
    }
    fn decode_uri(&self, text: &str) -> Option<String> {
        WorkerRuntime.decode_uri(text)
    }
    fn decode_uri_component(&self, text: &str) -> Option<String> {
        WorkerRuntime.decode_uri_component(text)
    }
    fn url_pathname(&self, pathname: &str) -> String {
        WorkerRuntime.url_pathname(pathname)
    }
    fn json_normalize(&self, text: &str) -> Option<Raw> {
        WorkerRuntime.json_normalize(text)
    }
    fn json_fields(&self, text: &str, keys: &[&str]) -> JsonFields {
        WorkerRuntime.json_fields(text, keys)
    }
}

impl Js for WorkerJs {
    fn iso_from_ms(&self, ms: f64) -> String {
        Date::new(&JsValue::from_f64(ms)).to_iso_string().into()
    }

    fn to_number(&self, text: &str) -> f64 {
        number(text)
    }

    fn lower(&self, text: &str) -> String {
        JsString::from(text).to_lower_case().into()
    }

    fn upper(&self, text: &str) -> String {
        JsString::from(text).to_upper_case().into()
    }

    fn url(&self, text: &str) -> Option<UrlParts> {
        let url = web_sys::Url::new(text).ok()?;
        Some(UrlParts { protocol: url.protocol(), hostname: url.hostname(), host: url.host(), href: url.href() })
    }

    fn find_urls(&self, text: &str) -> Vec<String> {
        let pattern = RegExp::new(URL_RE_SOURCE, "gi");
        match JsString::from(text).match_(&pattern) {
            Some(found) => Array::from(&found).iter().filter_map(|item| item.as_string()).collect(),
            None => Vec::new(),
        }
    }

    fn haversine(&self, a_lat: f64, a_lon: f64, b_lat: f64, b_lon: f64) -> f64 {
        let r = |d: f64| (d * std::f64::consts::PI) / 180.0;
        let h = Math::pow(Math::sin(r(b_lat - a_lat) / 2.0), 2.0)
            + Math::cos(r(a_lat)) * Math::cos(r(b_lat)) * Math::pow(Math::sin(r(b_lon - a_lon) / 2.0), 2.0);
        2.0 * 6_371_000.0 * Math::asin(Math::sqrt(h))
    }

    fn random_bytes(&self, count: usize) -> Vec<u8> {
        let bytes = Uint8Array::new_with_length(count as u32);
        // Cannot fail for a Uint8Array of this size; an all-zero token would be refused by its
        // own uniqueness constraint rather than issued twice.
        let _ = get_random_values(&bytes);
        bytes.to_vec()
    }

    fn json_parse(&self, text: &str) -> Result<Raw, String> {
        let value = JSON::parse(text).map_err(|error| message(&error))?;
        JSON::stringify(&value).ok().and_then(|text| text.as_string()).map(Raw::trusted).ok_or_else(|| "value is not JSON".to_owned())
    }
}

pub struct WorkerNet {
    env: Env,
}

fn text_error(error: worker::Error) -> String {
    match error {
        // `error.message`, as the TypeScript reports a thrown Error.
        worker::Error::UnknownJsError { message, .. } => message,
        worker::Error::JsError(text) | worker::Error::RustError(text) => text,
        worker::Error::Internal(value) => message(&value),
        other => other.to_string(),
    }
}

fn request(method: &str, url: &str, headers: &[(&str, &str)], body: Option<&str>) -> Result<worker::Request, String> {
    let set = Headers::new();
    for (name, value) in headers {
        set.set(name, value).map_err(text_error)?;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::from(method.to_owned())).with_headers(set).with_body(body.map(JsValue::from_str));
    worker::Request::new_with_init(url, &init).map_err(text_error)
}

impl Net for WorkerNet {
    async fn fetch(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&str>) -> Result<Fetched, String> {
        // A failed fetch is an outcome the callers report (a delivery that could not be made, a
        // feed that could not be pulled); the log line says why, as the response never does.
        let failed = |error: worker::Error| {
            let text = text_error(error);
            console_error!("fetch {url}: {text}");
            text
        };
        let mut response = Fetch::Request(request(method, url, headers, body).map_err(|text| failed(worker::Error::RustError(text)))?)
            .send()
            .await
            .map_err(failed)?;
        Ok(Fetched { status: response.status_code(), body: response.text().await.map_err(failed)? })
    }

    fn secops_configured(&self) -> bool {
        let bound = Reflect::get(self.env.as_ref(), &JsValue::from_str("SECOPS_PORTAL")).is_ok_and(|binding| binding.is_truthy());
        bound && env_string(&self.env, "SECOPS_INGEST_KEY").is_some_and(|key| !key.is_empty())
    }

    async fn secops_post(&self, path: &str, body: &str) -> Result<u16, String> {
        let key = env_string(&self.env, "SECOPS_INGEST_KEY").unwrap_or_default();
        let headers = [("content-type", "application/json"), ("x-api-key", key.as_str())];
        let outgoing = request("POST", &format!("https://secops-portal{path}"), &headers, Some(body))?;
        let portal = self.env.service("SECOPS_PORTAL").map_err(text_error)?;
        Ok(portal.fetch_request(outgoing).await.map_err(text_error)?.status_code())
    }

    async fn hmac_sha256_hex(&self, secret: &str, data: &str) -> Result<String, Fault> {
        let algorithm = Object::new();
        Reflect::set(&algorithm, &"name".into(), &"HMAC".into()).map_err(|e| fault("HMAC", e))?;
        Reflect::set(&algorithm, &"hash".into(), &"SHA-256".into()).map_err(|e| fault("HMAC", e))?;
        let usages: Array = std::iter::once(JsValue::from_str("sign")).collect();
        // Callers turn a signing fault into "could not reach": the log is where it shows.
        let logged = |context: &'static str, error: JsValue| {
            let fault = fault(context, error);
            console_error!("{fault}");
            fault
        };
        let settle = |context: &'static str, promise: Result<Promise, JsValue>| async move {
            JsFuture::from(promise.map_err(|e| logged(context, e))?).await.map_err(|e| logged(context, e))
        };
        let key = settle("HMAC importKey", import_key("raw", &Uint8Array::from(secret.as_bytes()), &algorithm, false, &usages)).await?;
        let signature = settle("HMAC sign", sign(&"HMAC".into(), &key, &Uint8Array::from(data.as_bytes()))).await?;
        Ok(basyrix_auth::encoding::to_hex(&Uint8Array::new(&signature).to_vec()))
    }

    async fn pbkdf2_sha256(&self, input: &[u8], salt: &[u8], iterations: u32) -> Result<Vec<u8>, Fault> {
        let set = |target: &Object, key: &str, value: &JsValue| {
            Reflect::set(target, &key.into(), value).map(|_| ()).map_err(|e| fault("PBKDF2", e))
        };
        let usages: Array = std::iter::once(JsValue::from_str("deriveBits")).collect();
        let key = JsFuture::from(
            import_key("raw", &Uint8Array::from(input), &"PBKDF2".into(), false, &usages).map_err(|e| fault("PBKDF2 importKey", e))?,
        )
        .await
        .map_err(|e| fault("PBKDF2 importKey", e))?;
        let algorithm = Object::new();
        set(&algorithm, "name", &"PBKDF2".into())?;
        set(&algorithm, "hash", &"SHA-256".into())?;
        set(&algorithm, "salt", &Uint8Array::from(salt).into())?;
        set(&algorithm, "iterations", &JsValue::from_f64(f64::from(iterations)))?;
        let bits = JsFuture::from(derive_bits(&algorithm, &key, 256).map_err(|e| fault("PBKDF2 deriveBits", e))?)
            .await
            .map_err(|e| fault("PBKDF2 deriveBits", e))?;
        Ok(Uint8Array::new(&bits).to_vec())
    }

    async fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Fault> {
        let algorithm = Object::new();
        Reflect::set(&algorithm, &"name".into(), &"HMAC".into()).map_err(|e| fault("HMAC-SHA-1", e))?;
        Reflect::set(&algorithm, &"hash".into(), &"SHA-1".into()).map_err(|e| fault("HMAC-SHA-1", e))?;
        let usages: Array = std::iter::once(JsValue::from_str("sign")).collect();
        let imported =
            JsFuture::from(import_key("raw", &Uint8Array::from(key), &algorithm, false, &usages).map_err(|e| fault("HMAC-SHA-1", e))?)
                .await
                .map_err(|e| fault("HMAC-SHA-1", e))?;
        let signature = JsFuture::from(sign(&"HMAC".into(), &imported, &Uint8Array::from(data)).map_err(|e| fault("HMAC-SHA-1", e))?)
            .await
            .map_err(|e| fault("HMAC-SHA-1", e))?;
        Ok(Uint8Array::new(&signature).to_vec())
    }
}

thread_local! {
    /// One per isolate, as the TypeScript's module-level variables are.
    static ISOLATE: Rc<Isolate> = Rc::new(Isolate::default());
}

pub struct WorkerHost {
    db: D1,
    auth_db: D1,
    net: WorkerNet,
    isolate: Rc<Isolate>,
    token_env: TokenEnv,
}

impl WorkerHost {
    pub fn new(env: &Env) -> Result<WorkerHost, Fault> {
        let binding = |name: &str| env.d1(name).map(D1).map_err(|e| Fault::new(format!("D1 binding {name}: {e}")));
        Ok(WorkerHost {
            db: binding("SPYSHIELD_DB")?,
            auth_db: binding("AUTH_DB")?,
            net: WorkerNet { env: env.clone() },
            isolate: ISOLATE.with(Rc::clone),
            token_env: token_env(env),
        })
    }
}

impl Host for WorkerHost {
    type Db = D1;
    type AuthDb = D1;
    type Crypto = WebCrypto;
    type Js = WorkerJs;
    type Net = WorkerNet;

    fn db(&self) -> &D1 {
        &self.db
    }
    fn auth_db(&self) -> &D1 {
        &self.auth_db
    }
    fn crypto(&self) -> &WebCrypto {
        &WebCrypto
    }
    fn js(&self) -> &WorkerJs {
        &WorkerJs
    }
    fn net(&self) -> &WorkerNet {
        &self.net
    }
    fn isolate(&self) -> &Isolate {
        &self.isolate
    }
    fn token_env(&self) -> &TokenEnv {
        &self.token_env
    }
}

struct RequestBody<'a>(&'a mut worker::Request);

impl Body for RequestBody<'_> {
    async fn text(&mut self) -> Result<String, Fault> {
        self.0.text().await.map_err(|e| Fault::new(format!("request body: {e}")))
    }
}

/// The request headers the routes read.
const HEADERS: [&str; 9] = [
    "origin",
    "cookie",
    "x-api-key",
    "authorization",
    "x-correlation-id",
    "x-spyshield-enrollment",
    "content-length",
    "cf-connecting-ip",
    "x-shield-device",
];

/// The fetch handler of both Workers.
pub async fn fetch(service: Service, mut request: worker::Request, env: Env, ctx: Context) -> worker::Result<Response> {
    let method = raw_method(&request);
    let host = match WorkerHost::new(&env) {
        Ok(host) => Rc::new(host),
        Err(fault) => {
            console_error!("{fault}");
            return Response::builder()
                .with_status(500)
                .with_header("content-type", basyrix_http::reply::TEXT)?
                .ok("Internal Server Error");
        }
    };
    let url = raw_url(&request);
    let sent: Vec<Option<String>> = HEADERS.iter().map(|name| request.headers().get(name).ok().flatten()).collect();
    let header = |name: &str| HEADERS.iter().position(|known| *known == name).and_then(|index| sent[index].clone());
    let country = request.cf().and_then(|cf| cf.country());
    let incoming = routes::Request { method: &method, url: &url, header: &header, country: country.as_deref() };
    let mut served = routes::handle(&*host, service, &incoming, &mut RequestBody(&mut request)).await;
    if let Some(fault) = &served.fault {
        // Hono's default error handler: log the error, answer with a plain 500.
        console_error!("{fault}");
    }
    let after = std::mem::take(&mut served.after);
    if !after.is_empty() {
        let host = Rc::clone(&host);
        ctx.wait_until(async move { routes::run_after(&*host, after).await });
    }
    let mut builder = Response::builder().with_status(served.status);
    if let Some(content_type) = served.content_type {
        builder = builder.with_header("content-type", content_type)?;
    }
    for (name, value) in &served.headers {
        builder = builder.with_header(name, value)?;
    }
    // Hono routes HEAD as GET and answers with the same status and headers and no body.
    Ok(if method == "HEAD" || served.content_type.is_none() { builder.empty() } else { builder.fixed(served.body.into_bytes()) })
}

/// The daily cron (spyshield-api only).
pub async fn scheduled(env: Env) {
    match WorkerHost::new(&env) {
        Ok(host) => {
            if let Err(fault) = crate::ops::scheduled(&host).await {
                console_error!("{fault}");
            }
        }
        Err(fault) => console_error!("{fault}"),
    }
}
