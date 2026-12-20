//! workerd adapter. Every decision lives in the host-tested library.
use crate::net::{Net, Opened, Outbound, Resp, Secrets, TOKEN_KEY, TOKEN_KEY_PREVIOUS};
use crate::{App, Request as Incoming};
use basyrix_auth::worker::{token_env, WebCrypto};
use basyrix_auth::Credentials;
use basyrix_http::worker::{raw_method, respond, WorkerRuntime, D1};
use basyrix_http::{Fault, Reply};
use futures_util::StreamExt;
use js_sys::{Array, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use worker::{
    console_error, console_log, event, Context, Env, Headers, Method, Request, RequestInit, Response, Result, ScheduleContext,
    ScheduledEvent,
};

struct WorkerNet<'a>(&'a Env);
impl Net for WorkerNet<'_> {
    async fn send(&self, o: &Outbound) -> std::result::Result<Resp, Fault> {
        let headers = Headers::new();
        for (k, v) in &o.headers {
            headers.set(k, v).map_err(|_| Fault::new("bad outbound header"))?;
        }
        let mut init = RequestInit::new();
        init.with_method(if o.method == "POST" { Method::Post } else { Method::Get }).with_headers(headers);
        if let Some(b) = &o.body {
            init.with_body(Some(b.as_str().into()));
        }
        let request = Request::new_with_init(&o.url, &init).map_err(|_| Fault::new("bad outbound request"))?;
        let mut response = match o.service {
            Some(name) => self.0.service(name).map_err(|_| Fault::new("service binding missing"))?.fetch_request(request).await,
            None => worker::Fetch::Request(request).send().await,
        }
        .map_err(|_| Fault::new("outbound request failed"))?;
        let body = response.text().await.map_err(|_| Fault::new("outbound response unreadable"))?;
        if body.len() > 8 * 1024 * 1024 {
            return Err(Fault::new("outbound response too large"));
        }
        Ok(Resp { status: response.status_code(), body })
    }
}
struct WorkerSecrets<'a>(&'a Env);
impl Secrets for WorkerSecrets<'_> {
    fn get(&self, name: &str) -> Option<String> {
        self.0.secret(name).ok().map(|s| s.to_string())
    }
    fn can_seal(&self) -> bool {
        self.get(TOKEN_KEY).and_then(|k| crate::net::b64_decode(k.trim())).is_some_and(|k| k.len() == 32)
    }
    async fn seal(&self, aad: &str, plain: &str) -> std::result::Result<String, Fault> {
        let key = self.key(TOKEN_KEY).await?;
        let nonce = Uint8Array::new_with_length(12);
        random_values(&nonce).map_err(|_| Fault::new("random source unavailable"))?;
        let alg = aes_params(&nonce, aad)?;
        let out = settle("AES-GCM encrypt", encrypt(&alg, &key, &Uint8Array::from(plain.as_bytes()))).await?;
        let mut bytes = nonce.to_vec();
        bytes.extend(Uint8Array::new(&out).to_vec());
        Ok(crate::net::b64url(&bytes))
    }
    async fn open(&self, aad: &str, sealed: &str) -> std::result::Result<Opened, Fault> {
        let bytes = crate::net::b64_decode(sealed).filter(|b| b.len() > 28).ok_or_else(|| Fault::new("sealed value is malformed"))?;
        let nonce = Uint8Array::from(&bytes[..12]);
        let alg = aes_params(&nonce, aad)?;
        let mut stale = false;
        for name in [TOKEN_KEY, TOKEN_KEY_PREVIOUS] {
            if name == TOKEN_KEY_PREVIOUS {
                if self.get(name).is_none() {
                    break;
                }
                stale = true;
            }
            let key = self.key(name).await?;
            if let Ok(out) = settle("AES-GCM decrypt", decrypt(&alg, &key, &Uint8Array::from(&bytes[12..]))).await {
                let plain = String::from_utf8(Uint8Array::new(&out).to_vec()).map_err(|_| Fault::new("sealed value is not text"))?;
                return Ok(Opened { plain, stale });
            }
        }
        Err(Fault::new("AES-GCM decrypt failed"))
    }
}
impl WorkerSecrets<'_> {
    async fn key(&self, name: &str) -> std::result::Result<JsValue, Fault> {
        let raw = self
            .get(name)
            .and_then(|k| crate::net::b64_decode(k.trim()))
            .filter(|k| k.len() == 32)
            .ok_or_else(|| Fault::new(format!("{name} is not set or is not 32 bytes")))?;
        let alg = Object::new();
        Reflect::set(&alg, &"name".into(), &"AES-GCM".into()).map_err(|_| Fault::new("AES-GCM parameters"))?;
        settle(
            "AES-GCM importKey",
            import_key(
                "raw",
                &Uint8Array::from(raw.as_slice()),
                &alg,
                false,
                &["encrypt", "decrypt"].iter().map(|u| JsValue::from_str(u)).collect::<Array>(),
            ),
        )
        .await
    }
}
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = importKey, catch)]
    fn import_key(
        format: &str,
        data: &Uint8Array,
        algorithm: &JsValue,
        extractable: bool,
        usages: &Array,
    ) -> std::result::Result<Promise, JsValue>;
    #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = encrypt, catch)]
    fn encrypt(algorithm: &JsValue, key: &JsValue, data: &Uint8Array) -> std::result::Result<Promise, JsValue>;
    #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = decrypt, catch)]
    fn decrypt(algorithm: &JsValue, key: &JsValue, data: &Uint8Array) -> std::result::Result<Promise, JsValue>;
    #[wasm_bindgen(js_namespace = crypto, js_name = getRandomValues, catch)]
    fn random_values(array: &Uint8Array) -> std::result::Result<JsValue, JsValue>;
}
async fn settle(context: &str, promise: std::result::Result<Promise, JsValue>) -> std::result::Result<JsValue, Fault> {
    let p = promise.map_err(|_| Fault::new(format!("{context} failed")))?;
    JsFuture::from(p).await.map_err(|_| Fault::new(format!("{context} failed")))
}
fn aes_params(nonce: &Uint8Array, aad: &str) -> std::result::Result<Object, Fault> {
    let alg = Object::new();
    for (k, v) in
        [("name", JsValue::from_str("AES-GCM")), ("iv", nonce.clone().into()), ("additionalData", Uint8Array::from(aad.as_bytes()).into())]
    {
        Reflect::set(&alg, &k.into(), &v).map_err(|_| Fault::new("AES-GCM parameters"))?;
    }
    Ok(alg)
}
async fn bounded_body(request: &mut Request) -> std::result::Result<String, Reply> {
    let mut stream = request.stream().map_err(|_| Reply::detail(400, "request body is unreadable"))?;
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| Reply::detail(400, "request body is unreadable"))?;
        if chunk.len() > 1_048_576_usize.saturating_sub(bytes.len()) {
            return Err(Reply::detail(413, "body exceeds 1 MiB"));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| Reply::detail(400, "JSON must use UTF-8"))
}
async fn serve(request: &mut Request, env: &Env, method: &str) -> std::result::Result<Reply, Fault> {
    let url = request.url().map_err(|_| Fault::new("invalid URL"))?;
    let header = |name: &str| request.headers().get(name).ok().flatten();
    let (cookie, key, bearer, origin) = (header("cookie"), header("x-api-key"), header("authorization"), header("origin"));
    let db = D1(env.d1("OPERATE_DB").map_err(|_| Fault::new("operate database missing"))?);
    let auth_db = D1(env.d1("AUTH_DB").map_err(|_| Fault::new("auth database missing"))?);
    let token_env = token_env(env);
    let raw = if method == "POST" || method == "PUT" {
        match bounded_body(request).await {
            Ok(body) => body,
            Err(reply) => return Ok(reply),
        }
    } else {
        String::new()
    };
    let (net, secrets) = (WorkerNet(env), WorkerSecrets(env));
    let app =
        App { db: &db, auth_db: &auth_db, crypto: &WebCrypto, rt: &WorkerRuntime, token_env: &token_env, net: &net, secrets: &secrets };
    app.handle(
        &Incoming {
            method,
            path: url.path(),
            query: url.query().unwrap_or(""),
            credentials: Credentials {
                cookie: cookie.as_deref(),
                x_api_key: key.as_deref(),
                authorization: bearer.as_deref(),
                correlation_id: None,
            },
            cross_origin: origin.is_some_and(|o| o != url.origin().ascii_serialization()),
        },
        &raw,
    )
    .await
}
#[event(fetch)]
async fn fetch(mut request: Request, env: Env, _ctx: Context) -> Result<Response> {
    let method = raw_method(&request);
    let reply = match serve(&mut request, &env, &method).await {
        Ok(reply) => reply,
        Err(fault) => {
            console_error!("{fault}");
            Reply::internal_error()
        }
    };
    let mut response = respond(reply, method == "HEAD")?;
    response.headers_mut().set("cache-control", "no-store")?;
    Ok(response)
}

/// Nightly identity-posture run for every tenant that turned the schedule on (see `App::run_scheduled`).
#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let (Ok(db), Ok(auth_db)) = (env.d1("OPERATE_DB"), env.d1("AUTH_DB")) else {
        console_error!("access schedule: database binding missing");
        return;
    };
    let (db, auth_db, token_env) = (D1(db), D1(auth_db), token_env(&env));
    let (net, secrets) = (WorkerNet(&env), WorkerSecrets(&env));
    let app =
        App { db: &db, auth_db: &auth_db, crypto: &WebCrypto, rt: &WorkerRuntime, token_env: &token_env, net: &net, secrets: &secrets };
    match app.run_scheduled().await {
        Ok(done) => console_log!("access schedule: {} tenant(s) run", done.len()),
        Err(fault) => console_error!("{fault}"),
    }
}
