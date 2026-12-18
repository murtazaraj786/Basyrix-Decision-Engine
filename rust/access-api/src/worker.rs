//! workerd adapter. Every decision lives in the host-tested library.
use crate::net::{Net, Outbound, Resp, Secrets};
use crate::{App, Request as Incoming};
use basyrix_auth::worker::{token_env, WebCrypto};
use basyrix_auth::Credentials;
use basyrix_http::worker::{raw_method, respond, WorkerRuntime, D1};
use basyrix_http::{Fault, Reply};
use futures_util::StreamExt;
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
