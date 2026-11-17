//! workerd adapter. Authentication and data decisions are host-tested in the library.
use crate::store::{maintenance, Portal};
use crate::{App, Request as Incoming};
use basyrix_auth::worker::{token_env, WebCrypto};
use basyrix_auth::Credentials;
use basyrix_http::worker::{env_string, raw_method, respond, WorkerRuntime, D1};
use basyrix_http::{Fault, Reply, Runtime};
use futures_util::StreamExt;
use serde_json::Value;
use worker::{
    console_error, event, Context, Env, Headers, Method, Request, RequestInit, Response, Result, ScheduleContext, ScheduledEvent,
};

struct Secops(Env);
impl Portal for Secops {
    async fn alert(&self, event: &Value) -> std::result::Result<Value, String> {
        let key = env_string(&self.0, "SECOPS_INGEST_KEY").ok_or("SecOps ingest key missing")?;
        let headers = Headers::new();
        headers.set("content-type", "application/json").map_err(|_| "headers failed")?;
        headers.set("x-api-key", &key).map_err(|_| "headers failed")?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post).with_headers(headers).with_body(Some(event.to_string().into()));
        let request = Request::new_with_init("https://secops-portal/ingest/torq/dashboard-event", &init).map_err(|_| "request failed")?;
        let mut response = self
            .0
            .service("SECOPS_PORTAL")
            .map_err(|_| "binding missing")?
            .fetch_request(request)
            .await
            .map_err(|_| "SecOps unavailable")?;
        if !(200..300).contains(&response.status_code()) {
            return Err("SecOps rejected alert".into());
        }
        response.json().await.map_err(|_| "invalid SecOps response".into())
    }
}
async fn bounded_body(request: &mut Request) -> std::result::Result<String, Reply> {
    let mut stream = request.stream().map_err(|_| Reply::detail(400, "request body is unreadable"))?;
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| Reply::detail(400, "request body is unreadable"))?;
        if chunk.len() > 1_048_576_usize.saturating_sub(bytes.len()) {
            return Err(Reply::detail(413, "ingestion body exceeds 1 MiB"));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| Reply::detail(400, "JSON must use UTF-8"))
}
async fn serve(request: &mut Request, env: &Env, method: &str) -> std::result::Result<Reply, Fault> {
    let url = request.url().map_err(|_| Fault::new("invalid URL"))?;
    let header = |name: &str| request.headers().get(name).ok().flatten();
    let (cookie, key, bearer, origin) = (header("cookie"), header("x-api-key"), header("authorization"), header("origin"));
    if header("content-length").and_then(|s| s.parse::<usize>().ok()).is_some_and(|n| n > 1_048_576) {
        return Ok(Reply::detail(413, "ingestion body exceeds 1 MiB"));
    }
    let db = D1(env.d1("SOC_MONITOR_DB").map_err(|_| Fault::new("SecOps database missing"))?);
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
    let app = App { db: &db, auth_db: &auth_db, crypto: &WebCrypto, rt: &WorkerRuntime, token_env: &token_env };
    if url.path().starts_with("/hub/v1/") || url.path() == "/hub/v1" {
        return crate::hub::Hub { app, services: &crate::hub::platform::WorkerServices(env.clone()) }
            .handle(
                &Incoming {
                    method,
                    path: url.path(),
                    credentials: Credentials {
                        cookie: cookie.as_deref(),
                        x_api_key: key.as_deref(),
                        authorization: bearer.as_deref(),
                        correlation_id: None,
                    },
                    cross_origin: origin.is_some_and(|o| o != url.origin().ascii_serialization()),
                    machine_host: url.host_str().is_some_and(|h| h.ends_with(".workers.dev")),
                },
                url.query().unwrap_or(""),
                &raw,
            )
            .await;
    }
    app.handle(
        &Incoming {
            method,
            path: url.path(),
            credentials: Credentials {
                cookie: cookie.as_deref(),
                x_api_key: key.as_deref(),
                authorization: bearer.as_deref(),
                correlation_id: None,
            },
            cross_origin: origin.is_some_and(|o| o != url.origin().ascii_serialization()),
            machine_host: url.host_str().is_some_and(|h| h.ends_with(".workers.dev")),
        },
        &raw,
    )
    .await
}
#[event(fetch)]
async fn fetch(mut request: Request, env: Env, ctx: Context) -> Result<Response> {
    let method = raw_method(&request);
    let reply = match serve(&mut request, &env, &method).await {
        Ok(reply) => reply,
        Err(fault) => {
            console_error!("{fault}");
            Reply::internal_error()
        }
    };
    if reply.status == 202 {
        let background_env = env.clone();
        ctx.wait_until(async move {
            if let Ok(db) = background_env.d1("SOC_MONITOR_DB") {
                if let Err(fault) = maintenance(&D1(db), &Secops(background_env), WorkerRuntime.now_ms() as i64).await {
                    console_error!("{fault}");
                }
            }
        });
    }
    let public_hub = request.url().ok().is_some_and(|u| {
        method == "GET"
            && (u.path() == "/hub/v1/catalog"
                || u.path() == "/hub/v1/marketplace"
                || u.path().starts_with("/hub/v1/creators/")
                || u.path().starts_with("/hub/v1/items/"))
    });
    let mut response = respond(reply, method == "HEAD")?;
    if public_hub {
        response.headers_mut().set("access-control-allow-origin", "*")?;
        response.headers_mut().set("cache-control", "public, max-age=30")?;
    } else {
        response.headers_mut().set("cache-control", "no-store")?;
    }
    Ok(response)
}
#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    if let (Ok(db), Ok(auth_db)) = (env.d1("SOC_MONITOR_DB"), env.d1("AUTH_DB")) {
        let key = token_env(&env);
        let data = D1(db);
        let auth = D1(auth_db);
        let services = crate::hub::platform::WorkerServices(env.clone());
        let hub = crate::hub::Hub {
            app: App { db: &data, auth_db: &auth, crypto: &WebCrypto, rt: &WorkerRuntime, token_env: &key },
            services: &services,
        };
        if let Err(fault) = hub.detect_due().await {
            console_error!("{fault}");
        }
        if let Err(fault) = hub.collect_due().await {
            console_error!("{fault}");
        }
    }
    if let Ok(db) = env.d1("SOC_MONITOR_DB") {
        if let Err(fault) = maintenance(&D1(db), &Secops(env), WorkerRuntime.now_ms() as i64).await {
            console_error!("{fault}");
        }
    }
}
