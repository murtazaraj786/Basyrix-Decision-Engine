//! automations-api: saved Hyper-Automation workflows and their run history.
//!
//! The Rust build of `services/automations-api`, deployed as `automations-api-rs` beside the
//! TypeScript Worker and against the same two D1 databases. Paths, status codes, JSON field
//! names and order, and error `detail` strings are identical; `services/contract-tests` runs one
//! set of HTTP scenarios against both and compares the transcripts.
//!
//! [`routes`] and [`store`] are plain Rust over the seams in `basyrix-http` and are tested on
//! the host. The Worker entry point below only wires them to workerd.

pub mod routes;
pub mod store;

#[cfg(target_arch = "wasm32")]
mod entry {
    use basyrix_auth::worker::{token_env, WebCrypto};
    use basyrix_auth::Credentials;
    use basyrix_http::worker::{raw_method, raw_url, respond, WorkerRuntime, D1};
    use basyrix_http::{hono, Fault, Reply};
    use worker::{console_error, event, Context, Env, Request, Response, Result};

    use std::rc::Rc;

    use crate::routes::{self, App, Body};
    use crate::store::SchemaState;

    thread_local! {
        /// One schema check per isolate, as the TypeScript module-level flag gives.
        static SCHEMA: Rc<SchemaState> = Rc::new(SchemaState::new());
    }

    struct RequestBody<'a>(&'a mut Request);

    impl Body for RequestBody<'_> {
        async fn text(&mut self) -> std::result::Result<String, Fault> {
            self.0.text().await.map_err(|e| Fault::new(format!("request body: {e}")))
        }
    }

    async fn serve(request: &mut Request, env: &Env, method: &str) -> std::result::Result<Reply, Fault> {
        let rt = WorkerRuntime;
        let path = hono::request_path(&rt, &raw_url(request));
        let header = |name: &str| request.headers().get(name).ok().flatten();
        let (cookie, x_api_key, authorization, correlation_id) =
            (header("cookie"), header("x-api-key"), header("authorization"), header("x-correlation-id"));
        let binding = |name: &str| env.d1(name).map(D1).map_err(|e| Fault::new(format!("D1 binding {name}: {e}")));
        let (auth_db, automations_db) = (binding("AUTH_DB")?, binding("AUTOMATIONS_DB")?);
        let token_env = token_env(env);
        let schema = SCHEMA.with(Rc::clone);
        let app =
            App { auth_db: &auth_db, automations_db: &automations_db, crypto: &WebCrypto, rt: &rt, token_env: &token_env, schema: &schema };
        let incoming = routes::Request {
            method,
            path: &path,
            credentials: Credentials {
                cookie: cookie.as_deref(),
                x_api_key: x_api_key.as_deref(),
                authorization: authorization.as_deref(),
                correlation_id: correlation_id.as_deref(),
            },
        };
        app.handle(&incoming, &mut RequestBody(request)).await
    }

    #[event(fetch)]
    async fn fetch(mut request: Request, env: Env, _ctx: Context) -> Result<Response> {
        let method = raw_method(&request);
        let reply = match serve(&mut request, &env, &method).await {
            Ok(reply) => reply,
            Err(fault) => {
                // Hono's default error handler: log the error, answer with a plain 500.
                console_error!("{fault}");
                Reply::internal_error()
            }
        };
        respond(reply, method == "HEAD")
    }
}
