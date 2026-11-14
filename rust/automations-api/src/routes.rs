//! The HTTP surface: a port of `services/automations-api/src/index.ts`, including what Hono
//! does around the handlers.
//!
//! The TypeScript app is: a public `GET /health`; then a middleware on every path that
//! authenticates and checks the `automation` surface (skipped for OPTIONS); then seven routes.
//! Anything that matches no route is Hono's 404, and anything that throws is Hono's plain-text
//! 500. The order of those steps is observable (an anonymous caller gets 401 for an unknown
//! path, a caller without write access gets 403 before a missing workflow gets 404) and is
//! reproduced here step for step.

use basyrix_auth::{
    authenticate, require_surface_access, tenant_filter, Action, AuthContext, Credentials, Crypto, Outcome, Surface, TokenEnv,
};
use basyrix_http::{hono, Db, Fault, Field, JsonFields, Object, Raw, Reply, Runtime};

use crate::store::{SchemaState, Store, StoreError, WorkflowPatch};

/// The request body, read only by the handlers that parse it, as `await c.req.json()` does.
#[allow(async_fn_in_trait)] // Workers are single-threaded: these futures are never sent anywhere.
pub trait Body {
    /// `request.text()`.
    async fn text(&mut self) -> Result<String, Fault>;
}

pub struct Request<'a> {
    /// The method exactly as sent.
    pub method: &'a str,
    /// The path Hono routes on (`basyrix_http::hono::request_path`).
    pub path: &'a str,
    pub credentials: Credentials<'a>,
}

/// Everything a request is served with.
pub struct App<'a, A: Db, D: Db, C: Crypto, R: Runtime> {
    pub auth_db: &'a A,
    pub automations_db: &'a D,
    pub crypto: &'a C,
    pub rt: &'a R,
    pub token_env: &'a TokenEnv,
    pub schema: &'a SchemaState,
}

#[derive(Debug, PartialEq, Eq)]
enum Route<'a> {
    /// `/automations`
    Collection,
    /// `/automations/:id`, with the segment as it appears in the path.
    Item(&'a str),
    /// `/automations/:id/runs`
    Runs(&'a str),
}

/// Hono's matching for this app's patterns: strict about trailing slashes, and `:id` is one
/// non-empty segment.
fn route(path: &str) -> Option<Route<'_>> {
    let rest = path.strip_prefix("/automations")?;
    if rest.is_empty() {
        return Some(Route::Collection);
    }
    let rest = rest.strip_prefix('/')?;
    let segment = |s: &str| !s.is_empty() && !s.contains('/');
    if segment(rest) {
        return Some(Route::Item(rest));
    }
    rest.strip_suffix("/runs").filter(|id| segment(id)).map(Route::Runs)
}

fn store_error(error: StoreError) -> Result<Reply, Fault> {
    match error {
        StoreError::NotFound(message) => Ok(Reply::detail(404, &message)),
        StoreError::Fault(fault) => Err(fault),
    }
}

/// `const body = await c.req.json()`, then `body[key]` for each key. A body that is not JSON, or
/// is `null`, throws in the TypeScript handler and ends as a 500.
async fn body_fields<B: Body, R: Runtime, const N: usize>(body: &mut B, rt: &R, keys: [&str; N]) -> Result<[Field; N], Fault> {
    let text = body.text().await?;
    match rt.json_fields(&text, &keys) {
        JsonFields::Invalid => Err(Fault::new("request body is not valid JSON")),
        JsonFields::Null => Err(Fault::new("request body is null")),
        JsonFields::Fields(fields) => <[Field; N]>::try_from(fields).map_err(|_| Fault::new("runtime returned the wrong number of fields")),
    }
}

/// `typeof value !== "string" || !value.trim()` is false.
fn non_blank_string(field: &Field) -> Option<&Raw> {
    field.value().filter(|raw| raw.is_non_blank_string())
}

impl<A: Db, D: Db, C: Crypto, R: Runtime> App<'_, A, D, C, R> {
    /// Serves one request. `Err` is anything the TypeScript app would throw: the caller logs it
    /// and answers with [`Reply::internal_error`].
    pub async fn handle<B: Body>(&self, request: &Request<'_>, body: &mut B) -> Result<Reply, Fault> {
        let method = request.method;
        // Hono dispatches HEAD as GET and drops the body afterwards, but `c.req.method` still
        // says HEAD, so the middleware below asks a HEAD request for write access.
        let routed = if method == "HEAD" { "GET" } else { method };

        if routed == "GET" && request.path == "/health" {
            return Ok(Reply::json(200, r#"{"service":"automations-api","status":"ok"}"#));
        }

        let matched = route(request.path);
        if method == "OPTIONS" {
            // The middleware passes OPTIONS through, and no route answers it.
            return Ok(Reply::not_found());
        }
        let auth = match authenticate(self.auth_db, self.crypto, self.rt, self.token_env, request.credentials).await? {
            Outcome::Identity(auth) => auth,
            Outcome::Rejected(reply) => return Ok(reply),
        };
        // Running a saved automation is a different authority from editing one, so that a scoped
        // API key can be run-only.
        let is_run = method == "POST" && matches!(matched, Some(Route::Runs(_)));
        let need = if is_run {
            Action::Execute
        } else if method == "GET" {
            Action::Read
        } else {
            Action::Write
        };
        if let Some(denied) = require_surface_access(&auth, Surface::Automation, need) {
            return Ok(denied);
        }

        let store = Store { db: self.automations_db, rt: self.rt, schema: self.schema };
        let tenant = tenant_filter(&auth);
        match (routed, matched) {
            ("GET", Some(Route::Collection)) => Ok(Reply::json(200, store.list_workflows(tenant).await?)),
            ("POST", Some(Route::Collection)) => self.create(&store, &auth, body).await,
            ("GET", Some(Route::Item(id))) => {
                let id = hono::param(self.rt, id);
                Ok(match store.get_workflow(&id, tenant).await? {
                    Some(workflow) => Reply::json(200, workflow.to_json()),
                    None => Reply::detail(404, &format!("no saved workflow '{id}'")),
                })
            }
            ("PUT", Some(Route::Item(id))) => {
                let [name, trigger_event, workflow] = body_fields(body, self.rt, ["name", "trigger_event", "workflow"]).await?;
                let patch = WorkflowPatch { name, trigger_event, workflow };
                match store.update_workflow(&hono::param(self.rt, id), &patch, tenant).await {
                    Ok(updated) => Ok(Reply::json(200, updated.to_json())),
                    Err(error) => store_error(error),
                }
            }
            ("DELETE", Some(Route::Item(id))) => match store.delete_workflow(&hono::param(self.rt, id), tenant).await {
                Ok(()) => Ok(Reply::json(200, r#"{"deleted":true}"#)),
                Err(error) => store_error(error),
            },
            ("POST", Some(Route::Runs(id))) => {
                let [summary, halted] = body_fields(body, self.rt, ["summary", "halted"]).await?;
                let Some(summary) = non_blank_string(&summary) else { return Ok(Reply::detail(400, "summary is required")) };
                // Boolean(body.halted): an object too deep to serialise is still an object.
                let halted = match &halted {
                    Field::Absent => false,
                    Field::Value(raw) => raw.is_truthy(),
                    Field::Unserialisable => true,
                };
                match store.add_run(&hono::param(self.rt, id), halted, summary, tenant).await {
                    Ok(run) => Ok(Reply::json(200, run.to_json())),
                    Err(error) => store_error(error),
                }
            }
            ("GET", Some(Route::Runs(id))) => match store.list_runs(&hono::param(self.rt, id), tenant).await {
                Ok(runs) => Ok(Reply::json(200, runs)),
                Err(error) => store_error(error),
            },
            _ => Ok(Reply::not_found()),
        }
    }

    async fn create<B: Body>(&self, store: &Store<'_, D, R>, auth: &AuthContext, body: &mut B) -> Result<Reply, Fault> {
        let [name, workflow, trigger_event] = body_fields(body, self.rt, ["name", "workflow", "trigger_event"]).await?;
        let Some(name) = non_blank_string(&name) else { return Ok(Reply::detail(400, "name is required")) };
        if workflow.is_absent() {
            return Ok(Reply::detail(400, "workflow is required"));
        }
        // typeof body.trigger_event === "string" ? body.trigger_event : "{}"
        let trigger_event = trigger_event.value().filter(|raw| raw.is_string()).cloned().unwrap_or_else(|| Raw::string("{}"));
        let saved: Object = store.create_workflow(name, &trigger_event, &workflow, &auth.tenant_id).await?;
        Ok(Reply::json(200, saved.to_json()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_match_as_hono_matches_them() {
        assert_eq!(route("/automations"), Some(Route::Collection));
        assert_eq!(route("/automations/abc"), Some(Route::Item("abc")));
        assert_eq!(route("/automations/a%2Fb"), Some(Route::Item("a%2Fb")));
        assert_eq!(route("/automations/runs"), Some(Route::Item("runs")));
        assert_eq!(route("/automations/abc/runs"), Some(Route::Runs("abc")));
        assert_eq!(route("/automations/runs/runs"), Some(Route::Runs("runs")));
        assert_eq!(route("/automations/a b\n/runs"), Some(Route::Runs("a b\n")));
        for unmatched in [
            "/",
            "",
            "/automations/",
            "/automations//runs",
            "/automations/abc/",
            "/automations/abc/runs/",
            "/automations/a/b",
            "/automations/a/runs/b",
            "/automationsx",
            "/Automations",
            "//automations",
            "/health",
            "/automations/a/b/runs",
        ] {
            assert_eq!(route(unmatched), None, "{unmatched:?}");
        }
    }
}
