//! A port of `services/automations-api/test/index.test.ts`, test for test, followed by the
//! behaviour the TypeScript suite leaves to Hono and the shared auth middleware.
//!
//! These drive the same `App::handle` the Worker calls, with in-memory databases. Byte-level
//! agreement with the TypeScript Worker on workerd is the HTTP contract suite's job.

mod common;

use automations_api::routes::{App, Body, Request};
use automations_api::store::SchemaState;
use basyrix_auth::testing::{FakeAuthDb, HostCrypto};
use basyrix_auth::{Credentials, TokenEnv};
use basyrix_http::testing::TestRuntime;
use basyrix_http::{Fault, Reply};
use common::FakeD1;
use pollster::block_on;
use serde_json::{json, Value};

const CUSTOMER_KEY: &str = "tenant-a-key";

struct TextBody(String);

impl Body for TextBody {
    async fn text(&mut self) -> Result<String, Fault> {
        Ok(self.0.clone())
    }
}

/// One Worker isolate with its two databases.
struct Harness {
    auth: FakeAuthDb,
    db: FakeD1,
    rt: TestRuntime,
    env: TokenEnv,
    schema: SchemaState,
}

#[derive(Clone, Copy, Default)]
struct Caller<'a> {
    key: Option<&'a str>,
    cookie: Option<&'a str>,
    authorization: Option<&'a str>,
}

const CUSTOMER: Caller<'static> = Caller { key: Some(CUSTOMER_KEY), cookie: None, authorization: None };
const GUEST: Caller<'static> = Caller { key: None, cookie: None, authorization: None };

impl Harness {
    fn new() -> Self {
        let mut auth = FakeAuthDb::default();
        // As seedAuthDb() in index.test.ts: an ownerless key holding the customer role.
        auth.api_key(CUSTOMER_KEY, "customer", "tenant-a", &["customer"], None, None);
        Harness {
            auth,
            db: FakeD1::default(),
            rt: TestRuntime::new(),
            env: TokenEnv { jwt_signing_secret: Some("test-signing-secret-at-least-32-chars-long".into()), ..Default::default() },
            schema: SchemaState::new(),
        }
    }

    fn try_call(&self, caller: Caller<'_>, method: &str, path: &str, body: &str) -> Result<Reply, Fault> {
        let app = App {
            auth_db: &self.auth,
            automations_db: &self.db,
            crypto: &HostCrypto::default(),
            rt: &self.rt,
            token_env: &self.env,
            schema: &self.schema,
        };
        let request = Request {
            method,
            path,
            credentials: Credentials {
                cookie: caller.cookie,
                x_api_key: caller.key,
                authorization: caller.authorization,
                correlation_id: None,
            },
        };
        block_on(app.handle(&request, &mut TextBody(body.to_owned())))
    }

    fn call(&self, caller: Caller<'_>, method: &str, path: &str, body: &str) -> Reply {
        self.try_call(caller, method, path, body).expect("no fault")
    }

    fn create(&self, body: Value) -> Value {
        let reply = self.call(CUSTOMER, "POST", "/automations", &body.to_string());
        assert_eq!(reply.status, 200, "{}", reply.body);
        parsed(&reply)
    }
}

fn parsed(reply: &Reply) -> Value {
    serde_json::from_str(&reply.body).expect("JSON body")
}

fn id(saved: &Value) -> &str {
    saved["id"].as_str().expect("id")
}

// ---------------------------------------------------------------- GET /health

#[test]
fn health_reports_ok() {
    let h = Harness::new();
    let reply = h.call(CUSTOMER, "GET", "/health", "");
    assert_eq!(reply.status, 200);
    assert_eq!(parsed(&reply)["service"], "automations-api");
}

// ---------------------------------------------------------------- POST /automations

#[test]
fn saves_a_workflow_and_returns_it() {
    let h = Harness::new();
    let reply = h.call(CUSTOMER, "POST", "/automations", &json!({ "name": "SOC Alert Triage", "workflow": { "steps": [] } }).to_string());
    assert_eq!(reply.status, 200);
    let body = parsed(&reply);
    assert!(body["id"].is_string());
    assert_eq!(body["name"], "SOC Alert Triage");
}

#[test]
fn rejects_a_request_missing_a_name() {
    let h = Harness::new();
    let reply = h.call(CUSTOMER, "POST", "/automations", &json!({ "workflow": {} }).to_string());
    assert_eq!((reply.status, reply.body.as_str()), (400, r#"{"detail":"name is required"}"#));
}

#[test]
fn rejects_a_request_missing_a_workflow() {
    let h = Harness::new();
    let reply = h.call(CUSTOMER, "POST", "/automations", &json!({ "name": "x" }).to_string());
    assert_eq!((reply.status, reply.body.as_str()), (400, r#"{"detail":"workflow is required"}"#));
}

// ---------------------------------------------------------------- GET /automations

#[test]
fn lists_saved_workflows() {
    let h = Harness::new();
    h.create(json!({ "name": "A", "workflow": {} }));
    let reply = h.call(CUSTOMER, "GET", "/automations", "");
    assert_eq!(reply.status, 200);
    let body = parsed(&reply);
    assert_eq!(body.as_array().unwrap().len(), 1);
    assert_eq!(body[0]["name"], "A");
}

// ---------------------------------------------------------------- GET/PUT/DELETE /automations/:id

#[test]
fn retrieves_updates_then_deletes_a_saved_workflow() {
    let h = Harness::new();
    let saved = h.create(json!({ "name": "A", "workflow": { "steps": [] } }));
    let path = format!("/automations/{}", id(&saved));

    assert_eq!(h.call(CUSTOMER, "GET", &path, "").status, 200);

    let put = h.call(CUSTOMER, "PUT", &path, &json!({ "name": "B" }).to_string());
    assert_eq!(put.status, 200);
    assert_eq!(parsed(&put)["name"], "B");

    let deleted = h.call(CUSTOMER, "DELETE", &path, "");
    assert_eq!((deleted.status, deleted.body.as_str()), (200, r#"{"deleted":true}"#));

    assert_eq!(h.call(CUSTOMER, "GET", &path, "").status, 404);
}

#[test]
fn unknown_id_is_404_on_get_put_and_delete() {
    let h = Harness::new();
    let missing = (404, r#"{"detail":"no saved workflow 'nope'"}"#);
    for (method, body) in [("GET", ""), ("PUT", "{}"), ("DELETE", "")] {
        let reply = h.call(CUSTOMER, method, "/automations/nope", body);
        assert_eq!((reply.status, reply.body.as_str()), missing, "{method}");
    }
}

// ---------------------------------------------------------------- run history

#[test]
fn logs_a_run_and_lists_it_back() {
    let h = Harness::new();
    let saved = h.create(json!({ "name": "A", "workflow": {} }));
    let path = format!("/automations/{}/runs", id(&saved));
    assert_eq!(h.call(CUSTOMER, "POST", &path, &json!({ "halted": false, "summary": "3/3 steps ok" }).to_string()).status, 200);
    let list = h.call(CUSTOMER, "GET", &path, "");
    assert_eq!(list.status, 200);
    let runs = parsed(&list);
    assert_eq!(runs.as_array().unwrap().len(), 1);
    assert_eq!(runs[0]["summary"], "3/3 steps ok");
}

#[test]
fn rejects_a_run_missing_a_summary() {
    let h = Harness::new();
    let saved = h.create(json!({ "name": "A", "workflow": {} }));
    let reply = h.call(CUSTOMER, "POST", &format!("/automations/{}/runs", id(&saved)), &json!({ "halted": false }).to_string());
    assert_eq!((reply.status, reply.body.as_str()), (400, r#"{"detail":"summary is required"}"#));
}

#[test]
fn logging_a_run_against_an_unknown_workflow_is_404() {
    let h = Harness::new();
    let reply = h.call(CUSTOMER, "POST", "/automations/nope/runs", &json!({ "halted": false, "summary": "x" }).to_string());
    assert_eq!(reply.status, 404);
}

#[test]
fn listing_runs_for_an_unknown_workflow_is_404() {
    let h = Harness::new();
    assert_eq!(h.call(CUSTOMER, "GET", "/automations/nope/runs", "").status, 404);
}

// ---------------------------------------------------------------- beyond the TypeScript suite

const SIGN_IN_READ: &str = r#"{"detail":"sign in to access this","surface":"automation","required":"read"}"#;

#[test]
fn a_guest_is_told_to_sign_in_with_the_action_the_route_needs() {
    let h = Harness::new();
    let required = |method: &str, path: &str| {
        let reply = h.call(GUEST, method, path, "{}");
        assert_eq!(reply.status, 401, "{method} {path}");
        parsed(&reply)["required"].as_str().unwrap().to_owned()
    };
    assert_eq!(h.call(GUEST, "GET", "/automations", "").body, SIGN_IN_READ);
    assert_eq!(required("GET", "/automations/x/runs"), "read");
    assert_eq!(required("POST", "/automations"), "write");
    assert_eq!(required("PUT", "/automations/x"), "write");
    assert_eq!(required("DELETE", "/automations/x"), "write");
    assert_eq!(required("POST", "/automations/x/runs"), "execute");
    // Only an exact run path is an execute; look-alikes are writes.
    assert_eq!(required("POST", "/automations//runs"), "write");
    assert_eq!(required("POST", "/automations/x/runs/"), "write");
    // An unknown path is still a 401 for a guest: auth comes before routing.
    assert_eq!(required("GET", "/nope"), "read");
    // HEAD is routed as GET, but the access check sees the real method.
    assert_eq!(required("HEAD", "/automations"), "write");
    // Health is public for GET and HEAD only.
    assert_eq!(h.call(GUEST, "HEAD", "/health", "").status, 200);
    assert_eq!(required("POST", "/health"), "write");
    assert_eq!(required("GET", "/health/"), "read");
}

#[test]
fn options_skips_auth_and_matches_no_route() {
    let h = Harness::new();
    for path in ["/automations", "/health", "/automations/x/runs", "/nope"] {
        assert_eq!(h.call(GUEST, "OPTIONS", path, ""), Reply::not_found(), "{path}");
    }
    let bad_cookie = Caller { cookie: Some("session=garbage"), ..Default::default() };
    assert_eq!(h.call(bad_cookie, "OPTIONS", "/automations", ""), Reply::not_found());
}

#[test]
fn unknown_routes_are_404_once_authenticated() {
    let h = Harness::new();
    for (method, path) in [
        ("GET", "/nope"),
        ("GET", "/automations/"),
        ("POST", "/automations/x"),
        ("PUT", "/automations"),
        ("PATCH", "/automations/x"),
        ("DELETE", "/automations/x/runs"),
    ] {
        assert_eq!(h.call(CUSTOMER, method, path, "{}"), Reply::not_found(), "{method} {path}");
    }
}

#[test]
fn bodies_that_make_the_typescript_handler_throw_are_faults() {
    let h = Harness::new();
    let saved = h.create(json!({ "name": "A", "workflow": {} }));
    let item = format!("/automations/{}", id(&saved));
    for body in ["", "{", "null", "{'name':'x'}"] {
        assert!(h.try_call(CUSTOMER, "POST", "/automations", body).is_err(), "POST {body:?}");
        assert!(h.try_call(CUSTOMER, "PUT", &item, body).is_err(), "PUT {body:?}");
        assert!(h.try_call(CUSTOMER, "POST", &format!("{item}/runs"), body).is_err(), "run {body:?}");
        // The body is parsed before the workflow is looked up.
        assert!(h.try_call(CUSTOMER, "PUT", "/automations/nope", body).is_err(), "PUT unknown {body:?}");
    }
    // A body that parses but is not an object reads every field as undefined.
    for body in ["[]", "5", "\"name\"", "true"] {
        assert_eq!(h.call(CUSTOMER, "POST", "/automations", body).body, r#"{"detail":"name is required"}"#, "{body}");
        assert_eq!(h.call(CUSTOMER, "PUT", &item, body).status, 200, "{body}");
    }
}

#[test]
fn create_validation_and_defaults() {
    let h = Harness::new();
    for name in [json!(""), json!("  \t\n"), json!(7), json!(null), json!(["x"]), json!({})] {
        let reply = h.call(CUSTOMER, "POST", "/automations", &json!({ "name": name, "workflow": {} }).to_string());
        assert_eq!((reply.status, reply.body.as_str()), (400, r#"{"detail":"name is required"}"#), "{name}");
    }
    // null is a workflow; only an absent key is "required".
    let saved = h.create(
        json!({ "name": "  padded  ", "workflow": null, "trigger_event": { "not": "a string" }, "tenant_id": "tenant-b", "id": "chosen" }),
    );
    assert_eq!(saved["workflow"], Value::Null);
    assert_eq!(saved["name"], "  padded  ");
    assert_eq!(saved["trigger_event"], "{}");
    assert_eq!(saved["tenant_id"], "tenant-a");
    assert_ne!(saved["id"], "chosen");
    assert_eq!(h.create(json!({ "name": "x", "workflow": 0, "trigger_event": "" }))["trigger_event"], "");
}

#[test]
fn run_validation_comes_before_the_lookup_and_halted_is_truthiness() {
    let h = Harness::new();
    let reply = h.call(CUSTOMER, "POST", "/automations/nope/runs", "{}");
    assert_eq!((reply.status, reply.body.as_str()), (400, r#"{"detail":"summary is required"}"#));

    let saved = h.create(json!({ "name": "A", "workflow": {} }));
    let path = format!("/automations/{}/runs", id(&saved));
    for (halted, expected) in [
        (json!(true), true),
        (json!(false), false),
        (json!(null), false),
        (json!(0), false),
        (json!(1), true),
        (json!(""), false),
        (json!("false"), true),
        (json!("0"), true),
        (json!([]), true),
        (json!({}), true),
    ] {
        let reply = h.call(CUSTOMER, "POST", &path, &json!({ "summary": "s", "halted": halted }).to_string());
        assert_eq!(parsed(&reply)["halted"], expected, "{halted}");
    }
    assert_eq!(parsed(&h.call(CUSTOMER, "POST", &path, r#"{"summary":"s"}"#))["halted"], false);
}

#[test]
fn the_id_in_a_404_is_the_decoded_path_parameter() {
    let h = Harness::new();
    let detail = |path: &str| parsed(&h.call(CUSTOMER, "GET", path, ""))["detail"].as_str().unwrap().to_owned();
    assert_eq!(detail("/automations/a%2Fb"), "no saved workflow 'a/b'");
    assert_eq!(detail("/automations/a%2Fb/runs"), "no saved workflow 'a/b'");
    assert_eq!(detail("/automations/100%25"), "no saved workflow '100%'");
    assert_eq!(detail("/automations/%E0%A4%A"), "no saved workflow '%E0%A4%A'");
}

#[test]
fn tenants_are_isolated_and_an_admin_sees_across_them() {
    let mut h = Harness::new();
    h.auth.user("owner-b", "tenant-b", &["customer"], "active").user("ops", "ops", &["admin"], "active");
    h.auth.api_key("tenant-b-key", "b", "tenant-b", &["customer"], Some("owner-b"), None);
    h.auth.api_key("ops-key", "ops", "ops", &["admin"], Some("ops"), None);
    let b = Caller { key: Some("tenant-b-key"), ..Default::default() };
    let ops = Caller { key: Some("ops-key"), ..Default::default() };

    let saved = h.create(json!({ "name": "A's", "workflow": {} }));
    let path = format!("/automations/{}", id(&saved));
    assert_eq!(h.call(b, "GET", "/automations", "").body, "[]");
    for (method, target, body) in [
        ("GET", path.clone(), ""),
        ("PUT", path.clone(), "{}"),
        ("DELETE", path.clone(), ""),
        ("GET", format!("{path}/runs"), ""),
        ("POST", format!("{path}/runs"), r#"{"summary":"x"}"#),
    ] {
        assert_eq!(h.call(b, method, &target, body).status, 404, "{method} {target}");
    }
    assert_eq!(h.call(CUSTOMER, "GET", &path, "").status, 200);

    assert_eq!(parsed(&h.call(ops, "GET", "/automations", "")).as_array().unwrap().len(), 1);
    assert_eq!(parsed(&h.call(ops, "GET", &path, ""))["tenant_id"], "tenant-a");
    let run = parsed(&h.call(ops, "POST", &format!("{path}/runs"), r#"{"summary":"ops run"}"#));
    assert_eq!(run["tenant_id"], "tenant-a");
    assert_eq!(parsed(&h.call(ops, "POST", "/automations", r#"{"name":"own","workflow":{}}"#))["tenant_id"], "ops");
    assert_eq!(h.call(ops, "DELETE", &path, "").status, 200);
    assert_eq!(h.call(CUSTOMER, "GET", &path, "").status, 404);
}

#[test]
fn a_run_only_key_can_run_and_read_but_not_edit() {
    let mut h = Harness::new();
    h.auth.user("owner", "tenant-a", &["customer"], "active").user("demoted", "tenant-a", &["demo"], "active");
    h.auth.api_key("run-only", "ci", "tenant-a", &["customer"], Some("owner"), Some(&["automation:execute"]));
    h.auth.api_key("clamped", "old", "tenant-a", &["customer"], Some("demoted"), Some(&["automation:execute", "automation:read"]));
    let run_only = Caller { key: Some("run-only"), ..Default::default() };
    let saved = h.create(json!({ "name": "A", "workflow": {} }));
    let path = format!("/automations/{}", id(&saved));

    assert_eq!(h.call(run_only, "POST", &format!("{path}/runs"), r#"{"summary":"ci"}"#).status, 200);
    assert_eq!(h.call(run_only, "GET", &path, "").status, 200);
    let scope = r#"{"detail":"this API key's scope does not cover this","surface":"automation","required":"write"}"#;
    for (method, target, body) in [
        ("PUT", path.as_str(), "{}"),
        ("DELETE", path.as_str(), ""),
        ("POST", "/automations", r#"{"name":"x","workflow":{}}"#),
        ("HEAD", "/automations", ""),
    ] {
        let reply = h.call(run_only, method, target, body);
        assert_eq!((reply.status, reply.body.as_str()), (403, scope), "{method} {target}");
    }
    // The owner was demoted to demo: the key is clamped to read, and the role gate answers.
    let clamped = Caller { key: Some("clamped"), ..Default::default() };
    assert_eq!(h.call(clamped, "GET", &path, "").status, 200);
    let reply = h.call(clamped, "POST", &format!("{path}/runs"), r#"{"summary":"s"}"#);
    assert_eq!(
        (reply.status, reply.body.as_str()),
        (403, r#"{"detail":"your account does not have access to this","surface":"automation","required":"execute"}"#)
    );
}

#[test]
fn api_key_rejections() {
    let mut h = Harness::new();
    h.auth.user("gone-quiet", "tenant-a", &["customer"], "disabled").user("elsewhere", "tenant-b", &["customer"], "active").user(
        "shield",
        "tenant-a",
        &["shield_atlas"],
        "active",
    );
    h.auth.api_key("revoked", "revoked", "tenant-a", &["customer"], None, None);
    h.auth.api_key("expired", "expired", "tenant-a", &["customer"], None, None);
    h.auth.api_key("bad-expiry", "bad-expiry", "tenant-a", &["customer"], None, None);
    h.auth.api_key("future", "future", "tenant-a", &["customer"], None, None);
    h.auth.api_key("owner-disabled", "owner-disabled", "tenant-a", &["customer"], Some("gone-quiet"), None);
    h.auth.api_key("owner-missing", "owner-missing", "tenant-a", &["customer"], Some("nobody"), None);
    h.auth.api_key("owner-elsewhere", "owner-elsewhere", "tenant-a", &["customer"], Some("elsewhere"), None);
    h.auth.api_key("nothing-left", "nothing-left", "tenant-a", &["customer"], Some("shield"), Some(&["automation:write"]));
    h.auth.set_api_key_column("revoked", "revoked_at", json!("2026-01-01T00:00:00.000Z"));
    h.auth.set_api_key_column("expired", "expires_at", json!("2025-12-31T23:59:59.999Z"));
    h.auth.set_api_key_column("bad-expiry", "expires_at", json!("soon"));
    h.auth.set_api_key_column("future", "expires_at", json!("2026-01-02T00:00:00.000Z"));

    let outcome = |key: &str| {
        let reply = h.call(Caller { key: Some(key), ..Default::default() }, "GET", "/automations/none", "");
        (reply.status, parsed(&reply)["detail"].as_str().unwrap().to_owned())
    };
    let unauthorized = (401, "unauthorized".to_owned());
    for key in ["unknown", "", "revoked", "owner-disabled", "owner-missing", "owner-elsewhere", "nothing-left"] {
        assert_eq!(outcome(key), unauthorized, "{key:?}");
    }
    assert_eq!(outcome("expired"), (401, "api key expired".to_owned()));
    assert_eq!(outcome("bad-expiry"), (401, "api key expired".to_owned()));
    assert_eq!(outcome("future").0, 404);

    // Authorization: Bearer carries a key too; a header without a usable key is a rejection.
    let bearer = |value| h.call(Caller { authorization: Some(value), ..Default::default() }, "GET", "/automations/none", "").status;
    assert_eq!(bearer("Bearer tenant-a-key"), 404);
    assert_eq!(bearer("bearer   tenant-a-key  "), 404);
    assert_eq!(bearer("Basic dXNlcjpwYXNz"), 401);
    assert_eq!(bearer("Bearer"), 401);
}

#[test]
fn an_accepted_key_is_stamped_and_a_failed_stamp_does_not_reject_it() {
    let h = Harness::new();
    assert_eq!(h.auth.api_key_column("customer", "last_used_at").as_deref(), Some("null"));
    assert_eq!(h.call(CUSTOMER, "GET", "/automations", "").status, 200);
    let stamped = h.auth.api_key_column("customer", "last_used_at").unwrap();
    assert!(stamped.starts_with("\"2026-01-01T00:00:00."), "{stamped}");

    let mut read_only = Harness::new();
    read_only.auth.fail_writes = true;
    assert_eq!(read_only.call(CUSTOMER, "GET", "/automations", "").status, 200);
}

#[test]
fn a_cookie_without_a_verification_key_is_a_server_error_not_a_guest() {
    let mut h = Harness::new();
    let cookie = Caller { cookie: Some("session=anything"), key: Some(CUSTOMER_KEY), ..Default::default() };
    let not_configured = r#"{"detail":"server is not configured for auth (missing JWT_SIGNING_SECRET or ML-DSA keys)"}"#;
    for env in [
        TokenEnv::default(),
        TokenEnv { jwt_signing_secret: Some("x".repeat(31)), ..Default::default() },
        TokenEnv { auth_token_profile: Some("ML-DSA-87".into()), ..Default::default() },
        TokenEnv { auth_token_profile: Some("HS512".into()), jwt_signing_secret: Some("x".repeat(64)), ..Default::default() },
    ] {
        h.env = env;
        let reply = h.call(cookie, "GET", "/automations", "");
        assert_eq!((reply.status, reply.body.as_str()), (500, not_configured));
        // Without a cookie the same Worker still serves guests and API keys.
        assert_eq!(h.call(GUEST, "GET", "/automations", "").status, 401);
        assert_eq!(h.call(CUSTOMER, "GET", "/automations", "").status, 200);
    }
    // Configured: a bad cookie is rejected outright and a good key does not rescue it.
    h.env = TokenEnv { jwt_signing_secret: Some("x".repeat(32)), ..Default::default() };
    let reply = h.call(cookie, "GET", "/automations", "");
    assert_eq!((reply.status, reply.body.as_str()), (401, r#"{"detail":"session expired or invalid"}"#));
}
