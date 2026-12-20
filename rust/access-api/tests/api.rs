mod common;
use access_api::{App, Request};
use basyrix_auth::testing::{FakeAuthDb, HostCrypto};
use basyrix_auth::{Credentials, TokenEnv};
use basyrix_http::testing::{TestRuntime, EPOCH_MS};
use basyrix_http::Db;
use common::{FakeNet, FakeSecrets};
use pollster::block_on;
use serde_json::{json, Value};
use spyshield_api::testing::SqliteDb;

struct H {
    net: FakeNet,
    secrets: FakeSecrets,
    db: SqliteDb,
    auth: FakeAuthDb,
    rt: TestRuntime,
}
impl H {
    fn new() -> Self {
        let mut auth = FakeAuthDb::default();
        for (k, roles) in [
            ("alice", "operate"),
            ("bob", "operate"),
            ("carol", "operate_approver"),
            ("dave", "operate_approver"),
            ("cust", "enterprise_customer"),
        ] {
            auth.api_key(k, k, "t1", &[roles], None, None);
        }
        auth.api_key("other", "other", "t2", &["operate"], None, None);
        H { net: FakeNet::default(), secrets: FakeSecrets::default(), db: SqliteDb::default(), auth, rt: TestRuntime::at(EPOCH_MS) }
    }
    fn call(&self, key: Option<&str>, method: &str, path: &str, query: &str, body: Value) -> (u16, Value) {
        let env = TokenEnv::default();
        let app = App {
            db: &self.db,
            auth_db: &self.auth,
            crypto: &HostCrypto::default(),
            rt: &self.rt,
            token_env: &env,
            net: &self.net,
            secrets: &self.secrets,
        };
        let raw = if body.is_null() { String::new() } else { body.to_string() };
        let r = block_on(app.handle(
            &Request {
                method,
                path: &format!("/access/v1{path}"),
                query,
                credentials: Credentials { x_api_key: key, ..Default::default() },
                cross_origin: false,
            },
            &raw,
        ))
        .unwrap();
        (r.status, serde_json::from_str(&r.body).unwrap_or(json!(r.body)))
    }
    fn run_scheduled(&self) -> Vec<Value> {
        let env = TokenEnv::default();
        let app = App {
            db: &self.db,
            auth_db: &self.auth,
            crypto: &HostCrypto::default(),
            rt: &self.rt,
            token_env: &env,
            net: &self.net,
            secrets: &self.secrets,
        };
        block_on(app.run_scheduled()).unwrap()
    }
    fn sql(&self, q: &str) {
        block_on(self.db.run(q, &[])).unwrap();
    }
    fn starter(&self) -> Value {
        serde_json::from_str(include_str!("../data/starter.json")).unwrap()
    }
    /// alice drafts and submits, carol approves. Returns the blueprint id.
    fn published(&self) -> String {
        let (s, b) = self.call(Some("alice"), "POST", "/blueprints", "", json!({"name":"Example","blueprint":self.starter()}));
        assert_eq!(s, 201, "{b}");
        let id = b["id"].as_str().unwrap().to_owned();
        assert_eq!(self.call(Some("alice"), "POST", &format!("/blueprints/{id}/submit"), "", Value::Null).0, 200);
        assert_eq!(self.call(Some("carol"), "POST", &format!("/blueprints/{id}/approve"), "", json!({"note":"ok"})).0, 200);
        id
    }
}

#[test]
fn access_is_authenticated_and_scoped_to_operate() {
    let h = H::new();
    assert_eq!(h.call(None, "GET", "/blueprints", "", Value::Null).0, 401);
    assert_eq!(h.call(Some("cust"), "GET", "/blueprints", "", Value::Null).0, 403);
}
#[test]
fn approver_role_is_read_and_approve_only() {
    let h = H::new();
    // operate_approver holds read + approve, not write: creation is refused.
    let (s, _) = h.call(Some("dave"), "POST", "/blueprints", "", json!({"name":"x","blueprint":h.starter()}));
    assert_eq!(s, 403);
}
#[test]
fn four_eyes_publication() {
    let h = H::new();
    let (_, b) = h.call(Some("alice"), "POST", "/blueprints", "", json!({"name":"Example","blueprint":h.starter()}));
    let id = b["id"].as_str().unwrap();
    assert_eq!(h.call(Some("alice"), "POST", &format!("/blueprints/{id}/submit"), "", Value::Null).0, 200);
    // The author cannot approve (and alice holds `operate`, so she does hold the approve action).
    let (s, d) = h.call(Some("alice"), "POST", &format!("/blueprints/{id}/approve"), "", json!({}));
    assert_eq!(s, 403, "{d}");
    // Editing while submitted is refused.
    assert_eq!(h.call(Some("alice"), "PUT", &format!("/blueprints/{id}/draft"), "", json!({"blueprint":h.starter()})).0, 409);
    assert_eq!(h.call(Some("carol"), "POST", &format!("/blueprints/{id}/reject"), "", json!({})).0, 400);
    assert_eq!(h.call(Some("carol"), "POST", &format!("/blueprints/{id}/approve"), "", json!({"note":"reviewed"})).0, 200);
    let (_, list) = h.call(Some("alice"), "GET", "/blueprints", "", Value::Null);
    assert_eq!(list["blueprints"][0]["published_n"], 1);
    // A later edit becomes v2 and cannot be approved by bob if bob edited it.
    let (s, v) = h.call(Some("bob"), "PUT", &format!("/blueprints/{id}/draft"), "", json!({"blueprint":h.starter()}));
    assert_eq!((s, v["version"].as_i64()), (201, Some(2)));
    h.call(Some("alice"), "POST", &format!("/blueprints/{id}/submit"), "", Value::Null);
    assert_eq!(h.call(Some("alice"), "POST", &format!("/blueprints/{id}/approve"), "", json!({})).0, 403);
    assert_eq!(h.call(Some("bob"), "POST", &format!("/blueprints/{id}/approve"), "", json!({})).0, 403);
}
#[test]
fn submit_refuses_blueprints_with_errors_and_tenants_are_isolated() {
    let h = H::new();
    let mut bad = h.starter();
    bad["groups"][0]["nestedGroupIds"] = json!(["g-desk"]);
    let (_, b) = h.call(Some("alice"), "POST", "/blueprints", "", json!({"name":"Bad","blueprint":bad}));
    let id = b["id"].as_str().unwrap();
    let (s, d) = h.call(Some("alice"), "POST", &format!("/blueprints/{id}/submit"), "", Value::Null);
    assert_eq!(s, 422);
    assert!(!d["errors"].as_array().unwrap().is_empty());
    assert_eq!(h.call(Some("other"), "GET", &format!("/blueprints/{id}"), "", Value::Null).0, 404);
    assert_eq!(h.call(Some("other"), "GET", "/blueprints", "", Value::Null).1["blueprints"].as_array().unwrap().len(), 0);
}
#[test]
fn review_export_diff() {
    let h = H::new();
    let id = h.published();
    let (s, r) = h.call(Some("alice"), "GET", &format!("/blueprints/{id}/review"), "customer=c-contoso", Value::Null);
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["counts"]["error"], 0);
    let (s, x) = h.call(Some("alice"), "GET", &format!("/blueprints/{id}/export/lighthouse"), "customer=c-contoso", Value::Null);
    assert_eq!((s, x["included"].as_i64()), (200, Some(2)), "{x}");
    let (s, m) = h.call(Some("alice"), "GET", &format!("/blueprints/{id}/export/report"), "", Value::Null);
    assert!(s == 200 && m["markdown"].as_str().unwrap().contains("SOC Analyst"));
    let mut v2 = h.starter();
    v2["groups"][0]["pim"]["activationHours"] = json!(4);
    h.call(Some("bob"), "PUT", &format!("/blueprints/{id}/draft"), "", json!({"blueprint":v2}));
    let (_, d) = h.call(Some("alice"), "GET", &format!("/blueprints/{id}/diff"), "from=1&to=2", Value::Null);
    assert_eq!(d["changes"][0]["fields"][0]["name"], "pim.activationHours");
}
#[test]
fn access_review_requires_independent_reviewer_and_full_decisions() {
    let h = H::new();
    let id = h.published();
    // alice edited the blueprint, so she cannot be its reviewer.
    assert_eq!(h.call(Some("alice"), "POST", "/reviews", "", json!({"reviewer":"api-key:alice","blueprintId":id})).0, 422);
    let (s, r) = h.call(Some("alice"), "POST", "/reviews", "", json!({"reviewer":"api-key:carol","customerId":"c-contoso"}));
    assert_eq!(s, 201, "{r}");
    let rid = r["id"].as_str().unwrap();
    let (_, detail) = h.call(Some("carol"), "GET", &format!("/reviews/{rid}"), "", Value::Null);
    let items = detail["items"].as_array().unwrap();
    assert!(items.len() >= 6);
    // dave is an approver but not the named reviewer.
    assert_eq!(
        h.call(Some("dave"), "POST", &format!("/reviews/{rid}/decide"), "", json!({"itemId":items[0]["id"],"decision":"keep"})).0,
        403
    );
    // closing with undecided items is refused
    assert_eq!(h.call(Some("carol"), "POST", &format!("/reviews/{rid}/close"), "", Value::Null).0, 409);
    assert_eq!(
        h.call(Some("carol"), "POST", &format!("/reviews/{rid}/decide"), "", json!({"itemId":items[0]["id"],"decision":"revoke"})).0,
        400,
        "revoke needs a note"
    );
    for (n, it) in items.iter().enumerate() {
        let body = if n == 0 {
            json!({"itemId":it["id"],"decision":"revoke","note":"no longer needed"})
        } else {
            json!({"itemId":it["id"],"decision":"keep"})
        };
        assert_eq!(h.call(Some("carol"), "POST", &format!("/reviews/{rid}/decide"), "", body).0, 200);
    }
    let (s, c) = h.call(Some("carol"), "POST", &format!("/reviews/{rid}/close"), "", Value::Null);
    assert_eq!(s, 200);
    assert_eq!(c["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(h.call(Some("carol"), "POST", &format!("/reviews/{rid}/close"), "", Value::Null).0, 409);
}
#[test]
fn staff_access_requests_enforce_policy_four_eyes_and_expiry() {
    let h = H::new();
    let id = h.published();
    let req = |country: &str| json!({"blueprintId":id,"personaId":"p-soc","customerId":"c-contoso","staffRef":"jo@msp","country":country,"justification":"incident 4412","hours":4});
    assert_eq!(h.call(Some("alice"), "POST", "/requests", "", req("US")).0, 422, "UK-only policy");
    let (s, r) = h.call(Some("alice"), "POST", "/requests", "", req("GB"));
    assert_eq!(s, 201, "{r}");
    let rid = r["id"].as_str().unwrap();
    assert_eq!(h.call(Some("alice"), "POST", &format!("/requests/{rid}/decide"), "", json!({"decision":"approve"})).0, 403, "own request");
    let (s, d) = h.call(Some("carol"), "POST", &format!("/requests/{rid}/decide"), "", json!({"decision":"approve"}));
    assert_eq!(s, 200, "{d}");
    h.rt.advance(5.0 * 3_600_000.0);
    let (_, list) = h.call(Some("alice"), "GET", "/requests", "", Value::Null);
    assert_eq!(list["requests"][0]["status"], "expired");
    let (_, bad) = h.call(
        Some("alice"),
        "POST",
        "/requests",
        "",
        json!({"blueprintId":id,"personaId":"nope","customerId":"c-contoso","staffRef":"x","country":"GB","justification":"j"}),
    );
    assert_eq!(bad["detail"], "no such persona");
}
#[test]
fn joiner_mover_leaver_proposals_apply_nothing() {
    let h = H::new();
    let id = h.published();
    let (s, j) = h.call(
        Some("alice"),
        "POST",
        "/iam/jml",
        "",
        json!({"kind":"joiner","staffRef":"jo@msp","jobFunction":"SOC Analyst","country":"GB","caseRef":"CASE-9"}),
    );
    assert_eq!(s, 200, "{j}");
    assert_eq!(j["applied"], false);
    assert_eq!(j["proposed"][0]["add"][0]["persona"], "SOC Analyst");
    let (_, blocked) =
        h.call(Some("alice"), "POST", "/iam/jml", "", json!({"kind":"joiner","staffRef":"x","jobFunction":"SOC Analyst","country":"US"}));
    assert_eq!(blocked["proposed"][0]["blocked_by_policy"], true);
    assert_eq!(blocked["proposed"][0]["add"].as_array().unwrap().len(), 0);
    let (_, m) = h.call(
        Some("alice"),
        "POST",
        "/iam/jml",
        "",
        json!({"kind":"mover","staffRef":"jo@msp","from":"Service Desk Analyst","to":"SOC Analyst","country":"GB"}),
    );
    assert_eq!(m["proposed"][0]["remove"][0], "Service Desk Analyst");
    // an approved grant shows up on the leaver's revoke list
    let (_, r) = h.call(
        Some("alice"),
        "POST",
        "/requests",
        "",
        json!({"blueprintId":id,"personaId":"p-soc","customerId":"c-contoso","staffRef":"jo@msp","country":"GB","justification":"j"}),
    );
    h.call(Some("carol"), "POST", &format!("/requests/{}/decide", r["id"].as_str().unwrap()), "", json!({"decision":"approve"}));
    let (_, l) = h.call(Some("alice"), "POST", "/iam/jml", "", json!({"kind":"leaver","staffRef":"jo@msp"}));
    assert_eq!(l["revoke"].as_array().unwrap().len(), 1);
}
#[test]
fn audit_chain_detects_tampering() {
    let h = H::new();
    h.published();
    let (_, v) = h.call(Some("alice"), "GET", "/audit/verify", "", Value::Null);
    assert_eq!(v["valid"], true);
    assert!(v["events"].as_i64().unwrap() >= 3);
    block_on(h.db.run("UPDATE acc_audit SET actor='mallory' WHERE seq=2", &[])).unwrap();
    let (_, v) = h.call(Some("alice"), "GET", "/audit/verify", "", Value::Null);
    assert_eq!((v["valid"].clone(), v["first_break_seq"].clone()), (json!(false), json!(2)));
    // Another tenant's chain is unaffected.
    h.call(Some("other"), "POST", "/blueprints", "", json!({"name":"o","blueprint":h.starter()}));
    assert_eq!(h.call(Some("other"), "GET", "/audit/verify", "", Value::Null).1["valid"], true);
}
#[test]
fn posture_snapshot_uses_published_blueprint_and_feeds_secops() {
    let h = H::new();
    h.published();
    let snap = json!({"tenant":"t1","users":[],"gdap":[{"id":"r1","customer":"Contoso Ltd (fictional)","status":"active","roles":["Helpdesk Administrator","Exchange Administrator"]}]});
    let (s, p) = h.call(Some("alice"), "POST", "/posture/snapshots", "", json!({"snapshot":snap}));
    assert_eq!(s, 201, "{p}");
    assert!(p["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "IAM-024"), "drift against the approved roles");
    let (_, e) = h.call(Some("alice"), "GET", "/posture/events", "", Value::Null);
    assert!(e["events"].as_array().unwrap().iter().any(|x| x["alert"] == true && x["Source"] == "basyrix-access"));
}
#[test]
fn catalog_connectors_and_platform_roles() {
    let h = H::new();
    let (_, r) = h.call(Some("alice"), "GET", "/catalog/roles", "q=helpdesk", Value::Null);
    assert!(r["roles"].as_array().unwrap().iter().any(|x| x["name"] == "Helpdesk Administrator"));
    let (_, a) = h.call(Some("alice"), "GET", "/catalog/roles", "kind=azure&q=Reader", Value::Null);
    assert!(a["roles"].as_array().unwrap().len() > 3);
    assert!(h
        .call(Some("alice"), "GET", "/connectors", "", Value::Null)
        .1
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == "cipp" && c["mode"] == "live read"));
    let (_, p) = h.call(Some("alice"), "GET", "/iam/platform-roles", "", Value::Null);
    assert!(p["your_grants"].as_array().unwrap().iter().any(|g| g == "operate:approve"));
    assert_eq!(h.call(Some("alice"), "GET", "/nothing", "", Value::Null).0, 404);
}

const TENANT: &str = "11111111-1111-1111-1111-111111111111";
const CLIENT: &str = "22222222-2222-2222-2222-222222222222";
const GA: &str = "62e90394-69f5-4237-9190-012177145e10";

impl H {
    fn graph(&self) {
        let n = &self.net;
        n.on(&format!("https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"), 200, r#"{"access_token":"tok-123"}"#);
        n.on("https://graph.microsoft.com/v1.0/users", 200, &json!({"value":[
            {"id":"u1","userPrincipalName":"root@contoso.test","userType":"Member","accountEnabled":true,"signInActivity":{"lastSuccessfulSignInDateTime":"2025-06-01T00:00:00.000Z"}},
            {"id":"u2","userPrincipalName":"ext@partner.test","userType":"Guest","accountEnabled":true}]}).to_string());
        n.on(
            "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions",
            200,
            &json!({"value":[{"id":"rd1","displayName":"Global Administrator"},{"id":"rd2","displayName":"User Administrator"}]})
                .to_string(),
        );
        n.on(
            "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments",
            200,
            &json!({"value":[{"principalId":"u1","roleDefinitionId":"rd1"}]}).to_string(),
        );
        n.on(
            "https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilitySchedules",
            200,
            &json!({"value":[{"principalId":"u2","roleDefinitionId":"rd2"}]}).to_string(),
        );
        n.on(
            "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails",
            200,
            &json!({"value":[{"id":"u1","isMfaRegistered":false},{"id":"u2","isMfaRegistered":true}]}).to_string(),
        );
        n.on("https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies", 200, &json!({"value":[
            {"id":"p1","displayName":"Require MFA","state":"enabledForReportingButNotEnforced","conditions":{"users":{"includeUsers":["All"],"excludeUsers":[]},"clientAppTypes":["all"]},"grantControls":{"builtInControls":["mfa"]}}]}).to_string());
        n.on("https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships", 200, &json!({"value":[
            {"id":"r1","status":"active","customer":{"displayName":"Contoso Ltd (fictional)"},"endDateTime":"2026-01-11T00:00:00.000Z","autoExtendDuration":"P180D",
             "accessDetails":{"unifiedRoles":[{"roleDefinitionId":"729827e3-9c14-49f7-bb1b-9608f156bbb8"},{"roleDefinitionId":GA}]}}],
            "@odata.nextLink":"https://evil.example.com/steal"}).to_string());
        n.on("https://graph.microsoft.com/v1.0/applications", 200, &json!({"value":[
            {"id":"a1","displayName":"Legacy sync","passwordCredentials":[{"endDateTime":"2025-12-01T00:00:00.000Z"}],
             "requiredResourceAccess":[{"resourceAppId":"00000003-0000-0000-c000-000000000000","resourceAccess":[{"id":"19dbc75e-c2e2-444c-a770-ec69d8559fc7","type":"Role"},{"id":"df021288-bdef-4463-88db-98f22de89214","type":"Role"}]}]}]}).to_string());
    }
    fn connect_graph(&self, secret: bool) -> String {
        if secret {
            // FakeSecrets is owned by H: tests set it before building the call.
        }
        let (s, c) = self.call(Some("alice"), "POST", "/connections", "", json!({"kind":"microsoft-graph","name":"Contoso Entra","config":{"tenantId":TENANT,"clientId":CLIENT,"secretRef":"ACCESS_SECRET_CONTOSO"}}));
        assert_eq!(s, 201, "{c}");
        c["id"].as_str().unwrap().to_owned()
    }
}

#[test]
fn connections_validate_input_and_never_hold_secrets() {
    let h = H::new();
    let post = |body: Value| h.call(Some("alice"), "POST", "/connections", "", body);
    assert_eq!(
        post(json!({"kind":"microsoft-graph","name":"x","config":{"tenantId":TENANT,"clientId":CLIENT,"secretRef":"JWT_SIGNING_SECRET"}}))
            .0,
        400,
        "may not point at the platform's own secrets"
    );
    assert_eq!(
        post(json!({"kind":"microsoft-graph","name":"x","config":{"tenantId":"nope","clientId":CLIENT,"secretRef":"ACCESS_SECRET_A"}})).0,
        400
    );
    assert_eq!(
        post(json!({"kind":"cipp","name":"x","config":{"baseUrl":"https://127.0.0.1","secretRef":"ACCESS_SECRET_A"}})).0,
        400,
        "no internal addresses"
    );
    assert_eq!(
        post(json!({"kind":"cipp","name":"x","config":{"baseUrl":"http://cipp.example.com","secretRef":"ACCESS_SECRET_A"}})).0,
        400,
        "https only"
    );
    assert_eq!(post(json!({"kind":"azure-lighthouse","name":"x","config":{"tenantId":TENANT,"clientId":CLIENT,"secretRef":"ACCESS_SECRET_A","subscriptions":[]}})).0, 400);
    assert_eq!(post(json!({"kind":"ftp","name":"x","config":{"secretRef":"ACCESS_SECRET_A"}})).0, 400);
    let (s, c) = post(
        json!({"kind":"cipp","name":"CIPP","config":{"baseUrl":"https://Cipp.Example.com/","secretRef":"ACCESS_SECRET_CIPP","apiKey":"smuggled"}}),
    );
    assert_eq!(s, 201);
    assert_eq!(c["config"], json!({"baseUrl":"https://cipp.example.com","secretRef":"ACCESS_SECRET_CIPP"}), "unknown fields are dropped");
    assert_eq!(c["secret_present"], false);
    assert_eq!(
        h.call(Some("other"), "GET", "/connections", "", Value::Null).1["connections"].as_array().unwrap().len(),
        0,
        "tenant isolation"
    );
    assert_eq!(h.call(Some("carol"), "POST", "/connections", "", json!({})).0, 403, "approver role cannot write");
}
#[test]
fn test_button_explains_a_missing_secret_then_succeeds() {
    let mut h = H::new();
    h.graph();
    let id = h.connect_graph(false);
    let (_, r) = h.call(Some("alice"), "POST", &format!("/connections/{id}/test"), "", Value::Null);
    assert_eq!(r["ok"], false);
    assert!(r["detail"].as_str().unwrap().contains("wrangler secret put ACCESS_SECRET_CONTOSO"));
    h.secrets.0.insert("ACCESS_SECRET_CONTOSO".into(), "s3cret & more".into());
    let (_, r) = h.call(Some("alice"), "POST", &format!("/connections/{id}/test"), "", Value::Null);
    assert_eq!(r["ok"], true, "{r}");
    let (_, list) = h.call(Some("alice"), "GET", "/connections", "", Value::Null);
    assert_eq!(
        (list["connections"][0]["secret_present"].clone(), list["connections"][0]["last_status"].clone()),
        (json!(true), json!("ok"))
    );
    assert!(!list.to_string().contains("s3cret"));
}
#[test]
fn live_collection_finds_m365_and_mssp_risks_safely() {
    let mut h = H::new();
    h.graph();
    h.secrets.0.insert("ACCESS_SECRET_CONTOSO".into(), "s3cret & more".into());
    h.published();
    h.connect_graph(true);
    let (s, r) = h.call(Some("alice"), "POST", "/posture/collect", "", Value::Null);
    assert_eq!(s, 201, "{r}");
    let rules: Vec<&str> = r["findings"].as_array().unwrap().iter().map(|f| f["rule"].as_str().unwrap()).collect();
    for want in ["IAM-003", "IAM-004", "IAM-005", "IAM-010", "IAM-011", "IAM-012", "IAM-021", "IAM-022", "IAM-023", "IAM-030", "IAM-032"] {
        assert!(rules.contains(&want), "{want} missing from {rules:?}");
    }
    let drift = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "IAM-024")
        .expect("Global Administrator is not approved by the blueprint");
    assert!(drift["detail"].as_str().unwrap().contains("Global Administrator") && !drift["detail"].as_str().unwrap().contains("Helpdesk"));
    let reqs = h.net.requests();
    assert!(
        reqs.iter().all(|q| q.starts_with("GET https://graph.microsoft.com/") || q.starts_with("POST https://login.microsoftonline.com/")),
        "{reqs:?}"
    );
    assert!(!reqs.iter().any(|q| q.contains("evil.example.com")), "never follows a link off the Graph host");
    let log = h.net.log.borrow();
    let token_call = log.iter().find(|(m, ..)| m == "POST").unwrap();
    assert!(
        token_call.3.as_ref().unwrap().contains("client_secret=s3cret%20%26%20more"),
        "secret is form-encoded in the token request only"
    );
    assert!(log
        .iter()
        .filter(|(m, ..)| m == "GET")
        .all(|(_, _, hd, b)| b.is_none() && hd.iter().any(|(k, v)| k == "authorization" && v == "Bearer tok-123")));
    assert!(!r.to_string().contains("s3cret") && !r.to_string().contains("tok-123"));
}
#[test]
fn a_denied_endpoint_becomes_a_warning_not_a_failure() {
    let mut h = H::new();
    h.graph();
    h.net.on("https://graph.microsoft.com/v1.0/applications", 403, r#"{"error":{"message":"secret tenant detail"}}"#);
    h.secrets.0.insert("ACCESS_SECRET_CONTOSO".into(), "x".into());
    h.connect_graph(true);
    let (s, r) = h.call(Some("alice"), "POST", "/posture/collect", "", Value::Null);
    assert_eq!(s, 201);
    let w = r["warnings"].to_string();
    assert!(w.contains("applications: HTTP 403") && !w.contains("secret tenant detail"), "{w}");
    // No usable connection at all is a 502 with the reason, not an empty score of 100.
    let h2 = H::new();
    h2.connect_graph(false);
    let (s, r) = h2.call(Some("alice"), "POST", "/posture/collect", "", Value::Null);
    assert_eq!(s, 502);
    assert!(r["warnings"].to_string().contains("secret is not set"));
}
#[test]
fn lighthouse_and_cipp_are_checked_against_the_published_blueprint() {
    let mut h = H::new();
    h.published();
    h.secrets.0.insert("ACCESS_SECRET_LH".into(), "k".into());
    h.secrets.0.insert("ACCESS_SECRET_CIPP".into(), "k".into());
    h.net.on(&format!("https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"), 200, r#"{"access_token":"arm-tok"}"#);
    let sub = "33333333-3333-3333-3333-333333333333";
    h.net.on(&format!("https://management.azure.com/subscriptions/{sub}/providers/Microsoft.ManagedServices/registrationAssignments"), 200, &json!({"value":[{"properties":{"registrationDefinition":{"properties":{
        "registrationDefinitionName":"Example Managed Security Service",
        "authorizations":[{"principalId":"p","roleDefinitionId":format!("/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7")},
                          {"principalId":"p","roleDefinitionId":format!("/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c")}],
        "eligibleAuthorizations":[]}}}}]}).to_string());
    h.net.on(
        "https://cipp.example.com/api/ListTenants",
        200,
        &json!([{"displayName":"Contoso Ltd (fictional)"},{"displayName":"Unknown Co"}]).to_string(),
    );
    assert_eq!(h.call(Some("alice"), "POST", "/connections", "", json!({"kind":"azure-lighthouse","name":"LH","config":{"tenantId":TENANT,"clientId":CLIENT,"secretRef":"ACCESS_SECRET_LH","subscriptions":[{"id":sub,"customer":"Contoso Ltd (fictional)"}]}})).0, 201);
    assert_eq!(
        h.call(
            Some("alice"),
            "POST",
            "/connections",
            "",
            json!({"kind":"cipp","name":"CIPP","config":{"baseUrl":"https://cipp.example.com","secretRef":"ACCESS_SECRET_CIPP"}})
        )
        .0,
        201
    );
    let (s, r) = h.call(Some("alice"), "POST", "/posture/collect", "", Value::Null);
    assert_eq!(s, 201, "{r}");
    let f = r["findings"].as_array().unwrap();
    let lh = f.iter().find(|x| x["rule"] == "IAM-040").expect("Contributor is not in the approved blueprint");
    assert!(lh["detail"].as_str().unwrap().contains("Contributor") && !lh["detail"].as_str().unwrap().contains("Reader,"));
    assert!(f.iter().any(|x| x["rule"] == "IAM-026" && x["subject"] == "Unknown Co"));
    assert!(!f.iter().any(|x| x["rule"] == "IAM-026" && x["subject"] == "Contoso Ltd (fictional)"));
}
#[test]
fn okta_unknown_mfa_is_not_reported_as_missing() {
    let mut h = H::new();
    h.secrets.0.insert("ACCESS_SECRET_OKTA".into(), "ssws-token".into());
    h.net.on(
        "https://acme.okta.com/api/v1/users",
        200,
        &json!([{"id":"o1","status":"ACTIVE","profile":{"login":"admin@acme.test"},"lastLogin":"2025-01-01T00:00:00.000Z"}]).to_string(),
    );
    h.net.on("https://acme.okta.com/api/v1/iam/assignees/users", 200, &json!({"value":[{"id":"o1"}]}).to_string());
    assert_eq!(
        h.call(
            Some("alice"),
            "POST",
            "/connections",
            "",
            json!({"kind":"okta","name":"Okta","config":{"baseUrl":"https://acme.okta.com","secretRef":"ACCESS_SECRET_OKTA"}})
        )
        .0,
        201
    );
    let (s, r) = h.call(Some("alice"), "POST", "/posture/collect", "", Value::Null);
    assert_eq!(s, 201, "{r}");
    let rules: Vec<&str> = r["findings"].as_array().unwrap().iter().map(|f| f["rule"].as_str().unwrap()).collect();
    assert!(rules.contains(&"IAM-005"), "dormant administrator");
    assert!(!rules.contains(&"IAM-003"), "MFA is unknown for Okta, so it is not claimed missing");
    assert!(h
        .net
        .log
        .borrow()
        .iter()
        .any(|(_, u, hd, _)| u.contains("/users") && hd.iter().any(|(k, v)| k == "authorization" && v == "SSWS ssws-token")));
}
#[test]
fn delivery_to_secops_uses_the_callers_credentials() {
    let h = H::new();
    h.call(Some("alice"), "POST", "/posture/snapshots", "", json!({"snapshot":{"tenant":"t1","users":[],"gdap":[{"id":"r1","customer":"X","status":"active","roles":["Global Administrator"]}]}}));
    h.net.on("https://secops-data/siem/v1/ingest/generic", 202, r#"{"accepted":1}"#);
    let (s, r) = h.call(Some("alice"), "POST", "/posture/deliver", "", Value::Null);
    assert_eq!(s, 200, "{r}");
    assert!(r["delivered"].as_i64().unwrap() >= 1);
    {
        let log = h.net.log.borrow();
        let (_, url, headers, body) = log.last().unwrap();
        assert_eq!(url, "https://secops-data/siem/v1/ingest/generic");
        assert!(headers.iter().any(|(k, v)| k == "x-api-key" && v == "alice"), "caller's own key is forwarded, not a platform key");
        assert!(body.as_ref().unwrap().contains("basyrix-access"));
    }
    h.net.routes.borrow_mut().clear();
    h.net.on("https://secops-data/", 403, r#"{"detail":"forbidden"}"#);
    let (s, r) = h.call(Some("alice"), "POST", "/posture/deliver", "", Value::Null);
    assert_eq!(s, 502);
    assert!(r["hint"].as_str().unwrap().contains("SecOps write access"));
}
#[test]
fn uk_is_accepted_as_gb_and_unknown_countries_are_rejected() {
    let h = H::new();
    let id = h.published();
    let body = |c: &str| json!({"blueprintId":id,"personaId":"p-soc","customerId":"c-contoso","staffRef":"jo@msp","country":c,"justification":"j"});
    assert_eq!(h.call(Some("alice"), "POST", "/requests", "", body("uk")).0, 201);
    assert_eq!(h.call(Some("alice"), "POST", "/requests", "", body("ZZ")).0, 422);
    let mut bad = h.starter();
    bad["accessPolicies"] = json!([{"id":"p","name":"n","criteria":{"countryCodes":["XX"],"assuranceIds":[]}}]);
    let (_, v) = h.call(Some("alice"), "POST", "/validate", "", json!({"blueprint":bad}));
    assert!(v["findings"].to_string().contains("Invalid staff country code XX"));
}

#[test]
fn me_reports_what_the_caller_may_do() {
    let h = H::new();
    let (c, a) = h.call(Some("alice"), "GET", "/me", "", Value::Null);
    assert_eq!(c, 200);
    assert_eq!((a["can"]["write"].as_bool(), a["can"]["approve"].as_bool()), (Some(true), Some(true)));
    let (_, d) = h.call(Some("carol"), "GET", "/me", "", Value::Null);
    assert_eq!((d["can"]["write"].as_bool(), d["can"]["approve"].as_bool()), (Some(false), Some(true)));
}

const CUST_TENANT: &str = "33333333-3333-3333-3333-333333333333";

#[test]
fn per_customer_connections_need_the_blueprint_and_become_their_own_snapshot() {
    let mut h = H::new();
    let fan = |body: Value| h.call(Some("alice"), "POST", "/connections/customers", "", body);
    let body = json!({"clientId":CLIENT,"secretRef":"ACCESS_SECRET_PARTNER_APP","customers":[
        {"customerId":"c-contoso","tenantId":CUST_TENANT},{"customerId":"c-nobody","tenantId":CUST_TENANT}]});
    assert_eq!(fan(body.clone()).0, 409, "customers are matched to an approved blueprint");
    h.published();
    let (s, r) = fan(body.clone());
    assert_eq!(s, 201, "{r}");
    assert_eq!(r["created"].as_array().unwrap().len(), 1);
    assert!(r["skipped"].to_string().contains("not a customer in the approved blueprint"));
    assert!(fan(body).1["skipped"].to_string().contains("already has a connection"));
    assert_eq!(fan(json!({"clientId":"x","secretRef":"ACCESS_SECRET_A","customers":[]})).0, 400);
    // A single connection can be tied to a customer too, but only Graph ones, and only real customers.
    let tied = |kind: &str, cust: &str| {
        h.call(Some("alice"), "POST", "/connections", "", json!({"kind":kind,"name":"n","config":{"baseUrl":"https://cipp.example.com","tenantId":TENANT,"clientId":CLIENT,"secretRef":"ACCESS_SECRET_B","customerId":cust}})).0
    };
    assert_eq!(tied("cipp", "c-contoso"), 400);
    assert_eq!(tied("microsoft-graph", "c-nobody"), 404);

    // The partner's own tenant plus the customer's tenant, one shared app secret each.
    h.secrets.0.insert("ACCESS_SECRET_CONTOSO".into(), "partner".into());
    h.secrets.0.insert("ACCESS_SECRET_PARTNER_APP".into(), "shared".into());
    h.connect_graph(true);
    h.graph();
    h.net.on(&format!("https://login.microsoftonline.com/{CUST_TENANT}/oauth2/v2.0/token"), 200, r#"{"access_token":"tok-cust"}"#);
    let (s, c) = h.call(Some("alice"), "POST", "/posture/collect", "", json!({}));
    assert_eq!(s, 201, "{c}");
    assert_eq!(c["results"].as_array().unwrap().len(), 2, "one snapshot per customer group");
    let gdap_reads = h.net.requests().iter().filter(|r| r.contains("delegatedAdminRelationships")).count();
    assert_eq!(gdap_reads, 1, "GDAP is read from the partner tenant only, not from the customer's");

    let (_, list) = h.call(Some("alice"), "GET", "/posture/customers", "", Value::Null);
    let names: Vec<&str> = list["customers"].as_array().unwrap().iter().map(|c| c["customer"].as_str().unwrap()).collect();
    assert!(names.contains(&"Contoso Ltd (fictional)") && names.iter().any(|n| n.contains("partner view")), "{names:?}");
    let (s, one) = h.call(Some("alice"), "GET", "/posture/latest", "customer=c-contoso", Value::Null);
    assert_eq!((s, one["customer"].as_str()), (200, Some("Contoso Ltd (fictional)")));
    let (_, hist) = h.call(Some("alice"), "GET", "/posture/history", "customer=c-contoso", Value::Null);
    assert_eq!(hist["history"].as_array().unwrap().len(), 1);
    assert_eq!(h.call(Some("alice"), "GET", "/posture/latest", "customer=c-other", Value::Null).0, 404);
    // Events name the customer so SecOps can route them.
    let (_, ev) = h.call(Some("alice"), "GET", "/posture/events", "customer=c-contoso", Value::Null);
    assert!(ev["events"].as_array().unwrap().iter().all(|e| e["Customer"] == "Contoso Ltd (fictional)"));
}

#[test]
fn a_customer_with_a_connection_but_no_snapshot_is_listed_as_not_yet_scored() {
    let h = H::new();
    h.published();
    h.call(
        Some("alice"),
        "POST",
        "/connections/customers",
        "",
        json!({"clientId":CLIENT,"secretRef":"ACCESS_SECRET_PARTNER_APP","customers":[{"customerId":"c-contoso","tenantId":CUST_TENANT}]}),
    );
    let (_, list) = h.call(Some("alice"), "GET", "/posture/customers", "", Value::Null);
    let c = &list["customers"][0];
    assert!(c["score"].is_null() && c["customer_id"] == "c-contoso", "{list}");
}

#[test]
fn nightly_run_scores_delivers_only_what_is_new_and_prunes_old_history() {
    let mut h = H::new();
    h.secrets.0.insert("ACCESS_SECRET_CONTOSO".into(), "partner".into());
    h.secrets.0.insert("ACCESS_SECRET_SECOPS".into(), "secops-key".into());
    h.connect_graph(true);
    h.graph();
    h.net.on("https://secops-data/siem/v1/ingest/generic", 202, r#"{"accepted":1}"#);
    let put = |who, body: Value| h.call(Some(who), "PUT", "/schedule", "", body);
    assert_eq!(put("carol", json!({"enabled":true})).0, 403, "an approver cannot change what runs");
    assert_eq!(put("alice", json!({"enabled":true,"deliverSecretRef":"JWT_SIGNING_SECRET"})).0, 400);
    assert_eq!(put("alice", json!({"enabled":true,"deliverSecretRef":"ACCESS_SECRET_SECOPS"})).0, 200);
    let (_, sch) = h.call(Some("alice"), "GET", "/schedule", "", Value::Null);
    assert!(sch["enabled"] == true && sch["deliver_secret_present"] == true && sch["last_run_ms"].is_null(), "{sch}");

    // A healthy earlier snapshot and a much older one that should be pruned.
    let old = EPOCH_MS as i64 - 200 * 86_400_000;
    let prev = EPOCH_MS as i64 - 86_400_000;
    h.sql(&format!("INSERT INTO acc_posture(id,tenant_id,taken_ms,score,findings,taken_by,source,warnings,customer_id) VALUES('old','t1',{old},100,'[]','x','','[]','')"));
    h.sql(&format!("INSERT INTO acc_posture(id,tenant_id,taken_ms,score,findings,taken_by,source,warnings,customer_id) VALUES('prev','t1',{prev},100,'[]','x','','[]','')"));

    let first = h.run_scheduled();
    assert_eq!(first.len(), 1, "{first:?}");
    let r = &first[0]["result"];
    assert_eq!(r["status"], "ok", "{r}");
    assert!(r["new_findings"].as_i64().unwrap() > 0 && r["delivered"].as_i64().unwrap() > r["new_findings"].as_i64().unwrap() - 1, "{r}");
    {
        let log = h.net.log.borrow();
        let (_, _, headers, body) = log.iter().rev().find(|(_, u, _, _)| u.contains("secops-data")).unwrap();
        assert!(headers.iter().any(|(k, v)| k == "x-api-key" && v == "secops-key"), "the schedule's own SecOps key is used");
        assert!(!headers.iter().any(|(k, _)| k == "cookie"));
        assert!(body.as_ref().unwrap().contains("Identity posture score dropped"), "a fall of 10 points or more is raised");
    }
    let (_, hist) = h.call(Some("alice"), "GET", "/posture/history", "", Value::Null);
    let ids: Vec<&str> = hist["history"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap()).collect();
    assert!(!ids.contains(&"old") && ids.contains(&"prev"), "history past 180 days is pruned, the rest is kept: {ids:?}");

    // The cron firing twice in a night does nothing the second time.
    assert!(h.run_scheduled().is_empty());
    h.rt.advance(21.0 * 3_600_000.0);
    let again = h.run_scheduled();
    let r2 = &again[0]["result"];
    assert_eq!((r2["new_findings"].as_i64(), r2["delivered"].as_i64()), (Some(0), Some(0)), "nothing new, nothing sent: {r2}");
    let (_, sch) = h.call(Some("alice"), "GET", "/schedule", "", Value::Null);
    assert_eq!(sch["last_status"], "ok");
    // Switching it off stops the run.
    put("alice", json!({"enabled":false}));
    h.rt.advance(48.0 * 3_600_000.0);
    assert!(h.run_scheduled().is_empty());
}

#[test]
fn nightly_run_without_a_secops_key_scores_but_says_it_delivered_nothing() {
    let mut h = H::new();
    h.secrets.0.insert("ACCESS_SECRET_CONTOSO".into(), "partner".into());
    h.connect_graph(true);
    h.graph();
    assert_eq!(h.call(Some("alice"), "PUT", "/schedule", "", json!({"enabled":true})).0, 200);
    let r = h.run_scheduled();
    let res = &r[0]["result"];
    assert_eq!(res["status"], "partial", "{res}");
    assert_eq!(res["delivered"], 0);
    assert!(res["detail"].as_str().unwrap().contains("no SecOps key"));
    assert!(h.call(Some("alice"), "GET", "/posture/latest", "", Value::Null).1["score"].is_i64(), "the snapshot was still stored");
    // Turning it on with nothing to read is refused.
    let h2 = H::new();
    assert_eq!(h2.call(Some("alice"), "PUT", "/schedule", "", json!({"enabled":true})).0, 409);
}

#[test]
fn a_manual_run_is_the_same_path_as_the_nightly_one() {
    let mut h = H::new();
    h.secrets.0.insert("ACCESS_SECRET_CONTOSO".into(), "partner".into());
    h.connect_graph(true);
    h.graph();
    let (s, r) = h.call(Some("alice"), "POST", "/schedule/run", "", json!({}));
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["snapshots"], 1);
    let (_, a) = h.call(Some("alice"), "GET", "/audit", "limit=5", Value::Null);
    assert!(a.to_string().contains("schedule.run"));
    assert_eq!(h.call(Some("alice"), "GET", "/audit/verify", "", Value::Null).1["valid"], true);
}

const KEY: [u8; 32] = [7; 32];

/// A partner connection that has completed the delegated sign-in. Returns its id.
fn signed_in_partner(h: &mut H) -> String {
    h.secrets.1 = Some(KEY);
    h.secrets.0.insert("ACCESS_SECRET_PARTNER_APP".into(), "app-secret".into());
    let (s, c) = h.call(
        Some("alice"),
        "POST",
        "/connections",
        "",
        json!({"kind":"gdap-partner","name":"Partner sign-in","config":{"tenantId":TENANT,"clientId":CLIENT,"secretRef":"ACCESS_SECRET_PARTNER_APP"}}),
    );
    assert_eq!(s, 201, "{c}");
    let id = c["id"].as_str().unwrap().to_owned();
    let (s, a) = h.call(Some("alice"), "POST", &format!("/gdap/{id}/authorize"), "", json!({}));
    assert_eq!(s, 200, "{a}");
    let url = a["url"].as_str().unwrap();
    let state = url.split("state=").nth(1).unwrap().split('&').next().unwrap();
    h.net.on(
        &format!("https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"),
        200,
        r#"{"access_token":"x","refresh_token":"rt-1"}"#,
    );
    let (s, page) = h.call(Some("alice"), "GET", "/gdap/callback", &format!("code=abc%2Fdef&state={state}"), Value::Null);
    assert_eq!(s, 200);
    assert!(page.as_str().unwrap().contains("Signed in"), "{page}");
    id
}

#[test]
fn delegated_signin_is_sealed_bound_to_its_caller_and_one_use() {
    let mut h = H::new();
    h.secrets.0.insert("ACCESS_SECRET_PARTNER_APP".into(), "app-secret".into());
    let (_, c) = h.call(
        Some("alice"),
        "POST",
        "/connections",
        "",
        json!({"kind":"gdap-partner","name":"Partner","config":{"tenantId":TENANT,"clientId":CLIENT,"secretRef":"ACCESS_SECRET_PARTNER_APP"}}),
    );
    let id = c["id"].as_str().unwrap().to_owned();
    let (s, r) = h.call(Some("alice"), "POST", &format!("/gdap/{id}/authorize"), "", json!({}));
    assert_eq!(s, 409, "no encryption key, no stored sign-in: {r}");
    assert!(r["detail"].as_str().unwrap().contains("ACCESS_TOKEN_KEY"));

    h.secrets.1 = Some(KEY);
    assert_eq!(h.call(Some("carol"), "POST", &format!("/gdap/{id}/authorize"), "", json!({})).0, 403, "an approver cannot start a sign-in");
    let (_, a) = h.call(Some("alice"), "POST", &format!("/gdap/{id}/authorize"), "", json!({}));
    let url = a["url"].as_str().unwrap().to_owned();
    for part in [
        "code_challenge_method=S256",
        "offline_access",
        "redirect_uri=https%3A%2F%2Faccess.basyrix.com%2Faccess%2Fv1%2Fgdap%2Fcallback",
        &format!("/{TENANT}/oauth2/v2.0/authorize"),
    ] {
        assert!(url.contains(part), "{part} in {url}");
    }
    let state = url.split("state=").nth(1).unwrap().split('&').next().unwrap().to_owned();
    h.net.on(
        &format!("https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"),
        200,
        r#"{"access_token":"x","refresh_token":"rt-1"}"#,
    );
    let cb = |who: &str, q: &str| h.call(Some(who), "GET", "/gdap/callback", q, Value::Null);
    assert_eq!(cb("carol", &format!("code=c&state={state}")).0, 403, "an approver cannot finish one either");
    let (_, other) = cb("bob", &format!("code=c&state={state}"));
    assert!(other.as_str().unwrap().contains("started by someone else"), "another user cannot use alice's state: {other}");
    assert!(cb("alice", "code=c&state=nope").1.as_str().unwrap().contains("not valid"));
    assert!(cb("alice", "error=access_denied&error_description=secret+text").1.as_str().unwrap().contains("access_denied"));
    let (_, ok) = cb("alice", &format!("code=abc%2Fdef&state={state}"));
    assert!(ok.as_str().unwrap().contains("Signed in"), "{ok}");
    assert!(cb("alice", &format!("code=abc%2Fdef&state={state}")).1.as_str().unwrap().contains("already used"), "state is single use");

    let body = h.net.log.borrow().iter().rev().find(|(_, u, _, _)| u.contains("/token")).and_then(|(_, _, _, b)| b.clone()).unwrap();
    for part in [
        "grant_type=authorization_code",
        "code=abc%2Fdef",
        "code_verifier=",
        "client_secret=app-secret",
        "redirect_uri=https%3A%2F%2Faccess.basyrix.com",
    ] {
        assert!(body.contains(part), "{part} in {body}");
    }
    // Stored sealed: not the token, and not readable with another binding.
    let row = block_on(h.db.first("SELECT sealed FROM acc_delegated", &[])).unwrap().unwrap();
    let text: String = serde_json::from_str(row.get("sealed").unwrap().as_str()).unwrap();
    assert!(!text.contains("rt-1") && text.len() > 30);
    assert!(block_on(access_api::net::Secrets::open(&h.secrets, "another-row", &text)).is_err(), "bound to its row");
    let aad = format!("access-delegated:t1:{id}");
    assert_eq!(block_on(access_api::net::Secrets::open(&h.secrets, &aad, &text)).unwrap().plain, "rt-1");

    let (_, list) = h.call(Some("alice"), "GET", "/connections", "", Value::Null);
    let c = &list["connections"][0];
    assert!(c["signed_in"] == true && c["signed_in_by"] == "api-key:alice" && list["token_key_set"] == true, "{list}");
    assert!(!list.to_string().contains("rt-1"), "the token never leaves the Worker");
    // Signing out deletes it.
    assert_eq!(h.call(Some("alice"), "POST", &format!("/gdap/{id}/signout"), "", json!({})).0, 200);
    assert_eq!(h.call(Some("alice"), "GET", "/connections", "", Value::Null).1["connections"][0]["signed_in"], false);
}

#[test]
fn delegated_collection_redeems_per_customer_rotates_and_skips_gdap_in_the_customer_tenant() {
    let mut h = H::new();
    let partner = signed_in_partner(&mut h);
    h.published();
    let fan = |body: Value| h.call(Some("alice"), "POST", "/connections/gdap-customers", "", body);
    assert_eq!(fan(json!({"partnerId":"nope","customers":[{"customerId":"c-contoso","tenantId":CUST_TENANT}]})).0, 404);
    let (s, r) = fan(
        json!({"partnerId":partner,"customers":[{"customerId":"c-contoso","tenantId":CUST_TENANT},{"customerId":"c-x","tenantId":CUST_TENANT}]}),
    );
    assert_eq!(s, 201, "{r}");
    assert_eq!(r["created"].as_array().unwrap().len(), 1);
    assert!(r["skipped"].to_string().contains("not a customer in the approved blueprint"));
    assert!(fan(json!({"partnerId":partner,"customers":[{"customerId":"c-contoso","tenantId":CUST_TENANT}]})).1["skipped"]
        .to_string()
        .contains("already has a connection"));

    h.graph();
    h.net.on(
        &format!("https://login.microsoftonline.com/{CUST_TENANT}/oauth2/v2.0/token"),
        200,
        r#"{"access_token":"tok-gdap","refresh_token":"rt-2"}"#,
    );
    let (s, c) = h.call(Some("alice"), "POST", "/posture/collect", "", json!({}));
    assert_eq!(s, 201, "{c}");
    assert_eq!(c["results"].as_array().unwrap().len(), 1, "the partner sign-in itself is not collected");
    assert_eq!(c["results"][0]["customer_id"], "c-contoso");
    let tokens = || -> Vec<String> {
        h.net
            .log
            .borrow()
            .iter()
            .filter(|(_, u, _, _)| u.contains(&format!("/{CUST_TENANT}/oauth2/v2.0/token")))
            .filter_map(|(_, _, _, b)| b.clone())
            .collect()
    };
    assert!(
        tokens()[0].contains("grant_type=refresh_token")
            && tokens()[0].contains("refresh_token=rt-1")
            && tokens()[0].contains("client_secret=app-secret")
    );
    assert!(h
        .net
        .log
        .borrow()
        .iter()
        .any(|(_, u, hd, _)| u.contains("graph.microsoft.com") && hd.iter().any(|(k, v)| k == "authorization" && v == "Bearer tok-gdap")));
    assert_eq!(h.net.requests().iter().filter(|r| r.contains("delegatedAdminRelationships")).count(), 0);

    h.call(Some("alice"), "POST", "/posture/collect", "", json!({}));
    assert!(tokens()[1].contains("refresh_token=rt-2"), "the rotated token is used next time: {}", tokens()[1]);

    // Test button on the customer connection and on the partner.
    let (_, list) = h.call(Some("alice"), "GET", "/connections", "", Value::Null);
    let cust = list["connections"].as_array().unwrap().iter().find(|c| c["kind"] == "microsoft-graph-gdap").unwrap();
    assert_eq!(cust["partner_signed_in"], true);
    let (_, t1) = h.call(Some("alice"), "POST", &format!("/connections/{}/test", cust["id"].as_str().unwrap()), "", json!({}));
    assert_eq!(t1["ok"], true, "{t1}");
    let (_, t2) = h.call(Some("alice"), "POST", &format!("/connections/{partner}/test"), "", json!({}));
    assert_eq!(t2["ok"], true);

    h.call(Some("alice"), "POST", &format!("/gdap/{partner}/signout"), "", json!({}));
    let (s, r) = h.call(Some("alice"), "POST", "/posture/collect", "", json!({}));
    assert_eq!(s, 502);
    assert!(r["warnings"].to_string().contains("has not signed in yet"), "{r}");
}

#[test]
fn an_expired_delegated_signin_asks_for_a_new_one_without_leaking_the_error_text() {
    let mut h = H::new();
    let partner = signed_in_partner(&mut h);
    h.published();
    h.call(
        Some("alice"),
        "POST",
        "/connections/gdap-customers",
        "",
        json!({"partnerId":partner,"customers":[{"customerId":"c-contoso","tenantId":CUST_TENANT}]}),
    );
    h.graph();
    h.net.on(
        &format!("https://login.microsoftonline.com/{CUST_TENANT}/oauth2/v2.0/token"),
        400,
        r#"{"error":"invalid_grant","error_description":"AADSTS700082: The refresh token has expired. Trace ID: abc"}"#,
    );
    let (s, r) = h.call(Some("alice"), "POST", "/posture/collect", "", json!({}));
    assert_eq!(s, 502);
    let text = r["warnings"].to_string();
    assert!(text.contains("Sign in again") && !text.contains("AADSTS") && !text.contains("Trace ID"), "{text}");
    let (_, list) = h.call(Some("alice"), "GET", "/connections", "", Value::Null);
    let p = list["connections"].as_array().unwrap().iter().find(|c| c["id"] == partner.as_str()).unwrap();
    assert_eq!(p["last_status"], "failed", "the partner connection shows it needs a new sign-in");
}

fn nightly(min: &str) -> Vec<String> {
    let mut h = H::new();
    h.secrets.0.insert("ACCESS_SECRET_CONTOSO".into(), "partner".into());
    h.secrets.0.insert("ACCESS_SECRET_SECOPS".into(), "secops-key".into());
    h.connect_graph(true);
    h.graph();
    h.net.on("https://secops-data/siem/v1/ingest/generic", 202, r#"{"accepted":1}"#);
    let (s, r) =
        h.call(Some("alice"), "PUT", "/schedule", "", json!({"enabled":true,"deliverSecretRef":"ACCESS_SECRET_SECOPS","minSeverity":min}));
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["min_severity"], min);
    // An earlier clean snapshot, so every finding counts as new.
    let prev = EPOCH_MS as i64 - 86_400_000;
    h.sql(&format!("INSERT INTO acc_posture(id,tenant_id,taken_ms,score,findings,taken_by,source,warnings,customer_id) VALUES('prev','t1',{prev},100,'[]','x','','[]','')"));
    h.run_scheduled();
    let log = h.net.log.borrow();
    let body = log
        .iter()
        .rev()
        .find(|(_, u, _, _)| u.contains("secops-data"))
        .and_then(|(_, _, _, b)| b.clone())
        .unwrap_or_else(|| r#"{"events":[]}"#.into());
    let v: Value = serde_json::from_str(&body).unwrap();
    v["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["Rule"] != "IAM-SCORE")
        .map(|e| e["Severity"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn the_delivery_threshold_decides_what_the_nightly_run_sends() {
    let all = nightly("low");
    let high = nightly("high");
    let critical = nightly("critical");
    assert!(all.len() > high.len() && high.len() >= critical.len(), "{all:?} {high:?} {critical:?}");
    assert!(all.iter().any(|s| s == "medium" || s == "low"), "{all:?}");
    assert!(high.iter().all(|s| s == "critical" || s == "high"), "{high:?}");
    assert!(critical.iter().all(|s| s == "critical"), "{critical:?}");
    let h = H::new();
    assert_eq!(h.call(Some("alice"), "PUT", "/schedule", "", json!({"enabled":false,"minSeverity":"urgent"})).0, 400);
    assert_eq!(h.call(Some("alice"), "GET", "/schedule", "", Value::Null).1["min_severity"], "low", "the default sends everything new");
}

fn b64(key: [u8; 32]) -> String {
    access_api::net::b64url(&key)
}

#[test]
fn the_sign_in_key_rotates_with_a_previous_key_and_a_reseal() {
    let mut h = H::new();
    let partner = signed_in_partner(&mut h);
    let aad = format!("access-delegated:t1:{partner}");
    let sealed = |h: &H| -> String {
        let row = block_on(h.db.first("SELECT sealed FROM acc_delegated", &[])).unwrap().unwrap();
        serde_json::from_str(row.get("sealed").unwrap().as_str()).unwrap()
    };
    let open = |h: &H, text: &str| block_on(access_api::net::Secrets::open(&h.secrets, &aad, text));
    let old = sealed(&h);

    // The key is replaced and the old one kept: the sign-in still opens, and says it is stale.
    let new_key = [9u8; 32];
    h.secrets.0.insert("ACCESS_TOKEN_KEY_PREVIOUS".into(), b64(KEY));
    h.secrets.1 = Some(new_key);
    let o = open(&h, &old).unwrap();
    assert!(o.stale && o.plain == "rt-1");
    let (_, keys) = h.call(Some("alice"), "GET", "/keys", "", Value::Null);
    let tk = keys["keys"].as_array().unwrap().iter().find(|k| k["name"] == "ACCESS_TOKEN_KEY").unwrap();
    assert!(tk["previous_present"] == true && tk["sealed_sign_ins"] == 1 && tk["state"] == "unrecorded", "{tk}");
    assert!(!keys.to_string().contains("rt-1") && !keys.to_string().contains(&b64(new_key)), "no secret value is ever listed");

    assert_eq!(h.call(Some("carol"), "POST", "/keys/reseal", "", json!({})).0, 403, "an approver cannot rotate");
    let (s, r) = h.call(Some("alice"), "POST", "/keys/reseal", "", json!({}));
    assert_eq!(s, 200, "{r}");
    assert!(r["moved"] == 1 && r["failed"].as_array().unwrap().is_empty() && r["previous_safe_to_remove_for_this_tenant"] == true, "{r}");
    let (_, again) = h.call(Some("alice"), "POST", "/keys/reseal", "", json!({}));
    assert!(again["moved"] == 0 && again["already_current"] == 1, "{again}");

    // With the previous key gone, the resealed value still opens, and the old one no longer does.
    h.secrets.0.remove("ACCESS_TOKEN_KEY_PREVIOUS");
    let o = open(&h, &sealed(&h)).unwrap();
    assert!(!o.stale && o.plain == "rt-1");
    assert!(open(&h, &old).is_err());

    // A key replaced without keeping the old one cannot be resealed, and says which sign-in is lost.
    h.secrets.1 = Some([5u8; 32]);
    let (_, lost) = h.call(Some("alice"), "POST", "/keys/reseal", "", json!({}));
    assert!(lost["failed"].as_array().unwrap().len() == 1 && lost["previous_safe_to_remove_for_this_tenant"] == false, "{lost}");

    // Recording the rotation clears "unrecorded".
    assert_eq!(h.call(Some("alice"), "POST", "/keys/rotated", "", json!({"name":"ACCESS_TOKEN_KEY","note":"quarterly"})).0, 200);
    let (_, keys) = h.call(Some("alice"), "GET", "/keys", "", Value::Null);
    assert_eq!(keys["keys"][0]["state"], "ok");
    assert_eq!(h.call(Some("alice"), "POST", "/keys/rotated", "", json!({"name":"ACCESS_SECRET_NOT_USED"})).0, 404);
}

#[test]
fn a_collection_secret_is_replaced_by_switching_to_a_new_one() {
    let h = H::new();
    h.connect_graph(true);
    let mut h = h;
    h.secrets.0.insert("ACCESS_SECRET_CONTOSO".into(), "old".into());
    h.secrets.0.insert("ACCESS_SECRET_SECOPS".into(), "k".into());
    assert_eq!(h.call(Some("alice"), "PUT", "/schedule", "", json!({"enabled":true,"deliverSecretRef":"ACCESS_SECRET_CONTOSO"})).0, 200);
    let (_, keys) = h.call(Some("alice"), "GET", "/keys", "", Value::Null);
    let k = keys["keys"].as_array().unwrap().iter().find(|k| k["name"] == "ACCESS_SECRET_CONTOSO").unwrap();
    assert_eq!(k["state"], "unrecorded");
    assert_eq!(k["used_by"].as_array().unwrap().len(), 2, "the connection and the nightly delivery: {k}");

    let repoint = |h: &H, from: &str, to: &str| h.call(Some("alice"), "POST", "/keys/repoint", "", json!({"from":from,"to":to}));
    assert_eq!(repoint(&h, "ACCESS_SECRET_CONTOSO", "ACCESS_SECRET_CONTOSO").0, 400);
    assert_eq!(repoint(&h, "JWT_SIGNING_SECRET", "ACCESS_SECRET_CONTOSO_2").0, 400, "only ACCESS_SECRET_ names");
    let (s, r) = repoint(&h, "ACCESS_SECRET_CONTOSO", "ACCESS_SECRET_CONTOSO_2");
    assert_eq!(s, 409, "the new secret must exist first: {r}");
    assert_eq!(
        h.call(Some("carol"), "POST", "/keys/repoint", "", json!({"from":"ACCESS_SECRET_CONTOSO","to":"ACCESS_SECRET_SECOPS"})).0,
        403
    );
    h.secrets.0.insert("ACCESS_SECRET_CONTOSO_2".into(), "new".into());
    assert_eq!(repoint(&h, "ACCESS_SECRET_NOBODY", "ACCESS_SECRET_CONTOSO_2").0, 404);
    let (s, r) = repoint(&h, "ACCESS_SECRET_CONTOSO", "ACCESS_SECRET_CONTOSO_2");
    assert_eq!(s, 200, "{r}");
    assert!(r["connections"].as_array().unwrap().len() == 1 && r["nightly_delivery"] == true, "{r}");

    // The next collection really uses the new secret.
    h.graph();
    h.net.on("https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/v2.0/token", 200, r#"{"access_token":"t"}"#);
    h.call(Some("alice"), "POST", "/posture/collect", "", json!({}));
    let body = h.net.log.borrow().iter().rev().find(|(_, u, _, _)| u.contains("/token")).and_then(|(_, _, _, b)| b.clone()).unwrap();
    assert!(body.contains("client_secret=new") && !body.contains("client_secret=old"), "{body}");

    let (_, keys) = h.call(Some("alice"), "GET", "/keys", "", Value::Null);
    let find = |n: &str| keys["keys"].as_array().unwrap().iter().find(|k| k["name"] == n).cloned();
    assert_eq!(find("ACCESS_SECRET_CONTOSO_2").unwrap()["state"], "ok");
    assert!(find("ACCESS_SECRET_CONTOSO").is_none(), "the retired secret is no longer listed");

    // A key not rotated for over 90 days is due.
    let old_ms = EPOCH_MS as i64 - 91 * 86_400_000;
    h.sql(&format!("UPDATE acc_key_events SET at_ms={old_ms} WHERE key_name='ACCESS_SECRET_CONTOSO_2' AND action='rotated'"));
    let (_, keys) = h.call(Some("alice"), "GET", "/keys", "", Value::Null);
    assert_eq!(keys["keys"].as_array().unwrap().iter().find(|k| k["name"] == "ACCESS_SECRET_CONTOSO_2").unwrap()["state"], "due");
    let audit = h.call(Some("alice"), "GET", "/audit", "", Value::Null).1.to_string();
    assert!(audit.contains("key.repoint") && !audit.contains("client_secret"), "rotations are in the audit trail");
}
