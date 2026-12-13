use access_api::{App, Request};
use basyrix_auth::testing::{FakeAuthDb, HostCrypto};
use basyrix_auth::{Credentials, TokenEnv};
use basyrix_http::testing::{TestRuntime, EPOCH_MS};
use basyrix_http::Db;
use pollster::block_on;
use serde_json::{json, Value};
use spyshield_api::testing::SqliteDb;

struct H {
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
        H { db: SqliteDb::default(), auth, rt: TestRuntime::at(EPOCH_MS) }
    }
    fn call(&self, key: Option<&str>, method: &str, path: &str, query: &str, body: Value) -> (u16, Value) {
        let env = TokenEnv::default();
        let app = App { db: &self.db, auth_db: &self.auth, crypto: &HostCrypto::default(), rt: &self.rt, token_env: &env };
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
        .any(|c| c["id"] == "cipp" && c["mode"] == "export-only"));
    let (_, p) = h.call(Some("alice"), "GET", "/iam/platform-roles", "", Value::Null);
    assert!(p["your_grants"].as_array().unwrap().iter().any(|g| g == "operate:approve"));
    assert_eq!(h.call(Some("alice"), "GET", "/nothing", "", Value::Null).0, 404);
}
