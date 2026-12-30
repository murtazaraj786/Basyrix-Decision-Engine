//! The HTTP surface on the host: the same `routes::handle` both Workers call, over a real SQLite
//! and doubles for the network. Byte-level agreement with the TypeScript Workers on workerd is
//! the HTTP contract suite's job (`services/contract-tests/spyshield`).

use basyrix_auth::testing::row;
use basyrix_auth::TokenEnv;
use basyrix_http::Fault;
use pollster::block_on;
use serde_json::{json, Value};
use spyshield_api::routes::{handle, run_after, Body, Request, Served, Service};
use spyshield_api::testing::{session_cookie, TestHost};

const SECRET: &str = "test-signing-secret-at-least-32-chars-long";
const FREE: &str = "free-key";
const PRO: &str = "pro-key";
const BUSINESS: &str = "business-key";
const OTHER_BUSINESS: &str = "other-business-key";
const ADMIN: &str = "admin-key";
/// A domain in the bundled Pegasus feed.
const PEGASUS: &str = "weather4free.com";

struct TextBody(String);

impl Body for TextBody {
    async fn text(&mut self) -> Result<String, Fault> {
        Ok(self.0.clone())
    }
    async fn bounded_text(&mut self, max: usize) -> Result<Option<String>, Fault> {
        Ok((self.0.len() <= max).then(|| self.0.clone()))
    }
}

struct Harness {
    host: TestHost,
    service: Service,
}

type Headers<'a> = &'a [(&'a str, &'a str)];

impl Harness {
    fn new(service: Service) -> Self {
        let mut host =
            TestHost { token_env: TokenEnv { jwt_signing_secret: Some(SECRET.into()), ..Default::default() }, ..Default::default() };
        host.auth_db
            .api_key(FREE, "free", "tenant-free", &["spyshield"], None, None)
            .api_key(PRO, "pro", "tenant-pro", &["spyshield_pro"], None, None)
            .api_key(BUSINESS, "business", "tenant-a", &["customer"], None, None)
            .api_key(OTHER_BUSINESS, "other", "tenant-b", &["customer"], None, None)
            .api_key(ADMIN, "admin", "tenant-ops", &["admin"], None, None);
        Harness { host, service }
    }

    /// Signs a person in: a user, a live session row and the cookie for it.
    fn sign_in(&mut self, user: &str, roles: &[&str]) -> String {
        let sid = format!("sid-{user}");
        let tenant = format!("personal:{user}");
        self.host.auth_db.user(user, &tenant, roles, "active");
        self.host.auth_db.sessions.push(row(&[
            ("id", sid.clone().into()),
            ("user_id", user.into()),
            ("tenant_id", tenant.clone().into()),
            ("roles", Value::String(json!(roles).to_string())),
            ("expires_at", "2099-01-01T00:00:00.000Z".into()),
            ("revoked_at", Value::Null),
            ("signed_token", Value::Null),
        ]));
        let claims = json!({ "sub": user, "tenant_id": tenant, "roles": roles, "sid": sid, "exp": 4_070_908_800_u64 });
        format!("session={}", session_cookie(SECRET, &claims.to_string()))
    }

    fn send(&self, method: &str, path: &str, headers: Headers<'_>, body: &str) -> Served {
        let url = format!("https://spyshield.test{path}");
        let header = |name: &str| headers.iter().find(|(key, _)| *key == name).map(|(_, value)| (*value).to_owned());
        let request = Request { method, url: &url, header: &header, country: Some("GB") };
        let mut served = block_on(handle(&self.host, self.service, &request, &mut TextBody(body.to_owned())));
        block_on(run_after(&self.host, std::mem::take(&mut served.after)));
        served
    }

    fn key(&self, key: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        let body = if body.is_null() { String::new() } else { body.to_string() };
        parsed(&self.send(method, path, &[("x-api-key", key)], &body))
    }

    fn cookie(&self, cookie: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        let body = if body.is_null() { String::new() } else { body.to_string() };
        parsed(&self.send(method, path, &[("cookie", cookie)], &body))
    }
}

fn parsed(served: &Served) -> (u16, Value) {
    assert!(served.fault.is_none(), "fault: {:?}", served.fault);
    (served.status, serde_json::from_str(&served.body).unwrap_or_else(|_| Value::String(served.body.clone())))
}

fn infected() -> Value {
    json!({ "platform": "ios", "source": "sysdiagnose", "device": { "os_version": "26.7.1", "model": "iPhone" }, "artifacts": { "domains": [PEGASUS] } })
}

fn clean() -> Value {
    json!({ "platform": "ios", "source": "manual", "device": { "os_version": "26.7.1" }, "artifacts": {} })
}

#[test]
fn health_and_what_is_outside_the_prefix() {
    let consumer = Harness::new(Service::Consumer);
    let business = Harness::new(Service::Business);
    assert_eq!(parsed(&consumer.send("GET", "/spyshield/health", &[], "")), (200, json!({ "service": "spyshield-api", "status": "ok" })));
    assert_eq!(parsed(&business.send("GET", "/spyshield/health", &[], "")).1["service"], "spyshield-business-api");
    let outside = consumer.send("GET", "/elsewhere", &[], "");
    assert_eq!((outside.status, outside.body.as_str()), (404, "404 Not Found"));
    // Anonymous callers are refused before an unknown path is a 404.
    assert_eq!(consumer.send("GET", "/spyshield/nope", &[], "").status, 401);
    assert_eq!(consumer.key(FREE, "GET", "/spyshield/nope", Value::Null).0, 404);
    // OPTIONS passes account auth and meets no route.
    assert_eq!(consumer.send("OPTIONS", "/spyshield/scans", &[], "").status, 404);
    // The business Worker serves none of the consumer routes.
    assert_eq!(business.key(BUSINESS, "GET", "/spyshield/me", Value::Null).0, 404);
    assert_eq!(business.send("GET", "/spyshield/public/status", &[], "").status, 401);
}

#[test]
fn public_routes_and_cors() {
    let h = Harness::new(Service::Consumer);
    let origin = [("origin", "https://basyrix.com")];
    let preflight = h.send("OPTIONS", "/spyshield/public/check-link", &origin, "");
    assert_eq!((preflight.status, preflight.content_type), (204, None));
    assert_eq!(preflight.headers[0], ("access-control-allow-origin", "https://basyrix.com".to_owned()));
    assert_eq!(preflight.headers.len(), 5);
    let refused = h.send("OPTIONS", "/spyshield/public/check-link", &[("origin", "https://evil.example")], "");
    assert_eq!((refused.status, refused.headers.len()), (403, 0));

    let status = h.send("GET", "/spyshield/public/status", &origin, "");
    assert_eq!(status.headers, vec![("access-control-allow-origin", "https://basyrix.com".to_owned()), ("vary", "Origin".to_owned())]);
    let (code, body) = parsed(&status);
    assert_eq!(code, 200);
    assert!(body["indicators"].as_u64().unwrap() > 10_000);
    assert_eq!(body["malware_indicators"], 0);
    assert_eq!(body["plans"]["free"]["history_limit"], 3);
    assert!(h.send("GET", "/spyshield/public/status", &[("origin", "https://evil.example")], "").headers.is_empty());

    let (code, body) = parsed(&h.send(
        "POST",
        "/spyshield/public/check-link",
        &[],
        &json!({ "text": format!("look at https://{PEGASUS}/x now") }).to_string(),
    ));
    assert_eq!(code, 200);
    assert_eq!(body["urls"], json!([format!("https://{PEGASUS}/x")]));
    assert_eq!((body["verdict"].as_str(), body["plan"].as_str()), (Some("compromised"), Some("free")));
    assert_eq!(body["summary"], "This link belongs to known spyware infrastructure. Do not open it.");
    // Pegasus is the family the free plan names.
    assert_eq!(body["locked_count"], 0);
    let (_, pro) = parsed(&h.send("POST", "/spyshield/public/check-link", &[("x-api-key", PRO)], &json!({ "url": PEGASUS }).to_string()));
    assert_eq!(pro["plan"], "pro");

    assert_eq!(parsed(&h.send("POST", "/spyshield/public/check-link", &[], "{}")), (400, json!({ "detail": "no link found in the text" })));
    assert_eq!(parsed(&h.send("POST", "/spyshield/public/check-link", &[], "not json")).0, 400);
    // `null` parses but is not an object: a 400 that names the problem, never a thrown 500.
    let rejected = h.send("POST", "/spyshield/public/check-link", &origin, "null");
    assert_eq!(parsed(&rejected), (400, json!({ "detail": "the request body must be a JSON object" })));
    assert!(rejected.fault.is_none());
    assert!(rejected.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("access-control-allow-origin")));
}

#[test]
fn link_checks_are_rate_limited_per_client() {
    let h = Harness::new(Service::Consumer);
    let ip = [("cf-connecting-ip", "203.0.113.9")];
    for _ in 0..60 {
        assert_eq!(h.send("POST", "/spyshield/public/check-link", &ip, "{}").status, 400);
    }
    assert_eq!(
        parsed(&h.send("POST", "/spyshield/public/check-link", &ip, "{}")),
        (429, json!({ "detail": "too many checks, try again later" }))
    );
    assert_eq!(h.send("POST", "/spyshield/public/check-link", &[("cf-connecting-ip", "203.0.113.10")], "{}").status, 400);
    // The table never holds the address itself.
    let keys = block_on(basyrix_http::Db::all(&h.host.db, "SELECT key FROM rate_limits", &[])).unwrap();
    assert!(keys.iter().all(|row| !row.to_json().contains("203.0.113")));
}

#[test]
fn consumer_scans_history_and_plans() {
    let h = Harness::new(Service::Consumer);
    let (code, me) = h.key(FREE, "GET", "/spyshield/me", Value::Null);
    assert_eq!((code, me["plan"].as_str(), me["admin"].as_bool()), (200, Some("free"), Some(false)));
    assert_eq!(me["entitlements"]["history_limit"], 3);

    assert_eq!(
        h.key(FREE, "POST", "/spyshield/scans", json!({ "platform": "windows" })),
        (400, json!({ "detail": "platform must be 'ios' or 'android'" }))
    );
    assert_eq!(h.send("POST", "/spyshield/scans", &[("x-api-key", FREE)], "not json").status, 400);
    assert_eq!(h.send("POST", "/spyshield/scans", &[("x-api-key", FREE), ("content-length", "4194305")], "{}").status, 413);

    let (code, scan) = h.key(FREE, "POST", "/spyshield/scans", infected());
    assert_eq!(code, 200, "{scan}");
    assert_eq!((scan["verdict"].as_str(), scan["plan"].as_str()), (Some("compromised"), Some("free")));
    let id = scan["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("scan_"));
    // A consumer scan never leaves for SecOps.
    assert!(h.host.net.secops_sent.borrow().is_empty());

    let (_, list) = h.key(FREE, "GET", "/spyshield/scans", Value::Null);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["families"], json!(["Pegasus"]));
    assert_eq!(h.key(FREE, "GET", &format!("/spyshield/scans/{id}"), Value::Null).1["id"], id.as_str());
    // Another account cannot see it, even by id.
    assert_eq!(h.key(PRO, "GET", &format!("/spyshield/scans/{id}"), Value::Null), (404, json!({ "detail": "scan not found" })));
    assert_eq!(h.key(PRO, "DELETE", &format!("/spyshield/scans/{id}"), Value::Null).0, 401);

    // Free history is three scans deep.
    for _ in 0..4 {
        assert_eq!(h.key(FREE, "POST", "/spyshield/scans", clean()).0, 200);
    }
    assert_eq!(h.key(FREE, "GET", "/spyshield/scans", Value::Null).1.as_array().unwrap().len(), 3);

    assert_eq!(h.key(FREE, "DELETE", &format!("/spyshield/scans/{id}"), Value::Null).0, 401);
    assert_eq!(h.key(FREE, "DELETE", &format!("/spyshield/scans/{id}"), Value::Null).0, 401);
    assert_eq!(h.key(FREE, "GET", "/spyshield/alerts", Value::Null), (200, json!([])));
    assert_eq!(h.key(FREE, "POST", "/spyshield/alerts/nope/read", Value::Null), (404, json!({ "detail": "alert not found" })));
    // An API key cannot erase an account's data.
    assert_eq!(h.key(FREE, "POST", "/spyshield/account/delete", Value::Null), (401, json!({ "detail": "sign in to delete your data" })));
    // HEAD is routed as GET but asks for write access, which these keys hold: no body is lost here.
    assert_eq!(h.send("HEAD", "/spyshield/me", &[("x-api-key", FREE)], "").status, 200);
}

#[test]
fn scans_are_rate_limited_per_account() {
    let h = Harness::new(Service::Consumer);
    for _ in 0..30 {
        assert_eq!(h.key(PRO, "POST", "/spyshield/scans", clean()).0, 200);
    }
    assert_eq!(h.key(PRO, "POST", "/spyshield/scans", clean()), (429, json!({ "detail": "too many scans, try again later" })));
    assert_eq!(h.key(FREE, "POST", "/spyshield/scans", clean()).0, 200);
}

#[test]
fn fleet_enrollment_scan_and_delivery() {
    for service in [Service::Consumer, Service::Business] {
        let h = Harness::new(service);
        h.host.net.secops.set(Some(200));
        h.host.net.route("https://hooks.example.com/", 204, "");
        let refusal = json!({ "detail": "fleet enrollment is part of Basyrix Shield for business" });
        assert_eq!(h.key(PRO, "GET", "/spyshield/enrollments", Value::Null), (403, refusal.clone()));
        assert_eq!(h.key(PRO, "POST", "/spyshield/enrollments", json!({ "label": "x" })), (403, refusal));

        assert_eq!(h.key(BUSINESS, "POST", "/spyshield/enrollments", json!({})).0, 400);
        assert_eq!(h.key(BUSINESS, "POST", "/spyshield/enrollments", json!({ "label": "x".repeat(129) })).0, 400);
        assert_eq!(
            h.key(BUSINESS, "POST", "/spyshield/enrollments", json!({ "label": "x", "webhook_url": "https://10.0.0.5/" })),
            (400, json!({ "detail": "webhook_url must be a public https URL" }))
        );
        let (code, created) = h.key(
            BUSINESS,
            "POST",
            "/spyshield/enrollments",
            json!({ "label": "  Exec phones ", "webhook_url": "https://hooks.example.com/shield" }),
        );
        assert_eq!(code, 201, "{created}");
        assert_eq!((created["label"].as_str(), created["forward_secops"].as_bool()), (Some("Exec phones"), Some(true)));
        let (id, code, secret) =
            (created["id"].as_str().unwrap(), created["code"].as_str().unwrap(), created["webhook_secret"].as_str().unwrap());
        assert!(secret.starts_with("ss_whs_"));

        // The list never shows the code or the secret, and another tenant sees nothing.
        let (_, list) = h.key(BUSINESS, "GET", "/spyshield/enrollments", Value::Null);
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert!(!list.to_string().contains(code) && !list.to_string().contains(secret));
        assert_eq!(h.key(OTHER_BUSINESS, "GET", "/spyshield/enrollments", Value::Null).1, json!([]));

        // A device submits with the code and no account.
        let unknown = h.send("POST", "/spyshield/scans", &[("x-spyshield-enrollment", "wrong")], &infected().to_string());
        assert_eq!(parsed(&unknown), (401, json!({ "detail": "unknown or revoked enrollment code" })));
        let (status, scan) = parsed(&h.send("POST", "/spyshield/scans", &[("x-spyshield-enrollment", code)], &infected().to_string()));
        assert_eq!(status, 200, "{scan}");
        assert_eq!((scan["verdict"].as_str(), scan["plan"].as_str()), (Some("compromised"), Some("enterprise")));
        // The enrollment's label stands in for a device that sent none.
        assert_eq!(scan["device"]["label"], "Exec phones");

        // Both destinations got it, the webhook signed, and each outcome is on record.
        let secops = h.host.net.secops_sent.borrow().clone();
        assert_eq!(secops.len(), 1);
        assert_eq!(secops[0].0, "/ingest/torq/dashboard-event");
        assert!(secops[0].1.contains("Basyrix Shield: Pegasus on Exec phones"));
        let sent = h.host.net.sent.borrow().clone();
        assert_eq!((sent.len(), sent[0].url.as_str()), (1, "https://hooks.example.com/shield"));
        let signature = &sent[0].headers.iter().find(|(name, _)| name == "x-spyshield-signature").unwrap().1;
        assert!(signature.starts_with("sha256=") && signature.len() == 71);
        assert!(sent[0].body.as_deref().unwrap().starts_with(r#"{"type":"spyshield.scan","scan":{"id":"scan_"#));
        let (_, list) = h.key(BUSINESS, "GET", "/spyshield/enrollments", Value::Null);
        assert_eq!(list[0]["delivery"]["secops"]["ok"], true, "{list}");
        assert_eq!(list[0]["delivery"]["webhook"]["detail"], "Delivered to hooks.example.com");

        // The fleet's scans are the tenant's: the business sees them, with the device label.
        if service == Service::Consumer {
            assert_eq!(h.key(BUSINESS, "GET", "/spyshield/scans", Value::Null).1.as_array().unwrap().len(), 1);
        }
        let (status, eye) = h.key(BUSINESS, "GET", "/spyshield/godseye?days=7", Value::Null);
        assert_eq!((status, eye["scope"].as_str(), eye["window_days"].as_u64()), (200, Some("tenant"), Some(7)));
        assert_eq!((eye["totals"]["compromised"].as_u64(), eye["countries"][0]["country"].as_str()), (Some(1), Some("GB")));
        assert_eq!(eye["families"], json!([{ "family": "Pegasus", "hits": 1 }]));
        assert_eq!(eye["recent"][0]["device"], "Exec phones");
        // The operator's view is global and carries no device.
        let (_, global) = h.key(ADMIN, "GET", "/spyshield/godseye", Value::Null);
        assert_eq!((global["scope"].as_str(), global["window_days"].as_u64()), (Some("global"), Some(30)));
        assert!(global["recent"][0].get("device").is_none());
        assert_eq!(h.key(ADMIN, "GET", "/spyshield/godseye?scope=tenant", Value::Null).1["totals"]["scans"], 0);
        assert_eq!(h.key(PRO, "GET", "/spyshield/godseye", Value::Null).0, 403);

        // Testing the destinations on demand.
        assert_eq!(h.key(OTHER_BUSINESS, "POST", &format!("/spyshield/enrollments/{id}/test"), Value::Null).0, 404);
        let (status, tested) = h.key(BUSINESS, "POST", &format!("/spyshield/enrollments/{id}/test"), Value::Null);
        assert_eq!(status, 200);
        assert_eq!(tested["secops"], json!({ "ok": true, "status": 200, "detail": "SecOps accepted the link" }));
        assert_eq!(tested["webhook"]["status"], 204);
        assert_eq!(h.host.net.secops_sent.borrow()[1], ("/ingest/torq/verify".to_owned(), "{}".to_owned()));

        // Revoking ends the code.
        assert_eq!(h.key(OTHER_BUSINESS, "DELETE", &format!("/spyshield/enrollments/{id}"), Value::Null).0, 404);
        assert_eq!(h.key(BUSINESS, "DELETE", &format!("/spyshield/enrollments/{id}"), Value::Null), (200, json!({ "revoked": true })));
        assert_eq!(h.send("POST", "/spyshield/scans", &[("x-spyshield-enrollment", code)], &infected().to_string()).status, 401);
        assert_eq!(h.key(BUSINESS, "POST", &format!("/spyshield/enrollments/{id}/test"), Value::Null).0, 404);
    }
}

#[test]
fn a_broken_destination_is_recorded_not_fatal() {
    let h = Harness::new(Service::Business);
    h.host.net.fail("https://hooks.example.com/", "connection refused");
    let (_, created) =
        h.key(BUSINESS, "POST", "/spyshield/enrollments", json!({ "label": "Fleet", "webhook_url": "https://hooks.example.com/x" }));
    let code = created["code"].as_str().unwrap();
    assert_eq!(h.send("POST", "/spyshield/scans", &[("x-spyshield-enrollment", code)], &infected().to_string()).status, 200);
    let (_, list) = h.key(BUSINESS, "GET", "/spyshield/enrollments", Value::Null);
    assert_eq!(list[0]["delivery"]["secops"]["detail"], "SecOps forwarding is not configured on this Worker");
    assert_eq!(
        list[0]["delivery"]["webhook"],
        json!({ "ok": false, "status": null, "detail": "Could not reach hooks.example.com", "kind": "scan", "at": list[0]["delivery"]["webhook"]["at"], "last_ok_at": null, "fail_streak": 1 })
    );
}

#[test]
fn enterprise_account_scans_reach_secops() {
    let h = Harness::new(Service::Consumer);
    h.host.net.secops.set(Some(200));
    assert_eq!(h.key(BUSINESS, "POST", "/spyshield/scans", clean()).0, 200);
    assert!(h.host.net.secops_sent.borrow().is_empty());
    assert_eq!(h.key(BUSINESS, "POST", "/spyshield/scans", infected()).0, 200);
    assert_eq!(h.host.net.secops_sent.borrow().len(), 1);
}

#[test]
fn admin_feeds_refresh_and_retrohunt() {
    let h = Harness::new(Service::Consumer);
    for (method, path) in [("GET", "/spyshield/feeds"), ("POST", "/spyshield/feeds/refresh"), ("POST", "/spyshield/retrohunt")] {
        assert_eq!(h.key(BUSINESS, method, path, Value::Null), (403, json!({ "detail": "admin only" })));
    }
    let (code, feeds) = h.key(ADMIN, "GET", "/spyshield/feeds", Value::Null);
    assert_eq!(code, 200);
    let before = feeds["indicators"].as_u64().unwrap();

    // A scan that is clean today.
    let quiet =
        json!({ "platform": "android", "source": "android_app", "device": {}, "artifacts": { "domains": ["brand-new-c2.example"] } });
    let (_, scan) = h.key(PRO, "POST", "/spyshield/scans", quiet);
    assert_ne!(scan["verdict"], "compromised");

    // One feed publishes that domain; every other upstream is down (404).
    let bundle = json!({ "objects": [
        { "type": "malware", "id": "m1", "name": "Predator" },
        { "type": "indicator", "id": "i1", "pattern": "[domain-name:value='brand-new-c2.example']" },
        { "type": "relationship", "id": "r1", "relationship_type": "indicates", "source_ref": "i1", "target_ref": "m1" },
    ] });
    let predator = spyshield_api::catalog::feeds().iter().find(|f| f.id == "predator").expect("predator feed").url.clone();
    h.host.net.route(&predator, 200, &bundle.to_string());
    let (code, report) = h.key(ADMIN, "POST", "/spyshield/feeds/refresh?feed=predator", Value::Null);
    assert_eq!(
        (code, report["refreshed"].clone(), report["failed"].clone()),
        (200, json!([{ "id": "predator", "indicators": 1 }]), json!([]))
    );
    let (_, report) = h.key(ADMIN, "POST", "/spyshield/feeds/refresh", Value::Null);
    assert_eq!(report["refreshed"].as_array().unwrap().len(), 1);
    assert!(report["failed"].as_array().unwrap().iter().all(|f| f["error"] == "HTTP 404"));
    let (_, report) = h.key(ADMIN, "POST", "/spyshield/feeds/refresh?feed=malware", Value::Null);
    assert_eq!((report["failed"].as_array().unwrap().len(), report["purged"].as_u64()), (3, Some(0)));
    assert_ne!(h.key(ADMIN, "GET", "/spyshield/feeds", Value::Null).1["indicators"].as_u64().unwrap(), before);

    // The old scan now matches, once, and its owner is told.
    let (code, hunt) = h.key(ADMIN, "POST", "/spyshield/retrohunt", Value::Null);
    assert_eq!((code, hunt["checked"].as_u64(), hunt["new_hits"][0]["verdict"].as_str()), (200, Some(1), Some("compromised")), "{hunt}");
    assert_eq!(h.key(ADMIN, "POST", "/spyshield/retrohunt", Value::Null).1["new_hits"], json!([]));
    let (_, alerts) = h.key(PRO, "GET", "/spyshield/alerts", Value::Null);
    assert_eq!(alerts[0]["title"], "A past scan now matches known spyware or malware");
    let alert = alerts[0]["id"].as_str().unwrap();
    assert_eq!(h.key(PRO, "POST", &format!("/spyshield/alerts/{alert}/read"), Value::Null), (200, json!({ "read": true })));
    assert_eq!(h.key(PRO, "GET", &format!("/spyshield/scans/{}", scan["id"].as_str().unwrap()), Value::Null).1["verdict"], "compromised");
}

#[test]
fn family_shield_consent_sharing_and_safety() {
    let mut h = Harness::new(Service::Consumer);
    let (ana, ben) = (h.sign_in("ana", &["spyshield"]), h.sign_in("ben", &["spyshield"]));
    let fam = "/spyshield/family";

    // API keys never reach it, and an unauthenticated OPTIONS meets the gate's missing identity.
    assert_eq!(
        h.key(PRO, "GET", &format!("{fam}/circles"), Value::Null),
        (401, json!({ "detail": "sign in to use Family Shield (API keys cannot reach it)" }))
    );
    assert!(h.send("OPTIONS", &format!("{fam}/circles"), &[], "").fault.is_some());
    assert_eq!(h.cookie(&ana, "GET", &format!("{fam}/nope"), Value::Null).0, 404);

    assert_eq!(h.cookie(&ana, "POST", &format!("{fam}/circles"), json!({})).0, 400);
    let (code, circle) = h.cookie(&ana, "POST", &format!("{fam}/circles"), json!({ "name": " Home\u{7}  base ", "display_name": "Ana" }));
    assert_eq!((code, circle["name"].as_str(), circle["role"].as_str()), (201, Some("Home base"), Some("guardian")));
    let id = circle["id"].as_str().unwrap();
    assert_eq!(h.cookie(&ana, "POST", &format!("{fam}/circles"), json!({ "name": "Second" })).0, 409);
    // A circle a person is not in does not exist for them.
    assert_eq!(h.cookie(&ben, "GET", &format!("{fam}/circles/{id}/map"), Value::Null), (404, json!({ "detail": "no such circle" })));

    // Joining takes a single-use code and explicit consent.
    let (code, invite) = h.cookie(&ana, "POST", &format!("{fam}/circles/{id}/invites"), Value::Null);
    assert_eq!(code, 201);
    let invite_code = invite["code"].as_str().unwrap();
    assert_eq!(invite_code.len(), 8);
    let accept = format!("{fam}/invites/accept");
    assert_eq!(h.cookie(&ben, "POST", &accept, json!({ "code": invite_code, "display_name": "Ben" })).0, 400);
    assert_eq!(h.cookie(&ben, "POST", &accept, json!({ "code": "ZZZZZZZZ", "display_name": "Ben", "consent": true })).0, 404);
    let (code, joined) =
        h.cookie(&ben, "POST", &accept, json!({ "code": invite_code.to_lowercase(), "display_name": "Ben", "consent": true }));
    assert_eq!((code, joined["role"].as_str(), joined["sharing"].as_bool()), (201, Some("member"), Some(false)));
    assert_eq!(h.cookie(&ben, "POST", &accept, json!({ "code": invite_code, "display_name": "Ben", "consent": true })).0, 404);
    // A member is not a guardian.
    assert_eq!(
        h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/invites"), Value::Null),
        (403, json!({ "detail": "only a guardian can do this" }))
    );

    // Joining does not start sharing: a location is refused and nothing is stored.
    assert_eq!(h.cookie(&ben, "POST", &format!("{fam}/location"), json!({ "lat": 51.5, "lon": -0.12 })).0, 409);
    assert_eq!(h.cookie(&ben, "POST", &format!("{fam}/location"), json!({ "lat": 91, "lon": 0 })).0, 400);
    let (code, place) = h.cookie(
        &ana,
        "POST",
        &format!("{fam}/circles/{id}/places"),
        json!({ "name": "School", "lat": 51.5, "lon": -0.12, "radius_m": 150.4 }),
    );
    assert_eq!((code, place["radius_m"].as_u64()), (201, Some(150)));
    assert_eq!(h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/me/sharing"), json!({ "enabled": "yes" })).0, 400);
    assert_eq!(
        h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/me/sharing"), json!({ "enabled": true, "duration_minutes": 60 })).0,
        409
    );
    let (_, visibility) = h.cookie(&ben, "GET", &format!("{fam}/me/visibility"), Value::Null);
    assert_eq!(visibility["circles"][0]["can_see_my_location"], json!([]));
    seed_legacy_location(&h);
    let (_, map) = h.cookie(&ana, "GET", &format!("{fam}/circles/{id}/map"), Value::Null);
    assert_map_frozen(&map);
    assert!(!map.to_string().contains("\"ben\""));

    assert_eq!(h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/me/protection-sharing"), json!({ "enabled": true })).0, 200);
    assert_eq!(h.cookie(&ben, "POST", "/spyshield/scans", infected()).0, 200);

    // SOS and its acknowledgement.
    let (code, sos) = h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/sos"), json!({ "note": "help" }));
    assert_eq!((code, sos["shared_position"].as_bool()), (201, Some(false)));
    let sos_id = sos["id"].as_str().unwrap();
    assert_eq!(
        h.cookie(&ana, "POST", &format!("{fam}/circles/{id}/events/{sos_id}/ack"), Value::Null),
        (200, json!({ "acknowledged": true }))
    );
    assert_eq!(h.cookie(&ana, "POST", &format!("{fam}/circles/{id}/events/{sos_id}/ack"), Value::Null).0, 404);
    assert_eq!(h.cookie(&ana, "POST", &format!("{fam}/circles/{id}/checkin"), json!({})).0, 201);
    let (_, feed) = h.cookie(&ana, "GET", &format!("{fam}/circles/{id}/events?limit=100"), Value::Null);
    let kinds: Vec<&str> = feed["events"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
    for kind in ["joined", "protection_alert", "sos", "checkin"] {
        assert!(kinds.contains(&kind), "{kind} missing from {kinds:?}");
    }
    let sos_event = feed["events"].as_array().unwrap().iter().find(|e| e["kind"] == "sos").unwrap();
    assert_eq!(
        (sos_event["acknowledged"].as_bool(), sos_event["lat"].as_f64(), sos_event["detail"].as_str()),
        (Some(true), None, Some("help"))
    );
    assert_eq!(h.cookie(&ana, "GET", &format!("{fam}/circles/{id}/events?limit=1"), Value::Null).1["events"].as_array().unwrap().len(), 1);

    // Erasing: the location goes at once.
    assert_eq!(h.cookie(&ben, "DELETE", &format!("{fam}/me/location"), Value::Null), (200, json!({ "erased": true })));
    let stored = block_on(basyrix_http::Db::all(&h.host.db, "SELECT * FROM family_locations", &[])).unwrap();
    assert!(stored.is_empty());

    // A guardian can remove a member but not themselves; the last person leaving ends the circle.
    let (_, circles) = h.cookie(&ana, "GET", &format!("{fam}/circles"), Value::Null);
    let members = circles["circles"][0]["members"].as_array().unwrap();
    let (ana_member, ben_member) = (members[0]["member_id"].as_str().unwrap(), members[1]["member_id"].as_str().unwrap());
    assert_eq!(h.cookie(&ana, "DELETE", &format!("{fam}/circles/{id}/members/{ana_member}"), Value::Null).0, 400);
    assert_eq!(
        h.cookie(&ana, "DELETE", &format!("{fam}/circles/{id}/places/{}", place["id"].as_str().unwrap()), Value::Null),
        (200, json!({ "deleted": true }))
    );
    assert_eq!(
        h.cookie(&ana, "DELETE", &format!("{fam}/circles/{id}/members/{ben_member}"), Value::Null),
        (200, json!({ "removed": true }))
    );
    assert_eq!(h.cookie(&ben, "GET", &format!("{fam}/circles"), Value::Null).1, json!({ "circles": [] }));
    // Deleting the account takes the circle with it.
    let (code, deleted) = h.cookie(&ana, "POST", "/spyshield/account/delete", Value::Null);
    assert_eq!((code, deleted), (200, json!({ "deleted": { "scans": 0, "alerts": 0, "circles_left": 1 } })));
    let circles = block_on(basyrix_http::Db::all(&h.host.db, "SELECT * FROM family_circles", &[])).unwrap();
    assert!(circles.is_empty());
}

fn rows(h: &Harness, sql: &str) -> Vec<Value> {
    block_on(basyrix_http::Db::all(&h.host.db, sql, &[])).unwrap().iter().map(|row| serde_json::from_str(&row.to_json()).unwrap()).collect()
}

const MINUTE: f64 = 60_000.0;
const HOUR: f64 = 60.0 * MINUTE;
const DAY: f64 = 24.0 * HOUR;

/// Ana's circle with Ben in it: `(harness, ana, ben, circle id)`.
fn household() -> (Harness, String, String, String) {
    let mut h = Harness::new(Service::Consumer);
    let (ana, ben) = (h.sign_in("ana", &["spyshield"]), h.sign_in("ben", &["spyshield"]));
    let (_, circle) = h.cookie(&ana, "POST", "/spyshield/family/circles", json!({ "name": "Home", "display_name": "Ana" }));
    let id = circle["id"].as_str().unwrap().to_owned();
    let (_, invite) = h.cookie(&ana, "POST", &format!("/spyshield/family/circles/{id}/invites"), Value::Null);
    let joined = h.cookie(
        &ben,
        "POST",
        "/spyshield/family/invites/accept",
        json!({ "code": invite["code"], "display_name": "Ben", "consent": true }),
    );
    assert_eq!(joined.0, 201);
    (h, ana, ben, id)
}

#[test]
fn family_native_safety_contract_has_no_gps_and_no_coordinate_disclosure() {
    let (h, ana, ben, id) = household();
    let fam = "/spyshield/family";
    let capability = h.send("GET", &format!("{fam}/location-capability"), &[("cookie", &ana)], "");
    assert_eq!(parsed(&capability), (200, json!({ "enabled": false, "safetyVersion": 1 })));
    assert_eq!(capability.headers, vec![("cache-control", "no-store".to_owned()), ("x-content-type-options", "nosniff".to_owned())]);
    assert_eq!(h.send("GET", &format!("{fam}/location-capability"), &[], "").headers.len(), 0, "account-auth gate runs first");
    let preflight = h.send("OPTIONS", &format!("{fam}/circles"), &[("origin", "https://outside.example")], "");
    assert_eq!(preflight.status, 403);
    assert_eq!(preflight.headers.len(), 2);

    assert_eq!(
        h.cookie(&ana, "POST", &format!("{fam}/circles/{id}/places"), json!({ "name": "Fixture", "lat": 3, "lon": 4, "radius_m": 100 })).0,
        201
    );
    assert_eq!(h.cookie(&ana, "GET", &format!("{fam}/circles?view=safety"), Value::Null).1["circles"][0]["places"], json!([]));
    assert_eq!(h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/me/sharing"), json!({ "enabled": true, "duration_minutes": 5 })).0, 409);
    seed_legacy_location(&h);

    for kind in ["arrived", "left", "low_battery", "sos"] {
        block_on(basyrix_http::Db::run(
            &h.host.db,
            "INSERT INTO family_events(id,circle_id,subject,who,kind,detail,lat,lon,created_at) VALUES(?,?,'ben','Ben',?,'synthetic',0,0,?)",
            &[
                basyrix_http::Bind::text(format!("old-{kind}")),
                basyrix_http::Bind::text(id.clone()),
                basyrix_http::Bind::text(kind),
                basyrix_http::Bind::text(basyrix_http::Runtime::now_iso(&h.host.js)),
            ],
        )).unwrap();
    }

    let sos_path = format!("{fam}/circles/{id}/sos");
    let body = json!({ "include_location": false, "lat": 5, "lon": 6 }).to_string();
    for (origin, site) in [("https://outside.example", "cross-site"), ("https://basyrix.com", "same-site"), ("null", "cross-site")] {
        let blocked = h.send("POST", &sos_path, &[("cookie", &ben), ("origin", origin), ("sec-fetch-site", site)], &body);
        assert_eq!(parsed(&blocked), (403, json!({ "detail": "Family mutations must originate from Shield" })));
    }
    let safe = h.send("POST", &sos_path, &[("cookie", &ben), ("origin", "https://spyshield.basyrix.com")], &body);
    assert_eq!(safe.status, 201);
    assert_eq!(parsed(&safe).1["shared_position"], false);
    let (_, legacy) = h.cookie(&ben, "POST", &sos_path, json!({ "lat": 3, "lon": 4 }));
    assert_eq!(legacy["shared_position"], false, "legacy coordinates are refused");
    let events = h.cookie(&ana, "GET", &format!("{fam}/circles/{id}/events?view=safety"), Value::Null).1;
    let events = events["events"].as_array().unwrap();
    assert_eq!(events.iter().filter(|e| e["kind"] == "sos").count(), 3);
    assert!(events.iter().all(|e| e.get("lat").is_none() && e.get("lon").is_none()));
    let legacy_feed = h.cookie(&ana, "GET", &format!("{fam}/circles/{id}/events"), Value::Null).1;
    assert_eq!(legacy_feed["events"], json!(events));
    assert!(events.iter().all(|e| !["arrived", "left", "low_battery"].contains(&e["kind"].as_str().unwrap())));
}

#[test]
fn family_invites_expire_and_are_stored_only_as_a_hash() {
    let mut h = Harness::new(Service::Consumer);
    let (ana, ben) = (h.sign_in("ana", &["spyshield"]), h.sign_in("ben", &["spyshield"]));
    let (_, circle) = h.cookie(&ana, "POST", "/spyshield/family/circles", json!({ "name": "Home" }));
    let id = circle["id"].as_str().unwrap();
    let (_, invite) = h.cookie(&ana, "POST", &format!("/spyshield/family/circles/{id}/invites"), Value::Null);
    let code = invite["code"].as_str().unwrap();
    assert!(!rows(&h, "SELECT * FROM family_invites")[0].to_string().contains(code));
    h.host.js.rt.advance(49.0 * HOUR);
    let accept = json!({ "code": code, "display_name": "Ben", "consent": true });
    assert_eq!(
        h.cookie(&ben, "POST", "/spyshield/family/invites/accept", accept.clone()),
        (404, json!({ "detail": "that invite is not valid" }))
    );
    // Guessing is rate limited: ten attempts an hour.
    for _ in 0..9 {
        assert_eq!(h.cookie(&ben, "POST", "/spyshield/family/invites/accept", accept.clone()).0, 404);
    }
    assert_eq!(h.cookie(&ben, "POST", "/spyshield/family/invites/accept", accept).0, 429);
    // A circle is full at ten people, counting invites still open (the expired one was purged).
    for n in 0..9 {
        assert_eq!(h.cookie(&ana, "POST", &format!("/spyshield/family/circles/{id}/invites"), Value::Null).0, 201, "invite {n}");
    }
    h.host.js.rt.advance(HOUR);
    assert_eq!(
        h.cookie(&ana, "POST", &format!("/spyshield/family/circles/{id}/invites"), Value::Null),
        (409, json!({ "detail": "the circle is full" }))
    );
}

#[test]
fn family_legacy_fix_stays_hidden_and_explicit_delete_still_erases() {
    let (mut h, ana, ben, id) = household();
    let fam = "/spyshield/family";
    let map = format!("{fam}/circles/{id}/map");
    seed_legacy_location(&h);
    let new_member = h.sign_in("new-member", &["spyshield"]);
    let (_, invite) = h.cookie(&ana, "POST", &format!("{fam}/circles/{id}/invites"), Value::Null);
    assert_eq!(
        h.cookie(
            &new_member,
            "POST",
            &format!("{fam}/invites/accept"),
            json!({ "code": invite["code"], "display_name": "New", "consent": true })
        )
        .0,
        201
    );
    for viewer in [&ana, &ben, &new_member] {
        let (status, value) = h.cookie(viewer, "GET", &map, Value::Null);
        assert_eq!(status, 200);
        assert_map_frozen(&value);
    }
    assert_eq!(rows(&h, "SELECT * FROM family_locations").len(), 1);
    h.host.js.rt.advance(8.0 * DAY);
    assert_map_frozen(&h.cookie(&ana, "GET", &map, Value::Null).1);
    assert!(rows(&h, "SELECT * FROM family_locations").is_empty());
    seed_legacy_location(&h);
    assert_eq!(h.cookie(&ben, "DELETE", &format!("{fam}/me/location"), Value::Null).0, 200);
    assert!(rows(&h, "SELECT * FROM family_locations").is_empty());
}

#[test]
fn family_device_history_erasure_is_subject_scoped_and_retention_runs_without_reads() {
    let (h, ana, ben, id) = household();
    let fam = "/spyshield/family";
    seed_legacy_location(&h);
    let run = |sql: &str| block_on(basyrix_http::Db::run(&h.host.db, sql, &[])).unwrap();
    run("INSERT INTO family_events(id,circle_id,subject,who,kind,detail,lat,lon,created_at) SELECT 'ben-sos',circle_id,subject,'Ben','sos','fixture',0,0,joined_at FROM family_members WHERE subject='ben'");
    run("INSERT INTO family_events(id,circle_id,subject,who,kind,detail,lat,lon,created_at) SELECT 'ana-sos',circle_id,subject,'Ana','sos','fixture',0,0,joined_at FROM family_members WHERE subject='ana'");
    run("INSERT INTO family_events(id,circle_id,subject,who,kind,detail,lat,lon,created_at) SELECT 'ben-arrived',circle_id,subject,'Ben','arrived','fixture',0,0,joined_at FROM family_members WHERE subject='ben'");
    assert_eq!(h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/checkin"), json!({"note": "Safe"})).0, 201);
    assert_eq!(
        h.cookie(&ana, "POST", &format!("{fam}/circles/{id}/places"), json!({"name":"Fixture","lat":0,"lon":0,"radius_m":100})).0,
        201
    );
    assert_eq!(h.cookie(&ben, "DELETE", &format!("{fam}/me/location"), Value::Null).0, 200);
    assert!(rows(&h, "SELECT id FROM family_events WHERE subject='ben' AND lat IS NOT NULL").is_empty());
    assert!(rows(&h, "SELECT id FROM family_events WHERE id='ben-arrived'").is_empty());
    assert_eq!(rows(&h, "SELECT id FROM family_events WHERE id='ana-sos' AND lat IS NOT NULL").len(), 1);
    assert_eq!(rows(&h, "SELECT id FROM family_places").len(), 1);
    assert_eq!(rows(&h, "SELECT id FROM family_events WHERE id='ben-sos' AND detail='fixture'").len(), 1);
    assert_eq!(rows(&h, "SELECT id FROM family_events WHERE kind='checkin' AND detail='Safe'").len(), 1);
    assert_eq!(h.cookie(&ana, "POST", &format!("{fam}/circles/{id}/events/ben-sos/ack"), Value::Null).0, 200);
    seed_legacy_location(&h);
    run("INSERT INTO family_place_state(place_id,subject,inside) SELECT id,'ben',1 FROM family_places");
    h.host.js.rt.advance(8.0 * DAY);
    block_on(spyshield_api::family::expire_family_data(&h.host)).unwrap();
    assert!(rows(&h, "SELECT subject FROM family_locations").is_empty());
    assert!(rows(&h, "SELECT subject FROM family_place_state").is_empty());
    assert_eq!(rows(&h, "SELECT id FROM family_events WHERE id='ben-sos'").len(), 1);
    h.host.js.rt.advance(23.0 * DAY);
    block_on(spyshield_api::family::expire_family_data(&h.host)).unwrap();
    assert!(rows(&h, "SELECT id FROM family_events").is_empty());
    assert_eq!(rows(&h, "SELECT id FROM family_places").len(), 1);
}

#[test]
fn family_membership_epoch_review_invalidates_legacy_sharing_only_in_affected_circle() {
    let (mut h, ana, ben, id) = household();
    let fam = "/spyshield/family";
    let review = format!("{fam}/circles/{id}/consent-review");
    let other = h.sign_in("other", &["spyshield"]);
    let (_, other_circle) = h.cookie(&other, "POST", &format!("{fam}/circles"), json!({ "name": "Other" }));
    let other_id = other_circle["id"].as_str().unwrap();
    block_on(basyrix_http::Db::run(&h.host.db, "UPDATE family_members SET sharing=1 WHERE subject IN ('ben','other')", &[])).unwrap();
    let (status, original) = h.cookie(&ana, "GET", &review, Value::Null);
    assert_eq!(status, 200);
    assert_eq!(original["enabled"], false);
    assert_eq!(original["requires_verified_consent"], true);
    assert_eq!(original["candidates"][0]["display_name"], "Ben");
    assert_eq!(h.cookie(&other, "GET", &review, Value::Null).0, 404);
    let new_member = h.sign_in("new", &["spyshield"]);
    let (_, invite) = h.cookie(&ana, "POST", &format!("{fam}/circles/{id}/invites"), Value::Null);
    assert_eq!(
        h.cookie(
            &new_member,
            "POST",
            &format!("{fam}/invites/accept"),
            json!({ "code": invite["code"], "display_name": "New", "consent": true })
        )
        .0,
        201
    );
    let (_, joined) = h.cookie(&ana, "GET", &review, Value::Null);
    assert!(joined["membership_epoch"].as_u64().unwrap() > original["membership_epoch"].as_u64().unwrap());
    assert_eq!(joined["candidates"].as_array().unwrap().len(), 2);
    let selection = json!([original["candidates"][0]["member_id"]]);
    assert_eq!(
        h.cookie(
            &ana,
            "POST",
            &review,
            json!({ "adult_self_attested": true, "membership_epoch": original["membership_epoch"], "audience": selection })
        )
        .0,
        409
    );
    let reviewed = h.cookie(
        &ana,
        "POST",
        &review,
        json!({ "adult_self_attested": true, "membership_epoch": joined["membership_epoch"], "audience": selection }),
    );
    assert_eq!(
        reviewed,
        (
            200,
            json!({ "membership_epoch": joined["membership_epoch"], "reviewed": original["candidates"], "enabled": false, "requires_verified_consent": true })
        )
    );
    assert_eq!(rows(&h, "SELECT sharing FROM family_members WHERE subject='ben'")[0]["sharing"], 0);
    assert_eq!(rows(&h, "SELECT sharing FROM family_members WHERE subject='other'")[0]["sharing"], 1);
    assert_eq!(
        h.cookie(
            &ben,
            "POST",
            &format!("{fam}/circles/{id}/me/sharing"),
            json!({ "enabled": true, "membership_epoch": original["membership_epoch"], "audience": original["candidates"] })
        )
        .0,
        409
    );
    assert_eq!(h.cookie(&new_member, "DELETE", &format!("{fam}/circles/{id}/me"), Value::Null).0, 200);
    let (_, left) = h.cookie(&ana, "GET", &review, Value::Null);
    assert!(left["membership_epoch"].as_u64().unwrap() > joined["membership_epoch"].as_u64().unwrap());
    assert_eq!(left["candidates"], original["candidates"]);
    assert_eq!(h.cookie(&new_member, "GET", &review, Value::Null).0, 404);
    assert_eq!(h.cookie(&other, "GET", &format!("{fam}/circles/{other_id}/consent-review"), Value::Null).0, 200);
}

fn seed_legacy_location(h: &Harness) {
    block_on(basyrix_http::Db::run(&h.host.db, "UPDATE family_members SET sharing=1 WHERE subject='ben'", &[])).unwrap();
    block_on(basyrix_http::Db::run(
        &h.host.db,
        "INSERT INTO family_locations(subject,lat,lon,accuracy,battery,recorded_at) VALUES('ben',0,0,25,80,?)",
        &[basyrix_http::Bind::text(basyrix_http::Runtime::now_iso(&h.host.js))],
    ))
    .unwrap();
}

fn assert_map_frozen(value: &Value) {
    for member in value["members"].as_array().unwrap() {
        assert_eq!(member["sharing"], false);
        for field in ["lat", "lon", "accuracy", "last_seen", "battery", "stale"] {
            assert!(member.get(field).is_none());
        }
    }
}

#[test]
fn family_limits_sos_and_guardian_handover() {
    let (h, ana, ben, id) = household();
    let fam = "/spyshield/family";
    // An SOS carries the position the person chose to send, even when they share nothing.
    let (code, sos) = h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/sos"), json!({ "lat": 48.85, "lon": 2.35 }));
    assert_eq!((code, sos["shared_position"].as_bool()), (201, Some(false)));
    assert_eq!(h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/sos"), json!({})).1["shared_position"], false);
    assert_eq!(h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/sos"), json!({})).0, 201);
    assert_eq!(
        h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/sos"), json!({})),
        (429, json!({ "detail": "SOS already sent a moment ago" }))
    );
    assert!(rows(&h, "SELECT * FROM family_locations").is_empty(), "an SOS stores no location");

    // Legacy devices cannot enable or send coordinates.
    assert_eq!(h.cookie(&ben, "POST", &format!("{fam}/circles/{id}/me/sharing"), json!({ "enabled": true })).0, 409);
    assert_eq!(h.cookie(&ben, "POST", &format!("{fam}/location"), json!({ "lat": 0, "lon": 0 })).0, 409);

    // The last guardian leaving hands the circle to the longest-standing member; their location
    // and place state go with a person who leaves; the last person out ends the circle.
    assert_eq!(h.cookie(&ana, "DELETE", &format!("{fam}/circles/{id}/me"), Value::Null), (200, json!({ "left": true })));
    assert_eq!(h.cookie(&ben, "GET", &format!("{fam}/circles"), Value::Null).1["circles"][0]["my_role"], "guardian");
    assert_eq!(h.cookie(&ben, "DELETE", &format!("{fam}/circles/{id}/me"), Value::Null).0, 200);
    for table in ["family_circles", "family_members", "family_locations", "family_events", "family_place_state"] {
        assert!(rows(&h, &format!("SELECT * FROM {table}")).is_empty(), "{table}");
    }
}

#[test]
fn malware_feeds_the_daily_cron_and_retrohunt_deliveries() {
    use spyshield_api::malware::MALWARE_SOURCES;
    let h = Harness::new(Service::Consumer);
    h.host.net.secops.set(Some(200));
    h.host.net.route("https://hooks.example.com/", 200, "");
    let sha = "ab".repeat(32);
    let bazaar =
        format!("# comment\n\"2026-01-01 00:00:00\",\"{sha}\",\"m\",\"s\",\"rep\",\"app.apk\",\"apk\",\"application/zip\",\"SpyNote\"\n");
    let threatfox =
        json!({ "1": [{ "ioc_value": "bad-c2.example", "ioc_type": "domain", "malware_printable": "Stealer", "confidence_level": 100 }] });
    h.host.net.route(MALWARE_SOURCES[0].url, 200, &bazaar);
    h.host.net.route(MALWARE_SOURCES[1].url, 200, &threatfox.to_string());
    h.host.net.fail(MALWARE_SOURCES[2].url, "connection reset");

    // A fleet device that is clean today.
    let (_, created) =
        h.key(BUSINESS, "POST", "/spyshield/enrollments", json!({ "label": "Fleet", "webhook_url": "https://hooks.example.com/x" }));
    let quiet =
        json!({ "platform": "android", "source": "android_app", "device": {}, "artifacts": { "domains": ["brand-new-c2.example"] } });
    let device = [("x-spyshield-enrollment", created["code"].as_str().unwrap())];
    assert_eq!(parsed(&h.send("POST", "/spyshield/scans", &device, &quiet.to_string())).1["verdict"], "clean");
    assert!(h.host.net.sent.borrow().is_empty() && h.host.net.secops_sent.borrow().is_empty());

    // One feed failing never blocks the others.
    let (_, report) = h.key(ADMIN, "POST", "/spyshield/feeds/refresh?feed=malware", Value::Null);
    assert_eq!(report["refreshed"], json!([{ "id": "malwarebazaar", "indicators": 1 }, { "id": "threatfox", "indicators": 1 }]));
    assert_eq!(report["failed"], json!([{ "id": "urlhaus", "error": "connection reset" }]));
    let (_, status) = parsed(&h.send("GET", "/spyshield/public/status", &[], ""));
    assert_eq!(
        (status["malware_indicators"].clone(), status["malware_sources"].clone()),
        (json!(2), json!({ "malwarebazaar": 1, "threatfox": 1 }))
    );

    // An installed app that is a known sample; a free user is still told which app to remove.
    let infected = json!({ "platform": "android", "source": "android_app", "device": {}, "artifacts": { "packages": [{ "id": "com.evil.app", "label": "Evil", "apk_sha256": sha.to_uppercase() }] } });
    let (_, scan) = h.key(FREE, "POST", "/spyshield/scans", infected);
    assert_eq!(scan["verdict"], "compromised", "{scan}");
    assert!(scan.to_string().contains("malware.malwarebazaar") && scan.to_string().contains("com.evil.app"), "{scan}");
    let (_, link) =
        parsed(&h.send("POST", "/spyshield/public/check-link", &[], &json!({ "url": "https://bad-c2.example/login" }).to_string()));
    assert!(link.to_string().contains("malware.threatfox"), "{link}");

    // The cron: every upstream feed is tried (none bundled), the published indicator is stored,
    // and the old fleet scan now alerts both destinations.
    let predator = spyshield_api::catalog::feeds().iter().find(|f| f.id == "predator").unwrap().url.clone();
    let bundle = json!({ "objects": [{ "type": "indicator", "id": "i1", "pattern": "[domain-name:value='brand-new-c2.example']" }] });
    h.host.net.route(&predator, 200, &bundle.to_string());
    h.host.net.sent.borrow_mut().clear();
    block_on(spyshield_api::ops::scheduled(&h.host)).expect("cron");
    let fetched: Vec<String> = h.host.net.sent.borrow().iter().filter(|sent| sent.method == "GET").map(|sent| sent.url.clone()).collect();
    assert!(fetched.contains(&spyshield_api::catalog::MVT_INDEX_URL.to_owned()));
    for feed in spyshield_api::catalog::feeds() {
        assert_eq!(fetched.contains(&feed.url), feed.bundled.is_none(), "{}", feed.id);
    }
    assert!(fetched.iter().any(|url| url.as_str() == MALWARE_SOURCES[0].url), "the malware feeds are part of the cron");
    let hook = h.host.net.sent.borrow().iter().find(|sent| sent.method == "POST").cloned().expect("retro-hunt webhook");
    assert!(hook.body.unwrap().starts_with(r#"{"type":"spyshield.retrohunt","scan_id":"scan_"#));
    assert!(h.host.net.secops_sent.borrow().last().unwrap().1.contains("-retro-"));
    let (_, list) = h.key(BUSINESS, "GET", "/spyshield/enrollments", Value::Null);
    assert_eq!(
        (list[0]["delivery"]["secops"]["kind"].as_str(), list[0]["delivery"]["webhook"]["kind"].as_str()),
        (Some("retrohunt"), Some("retrohunt"))
    );
    assert_eq!(h.key(BUSINESS, "GET", "/spyshield/alerts", Value::Null).1.as_array().unwrap().len(), 1);

    // Artifacts are dropped after the retention window; the scan and its verdict stay.
    assert!(rows(&h, "SELECT id FROM scans WHERE artifacts_json IS NULL").is_empty());
    h.host.js.rt.advance(181.0 * DAY);
    block_on(spyshield_api::ops::scheduled(&h.host)).expect("cron");
    assert_eq!(rows(&h, "SELECT id FROM scans WHERE artifacts_json IS NOT NULL").len(), 0);
    assert_eq!(rows(&h, "SELECT id FROM scans").len(), 2);
    // Infrastructure indicators no feed lists any more age out; sample hashes are kept longer.
    h.host.net.routes.borrow_mut().retain(|(prefix, _)| prefix != MALWARE_SOURCES[1].url);
    h.host.js.rt.advance(31.0 * DAY);
    block_on(spyshield_api::ops::scheduled(&h.host)).expect("cron");
    assert_eq!(rows(&h, "SELECT type FROM malware_iocs"), vec![json!({ "type": "sha256" })]);
}

#[test]
fn enrollment_tests_are_rate_limited_and_basic_roles_get_the_free_plan() {
    let mut h = Harness::new(Service::Consumer);
    h.host.auth_db.api_key("atlas-key", "atlas", "tenant-s", &["shield_atlas"], None, None);
    let (_, me) = h.key("atlas-key", "GET", "/spyshield/me", Value::Null);
    assert_eq!((me["plan"].as_str(), me["entitlements"]["fleet"].as_bool()), (Some("free"), Some(false)));
    assert_eq!(h.key("atlas-key", "GET", "/spyshield/enrollments", Value::Null).0, 403);
    assert_eq!(h.key("atlas-key", "GET", "/spyshield/godseye", Value::Null).0, 403);

    let (_, created) = h.key(BUSINESS, "POST", "/spyshield/enrollments", json!({ "label": "Fleet" }));
    let path = format!("/spyshield/enrollments/{}/test", created["id"].as_str().unwrap());
    for _ in 0..6 {
        let (code, tested) = h.key(BUSINESS, "POST", &path, Value::Null);
        assert_eq!((code, tested["secops"]["detail"].as_str()), (200, Some("SecOps forwarding is not configured on this Worker")));
    }
    assert_eq!(h.key(BUSINESS, "POST", &path, Value::Null).0, 429);
}

#[test]
fn personal_scan_selection_is_atomic() {
    let mut h = Harness::new(Service::Consumer);
    let a = h.sign_in("scan-owner", &["spyshield"]);
    let b = h.sign_in("other-scan-owner", &["spyshield"]);
    let (_, first) = h.cookie(&a, "POST", "/spyshield/scans", clean());
    let (_, second) = h.cookie(&a, "POST", "/spyshield/scans", clean());
    let (_, foreign) = h.cookie(&b, "POST", "/spyshield/scans", clean());
    let over = " ".repeat(32001);
    assert_eq!(
        h.send(
            "POST",
            "/spyshield/scans/delete",
            &[("cookie", &a), ("origin", "https://spyshield.basyrix.com"), ("content-length", "1")],
            &over
        )
        .status,
        413
    );
    let delete = |value: Value| {
        parsed(&h.send(
            "POST",
            "/spyshield/scans/delete",
            &[("cookie", &a), ("origin", "https://spyshield.basyrix.com")],
            &value.to_string(),
        ))
    };
    assert_eq!(delete(json!({"ids":[first["id"],foreign["id"]],"confirm":true})).0, 404);
    assert_eq!(h.cookie(&a, "GET", "/spyshield/scans", Value::Null).1.as_array().unwrap().len(), 2);
    assert_eq!(delete(json!({"ids":[first["id"],second["id"]],"confirm":true})), (200, json!({"deleted":2})));
    assert_eq!(delete(json!({"all":true,"confirm":true})), (200, json!({"deleted":0})));
    assert_eq!(h.cookie(&b, "GET", "/spyshield/scans", Value::Null).1.as_array().unwrap().len(), 1);
    assert_eq!(h.cookie(&a, "GET", "/spyshield/me", Value::Null).0, 200);
}
