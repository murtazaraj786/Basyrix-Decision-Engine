use basyrix_auth::testing::row;
use basyrix_auth::TokenEnv;
use basyrix_http::{Bind, Db, Fault};
use pollster::block_on;
use serde_json::{json, Value};
use spyshield_api::routes::{handle, run_after, Body, Request, Service};
use spyshield_api::testing::{session_cookie, TestHost};

const SECRET: &str = "endpoint-test-session-secret-at-least-32-characters";
#[test]
fn machine_hostname_exposes_only_the_authenticated_device_channel() {
    use spyshield_api::endpoint::machine_surface;
    let host = "spyshield-api-rs.basyrix.workers.dev";
    assert!(machine_surface(host, "/spyshield/agent/checkin", "POST"));
    assert!(machine_surface(host, "/spyshield/health", "GET"));
    assert!(!machine_surface(host, "/spyshield/devices", "GET"));
    assert!(!machine_surface(host, "/spyshield/security/policy", "PUT"));
    assert!(!machine_surface(host, "/spyshield/security/location-readiness", "GET"));
    assert!(!machine_surface(host, "/spyshield/agent/checkin", "GET"));
    assert!(machine_surface("spyshield.basyrix.com", "/spyshield/devices", "GET"));
}
struct Text(String);
impl Body for Text {
    async fn text(&mut self) -> Result<String, Fault> {
        Ok(self.0.clone())
    }
    async fn bounded_text(&mut self, max: usize) -> Result<Option<String>, Fault> {
        Ok((self.0.len() <= max).then(|| self.0.clone()))
    }
}
struct Harness {
    host: TestHost,
}
impl Harness {
    fn new() -> Self {
        let mut host =
            TestHost { token_env: TokenEnv { jwt_signing_secret: Some(SECRET.into()), ..Default::default() }, ..Default::default() };
        host.auth_db.api_key("api-key", "key", "tenant-a", &["tenant_admin"], None, None);
        host.js.pinned.set(Some(1_800_000_000_000.0));
        Self { host }
    }
    fn session(&mut self, user: &str, tenant: &str, roles: &[&str]) -> String {
        self.session_with_status(user, tenant, roles, "active")
    }
    fn session_with_status(&mut self, user: &str, tenant: &str, roles: &[&str], status: &str) -> String {
        let sid = format!("sid-{user}");
        self.host.auth_db.user(user, tenant, roles, status);
        self.host.auth_db.sessions.push(row(&[
            ("id", sid.clone().into()),
            ("user_id", user.into()),
            ("tenant_id", tenant.into()),
            ("roles", json!(roles).to_string().into()),
            ("expires_at", "2099-01-01T00:00:00.000Z".into()),
            ("revoked_at", Value::Null),
            ("signed_token", Value::Null),
        ]));
        format!(
            "session={}",
            session_cookie(SECRET, &json!({"sub":user,"tenant_id":tenant,"roles":roles,"sid":sid,"exp":4070908800_u64}).to_string())
        )
    }
    fn call(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Value) -> (u16, Value) {
        let url = format!("https://spyshield.test/spyshield{path}");
        let header = |name: &str| headers.iter().find(|(key, _)| *key == name).map(|(_, v)| v.to_string());
        let req = Request { method, url: &url, header: &header, country: Some("GB") };
        let mut res = block_on(handle(&self.host, Service::Consumer, &req, &mut Text(body.to_string())));
        assert!(res.fault.is_none(), "{:?}", res.fault);
        if path == "/security/location-readiness" {
            assert!(res.headers.iter().any(|(name, value)| *name == "cache-control" && value == "private, no-store"));
        }
        block_on(run_after(&self.host, std::mem::take(&mut res.after)));
        (res.status, serde_json::from_str(&res.body).unwrap_or(json!(res.body)))
    }
    fn account(&self, cookie: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        self.call(method, path, &[("cookie", cookie)], body)
    }
    fn agent(&self, token: &str, path: &str, body: Value) -> (u16, Value) {
        self.call("POST", path, &[("x-shield-device", token)], body)
    }
    fn enroll(&self, cookie: &str, platform: &str, organization: bool) -> Value {
        let (status, v) = self.account(
            cookie,
            "POST",
            "/devices",
            json!({"label":"Test device","platform":platform,"consent":true,"organization":organization}),
        );
        assert_eq!(status, 201, "{v}");
        v
    }
}

#[test]
fn enrollment_needs_session_consent_and_fleet_role() {
    let mut h = Harness::new();
    let a = h.session("a", "tenant-a", &["shield_atlas"]);
    assert_eq!(h.call("POST", "/devices", &[("x-api-key", "api-key")], json!({})).0, 401);
    assert_eq!(h.account(&a, "POST", "/devices", json!({"label":"x","platform":"windows"})).0, 400);
    assert_eq!(h.account(&a, "POST", "/devices", json!({"label":"x","platform":"windows","consent":true,"organization":true})).0, 403);
    assert_eq!(h.call("POST", "/devices", &[("cookie", &a), ("origin", "https://evil.test")], json!({})).0, 403);
    let d = h.enroll(&a, "windows", false);
    assert_eq!(d["device_token"].as_str().unwrap().len(), 64);
    let (_, list) = h.account(&a, "GET", "/devices", json!({}));
    assert!(list["devices"][0].get("token_hash").is_none());
    assert_eq!(h.call("GET", "/devices", &[("x-shield-device", d["device_token"].as_str().unwrap())], json!({})).0, 401);
}

#[test]
fn accounts_awaiting_approval_cannot_use_endpoint_protection() {
    let mut h = Harness::new();
    // A stray role on an unapproved row must not open the endpoint surface either.
    let p = h.session_with_status("p", "tenant-p", &["pending", "shield_atlas"], "pending");
    let (status, v) = h.account(&p, "POST", "/devices", json!({"label":"x","platform":"windows","consent":true}));
    assert_eq!(status, 403, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("approves your account"));
    assert_eq!(h.account(&p, "GET", "/devices", json!({})).0, 403);
    assert_eq!(h.account(&p, "GET", "/security/overview", json!({})).0, 403);
}

#[test]
fn personal_devices_remain_owner_scoped_even_for_tenant_admin() {
    let mut h = Harness::new();
    let a = h.session("a", "tenant-a", &["shield_atlas"]);
    let b = h.session("b", "tenant-a", &["tenant_admin"]);
    let c = h.session("c", "tenant-b", &["admin"]);
    let d = h.enroll(&a, "windows", false);
    let id = d["id"].as_str().unwrap();
    for cookie in [&b, &c] {
        assert_eq!(h.account(cookie, "GET", &format!("/devices/{id}"), json!({})).0, 404);
    }
    let fleet = h.enroll(&b, "windows", true);
    let fleet_id = fleet["id"].as_str().unwrap();
    assert_eq!(h.account(&a, "GET", &format!("/devices/{fleet_id}"), json!({})).0, 404);
    assert_eq!(h.account(&c, "GET", &format!("/devices/{fleet_id}"), json!({})).0, 404);
}

#[test]
fn command_is_capability_scoped_single_use_expires_and_cannot_cross_devices() {
    let mut h = Harness::new();
    let a = h.session("a", "tenant-a", &["spyshield_pro"]);
    let d = h.enroll(&a, "windows", false);
    let id = d["id"].as_str().unwrap();
    let token = d["device_token"].as_str().unwrap();
    let path = format!("/devices/{id}/commands");
    assert_eq!(h.account(&a, "POST", &path, json!({"kind":"lock"})).0, 409);
    assert_eq!(h.agent(token, "/agent/checkin", json!({"version":"0.1.0","capabilities":["scan","lock"]})).0, 200);
    let (status, c) = h.account(&a, "POST", &path, json!({"kind":"lock"}));
    assert_eq!(status, 201);
    let command = c["id"].as_str().unwrap();
    assert_eq!(h.account(&a, "POST", &path, json!({"kind":"shell"})).0, 400);
    let (_, first) = h.agent(token, "/agent/checkin", json!({"version":"0.1.0","capabilities":["scan","lock"]}));
    assert_eq!(first["commands"].as_array().unwrap().len(), 1);
    let (_, second) = h.agent(token, "/agent/checkin", json!({"version":"0.1.0","capabilities":["scan","lock"]}));
    assert!(second["commands"].as_array().unwrap().is_empty());
    let other = h.enroll(&a, "windows", false);
    let result = json!({"command_id":command,"status":"succeeded","code":"session_locked"});
    assert_eq!(h.agent(other["device_token"].as_str().unwrap(), "/agent/result", result.clone()).0, 409);
    assert_eq!(h.agent(token, "/agent/result", result.clone()).0, 200);
    assert_eq!(h.agent(token, "/agent/result", result).0, 409);
    h.account(&a, "POST", &path, json!({"kind":"scan"}));
    h.host.js.pinned.set(Some(1_800_000_700_000.0));
    let (_, expired) = h.agent(token, "/agent/checkin", json!({"version":"0.1.0","capabilities":["scan","lock"]}));
    assert!(expired["commands"].as_array().unwrap().is_empty());
    let (_, log) = h.account(&a, "GET", &path, json!({}));
    assert!(log["commands"].as_array().unwrap().iter().any(|c| c["state"] == "expired"));
}

#[test]
fn browser_cannot_receive_commands_or_send_endpoint_events() {
    let mut h = Harness::new();
    let a = h.session("a", "tenant-a", &["shield_atlas"]);
    let d = h.enroll(&a, "browser", false);
    let token = d["device_token"].as_str().unwrap();
    assert_eq!(h.agent(token, "/agent/checkin", json!({"version":"0.1.0","capabilities":["lock"]})).0, 400);
    assert_eq!(h.agent(token,"/agent/events",json!({"events":[{"event_id":"e1","kind":"detection","metadata":{"rule_id":"encoded_powershell","severity":"high","pid":1,"image":"powershell.exe"}}]})).0,400);
}

#[test]
fn policy_compare_and_swap_and_device_scope() {
    let mut h = Harness::new();
    let a = h.session("a", "tenant-a", &["shield_atlas"]);
    let b = h.session("b", "tenant-a", &["tenant_admin"]);
    let mut p = spyshield_api::endpoint::default_policy();
    p["mode"] = json!("block");
    let (status, v) = h.account(&a, "PUT", "/security/policy", json!({"version":0,"policy":p}));
    assert_eq!(status, 200);
    assert_eq!(v["version"], 1);
    assert_eq!(h.account(&a, "PUT", "/security/policy", json!({"version":0,"policy":p})).0, 409);
    assert_eq!(h.account(&a, "PUT", "/security/policy", json!({"version":1,"policy":p})).0, 200);
    assert_eq!(h.account(&a, "PUT", "/security/policy", json!({"organization":true,"version":0,"policy":p})).0, 403);
    assert_eq!(h.account(&b, "GET", "/security/policy", json!({})).1["version"], 0);
    let d = h.enroll(&a, "browser", false);
    let (_, check) = h.agent(d["device_token"].as_str().unwrap(), "/agent/checkin", json!({"version":"0.1.0","capabilities":[]}));
    assert_eq!(check["protection"]["version"], 2);
    assert_eq!(check["protection"]["policy"]["mode"], "block");
}

#[test]
fn events_reject_content_dedupe_and_retry_secops_with_stable_id() {
    let mut h = Harness::new();
    let a = h.session("a", "tenant-a", &["tenant_admin"]);
    let d = h.enroll(&a, "browser", true);
    let token = d["device_token"].as_str().unwrap();
    let event = json!({"event_id":"e1","kind":"ai_submission","metadata":{"app":"chatgpt","action":"block","classifiers":["credential"],"policy_version":1,"surface":"prompt"}});
    let mut bad = event.clone();
    bad["metadata"]["prompt"] = json!("secret payload");
    assert_eq!(h.agent(token, "/agent/events", json!({"events":[bad]})).0, 400);
    h.host.net.secops.set(Some(503));
    assert_eq!(h.agent(token, "/agent/events", json!({"events":[event.clone()]})).0, 202);
    h.agent(token, "/agent/events", json!({"events":[event]}));
    let (_, events) = h.account(&a, "GET", &format!("/devices/{}/events", d["id"].as_str().unwrap()), json!({}));
    assert_eq!(events["events"].as_array().unwrap().len(), 1);
    assert_eq!(events["events"][0]["attempts"], 1);
    let sent: Value = serde_json::from_str(&h.host.net.secops_sent.borrow()[0].1).unwrap();
    assert_eq!(sent["tenant_id"], "tenant-a");
    assert!(!sent.to_string().contains("secret payload"));
    h.host.net.secops.set(Some(202));
    h.host.js.pinned.set(Some(1_800_000_121_000.0));
    block_on(spyshield_api::endpoint::flush(&h.host)).unwrap();
    let sent_again: Value = serde_json::from_str(&h.host.net.secops_sent.borrow()[1].1).unwrap();
    assert_eq!(sent["event_id"], sent_again["event_id"]);
}

#[test]
fn only_company_detections_forward_and_only_dns_labels_supply_a_host() {
    let mut h = Harness::new();
    let cookie = h.session("a", "tenant-a", &["tenant_admin"]);
    h.host.net.secops.set(Some(200));
    for (label, organization) in [("Personal name", false), ("Work laptop", true), ("WS42.example.test", true)] {
        let (status, device) =
            h.account(&cookie, "POST", "/devices", json!({"label":label,"platform":"windows","organization":organization,"consent":true}));
        assert_eq!(status, 201);
        let mut metadata = json!({"rule_id":"registry_run_key_set","severity":"medium","pid":42,"image":"setup.exe"});
        if label == "WS42.example.test" {
            metadata["observed_at"] = json!("2027-01-15T07:58:00.000Z");
        }
        let event = json!({"event_id":"observed","kind":"detection","metadata":metadata});
        let token = device["device_token"].as_str().unwrap();
        assert_eq!(h.agent(token, "/agent/events", json!({"events":[event]})).0, 202);
        let id = device["id"].as_str().unwrap();
        assert_eq!(h.account(&cookie, "GET", &format!("/devices/{id}/events"), json!({})).1["events"][0]["kind"], "detection");
    }
    let requests = h.host.net.secops_sent.borrow();
    assert_eq!(requests.len(), 2);
    for (request, expected_host) in requests.iter().zip([None, Some("WS42.example.test")]) {
        let alert: Value = serde_json::from_str(&request.1).unwrap();
        assert_eq!(alert["tenant_id"], "tenant-a");
        assert_eq!(alert["linked_records"]["Computer"].as_str(), expected_host);
        assert_eq!(alert["timestamp"], if expected_host.is_some() { "2027-01-15T07:58:00.000Z" } else { "2027-01-15T08:00:00.000Z" });
        assert_eq!(alert["linked_records"]["metadata"]["rule_id"], "registry_run_key_set");
        assert!(!request.1.contains("Work laptop"));
    }
}

#[test]
fn revoke_and_account_erasure_invalidate_credentials() {
    let mut h = Harness::new();
    let a = h.session("a", "tenant-a", &["shield_atlas"]);
    let d = h.enroll(&a, "windows", false);
    let token = d["device_token"].as_str().unwrap();
    assert_eq!(h.account(&a, "DELETE", &format!("/devices/{}", d["id"].as_str().unwrap()), json!({})).0, 200);
    assert_eq!(h.agent(token, "/agent/checkin", json!({"version":"0.1","capabilities":[]})).0, 401);
    let d = h.enroll(&a, "browser", false);
    block_on(spyshield_api::endpoint::delete_owner(&h.host, "tenant-a", "a")).unwrap();
    assert_eq!(h.agent(d["device_token"].as_str().unwrap(), "/agent/checkin", json!({"version":"0.1","capabilities":[]})).0, 401);
    assert!(block_on(h.host.db.all("SELECT * FROM edr_devices", &[])).unwrap().iter().all(|r| r.get("revoked_at").is_some()));
}

#[test]
fn overview_excludes_other_peoples_personal_devices_even_for_administrators() {
    let mut h = Harness::new();
    let owner = h.session("private-owner", "tenant-a", &["shield_atlas"]);
    let admin = h.session("fleet-admin", "tenant-a", &["tenant_admin"]);
    let other = h.session("outsider", "tenant-b", &["admin"]);
    h.enroll(&owner, "windows", false);
    let company = h.enroll(&admin, "windows", true);
    h.agent(company["device_token"].as_str().unwrap(), "/agent/checkin", json!({"version":"test","capabilities":["scan"]}));
    assert_eq!(h.account(&owner, "GET", "/security/overview", json!({})).1["devices"]["enrolled"], 1);
    assert_eq!(h.account(&admin, "GET", "/security/overview", json!({})).1["devices"]["enrolled"], 1);
    assert_eq!(h.account(&other, "GET", "/security/overview", json!({})).1["devices"]["enrolled"], 0);
}

#[test]
fn location_readiness_is_read_only_corporate_inventory_and_tenant_scoped() {
    let mut h = Harness::new();
    let fleet = h.session("fleet", "tenant-a", &["tenant_admin"]);
    let platform_admin = h.session("platform-admin", "tenant-a", &["admin"]);
    let other = h.session("other", "tenant-b", &["tenant_admin"]);
    let customer = h.session("customer", "tenant-a", &["enterprise_customer"]);
    let personal = h.session("personal", "tenant-a", &["spyshield_pro"]);
    let pending = h.session_with_status("pending-fleet", "tenant-a", &["tenant_admin", "pending"], "pending");
    let path = "/security/location-readiness";
    let company = h.enroll(&fleet, "windows", true);
    h.enroll(&fleet, "browser", true);
    h.enroll(&fleet, "android", false);
    h.enroll(&personal, "windows", false);
    h.enroll(&other, "windows", true);
    let revoked = h.enroll(&fleet, "android", true);
    assert_eq!(h.account(&fleet, "DELETE", &format!("/devices/{}", revoked["id"].as_str().unwrap()), json!({})).0, 200);
    for cookie in [&fleet, &platform_admin] {
        let (status, value) = h.account(cookie, "GET", path, json!({}));
        assert_eq!(status, 200);
        assert_eq!(
            value,
            json!({
                "location_collection_enabled":false,
                "limit":500,
                "devices":[{"id":company["id"],"label":"Test device","platform":"windows","location_enrollment":"not_available"}]
            })
        );
    }
    assert_eq!(h.account(&other, "GET", path, json!({})).1["devices"].as_array().unwrap().len(), 1);
    assert_eq!(h.account(&customer, "GET", path, json!({})).0, 404);
    assert_eq!(h.account(&personal, "GET", path, json!({})).0, 404);
    assert_eq!(h.account(&pending, "GET", path, json!({})).0, 403);
    assert_eq!(h.call("GET", path, &[("x-api-key", "api-key")], json!({})).0, 401);
    assert_eq!(h.account(&fleet, "POST", path, json!({"enable":true})).0, 404);
    assert_eq!(h.agent(company["device_token"].as_str().unwrap(), "/agent/location", json!({})).0, 404);
    assert_eq!(h.account(&fleet, "GET", path, json!({})).1["location_collection_enabled"], false);
}

#[test]
fn legacy_locate_capability_never_authorizes_or_delivers_a_command() {
    let mut h = Harness::new();
    let admin = h.session("fleet", "tenant-a", &["tenant_admin"]);
    let d = h.enroll(&admin, "windows", true);
    let id = d["id"].as_str().unwrap();
    let token = d["device_token"].as_str().unwrap();
    let path = format!("/devices/{id}/commands");
    // Existing database rows may precede the new allowlist.
    let caps = Bind::text(r#"["locate","scan"]"#);
    block_on(h.host.db.run("UPDATE edr_devices SET capabilities=? WHERE id=?", &[caps, Bind::text(id)])).unwrap();
    assert_eq!(h.account(&admin, "GET", &format!("/devices/{id}"), json!({})).1["capabilities"], json!(["scan"]));
    assert_eq!(h.account(&admin, "POST", &path, json!({"kind":"locate"})).0, 400);
    for (command, state) in [("legacy-queued", "queued"), ("legacy-delivered", "delivered")] {
        let sql = "INSERT INTO edr_commands(id,device_id,tenant_id,kind,issued_by,correlation_id,created_at,expires_at,state) VALUES(?,?, 'tenant-a','locate','fleet','fixture','2025-01-01T00:00:00Z','2099-01-01T00:00:00Z',?)";
        block_on(h.host.db.run(sql, &[Bind::text(command), Bind::text(id), Bind::text(state)])).unwrap();
    }
    assert_eq!(h.agent(token, "/agent/result", json!({"command_id":"legacy-delivered","status":"succeeded","code":"fixture"})).0, 409);
    assert_eq!(h.account(&admin, "POST", &path, json!({"kind":"scan"})).0, 201);
    let (status, checkin) = h.agent(token, "/agent/checkin", json!({"version":"fixture","capabilities":["locate","scan"]}));
    assert_eq!(status, 200);
    assert_eq!(checkin["commands"].as_array().unwrap().len(), 1);
    assert_eq!(checkin["commands"][0]["kind"], "scan");
    assert_eq!(h.account(&admin, "GET", &format!("/devices/{id}"), json!({})).1["capabilities"], json!(["scan"]));
    let history = h.account(&admin, "GET", &path, json!({})).1;
    assert_eq!(history["commands"].as_array().unwrap().iter().filter(|c| c["kind"] == "locate" && c["state"] == "expired").count(), 2);
}
