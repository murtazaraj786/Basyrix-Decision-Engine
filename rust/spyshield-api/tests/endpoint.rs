use basyrix_auth::testing::row;
use basyrix_auth::TokenEnv;
use basyrix_http::{Db, Fault};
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
    assert!(!machine_surface(host, "/spyshield/agent/checkin", "GET"));
    assert!(machine_surface("spyshield.basyrix.com", "/spyshield/devices", "GET"));
}
struct Text(String);
impl Body for Text {
    async fn text(&mut self) -> Result<String, Fault> {
        Ok(self.0.clone())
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
fn enterprise_edr_findings_are_entitled_tenant_scoped_and_revision_checked() {
    let mut h = Harness::new();
    let admin = h.session("edr-admin", "tenant-a", &["tenant_admin"]);
    let member = h.session("edr-member", "tenant-a", &["shield_atlas"]);
    let outsider = h.session("edr-outsider", "tenant-b", &["tenant_admin"]);
    let path = "/security/edr/findings";
    assert_eq!(h.account(&admin, "GET", path, json!(null)).0, 403);
    h.host.db.conn.execute("INSERT INTO edr_enterprise_grants VALUES ('tenant-a',1),('tenant-b',1)", []).unwrap();
    assert_eq!(h.account(&member, "GET", path, json!(null)).0, 403);
    let managed = h.enroll(&admin, "windows", true);
    let personal = h.enroll(&admin, "windows", false);
    let evidence = json!({"events":[{"event_id":"event-1","kind":"detection","metadata":{"rule_id":"process_tampering","severity":"high","pid":23,"image":"fixture.exe"}}]});
    for device in [&managed, &personal] {
        assert_eq!(h.agent(device["device_token"].as_str().unwrap(), "/agent/events", evidence.clone()).0, 202);
    }
    assert_eq!(h.agent(managed["device_token"].as_str().unwrap(), "/agent/events", evidence).0, 202);
    let (status, result) = h.account(&admin, "GET", path, json!(null));
    assert_eq!(status, 200);
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["device_id"], managed["id"]);
    assert_eq!(findings[0]["evidence"]["rule_id"], "process_tampering");
    assert_eq!(findings[0]["revision"], 0);
    let finding = format!("{path}/{}", findings[0]["id"].as_str().unwrap());
    let change = json!({"status":"investigating","revision":0});
    assert_eq!(h.account(&outsider, "PUT", &finding, change.clone()).0, 404);
    assert_eq!(h.account(&admin, "PUT", &finding, change.clone()).0, 200);
    assert_eq!(h.account(&admin, "PUT", &finding, change).0, 409);
    assert_eq!(h.account(&admin, "PUT", &finding, json!({"status":"resolved","revision":1})).0, 200);
    let (_, result) = h.account(&admin, "GET", path, json!(null));
    assert_eq!(result["findings"][0]["status"], "resolved");
    assert_eq!(result["findings"][0]["revision"], 2);
    let history: i64 =
        h.host.db.conn.query_row("SELECT COUNT(*) FROM edr_triage_log WHERE actor='edr-admin'", [], |row| row.get(0)).unwrap();
    assert_eq!(history, 2);
    let device_path = format!("/devices/{}", managed["id"].as_str().unwrap());
    assert_eq!(h.account(&admin, "DELETE", &device_path, json!(null)).0, 200);
    assert_eq!(h.account(&admin, "GET", path, json!(null)).1["findings"], json!([]));
    let history: i64 = h.host.db.conn.query_row("SELECT COUNT(*) FROM edr_triage_log", [], |row| row.get(0)).unwrap();
    assert_eq!(history, 0);
    h.host.db.conn.execute("UPDATE edr_enterprise_grants SET enabled=0 WHERE tenant_id='tenant-a'", []).unwrap();
    assert_eq!(h.account(&admin, "GET", path, json!(null)).0, 403);
}
