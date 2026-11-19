use basyrix_auth::testing::{row, FakeAuthDb, HostCrypto};
use basyrix_auth::{Credentials, TokenEnv};
use basyrix_http::testing::{iso_from_ms, TestRuntime, EPOCH_MS};
use basyrix_http::{Bind, Db, Fault, Runtime};
use pollster::block_on;
use secops_data::hub::{HttpRequest, HttpResponse, Hub, Services};
use secops_data::{App, Request};
use serde_json::{json, Value};
use spyshield_api::testing::{session_cookie, SqliteDb};
use std::{cell::RefCell, collections::BTreeMap};
const SECRET: &str = "hub-host-test-secret-at-least-thirty-two-characters";
#[derive(Default)]
struct FakeServices {
    vault: RefCell<BTreeMap<String, (String, String)>>,
    calls: RefCell<Vec<HttpRequest>>,
    fail: RefCell<bool>,
    graph: RefCell<Value>,
    responses: RefCell<BTreeMap<String, HttpResponse>>,
}
impl Services for FakeServices {
    async fn request(&self, r: HttpRequest) -> Result<HttpResponse, Fault> {
        let url = r.url.clone();
        let method = r.method.clone();
        self.calls.borrow_mut().push(r);
        if *self.fail.borrow() {
            return Err(Fault::new("synthetic provider failure"));
        }
        if let Some(response) = self.responses.borrow_mut().remove(&url) {
            return Ok(response);
        }
        let body = if url.contains("oauth2") {
            json!({"access_token":"provider-test-token"})
        } else if url.contains("graph.microsoft.com") {
            if self.graph.borrow().is_null() {
                json!({"value":[]})
            } else {
                self.graph.borrow().clone()
            }
        } else if url.contains("/validate?") {
            json!({})
        } else if url.contains("/whatIf?") {
            json!({"status":"Succeeded","properties":{"changes":[]}})
        } else if url.contains("/deployments/") && method == "GET" {
            json!({"properties":{"provisioningState":"Succeeded"}})
        } else {
            json!({})
        };
        Ok(HttpResponse { status: if method == "PUT" { 202 } else { 200 }, headers: vec![], body: body.to_string() })
    }
    async fn seal(&self, aad: &str, plain: &str) -> Result<String, Fault> {
        let token = format!("opaque-envelope-{}", self.vault.borrow().len());
        self.vault.borrow_mut().insert(token.clone(), (aad.into(), plain.into()));
        Ok(token)
    }
    async fn open(&self, aad: &str, cipher: &str) -> Result<String, Fault> {
        let vault = self.vault.borrow();
        let (bound, plain) = vault.get(cipher).ok_or(Fault::new("missing test envelope"))?;
        if bound != aad {
            return Err(Fault::new("AAD mismatch"));
        }
        Ok(plain.clone())
    }
    async fn operation(&self, kind: &str, input: Value) -> Result<Value, Fault> {
        match kind {
            "random" => Ok(json!("ab".repeat(32))),
            "date" => Ok(json!(iso_from_ms(input["ms"].as_f64().unwrap()))),
            _ => Ok(json!([])),
        }
    }
}
struct TestHub {
    db: SqliteDb,
    auth: FakeAuthDb,
    rt: TestRuntime,
    services: FakeServices,
    env: TokenEnv,
    crypto: HostCrypto,
}
impl TestHub {
    fn new() -> Self {
        Self {
            db: SqliteDb::default(),
            auth: FakeAuthDb::default(),
            rt: TestRuntime::at(EPOCH_MS),
            services: FakeServices::default(),
            env: TokenEnv { jwt_signing_secret: Some(SECRET.into()), ..Default::default() },
            crypto: HostCrypto::default(),
        }
    }
    fn hub(&self) -> Hub<'_, SqliteDb, FakeAuthDb, HostCrypto, TestRuntime, FakeServices> {
        Hub {
            app: App { db: &self.db, auth_db: &self.auth, crypto: &self.crypto, rt: &self.rt, token_env: &self.env },
            services: &self.services,
        }
    }
    fn session(&mut self, user: &str, tenant: &str, roles: &[&str]) -> String {
        let sid = format!("hub-{user}");
        self.auth.user(user, tenant, roles, "active");
        self.auth.sessions.push(row(&[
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
            session_cookie(SECRET, &json!({"sub":user,"tenant_id":tenant,"roles":roles,"sid":sid,"exp":4070908800u64}).to_string())
        )
    }
    fn call(&self, cookie: Option<&str>, method: &str, path: &str, body: Value) -> (u16, Value) {
        self.call_flags(cookie, method, path, body, false, false, None)
    }
    #[allow(clippy::too_many_arguments)]
    fn call_flags(
        &self,
        cookie: Option<&str>,
        method: &str,
        path: &str,
        body: Value,
        cross: bool,
        machine: bool,
        key: Option<&str>,
    ) -> (u16, Value) {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let reply = block_on(self.hub().handle(
            &Request {
                method,
                path,
                credentials: Credentials { cookie, x_api_key: key, ..Default::default() },
                cross_origin: cross,
                machine_host: machine,
            },
            query,
            &body.to_string(),
        ))
        .unwrap();
        (reply.status, serde_json::from_str(&reply.body).unwrap_or(json!(reply.body)))
    }
    fn profile(&self, cookie: &str, handle: &str) {
        assert_eq!(
            self.call(Some(cookie), "PUT", "/hub/v1/profile", json!({"handle":handle,"display_name":handle,"bio":"Security builder"})).0,
            200
        );
    }
    fn draft(&self, cookie: &str, handle: &str) -> Value {
        self.profile(cookie, handle);
        let (s,v)=self.call(Some(cookie),"POST","/hub/v1/drafts",json!({"kind":"detection","summary":"A tested detection","manifest":{"schema_version":"1.0","name":"Example detection","license":"Apache-2.0","content":{"query":"SecurityEvent | take 10"}}}));
        assert_eq!(s, 201);
        v
    }
    fn publish(&self, cookie: &str, d: &Value, v: &str) -> (u16, Value) {
        self.call(
            Some(cookie),
            "POST",
            &format!("/hub/v1/drafts/{}/publish", d["id"].as_str().unwrap()),
            json!({"revision":d["revision"],"version":v,"visibility":"public"}),
        )
    }
    fn connection(&self, cookie: &str, provider: &str) -> Value {
        let config = if provider == "webhook" {
            json!({"source":"custom-source"})
        } else {
            json!({"tenant_id":"11111111-1111-1111-1111-111111111111","client_id":"22222222-2222-2222-2222-222222222222","subscription_id":"33333333-3333-3333-3333-333333333333","resource_group":"security-rg","workspace":"soc-workspace"})
        };
        let (s, v) = self.call(
            Some(cookie),
            "POST",
            "/hub/v1/connections",
            json!({"provider":provider,"label":"Connection","config":config,"secrets":{"client_secret":"customer-secret"}}),
        );
        assert_eq!(s, 201, "{v}");
        v
    }
    fn raw_connection(&self, id: &str) -> Value {
        secops_data::value(&block_on(self.db.first("SELECT * FROM hub_connections WHERE id=?", &[Bind::text(id)])).unwrap().unwrap())
    }
    fn enable(&self, cookie: &str, id: &str) {
        assert_eq!(self.call(Some(cookie), "POST", &format!("/hub/v1/connections/{id}/test"), json!({})).0, 200);
        assert_eq!(
            self.call(Some(cookie), "POST", &format!("/hub/v1/connections/{id}/enabled"), json!({"enabled":true,"revision":1})).0,
            200
        );
    }
}
fn arm() -> Value {
    json!({"resources":[{"name":"[concat(parameters('workspace'),'/Microsoft.SecurityInsights/12345678-1234-1234-1234-123456789abc')]","type":"Microsoft.OperationalInsights/workspaces/providers/alertRules","kind":"Scheduled","properties":{"displayName":"Example","query":"SecurityEvent | take 10","severity":"Medium","enabled":true}}]})
}
#[test]
fn public_catalog_and_empty_community_do_not_require_a_session() {
    let h = TestHub::new();
    let (s, v) = h.call_flags(None, "GET", "/hub/v1/catalog", json!({}), false, true, None);
    assert_eq!(s, 200);
    assert_eq!(v["items"].as_array().unwrap().len(), 100);
    assert_eq!(h.call(None, "GET", "/hub/v1/marketplace", json!({})).0, 200);
    assert_eq!(h.call(None, "GET", "/hub/v1/me", json!({})).0, 401);
}
#[test]
fn management_rejects_keys_cross_origin_and_free_connector_access() {
    let mut h = TestHub::new();
    let cookie = h.session("free", "a", &["shield_atlas"]);
    assert_eq!(h.call(Some(&cookie), "GET", "/hub/v1/connections", json!({})).0, 403);
    assert_eq!(h.call(Some(&cookie), "GET", "/hub/v1/atlas/deployments", json!({})).0, 403);
    assert_eq!(h.call_flags(Some(&cookie), "PUT", "/hub/v1/profile", json!({}), true, false, None).0, 403);
    h.auth.api_key("key", "k", "a", &["enterprise_customer"], None, None);
    assert_eq!(h.call_flags(None, "GET", "/hub/v1/connections", json!({}), false, false, Some("key")).0, 401);
}
#[test]
fn community_releases_are_immutable_and_cannot_self_assign_reviewed_status() {
    let mut h = TestHub::new();
    let a = h.session("a", "tenant-a", &["shield_atlas"]);
    let d = h.draft(&a, "alice-builds");
    let (s, p) = h.publish(&a, &d, "1.0.0");
    assert_eq!(s, 201);
    assert_eq!(p["trust"], "community");
    let id = d["id"].as_str().unwrap();
    assert_eq!(h.publish(&a, &d, "1.0.0").0, 409);
    let released = h.call(None, "GET", &format!("/hub/v1/items/{id}/versions/1.0.0"), json!({}));
    assert_eq!(released.0, 200);
    assert_eq!(released.1["digest"], p["digest"]);
    let updated = h.call(
        Some(&a),
        "PUT",
        &format!("/hub/v1/drafts/{id}"),
        json!({"revision":p["revision"],"manifest":{"schema_version":"1.0","name":"Edited draft","license":"MIT"},"status":"reviewed"}),
    );
    assert_eq!(updated.0, 200);
    assert_eq!(h.call(None, "GET", &format!("/hub/v1/items/{id}/versions/1.0.0"), json!({})).1["manifest"]["name"], "Example detection");
}
#[test]
fn publisher_cannot_change_another_author_or_claim_reserved_handles() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["shield_atlas"]);
    let b = h.session("b", "ta", &["shield_atlas"]);
    let d = h.draft(&a, "alice");
    assert_eq!(h.call(Some(&b), "PUT", "/hub/v1/profile", json!({"handle":"basyrix","display_name":"Fake"})).0, 403);
    assert_eq!(h.call(Some(&b), "PUT", "/hub/v1/profile", json!({"handle":"alice","display_name":"Fake"})).0, 409);
    assert_eq!(h.publish(&b, &d, "1.0.0").0, 404);
}
#[test]
fn published_manifests_refuse_inline_credentials_but_allow_references() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["shield_atlas"]);
    h.profile(&a, "alice");
    let base = json!({"kind":"integration","manifest":{"schema_version":"1.0","name":"My pack","license":"MIT","client_secret":"do-not-publish-me"}});
    assert_eq!(h.call(Some(&a), "POST", "/hub/v1/drafts", base.clone()).0, 400);
    let mut referenced = base;
    referenced["manifest"]["client_secret"] = json!("${secret:client_secret}");
    assert_eq!(h.call(Some(&a), "POST", "/hub/v1/drafts", referenced).0, 201);
}
#[test]
fn installation_pins_digest_requires_review_and_respects_tenant_installer() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let b = h.session("b", "ta", &["enterprise_customer"]);
    let free = h.session("free", "ta", &["shield_atlas"]);
    let foreign = h.session("foreign", "tb", &["enterprise_customer"]);
    let d = h.draft(&a, "alice");
    let p = h.publish(&a, &d, "1.0.0").1;
    let id = d["id"].as_str().unwrap();
    let url = format!("/hub/v1/items/{id}/install");
    assert_eq!(h.call(Some(&free), "POST", &url, json!({"version":"1.0.0","digest":p["digest"],"confirm_permissions":true})).0, 403);
    assert_eq!(h.call(Some(&a), "POST", &url, json!({"version":"1.0.0","digest":"wrong","confirm_permissions":true})).0, 409);
    assert_eq!(h.call(Some(&a), "POST", &url, json!({"version":"1.0.0","digest":p["digest"],"confirm_permissions":true})).0, 201);
    assert_eq!(h.call(Some(&foreign), "GET", "/hub/v1/installed", json!({})).1["items"].as_array().unwrap().len(), 0);
    h.call(Some(&b), "DELETE", &format!("/hub/v1/installed/{id}"), json!({}));
    assert_eq!(h.call(Some(&a), "GET", "/hub/v1/installed", json!({})).1["items"].as_array().unwrap().len(), 1);
}
#[test]
fn connection_credentials_are_never_listed_and_are_bound_to_owner_and_revision() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let b = h.session("b", "ta", &["enterprise_customer"]);
    let c = h.session("c", "tb", &["admin"]);
    let created = h.connection(&a, "entra-signins");
    let id = created["id"].as_str().unwrap();
    let listing = h.call(Some(&a), "GET", "/hub/v1/connections", json!({}));
    assert!(!listing.1.to_string().contains("customer-secret"));
    assert!(!listing.1.to_string().contains("opaque-envelope"));
    assert_eq!(h.call(Some(&b), "POST", &format!("/hub/v1/connections/{id}/test"), json!({})).0, 404);
    assert_eq!(h.call(Some(&c), "POST", &format!("/hub/v1/connections/{id}/test"), json!({})).0, 404);
    let row = h.raw_connection(id);
    assert_eq!(block_on(h.hub().secrets(&row)).unwrap()["client_secret"], "customer-secret");
    let mut swapped = row;
    swapped["tenant_id"] = json!("tb");
    assert!(block_on(h.hub().secrets(&swapped)).is_err());
}
#[test]
fn provider_endpoints_cannot_be_redirected_by_configuration_or_cursor() {
    use secops_data::hub::connectors::{checked_config, checked_next};
    assert!(checked_config("okta", &json!({"domain":"tenant.okta.com.evil.invalid"}), &json!({"api_token":"token"})).is_err());
    assert!(checked_config("okta", &json!({"domain":"127.0.0.1"}), &json!({"api_token":"token"})).is_err());
    assert!(checked_next("https://evil.invalid/token", "https://graph.microsoft.com", "/v1.0/auditLogs/signIns").is_err());
    assert!(checked_next(
        "https://graph.microsoft.com.evil.invalid/v1.0/auditLogs/signIns",
        "https://graph.microsoft.com",
        "/v1.0/auditLogs/signIns"
    )
    .is_err());
    assert!(checked_next(
        "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=abc",
        "https://graph.microsoft.com",
        "/v1.0/auditLogs/signIns"
    )
    .is_ok());
}
#[test]
fn collection_must_be_tested_and_failed_batches_retain_the_checkpoint() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let created = h.connection(&a, "entra-signins");
    let id = created["id"].as_str().unwrap();
    assert_eq!(h.call(Some(&a), "POST", &format!("/hub/v1/connections/{id}/enabled"), json!({"enabled":true,"revision":1})).0, 409);
    h.enable(&a, id);
    *h.services.graph.borrow_mut() = json!({"value":[{"id":"bad","timestamp":"not-a-date"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/auditLogs/signIns?skip=next"});
    let run = h.call(Some(&a), "POST", &format!("/hub/v1/connections/{id}/collect"), json!({}));
    assert_eq!(run.1["checkpoint_advanced"], false);
    assert_eq!(h.raw_connection(id)["checkpoint"], "{}");
    *h.services.graph.borrow_mut() = json!({"value":[{"id":"good","createdDateTime":h.rt.now_iso(),"userPrincipalName":"analyst@example.invalid","ipAddress":"192.0.2.7"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/auditLogs/signIns?skip=next"});
    let run = h.call(Some(&a), "POST", &format!("/hub/v1/connections/{id}/collect"), json!({}));
    assert_eq!(run.1["accepted"], 1);
    assert_eq!(run.1["checkpoint_advanced"], true);
    assert!(h.raw_connection(id)["checkpoint"].as_str().unwrap().contains("skip=next"));
}
#[test]
fn webhook_tokens_are_one_time_shown_and_retries_deduplicate_without_tenant_override() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let created = h.connection(&a, "webhook");
    let id = created["id"].as_str().unwrap();
    let token = created["webhook_token"].as_str().unwrap();
    h.enable(&a, id);
    let path = format!("/hub/v1/receive/{id}");
    let data = json!({"events":[{"id":"e1","title":"Event","tenant_id":"foreign"}]});
    assert_eq!(h.call_flags(None, "POST", &path, data.clone(), false, true, Some(&"00".repeat(32))).0, 401);
    assert_eq!(h.call_flags(None, "POST", &path, data.clone(), false, true, Some(token)).0, 202);
    assert_eq!(h.call_flags(None, "POST", &path, data, false, true, Some(token)).0, 202);
    let logs = block_on(h.db.all("SELECT tenant_id,count(*) AS n FROM siem_logs GROUP BY tenant_id", &[])).unwrap();
    assert_eq!(logs.len(), 1);
    let row = secops_data::value(&logs[0]);
    assert_eq!(row["tenant_id"], "ta");
    assert_eq!(row["n"], 1);
}
#[test]
fn rotation_pauses_collection_and_invalidates_stale_revision_actions() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let created = h.connection(&a, "entra-signins");
    let id = created["id"].as_str().unwrap();
    h.enable(&a, id);
    let rotated = h.call(
        Some(&a),
        "POST",
        &format!("/hub/v1/connections/{id}/rotate"),
        json!({"revision":1,"secrets":{"client_secret":"new-secret"}}),
    );
    assert_eq!(rotated.1["revision"], 2);
    assert_eq!(h.raw_connection(id)["status"], "paused");
    assert_eq!(h.call(Some(&a), "POST", &format!("/hub/v1/connections/{id}/enabled"), json!({"enabled":true,"revision":1})).0, 409);
    assert_eq!(block_on(h.hub().secrets(&h.raw_connection(id))).unwrap()["client_secret"], "new-secret");
}
#[test]
fn atlas_canonical_template_cannot_deploy_other_resources_or_enable_rules() {
    use secops_data::hub::azure::canonical_template;
    let t = canonical_template(&json!({"templates":[arm()]}), "chosen-workspace").unwrap();
    assert_eq!(t["resources"][0]["name"], "chosen-workspace/Microsoft.SecurityInsights/12345678-1234-1234-1234-123456789abc");
    assert_eq!(t["resources"][0]["properties"]["enabled"], false);
    let mut bad = arm();
    bad["resources"][0]["type"] = json!("Microsoft.Resources/deploymentScripts");
    assert!(canonical_template(&json!({"templates":[bad]}), "w").is_err());
}
#[test]
fn azure_deployment_requires_validation_and_consumes_confirmation_once() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let c = h.connection(&a, "azure-sentinel");
    let cid = c["id"].as_str().unwrap();
    assert_eq!(h.call(Some(&a), "POST", &format!("/hub/v1/connections/{cid}/test"), json!({})).0, 200);
    let prepared = h.call(Some(&a), "POST", "/hub/v1/atlas/prepare", json!({"connection_id":cid,"request_key":"one","templates":[arm()]}));
    assert_eq!(prepared.0, 201, "{}", prepared.1);
    let d = &prepared.1["deployment"];
    let id = d["id"].as_str().unwrap();
    let confirm = format!("/hub/v1/atlas/deployments/{id}/confirm");
    assert_eq!(h.call(Some(&a), "POST", &confirm, json!({"digest":d["digest"],"confirm":true})).0, 409);
    assert_eq!(h.call(Some(&a), "POST", &format!("/hub/v1/atlas/deployments/{id}/validate"), json!({})).0, 200);
    assert_eq!(h.call(Some(&a), "POST", &confirm, json!({"digest":"wrong","confirm":true})).0, 409);
    assert_eq!(h.call(Some(&a), "POST", &confirm, json!({"digest":d["digest"],"confirm":true})).0, 202);
    assert_eq!(h.call(Some(&a), "POST", &confirm, json!({"digest":d["digest"],"confirm":true})).0, 409);
    assert_eq!(h.services.calls.borrow().iter().filter(|r| r.method == "PUT").count(), 1);
    assert_eq!(h.call(Some(&a), "GET", &format!("/hub/v1/atlas/deployments/{id}"), json!({})).1["state"], "succeeded");
    assert_eq!(
        h.call(Some(&a), "POST", &format!("/hub/v1/connections/{cid}/enabled"), json!({"enabled":false,"revision":c["revision"]})).0,
        200
    );
    let before = h.services.calls.borrow().len();
    assert_eq!(h.call(Some(&a), "POST", &format!("/hub/v1/atlas/deployments/{id}/validate"), json!({})).0, 409);
    assert_eq!(h.services.calls.borrow().len(), before);
}
#[test]
fn atlas_confirmation_expires_and_scope_changes_cannot_reuse_a_request_key() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let c = h.connection(&a, "azure-sentinel");
    let cid = c["id"].as_str().unwrap();
    h.call(Some(&a), "POST", &format!("/hub/v1/connections/{cid}/test"), json!({}));
    let input = json!({"connection_id":cid,"request_key":"one","templates":[arm()]});
    let p = h.call(Some(&a), "POST", "/hub/v1/atlas/prepare", input.clone()).1;
    let id = p["deployment"]["id"].as_str().unwrap();
    let c2 = h.connection(&a, "azure-sentinel");
    let cid2 = c2["id"].as_str().unwrap();
    h.call(Some(&a), "POST", &format!("/hub/v1/connections/{cid2}/test"), json!({}));
    let mut changed = input;
    changed["connection_id"] = json!(cid2);
    assert_eq!(h.call(Some(&a), "POST", "/hub/v1/atlas/prepare", changed).0, 409);
    h.rt.advance(901000.0);
    assert_eq!(h.call(Some(&a), "POST", &format!("/hub/v1/atlas/deployments/{id}/validate"), json!({})).0, 409);
}
#[test]
fn public_metadata_is_release_snapshot_and_private_downloads_stay_private() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let b = h.session("b", "tb", &["enterprise_customer"]);
    let d = h.draft(&a, "release-author");
    let id = d["id"].as_str().unwrap();
    let p = h.publish(&a, &d, "1.0.0").1;
    let updated=h.call(Some(&a),"PUT",&format!("/hub/v1/drafts/{id}"),json!({"revision":p["revision"],"summary":"Unreleased summary","manifest":{"schema_version":"1.0","name":"Unreleased name","license":"MIT"}}));
    assert_eq!(updated.0, 200);
    let public = h.call(None, "GET", &format!("/hub/v1/items/{id}"), json!({})).1;
    assert_eq!(public["item"]["name"], "Example detection");
    assert_eq!(public["item"]["summary"], "A tested detection");
    assert_eq!(h.call(Some(&a), "POST", &format!("/hub/v1/drafts/{id}/withdraw"), json!({})).0, 200);
    assert_eq!(h.call(None, "GET", &format!("/hub/v1/items/{id}/versions/1.0.0"), json!({})).0, 404);
    assert_eq!(h.call(Some(&b), "GET", &format!("/hub/v1/drafts/{id}/versions/1.0.0"), json!({})).0, 404);
    assert_eq!(
        h.call(Some(&a), "GET", &format!("/hub/v1/drafts/{id}/versions/1.0.0"), json!({})).1["manifest"]["name"],
        "Example detection"
    );
}
#[test]
fn azure_async_validation_requires_completed_what_if_and_a_new_review_after_rotation() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let c = h.connection(&a, "azure-sentinel");
    let cid = c["id"].as_str().unwrap();
    h.call(Some(&a), "POST", &format!("/hub/v1/connections/{cid}/test"), json!({}));
    let p = h.call(Some(&a), "POST", "/hub/v1/atlas/prepare", json!({"connection_id":cid,"request_key":"async","templates":[arm()]})).1;
    let id = p["deployment"]["id"].as_str().unwrap();
    let base=format!("https://management.azure.com/subscriptions/33333333-3333-3333-3333-333333333333/resourceGroups/security-rg/providers/Microsoft.Resources/deployments/atlas-{id}");
    let polling="https://management.azure.com/subscriptions/33333333-3333-3333-3333-333333333333/providers/Microsoft.Resources/locations/uk/operationStatuses/one?api-version=2025-04-01";
    h.services.responses.borrow_mut().insert(
        format!("{base}/validate?api-version=2025-04-01"),
        HttpResponse { status: 202, headers: vec![("location".into(), polling.into())], body: "".into() },
    );
    let path = format!("/hub/v1/atlas/deployments/{id}/validate");
    assert_eq!(h.call(Some(&a), "POST", &path, json!({})).0, 202);
    assert_eq!(
        h.call(
            Some(&a),
            "POST",
            &format!("/hub/v1/atlas/deployments/{id}/confirm"),
            json!({"digest":p["deployment"]["digest"],"confirm":true})
        )
        .0,
        409
    );
    h.services
        .responses
        .borrow_mut()
        .insert(polling.into(), HttpResponse { status: 200, headers: vec![], body: json!({"status":"Succeeded"}).to_string() });
    assert_eq!(h.call(Some(&a), "POST", &path, json!({})).1["state"], "validated");
    h.call(Some(&a), "POST", &format!("/hub/v1/connections/{cid}/rotate"), json!({"revision":1,"secrets":{"client_secret":"replacement"}}));
    assert_eq!(
        h.call(
            Some(&a),
            "POST",
            &format!("/hub/v1/atlas/deployments/{id}/confirm"),
            json!({"digest":p["deployment"]["digest"],"confirm":true})
        )
        .0,
        409
    );
    assert_eq!(h.services.calls.borrow().iter().filter(|r| r.method == "PUT").count(), 0);
}
#[test]
fn atlas_pro_connection_management_does_not_grant_general_secops_connections() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["atlas_pro"]);
    let free = h.session("free", "ta", &["shield_atlas"]);
    assert_eq!(h.call(Some(&a), "GET", "/hub/v1/me", json!({})).1["atlas_deploy"], true);
    assert_eq!(h.call(Some(&a), "GET", "/hub/v1/atlas/connections", json!({})).0, 200);
    assert_eq!(h.call(Some(&a), "GET", "/hub/v1/connections", json!({})).0, 403);
    assert_eq!(h.call(Some(&free), "GET", "/hub/v1/atlas/connections", json!({})).0, 403);
}
#[test]
fn a_revoked_connection_owner_cannot_continue_background_collection() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let c = h.connection(&a, "entra-signins");
    let id = c["id"].as_str().unwrap();
    h.enable(&a, id);
    h.auth.users.clear();
    h.auth.user("a", "ta", &["shield_atlas"], "active");
    h.services.calls.borrow_mut().clear();
    block_on(h.hub().collect_due()).unwrap();
    assert_eq!(h.raw_connection(id)["status"], "paused");
    assert!(h.services.calls.borrow().is_empty());
}
#[test]
fn native_kql_uses_the_owned_fixed_workspace_and_never_ingests_results() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let b = h.session("b", "tb", &["enterprise_customer"]);
    let c = h.connection(&a, "azure-sentinel");
    let cid = c["id"].as_str().unwrap();
    h.call(Some(&a), "POST", &format!("/hub/v1/connections/{cid}/test"), json!({}));
    let raw = h.raw_connection(cid);
    let mut config: Value = serde_json::from_str(raw["config"].as_str().unwrap()).unwrap();
    config["workspace_id"] = json!("44444444-4444-4444-4444-444444444444");
    block_on(h.db.run("UPDATE hub_connections SET config=? WHERE id=?", &[Bind::text(config.to_string()), Bind::text(cid)])).unwrap();
    let input = json!({"connection_id":cid,"query":"SecurityEvent | where Computer has 'workstation' | take 1","start_ms":h.rt.now_ms() as i64-3600000,"end_ms":h.rt.now_ms() as i64,"workspace_id":"attacker-supplied","tenant_id":"tb"});
    assert_eq!(h.call(Some(&b), "POST", "/hub/v1/query/azure", input.clone()).0, 404);
    let url = "https://api.loganalytics.azure.com/v1/workspaces/44444444-4444-4444-4444-444444444444/query";
    h.services.responses.borrow_mut().insert(url.into(),HttpResponse{status:200,headers:vec![],body:json!({"tables":[{"name":"PrimaryResult","columns":[{"name":"Computer","type":"string"},{"name":"Count","type":"long"}],"rows":[["workstation",7]]}]}).to_string()});
    let (status, result) = h.call(Some(&a), "POST", "/hub/v1/query/azure", input.clone());
    assert_eq!(status, 200, "{result}");
    assert_eq!(result["dialect"], "azure-native-kql");
    assert_eq!(result["rows"][0]["Computer"], "workstation");
    assert_eq!(result["rows"][0]["Count"], 7);
    let calls = h.services.calls.borrow();
    let query = calls.iter().find(|r| r.url == url).unwrap();
    let body: Value = serde_json::from_str(&query.body).unwrap();
    assert_eq!(body["query"], input["query"]);
    assert!(body["timespan"].as_str().unwrap().contains('/'));
    assert!(body["workspaces"].is_null());
    drop(calls);
    assert_eq!(secops_data::value(&block_on(h.db.first("SELECT count(*) AS n FROM siem_logs", &[])).unwrap().unwrap())["n"], 0);
    let mut command = input.clone();
    command["query"] = json!(".show databases");
    assert_eq!(h.call(Some(&a), "POST", "/hub/v1/query/azure", command).0, 400);
    let mut old = input;
    old["start_ms"] = json!(h.rt.now_ms() as i64 - 604800001);
    assert_eq!(h.call(Some(&a), "POST", "/hub/v1/query/azure", old).0, 400);
}
#[test]
fn scheduled_detections_require_test_review_and_do_not_match_their_own_alerts() {
    let mut h = TestHub::new();
    let a = h.session("a", "ta", &["enterprise_customer"]);
    let b = h.session("b", "tb", &["enterprise_customer"]);
    let body = json!({"name":"Suspicious event","query":"Logs | where Severity == \"high\" | take 100","frequency_ms":300000,"lookback_ms":3600000,"threshold":1,"severity":"high"});
    let created = h.call(Some(&a), "POST", "/hub/v1/detections", body.clone());
    assert_eq!(created.0, 201, "{}", created.1);
    let id = created.1["id"].as_str().unwrap();
    let endpoint = format!("/hub/v1/detections/{id}");
    assert_eq!(h.call(Some(&b), "POST", &format!("{endpoint}/test"), json!({})).0, 404);
    assert_eq!(h.call(Some(&a), "POST", &format!("{endpoint}/enabled"), json!({"revision":1,"enabled":true})).0, 409);
    let source = json!({"tenant_id":"ta","id":"source","provider":"webhook"});
    let event = json!({"id":"e1","timestamp":iso_from_ms(h.rt.now_ms()-60000.0),"title":"Suspicious","severity":"high"});
    block_on(h.hub().ingest_batch(&source, &[event])).unwrap();
    assert_eq!(h.call(Some(&a), "POST", &format!("{endpoint}/test"), json!({})).1["matches"], 1);
    assert_eq!(
        secops_data::value(&block_on(h.db.first("SELECT count(*) AS n FROM siem_logs WHERE alert=1", &[])).unwrap().unwrap())["n"],
        0
    );
    assert_eq!(h.call(Some(&a), "POST", &format!("{endpoint}/enabled"), json!({"revision":1,"enabled":true})).0, 200);
    block_on(h.hub().detect_due()).unwrap();
    block_on(h.hub().detect_due()).unwrap();
    assert_eq!(
        secops_data::value(&block_on(h.db.first("SELECT count(*) AS n FROM siem_logs WHERE alert=1", &[])).unwrap().unwrap())["n"],
        1
    );
    // Even a broad query counts only source evidence, not its emitted alert.
    assert_eq!(h.call(Some(&a), "POST", &format!("{endpoint}/test"), json!({})).1["matches"], 1);
    h.auth.users.clear();
    h.auth.user("a", "ta", &["shield_atlas"], "active");
    h.rt.advance(300001.0);
    block_on(h.hub().detect_due()).unwrap();
    assert_eq!(
        secops_data::value(&block_on(h.db.first("SELECT status FROM hub_detections WHERE id=?", &[Bind::text(id)])).unwrap().unwrap())
            ["status"],
        "paused"
    );
    h.auth.user("b", "tb", &["enterprise_customer"], "active");
    let mut invalid = body;
    invalid["query"] = json!("Logs | summarize count()");
    assert_eq!(h.call(Some(&b), "POST", "/hub/v1/detections", invalid).0, 400);
}
#[test]
fn moderation_is_admin_only_and_binds_the_review_to_an_immutable_release() {
    let mut h = TestHub::new();
    let author = h.session("author", "ta", &["shield_atlas"]);
    let moderator = h.session("reviewer", "platform", &["admin"]);
    let draft = h.draft(&author, "review-target");
    let id = draft["id"].as_str().unwrap();
    let v1 = h.publish(&author, &draft, "1.0.0").1;
    assert_eq!(h.call(Some(&author), "GET", "/hub/v1/moderation", json!({})).0, 404);
    let endpoint = format!("/hub/v1/moderation/{id}");
    assert_eq!(h.call(Some(&moderator), "GET", &endpoint, json!({})).1["item"]["digest"], v1["digest"]);
    let review = json!({"status":"reviewed","version":"1.0.0","digest":v1["digest"],"reason":"Inspected permissions and query for this exact release"});
    assert_eq!(h.call(Some(&author), "POST", &endpoint, review.clone()).0, 404);
    assert_eq!(h.call(Some(&moderator), "POST", &endpoint, review.clone()).0, 200);
    assert_eq!(h.call(None, "GET", &format!("/hub/v1/items/{id}"), json!({})).1["item"]["status"], "reviewed");
    let current = h.call(Some(&author), "GET", "/hub/v1/drafts", json!({})).1["items"][0].clone();
    let v2 = h.publish(&author, &current, "2.0.0");
    assert_eq!(v2.0, 201);
    assert_eq!(h.call(Some(&moderator), "POST", &endpoint, review).0, 409);
    assert_eq!(h.call(None, "GET", &format!("/hub/v1/items/{id}"), json!({})).1["item"]["status"], "community");
    let records = block_on(h.db.all("SELECT reason,version,applied FROM hub_moderation", &[])).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(secops_data::value(&records[0])["version"], "1.0.0");
    assert_eq!(secops_data::value(&records[0])["applied"], 1);
}
