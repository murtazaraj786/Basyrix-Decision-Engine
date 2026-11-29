use basyrix_auth::testing::{FakeAuthDb, HostCrypto};
use basyrix_auth::{Credentials, TokenEnv};
use basyrix_http::testing::{TestRuntime, EPOCH_MS};
use basyrix_http::{Bind, Db};
use pollster::block_on;
use secops_data::store::{maintenance, Portal};
use secops_data::{kql, App, Request};
use serde_json::{json, Value};
use spyshield_api::testing::SqliteDb;
use std::cell::RefCell;

struct Harness {
    db: SqliteDb,
    auth: FakeAuthDb,
    rt: TestRuntime,
}
impl Harness {
    fn new() -> Self {
        let mut auth = FakeAuthDb::default();
        auth.api_key("a", "a", "tenant-a", &["enterprise_customer"], None, None);
        auth.api_key("b", "b", "tenant-b", &["enterprise_customer"], None, None);
        auth.api_key("reader", "reader", "tenant-a", &["enterprise_customer"], None, Some(&["secops:read"]));
        auth.api_key("shield", "shield", "tenant-a", &["shield_atlas"], None, None);
        Self { db: SqliteDb::default(), auth, rt: TestRuntime::at(EPOCH_MS) }
    }
    fn call(&self, key: Option<&str>, method: &str, path: &str, input: Value, machine: bool) -> (u16, Value) {
        let env = TokenEnv::default();
        let app = App { db: &self.db, auth_db: &self.auth, crypto: &HostCrypto::default(), rt: &self.rt, token_env: &env };
        let reply = block_on(app.handle(
            &Request {
                method,
                path,
                credentials: Credentials { x_api_key: key, ..Default::default() },
                cross_origin: false,
                machine_host: machine,
            },
            &input.to_string(),
        ))
        .unwrap();
        (reply.status, serde_json::from_str(&reply.body).unwrap_or(json!(reply.body)))
    }
    fn ingest(&self, key: &str, events: Value) -> (u16, Value) {
        self.call(Some(key), "POST", "/siem/v1/ingest/generic", json!({"events":events}), true)
    }
    fn query(&self, key: &str, q: &str) -> (u16, Value) {
        self.call(
            Some(key),
            "POST",
            "/siem/v1/query",
            json!({"query":q,"start_ms":EPOCH_MS as i64-3600000,"end_ms":EPOCH_MS as i64+1000}),
            false,
        )
    }
}
#[test]
fn all_reads_and_writes_require_current_secops_grants() {
    let h = Harness::new();
    assert_eq!(h.call(None, "GET", "/siem/v1/sources", json!({}), false).0, 401);
    assert_eq!(h.call(Some("shield"), "GET", "/siem/v1/sources", json!({}), false).0, 403);
    assert_eq!(h.ingest("reader", json!([{"id":"1"}])).0, 403);
    assert_eq!(h.query("reader", "SecurityEvent | take 1").0, 200);
    assert_eq!(h.call(Some("a"), "POST", "/siem/v1/query", json!({}), true).0, 404);
}
#[test]
fn ingestion_is_deduplicated_and_tenant_payload_cannot_override_scope() {
    let h = Harness::new();
    let event = json!({"id":"same","tenant_id":"tenant-b","Computer":"<img src=x onerror=alert(1)>","password":"secret","nested":{"access_token":"secret"}});
    assert_eq!(h.ingest("a", json!([event.clone(), event])).0, 202);
    assert_eq!(h.ingest("b", json!([{"id":"same","Computer":"other"}])).0, 202);
    let (status, a) = h.query("a", "SecurityEvent");
    assert_eq!(status, 200, "{a}");
    assert_eq!(a["rows"].as_array().unwrap().len(), 1);
    assert_eq!(a["rows"][0]["Computer"], "<img src=x onerror=alert(1)>");
    assert!(!a["rows"][0]["RawData"].as_str().unwrap().contains("secret"));
    let (_, b) = h.query("b", "SecurityEvent | project Computer");
    assert_eq!(b["rows"][0]["Computer"], "other");
}
#[test]
fn invalid_batch_does_not_write_any_logs() {
    let h = Harness::new();
    assert_eq!(h.ingest("a", json!([{"id":"ok"},{"timestamp":"invalid"}])).0, 400);
    assert_eq!(h.query("a", "Logs").1["rows"], json!([]));
}
#[test]
fn bounded_kql_executes_predicates_projection_grouping_and_literal_injection_safely() {
    let h = Harness::new();
    h.ingest(
        "a",
        json!([{"id":"1","Computer":"alpha","Severity":"high","Message":"sql'; DROP TABLE siem_logs; --"},
        {"id":"2","Computer":"beta","Severity":"low"},{"id":"3","Computer":"alpha","Severity":"high"}]),
    );
    let (_,r) = h.query("a","Logs | where (Computer == 'alpha' and Severity == 'high') or Computer == 'none' | summarize count() by Computer | order by Count desc");
    assert_eq!(r["rows"][0]["Count"], 2, "{r}");
    let (_, r) = h.query("a", r#"Logs | where Message contains "sql'; DROP TABLE siem_logs; --" | project Computer | take 1"#);
    assert_eq!(r["rows"][0]["Computer"], "alpha");
    let (_, r) = h.query("a", "Logs | where TimeGenerated > ago(1h) | summarize count() by bin(TimeGenerated, 1h)");
    assert_eq!(r["rows"][0]["Count"], 3, "{r}");
    assert_eq!(h.query("a", "Logs | where Computer contains '%'").1["rows"], json!([]));
}
#[test]
fn endpoint_hunts_match_literals_across_sources_without_broadening_scope() {
    let h = Harness::new();
    let device = |name| json!({"@odata.type":"#microsoft.graph.security.deviceEvidence","deviceDnsName":name});
    let evidence = vec![device("HOST.EXAMPLE"), device("host.example")];
    let defender = json!({"events":[{"id":"d","title":"Autorun edit","evidence":evidence},
        {"id":"many","evidence":[device("host.example"),device("other.example")]}]});
    assert_eq!(h.call(Some("a"), "POST", "/siem/v1/ingest/defender", defender, true).0, 202);
    let events = json!([{"id":"s","Computer":"host.example","Message":"AUTORUN 100%_"},
        {"id":"extra","Computer":"host.example.net","Message":"separate"}]);
    h.ingest("a", events.clone());
    h.ingest("b", events);
    let (status, rows) = h.query("reader", r#"Logs | search "autorun" | where Computer =~ "host.example" | project Title, Computer"#);
    assert_eq!(status, 200);
    assert_eq!(rows["rows"].as_array().unwrap().len(), 2);
    assert_eq!(h.query("a", r#"Logs | search "%_" | where Computer !~ "other.example""#).1["rows"].as_array().unwrap().len(), 1);
    assert_eq!(h.query("a", r#"Logs | where Computer == "" | project Computer"#).1["rows"], json!([{"Computer":""}]));
    assert_eq!(h.query("a", r#"Logs | search "deviceEvidence""#).1["rows"], json!([]));
    assert_eq!(h.query("a", r#"Logs | search """#).0, 400);
    assert_eq!(h.query("a", r#"Logs | where TimeGenerated =~ "now""#).0, 400);
    assert_eq!(h.query("a", "Logs | where Title =~ 123").0, 400);
}
#[test]
fn unsupported_syntax_and_pipeline_reordering_are_visible_errors() {
    for q in [
        "Logs | join Logs",
        "Logs | where tenant_id == 'b'",
        "Logs; DELETE FROM siem_logs",
        "Logs | take 1 | where Computer == 'a'",
        "Logs | project Computer | where Computer == 'a'",
        "Logs | where Computer has 'abc'",
        "Logs | take 1000000",
        "Logs | where Message matches regex '.*'",
    ] {
        assert!(kql::compile(q, "a", EPOCH_MS as i64, EPOCH_MS as i64 - 3600000, EPOCH_MS as i64).is_err(), "{q}");
    }
}
#[test]
fn time_and_row_limits_are_enforced_independently_of_kql() {
    let now = EPOCH_MS as i64;
    assert!(kql::compile("Logs", "a", now, now - 8 * 86400000, now).is_err());
    let q = kql::compile("Logs | take 2", "a", now, now - 3600000, now).unwrap();
    assert!(q.sql.contains("tenant_id=?") && q.sql.ends_with("LIMIT 3"));
    assert_eq!(q.binds[0], Bind::text("a"));
}
struct FakePortal {
    sent: RefCell<Vec<Value>>,
    fail: bool,
}
impl Portal for FakePortal {
    async fn alert(&self, event: &Value) -> Result<Value, String> {
        self.sent.borrow_mut().push(event.clone());
        if self.fail {
            Err("offline".into())
        } else {
            Ok(json!({"situation_id":"situation-1"}))
        }
    }
}
#[test]
fn durable_alert_outbox_retries_without_new_ingestion_and_uses_stable_ids() {
    let h = Harness::new();
    h.ingest("a", json!([{"id":"1","alert":true,"Title":"Alert","Severity":"high","tenant_id":"tenant-b"}]));
    let offline = FakePortal { sent: RefCell::new(vec![]), fail: true };
    block_on(maintenance(&h.db, &offline, EPOCH_MS as i64 + 100)).unwrap();
    let online = FakePortal { sent: RefCell::new(vec![]), fail: false };
    block_on(maintenance(&h.db, &online, EPOCH_MS as i64 + 200)).unwrap();
    assert!(online.sent.borrow().is_empty());
    block_on(maintenance(&h.db, &online, EPOCH_MS as i64 + 130000)).unwrap();
    assert_eq!(online.sent.borrow().len(), 1);
    let sent = online.sent.borrow();
    assert_eq!(sent[0]["event_id"], offline.sent.borrow()[0]["event_id"]);
    assert_eq!(sent[0]["tenant_id"], "tenant-a");
    assert!(sent[0]["timestamp"].as_str().unwrap().starts_with("2026-01-01T"));
    drop(sent);
    block_on(maintenance(&h.db, &online, EPOCH_MS as i64 + 200000)).unwrap();
    assert_eq!(online.sent.borrow().len(), 1);
}
#[test]
fn promotion_cannot_cross_tenants_and_only_queues_a_situation() {
    let h = Harness::new();
    h.ingest("a", json!([{"id":"one"}]));
    let id = h.query("a", "Logs").1["rows"][0]["EventId"].clone();
    assert_eq!(h.call(Some("b"), "POST", "/siem/v1/promote", json!({"event_id":id}), false).0, 404);
    assert_eq!(h.call(Some("reader"), "POST", "/siem/v1/promote", json!({"event_id":id}), false).0, 403);
    assert_eq!(h.call(Some("a"), "POST", "/siem/v1/promote", json!({"event_id":id}), false).0, 202);
    let portal = FakePortal { sent: RefCell::new(vec![]), fail: false };
    block_on(maintenance(&h.db, &portal, EPOCH_MS as i64 + 100)).unwrap();
    assert_eq!(portal.sent.borrow().len(), 1);
}
#[test]
fn retention_preserves_undelivered_alerts() {
    let h = Harness::new();
    h.ingest("a", json!([{"id":"log"},{"id":"alert","alert":true}]));
    let portal = FakePortal { sent: RefCell::new(vec![]), fail: true };
    block_on(maintenance(&h.db, &portal, EPOCH_MS as i64 + 31 * 86400000)).unwrap();
    let rows = block_on(h.db.all("SELECT id FROM siem_logs", &[])).unwrap();
    assert_eq!(rows.len(), 1);
}
#[test]
fn quotas_are_atomic_and_saved_queries_have_owner_delete_boundaries() {
    let h = Harness::new();
    block_on(secops_data::store::schema(&h.db)).unwrap();
    assert!(block_on(secops_data::store::budget(&h.db, "a", "ingest", 1, 9999, 10000)).unwrap());
    assert!(!block_on(secops_data::store::budget(&h.db, "a", "ingest", 1, 2, 10000)).unwrap());
    assert!(block_on(secops_data::store::budget(&h.db, "a", "ingest", 1, 1, 10000)).unwrap());
    let (_, saved) =
        h.call(Some("a"), "POST", "/siem/v1/saved", json!({"name":"High severity","query":"Logs | where Severity == 'high'"}), false);
    let path = format!("/siem/v1/saved/{}", saved["id"].as_str().unwrap());
    assert_eq!(h.call(Some("b"), "DELETE", &path, json!({}), false).0, 404);
    assert_eq!(h.call(Some("a"), "DELETE", &path, json!({}), false).0, 200);
}
#[test]
fn vendor_push_adapters_normalize_supported_shapes() {
    let h = Harness::new();
    for (source, event) in [
        ("sentinel", json!({"SystemAlertId":"s1","AlertName":"Sign-in alert","Computer":"device","Severity":"High"})),
        ("defender", json!({"id":"d1","title":"Device alert","alert":true,"deviceDnsName":"device","severity":"medium"})),
        ("splunk", json!({"event":{"id":"s1","host":"device","message":"log","severity":"low"}})),
        ("elastic", json!({"_id":"e1","_source":{"host":{"name":"device"},"event":{"kind":"alert"},"rule":{"name":"Rule"}}})),
    ] {
        let path = format!("/siem/v1/ingest/{source}");
        let (status, body) = h.call(Some("a"), "POST", &path, json!({"events":[event]}), true);
        assert_eq!(status, 202, "{source}: {body}");
    }
    let (_, r) = h.query("a", "Logs | summarize count() by Source");
    assert_eq!(r["rows"].as_array().unwrap().len(), 4);
}

#[test]
fn adapter_preserves_splunk_wrapper_time_and_rejects_ambiguous_ids() {
    let rt = TestRuntime::at(EPOCH_MS);
    let record = secops_data::normalize::record("splunk", &json!({"time":1767225599,"event":{"id":"s1","host":"device"}}), &rt).unwrap();
    assert_eq!(record.time, 1767225599000);
    assert!(secops_data::normalize::record("generic", &json!({"id":"x".repeat(129)}), &rt).is_err());
    assert!(secops_data::normalize::record("generic", &json!({"id":"bad\u{0000}id"}), &rt).is_err());
    assert!(secops_data::normalize::record("defender", &json!({"id":"def1","title":"Alert"}), &rt).unwrap().alert);
}

#[test]
fn event_type_numbers_are_not_used_as_unique_source_identifiers() {
    let h = Harness::new();
    let events = json!([{"EventId":4688,"Computer":"alpha"},{"EventId":4688,"Computer":"beta"}]);
    assert_eq!(h.ingest("a", events).0, 202);
    assert_eq!(h.query("a", "Logs").1["rows"].as_array().unwrap().len(), 2);
}

#[test]
fn repeated_key_labels_do_not_confer_saved_hunt_ownership() {
    let mut h = Harness::new();
    h.auth.api_key("second-key", "a", "tenant-a", &["enterprise_customer"], None, None);
    h.auth.api_keys.borrow_mut().last_mut().unwrap().set("id", basyrix_http::Raw::string("distinct-second-key"));
    let (_, saved) = h.call(Some("a"), "POST", "/siem/v1/saved", json!({"name":"Owned hunt","query":"Logs | take 1"}), false);
    let path = format!("/siem/v1/saved/{}", saved["id"].as_str().unwrap());
    assert_eq!(h.call(Some("second-key"), "DELETE", &path, json!({}), false).0, 404);
    assert_eq!(h.call(Some("a"), "DELETE", &path, json!({}), false).0, 200);
}

#[test]
fn query_parameter_and_result_byte_budgets_fail_visibly() {
    let h = Harness::new();
    let predicates = (0..70).map(|i| format!("Computer == '{i}'")).collect::<Vec<_>>().join(" or ");
    assert_eq!(h.query("a", &format!("Logs | where {predicates}")).0, 400);
    for batch in 0..5 {
        let events = (0..40).map(|i| json!({"id":format!("{batch}-{i}"),"Message":"x".repeat(11500)})).collect::<Vec<_>>();
        assert_eq!(h.ingest("a", json!(events)).0, 202);
    }
    let (status, result) = h.query("a", "Logs");
    assert_eq!(status, 200);
    assert_eq!(result["truncated"], true);
    assert!(result["rows"].as_array().unwrap().len() < 200);
    assert!(result.to_string().len() < 2_200_000);
}

#[test]
fn seven_day_picker_tolerates_transport_delay_without_expanding_query_scope() {
    let client = EPOCH_MS as i64;
    let server = client + 250;
    let q = kql::compile("Logs", "tenant-a", server, client - 7 * 86_400_000, client).unwrap();
    assert_eq!(q.start_ms, server - 7 * 86_400_000);
    assert_eq!(q.end_ms, client);
    let q = kql::compile("Logs", "tenant-a", server, client - 3_600_000, server + 5_000).unwrap();
    assert_eq!(q.end_ms, server);
    assert!(kql::compile("Logs", "tenant-a", server, client - 8 * 86_400_000, client).is_err());
}
