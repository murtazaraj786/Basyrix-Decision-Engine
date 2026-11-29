//! SecOps data plane. Additive tables in the existing SecOps database; no replacement of its
//! situations, Council or governed response APIs. Large-scale storage is a separate release gate.
pub mod hub;
pub mod kql;
pub mod normalize;
pub mod store;
#[cfg(target_arch = "wasm32")]
mod worker;

use basyrix_auth::token::Crypto;
use basyrix_auth::{authenticate, require_surface_access, Action, AuthContext, Credentials, Kind, Outcome, Surface, TokenEnv};
use basyrix_http::{Bind, Db, Fault, Reply, Runtime};
use serde_json::{json, Value};

pub const PREFIX: &str = "/siem/v1";
pub const SOURCES: &[&str] = &["generic", "sentinel", "splunk", "elastic", "defender", "shield"];

pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub credentials: Credentials<'a>,
    pub cross_origin: bool,
    pub machine_host: bool,
}
pub struct App<'a, D, A, C, R> {
    pub db: &'a D,
    pub auth_db: &'a A,
    pub crypto: &'a C,
    pub rt: &'a R,
    pub token_env: &'a TokenEnv,
}
fn reply(status: u16, value: Value) -> Reply {
    Reply::json(status, value.to_string())
}
pub fn value(row: &basyrix_http::Object) -> Value {
    serde_json::from_str(&row.to_json()).unwrap_or(Value::Null)
}
fn text<'a>(input: &'a Value, key: &str, max: usize) -> Option<&'a str> {
    input.get(key)?.as_str().filter(|s| !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control))
}
impl<D: Db, A: Db, C: Crypto, R: Runtime> App<'_, D, A, C, R> {
    pub async fn handle(&self, request: &Request<'_>, raw: &str) -> Result<Reply, Fault> {
        let path = request.path.strip_prefix(PREFIX).unwrap_or("");
        if request.path == "/siem/v1/health" && request.method == "GET" {
            return Ok(reply(200, json!({"service":"secops-data","status":"ok","query_dialect":"bounded-kql-v1"})));
        }
        let parts = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
        if request.machine_host && !(request.method == "POST" && matches!(parts.as_slice(), ["ingest", _])) {
            return Ok(Reply::not_found());
        }
        let auth = match authenticate(self.auth_db, self.crypto, self.rt, self.token_env, request.credentials).await? {
            Outcome::Rejected(r) => return Ok(r),
            Outcome::Identity(a) => a,
        };
        if auth.kind == Kind::Guest {
            return Ok(Reply::detail(401, "sign in or supply a scoped SecOps API key"));
        }
        let write = matches!(request.method, "POST" | "PUT" | "DELETE") && !matches!(path, "/query" | "/validate");
        if let Some(denied) = require_surface_access(&auth, Surface::Secops, if write { Action::Write } else { Action::Read }) {
            return Ok(denied);
        }
        if request.cross_origin && auth.kind == Kind::Session && request.method != "GET" {
            return Ok(Reply::detail(403, "cross-origin requests are not allowed"));
        }
        if request.machine_host && auth.kind != Kind::ApiKey {
            return Ok(Reply::detail(401, "machine ingestion requires a scoped API key"));
        }
        if raw.len() > 1_048_576 {
            return Ok(Reply::detail(413, "ingestion body exceeds 1 MiB"));
        }
        let input: Value = if raw.is_empty() {
            json!({})
        } else {
            match serde_json::from_str::<Value>(raw) {
                Ok(v) if v.is_object() => v,
                _ => return Ok(Reply::detail(400, "expected a JSON object")),
            }
        };
        store::schema(self.db).await?;
        let tenant = &auth.tenant_id;
        let now = self.rt.now_ms() as i64;
        match (request.method, parts.as_slice()) {
            ("GET", ["schema"]) => Ok(reply(
                200,
                json!({
                    "table":"SecurityEvent","aliases":["Logs"],"columns":kql::COLUMNS,
                    "operators":["search","where","filter","project","sort by","order by","take","limit","summarize count() by","bin(TimeGenerated, duration)"],
                    "comparisons":["==","!=","=~","!~","<","<=",">",">=","contains","contains_cs","startswith","endswith"],
                    "sources":SOURCES,"dialect":"bounded-kql-v1","max_window_days":7,"retention_days":30,
                    "batch_events":100,"max_event_bytes":16384,"daily_event_budget":10000,"max_query_parameters":64,"max_result_bytes":2097152
                }),
            )),
            ("POST", ["ingest", source]) if SOURCES.contains(source) => {
                let Some(items) = input.get("events").and_then(Value::as_array).filter(|e| !e.is_empty() && e.len() <= 100) else {
                    return Ok(Reply::detail(400, "events must contain 1 to 100 JSON objects"));
                };
                // Validate the WHOLE batch before any log is written. Atomic D1 batch, stable ids,
                // tenant-derived ownership and retries do not overwrite prior evidence.
                let mut rows = Vec::new();
                for item in items {
                    let record = match normalize::record(source, item, self.rt) {
                        Ok(r) => r,
                        Err(e) => return Ok(Reply::detail(400, &e)),
                    };
                    let external = record.external_id.clone().unwrap_or(self.crypto.sha256_hex(&item.to_string()).await?);
                    let id = self.crypto.sha256_hex(&format!("{tenant}\0{source}\0{external}")).await?;
                    rows.push(record.binds(tenant, source, &id, now));
                }
                if !store::budget(self.db, tenant, "ingest", now / 86_400_000, rows.len() as i64, 10000).await? {
                    return Ok(Reply::detail(429, "daily tenant ingestion budget reached"));
                }
                self.db.batch(store::INSERT_LOG, &rows).await?;
                Ok(reply(202, json!({"accepted":rows.len(),"duplicate_policy":"first_write_wins","delivery":"durable","tenant_id":tenant})))
            }
            ("POST", ["query" | "validate"]) => {
                if !store::budget(self.db, tenant, "query", now / 60_000, 1, 60).await? {
                    return Ok(Reply::detail(429, "tenant query limit reached; retry next minute"));
                }
                let Some(query) = input.get("query").and_then(Value::as_str) else {
                    return Ok(Reply::detail(400, "query is required"));
                };
                let start = input.get("start_ms").and_then(Value::as_i64).unwrap_or(now - 3_600_000);
                let end = input.get("end_ms").and_then(Value::as_i64).unwrap_or(now);
                let compiled = match kql::compile(query, tenant, now, start, end) {
                    Ok(c) => c,
                    Err(e) => return Ok(Reply::detail(400, &e)),
                };
                if path == "/validate" {
                    return Ok(reply(200, json!({"valid":true,"columns":compiled.columns,"dialect":"bounded-kql-v1"})));
                }
                let began = self.rt.now_ms();
                let mut rows = self.db.all(&compiled.sql, &compiled.binds).await?;
                let mut truncated = rows.len() > compiled.limit;
                rows.truncate(compiled.limit);
                let mut bytes = 0_usize;
                let keep = rows
                    .iter()
                    .take_while(|row| {
                        bytes += row.to_json().len();
                        bytes <= 2_097_152
                    })
                    .count();
                truncated |= keep < rows.len();
                rows.truncate(keep);
                // Audit stores operator identity/count/duration, never the search text or results.
                self.db
                    .run(
                        "INSERT INTO siem_audit(id,tenant_id,actor,action,target,at_ms,detail) VALUES(?,?,?,?,?,?,?)",
                        &[
                            Bind::text(self.rt.random_uuid()),
                            Bind::text(tenant),
                            Bind::text(&auth.subject),
                            Bind::text("query"),
                            Bind::text("SecurityEvent"),
                            Bind::int(now),
                            Bind::text(json!({"rows":rows.len(),"truncated":truncated}).to_string()),
                        ],
                    )
                    .await?;
                Ok(reply(
                    200,
                    json!({"columns":compiled.columns,"rows":rows.iter().map(value).collect::<Vec<_>>(),
                    "truncated":truncated,"elapsed_ms":self.rt.now_ms()-began,"window":{"start_ms":compiled.start_ms,"end_ms":compiled.end_ms},
                    "dialect":"bounded-kql-v1","time_format":"UTC epoch milliseconds"}),
                ))
            }
            ("GET", ["sources"]) => {
                let rows = self.db.all("SELECT source, count(*) AS events, max(ingested_ms) AS last_ingested_ms, sum(alert) AS alerts, sum(CASE WHEN alert=1 AND delivered_ms IS NULL THEN 1 ELSE 0 END) AS pending_alerts FROM siem_logs WHERE tenant_id=? GROUP BY source ORDER BY source",
                    &[Bind::text(tenant)]).await?;
                Ok(reply(200, json!({"sources":rows.iter().map(value).collect::<Vec<_>>(),"retention_days":30,"daily_event_budget":10000})))
            }
            ("POST", ["promote"]) => {
                let Some(id) = text(&input, "event_id", 64) else {
                    return Ok(Reply::detail(400, "event_id is required"));
                };
                let changed = self
                    .db
                    .first(
                        "UPDATE siem_logs SET alert=1 WHERE tenant_id=? AND id=? RETURNING id,delivered_ms,situation_id",
                        &[Bind::text(tenant), Bind::text(id)],
                    )
                    .await?;
                let Some(row) = changed else { return Ok(Reply::not_found()) };
                self.audit(&auth, "promote", id, now, json!({})).await?;
                Ok(reply(
                    202,
                    json!({"accepted":true,"event":value(&row),"note":"The alert is delivered to the existing situation queue. No response action is executed."}),
                ))
            }
            ("GET", ["saved"]) => {
                let rows = self
                    .db
                    .all(
                        "SELECT id,name,query,created_by,created_ms FROM siem_saved WHERE tenant_id=? ORDER BY created_ms DESC LIMIT 100",
                        &[Bind::text(tenant)],
                    )
                    .await?;
                Ok(reply(200, json!({"queries":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            ("POST", ["saved"]) => {
                let creator = self.saved_creator(&auth, request.credentials).await?;
                let (Some(name), Some(query)) = (text(&input, "name", 80), input.get("query").and_then(Value::as_str)) else {
                    return Ok(Reply::detail(400, "name and query are required"));
                };
                if let Err(e) = kql::compile(query, tenant, now, now - 3_600_000, now) {
                    return Ok(Reply::detail(400, &e));
                }
                let id = self.rt.random_uuid();
                if !store::budget(self.db, tenant, "save", now / 86_400_000, 1, 100).await? {
                    return Ok(Reply::detail(429, "daily saved query limit reached"));
                }
                self.db
                    .run(
                        "INSERT INTO siem_saved(id,tenant_id,name,query,created_by,created_ms) VALUES(?,?,?,?,?,?)",
                        &[Bind::text(&id), Bind::text(tenant), Bind::text(name), Bind::text(query), Bind::text(&creator), Bind::int(now)],
                    )
                    .await?;
                Ok(reply(201, json!({"id":id})))
            }
            ("DELETE", ["saved", id]) => {
                let creator = self.saved_creator(&auth, request.credentials).await?;
                let row = self
                    .db
                    .first(
                        "DELETE FROM siem_saved WHERE tenant_id=? AND id=? AND created_by=? RETURNING id",
                        &[Bind::text(tenant), Bind::text(*id), Bind::text(&creator)],
                    )
                    .await?;
                Ok(if row.is_some() { reply(200, json!({"deleted":true})) } else { Reply::not_found() })
            }
            ("GET", ["audit"]) => {
                let rows = self
                    .db
                    .all(
                        "SELECT actor,action,target,at_ms,detail FROM siem_audit WHERE tenant_id=? ORDER BY at_ms DESC LIMIT 100",
                        &[Bind::text(tenant)],
                    )
                    .await?;
                Ok(reply(200, json!({"audit":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            _ => Ok(Reply::not_found()),
        }
    }
    async fn saved_creator(&self, auth: &AuthContext, credentials: Credentials<'_>) -> Result<String, Fault> {
        if auth.kind != Kind::ApiKey {
            return Ok(auth.subject.clone());
        }
        // Key labels are human-readable and not unique. Resolve the verified credential's stable
        // record id rather than granting ownership to any other key that reuses its label.
        let presented = credentials
            .x_api_key
            .unwrap_or_else(|| basyrix_http::text::js_trim(credentials.authorization.and_then(|s| s.get(6..)).unwrap_or("")));
        let hash = self.crypto.sha256_hex(presented).await?;
        let record = basyrix_auth::store::get_api_key_by_hash(self.auth_db, self.rt, &hash)
            .await?
            .filter(|key| !key.revoked)
            .ok_or_else(|| Fault::new("credential no longer available"))?;
        Ok(format!("api-key-id:{}", record.id))
    }
    async fn audit(&self, auth: &AuthContext, action: &str, target: &str, now: i64, detail: Value) -> Result<(), Fault> {
        self.db
            .run(
                "INSERT INTO siem_audit(id,tenant_id,actor,action,target,at_ms,detail) VALUES(?,?,?,?,?,?,?)",
                &[
                    Bind::text(self.rt.random_uuid()),
                    Bind::text(&auth.tenant_id),
                    Bind::text(&auth.subject),
                    Bind::text(action),
                    Bind::text(target),
                    Bind::int(now),
                    Bind::text(detail.to_string()),
                ],
            )
            .await
    }
}
