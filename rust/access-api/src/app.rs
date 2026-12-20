//! HTTP surface of Basyrix Access, mounted at `/access/v1`. Tenant scoping is always the caller's
//! own tenant. Every state change lands in the hash-chained audit log. Nothing here provisions
//! access in another system: outputs are reviewed plans, templates and proposals.
use crate::audit::{self, Event, GENESIS};
use crate::model::*;
use crate::net::{b64url, safe_base_url, urldec, urlenc, valid_secret_ref, Net, Outbound, Secrets, TOKEN_KEY, TOKEN_KEY_PREVIOUS};
use crate::store::{i, n, s, schema, t, val};
use crate::{arm, catalog, collect, connectors, diff, policy, posture, report, scope, validate};
use basyrix_auth::permissions::grants_for_roles;
use basyrix_auth::token::Crypto;
use basyrix_auth::{authenticate, require_surface_access, Action, Credentials, Kind, Outcome, Surface, TokenEnv};
use basyrix_http::{Db, Fault, Object, Reply, Runtime};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const PREFIX: &str = "/access/v1";
const DAY: i64 = 86_400_000;
const MAX_BODY: usize = 1_048_576;
const MAX_CONNECTIONS: i64 = 100;
/// Where Microsoft returns the partner after sign-in. Register exactly this redirect URI on the application.
pub const GDAP_REDIRECT: &str = "https://access.basyrix.com/access/v1/gdap/callback";
/// A key older than this is flagged as due, whether or not Basyrix can see it (the policy lives in docs/key-rotation.md).
const ROTATE_AFTER_DAYS: i64 = 90;
fn aad(tenant: &str, connection: &str) -> String {
    format!("access-delegated:{tenant}:{connection}")
}
fn rank(sev: &str) -> u8 {
    match sev {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        _ => 3,
    }
}
fn esc(t: &str) -> String {
    t.chars()
        .map(|c| match c {
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '&' => "&amp;".into(),
            '"' => "&quot;".into(),
            c => c.to_string(),
        })
        .collect()
}
fn hex_bytes(h: &str) -> Vec<u8> {
    (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect()
}
/// The page Microsoft sends the browser back to. It only reports the outcome and returns to the app.
fn gdap_page(ok: bool, msg: &str) -> Reply {
    let flag = if ok { "ok" } else { "failed" };
    Reply {
        status: 200,
        content_type: "text/html; charset=utf-8",
        body: format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Basyrix | Access</title><meta http-equiv=\"refresh\" content=\"2;url=/?view=connections&amp;gdap={flag}\"></head><body style=\"font-family:system-ui;background:#0A0C10;color:#E2E8F0;padding:32px\"><p>{}</p><p><a style=\"color:#37C3EC\" href=\"/?view=connections&amp;gdap={flag}\">Return to Access</a></p></body></html>",
            esc(msg)
        ),
    }
}

struct Collection {
    results: Vec<Value>,
    warnings: Vec<String>,
}
fn severity_counts(fs: &[Value]) -> Value {
    let c = |sev: &str| fs.iter().filter(|f| f["severity"] == sev).count();
    json!({"critical":c("critical"),"high":c("high"),"medium":c("medium"),"low":c("low")})
}
fn finding_key(f: &Value) -> String {
    format!("{}|{}", f["rule"].as_str().unwrap_or(""), f["subject"].as_str().unwrap_or(""))
}
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub credentials: Credentials<'a>,
    pub cross_origin: bool,
}
pub struct App<'a, D, A, C, R, N, X> {
    pub db: &'a D,
    pub auth_db: &'a A,
    pub crypto: &'a C,
    pub rt: &'a R,
    pub token_env: &'a TokenEnv,
    pub net: &'a N,
    pub secrets: &'a X,
}
fn ok(status: u16, v: Value) -> Reply {
    Reply::json(status, v.to_string())
}
fn bad(status: u16, d: &str) -> Reply {
    Reply::detail(status, d)
}
fn q<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| kv.strip_prefix(key)?.strip_prefix('=')).filter(|v| !v.is_empty())
}
fn text<'a>(v: &'a Value, k: &str, max: usize) -> Option<&'a str> {
    v.get(k)?.as_str().map(str::trim).filter(|x| !x.is_empty() && x.len() <= max && !x.chars().any(char::is_control))
}
fn strings(v: &Value, k: &str) -> Vec<String> {
    v.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default()
}

impl<D: Db, A: Db, C: Crypto, R: Runtime, N: Net, X: Secrets> App<'_, D, A, C, R, N, X> {
    async fn audit(&self, tenant: &str, actor: &str, action: &str, target: &str, detail: &str) -> Result<(), Fault> {
        for _ in 0..3 {
            let last = self.db.first("SELECT seq,hash FROM acc_audit WHERE tenant_id=? ORDER BY seq DESC LIMIT 1", &[t(tenant)]).await?;
            let (seq, prev) = last.map_or((1, GENESIS.to_owned()), |r| (n(&r, "seq") + 1, s(&r, "hash")));
            let at = self.rt.now_ms() as i64;
            let hash = audit::hash(self.crypto, tenant, &Event { seq, at_ms: at, actor, action, target, detail, prev: &prev }).await?;
            let done = self
                .db
                .execute(
                    "INSERT OR IGNORE INTO acc_audit(tenant_id,seq,at_ms,actor,action,target,detail,prev,hash) VALUES(?,?,?,?,?,?,?,?,?)",
                    &[t(tenant), i(seq), i(at), t(actor), t(action), t(target), t(detail), t(&prev), t(&hash)],
                )
                .await?;
            if done == 1 {
                return Ok(());
            }
        }
        Err(Fault::new("audit chain contention"))
    }
    async fn version(&self, tenant: &str, id: &str, nth: Option<i64>) -> Result<Option<Object>, Fault> {
        match nth {
            Some(v) => {
                self.db.first("SELECT * FROM acc_versions WHERE tenant_id=? AND blueprint_id=? AND n=?", &[t(tenant), t(id), i(v)]).await
            }
            None => {
                self.db
                    .first("SELECT * FROM acc_versions WHERE tenant_id=? AND blueprint_id=? ORDER BY n DESC LIMIT 1", &[t(tenant), t(id)])
                    .await
            }
        }
    }
    async fn blueprint_row(&self, tenant: &str, id: &str) -> Result<Option<Object>, Fault> {
        self.db.first("SELECT * FROM acc_blueprints WHERE tenant_id=? AND id=?", &[t(tenant), t(id)]).await
    }
    /// The approved version in force: the document, its version number and the blueprint id.
    async fn published(&self, tenant: &str, id: Option<&str>) -> Result<Option<(String, i64, Blueprint)>, Fault> {
        let row = match id {
            Some(id) => self.blueprint_row(tenant, id).await?,
            None => {
                self.db
                    .first(
                        "SELECT * FROM acc_blueprints WHERE tenant_id=? AND published_n IS NOT NULL ORDER BY created_ms DESC LIMIT 1",
                        &[t(tenant)],
                    )
                    .await?
            }
        };
        let Some(row) = row else { return Ok(None) };
        let nth = n(&row, "published_n");
        if nth == 0 {
            return Ok(None);
        }
        let bid = s(&row, "id");
        let Some(v) = self.version(tenant, &bid, Some(nth)).await? else { return Ok(None) };
        Ok(serde_json::from_str(&s(&v, "doc")).ok().map(|b| (bid, nth, b)))
    }
    fn parse_bp(input: &Value) -> Result<Blueprint, Reply> {
        let raw = input.get("blueprint").ok_or_else(|| bad(400, "blueprint is required"))?;
        serde_json::from_value::<Blueprint>(raw.clone()).map_err(|e| bad(400, &format!("blueprint is not valid: {e}")))
    }

    /// Findings in the SecOps generic-ingest shape. `customer` is the blueprint customer id ("" for the
    /// partner-wide view) and `name` its display name.
    fn events_from(&self, tenant: &str, customer: &str, name: &str, findings: &[Value]) -> Vec<Value> {
        let iso = self.rt.now_iso();
        findings
            .iter()
            .map(|f| {
                let sev = f["severity"].as_str().unwrap_or("low");
                json!({"id":format!("access-{tenant}-{customer}-{}-{}",f["rule"].as_str().unwrap_or(""),f["subject"].as_str().unwrap_or("")),"TimeGenerated":iso,"Severity":sev,"RecordType":"alert","alert":matches!(sev,"critical"|"high"|"medium"),
                    "Title":f["title"],"Message":f["detail"],"Account":f["subject"],"Rule":f["rule"],"Technique":f["technique"],"Customer":name,"Source":"basyrix-access"})
            })
            .collect()
    }
    fn events_for(&self, tenant: &str, row: &Object, names: &BTreeMap<String, String>) -> Vec<Value> {
        let findings: Vec<Value> = serde_json::from_str(&s(row, "findings")).unwrap_or_default();
        let cust = s(row, "customer_id");
        self.events_from(tenant, &cust, names.get(&cust).map_or("", String::as_str), &findings)
    }
    /// Blueprint customer id to display name, from the approved blueprint (empty when none is approved).
    async fn customer_names(&self, tenant: &str) -> Result<BTreeMap<String, String>, Fault> {
        Ok(match self.published(tenant, None).await? {
            Some((_, _, bp)) => bp.customer_profiles.iter().map(|c| (c.id.clone(), c.name.clone())).collect(),
            None => BTreeMap::new(),
        })
    }
    /// The newest snapshot of each customer group ("" is the partner-wide view).
    async fn latest_rows(&self, tenant: &str) -> Result<Vec<Object>, Fault> {
        let rows = self
            .db
            .all(
                "SELECT p.* FROM acc_posture p WHERE p.tenant_id=? AND p.taken_ms=(SELECT MAX(q.taken_ms) FROM acc_posture q WHERE q.tenant_id=p.tenant_id AND q.customer_id=p.customer_id) ORDER BY p.customer_id",
                &[t(tenant)],
            )
            .await?;
        let mut seen = BTreeSet::new();
        Ok(rows.into_iter().filter(|r| seen.insert(s(r, "customer_id"))).collect())
    }
    /// One row: the named customer's, else the partner-wide one, else the newest of any.
    async fn latest_row(&self, tenant: &str, customer: Option<&str>) -> Result<Option<Object>, Fault> {
        let rows = self.latest_rows(tenant).await?;
        Ok(match customer {
            Some(c) => rows.into_iter().find(|r| s(r, "customer_id") == c),
            None => {
                let newest = rows.iter().max_by_key(|r| n(r, "taken_ms")).cloned();
                rows.into_iter().find(|r| s(r, "customer_id").is_empty()).or(newest)
            }
        })
    }
    /// Delivers events to SecOps in batches of 100. `Err` carries what to tell the caller.
    async fn send_events(&self, events: &[Value], headers: &[(String, String)]) -> Result<usize, (usize, String)> {
        let mut delivered = 0;
        for chunk in events.chunks(100) {
            let o = Outbound {
                method: "POST",
                url: "https://secops-data/siem/v1/ingest/generic".into(),
                headers: headers.to_vec(),
                body: Some(json!({"events":chunk}).to_string()),
                service: Some("SECOPS_DATA"),
            };
            match self.net.send(&o).await {
                Ok(resp) if resp.status == 202 => delivered += chunk.len(),
                Ok(resp) => {
                    let detail = serde_json::from_str::<Value>(&resp.body)
                        .ok()
                        .and_then(|v| v["detail"].as_str().map(str::to_owned))
                        .unwrap_or_default();
                    return Err((delivered, format!("SecOps refused the events (HTTP {}). {detail}", resp.status)));
                }
                Err(_) => return Err((delivered, "SecOps is unreachable".into())),
            }
        }
        Ok(delivered)
    }
    async fn test_connection(&self, r: &Object) -> (bool, String) {
        let cfg: Value = serde_json::from_str(&s(r, "config")).unwrap_or(Value::Null);
        match s(r, "kind").as_str() {
            "gdap-partner" => {
                let row = self.db.first("SELECT signed_in_by,updated_ms FROM acc_delegated WHERE connection_id=?", &[t(&s(r, "id"))]).await;
                return match row {
                    Ok(Some(d)) => (true, format!("Signed in by {}. Each customer is checked when collecting.", s(&d, "signed_in_by"))),
                    Ok(None) => {
                        (false, "Not signed in yet. Press Sign in and approve with a partner account that holds the GDAP roles.".into())
                    }
                    Err(_) => (false, "The sign-in record could not be read.".into()),
                };
            }
            "microsoft-graph-gdap" => {
                return match self
                    .delegated_token(&s(r, "tenant_id"), cfg["partnerId"].as_str().unwrap_or(""), cfg["tenantId"].as_str().unwrap_or(""))
                    .await
                {
                    Ok(_) => {
                        (true, "A token was issued for the customer tenant through GDAP. Read access is checked when collecting.".into())
                    }
                    Err(e) => (false, e),
                };
            }
            _ => {}
        }
        let Some(secret) = cfg["secretRef"].as_str().and_then(|k| self.secrets.get(k)) else {
            return (
                false,
                format!(
                    "The Worker secret {} is not set. Run: wrangler secret put {}",
                    cfg["secretRef"].as_str().unwrap_or("ACCESS_SECRET_..."),
                    cfg["secretRef"].as_str().unwrap_or("ACCESS_SECRET_...")
                ),
            );
        };
        match s(r, "kind").as_str() {
            "microsoft-graph" | "azure-lighthouse" => {
                let scope = if s(r, "kind") == "azure-lighthouse" {
                    format!("{}/.default", collect::ARM)
                } else {
                    format!("{}/.default", collect::GRAPH)
                };
                match collect::oauth_token(
                    self.net,
                    cfg["tenantId"].as_str().unwrap_or(""),
                    cfg["clientId"].as_str().unwrap_or(""),
                    &secret,
                    &scope,
                )
                .await
                {
                    Ok(_) => (true, "Token issued. Read access is checked when collecting.".into()),
                    Err(e) => (false, e),
                }
            }
            _ => {
                let (path, auth) = if s(r, "kind") == "okta" {
                    ("/api/v1/users?limit=1", format!("SSWS {secret}"))
                } else {
                    ("/api/ListTenants", format!("Bearer {secret}"))
                };
                let o = Outbound {
                    method: "GET",
                    url: format!("{}{path}", cfg["baseUrl"].as_str().unwrap_or("")),
                    headers: vec![("authorization".into(), auth), ("accept".into(), "application/json".into())],
                    body: None,
                    service: None,
                };
                match self.net.send(&o).await {
                    Ok(x) if x.status == 200 => (true, "Reachable and authorised.".into()),
                    Ok(x) => (false, format!("The service answered HTTP {}.", x.status)),
                    Err(_) => (false, "The service could not be reached.".into()),
                }
            }
        }
    }
    /// A Graph token for one customer tenant, redeemed from the partner's stored delegated sign-in.
    async fn delegated_token(&self, tenant: &str, partner: &str, customer_tenant: &str) -> Result<String, String> {
        let store = |_: Fault| "the sign-in store could not be read".to_owned();
        let p = self
            .db
            .first("SELECT * FROM acc_connections WHERE tenant_id=? AND id=? AND kind='gdap-partner'", &[t(tenant), t(partner)])
            .await
            .map_err(store)?
            .ok_or("the partner connection no longer exists")?;
        let cfg: Value = serde_json::from_str(&s(&p, "config")).unwrap_or(Value::Null);
        let secret =
            cfg["secretRef"].as_str().and_then(|k| self.secrets.get(k)).ok_or("the partner application's Worker secret is not set")?;
        if !self.secrets.can_seal() {
            return Err("the Worker secret ACCESS_TOKEN_KEY is not set, so the sign-in cannot be read".into());
        }
        let row = self
            .db
            .first("SELECT sealed FROM acc_delegated WHERE connection_id=? AND tenant_id=?", &[t(partner), t(tenant)])
            .await
            .map_err(store)?
            .ok_or("the partner has not signed in yet")?;
        let bind = aad(tenant, partner);
        let opened = self
            .secrets
            .open(&bind, &s(&row, "sealed"))
            .await
            .map_err(|_| "the stored sign-in could not be read (was ACCESS_TOKEN_KEY changed without keeping the old key as ACCESS_TOKEN_KEY_PREVIOUS?)".to_owned())?;
        let refresh = opened.plain;
        if opened.stale {
            // Sealed under the previous key: move it to the current one now, in case Microsoft keeps the same token.
            if let Ok(sealed) = self.secrets.seal(&bind, &refresh).await {
                let _ = self
                    .db
                    .run("UPDATE acc_delegated SET sealed=? WHERE connection_id=? AND tenant_id=?", &[t(&sealed), t(partner), t(tenant)])
                    .await;
            }
        }
        match collect::refresh_exchange(self.net, customer_tenant, cfg["clientId"].as_str().unwrap_or(""), &secret, &refresh).await {
            Ok(d) => {
                if let Some(next) = d.refresh {
                    // Keep the sign-in alive: Microsoft issues a fresh refresh token on every redemption.
                    if let Ok(sealed) = self.secrets.seal(&bind, &next).await {
                        let _ = self
                            .db
                            .run(
                                "UPDATE acc_delegated SET sealed=?,updated_ms=? WHERE connection_id=? AND tenant_id=?",
                                &[t(&sealed), i(self.rt.now_ms() as i64), t(partner), t(tenant)],
                            )
                            .await;
                    }
                }
                Ok(d.access)
            }
            Err(e) => {
                if e.contains("Sign in again") {
                    let _ = self
                        .db
                        .run(
                            "UPDATE acc_connections SET last_run_ms=?,last_status='failed',last_detail=? WHERE id=?",
                            &[i(self.rt.now_ms() as i64), t(&e), t(partner)],
                        )
                        .await;
                }
                Err(e)
            }
        }
    }
    async fn collect_one(&self, r: &Object) -> Result<collect::Collected, String> {
        let cfg: Value = serde_json::from_str(&s(r, "config")).unwrap_or(Value::Null);
        if s(r, "kind") == "microsoft-graph-gdap" {
            let customer_tenant = cfg["tenantId"].as_str().unwrap_or("");
            let tok = self.delegated_token(&s(r, "tenant_id"), cfg["partnerId"].as_str().unwrap_or(""), customer_tenant).await?;
            return Ok(collect::microsoft_graph(self.net, self.rt, customer_tenant, &tok, &s(r, "name"), true).await);
        }
        let secret =
            cfg["secretRef"].as_str().and_then(|k| self.secrets.get(k)).ok_or_else(|| "the Worker secret is not set".to_owned())?;
        let name = s(r, "name");
        match s(r, "kind").as_str() {
            "microsoft-graph" => {
                let tenant = cfg["tenantId"].as_str().unwrap_or("");
                let tok = collect::oauth_token(
                    self.net,
                    tenant,
                    cfg["clientId"].as_str().unwrap_or(""),
                    &secret,
                    &format!("{}/.default", collect::GRAPH),
                )
                .await?;
                Ok(collect::microsoft_graph(
                    self.net,
                    self.rt,
                    tenant,
                    &tok,
                    &name,
                    cfg["customerId"].as_str().is_some_and(|c| !c.is_empty()),
                )
                .await)
            }
            "azure-lighthouse" => {
                let tok = collect::oauth_token(
                    self.net,
                    cfg["tenantId"].as_str().unwrap_or(""),
                    cfg["clientId"].as_str().unwrap_or(""),
                    &secret,
                    &format!("{}/.default", collect::ARM),
                )
                .await?;
                let subs: Vec<(String, String)> = cfg["subscriptions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|x| (x["id"].as_str().unwrap_or("").to_owned(), x["customer"].as_str().unwrap_or("").to_owned()))
                    .collect();
                Ok(collect::lighthouse(self.net, &tok, &subs).await)
            }
            "cipp" => Ok(collect::cipp(self.net, cfg["baseUrl"].as_str().unwrap_or(""), &secret).await),
            "okta" => Ok(collect::okta(self.net, self.rt, cfg["baseUrl"].as_str().unwrap_or(""), &secret).await),
            _ => Err("unknown connection kind".into()),
        }
    }
    /// What the published blueprint approves per customer, so live GDAP and Lighthouse can be checked for drift.
    async fn fill_expected(&self, tenant: &str, snap: &mut posture::Snapshot) -> Result<(), Fault> {
        if !snap.expected.is_empty() {
            return Ok(());
        }
        if let Some((_, _, bp)) = self.published(tenant, None).await? {
            for c in &bp.customer_profiles {
                let maps: Vec<Mapping> = scope::resolve(&bp, Some(c)).personas.iter().flat_map(scope::mappings_of).collect();
                snap.expected.insert(c.name.clone(), maps.iter().filter(|m| m.provider == "GDAP").map(|m| m.role.clone()).collect());
                snap.expected_azure.insert(
                    c.name.clone(),
                    maps.iter().filter(|m| m.provider == "Lighthouse").filter_map(|m| m.role_definition_id.clone()).collect(),
                );
            }
        }
        Ok(())
    }
    async fn store_posture(
        &self,
        tenant: &str,
        actor: &str,
        snap: &posture::Snapshot,
        warnings: &[String],
        source: &str,
        customer: &str,
    ) -> Result<Value, Fault> {
        let findings = posture::assess(snap);
        let score = posture::score(&findings);
        let (id, now) = (self.rt.random_uuid(), self.rt.now_ms() as i64);
        self.db
            .run(
                "INSERT INTO acc_posture(id,tenant_id,taken_ms,score,findings,taken_by,source,warnings,customer_id) VALUES(?,?,?,?,?,?,?,?,?)",
                &[
                    t(&id),
                    t(tenant),
                    i(now),
                    i(score),
                    t(&serde_json::to_string(&findings).unwrap_or_default()),
                    t(actor),
                    t(source),
                    t(&json!(warnings).to_string()),
                    t(customer),
                ],
            )
            .await?;
        self.audit(
            tenant,
            actor,
            "posture.snapshot",
            &id,
            &format!(
                "{}{source}: score {score}, {} findings, {} warnings",
                if customer.is_empty() { String::new() } else { format!("customer {customer}, ") },
                findings.len(),
                warnings.len()
            ),
        )
        .await?;
        Ok(json!({"id":id,"customer_id":customer,"score":score,"findings":findings,"warnings":warnings,"source":source}))
    }
    /// Reads every connection, one snapshot per customer group ("" is the partner-wide view), scores each
    /// and stores it. Shared by the Collect button and the nightly run.
    async fn collect_tenant(&self, tenant: &str, actor: &str) -> Result<Collection, Fault> {
        let now = self.rt.now_ms() as i64;
        let rows = self
            .db
            .all("SELECT * FROM acc_connections WHERE tenant_id=? AND kind!='gdap-partner' ORDER BY created_ms", &[t(tenant)])
            .await?;
        let mut groups: BTreeMap<String, Vec<&Object>> = BTreeMap::new();
        for r in &rows {
            let cfg: Value = serde_json::from_str(&s(r, "config")).unwrap_or(Value::Null);
            groups.entry(cfg["customerId"].as_str().unwrap_or("").to_owned()).or_default().push(r);
        }
        let names = self.customer_names(tenant).await?;
        let (mut results, mut warnings) = (vec![], vec![]);
        for (customer, members) in &groups {
            let label = if customer.is_empty() { String::new() } else { format!("{}: ", names.get(customer).unwrap_or(customer)) };
            let (mut snap, mut group_warnings, mut succeeded) = (posture::Snapshot::default(), vec![], 0);
            for r in members {
                let name = s(r, "name");
                match self.collect_one(r).await {
                    Ok(c) => {
                        group_warnings.extend(c.warnings.into_iter().map(|w| format!("{label}{name}: {w}")));
                        collect::merge(&mut snap, c.snapshot);
                        succeeded += 1;
                        self.db
                            .run(
                                "UPDATE acc_connections SET last_run_ms=?,last_status='ok',last_detail='collected' WHERE id=?",
                                &[i(now), t(&s(r, "id"))],
                            )
                            .await?;
                    }
                    Err(e) => {
                        group_warnings.push(format!("{label}{name}: {e}"));
                        self.db
                            .run(
                                "UPDATE acc_connections SET last_run_ms=?,last_status='failed',last_detail=? WHERE id=?",
                                &[i(now), t(&e), t(&s(r, "id"))],
                            )
                            .await?;
                    }
                }
            }
            if succeeded == 0 {
                warnings.extend(group_warnings);
                continue;
            }
            if snap.tenant.is_empty() {
                snap.tenant = tenant.to_owned();
            }
            if !customer.is_empty() {
                if let Some(n) = names.get(customer) {
                    snap.tenant = n.clone();
                }
            }
            self.fill_expected(tenant, &mut snap).await?;
            results.push(self.store_posture(tenant, actor, &snap, &group_warnings, "live collection", customer).await?);
            warnings.extend(group_warnings);
        }
        Ok(Collection { results, warnings })
    }
    /// One tenant's scheduled run: collect, score, and deliver only what is new since the last snapshot.
    pub async fn run_tenant(&self, tenant: &str, actor: &str) -> Result<Value, Fault> {
        schema(self.db).await?;
        let now = self.rt.now_ms() as i64;
        let sched = self.db.first("SELECT * FROM acc_schedules WHERE tenant_id=?", &[t(tenant)]).await?;
        let secret_ref = sched.as_ref().map(|r| s(r, "deliver_secret")).unwrap_or_default();
        let floor = rank(&sched.as_ref().map(|r| s(r, "min_severity")).filter(|x| !x.is_empty()).unwrap_or_else(|| "low".into()));
        let mut before: BTreeMap<String, (i64, BTreeSet<String>)> = BTreeMap::new();
        for r in self.latest_rows(tenant).await? {
            let fs: Vec<Value> = serde_json::from_str(&s(&r, "findings")).unwrap_or_default();
            before.insert(s(&r, "customer_id"), (n(&r, "score"), fs.iter().map(finding_key).collect()));
        }
        let names = self.customer_names(tenant).await?;
        let coll = self.collect_tenant(tenant, actor).await?;
        let (mut events, mut new_findings) = (vec![], 0);
        for r in &coll.results {
            let cust = r["customer_id"].as_str().unwrap_or("");
            let findings: Vec<Value> = r["findings"].as_array().cloned().unwrap_or_default();
            let fresh: Vec<Value> = match before.get(cust) {
                Some((_, seen)) => findings.iter().filter(|f| !seen.contains(&finding_key(f))).cloned().collect(),
                // First snapshot of this group: raise only what matters, not the whole backlog.
                None => findings.iter().filter(|f| matches!(f["severity"].as_str(), Some("critical" | "high"))).cloned().collect(),
            };
            let fresh: Vec<Value> = fresh.into_iter().filter(|f| rank(f["severity"].as_str().unwrap_or("low")) <= floor).collect();
            new_findings += fresh.len();
            let label = names.get(cust).map_or("", String::as_str);
            events.extend(self.events_from(tenant, cust, label, &fresh));
            if let (Some((was, _)), Some(now_score)) = (before.get(cust), r["score"].as_i64()) {
                if was - now_score >= 10 {
                    events.push(json!({"id":format!("access-{tenant}-{cust}-score-{}",now/DAY),"TimeGenerated":self.rt.now_iso(),"Severity":"medium","RecordType":"alert","alert":true,
                        "Title":"Identity posture score dropped","Message":format!("The score fell from {was} to {now_score}."),"Account":"","Rule":"IAM-SCORE","Technique":"","Customer":label,"Source":"basyrix-access"}));
                }
            }
        }
        let (mut delivered, mut note) = (0, String::new());
        if events.is_empty() {
            note = "nothing new to deliver".into();
        } else if secret_ref.is_empty() {
            note = "no SecOps key is set on the schedule, so nothing was delivered".into();
        } else if let Some(key) = self.secrets.get(&secret_ref) {
            let headers = vec![("content-type".to_owned(), "application/json".to_owned()), ("x-api-key".to_owned(), key)];
            match self.send_events(&events, &headers).await {
                Ok(d) => delivered = d,
                Err((d, why)) => {
                    delivered = d;
                    note = why;
                }
            }
        } else {
            note = format!("the Worker secret {secret_ref} is not set");
        }
        let status = if coll.results.is_empty() {
            "failed"
        } else if note.is_empty() || note.starts_with("nothing") {
            "ok"
        } else {
            "partial"
        };
        let detail = format!(
            "{} snapshot(s), {} new finding(s), {delivered} delivered{}{}",
            coll.results.len(),
            new_findings,
            if note.is_empty() { String::new() } else { format!(", {note}") },
            if coll.warnings.is_empty() { String::new() } else { format!(", {} source warning(s)", coll.warnings.len()) }
        );
        self.db
            .run(
                "INSERT INTO acc_schedules(tenant_id,enabled,last_run_ms,last_status,last_detail) VALUES(?,0,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET last_run_ms=excluded.last_run_ms,last_status=excluded.last_status,last_detail=excluded.last_detail",
                &[t(tenant), i(now), t(status), t(&detail)],
            )
            .await?;
        // Keep the latest snapshot of every group, and half a year of history.
        self.db
            .run(
                "DELETE FROM acc_posture WHERE tenant_id=? AND taken_ms<? AND taken_ms<(SELECT MAX(q.taken_ms) FROM acc_posture q WHERE q.tenant_id=acc_posture.tenant_id AND q.customer_id=acc_posture.customer_id)",
                &[t(tenant), i(now - 180 * DAY)],
            )
            .await?;
        self.audit(tenant, actor, "schedule.run", status, &detail).await?;
        Ok(
            json!({"status":status,"detail":detail,"snapshots":coll.results.len(),"new_findings":new_findings,"delivered":delivered,"warnings":coll.warnings}),
        )
    }
    /// The cron entry point: every enabled tenant that has not run in the last 20 hours, oldest first.
    pub async fn run_scheduled(&self) -> Result<Vec<Value>, Fault> {
        schema(self.db).await?;
        let now = self.rt.now_ms() as i64;
        let due = self
            .db
            .all("SELECT tenant_id,last_run_ms FROM acc_schedules WHERE enabled=1 ORDER BY COALESCE(last_run_ms,0) LIMIT 25", &[])
            .await?;
        let mut out = vec![];
        for r in due {
            let tenant = s(&r, "tenant_id");
            let last = n(&r, "last_run_ms");
            if last > 0 && now - last < 20 * 3_600_000 {
                continue;
            }
            match self.run_tenant(&tenant, "system:schedule").await {
                Ok(v) => out.push(json!({"tenant":tenant,"result":v})),
                Err(e) => out.push(json!({"tenant":tenant,"error":e.to_string()})),
            }
        }
        Ok(out)
    }
    pub async fn handle(&self, req: &Request<'_>, raw: &str) -> Result<Reply, Fault> {
        let path = req.path.strip_prefix(PREFIX).unwrap_or("");
        if path == "/health" && req.method == "GET" {
            return Ok(ok(200, json!({"service":"access-api","status":"ok"})));
        }
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        let auth = match authenticate(self.auth_db, self.crypto, self.rt, self.token_env, req.credentials).await? {
            Outcome::Rejected(r) => return Ok(r),
            Outcome::Identity(a) => a,
        };
        if auth.kind == Kind::Guest {
            return Ok(bad(401, "sign in or supply a scoped Operate API key"));
        }
        let approves = req.method == "POST"
            && matches!(
                parts.as_slice(),
                ["blueprints", _, "approve" | "reject"] | ["reviews", _, "decide" | "close"] | ["requests", _, "decide"]
            );
        let reads = (req.method == "GET" && !matches!(parts.as_slice(), ["gdap", "callback"]))
            || (req.method == "POST" && matches!(parts.as_slice(), ["validate"] | ["iam", "jml"]));
        let need = if approves {
            Action::Approve
        } else if reads {
            Action::Read
        } else {
            Action::Write
        };
        if let Some(denied) = require_surface_access(&auth, Surface::Operate, need) {
            return Ok(denied);
        }
        if req.cross_origin && auth.kind == Kind::Session && req.method != "GET" {
            return Ok(bad(403, "cross-origin requests are not allowed"));
        }
        if raw.len() > MAX_BODY {
            return Ok(bad(413, "body exceeds 1 MiB"));
        }
        let input: Value = if raw.is_empty() {
            json!({})
        } else {
            match serde_json::from_str::<Value>(raw) {
                Ok(v) if v.is_object() => v,
                _ => return Ok(bad(400, "expected a JSON object")),
            }
        };
        schema(self.db).await?;
        let (tenant, actor) = (auth.tenant_id.as_str(), auth.subject.as_str());
        let now = self.rt.now_ms() as i64;
        self.db
            .run("UPDATE acc_requests SET status='expired' WHERE tenant_id=? AND status='approved' AND expires_ms<?", &[t(tenant), i(now)])
            .await?;
        let cat = catalog::catalogue();
        match (req.method, parts.as_slice()) {
            ("GET", ["me"]) => Ok(ok(
                200,
                json!({"you":actor,"can":{
                    "write":require_surface_access(&auth, Surface::Operate, Action::Write).is_none(),
                    "approve":require_surface_access(&auth, Surface::Operate, Action::Approve).is_none()}}),
            )),
            ("GET", ["connectors"]) => Ok(ok(200, connectors::registry())),
            ("GET", ["starter"]) => Ok(Reply::json(200, include_str!("../data/starter.json"))),
            ("GET", ["catalog", "roles"]) => {
                let needle = q(req.query, "q").unwrap_or("").to_lowercase();
                let kind = q(req.query, "kind").unwrap_or("gdap");
                let items: Vec<Value> = if kind == "azure" {
                    cat.azure.iter().filter(|r| r.name.to_lowercase().contains(&needle)).take(100).map(|r| json!({"name":r.name,"roleDefinitionId":r.role_definition_id,"category":r.category,"status":r.status,"grantsPortalRead":r.grants_portal_read,"reason":r.reason})).collect()
                } else {
                    cat.entra.iter().filter(|r| r.name.to_lowercase().contains(&needle)).take(100).map(|r| json!({"name":r.name,"templateId":r.template_id,"privileged":r.privileged,"gdapDocumented":r.gdap_documented})).collect()
                };
                Ok(ok(200, json!({"kind":kind,"roles":items})))
            }
            ("POST", ["validate"]) => {
                let bp = match Self::parse_bp(&input) {
                    Ok(b) => b,
                    Err(r) => return Ok(r),
                };
                let customer = text(&input, "customerId", 128).and_then(|id| bp.customer_profiles.iter().find(|c| c.id == id));
                let r = report::review(&bp, customer);
                Ok(ok(200, json!({"findings":r.findings,"counts":validate::counts(&r.findings),"shared_access":r.shared})))
            }
            ("POST", ["blueprints"]) => {
                let bp = match Self::parse_bp(&input) {
                    Ok(b) => b,
                    Err(r) => return Ok(r),
                };
                let Some(name) = text(&input, "name", 120) else { return Ok(bad(400, "name is required (at most 120 characters)")) };
                let id = self.rt.random_uuid();
                self.db
                    .run(
                        "INSERT INTO acc_blueprints(id,tenant_id,name,created_by,created_ms,published_n) VALUES(?,?,?,?,?,NULL)",
                        &[t(&id), t(tenant), t(name), t(actor), i(now)],
                    )
                    .await?;
                self.db.run("INSERT INTO acc_versions(blueprint_id,tenant_id,n,status,doc,editors,created_ms,updated_ms) VALUES(?,?,1,'draft',?,?,?,?)", &[t(&id), t(tenant), t(&serde_json::to_string(&bp).unwrap_or_default()), t(&json!([actor]).to_string()), i(now), i(now)]).await?;
                self.audit(tenant, actor, "blueprint.create", &id, name).await?;
                Ok(ok(201, json!({"id":id,"version":1,"status":"draft"})))
            }
            ("GET", ["blueprints"]) => {
                let rows = self.db.all("SELECT b.id,b.name,b.created_by,b.created_ms,b.published_n,(SELECT status FROM acc_versions v WHERE v.blueprint_id=b.id ORDER BY n DESC LIMIT 1) AS latest_status,(SELECT MAX(n) FROM acc_versions v WHERE v.blueprint_id=b.id) AS latest_n FROM acc_blueprints b WHERE b.tenant_id=? ORDER BY b.created_ms DESC LIMIT 200", &[t(tenant)]).await?;
                Ok(ok(200, json!({"blueprints":rows.iter().map(val).collect::<Vec<_>>()})))
            }
            ("GET", ["blueprints", id]) => {
                let Some(b) = self.blueprint_row(tenant, id).await? else { return Ok(bad(404, "no such blueprint")) };
                let wanted = q(req.query, "version").and_then(|v| v.parse::<i64>().ok());
                let Some(v) = self.version(tenant, id, wanted).await? else { return Ok(bad(404, "no such version")) };
                let versions = self.db.all("SELECT n,status,submitted_by,approved_by,note,created_ms,updated_ms FROM acc_versions WHERE tenant_id=? AND blueprint_id=? ORDER BY n DESC", &[t(tenant), t(id)]).await?;
                let mut row = val(&v);
                row["doc"] = serde_json::from_str(&s(&v, "doc")).unwrap_or(Value::Null);
                Ok(ok(200, json!({"blueprint":val(&b),"version":row,"versions":versions.iter().map(val).collect::<Vec<_>>()})))
            }
            ("PUT", ["blueprints", id, "draft"]) => {
                let bp = match Self::parse_bp(&input) {
                    Ok(b) => b,
                    Err(r) => return Ok(r),
                };
                if self.blueprint_row(tenant, id).await?.is_none() {
                    return Ok(bad(404, "no such blueprint"));
                }
                let Some(latest) = self.version(tenant, id, None).await? else { return Ok(bad(404, "no such version")) };
                let doc = serde_json::to_string(&bp).unwrap_or_default();
                let (status, nth) = (s(&latest, "status"), n(&latest, "n"));
                if status == "submitted" {
                    return Ok(bad(409, "this version is awaiting approval; approve or reject it before editing"));
                }
                if status == "draft" {
                    let mut editors: Vec<String> = serde_json::from_str(&s(&latest, "editors")).unwrap_or_default();
                    if !editors.iter().any(|e| e == actor) {
                        editors.push(actor.to_owned());
                    }
                    self.db
                        .run(
                            "UPDATE acc_versions SET doc=?,editors=?,updated_ms=? WHERE blueprint_id=? AND n=?",
                            &[t(&doc), t(&json!(editors).to_string()), i(now), t(id), i(nth)],
                        )
                        .await?;
                    self.audit(tenant, actor, "blueprint.edit", id, &format!("draft v{nth}")).await?;
                    return Ok(ok(200, json!({"version":nth,"status":"draft"})));
                }
                self.db.run("INSERT INTO acc_versions(blueprint_id,tenant_id,n,status,doc,editors,created_ms,updated_ms) VALUES(?,?,?,'draft',?,?,?,?)", &[t(id), t(tenant), i(nth + 1), t(&doc), t(&json!([actor]).to_string()), i(now), i(now)]).await?;
                self.audit(tenant, actor, "blueprint.draft", id, &format!("v{}", nth + 1)).await?;
                Ok(ok(201, json!({"version":nth + 1,"status":"draft"})))
            }
            ("POST", ["blueprints", id, "submit"]) => {
                let Some(v) = self.version(tenant, id, None).await? else { return Ok(bad(404, "no such blueprint")) };
                if s(&v, "status") != "draft" {
                    return Ok(bad(409, "only a draft can be submitted"));
                }
                let bp: Blueprint = serde_json::from_str(&s(&v, "doc")).unwrap_or_default();
                let errors: Vec<_> = validate::validate(&bp).into_iter().filter(|f| f.severity == "error").collect();
                if !errors.is_empty() {
                    return Ok(ok(422, json!({"detail":"resolve validation errors before submitting","errors":errors})));
                }
                let nth = n(&v, "n");
                self.db
                    .run(
                        "UPDATE acc_versions SET status='submitted',submitted_by=?,updated_ms=? WHERE blueprint_id=? AND n=?",
                        &[t(actor), i(now), t(id), i(nth)],
                    )
                    .await?;
                self.audit(tenant, actor, "blueprint.submit", id, &format!("v{nth}")).await?;
                Ok(ok(200, json!({"version":nth,"status":"submitted"})))
            }
            ("POST", ["blueprints", id, verb @ ("approve" | "reject")]) => {
                let Some(v) = self.version(tenant, id, None).await? else { return Ok(bad(404, "no such blueprint")) };
                if s(&v, "status") != "submitted" {
                    return Ok(bad(409, "only a submitted version can be decided"));
                }
                let editors: Vec<String> = serde_json::from_str(&s(&v, "editors")).unwrap_or_default();
                if editors.iter().any(|e| e == actor) || s(&v, "submitted_by") == actor {
                    return Ok(bad(403, "approval must come from someone who did not edit or submit this version"));
                }
                let note = text(&input, "note", 1000).unwrap_or("");
                if *verb == "reject" && note.is_empty() {
                    return Ok(bad(400, "a rejection needs a note"));
                }
                let nth = n(&v, "n");
                if *verb == "approve" {
                    self.db
                        .run(
                            "UPDATE acc_versions SET status='superseded' WHERE tenant_id=? AND blueprint_id=? AND status='approved'",
                            &[t(tenant), t(id)],
                        )
                        .await?;
                    self.db
                        .run(
                            "UPDATE acc_versions SET status='approved',approved_by=?,note=?,updated_ms=? WHERE blueprint_id=? AND n=?",
                            &[t(actor), t(note), i(now), t(id), i(nth)],
                        )
                        .await?;
                    self.db.run("UPDATE acc_blueprints SET published_n=? WHERE id=? AND tenant_id=?", &[i(nth), t(id), t(tenant)]).await?;
                } else {
                    self.db
                        .run(
                            "UPDATE acc_versions SET status='rejected',approved_by=?,note=?,updated_ms=? WHERE blueprint_id=? AND n=?",
                            &[t(actor), t(note), i(now), t(id), i(nth)],
                        )
                        .await?;
                }
                self.audit(tenant, actor, &format!("blueprint.{verb}"), id, &format!("v{nth} {note}")).await?;
                Ok(ok(200, json!({"version":nth,"status":if *verb == "approve" {"approved"} else {"rejected"}})))
            }
            ("GET", ["blueprints", id, "diff"]) => {
                let (Some(a), Some(b)) =
                    (q(req.query, "from").and_then(|v| v.parse().ok()), q(req.query, "to").and_then(|v| v.parse().ok()))
                else {
                    return Ok(bad(400, "from and to version numbers are required"));
                };
                let (Some(x), Some(y)) = (self.version(tenant, id, Some(a)).await?, self.version(tenant, id, Some(b)).await?) else {
                    return Ok(bad(404, "no such version"));
                };
                let (bx, by): (Blueprint, Blueprint) =
                    (serde_json::from_str(&s(&x, "doc")).unwrap_or_default(), serde_json::from_str(&s(&y, "doc")).unwrap_or_default());
                Ok(ok(200, json!({"from":a,"to":b,"changes":diff::diff(&bx, &by)})))
            }
            ("GET", ["blueprints", id, view @ ("review" | "export")])
            | ("GET", ["blueprints", id, "export", view @ ("lighthouse" | "report")]) => {
                let _ = view;
                let wanted = q(req.query, "version").and_then(|v| v.parse::<i64>().ok());
                let Some(v) = self.version(tenant, id, wanted).await? else { return Ok(bad(404, "no such blueprint")) };
                let bp: Blueprint = serde_json::from_str(&s(&v, "doc")).unwrap_or_default();
                let customer = match q(req.query, "customer") {
                    Some(c) => match bp.customer_profiles.iter().find(|x| x.id == c) {
                        Some(x) => Some(x),
                        None => return Ok(bad(404, "no such customer profile")),
                    },
                    None => None,
                };
                let last = parts.last().copied().unwrap_or("");
                let r = report::review(&bp, customer);
                match last {
                    "lighthouse" => {
                        if let Some(e) = r.findings.iter().find(|f| f.severity == "error") {
                            return Ok(bad(422, &format!("Resolve validation errors before exporting. {}.", e.title)));
                        }
                        let x = arm::lighthouse_template(&r.scoped);
                        if x.included == 0 {
                            return Ok(bad(422, "Add a supported Lighthouse authorization before exporting."));
                        }
                        self.audit(tenant, actor, "export.lighthouse", id, customer.map_or("all", |c| c.id.as_str())).await?;
                        Ok(ok(
                            200,
                            json!({"template":x.template,"included":x.included,"omitted":x.omitted,"duplicates":x.duplicates,"separate_work":x.separate_work}),
                        ))
                    }
                    "report" => Ok(ok(200, json!({"markdown":report::markdown(&bp, customer)}))),
                    _ => {
                        let mappings: Vec<Value> = r
                            .scoped
                            .personas
                            .iter()
                            .flat_map(|p| scope::mappings_of(p).into_iter().map(move |m| json!({"persona":p.name,"mapping":m})))
                            .collect();
                        Ok(ok(
                            200,
                            json!({"status":s(&v,"status"),"version":n(&v,"n"),"findings":r.findings,"counts":validate::counts(&r.findings),"shared_access":r.shared,"mappings":mappings,"groups":r.scoped.groups.iter().map(|g| json!({"id":g.id,"name":g.name,"pim":report::pim_text(g)})).collect::<Vec<_>>()}),
                        ))
                    }
                }
            }
            ("POST", ["reviews"]) => {
                let Some(reviewer) = text(&input, "reviewer", 200) else { return Ok(bad(400, "reviewer is required")) };
                let Some((bid, nth, bp)) = self.published(tenant, text(&input, "blueprintId", 64)).await? else {
                    return Ok(bad(409, "no approved blueprint to review"));
                };
                let editors: Vec<String> = match self.version(tenant, &bid, Some(nth)).await? {
                    Some(v) => serde_json::from_str(&s(&v, "editors")).unwrap_or_default(),
                    None => vec![],
                };
                if editors.iter().any(|e| e == reviewer) {
                    return Ok(bad(422, "the reviewer cannot be someone who edited the blueprint under review"));
                }
                let customer = match text(&input, "customerId", 128) {
                    Some(c) => match bp.customer_profiles.iter().find(|x| x.id == c) {
                        Some(x) => Some(x),
                        None => return Ok(bad(404, "no such customer profile")),
                    },
                    None => None,
                };
                let days = input.get("dueDays").and_then(Value::as_i64).unwrap_or(14).clamp(1, 90);
                let r = report::review(&bp, customer);
                let id = self.rt.random_uuid();
                self.db.run("INSERT INTO acc_reviews(id,tenant_id,blueprint_id,version_n,customer_id,reviewer,due_ms,status,created_by,created_ms) VALUES(?,?,?,?,?,?,?,'open',?,?)", &[t(&id), t(tenant), t(&bid), i(nth), t(customer.map_or("", |c| c.id.as_str())), t(reviewer), i(now + days * DAY), t(actor), i(now)]).await?;
                let names: std::collections::BTreeMap<&str, &str> =
                    r.scoped.groups.iter().map(|g| (g.id.as_str(), g.name.as_str())).collect();
                let mut items: Vec<(String, String)> = r
                    .scoped
                    .groups
                    .iter()
                    .map(|g| (format!("group:{}", g.id), format!("Group {} (PIM: {})", g.name, report::pim_text(g))))
                    .collect();
                for p in &r.scoped.personas {
                    for m in scope::mappings_of(p) {
                        items.push((
                            format!("mapping:{}", m.key()),
                            format!(
                                "{}: {} {} on {}",
                                p.name,
                                m.provider,
                                m.role,
                                names.get(m.group_id.as_str()).unwrap_or(&m.group_id.as_str())
                            ),
                        ));
                    }
                }
                for (subject, label) in &items {
                    self.db
                        .run(
                            "INSERT INTO acc_review_items(id,review_id,tenant_id,subject,label) VALUES(?,?,?,?,?)",
                            &[t(&self.rt.random_uuid()), t(&id), t(tenant), t(subject), t(label)],
                        )
                        .await?;
                }
                self.audit(tenant, actor, "review.open", &id, &format!("{} items, reviewer {reviewer}", items.len())).await?;
                Ok(ok(201, json!({"id":id,"items":items.len(),"due_ms":now + days * DAY})))
            }
            ("GET", ["reviews"]) => {
                let rows = self.db.all("SELECT r.*,(SELECT COUNT(*) FROM acc_review_items i WHERE i.review_id=r.id) AS items,(SELECT COUNT(*) FROM acc_review_items i WHERE i.review_id=r.id AND i.decision IS NOT NULL) AS decided FROM acc_reviews r WHERE r.tenant_id=? ORDER BY r.created_ms DESC LIMIT 100", &[t(tenant)]).await?;
                Ok(ok(200, json!({"reviews":rows.iter().map(val).collect::<Vec<_>>()})))
            }
            ("GET", ["reviews", id]) => {
                let Some(r) = self.db.first("SELECT * FROM acc_reviews WHERE tenant_id=? AND id=?", &[t(tenant), t(id)]).await? else {
                    return Ok(bad(404, "no such review"));
                };
                let items = self.db.all("SELECT id,subject,label,decision,note,decided_by,decided_ms FROM acc_review_items WHERE review_id=? ORDER BY subject", &[t(id)]).await?;
                Ok(ok(
                    200,
                    json!({"review":val(&r),"items":items.iter().map(val).collect::<Vec<_>>(),"overdue":s(&r,"status")=="open" && n(&r,"due_ms")<now}),
                ))
            }
            ("POST", ["reviews", id, "decide"]) => {
                let Some(r) = self.db.first("SELECT * FROM acc_reviews WHERE tenant_id=? AND id=?", &[t(tenant), t(id)]).await? else {
                    return Ok(bad(404, "no such review"));
                };
                if s(&r, "status") != "open" {
                    return Ok(bad(409, "this review is closed"));
                }
                if s(&r, "reviewer") != actor && !auth.roles.iter().any(|x| x == "admin" || x == "tenant_admin") {
                    return Ok(bad(403, "only the named reviewer can decide items"));
                }
                let (Some(item), Some(decision)) = (text(&input, "itemId", 64), text(&input, "decision", 16)) else {
                    return Ok(bad(400, "itemId and decision are required"));
                };
                if !matches!(decision, "keep" | "revoke" | "modify") {
                    return Ok(bad(400, "decision must be keep, revoke or modify"));
                }
                let note = text(&input, "note", 1000).unwrap_or("");
                if decision != "keep" && note.is_empty() {
                    return Ok(bad(400, "revoke and modify need a note"));
                }
                let done = self.db.execute("UPDATE acc_review_items SET decision=?,note=?,decided_by=?,decided_ms=? WHERE id=? AND review_id=? AND tenant_id=?", &[t(decision), t(note), t(actor), i(now), t(item), t(id), t(tenant)]).await?;
                if done == 0 {
                    return Ok(bad(404, "no such review item"));
                }
                self.audit(tenant, actor, "review.decide", id, &format!("{item} {decision}")).await?;
                Ok(ok(200, json!({"item":item,"decision":decision})))
            }
            ("POST", ["reviews", id, "close"]) => {
                let Some(r) = self.db.first("SELECT * FROM acc_reviews WHERE tenant_id=? AND id=?", &[t(tenant), t(id)]).await? else {
                    return Ok(bad(404, "no such review"));
                };
                if s(&r, "status") != "open" {
                    return Ok(bad(409, "this review is already closed"));
                }
                let items = self.db.all("SELECT subject,label,decision,note FROM acc_review_items WHERE review_id=?", &[t(id)]).await?;
                let pending = items.iter().filter(|x| s(x, "decision").is_empty()).count();
                if pending > 0 {
                    return Ok(ok(409, json!({"detail":"every item needs a decision before closing","pending":pending})));
                }
                self.db.run("UPDATE acc_reviews SET status='closed',closed_ms=? WHERE id=?", &[i(now), t(id)]).await?;
                let tasks: Vec<Value> = items
                    .iter()
                    .filter(|x| s(x, "decision") != "keep")
                    .map(|x| json!({"action":s(x,"decision"),"subject":s(x,"subject"),"label":s(x,"label"),"reason":s(x,"note")}))
                    .collect();
                self.audit(tenant, actor, "review.close", id, &format!("{} kept, {} actions", items.len() - tasks.len(), tasks.len()))
                    .await?;
                Ok(ok(
                    200,
                    json!({"closed":true,"kept":items.len() - tasks.len(),"tasks":tasks,"note":"Tasks are proposals. Nothing was changed in Entra, CIPP or Partner Center."}),
                ))
            }
            ("POST", ["requests"]) => {
                let (Some(persona), Some(cust), Some(staff), Some(just)) = (
                    text(&input, "personaId", 128),
                    text(&input, "customerId", 128),
                    text(&input, "staffRef", 200),
                    text(&input, "justification", 1000),
                ) else {
                    return Ok(bad(400, "personaId, customerId, staffRef and justification are required"));
                };
                let country = crate::iso::normalise(text(&input, "country", 3).unwrap_or(""));
                let held = strings(&input, "assurances");
                let hours = input.get("hours").and_then(Value::as_i64).unwrap_or(8).clamp(1, 168);
                let Some((bid, _, bp)) = self.published(tenant, text(&input, "blueprintId", 64)).await? else {
                    return Ok(bad(409, "no approved blueprint"));
                };
                let Some(customer) = bp.customer_profiles.iter().find(|c| c.id == cust) else {
                    return Ok(bad(404, "no such customer profile"));
                };
                let Some(p) = bp.personas.iter().find(|p| p.id == persona) else { return Ok(bad(404, "no such persona")) };
                if !scope::includes_persona(customer, &p.id) {
                    return Ok(bad(422, "this persona is not approved for that customer"));
                }
                if let Some(pid) = &customer.access_policy_id {
                    let pol = policy::policies(&bp).into_iter().find(|x| &x.id == pid);
                    if pol.is_some_and(|x| !policy::staff_meets(&country, &held, &x.criteria)) {
                        self.audit(tenant, actor, "request.denied", cust, &format!("{staff} does not meet the customer policy")).await?;
                        return Ok(bad(422, "this staff member does not meet the customer's access policy"));
                    }
                }
                let id = self.rt.random_uuid();
                self.db.run("INSERT INTO acc_requests(id,tenant_id,blueprint_id,persona_id,customer_id,staff_ref,country,assurances,justification,ticket,hours,status,requested_by,requested_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,'pending',?,?)", &[t(&id), t(tenant), t(&bid), t(persona), t(cust), t(staff), t(&country), t(&json!(held).to_string()), t(just), t(text(&input, "ticket", 128).unwrap_or("")), i(hours), t(actor), i(now)]).await?;
                self.audit(tenant, actor, "request.create", &id, &format!("{staff} -> {} @ {} for {hours}h", p.name, customer.name))
                    .await?;
                Ok(ok(201, json!({"id":id,"status":"pending","hours":hours})))
            }
            ("GET", ["requests"]) => {
                let rows =
                    self.db.all("SELECT * FROM acc_requests WHERE tenant_id=? ORDER BY requested_ms DESC LIMIT 200", &[t(tenant)]).await?;
                Ok(ok(200, json!({"requests":rows.iter().map(val).collect::<Vec<_>>()})))
            }
            ("POST", ["requests", id, "decide"]) => {
                let Some(r) = self.db.first("SELECT * FROM acc_requests WHERE tenant_id=? AND id=?", &[t(tenant), t(id)]).await? else {
                    return Ok(bad(404, "no such request"));
                };
                if s(&r, "status") != "pending" {
                    return Ok(bad(409, "this request has already been decided"));
                }
                if s(&r, "requested_by") == actor {
                    return Ok(bad(403, "you cannot approve your own request"));
                }
                let approve = match text(&input, "decision", 8) {
                    Some("approve") => true,
                    Some("deny") => false,
                    _ => return Ok(bad(400, "decision must be approve or deny")),
                };
                let exp = now + n(&r, "hours") * 3_600_000;
                self.db
                    .run(
                        "UPDATE acc_requests SET status=?,decided_by=?,decided_ms=?,expires_ms=? WHERE id=?",
                        &[t(if approve { "approved" } else { "denied" }), t(actor), i(now), i(if approve { exp } else { now }), t(id)],
                    )
                    .await?;
                self.audit(tenant, actor, if approve { "request.approve" } else { "request.deny" }, id, &s(&r, "staff_ref")).await?;
                Ok(ok(
                    200,
                    json!({"status":if approve {"approved"} else {"denied"},"expires_ms":if approve {json!(exp)} else {Value::Null},"note":"The grant is recorded here with an expiry. Activation in Entra PIM or Lighthouse remains a separate step."}),
                ))
            }
            ("POST", ["requests", id, "revoke"]) => {
                let done = self
                    .db
                    .execute(
                        "UPDATE acc_requests SET status='revoked',expires_ms=? WHERE tenant_id=? AND id=? AND status='approved'",
                        &[i(now), t(tenant), t(id)],
                    )
                    .await?;
                if done == 0 {
                    return Ok(bad(404, "no active grant with that id"));
                }
                self.audit(tenant, actor, "request.revoke", id, "").await?;
                Ok(ok(200, json!({"status":"revoked"})))
            }
            ("GET", ["iam", "platform-roles"]) => {
                let roles = [
                    "admin",
                    "tenant_admin",
                    "enterprise_customer",
                    "customer",
                    "operate",
                    "operate_approver",
                    "mail",
                    "soc",
                    "atlas",
                    "demo",
                    "guest",
                ];
                Ok(ok(
                    200,
                    json!({"roles":roles.iter().map(|r| json!({"role":r,"grants":grants_for_roles(&[(*r).to_owned()])})).collect::<Vec<_>>(),"your_grants":grants_for_roles(&auth.roles)}),
                ))
            }
            ("POST", ["iam", "jml"]) => {
                let kind = text(&input, "kind", 8).unwrap_or("");
                let Some(staff) = text(&input, "staffRef", 200) else { return Ok(bad(400, "staffRef is required")) };
                if !matches!(kind, "joiner" | "mover" | "leaver") {
                    return Ok(bad(400, "kind must be joiner, mover or leaver"));
                }
                let case_ref = text(&input, "caseRef", 128).unwrap_or("");
                if kind == "leaver" {
                    let rows = self.db.all("SELECT id,customer_id,persona_id,expires_ms FROM acc_requests WHERE tenant_id=? AND staff_ref=? AND status IN ('approved','pending')", &[t(tenant), t(staff)]).await?;
                    return Ok(ok(
                        200,
                        json!({"kind":kind,"case_ref":case_ref,"revoke":rows.iter().map(val).collect::<Vec<_>>(),"manual":["Remove from partner security groups","Remove PIM eligibility","Disable the account in the managing tenant"],"applied":false}),
                    ));
                }
                let Some((_, nth, bp)) = self.published(tenant, text(&input, "blueprintId", 64)).await? else {
                    return Ok(bad(409, "no approved blueprint"));
                };
                let find = |name: &str| bp.personas.iter().find(|p| p.name.eq_ignore_ascii_case(name) || p.id == name);
                let (to_name, from_name) =
                    (text(&input, "jobFunction", 200).or_else(|| text(&input, "to", 200)), text(&input, "from", 200));
                let Some(to) = to_name.and_then(find) else {
                    return Ok(bad(404, "jobFunction does not match a persona in the approved blueprint"));
                };
                let from = from_name.and_then(find);
                let country = crate::iso::normalise(text(&input, "country", 3).unwrap_or(""));
                let held = strings(&input, "assurances");
                let only = strings(&input, "customerIds");
                let mut out = vec![];
                for c in bp.customer_profiles.iter().filter(|c| only.is_empty() || only.contains(&c.id)) {
                    let eligible = scope::includes_persona(c, &to.id);
                    let policy_ok = c
                        .access_policy_id
                        .as_ref()
                        .and_then(|pid| policy::policies(&bp).into_iter().find(|x| &x.id == pid))
                        .is_none_or(|p| policy::staff_meets(&country, &held, &p.criteria));
                    let had = from.is_some_and(|f| scope::includes_persona(c, &f.id));
                    out.push(json!({"customer":c.name,"customerId":c.id,"add":if eligible && policy_ok && !(kind == "mover" && had && from.is_some_and(|f| f.id == to.id)) {json!([{"persona":to.name,"groups":to.group_ids,"mappings":scope::mappings_of(to).iter().map(|m| format!("{} {}", m.provider, m.role)).collect::<Vec<_>>()}])} else {json!([])},
                        "remove":if kind == "mover" && had { json!(from.map(|f| vec![f.name.clone()])) } else { json!([]) },
                        "blocked_by_policy":eligible && !policy_ok,"persona_not_approved_for_customer":!eligible}));
                }
                Ok(ok(
                    200,
                    json!({"kind":kind,"case_ref":case_ref,"blueprint_version":nth,"proposed":out,"applied":false,"note":"Proposal only. Link it to the Business Operations case and raise a request for each customer."}),
                ))
            }
            ("POST", ["posture", "snapshots"]) => {
                let Some(raw_snap) = input.get("snapshot") else { return Ok(bad(400, "snapshot is required")) };
                let mut snap: posture::Snapshot = match serde_json::from_value(raw_snap.clone()) {
                    Ok(v) => v,
                    Err(e) => return Ok(bad(400, &format!("snapshot is not valid: {e}"))),
                };
                if snap.users.len() > 20_000 {
                    return Ok(bad(413, "snapshot is limited to 20,000 users"));
                }
                self.fill_expected(tenant, &mut snap).await?;
                let out =
                    self.store_posture(tenant, actor, &snap, &[], "pushed snapshot", text(&input, "customerId", 128).unwrap_or("")).await?;
                Ok(ok(201, out))
            }
            ("POST", ["connections"]) => {
                let Some(name) = text(&input, "name", 80) else { return Ok(bad(400, "name is required (at most 80 characters)")) };
                let kind = text(&input, "kind", 32).unwrap_or("");
                let cfg = input.get("config").cloned().unwrap_or(json!({}));
                let sref = cfg["secretRef"].as_str().unwrap_or("");
                if !valid_secret_ref(sref) {
                    return Ok(bad(400, "config.secretRef must name a Worker secret that starts with ACCESS_SECRET_ (capitals, digits, underscores). Secrets are never stored here."));
                }
                if kind != "microsoft-graph" && text(&cfg, "customerId", 128).is_some() {
                    return Ok(bad(400, "only a Microsoft Graph connection can be tied to one customer"));
                }
                let clean = match kind {
                    "microsoft-graph" | "azure-lighthouse" | "gdap-partner" => {
                        let guid = |k: &str| {
                            cfg[k].as_str().is_some_and(|v| {
                                v.len() == 36 && v.split('-').count() == 5 && v.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
                            })
                        };
                        if !guid("tenantId") || !guid("clientId") {
                            return Ok(bad(400, "config.tenantId and config.clientId must be GUIDs"));
                        }
                        let mut c = json!({"tenantId":cfg["tenantId"],"clientId":cfg["clientId"],"secretRef":sref});
                        if let Some(cid) = text(&cfg, "customerId", 128) {
                            let names = self.customer_names(tenant).await?;
                            let Some(cname) = names.get(cid) else {
                                return Ok(bad(404, "customerId must be a customer in the approved blueprint"));
                            };
                            c["customerId"] = json!(cid);
                            c["customerName"] = json!(cname);
                        }
                        if kind == "azure-lighthouse" {
                            let subs: Vec<Value> = cfg["subscriptions"].as_array().cloned().unwrap_or_default();
                            let valid = !subs.is_empty()
                                && subs.len() <= 20
                                && subs.iter().all(|x| {
                                    x["id"].as_str().is_some_and(|v| v.len() == 36)
                                        && x["customer"].as_str().is_some_and(|v| !v.trim().is_empty() && v.len() <= 120)
                                });
                            if !valid {
                                return Ok(bad(400, "config.subscriptions needs 1 to 20 entries of {id (GUID), customer}"));
                            }
                            c["subscriptions"] =
                                json!(subs.iter().map(|x| json!({"id":x["id"],"customer":x["customer"]})).collect::<Vec<_>>());
                        }
                        c
                    }
                    "cipp" | "okta" => {
                        let Some(base) = cfg["baseUrl"].as_str().and_then(safe_base_url) else {
                            return Ok(bad(400, "config.baseUrl must be an https URL on a public DNS name (no IP addresses, ports, paths or internal names)"));
                        };
                        json!({"baseUrl":base,"secretRef":sref})
                    }
                    _ => return Ok(bad(400, "kind must be microsoft-graph, azure-lighthouse, gdap-partner, cipp or okta")),
                };
                let count = self
                    .db
                    .first("SELECT COUNT(*) AS c FROM acc_connections WHERE tenant_id=?", &[t(tenant)])
                    .await?
                    .map_or(0, |r| n(&r, "c"));
                if count >= MAX_CONNECTIONS {
                    return Ok(bad(409, "a tenant can have at most 100 connections"));
                }
                let id = self.rt.random_uuid();
                self.db
                    .run(
                        "INSERT INTO acc_connections(id,tenant_id,kind,name,config,created_by,created_ms) VALUES(?,?,?,?,?,?,?)",
                        &[t(&id), t(tenant), t(kind), t(name), t(&clean.to_string()), t(actor), i(now)],
                    )
                    .await?;
                self.audit(tenant, actor, "connection.create", &id, &format!("{kind} {name}")).await?;
                Ok(ok(201, json!({"id":id,"kind":kind,"name":name,"config":clean,"secret_present":self.secrets.get(sref).is_some()})))
            }
            ("GET", ["connections"]) => {
                let rows = self.db.all("SELECT id,kind,name,config,created_by,created_ms,last_run_ms,last_status,last_detail FROM acc_connections WHERE tenant_id=? ORDER BY created_ms", &[t(tenant)]).await?;
                let signed =
                    self.db.all("SELECT connection_id,signed_in_by,updated_ms FROM acc_delegated WHERE tenant_id=?", &[t(tenant)]).await?;
                let list: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        let mut v = val(r);
                        let cfg: Value = serde_json::from_str(&s(r, "config")).unwrap_or(Value::Null);
                        v["secret_present"] = json!(cfg["secretRef"].as_str().is_some_and(|x| self.secrets.get(x).is_some()));
                        let sign = |id: &str| signed.iter().find(|d| s(d, "connection_id") == id);
                        match s(r, "kind").as_str() {
                            "gdap-partner" => {
                                let d = sign(&s(r, "id"));
                                v["signed_in"] = json!(d.is_some());
                                v["signed_in_by"] = json!(d.map(|d| s(d, "signed_in_by")));
                                v["signed_in_ms"] = json!(d.map(|d| n(d, "updated_ms")));
                            }
                            "microsoft-graph-gdap" => {
                                v["partner_signed_in"] = json!(cfg["partnerId"].as_str().is_some_and(|p| sign(p).is_some()))
                            }
                            _ => {}
                        }
                        v["config"] = cfg;
                        v
                    })
                    .collect();
                Ok(ok(200, json!({"connections":list,"token_key_set":self.secrets.can_seal(),"gdap_redirect_uri":GDAP_REDIRECT})))
            }
            ("POST", ["gdap", id, "authorize"]) => {
                let Some(r) = self
                    .db
                    .first("SELECT * FROM acc_connections WHERE tenant_id=? AND id=? AND kind='gdap-partner'", &[t(tenant), t(id)])
                    .await?
                else {
                    return Ok(bad(404, "no such partner connection"));
                };
                if !self.secrets.can_seal() {
                    return Ok(bad(409, "Set the Worker secret ACCESS_TOKEN_KEY first (32 random bytes, base64). It encrypts the stored sign-in: wrangler secret put ACCESS_TOKEN_KEY"));
                }
                let cfg: Value = serde_json::from_str(&s(&r, "config")).unwrap_or(Value::Null);
                if cfg["secretRef"].as_str().and_then(|k| self.secrets.get(k)).is_none() {
                    return Ok(bad(409, "Set the application's Worker secret first, then sign in."));
                }
                let plain = |u: String| u.replace('-', "");
                let verifier = format!("{}{}", plain(self.rt.random_uuid()), plain(self.rt.random_uuid()));
                let state = format!("{}{}", plain(self.rt.random_uuid()), plain(self.rt.random_uuid()));
                let challenge = b64url(&hex_bytes(&self.crypto.sha256_hex(&verifier).await?));
                self.db.run("DELETE FROM acc_oauth_state WHERE expires_ms<?", &[i(now)]).await?;
                self.db
                    .run(
                        "INSERT INTO acc_oauth_state(state,tenant_id,connection_id,actor,verifier,expires_ms) VALUES(?,?,?,?,?,?)",
                        &[t(&state), t(tenant), t(id), t(actor), t(&verifier), i(now + 10 * 60_000)],
                    )
                    .await?;
                let url = format!(
                    "https://login.microsoftonline.com/{}/oauth2/v2.0/authorize?client_id={}&response_type=code&redirect_uri={}&response_mode=query&scope={}&state={}&code_challenge={}&code_challenge_method=S256&prompt=select_account",
                    cfg["tenantId"].as_str().unwrap_or(""),
                    urlenc(cfg["clientId"].as_str().unwrap_or("")),
                    urlenc(GDAP_REDIRECT),
                    urlenc(&format!("offline_access {}/.default", collect::GRAPH)),
                    state,
                    challenge
                );
                self.audit(tenant, actor, "gdap.authorize", id, "sign-in started").await?;
                Ok(ok(200, json!({"url":url,"redirect_uri":GDAP_REDIRECT})))
            }
            ("GET", ["gdap", "callback"]) => {
                if let Some(e) = q(req.query, "error") {
                    let code: String = urldec(e).chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(40).collect();
                    return Ok(gdap_page(false, &format!("Microsoft did not sign you in ({code}).")));
                }
                let state = urldec(q(req.query, "state").unwrap_or(""));
                let Some(row) = self.db.first("SELECT * FROM acc_oauth_state WHERE state=?", &[t(&state)]).await? else {
                    return Ok(gdap_page(false, "This sign-in link is not valid or was already used."));
                };
                if s(&row, "tenant_id") != tenant || s(&row, "actor") != actor {
                    return Ok(gdap_page(false, "This sign-in was started by someone else."));
                }
                // One use only, whatever happens next.
                self.db.run("DELETE FROM acc_oauth_state WHERE state=?", &[t(&state)]).await?;
                if n(&row, "expires_ms") < now {
                    return Ok(gdap_page(false, "The sign-in took too long. Start again."));
                }
                let code = urldec(q(req.query, "code").unwrap_or(""));
                let cid = s(&row, "connection_id");
                let Some(r) = self
                    .db
                    .first("SELECT * FROM acc_connections WHERE tenant_id=? AND id=? AND kind='gdap-partner'", &[t(tenant), t(&cid)])
                    .await?
                else {
                    return Ok(gdap_page(false, "The partner connection no longer exists."));
                };
                let cfg: Value = serde_json::from_str(&s(&r, "config")).unwrap_or(Value::Null);
                let Some(secret) = cfg["secretRef"].as_str().and_then(|k| self.secrets.get(k)) else {
                    return Ok(gdap_page(false, "The application's Worker secret is not set."));
                };
                if code.is_empty() || !self.secrets.can_seal() {
                    return Ok(gdap_page(false, "Microsoft sent no code, or ACCESS_TOKEN_KEY is not set."));
                }
                match collect::code_exchange(
                    self.net,
                    cfg["tenantId"].as_str().unwrap_or(""),
                    cfg["clientId"].as_str().unwrap_or(""),
                    &secret,
                    &code,
                    GDAP_REDIRECT,
                    &s(&row, "verifier"),
                )
                .await
                {
                    Err(e) => {
                        self.audit(tenant, actor, "gdap.signin.failed", &cid, &e).await?;
                        Ok(gdap_page(false, &e))
                    }
                    Ok(refresh) => {
                        let sealed = self.secrets.seal(&aad(tenant, &cid), &refresh).await?;
                        self.db
                            .run(
                                "INSERT INTO acc_delegated(connection_id,tenant_id,sealed,signed_in_by,updated_ms) VALUES(?,?,?,?,?) ON CONFLICT(connection_id) DO UPDATE SET sealed=excluded.sealed,signed_in_by=excluded.signed_in_by,updated_ms=excluded.updated_ms",
                                &[t(&cid), t(tenant), t(&sealed), t(actor), i(now)],
                            )
                            .await?;
                        self.db
                            .run(
                                "UPDATE acc_connections SET last_run_ms=?,last_status='ok',last_detail='signed in' WHERE id=?",
                                &[i(now), t(&cid)],
                            )
                            .await?;
                        self.audit(tenant, actor, "gdap.signin", &cid, "delegated sign-in stored (encrypted)").await?;
                        Ok(gdap_page(true, "Signed in. Returning to Access."))
                    }
                }
            }
            ("POST", ["gdap", id, "signout"]) => {
                let done = self.db.execute("DELETE FROM acc_delegated WHERE connection_id=? AND tenant_id=?", &[t(id), t(tenant)]).await?;
                if done == 0 {
                    return Ok(bad(404, "that connection has no stored sign-in"));
                }
                self.audit(tenant, actor, "gdap.signout", id, "stored sign-in deleted").await?;
                Ok(ok(200, json!({"signed_out":true})))
            }
            ("POST", ["connections", "gdap-customers"]) => {
                let guid = |v: &str| v.len() == 36 && v.split('-').count() == 5 && v.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
                let Some(partner) = text(&input, "partnerId", 64) else {
                    return Ok(bad(400, "partnerId (a gdap-partner connection) is required"));
                };
                if self
                    .db
                    .first("SELECT id FROM acc_connections WHERE tenant_id=? AND id=? AND kind='gdap-partner'", &[t(tenant), t(partner)])
                    .await?
                    .is_none()
                {
                    return Ok(bad(404, "no such partner connection"));
                }
                let list = input.get("customers").and_then(Value::as_array).cloned().unwrap_or_default();
                if list.is_empty() || list.len() > 50 {
                    return Ok(bad(400, "customers needs 1 to 50 entries of {customerId, tenantId}"));
                }
                let names = self.customer_names(tenant).await?;
                if names.is_empty() {
                    return Ok(bad(409, "approve a blueprint first, so customers can be matched to it"));
                }
                let existing = self.db.all("SELECT config FROM acc_connections WHERE tenant_id=?", &[t(tenant)]).await?;
                let mut tied: BTreeSet<String> = existing
                    .iter()
                    .filter_map(|r| serde_json::from_str::<Value>(&s(r, "config")).ok())
                    .filter_map(|c| c["customerId"].as_str().map(str::to_owned))
                    .collect();
                let mut total = existing.len() as i64;
                let (mut created, mut skipped) = (vec![], vec![]);
                for e in &list {
                    let (Some(cid), Some(tid)) = (text(e, "customerId", 128), text(e, "tenantId", 36)) else {
                        return Ok(bad(400, "every customer needs customerId and tenantId"));
                    };
                    let Some(cname) = names.get(cid) else {
                        skipped.push(json!({"customerId":cid,"why":"not a customer in the approved blueprint"}));
                        continue;
                    };
                    if !guid(tid) {
                        skipped.push(json!({"customerId":cid,"why":"tenantId is not a GUID"}));
                        continue;
                    }
                    if tied.contains(cid) {
                        skipped.push(json!({"customerId":cid,"why":"already has a connection"}));
                        continue;
                    }
                    if total >= MAX_CONNECTIONS {
                        skipped.push(json!({"customerId":cid,"why":"connection limit reached"}));
                        continue;
                    }
                    let id = self.rt.random_uuid();
                    let cfg = json!({"partnerId":partner,"tenantId":tid,"customerId":cid,"customerName":cname});
                    self.db
                        .run(
                            "INSERT INTO acc_connections(id,tenant_id,kind,name,config,created_by,created_ms) VALUES(?,?,'microsoft-graph-gdap',?,?,?,?)",
                            &[t(&id), t(tenant), t(cname), t(&cfg.to_string()), t(actor), i(now)],
                        )
                        .await?;
                    tied.insert(cid.to_owned());
                    total += 1;
                    created.push(json!({"id":id,"customerId":cid,"name":cname}));
                }
                self.audit(
                    tenant,
                    actor,
                    "connection.create.gdap",
                    partner,
                    &format!("{} created, {} skipped", created.len(), skipped.len()),
                )
                .await?;
                Ok(ok(201, json!({"created":created,"skipped":skipped})))
            }
            ("POST", ["connections", "customers"]) => {
                let guid = |v: &str| v.len() == 36 && v.split('-').count() == 5 && v.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
                let (Some(client), Some(sref)) = (text(&input, "clientId", 36), text(&input, "secretRef", 64)) else {
                    return Ok(bad(400, "clientId and secretRef are required"));
                };
                if !guid(client) || !valid_secret_ref(sref) {
                    return Ok(bad(400, "clientId must be a GUID and secretRef must name an ACCESS_SECRET_ Worker secret"));
                }
                let list = input.get("customers").and_then(Value::as_array).cloned().unwrap_or_default();
                if list.is_empty() || list.len() > 50 {
                    return Ok(bad(400, "customers needs 1 to 50 entries of {customerId, tenantId}"));
                }
                let names = self.customer_names(tenant).await?;
                if names.is_empty() {
                    return Ok(bad(409, "approve a blueprint first, so customers can be matched to it"));
                }
                let existing = self.db.all("SELECT config FROM acc_connections WHERE tenant_id=?", &[t(tenant)]).await?;
                let mut tied: BTreeSet<String> = existing
                    .iter()
                    .filter_map(|r| serde_json::from_str::<Value>(&s(r, "config")).ok())
                    .filter_map(|c| c["customerId"].as_str().map(str::to_owned))
                    .collect();
                let mut total = existing.len() as i64;
                let (mut created, mut skipped) = (vec![], vec![]);
                for e in &list {
                    let (Some(cid), Some(tid)) = (text(e, "customerId", 128), text(e, "tenantId", 36)) else {
                        return Ok(bad(400, "every customer needs customerId and tenantId"));
                    };
                    let Some(cname) = names.get(cid) else {
                        skipped.push(json!({"customerId":cid,"why":"not a customer in the approved blueprint"}));
                        continue;
                    };
                    if !guid(tid) {
                        skipped.push(json!({"customerId":cid,"why":"tenantId is not a GUID"}));
                        continue;
                    }
                    if tied.contains(cid) {
                        skipped.push(json!({"customerId":cid,"why":"already has a connection"}));
                        continue;
                    }
                    if total >= MAX_CONNECTIONS {
                        skipped.push(json!({"customerId":cid,"why":"connection limit reached"}));
                        continue;
                    }
                    let id = self.rt.random_uuid();
                    let cfg = json!({"tenantId":tid,"clientId":client,"secretRef":sref,"customerId":cid,"customerName":cname});
                    self.db
                        .run(
                            "INSERT INTO acc_connections(id,tenant_id,kind,name,config,created_by,created_ms) VALUES(?,?,'microsoft-graph',?,?,?,?)",
                            &[t(&id), t(tenant), t(cname), t(&cfg.to_string()), t(actor), i(now)],
                        )
                        .await?;
                    tied.insert(cid.to_owned());
                    total += 1;
                    created.push(json!({"id":id,"customerId":cid,"name":cname}));
                }
                self.audit(tenant, actor, "connection.create.bulk", sref, &format!("{} created, {} skipped", created.len(), skipped.len()))
                    .await?;
                Ok(ok(201, json!({"created":created,"skipped":skipped,"secret_present":self.secrets.get(sref).is_some()})))
            }
            ("DELETE", ["connections", id]) => {
                let done = self.db.execute("DELETE FROM acc_connections WHERE tenant_id=? AND id=?", &[t(tenant), t(id)]).await?;
                self.db.run("DELETE FROM acc_delegated WHERE connection_id=? AND tenant_id=?", &[t(id), t(tenant)]).await?;
                if done == 0 {
                    return Ok(bad(404, "no such connection"));
                }
                self.audit(tenant, actor, "connection.delete", id, "").await?;
                Ok(ok(200, json!({"deleted":true})))
            }
            ("POST", ["connections", id, "test"]) => {
                let Some(r) = self.db.first("SELECT * FROM acc_connections WHERE tenant_id=? AND id=?", &[t(tenant), t(id)]).await? else {
                    return Ok(bad(404, "no such connection"));
                };
                let (result, detail) = self.test_connection(&r).await;
                self.db
                    .run(
                        "UPDATE acc_connections SET last_run_ms=?,last_status=?,last_detail=? WHERE id=?",
                        &[i(now), t(if result { "ok" } else { "failed" }), t(&detail), t(id)],
                    )
                    .await?;
                self.audit(tenant, actor, "connection.test", id, &format!("{} {detail}", if result { "ok" } else { "failed" })).await?;
                Ok(ok(200, json!({"ok":result,"detail":detail})))
            }
            ("POST", ["posture", "collect"]) => {
                let n_conn = self
                    .db
                    .first("SELECT COUNT(*) AS c FROM acc_connections WHERE tenant_id=?", &[t(tenant)])
                    .await?
                    .map_or(0, |r| n(&r, "c"));
                if n_conn == 0 {
                    return Ok(bad(409, "add a connection first"));
                }
                let c = self.collect_tenant(tenant, actor).await?;
                if c.results.is_empty() {
                    return Ok(ok(502, json!({"detail":"no connection could be read","warnings":c.warnings})));
                }
                let score = c.results.iter().filter_map(|r| r["score"].as_i64()).min().unwrap_or(100);
                let findings: Vec<Value> = c.results.iter().flat_map(|r| r["findings"].as_array().cloned().unwrap_or_default()).collect();
                Ok(ok(201, json!({"results":c.results,"score":score,"findings":findings,"warnings":c.warnings})))
            }
            ("POST", ["posture", "deliver"]) => {
                let rows = match text(&input, "customerId", 128) {
                    Some(c) => self.latest_row(tenant, Some(c)).await?.into_iter().collect::<Vec<_>>(),
                    None => self.latest_rows(tenant).await?,
                };
                if rows.is_empty() {
                    return Ok(bad(404, "no posture snapshot yet"));
                }
                let names = self.customer_names(tenant).await?;
                let events: Vec<Value> = rows.iter().flat_map(|r| self.events_for(tenant, r, &names)).collect();
                if events.is_empty() {
                    return Ok(ok(200, json!({"delivered":0,"note":"no findings to deliver"})));
                }
                let mut headers = vec![("content-type".to_owned(), "application/json".to_owned())];
                if let Some(c) = req.credentials.cookie {
                    headers.push(("cookie".into(), c.to_owned()));
                }
                if let Some(k) = req.credentials.x_api_key {
                    headers.push(("x-api-key".into(), k.to_owned()));
                }
                if let Some(a) = req.credentials.authorization {
                    headers.push(("authorization".into(), a.to_owned()));
                }
                match self.send_events(&events, &headers).await {
                    Ok(delivered) => {
                        self.audit(tenant, actor, "posture.deliver", &s(&rows[0], "id"), &format!("{delivered} events to SecOps")).await?;
                        Ok(ok(200, json!({"delivered":delivered})))
                    }
                    Err((delivered, why)) => Ok(ok(
                        502,
                        json!({"detail":why,"delivered":delivered,"hint":"Delivery uses your own sign-in, so it needs SecOps write access."}),
                    )),
                }
            }
            ("GET", ["posture", "customers"]) => {
                let names = self.customer_names(tenant).await?;
                let rows = self.latest_rows(tenant).await?;
                let conns = self.db.all("SELECT config FROM acc_connections WHERE tenant_id=?", &[t(tenant)]).await?;
                let mut out: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        let fs: Vec<Value> = serde_json::from_str(&s(r, "findings")).unwrap_or_default();
                        let cust = s(r, "customer_id");
                        json!({"customer_id":cust,"customer":if cust.is_empty() { "All customers (partner view)".to_owned() } else { names.get(&cust).cloned().unwrap_or(cust.clone()) },
                            "score":n(r,"score"),"taken_ms":n(r,"taken_ms"),"source":s(r,"source"),"counts":severity_counts(&fs)})
                    })
                    .collect();
                let have: BTreeSet<String> = rows.iter().map(|r| s(r, "customer_id")).collect();
                for c in conns.iter().filter_map(|r| serde_json::from_str::<Value>(&s(r, "config")).ok()) {
                    if let Some(cid) = c["customerId"].as_str().filter(|x| !have.contains(*x)) {
                        out.push(json!({"customer_id":cid,"customer":names.get(cid).cloned().unwrap_or(cid.to_owned()),"score":Value::Null,"taken_ms":Value::Null,"source":"","counts":severity_counts(&[])}));
                    }
                }
                out.dedup_by(|a, b| a["customer_id"] == b["customer_id"]);
                Ok(ok(200, json!({"customers":out})))
            }
            ("GET", ["posture", "history"]) => {
                let cust = q(req.query, "customer").unwrap_or("");
                let limit = q(req.query, "limit").and_then(|v| v.parse::<i64>().ok()).unwrap_or(30).clamp(1, 200);
                let rows = self
                    .db
                    .all(
                        "SELECT id,taken_ms,score,findings,taken_by FROM acc_posture WHERE tenant_id=? AND customer_id=? ORDER BY taken_ms DESC LIMIT ?",
                        &[t(tenant), t(cust), i(limit)],
                    )
                    .await?;
                let list: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        let fs: Vec<Value> = serde_json::from_str(&s(r, "findings")).unwrap_or_default();
                        json!({"id":s(r,"id"),"taken_ms":n(r,"taken_ms"),"score":n(r,"score"),"counts":severity_counts(&fs),"by":s(r,"taken_by")})
                    })
                    .collect();
                Ok(ok(200, json!({"customer_id":cust,"history":list})))
            }
            ("GET", ["keys"]) => {
                let now = self.rt.now_ms() as i64;
                let events = self
                    .db
                    .all(
                        "SELECT key_name,MAX(at_ms) AS at_ms FROM acc_key_events WHERE tenant_id=? AND action='rotated' GROUP BY key_name",
                        &[t(tenant)],
                    )
                    .await?;
                let last: BTreeMap<String, i64> = events.iter().map(|r| (s(r, "key_name"), n(r, "at_ms"))).collect();
                let conns = self.db.all("SELECT name,config FROM acc_connections WHERE tenant_id=?", &[t(tenant)]).await?;
                let sched = self.db.first("SELECT deliver_secret FROM acc_schedules WHERE tenant_id=?", &[t(tenant)]).await?;
                let mut used: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for c in &conns {
                    let cfg: Value = serde_json::from_str(&s(c, "config")).unwrap_or(Value::Null);
                    if let Some(r) = cfg["secretRef"].as_str().filter(|r| !r.is_empty()) {
                        used.entry(r.to_owned()).or_default().push(s(c, "name"));
                    }
                }
                if let Some(r) = sched.map(|r| s(&r, "deliver_secret")).filter(|r| !r.is_empty()) {
                    used.entry(r).or_default().push("Nightly run delivery to SecOps".into());
                }
                let state = |name: &str, present: bool| -> &'static str {
                    if !present {
                        "missing"
                    } else {
                        match last.get(name) {
                            None => "unrecorded",
                            Some(at) if now - at > ROTATE_AFTER_DAYS * 86_400_000 => "due",
                            Some(_) => "ok",
                        }
                    }
                };
                let sealed = self
                    .db
                    .first("SELECT COUNT(*) AS c FROM acc_delegated WHERE tenant_id=?", &[t(tenant)])
                    .await?
                    .map_or(0, |r| n(&r, "c"));
                let mut keys = vec![json!({
                    "name":TOKEN_KEY,"kind":"encryption key","present":self.secrets.can_seal(),
                    "purpose":"Seals the stored GDAP sign-in. Rotate it with ACCESS_TOKEN_KEY_PREVIOUS, then re-encrypt.",
                    "previous_present":self.secrets.get(TOKEN_KEY_PREVIOUS).is_some(),"sealed_sign_ins":sealed,
                    "used_by":[],"last_rotated_ms":last.get(TOKEN_KEY),"state":state(TOKEN_KEY, self.secrets.can_seal()),"managed_here":true})];
                for (name, by) in &used {
                    let present = self.secrets.get(name).is_some();
                    keys.push(json!({"name":name,"kind":"application secret","present":present,
                        "purpose":"Read by a connection or the nightly delivery. Rotate by adding a new secret and switching to it.",
                        "used_by":by,"last_rotated_ms":last.get(name),"state":state(name, present),"managed_here":true}));
                }
                let env = self.token_env;
                let (profile, kid) =
                    (env.auth_token_profile.clone().unwrap_or_else(|| "HS256".into()), env.mldsa_key_id.clone().unwrap_or_default());
                let overlap = env.next_jwt_signing_secret.is_some() || env.next_mldsa_public_key.is_some();
                keys.push(json!({"name":"Basyrix session verification key","kind":"platform key","present":true,"profile":profile,"key_id":kid,
                    "overlap_active":overlap,"purpose":"Verifies Basyrix sign-ins. Issued and rotated at the auth issuer; this Worker accepts a second key while a rotation is in progress.",
                    "used_by":[],"state":if overlap {"overlap"} else {"ok"},"managed_here":false}));
                Ok(ok(200, json!({"keys":keys,"rotate_after_days":ROTATE_AFTER_DAYS})))
            }
            ("POST", ["keys", "rotated"]) => {
                let name = text(&input, "name", 64).unwrap_or("");
                let known = name == TOKEN_KEY
                    || (valid_secret_ref(name)
                        && (self
                            .db
                            .first(
                                "SELECT 1 AS x FROM acc_connections WHERE tenant_id=? AND config LIKE ?",
                                &[t(tenant), t(&format!("%\"{name}\"%"))],
                            )
                            .await?
                            .is_some()
                            || self
                                .db
                                .first("SELECT 1 AS x FROM acc_schedules WHERE tenant_id=? AND deliver_secret=?", &[t(tenant), t(name)])
                                .await?
                                .is_some()));
                if !known {
                    return Ok(bad(404, "that is not a key this service uses"));
                }
                let note = text(&input, "note", 200).unwrap_or("");
                self.db
                    .run(
                        "INSERT INTO acc_key_events(id,tenant_id,key_name,action,by,at_ms,detail) VALUES(?,?,?,?,?,?,?)",
                        &[t(&self.rt.random_uuid()), t(tenant), t(name), t("rotated"), t(actor), i(now), t(note)],
                    )
                    .await?;
                self.audit(tenant, actor, "key.rotated", name, note).await?;
                Ok(ok(200, json!({"recorded":true})))
            }
            ("POST", ["keys", "reseal"]) => {
                if !self.secrets.can_seal() {
                    return Ok(bad(409, "ACCESS_TOKEN_KEY is not set"));
                }
                let rows = self.db.all("SELECT connection_id,sealed FROM acc_delegated WHERE tenant_id=?", &[t(tenant)]).await?;
                let (mut moved, mut current, mut failed) = (0, 0, vec![]);
                for r in &rows {
                    let id = s(r, "connection_id");
                    let bind = aad(tenant, &id);
                    match self.secrets.open(&bind, &s(r, "sealed")).await {
                        Ok(o) if !o.stale => current += 1,
                        Ok(o) => match self.secrets.seal(&bind, &o.plain).await {
                            Ok(sealed) => {
                                self.db
                                    .run(
                                        "UPDATE acc_delegated SET sealed=? WHERE connection_id=? AND tenant_id=?",
                                        &[t(&sealed), t(&id), t(tenant)],
                                    )
                                    .await?;
                                moved += 1;
                            }
                            Err(_) => failed.push(id),
                        },
                        Err(_) => failed.push(id),
                    }
                }
                self.audit(
                    tenant,
                    actor,
                    "key.reseal",
                    TOKEN_KEY,
                    &format!("{moved} moved, {current} already current, {} failed", failed.len()),
                )
                .await?;
                // The previous key is shared by every tenant, so only this tenant's rows are vouched for.
                Ok(ok(
                    200,
                    json!({"total":rows.len(),"moved":moved,"already_current":current,"failed":failed,
                        "previous_safe_to_remove_for_this_tenant":failed.is_empty(),
                        "note":"ACCESS_TOKEN_KEY_PREVIOUS is shared by every tenant on this Worker. Remove it only after each tenant has re-encrypted."}),
                ))
            }
            ("POST", ["keys", "repoint"]) => {
                let (from, to) = (text(&input, "from", 64).unwrap_or(""), text(&input, "to", 64).unwrap_or(""));
                if !valid_secret_ref(from) || !valid_secret_ref(to) || from == to {
                    return Ok(bad(400, "from and to must be two different ACCESS_SECRET_ Worker secret names"));
                }
                if self.secrets.get(to).is_none() {
                    return Ok(bad(409, &format!("set the new secret first: wrangler secret put {to}")));
                }
                let mut moved = vec![];
                let conns = self.db.all("SELECT id,name,config FROM acc_connections WHERE tenant_id=?", &[t(tenant)]).await?;
                for c in &conns {
                    let mut cfg: Value = serde_json::from_str(&s(c, "config")).unwrap_or(Value::Null);
                    if cfg["secretRef"].as_str() == Some(from) {
                        cfg["secretRef"] = json!(to);
                        self.db
                            .run(
                                "UPDATE acc_connections SET config=? WHERE tenant_id=? AND id=?",
                                &[t(&cfg.to_string()), t(tenant), t(&s(c, "id"))],
                            )
                            .await?;
                        moved.push(s(c, "name"));
                    }
                }
                let sched = self
                    .db
                    .execute(
                        "UPDATE acc_schedules SET deliver_secret=? WHERE tenant_id=? AND deliver_secret=?",
                        &[t(to), t(tenant), t(from)],
                    )
                    .await?;
                if moved.is_empty() && sched == 0 {
                    return Ok(bad(404, "nothing here uses that secret"));
                }
                for (name, action) in [(to, "rotated"), (from, "retired")] {
                    self.db
                        .run(
                            "INSERT INTO acc_key_events(id,tenant_id,key_name,action,by,at_ms,detail) VALUES(?,?,?,?,?,?,?)",
                            &[t(&self.rt.random_uuid()), t(tenant), t(name), t(action), t(actor), i(now), t(&format!("{from} to {to}"))],
                        )
                        .await?;
                }
                self.audit(
                    tenant,
                    actor,
                    "key.repoint",
                    to,
                    &format!("from {from}, {} connection(s){}", moved.len(), if sched > 0 { " and the nightly delivery" } else { "" }),
                )
                .await?;
                Ok(ok(
                    200,
                    json!({"connections":moved,"nightly_delivery":sched>0,"next":format!("Press Test on each, then delete the old secret: wrangler secret delete {from}")}),
                ))
            }
            ("GET", ["schedule"]) => {
                let row = self.db.first("SELECT * FROM acc_schedules WHERE tenant_id=?", &[t(tenant)]).await?;
                let sref = row.as_ref().map(|r| s(r, "deliver_secret")).unwrap_or_default();
                Ok(ok(
                    200,
                    json!({"enabled":row.as_ref().is_some_and(|r| n(r,"enabled")==1),"deliver_secret_ref":sref,
                        "deliver_secret_present":!sref.is_empty() && self.secrets.get(&sref).is_some(),
                        "min_severity":row.as_ref().map(|r| s(r,"min_severity")).filter(|x| !x.is_empty()).unwrap_or("low".into()),"runs":"nightly at 02:17 UTC","last_run_ms":row.as_ref().map(|r| n(r,"last_run_ms")).filter(|x| *x>0),
                        "last_status":row.as_ref().map(|r| s(r,"last_status")).filter(|x| !x.is_empty()),
                        "last_detail":row.as_ref().map(|r| s(r,"last_detail")).filter(|x| !x.is_empty())}),
                ))
            }
            ("PUT", ["schedule"]) => {
                let enabled = input.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                let min = text(&input, "minSeverity", 8).unwrap_or("low");
                if !matches!(min, "critical" | "high" | "medium" | "low") {
                    return Ok(bad(400, "minSeverity must be critical, high, medium or low"));
                }
                let sref = text(&input, "deliverSecretRef", 64).unwrap_or("");
                if !sref.is_empty() && !valid_secret_ref(sref) {
                    return Ok(bad(400, "deliverSecretRef must name an ACCESS_SECRET_ Worker secret holding a SecOps key"));
                }
                if enabled {
                    let c = self
                        .db
                        .first("SELECT COUNT(*) AS c FROM acc_connections WHERE tenant_id=?", &[t(tenant)])
                        .await?
                        .map_or(0, |r| n(&r, "c"));
                    if c == 0 {
                        return Ok(bad(409, "add a connection before turning on the nightly run"));
                    }
                }
                self.db
                    .run(
                        "INSERT INTO acc_schedules(tenant_id,enabled,deliver_secret,min_severity,updated_by,updated_ms) VALUES(?,?,?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET enabled=excluded.enabled,deliver_secret=excluded.deliver_secret,min_severity=excluded.min_severity,updated_by=excluded.updated_by,updated_ms=excluded.updated_ms",
                        &[t(tenant), i(i64::from(enabled)), t(sref), t(min), t(actor), i(now)],
                    )
                    .await?;
                self.audit(
                    tenant,
                    actor,
                    "schedule.update",
                    if enabled { "on" } else { "off" },
                    if sref.is_empty() { "no SecOps key" } else { sref },
                )
                .await?;
                Ok(ok(
                    200,
                    json!({"enabled":enabled,"deliver_secret_ref":sref,"min_severity":min,"deliver_secret_present":!sref.is_empty() && self.secrets.get(sref).is_some()}),
                ))
            }
            ("POST", ["schedule", "run"]) => {
                let c = self
                    .db
                    .first("SELECT COUNT(*) AS c FROM acc_connections WHERE tenant_id=?", &[t(tenant)])
                    .await?
                    .map_or(0, |r| n(&r, "c"));
                if c == 0 {
                    return Ok(bad(409, "add a connection first"));
                }
                Ok(ok(200, self.run_tenant(tenant, actor).await?))
            }
            ("GET", ["posture", view @ ("latest" | "events")]) => {
                let Some(r) = self.latest_row(tenant, q(req.query, "customer")).await? else {
                    return Ok(bad(404, "no posture snapshot yet"));
                };
                let findings: Vec<Value> = serde_json::from_str(&s(&r, "findings")).unwrap_or_default();
                if *view == "latest" {
                    let warnings: Value = serde_json::from_str(&s(&r, "warnings")).unwrap_or(json!([]));
                    let names = self.customer_names(tenant).await?;
                    let cust = s(&r, "customer_id");
                    return Ok(ok(
                        200,
                        json!({"id":s(&r,"id"),"customer_id":cust,"customer":names.get(&cust),"taken_ms":n(&r,"taken_ms"),"score":n(&r,"score"),"source":s(&r,"source"),"findings":findings,"warnings":warnings}),
                    ));
                }
                let names = self.customer_names(tenant).await?;
                Ok(ok(
                    200,
                    json!({"events":self.events_for(tenant, &r, &names),"deliver_to":"POST /access/v1/posture/deliver, or POST /siem/v1/ingest/generic (100 events per batch)"}),
                ))
            }
            ("GET", ["audit"]) => {
                let limit = q(req.query, "limit").and_then(|v| v.parse::<i64>().ok()).unwrap_or(100).clamp(1, 500);
                let rows = self
                    .db
                    .all(
                        "SELECT seq,at_ms,actor,action,target,detail,hash FROM acc_audit WHERE tenant_id=? ORDER BY seq DESC LIMIT ?",
                        &[t(tenant), i(limit)],
                    )
                    .await?;
                Ok(ok(200, json!({"events":rows.iter().map(val).collect::<Vec<_>>()})))
            }
            ("GET", ["audit", "verify"]) => {
                let rows = self.db.all("SELECT * FROM acc_audit WHERE tenant_id=? ORDER BY seq", &[t(tenant)]).await?;
                let mut prev = GENESIS.to_owned();
                for (idx, r) in rows.iter().enumerate() {
                    let h = audit::hash(
                        self.crypto,
                        tenant,
                        &Event {
                            seq: n(r, "seq"),
                            at_ms: n(r, "at_ms"),
                            actor: &s(r, "actor"),
                            action: &s(r, "action"),
                            target: &s(r, "target"),
                            detail: &s(r, "detail"),
                            prev: &prev,
                        },
                    )
                    .await?;
                    if n(r, "seq") != idx as i64 + 1 || s(r, "prev") != prev || s(r, "hash") != h {
                        return Ok(ok(200, json!({"valid":false,"first_break_seq":n(r,"seq"),"checked":idx})));
                    }
                    prev = h;
                }
                Ok(ok(200, json!({"valid":true,"events":rows.len(),"head":prev})))
            }
            ("GET", ["audit", "export"]) => {
                let rows = self
                    .db
                    .all(
                        "SELECT seq,at_ms,actor,action,target,detail FROM acc_audit WHERE tenant_id=? ORDER BY seq DESC LIMIT 100",
                        &[t(tenant)],
                    )
                    .await?;
                let evs: Vec<Value> = rows.iter().map(|r| json!({"id":format!("access-audit-{tenant}-{}",n(r,"seq")),"time":n(r,"at_ms"),"RecordType":"audit","Severity":"informational","Title":s(r,"action"),"Account":s(r,"actor"),"Message":format!("{} {}",s(r,"target"),s(r,"detail")),"Source":"basyrix-access"})).collect();
                Ok(ok(200, json!({"events":evs})))
            }
            _ => Ok(Reply::not_found()),
        }
    }
}
