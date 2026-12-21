//! Endpoint and browser control plane. New routes only; the existing scan contract is unchanged.
//! Device credentials cannot become account credentials. Payloads contain metadata, never prompts.
use basyrix_auth::{AuthContext, Kind};
use basyrix_http::{Bind, Db, Fault, Object, Reply, Runtime};
use serde_json::{json, Value};

use crate::js::{Host, Js, Net};
use crate::routes::{Body, Request};
use crate::store::{allow, ensure_schema, sha256_hex, text};

pub const POLL_SECONDS: u64 = 60;
pub const COMMAND_SECONDS: u64 = 600;
/// Machine clients use a narrowly exposed workers.dev host so zone Bot Fight Mode does not
/// turn API calls into HTML challenges. Account management remains behind the signed-in frontend.
pub fn machine_surface(host: &str, path: &str, method: &str) -> bool {
    !host.ends_with(".workers.dev")
        || (matches!(method, "GET" | "HEAD") && path == "/spyshield/health")
        || (method == "POST" && ["/spyshield/agent/checkin", "/spyshield/agent/result", "/spyshield/agent/events"].contains(&path))
}
const MAX_BODY: usize = 65_536;
const COMMANDS: &[&str] = &["locate", "scream", "lock", "isolate", "release", "scan"];
const CLASSIFIERS: &[&str] = &["credential", "private_key", "email", "payment_card", "custom_keyword"];
const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS edr_enterprise_grants (tenant_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)))",
    "CREATE TABLE IF NOT EXISTS edr_triage_log (tenant_id TEXT NOT NULL, finding_id TEXT NOT NULL, revision INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('investigating','resolved','dismissed','open')), actor TEXT NOT NULL, changed_at TEXT NOT NULL, PRIMARY KEY (tenant_id, finding_id, revision))",

    "CREATE TABLE IF NOT EXISTS edr_devices (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, owner TEXT NOT NULL, label TEXT NOT NULL, platform TEXT NOT NULL, organization INTEGER NOT NULL, token_hash TEXT NOT NULL UNIQUE, capabilities TEXT NOT NULL DEFAULT '[]', version TEXT, created_at TEXT NOT NULL, last_seen TEXT, revoked_at TEXT)",
    "CREATE INDEX IF NOT EXISTS edr_devices_owner ON edr_devices(tenant_id, owner)",
    "CREATE TABLE IF NOT EXISTS edr_commands (id TEXT PRIMARY KEY, device_id TEXT NOT NULL, tenant_id TEXT NOT NULL, kind TEXT NOT NULL, issued_by TEXT NOT NULL, correlation_id TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, state TEXT NOT NULL, delivered_at TEXT, completed_at TEXT, result TEXT)",
    "CREATE INDEX IF NOT EXISTS edr_commands_device ON edr_commands(device_id, state, expires_at)",
    "CREATE TABLE IF NOT EXISTS edr_events (id TEXT PRIMARY KEY, device_id TEXT NOT NULL, tenant_id TEXT NOT NULL, event_id TEXT NOT NULL, kind TEXT NOT NULL, metadata TEXT NOT NULL, created_at TEXT NOT NULL, forward INTEGER NOT NULL DEFAULT 0, delivered_at TEXT, attempts INTEGER NOT NULL DEFAULT 0, next_attempt TEXT, UNIQUE(device_id, event_id))",
    "CREATE INDEX IF NOT EXISTS edr_events_tenant ON edr_events(tenant_id, created_at)",
    "CREATE TRIGGER IF NOT EXISTS edr_delete_triage AFTER DELETE ON edr_events BEGIN DELETE FROM edr_triage_log WHERE tenant_id=OLD.tenant_id AND finding_id=OLD.id; END",
    "CREATE TABLE IF NOT EXISTS edr_policies (scope TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, version INTEGER NOT NULL, document TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at TEXT NOT NULL)",
];

pub async fn schema<H: Host>(h: &H) -> Result<(), Fault> {
    if h.isolate().endpoint_ready.get() {
        return Ok(());
    }
    ensure_schema(h).await?;
    for sql in SCHEMA {
        h.db().run(sql, &[]).await?;
    }
    h.isolate().endpoint_ready.set(true);
    Ok(())
}
fn t(value: impl Into<String>) -> Bind {
    Bind::text(value)
}
fn response(status: u16, value: Value) -> Reply {
    Reply::json(status, value.to_string())
}
fn field(row: &Object, key: &str) -> String {
    text(row, key).unwrap_or_default()
}
fn row_value(row: &Object) -> Value {
    serde_json::from_str(&row.to_json()).unwrap_or(Value::Null)
}
fn string<'a>(body: &'a Value, key: &str, max: usize) -> Option<&'a str> {
    body.get(key)?.as_str().filter(|v| !v.trim().is_empty() && v.len() <= max && !v.chars().any(char::is_control))
}
fn fleet_admin(auth: &AuthContext) -> bool {
    auth.roles.iter().any(|r| r == "admin" || r == "tenant_admin")
}
fn can_manage(auth: &AuthContext, row: &Object) -> bool {
    field(row, "tenant_id") == auth.tenant_id
        && if crate::store::cell(row, "organization").as_f64() == Some(1.0) {
            fleet_admin(auth)
        } else {
            field(row, "owner") == auth.subject
        }
}
fn policy_scope(device: &Object) -> String {
    if crate::store::cell(device, "organization").as_f64() == Some(1.0) {
        format!("tenant:{}", field(device, "tenant_id"))
    } else {
        format!("user:{}:{}", field(device, "tenant_id"), field(device, "owner"))
    }
}
pub fn default_policy() -> Value {
    json!({"mode":"monitor", "classifiers":CLASSIFIERS, "keywords":[], "blocked_apps":[], "allowed_apps":[], "block_uninspectable_files":false})
}
fn policy_document(v: &Value) -> Option<Value> {
    if !["monitor", "warn", "block"].contains(&v.get("mode")?.as_str()?) {
        return None;
    }
    let strings = |key: &str, max: usize, size: usize| -> Option<Vec<String>> {
        let items = v.get(key)?.as_array()?;
        if items.len() > max {
            return None;
        }
        items
            .iter()
            .map(|s| s.as_str().filter(|s| !s.trim().is_empty() && s.len() <= size && !s.chars().any(char::is_control)).map(str::to_owned))
            .collect()
    };
    let classifiers = strings("classifiers", 5, 32)?;
    if classifiers.iter().any(|s| !CLASSIFIERS.contains(&s.as_str())) {
        return None;
    }
    let blocked = strings("blocked_apps", 3, 32)?;
    let allowed = strings("allowed_apps", 3, 32)?;
    if blocked.iter().chain(&allowed).any(|s| !["chatgpt", "claude", "gemini"].contains(&s.as_str())) {
        return None;
    }
    Some(
        json!({"mode":v["mode"], "classifiers":classifiers, "keywords":strings("keywords", 20, 80)?, "blocked_apps":blocked, "allowed_apps":allowed, "block_uninspectable_files":v.get("block_uninspectable_files")?.as_bool()?}),
    )
}
async fn policy<H: Host>(h: &H, scope: &str) -> Result<Value, Fault> {
    let row = h.db().first("SELECT version, document FROM edr_policies WHERE scope=?", &[t(scope)]).await?;
    Ok(match row {
        Some(row) => {
            json!({"version":crate::store::cell(&row,"version").as_f64().unwrap_or(1.0) as u64, "policy":serde_json::from_str::<Value>(&field(&row,"document")).unwrap_or_else(|_| default_policy())})
        }
        None => json!({"version":0,"policy":default_policy()}),
    })
}
async fn read<B: Body>(body: &mut B) -> Result<Value, Reply> {
    let raw = body.text().await.map_err(|_| Reply::detail(400, "cannot read request"))?;
    if raw.len() > MAX_BODY {
        return Err(Reply::detail(413, "endpoint payload too large"));
    }
    let value: Value = serde_json::from_str(&raw).map_err(|_| Reply::detail(400, "expected a JSON object"))?;
    if !value.is_object() {
        return Err(Reply::detail(400, "expected a JSON object"));
    }
    Ok(value)
}
fn device_view(row: &Object) -> Value {
    let mut v = row_value(row);
    if let Some(v) = v.as_object_mut() {
        v.remove("token_hash");
        v.insert("capabilities".into(), serde_json::from_str(&field(row, "capabilities")).unwrap_or(json!([])));
    }
    v
}
async fn device<H: Host>(h: &H, id: &str) -> Result<Option<Object>, Fault> {
    h.db().first("SELECT * FROM edr_devices WHERE id=? AND revoked_at IS NULL", &[t(id)]).await
}

/// Session-only owner/fleet routes, after normal surface authorization.
pub async fn account<H: Host, B: Body>(h: &H, auth: &AuthContext, req: &Request<'_>, path: &str, body: &mut B) -> Result<Reply, Fault> {
    if auth.kind != Kind::Session {
        return Ok(Reply::detail(401, "sign in to manage endpoint protection"));
    }
    // Endpoint and AI protection goes beyond the basic scanner, so like Family Shield it waits for
    // an admin to approve the account (the middleware clamps unapproved sessions to `pending`).
    if auth.roles.iter().any(|role| role == "pending") {
        return Ok(Reply::detail(403, "endpoint protection is available once an admin approves your account"));
    }
    // Mutating cookie-authenticated requests reject cross-origin browser submissions. Native clients
    // have no Origin; their session still needs verification by the account middleware.
    if req.method != "GET" && req.method != "HEAD" {
        if let Some(origin) = (req.header)("origin") {
            if h.js().url(req.url).is_none_or(|u| format!("{}//{}", u.protocol, u.host) != origin) {
                return Ok(Reply::detail(403, "cross-origin changes are not allowed"));
            }
        }
    }
    schema(h).await?;
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    let method = req.method;
    let input = if matches!(method, "POST" | "PUT") {
        match read(body).await {
            Ok(v) => v,
            Err(r) => return Ok(r),
        }
    } else {
        json!({})
    };
    match (method, parts.as_slice()) {
        ("GET", ["security", "edr", "findings"]) | ("PUT", ["security", "edr", "findings", _]) => {
            if !fleet_admin(auth)
                || h.db()
                    .first("SELECT tenant_id FROM edr_enterprise_grants WHERE tenant_id=? AND enabled=1", &[t(&auth.tenant_id)])
                    .await?
                    .is_none()
            {
                return Ok(Reply::detail(403, "enterprise EDR entitlement and fleet administrator access required"));
            }
            if method == "GET" {
                let rows = h.db().all(
                    "SELECT e.id,e.device_id,e.metadata,e.created_at,d.label,s.status,s.revision,s.changed_at FROM edr_events e JOIN edr_devices d ON d.id=e.device_id AND d.tenant_id=e.tenant_id LEFT JOIN edr_triage_log s ON s.tenant_id=e.tenant_id AND s.finding_id=e.id AND s.revision=(SELECT MAX(l.revision) FROM edr_triage_log l WHERE l.tenant_id=e.tenant_id AND l.finding_id=e.id) WHERE e.tenant_id=? AND d.organization=1 AND d.revoked_at IS NULL AND d.platform='windows' AND e.kind='detection' ORDER BY e.created_at DESC,e.id DESC LIMIT 100",
                    &[t(&auth.tenant_id)],
                ).await?;
                let findings = rows.iter().map(|row| {
                    let metadata: Value = serde_json::from_str(&field(row,"metadata")).unwrap_or(Value::Null);
                    let value = row_value(row);
                    json!({"id":value["id"],"device_id":value["device_id"],"device_label":value["label"],"received_at":value["created_at"],"evidence":metadata,"status":value["status"].as_str().unwrap_or("open"),"revision":value["revision"].as_u64().unwrap_or(0),"changed_at":value["changed_at"]})
                }).collect::<Vec<_>>();
                return Ok(response(200, json!({"findings":findings,"limit":100})));
            }
            let id = parts[3];
            let Some(status) = input["status"].as_str().filter(|s| matches!(*s, "investigating" | "resolved" | "dismissed" | "open"))
            else {
                return Ok(Reply::detail(400, "invalid triage status"));
            };
            let Some(revision) = input["revision"].as_i64().filter(|r| (0..i64::MAX).contains(r)) else {
                return Ok(Reply::detail(400, "expected current triage revision"));
            };
            let current = h.db().first(
                "SELECT e.id FROM edr_events e JOIN edr_devices d ON d.id=e.device_id AND d.tenant_id=e.tenant_id WHERE e.tenant_id=? AND e.id=? AND d.organization=1 AND d.revoked_at IS NULL AND d.platform='windows' AND e.kind='detection'",
                &[t(&auth.tenant_id),t(id)],
            ).await?;
            if current.is_none() {
                return Ok(Reply::not_found());
            }
            let row = h.db().first(
                "INSERT INTO edr_triage_log(tenant_id,finding_id,revision,status,actor,changed_at) SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM edr_enterprise_grants WHERE tenant_id=? AND enabled=1) AND EXISTS (SELECT 1 FROM edr_events e JOIN edr_devices d ON d.id=e.device_id AND d.tenant_id=e.tenant_id WHERE e.tenant_id=? AND e.id=? AND d.organization=1 AND d.revoked_at IS NULL AND d.platform='windows' AND e.kind='detection') AND ?=COALESCE((SELECT MAX(revision) FROM edr_triage_log WHERE tenant_id=? AND finding_id=?),0) RETURNING revision",
                &[t(&auth.tenant_id),t(id),Bind::int(revision+1),t(status),t(&auth.subject),t(h.js().now_iso()),t(&auth.tenant_id),t(&auth.tenant_id),t(id),Bind::int(revision),t(&auth.tenant_id),t(id)],
            ).await?;
            if row.is_none() {
                return Ok(Reply::detail(409, "triage changed; reload the finding"));
            }
            Ok(response(200, json!({"id":id,"status":status,"revision":revision+1})))
        }
        ("GET", ["devices"]) => {
            let rows = h.db().all("SELECT * FROM edr_devices WHERE tenant_id=? AND revoked_at IS NULL AND ((organization=0 AND owner=?) OR (organization=1 AND ?=1)) ORDER BY created_at DESC LIMIT 500", &[t(&auth.tenant_id),t(&auth.subject),Bind::int(i64::from(fleet_admin(auth)))]).await?;
            Ok(response(200, json!({"devices":rows.iter().map(device_view).collect::<Vec<_>>()})))
        }
        ("GET", ["security", "overview"]) => {
            let binds = &[t(&auth.tenant_id), t(&auth.subject), Bind::int(i64::from(fleet_admin(auth)))];
            let row = h.db().first("SELECT count(*) AS enrolled,sum(CASE WHEN last_seen IS NOT NULL AND last_seen>? THEN 1 ELSE 0 END) AS connected FROM edr_devices WHERE tenant_id=? AND revoked_at IS NULL AND ((organization=0 AND owner=?) OR (organization=1 AND ?=1))",
                &[t(h.js().iso_from_ms(h.js().now_ms()-180_000.0)),binds[0].clone(),binds[1].clone(),binds[2].clone()]).await?;
            let evidence = h.db().all("SELECT e.kind,count(*) AS events,sum(CASE WHEN e.forward=1 AND e.delivered_at IS NULL THEN 1 ELSE 0 END) AS pending FROM edr_events e JOIN edr_devices d ON d.id=e.device_id WHERE d.tenant_id=? AND d.revoked_at IS NULL AND ((d.organization=0 AND d.owner=?) OR (d.organization=1 AND ?=1)) AND e.created_at>? GROUP BY e.kind",
                &[binds[0].clone(),binds[1].clone(),binds[2].clone(),t(h.js().iso_from_ms(h.js().now_ms()-86_400_000.0))]).await?;
            Ok(response(
                200,
                json!({"devices":row.as_ref().map(row_value),"last_24_hours":evidence.iter().map(row_value).collect::<Vec<_>>()}),
            ))
        }
        ("POST", ["devices"]) => {
            let Some(label) = string(&input, "label", 128) else {
                return Ok(Reply::detail(400, "device label is required"));
            };
            let Some(platform) = string(&input, "platform", 16).filter(|p| ["windows", "macos", "linux", "android", "browser"].contains(p))
            else {
                return Ok(Reply::detail(400, "unsupported platform"));
            };
            if input.get("consent").and_then(Value::as_bool) != Some(true) {
                return Ok(Reply::detail(400, "device enrollment requires explicit consent"));
            }
            let organization = input.get("organization").and_then(Value::as_bool).unwrap_or(false);
            if organization && !fleet_admin(auth) {
                return Ok(Reply::detail(403, "fleet administrator required"));
            }
            if !allow(h, &format!("edr:enroll:{}", auth.subject), 20.0, 3600.0).await? {
                return Ok(Reply::detail(429, "too many device enrollments"));
            }
            let id = h.js().random_uuid();
            let token = h.js().random_bytes(32).iter().map(|b| format!("{b:02x}")).collect::<String>();
            let hash = sha256_hex(h, &token).await?;
            h.db()
                .run(
                    "INSERT INTO edr_devices(id,tenant_id,owner,label,platform,organization,token_hash,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    &[
                        t(&id),
                        t(&auth.tenant_id),
                        t(&auth.subject),
                        t(label),
                        t(platform),
                        Bind::int(i64::from(organization)),
                        t(hash),
                        t(h.js().now_iso()),
                    ],
                )
                .await?;
            Ok(response(
                201,
                json!({"id":id,"device_token":token,"poll_seconds":POLL_SECONDS,"note":"Shown once. Install only on a device you own or are authorized to manage."}),
            ))
        }
        ("GET" | "PUT", ["security", "policy"]) => {
            let organization = input.get("organization").and_then(Value::as_bool).unwrap_or(false) || req.url.ends_with("?organization=1");
            if organization && !fleet_admin(auth) {
                return Ok(Reply::detail(403, "fleet administrator required"));
            }
            let scope =
                if organization { format!("tenant:{}", auth.tenant_id) } else { format!("user:{}:{}", auth.tenant_id, auth.subject) };
            if method == "GET" {
                return Ok(response(200, policy(h, &scope).await?));
            }
            let Some(doc) = policy_document(&input["policy"]) else {
                return Ok(Reply::detail(400, "invalid AI protection policy"));
            };
            let Some(version) = input.get("version").and_then(Value::as_u64).filter(|v| *v < i64::MAX as u64) else {
                return Ok(Reply::detail(400, "policy version is required"));
            };
            // Compare-and-swap avoids overwriting another administrator's changes.
            let updated=h.db().first("INSERT INTO edr_policies(scope,tenant_id,version,document,updated_by,updated_at) SELECT ?,?,1,?,?,? WHERE ?=0 ON CONFLICT(scope) DO UPDATE SET version=edr_policies.version+1,document=excluded.document,updated_by=excluded.updated_by,updated_at=excluded.updated_at WHERE edr_policies.version=? RETURNING version",&[t(&scope),t(&auth.tenant_id),t(doc.to_string()),t(&auth.subject),t(h.js().now_iso()),Bind::int(version as i64),Bind::int(version as i64)]).await?;
            // INSERT SELECT with a false condition cannot reach ON CONFLICT; update existing separately.
            let updated = if updated.is_none() && version > 0 {
                h.db().first("UPDATE edr_policies SET version=version+1,document=?,updated_by=?,updated_at=? WHERE scope=? AND tenant_id=? AND version=? RETURNING version",&[t(doc.to_string()),t(&auth.subject),t(h.js().now_iso()),t(&scope),t(&auth.tenant_id),Bind::int(version as i64)]).await?
            } else {
                updated
            };
            if updated.is_none() {
                return Ok(Reply::detail(409, "policy changed; reload before saving"));
            }
            Ok(response(200, policy(h, &scope).await?))
        }
        (_, ["devices", id, ..]) => {
            let Some(row) = device(h, id).await?.filter(|d| can_manage(auth, d)) else {
                return Ok(Reply::detail(404, "device not found"));
            };
            match (method, parts.as_slice()) {
                ("DELETE", ["devices", _]) => {
                    h.db()
                        .run(
                            "UPDATE edr_devices SET revoked_at=?,token_hash=? WHERE id=?",
                            &[t(h.js().now_iso()), t(format!("revoked:{}", h.js().random_uuid())), t(*id)],
                        )
                        .await?;
                    h.db().run("DELETE FROM edr_commands WHERE device_id=?", &[t(*id)]).await?;
                    h.db().run("DELETE FROM edr_events WHERE device_id=?", &[t(*id)]).await?;
                    Ok(response(200, json!({"revoked":true})))
                }
                ("GET", ["devices", _]) => Ok(response(200, device_view(&row))),
                ("GET", ["devices", _, "events"]) => {
                    let rows=h.db().all("SELECT id,event_id,kind,metadata,created_at,delivered_at,attempts FROM edr_events WHERE device_id=? ORDER BY created_at DESC,id DESC LIMIT 200",&[t(*id)]).await?;
                    Ok(response(200, json!({"events":rows.iter().map(row_value).collect::<Vec<_>>()})))
                }
                ("GET", ["devices", _, "commands"]) => {
                    let rows = h
                        .db()
                        .all("SELECT * FROM edr_commands WHERE device_id=? ORDER BY created_at DESC,id DESC LIMIT 100", &[t(*id)])
                        .await?;
                    Ok(response(200, json!({"commands":rows.iter().map(row_value).collect::<Vec<_>>()})))
                }
                ("POST", ["devices", _, "commands"]) => {
                    let Some(kind) = string(&input, "kind", 16).filter(|s| COMMANDS.contains(s)) else {
                        return Ok(Reply::detail(400, "unknown command"));
                    };
                    if field(&row, "platform") == "browser" {
                        return Ok(Reply::detail(409, "browser devices do not accept endpoint commands"));
                    }
                    let caps: Value = serde_json::from_str(&field(&row, "capabilities")).unwrap_or(json!([]));
                    if !caps.as_array().is_some_and(|c| c.iter().any(|c| c.as_str() == Some(kind))) {
                        return Ok(Reply::detail(409, "device has not reported that capability"));
                    }
                    let maximum = match kind {
                        "locate" => 6.0,
                        "scream" | "lock" => 3.0,
                        "isolate" => 2.0,
                        _ => 20.0,
                    };
                    if !allow(h, &format!("edr:command:{id}:{kind}"), maximum, 3600.0).await? {
                        return Ok(Reply::detail(429, "device command rate limit reached"));
                    }
                    let command = h.js().random_uuid();
                    let expires = h.js().iso_from_ms(h.js().now_ms() + COMMAND_SECONDS as f64 * 1000.0);
                    h.db().run("INSERT INTO edr_commands(id,device_id,tenant_id,kind,issued_by,correlation_id,created_at,expires_at,state) VALUES(?,?,?,?,?,?,?,?,'queued')",&[t(&command),t(*id),t(&auth.tenant_id),t(kind),t(&auth.subject),t(&auth.correlation_id),t(h.js().now_iso()),t(&expires)]).await?;
                    Ok(response(201, json!({"id":command,"kind":kind,"expires_at":expires,"state":"queued"})))
                }
                _ => Ok(Reply::not_found()),
            }
        }
        _ => Ok(Reply::not_found()),
    }
}

/// The device token is accepted only on these routes, before account authentication.
pub async fn agent<H: Host, B: Body>(h: &H, req: &Request<'_>, path: &str, body: &mut B) -> Result<Reply, Fault> {
    if req.method != "POST" {
        return Ok(Reply::detail(405, "agent routes require POST"));
    }
    let Some(token) = (req.header)("x-shield-device").filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())) else {
        return Ok(Reply::detail(401, "invalid device credential"));
    };
    schema(h).await?;
    let hash = sha256_hex(h, &token).await?;
    let Some(d) = h.db().first("SELECT * FROM edr_devices WHERE token_hash=? AND revoked_at IS NULL", &[t(hash)]).await? else {
        return Ok(Reply::detail(401, "invalid device credential"));
    };
    let owner = basyrix_auth::store::get_user_by_id(h.auth_db(), h.js(), &field(&d, "owner")).await?;
    if owner.is_none_or(|u| u.status != basyrix_auth::store::UserStatus::Active || u.tenant_id != field(&d, "tenant_id")) {
        return Ok(Reply::detail(401, "device owner is no longer active"));
    }
    let id = field(&d, "id");
    if !allow(h, &format!("edr:agent:{id}"), 240.0, 3600.0).await? {
        return Ok(Reply::detail(429, "device request rate limit reached"));
    }
    let input = match read(body).await {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    match path {
        "/agent/checkin" => {
            let Some(version) = string(&input, "version", 32) else {
                return Ok(Reply::detail(400, "agent version is required"));
            };
            let Some(caps) = input
                .get("capabilities")
                .and_then(Value::as_array)
                .filter(|v| v.len() <= 6 && v.iter().all(|v| v.as_str().is_some_and(|s| COMMANDS.contains(&s))))
            else {
                return Ok(Reply::detail(400, "invalid capabilities"));
            };
            if field(&d, "platform") == "browser" && !caps.is_empty() {
                return Ok(Reply::detail(400, "browser cannot advertise endpoint commands"));
            }
            let now = h.js().now_iso();
            h.db()
                .run(
                    "UPDATE edr_devices SET last_seen=?,version=?,capabilities=? WHERE id=? AND revoked_at IS NULL",
                    &[t(&now), t(version), t(json!(caps).to_string()), t(&id)],
                )
                .await?;
            h.db()
                .run(
                    "UPDATE edr_commands SET state='expired' WHERE device_id=? AND state IN ('queued','delivered') AND expires_at<=?",
                    &[t(&id), t(&now)],
                )
                .await?;
            // Atomic claim: concurrent check-ins cannot collect a command twice. Never replay a
            // privileged action after a crash; a delivered command becomes expired if no result arrives.
            let rows=h.db().all("UPDATE edr_commands SET state='delivered',delivered_at=? WHERE device_id=? AND state='queued' AND expires_at>? AND id IN (SELECT id FROM edr_commands WHERE device_id=? AND state='queued' ORDER BY created_at LIMIT 8) RETURNING id,kind,issued_by,created_at,expires_at",&[t(&now),t(&id),t(&now),t(&id)]).await?;
            Ok(response(
                200,
                json!({"device_id":id,"poll_seconds":POLL_SECONDS,"commands":rows.iter().map(row_value).collect::<Vec<_>>(),"protection":policy(h,&policy_scope(&d)).await?}),
            ))
        }
        "/agent/result" => {
            let Some(command) = string(&input, "command_id", 64) else {
                return Ok(Reply::detail(400, "command id is required"));
            };
            let Some(status) = string(&input, "status", 16).filter(|s| ["succeeded", "failed", "unsupported", "dry_run"].contains(s))
            else {
                return Ok(Reply::detail(400, "invalid command status"));
            };
            // A reason code, never arbitrary command output, paths, location, or file contents.
            let Some(code) = string(&input, "code", 64).filter(|s| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) else {
                return Ok(Reply::detail(400, "result requires a safe reason code"));
            };
            let result = json!({"status":status,"code":code});
            let changed=h.db().first("UPDATE edr_commands SET state='completed',completed_at=?,result=? WHERE id=? AND device_id=? AND state='delivered' AND expires_at>? RETURNING id",&[t(h.js().now_iso()),t(result.to_string()),t(command),t(&id),t(h.js().now_iso())]).await?;
            if changed.is_none() {
                return Ok(Reply::detail(409, "command is unknown, expired or already completed"));
            }
            Ok(response(200, json!({"accepted":true})))
        }
        "/agent/events" => {
            let Some(events) = input.get("events").and_then(Value::as_array).filter(|e| !e.is_empty() && e.len() <= 100) else {
                return Ok(Reply::detail(400, "send between 1 and 100 events"));
            };
            let mut validated = Vec::new();
            for event in events {
                let Some(event_id) =
                    string(event, "event_id", 64).filter(|s| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
                else {
                    return Ok(Reply::detail(400, "invalid event id"));
                };
                let Some(kind) = string(event, "kind", 32).filter(|s| {
                    ["ai_submission", "process_start", "process_exit", "network_connection", "detection", "agent_health"].contains(s)
                }) else {
                    return Ok(Reply::detail(400, "unsupported event kind"));
                };
                if field(&d, "platform") == "browser" && !["ai_submission", "agent_health"].contains(&kind) {
                    return Ok(Reply::detail(400, "browser event kind is not allowed"));
                }
                let Some(meta) = event_metadata(kind, &event["metadata"]) else {
                    return Ok(Reply::detail(400, "invalid event metadata; raw content is not accepted"));
                };
                if kind == "detection" && meta.get("observed_at").is_some() {
                    let Some(at) = string(&meta, "observed_at", 24) else {
                        return Ok(Reply::detail(400, "invalid detection timestamp"));
                    };
                    let ms = h.js().parse_date(at);
                    if !ms.is_finite() || h.js().iso_from_ms(ms) != at || ms > h.js().now_ms() + 300_000.0 {
                        return Ok(Reply::detail(400, "expected a UTC detection timestamp within clock tolerance"));
                    }
                }
                validated.push((event_id, kind, meta));
            }
            for (event_id, kind, meta) in &validated {
                let forward = crate::store::cell(&d, "organization").as_f64() == Some(1.0)
                    && (kind == &"detection" || kind == &"ai_submission" && meta["classifiers"].as_array().is_some_and(|a| !a.is_empty()));
                h.db().run("INSERT OR IGNORE INTO edr_events(id,device_id,tenant_id,event_id,kind,metadata,created_at,forward) VALUES(?,?,?,?,?,?,?,?)",&[t(h.js().random_uuid()),t(&id),t(field(&d,"tenant_id")),t(*event_id),t(*kind),t(meta.to_string()),t(h.js().now_iso()),Bind::int(i64::from(forward))]).await?;
            }
            Ok(response(202, json!({"accepted":validated.len()})))
        }
        _ => Ok(Reply::not_found()),
    }
}

fn event_metadata(kind: &str, v: &Value) -> Option<Value> {
    let object = v.as_object()?;
    let allowed: &[&str] = match kind {
        "ai_submission" => &["app", "action", "classifiers", "policy_version", "surface"],
        "process_start" | "process_exit" => &["pid", "ppid", "image", "observed_at"],
        "network_connection" => &["pid", "local_port", "remote_ip", "remote_port", "observed_at"],
        "detection" => &["rule_id", "severity", "pid", "image", "observed_at"],
        _ => &["state"],
    };
    if object.keys().any(|s| !allowed.contains(&s.as_str())) {
        return None;
    }
    match kind {
        "ai_submission" => {
            if !["chatgpt", "claude", "gemini"].contains(&string(v, "app", 32)?)
                || !["allow", "monitor", "warn", "block", "override"].contains(&string(v, "action", 16)?)
            {
                return None;
            }
            let classes = v.get("classifiers")?.as_array()?;
            if classes.len() > 5 || classes.iter().any(|s| !s.as_str().is_some_and(|s| CLASSIFIERS.contains(&s))) {
                return None;
            }
            v.get("policy_version")?.as_u64()?;
            if !["prompt", "file", "application"].contains(&string(v, "surface", 16)?) {
                return None;
            }
        }
        "network_connection" => {
            v.get("pid")?.as_u64()?;
            v.get("local_port")?.as_u64().filter(|p| *p <= 65535)?;
            v.get("remote_port")?.as_u64().filter(|p| *p <= 65535)?;
            string(v, "remote_ip", 64)?.parse::<std::net::IpAddr>().ok()?;
            string(v, "observed_at", 32)?;
        }
        "process_start" | "process_exit" => {
            v.get("pid")?.as_u64()?;
            v.get("ppid")?.as_u64()?;
            string(v, "image", 128)?;
            string(v, "observed_at", 32)?;
        }
        "detection" => {
            if ![
                "encoded_powershell",
                "remote_mshta",
                "suspicious_script_host",
                "remote_thread",
                "process_tampering",
                "lsass_access",
                "registry_run_key_set",
            ]
            .contains(&string(v, "rule_id", 64)?)
                || !["medium", "high"].contains(&string(v, "severity", 16)?)
            {
                return None;
            }
            v.get("pid")?.as_u64()?;
            string(v, "image", 128)?;
        }
        _ => {
            if !["online", "degraded", "dry_run"].contains(&string(v, "state", 16)?) {
                return None;
            }
        }
    }
    Some(v.clone())
}

// Only a DNS-form enrollment label supplies a host pivot. Never export a free-form device nickname.
fn enrollment_hostname(label: &str) -> bool {
    label.contains('.')
        && label.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && label.parse::<std::net::IpAddr>().is_err()
}

/// Durable delivery: failed SecOps requests remain in D1 with exponential retry, never silently lost.
/// Called after device requests and by the daily maintenance handler. Bounded to 20 per pass.
pub async fn flush<H: Host>(h: &H) -> Result<(), Fault> {
    schema(h).await?;
    let now = h.js().now_iso();
    let before = h.js().iso_from_ms(h.js().now_ms() - 30.0 * 86_400_000.0);
    h.db().run("DELETE FROM edr_events WHERE created_at<? AND (forward=0 OR delivered_at IS NOT NULL)", &[t(before)]).await?;
    if !h.net().secops_configured() {
        return Ok(());
    }
    // Atomic retry lease prevents concurrent device requests sending the same outbox event.
    let lease = h.js().iso_from_ms(h.js().now_ms() + 60_000.0);
    let rows=h.db().all("UPDATE edr_events SET next_attempt=?,attempts=attempts+1 WHERE id IN (SELECT id FROM edr_events WHERE forward=1 AND delivered_at IS NULL AND (next_attempt IS NULL OR next_attempt<=?) ORDER BY created_at LIMIT 20) RETURNING *, (SELECT label FROM edr_devices d WHERE d.id=edr_events.device_id AND d.organization=1) AS device_label",&[t(lease),t(&now)]).await?;
    for row in rows {
        let meta: Value = serde_json::from_str(&field(&row, "metadata")).unwrap_or(json!({}));
        let id = field(&row, "id");
        let detection = field(&row, "kind") == "detection";
        let mut links = json!({"device_id":field(&row,"device_id"), "shield_event_id":id, "metadata":meta});
        let label = field(&row, "device_label");
        if detection && enrollment_hostname(&label) {
            links["Computer"] = json!(label);
        }
        let title = if detection {
            format!("Shield endpoint detection: {}", meta["rule_id"].as_str().unwrap_or("unknown").replace('_', " "))
        } else {
            "Shield: sensitive AI submission".to_owned()
        };
        let received_at = field(&row, "created_at");
        let observed_at = meta["observed_at"].as_str().filter(|_| detection).unwrap_or(&received_at);
        let event = json!({
            "event_id":format!("shield-endpoint-{id}"), "tenant_id":field(&row,"tenant_id"), "customer_id":field(&row,"tenant_id"),
            "timestamp":observed_at, "category":"threat", "title":title,
            "severity":meta["severity"].as_str().unwrap_or("medium"), "confidence":0.6, "source_systems":["shield-endpoint"],
            "status":"active", "summary":"Review the device timeline and policy evidence before taking action.", "linked_records":links
        });
        let delivered =
            h.net().secops_post("/ingest/torq/dashboard-event", &event.to_string()).await.is_ok_and(|s| (200..300).contains(&s));
        if delivered {
            h.db().run("UPDATE edr_events SET delivered_at=? WHERE id=?", &[t(&now), t(&id)]).await?;
        } else {
            let attempts = crate::store::cell(&row, "attempts").as_f64().unwrap_or(1.0) as u32;
            let delay = 60_000.0 * (2_u32.pow(attempts.min(10)) as f64);
            h.db()
                .run("UPDATE edr_events SET next_attempt=? WHERE id=?", &[t(h.js().iso_from_ms(h.js().now_ms() + delay)), t(&id)])
                .await?;
        }
    }
    Ok(())
}

pub async fn delete_owner<H: Host>(h: &H, tenant: &str, subject: &str) -> Result<(), Fault> {
    if h.db().first("SELECT name FROM sqlite_master WHERE type='table' AND name='edr_devices'", &[]).await?.is_none() {
        return Ok(());
    }
    for table in ["edr_commands", "edr_events"] {
        h.db()
            .run(
                &format!(
                    "DELETE FROM {table} WHERE device_id IN (SELECT id FROM edr_devices WHERE tenant_id=? AND owner=? AND organization=0)"
                ),
                &[t(tenant), t(subject)],
            )
            .await?;
    }
    h.db().run("DELETE FROM edr_devices WHERE tenant_id=? AND owner=? AND organization=0", &[t(tenant), t(subject)]).await?;
    h.db().run("DELETE FROM edr_policies WHERE scope=?", &[t(format!("user:{tenant}:{subject}"))]).await?;
    Ok(())
}
