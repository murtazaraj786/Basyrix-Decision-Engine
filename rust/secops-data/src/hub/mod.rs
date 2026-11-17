//! Community content, customer connections and Atlas deployments. All mutations are scoped to
//! a live authenticated identity; provider credentials never become browser-side state.
pub mod azure;
pub mod catalog;
pub mod community;
pub mod connectors;
mod detections;
#[cfg(target_arch = "wasm32")]
pub mod platform;
mod query;

use crate::{value, App, Request};
use basyrix_auth::token::Crypto;
use basyrix_auth::{authenticate, require_surface_access, Action, AuthContext, Kind, Outcome, Surface};
use basyrix_http::{Bind, Db, Fault, Reply, Runtime};
use serde_json::{json, Value};

#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}
#[allow(async_fn_in_trait)]
pub trait Services {
    async fn request(&self, request: HttpRequest) -> Result<HttpResponse, Fault>;
    async fn seal(&self, aad: &str, plain: &str) -> Result<String, Fault>;
    async fn open(&self, aad: &str, sealed: &str) -> Result<String, Fault>;
    /// Provider-specific signing and date formatting use Web Crypto / built-ins in workerd.
    async fn operation(&self, kind: &str, input: Value) -> Result<Value, Fault>;
}
pub struct Hub<'a, D, A, C, R, S> {
    pub app: App<'a, D, A, C, R>,
    pub services: &'a S,
}
pub fn output(status: u16, v: Value) -> Reply {
    Reply::json(status, v.to_string())
}
pub fn field<'a>(v: &'a Value, key: &str, max: usize) -> Option<&'a str> {
    v.get(key)?.as_str().filter(|s| !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control))
}
pub fn admin(a: &AuthContext) -> bool {
    a.roles.iter().any(|r| r == "admin" || r == "tenant_admin")
}
pub fn paid(a: &AuthContext) -> bool {
    a.roles.iter().any(|r| matches!(r.as_str(), "admin" | "tenant_admin" | "customer" | "enterprise_customer" | "atlas_pro"))
}
pub fn enterprise(a: &AuthContext) -> bool {
    a.roles.iter().any(|r| matches!(r.as_str(), "admin" | "tenant_admin" | "customer" | "enterprise_customer"))
}
pub fn slug(s: &str) -> bool {
    (3..=80).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}
pub fn parameter(raw: &str, key: &str) -> String {
    let s = raw.split('&').find_map(|p| p.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v)).unwrap_or("");
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(a), Some(b)) = ((bytes[i + 1] as char).to_digit(16), (bytes[i + 2] as char).to_digit(16)) {
                let v = (a * 16 + b) as u8;
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}
pub async fn schema<D: Db>(db: &D) -> Result<(), Fault> {
    crate::store::schema(db).await?;
    for sql in [
        "CREATE TABLE IF NOT EXISTS hub_profiles(subject TEXT PRIMARY KEY,handle TEXT UNIQUE NOT NULL,display_name TEXT NOT NULL,bio TEXT NOT NULL,website TEXT NOT NULL,created_ms INTEGER NOT NULL,updated_ms INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS hub_items(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,author TEXT NOT NULL,kind TEXT NOT NULL,name TEXT NOT NULL,summary TEXT NOT NULL,manifest TEXT NOT NULL,visibility TEXT NOT NULL,status TEXT NOT NULL,latest_version TEXT,created_ms INTEGER NOT NULL,updated_ms INTEGER NOT NULL,revision INTEGER NOT NULL DEFAULT 1,fork_of TEXT)",
        "CREATE INDEX IF NOT EXISTS hub_items_public ON hub_items(visibility,status,updated_ms DESC)",
        "CREATE INDEX IF NOT EXISTS hub_items_author ON hub_items(author,updated_ms DESC)",
        "CREATE TABLE IF NOT EXISTS hub_versions(item_id TEXT NOT NULL,version TEXT NOT NULL,digest TEXT NOT NULL,manifest TEXT NOT NULL,name TEXT NOT NULL,summary TEXT NOT NULL,changelog TEXT NOT NULL,created_ms INTEGER NOT NULL,PRIMARY KEY(item_id,version))",
        "CREATE TABLE IF NOT EXISTS hub_installs(tenant_id TEXT NOT NULL,item_id TEXT NOT NULL,version TEXT NOT NULL,digest TEXT NOT NULL,installed_by TEXT NOT NULL,created_ms INTEGER NOT NULL,PRIMARY KEY(tenant_id,item_id))",
        "CREATE TABLE IF NOT EXISTS hub_stars(item_id TEXT NOT NULL,subject TEXT NOT NULL,created_ms INTEGER NOT NULL,PRIMARY KEY(item_id,subject))",
        "CREATE TABLE IF NOT EXISTS hub_reports(id TEXT PRIMARY KEY,item_id TEXT NOT NULL,reporter TEXT NOT NULL,reason TEXT NOT NULL,status TEXT NOT NULL,created_ms INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS hub_connections(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,owner TEXT NOT NULL,provider TEXT NOT NULL,label TEXT NOT NULL,config TEXT NOT NULL,secrets TEXT NOT NULL,revision INTEGER NOT NULL,status TEXT NOT NULL,checkpoint TEXT NOT NULL DEFAULT '{}',last_ms INTEGER,error_code TEXT NOT NULL DEFAULT '',due_ms INTEGER NOT NULL,lease_until INTEGER NOT NULL DEFAULT 0,lease_token TEXT NOT NULL DEFAULT '',created_ms INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS hub_connections_due ON hub_connections(status,due_ms,lease_until)",
        "CREATE TABLE IF NOT EXISTS hub_runs(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,connection_id TEXT NOT NULL,status TEXT NOT NULL,accepted INTEGER NOT NULL,code TEXT NOT NULL,created_ms INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS hub_runs_tenant ON hub_runs(tenant_id,created_ms DESC)",
        "CREATE TABLE IF NOT EXISTS hub_deployments(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,actor TEXT NOT NULL,connection_id TEXT NOT NULL,connection_revision INTEGER NOT NULL,digest TEXT NOT NULL,payload TEXT NOT NULL,state TEXT NOT NULL,changes TEXT NOT NULL DEFAULT '{}',expires_ms INTEGER NOT NULL,created_ms INTEGER NOT NULL,updated_ms INTEGER NOT NULL,request_key TEXT NOT NULL,UNIQUE(tenant_id,actor,request_key))",
        "CREATE TABLE IF NOT EXISTS hub_detections(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,owner TEXT NOT NULL,name TEXT NOT NULL,query TEXT NOT NULL,frequency_ms INTEGER NOT NULL,lookback_ms INTEGER NOT NULL,threshold INTEGER NOT NULL,severity TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'paused',tested INTEGER NOT NULL DEFAULT 0,revision INTEGER NOT NULL DEFAULT 1,last_window INTEGER NOT NULL DEFAULT 0,last_code TEXT NOT NULL DEFAULT '',due_ms INTEGER NOT NULL,lease_until INTEGER NOT NULL DEFAULT 0,lease_token TEXT NOT NULL DEFAULT '',created_ms INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS hub_detections_due ON hub_detections(status,due_ms,lease_until)",
        "CREATE TABLE IF NOT EXISTS hub_moderation(id TEXT PRIMARY KEY,item_id TEXT NOT NULL,version TEXT NOT NULL,digest TEXT NOT NULL,actor TEXT NOT NULL,status TEXT NOT NULL,reason TEXT NOT NULL,applied INTEGER NOT NULL DEFAULT 0,at_ms INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS hub_audit(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,at_ms INTEGER NOT NULL)",
    ] {db.run(sql,&[]).await?;}
    Ok(())
}
impl<D: Db, A: Db, C: Crypto, R: Runtime, S: Services> Hub<'_, D, A, C, R, S> {
    pub async fn audit(&self, a: &AuthContext, action: &str, target: &str) -> Result<(), Fault> {
        self.app
            .db
            .run(
                "INSERT INTO hub_audit(id,tenant_id,actor,action,target,at_ms) VALUES(?,?,?,?,?,?)",
                &[
                    Bind::text(self.app.rt.random_uuid()),
                    Bind::text(&a.tenant_id),
                    Bind::text(&a.subject),
                    Bind::text(action),
                    Bind::text(target),
                    Bind::int(self.app.rt.now_ms() as i64),
                ],
            )
            .await
    }
    pub async fn handle(&self, req: &Request<'_>, query: &str, raw: &str) -> Result<Reply, Fault> {
        if raw.len() > 262144 {
            return Ok(Reply::detail(413, "hub request exceeds 256 KiB"));
        }
        let path = req.path.strip_prefix("/hub/v1").unwrap_or("");
        let parts = path.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect::<Vec<_>>();
        if req.method == "GET" && parts.as_slice() == ["catalog"] {
            return Ok(output(200, catalog::catalog()));
        }
        schema(self.app.db).await?;
        if req.method == "GET" && matches!(parts.as_slice(), ["marketplace"] | ["creators", _] | ["items", _] | ["items", _, "versions", _])
        {
            return self.public(&parts, query).await;
        }
        if req.machine_host && !(req.method == "POST" && matches!(parts.as_slice(), ["receive", _])) {
            return Ok(Reply::not_found());
        }
        let input: Value = if raw.is_empty() {
            json!({})
        } else {
            match serde_json::from_str(raw) {
                Ok(v @ Value::Object(_)) => v,
                _ => return Ok(Reply::detail(400, "expected a JSON object")),
            }
        };
        if let ["receive", id] = parts.as_slice() {
            if req.method != "POST" {
                return Ok(Reply::not_found());
            }
            return self.receive(id, req.credentials.x_api_key.unwrap_or(""), &input).await;
        }
        let a = match authenticate(self.app.auth_db, self.app.crypto, self.app.rt, self.app.token_env, req.credentials).await? {
            Outcome::Rejected(r) => return Ok(r),
            Outcome::Identity(a) => a,
        };
        if a.kind != Kind::Session {
            return Ok(Reply::detail(401, "sign in to manage community content and connections"));
        }
        if req.cross_origin && req.method != "GET" {
            return Ok(Reply::detail(403, "cross-origin requests are not allowed"));
        }
        if !crate::store::budget(self.app.db, &a.tenant_id, "hub", self.app.rt.now_ms() as i64 / 86400000, 1, 5000).await? {
            return Ok(Reply::detail(429, "daily workspace hub request limit reached"));
        }
        if matches!(parts.first(), Some(&"connections") | Some(&"runs")) {
            if !enterprise(&a) {
                return Ok(Reply::detail(403, "connections require an enterprise entitlement"));
            }
            if let Some(r) = require_surface_access(&a, Surface::Secops, if req.method == "GET" { Action::Read } else { Action::Write }) {
                return Ok(r);
            }
            return self.connections(&a, req.method, &parts, &input).await;
        }
        if parts.first() == Some(&"detections") {
            if !enterprise(&a) {
                return Ok(Reply::detail(403, "scheduled detections require an enterprise entitlement"));
            }
            if let Some(r) = require_surface_access(&a, Surface::Secops, if req.method == "GET" { Action::Read } else { Action::Write }) {
                return Ok(r);
            }
            return self.detections(&a, req.method, &parts, &input).await;
        }
        if parts.as_slice() == ["query", "azure"] && req.method == "POST" {
            if !enterprise(&a) {
                return Ok(Reply::detail(403, "connected Azure queries require an enterprise entitlement"));
            }
            if let Some(r) = require_surface_access(&a, Surface::Secops, Action::Read) {
                return Ok(r);
            }
            return self.azure_query(&a, &input).await;
        }
        if matches!(parts.first(), Some(&"atlas")) {
            if !paid(&a) {
                return Ok(Reply::detail(403, "Atlas deployment requires a paid Atlas or enterprise entitlement"));
            }
            if let Some(r) = require_surface_access(&a, Surface::Atlas, Action::Write) {
                return Ok(r);
            }
            return self.atlas(&a, req.method, &parts, &input).await;
        }
        match (req.method, parts.as_slice()) {
            ("GET", ["me"]) => Ok(output(
                200,
                json!({"paid":paid(&a),"enterprise":enterprise(&a),"atlas_deploy":paid(&a)&&require_surface_access(&a,Surface::Atlas,Action::Write).is_none(),"moderator":a.roles.iter().any(|r|r=="admin"),"profile":self.app.db.first("SELECT handle,display_name,bio,website FROM hub_profiles WHERE subject=?",&[Bind::text(&a.subject)]).await?.map(|r|value(&r))}),
            )),
            ("GET", ["audit"]) => {
                let rows = self
                    .app
                    .db
                    .all(
                        "SELECT actor,action,target,at_ms FROM hub_audit WHERE tenant_id=? ORDER BY at_ms DESC LIMIT 100",
                        &[Bind::text(&a.tenant_id)],
                    )
                    .await?;
                Ok(output(200, json!({"events":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            _ => self.community(&a, req.method, &parts, &input).await,
        }
    }
}
