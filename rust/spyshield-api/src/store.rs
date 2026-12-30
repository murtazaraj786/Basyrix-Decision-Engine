//! Scans, enrolled fleet devices, retro-hunt alerts and rate-limit counters: a port of
//! `services/spyshield-api/src/store.ts`.
//!
//! Both builds share one D1 database, so the schema statements are the TypeScript's byte for
//! byte (`tests/vectors.rs` holds them to it) and run at the same points: once per isolate, before
//! the first query. There is no schema marker here because the TypeScript store keeps none.
//!
//! Privacy posture, enforced here rather than promised in a policy: only the minimized artifacts
//! a scan submitted are stored, they are dropped after [`ARTIFACT_RETENTION_DAYS`], location is
//! country-level only, and a user can delete any scan of theirs outright.

use basyrix_auth::Crypto;
use basyrix_http::{Bind, Db, Fault, Object, Raw, Runtime};

use crate::js::{Host, Js};
use crate::text::js_prefix;
use crate::types::{DetectionResult, ScanSubmission};
use crate::val::{obj, s, Builder, Val};

pub const ARTIFACT_RETENTION_DAYS: f64 = 180.0;

/// `SCHEMA` in store.ts followed by `FAMILY_SCHEMA` in family-schema.ts.
pub const SCHEMA: [&str; 27] = [
    "CREATE TABLE IF NOT EXISTS scans (\n    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, subject TEXT NOT NULL, platform TEXT NOT NULL, source TEXT NOT NULL,\n    device_json TEXT NOT NULL, artifacts_json TEXT, result_json TEXT NOT NULL, verdict TEXT NOT NULL, score INTEGER NOT NULL,\n    families_json TEXT NOT NULL DEFAULT '[]', country TEXT, enrollment_id TEXT, created_at TEXT NOT NULL, retro_at TEXT)",
    "CREATE INDEX IF NOT EXISTS scans_tenant_created ON scans (tenant_id, created_at)",
    "CREATE INDEX IF NOT EXISTS scans_subject_created ON scans (subject, created_at)",
    "CREATE TABLE IF NOT EXISTS enrollments (\n    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, label TEXT NOT NULL, code_hash TEXT NOT NULL UNIQUE,\n    webhook_url TEXT, webhook_secret TEXT, forward_secops INTEGER NOT NULL DEFAULT 1,\n    created_by TEXT NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT)",
    "CREATE TABLE IF NOT EXISTS alerts (\n    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, subject TEXT NOT NULL, scan_id TEXT NOT NULL, title TEXT NOT NULL,\n    verdict TEXT NOT NULL, created_at TEXT NOT NULL, read_at TEXT)",
    "CREATE TRIGGER IF NOT EXISTS scans_delete_alerts AFTER DELETE ON scans BEGIN DELETE FROM alerts WHERE scan_id = OLD.id AND tenant_id = OLD.tenant_id AND subject = OLD.subject; END",
    "CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, window_start TEXT NOT NULL, count INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS enrollment_deliveries (\n    enrollment_id TEXT NOT NULL, destination TEXT NOT NULL, ok INTEGER NOT NULL, status INTEGER, detail TEXT NOT NULL,\n    kind TEXT NOT NULL, at TEXT NOT NULL, last_ok_at TEXT, fail_streak INTEGER NOT NULL DEFAULT 0,\n    PRIMARY KEY (enrollment_id, destination))",
    "CREATE TABLE IF NOT EXISTS family_circles (id TEXT PRIMARY KEY, name TEXT NOT NULL, owner TEXT NOT NULL, created_at TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS family_circles_owner ON family_circles (owner)",
    "CREATE TABLE IF NOT EXISTS family_members (\n     id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, subject TEXT NOT NULL, display_name TEXT NOT NULL,\n     role TEXT NOT NULL, sharing INTEGER NOT NULL DEFAULT 0, sharing_until TEXT,\n     share_protection INTEGER NOT NULL DEFAULT 0, joined_at TEXT NOT NULL,\n     UNIQUE (circle_id, subject))",
    "CREATE INDEX IF NOT EXISTS family_members_subject ON family_members (subject)",
    "CREATE TABLE IF NOT EXISTS family_invites (code_hash TEXT PRIMARY KEY, circle_id TEXT NOT NULL, created_by TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT)",
    "CREATE TABLE IF NOT EXISTS family_locations (subject TEXT PRIMARY KEY, lat REAL NOT NULL, lon REAL NOT NULL, accuracy REAL, battery INTEGER, recorded_at TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS family_places (id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, name TEXT NOT NULL, lat REAL NOT NULL, lon REAL NOT NULL, radius_m INTEGER NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS family_place_state (place_id TEXT NOT NULL, subject TEXT NOT NULL, inside INTEGER NOT NULL, PRIMARY KEY (place_id, subject))",
    "CREATE TABLE IF NOT EXISTS family_events (\n     id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, subject TEXT NOT NULL, who TEXT NOT NULL, kind TEXT NOT NULL,\n     place_id TEXT, detail TEXT, lat REAL, lon REAL, created_at TEXT NOT NULL, ack_by TEXT)",
    "CREATE INDEX IF NOT EXISTS family_events_circle ON family_events (circle_id, created_at)",
    // Recipient consent migration: keep exact SQL parity with FAMILY_SCHEMA.
    "CREATE TABLE IF NOT EXISTS family_location_epochs (circle_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS family_location_migrations (id TEXT PRIMARY KEY)",
    "CREATE TRIGGER IF NOT EXISTS family_location_initial_freeze AFTER INSERT ON family_location_migrations WHEN NEW.id='recipient-consent-v1' BEGIN UPDATE family_members SET sharing=0,sharing_until=NULL; END",
    "INSERT OR IGNORE INTO family_location_epochs(circle_id,epoch) SELECT id,0 FROM family_circles",
    "CREATE TRIGGER IF NOT EXISTS family_location_epoch_join AFTER INSERT ON family_members BEGIN INSERT INTO family_location_epochs(circle_id,epoch) VALUES(NEW.circle_id,1) ON CONFLICT(circle_id) DO UPDATE SET epoch=epoch+1; UPDATE family_members SET sharing=0,sharing_until=NULL WHERE circle_id=NEW.circle_id; END",
    "CREATE TRIGGER IF NOT EXISTS family_location_epoch_leave AFTER DELETE ON family_members BEGIN INSERT INTO family_location_epochs(circle_id,epoch) VALUES(OLD.circle_id,1) ON CONFLICT(circle_id) DO UPDATE SET epoch=epoch+1; UPDATE family_members SET sharing=0,sharing_until=NULL WHERE circle_id=OLD.circle_id; END",
    "CREATE TRIGGER IF NOT EXISTS family_location_epoch_identity AFTER UPDATE OF id,circle_id,subject,display_name,role ON family_members WHEN OLD.id IS NOT NEW.id OR OLD.circle_id IS NOT NEW.circle_id OR OLD.subject IS NOT NEW.subject OR OLD.display_name IS NOT NEW.display_name OR OLD.role IS NOT NEW.role BEGIN INSERT INTO family_location_epochs(circle_id,epoch) VALUES(OLD.circle_id,1) ON CONFLICT(circle_id) DO UPDATE SET epoch=epoch+1; INSERT INTO family_location_epochs(circle_id,epoch) SELECT NEW.circle_id,1 WHERE NEW.circle_id<>OLD.circle_id ON CONFLICT(circle_id) DO UPDATE SET epoch=epoch+1; UPDATE family_members SET sharing=0,sharing_until=NULL WHERE circle_id IN (OLD.circle_id,NEW.circle_id); END",
    "CREATE TRIGGER IF NOT EXISTS family_location_epoch_remove_circle AFTER DELETE ON family_circles BEGIN DELETE FROM family_location_epochs WHERE circle_id=OLD.id; END",
    "INSERT OR IGNORE INTO family_location_migrations(id) VALUES('recipient-consent-v1')",
];

pub async fn ensure_schema<H: Host>(h: &H) -> Result<(), Fault> {
    if h.isolate().schema_ready.get() {
        return Ok(());
    }
    for statement in SCHEMA {
        h.db().run(statement, &[]).await?;
    }
    h.isolate().schema_ready.set(true);
    Ok(())
}

/// A row's column as a value.
pub fn cell(row: &Object, name: &str) -> Val {
    row.get(name).and_then(|raw| Val::parse(raw.as_str())).unwrap_or(Val::Null)
}

/// A row's column as a string, when it is one.
pub fn text(row: &Object, name: &str) -> Option<String> {
    row.get(name).and_then(Raw::decode_string)
}

fn null() -> Bind {
    Bind::Json(Raw::null())
}

fn opt(value: Option<&str>) -> Bind {
    value.map_or_else(null, Bind::text)
}

/// Binds a value as the JavaScript value it is.
pub fn bind(value: &Val) -> Bind {
    match value {
        Val::Str(text) => Bind::text(text.as_str()),
        other => Bind::Json(Raw::trusted(other.to_json())),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScanRecord {
    pub id: String,
    pub tenant_id: String,
    pub subject: String,
    pub platform: String,
    pub source: String,
    pub device: Val,
    pub result: Val,
    pub verdict: String,
    pub score: Val,
    pub families: Val,
    pub country: Option<String>,
    pub enrollment_id: Option<String>,
    pub created_at: String,
    pub retro_at: Val,
    /// The stored artifacts, for retro-hunt. `None` once they have expired.
    pub artifacts: Option<Val>,
}

fn stored_json(row: &Object, name: &str, fallback: &str) -> Result<Val, Fault> {
    let source = text(row, name).filter(|t| !t.is_empty()).unwrap_or_else(|| fallback.to_owned());
    Val::parse(&source).ok_or_else(|| Fault::new(format!("scans.{name} is not readable JSON")))
}

fn to_record(row: &Object) -> Result<ScanRecord, Fault> {
    let required = |name: &str| text(row, name).unwrap_or_default();
    Ok(ScanRecord {
        id: required("id"),
        tenant_id: required("tenant_id"),
        subject: required("subject"),
        platform: required("platform"),
        source: required("source"),
        device: stored_json(row, "device_json", "null")?,
        result: stored_json(row, "result_json", "null")?,
        verdict: required("verdict"),
        score: cell(row, "score"),
        families: stored_json(row, "families_json", "[]")?,
        country: text(row, "country"),
        enrollment_id: text(row, "enrollment_id"),
        created_at: required("created_at"),
        retro_at: cell(row, "retro_at"),
        artifacts: match text(row, "artifacts_json") {
            Some(source) => Some(Val::parse(&source).ok_or_else(|| Fault::new("scans.artifacts_json is not readable JSON"))?),
            None => None,
        },
    })
}

/// `[...new Set(result.findings.filter((f) => f.kind === "ioc" && f.family).map((f) => f.family))]`.
pub fn families_of(result: &Val) -> Val {
    let mut out: Vec<Val> = Vec::new();
    for f in result.arr_of("findings").iter().filter(|f| f.str_of("kind") == Some("ioc")) {
        if let Some(family) = f.get("family").filter(|family| family.truthy()) {
            if !out.contains(family) {
                out.push(family.clone());
            }
        }
    }
    Val::Arr(out)
}

pub struct NewScan<'a> {
    pub tenant_id: &'a str,
    pub subject: &'a str,
    pub submission: &'a ScanSubmission,
    pub result: &'a DetectionResult,
    pub country: Option<&'a str>,
    pub enrollment_id: Option<&'a str>,
}

pub async fn save_scan<H: Host>(h: &H, input: NewScan<'_>) -> Result<ScanRecord, Fault> {
    ensure_schema(h).await?;
    let id = format!("scan_{}", h.js().random_uuid());
    let created_at = h.js().now_iso();
    let result = input.result.to_val();
    let families = families_of(&result);
    let device = input.submission.device.as_ref().map_or_else(|| Val::Obj(Vec::new()), |d| d.to_val());
    let artifacts = input.submission.artifacts.to_val();
    h.db()
        .run(
            "INSERT INTO scans (id, tenant_id, subject, platform, source, device_json, artifacts_json, result_json, verdict, score, families_json, country, enrollment_id, created_at)\n       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                Bind::text(&id),
                Bind::text(input.tenant_id),
                Bind::text(input.subject),
                Bind::text(&input.submission.platform),
                Bind::text(&input.submission.source),
                Bind::text(device.to_json()),
                Bind::text(artifacts.to_json()),
                Bind::text(result.to_json()),
                Bind::text(input.result.verdict),
                Bind::int(input.result.score),
                Bind::text(families.to_json()),
                opt(input.country),
                opt(input.enrollment_id),
                Bind::text(&created_at),
            ],
        )
        .await?;
    Ok(ScanRecord {
        id,
        tenant_id: input.tenant_id.to_owned(),
        subject: input.subject.to_owned(),
        platform: input.submission.platform.clone(),
        source: input.submission.source.clone(),
        device,
        result,
        verdict: input.result.verdict.to_owned(),
        score: Val::Num(input.result.score.to_string()),
        families,
        country: input.country.map(str::to_owned),
        enrollment_id: input.enrollment_id.map(str::to_owned),
        created_at,
        retro_at: Val::Null,
        artifacts: Some(artifacts),
    })
}

/// Who may see which scans: a consumer sees their own; an enterprise tenant sees its whole fleet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: Option<String>,
    pub subject: Option<String>,
}

/// The `WHERE` clause for a scope, and its binds.
fn scope_clause(scope: &Scope) -> (String, Vec<Bind>) {
    let mut parts = Vec::new();
    let mut binds = Vec::new();
    if let Some(tenant) = &scope.tenant_id {
        parts.push("tenant_id = ?");
        binds.push(Bind::text(tenant));
    }
    if let Some(subject) = &scope.subject {
        parts.push("subject = ?");
        binds.push(Bind::text(subject));
    }
    (if parts.is_empty() { String::new() } else { format!("WHERE {}", parts.join(" AND ")) }, binds)
}

/// `${sql ? `${sql} AND` : "WHERE"}`.
fn and(sql: &str) -> String {
    if sql.is_empty() {
        "WHERE".to_owned()
    } else {
        format!("{sql} AND")
    }
}

pub async fn list_scans<H: Host>(h: &H, scope: &Scope, limit: i64) -> Result<Vec<ScanRecord>, Fault> {
    ensure_schema(h).await?;
    let (sql, mut binds) = scope_clause(scope);
    binds.push(Bind::int(limit));
    let rows = h.db().all(&format!("SELECT * FROM scans {sql} ORDER BY created_at DESC LIMIT ?"), &binds).await?;
    rows.iter().map(to_record).collect()
}

pub async fn get_scan<H: Host>(h: &H, id: &str, scope: &Scope) -> Result<Option<ScanRecord>, Fault> {
    ensure_schema(h).await?;
    let (sql, mut binds) = scope_clause(scope);
    binds.push(Bind::text(id));
    h.db().first(&format!("SELECT * FROM scans {} id = ?", and(&sql)), &binds).await?.as_ref().map(to_record).transpose()
}

pub async fn delete_owned_scans<H: Host>(h: &H, tenant: &str, subject: &str, ids: Option<&[String]>) -> Result<i64, Fault> {
    ensure_schema(h).await?;
    let own = "tenant_id = ? AND subject = ? AND enrollment_id IS NULL";
    let mut binds = vec![Bind::text(tenant), Bind::text(subject)];
    let sql = if let Some(ids) = ids {
        let list = Val::Arr(ids.iter().map(s).collect()).to_json();
        binds.extend([
            Bind::text(list.clone()),
            Bind::text(tenant),
            Bind::text(subject),
            Bind::text(list.clone()),
            Bind::int(ids.len() as i64),
        ]);
        format!(
            "DELETE FROM scans WHERE {own} AND id IN (SELECT value FROM json_each(?)) AND (SELECT COUNT(*) FROM scans WHERE {own} AND id IN (SELECT value FROM json_each(?))) = ?"
        )
    } else {
        format!("DELETE FROM scans WHERE {own}")
    };
    h.db().execute(&sql, &binds).await
}

/// Scans still holding artifacts, oldest-checked first: the retro-hunt work queue.
pub async fn scans_for_retrohunt<H: Host>(h: &H, limit: i64) -> Result<Vec<ScanRecord>, Fault> {
    ensure_schema(h).await?;
    let rows = h
        .db()
        .all(
            "SELECT * FROM scans WHERE artifacts_json IS NOT NULL ORDER BY COALESCE(retro_at, created_at) ASC LIMIT ?",
            &[Bind::int(limit)],
        )
        .await?;
    rows.iter().map(to_record).collect()
}

pub async fn update_scan_result<H: Host>(h: &H, id: &str, result: &DetectionResult) -> Result<(), Fault> {
    let value = result.to_val();
    h.db()
        .run(
            "UPDATE scans SET result_json = ?, verdict = ?, score = ?, families_json = ?, retro_at = ? WHERE id = ?",
            &[
                Bind::text(value.to_json()),
                Bind::text(result.verdict),
                Bind::int(result.score),
                Bind::text(families_of(&value).to_json()),
                Bind::text(h.js().now_iso()),
                Bind::text(id),
            ],
        )
        .await
}

pub async fn mark_retro_checked<H: Host>(h: &H, id: &str) -> Result<(), Fault> {
    h.db().run("UPDATE scans SET retro_at = ? WHERE id = ?", &[Bind::text(h.js().now_iso()), Bind::text(id)]).await
}

pub async fn expire_artifacts<H: Host>(h: &H) -> Result<(), Fault> {
    let now = h.js().now_ms();
    ensure_schema(h).await?;
    let cutoff = h.js().iso_from_ms(now - ARTIFACT_RETENTION_DAYS * 86_400_000.0);
    h.db().run("UPDATE scans SET artifacts_json = NULL WHERE created_at < ? AND artifacts_json IS NOT NULL", &[Bind::text(cutoff)]).await
}

/// Everything Basyrix Shield holds about one person: their scans, alerts and rate-limit counter.
/// Scoped to the subject, never the tenant, so a business user deleting their account doesn't
/// take the company's enrolled-fleet scans with them. Returns `(scans, alerts)`.
pub async fn delete_subject_data<H: Host>(h: &H, subject: &str) -> Result<(i64, i64), Fault> {
    ensure_schema(h).await?;
    let alerts = h.db().execute("DELETE FROM alerts WHERE subject = ?", &[Bind::text(subject)]).await?;
    let scans = h.db().execute("DELETE FROM scans WHERE subject = ?", &[Bind::text(subject)]).await?;
    h.db().run("DELETE FROM rate_limits WHERE key = ?", &[Bind::text(format!("scan:{subject}"))]).await?;
    Ok((scans, alerts))
}

// ---- alerts -------------------------------------------------------------------------------------

pub async fn add_alert<H: Host>(h: &H, tenant_id: &str, subject: &str, scan_id: &str, title: &str, verdict: &str) -> Result<(), Fault> {
    ensure_schema(h).await?;
    let id = format!("alert_{}", h.js().random_uuid());
    let created_at = h.js().now_iso();
    h.db()
        .run(
            "INSERT INTO alerts (id, tenant_id, subject, scan_id, title, verdict, created_at) SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM scans WHERE id = ? AND tenant_id = ? AND subject = ?)",
            &[
                Bind::text(id),
                Bind::text(tenant_id),
                Bind::text(subject),
                Bind::text(scan_id),
                Bind::text(title),
                Bind::text(verdict),
                Bind::text(created_at),
                Bind::text(scan_id), Bind::text(tenant_id), Bind::text(subject),
            ],
        )
        .await
}

/// The caller's alerts as a JSON array of rows.
pub async fn list_alerts<H: Host>(h: &H, scope: &Scope) -> Result<String, Fault> {
    ensure_schema(h).await?;
    let (sql, binds) = scope_clause(scope);
    let rows = h.db().all(&format!("SELECT * FROM alerts {sql} ORDER BY created_at DESC LIMIT 100"), &binds).await?;
    Ok(basyrix_http::json::array(&rows.iter().map(Object::to_json).collect::<Vec<_>>()))
}

pub async fn mark_alert_read<H: Host>(h: &H, id: &str, scope: &Scope) -> Result<bool, Fault> {
    ensure_schema(h).await?;
    let (sql, scope_binds) = scope_clause(scope);
    let mut binds = vec![Bind::text(h.js().now_iso())];
    binds.extend(scope_binds);
    binds.push(Bind::text(id));
    Ok(h.db().execute(&format!("UPDATE alerts SET read_at = ? {} id = ?", and(&sql)), &binds).await? > 0)
}

// ---- enrollments (enterprise fleet devices) ------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct Enrollment {
    pub id: String,
    pub tenant_id: String,
    pub label: String,
    pub webhook_url: Option<String>,
    pub forward_secops: bool,
    pub created_by: String,
    pub created_at: String,
    pub revoked_at: Option<String>,
    pub webhook_secret: Option<String>,
}

impl Enrollment {
    fn from_row(row: &Object) -> Enrollment {
        let required = |name: &str| text(row, name).unwrap_or_default();
        Enrollment {
            id: required("id"),
            tenant_id: required("tenant_id"),
            label: required("label"),
            webhook_url: text(row, "webhook_url"),
            forward_secops: cell(row, "forward_secops").truthy(),
            created_by: required("created_by"),
            created_at: required("created_at"),
            revoked_at: text(row, "revoked_at"),
            webhook_secret: text(row, "webhook_secret"),
        }
    }

    /// `publicEnrollment(row)`.
    pub fn public(&self) -> Builder {
        let nullable = |value: &Option<String>| value.as_deref().map_or(Val::Null, s);
        Builder::new()
            .put("id", s(&self.id))
            .put("tenant_id", s(&self.tenant_id))
            .put("label", s(&self.label))
            .put("webhook_url", nullable(&self.webhook_url))
            .put("forward_secops", Val::Bool(self.forward_secops))
            .put("created_by", s(&self.created_by))
            .put("created_at", s(&self.created_at))
            .put("revoked_at", nullable(&self.revoked_at))
    }
}

pub async fn sha256_hex<H: Host>(h: &H, input: &str) -> Result<String, Fault> {
    h.crypto().sha256_hex(input).await
}

/// `btoa(String.fromCharCode(...bytes))` made URL-safe and unpadded.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = u32::from(chunk[0]) << 16 | u32::from(*chunk.get(1).unwrap_or(&0)) << 8 | u32::from(*chunk.get(2).unwrap_or(&0));
        for index in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * index) & 63) as usize] as char);
        }
    }
    out
}

fn random_token<J: Js>(js: &J) -> String {
    base64url(&js.random_bytes(24))
}

/// Returns the enrollment code and webhook secret exactly once; only the code's hash is kept
/// (the webhook secret must be stored to sign).
pub async fn create_enrollment<H: Host>(
    h: &H,
    tenant_id: &str,
    label: &str,
    webhook_url: Option<&str>,
    forward_secops: bool,
    created_by: &str,
) -> Result<Val, Fault> {
    ensure_schema(h).await?;
    let code = format!("ss_enr_{}", random_token(h.js()));
    let webhook_secret = webhook_url.filter(|url| !url.is_empty()).map(|_| format!("ss_whs_{}", random_token(h.js())));
    let row = Enrollment {
        id: format!("enr_{}", h.js().random_uuid()),
        tenant_id: tenant_id.to_owned(),
        label: label.to_owned(),
        webhook_url: webhook_url.map(str::to_owned),
        forward_secops,
        created_by: created_by.to_owned(),
        created_at: String::new(),
        revoked_at: None,
        webhook_secret,
    };
    let code_hash = sha256_hex(h, &code).await?;
    let row = Enrollment { created_at: h.js().now_iso(), ..row };
    h.db()
        .run(
            "INSERT INTO enrollments (id, tenant_id, label, code_hash, webhook_url, webhook_secret, forward_secops, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                Bind::text(&row.id),
                Bind::text(&row.tenant_id),
                Bind::text(&row.label),
                Bind::text(code_hash),
                opt(row.webhook_url.as_deref()),
                opt(row.webhook_secret.as_deref()),
                Bind::int(i64::from(row.forward_secops)),
                Bind::text(&row.created_by),
                Bind::text(&row.created_at),
            ],
        )
        .await?;
    Ok(row.public().put("code", s(code)).put("webhook_secret", row.webhook_secret.as_deref().map_or(Val::Null, s)).done())
}

pub async fn enrollment_by_code<H: Host>(h: &H, code: &str) -> Result<Option<Enrollment>, Fault> {
    ensure_schema(h).await?;
    let hash = sha256_hex(h, code).await?;
    let row = h.db().first("SELECT * FROM enrollments WHERE code_hash = ? AND revoked_at IS NULL", &[Bind::text(hash)]).await?;
    Ok(row.as_ref().map(Enrollment::from_row))
}

pub async fn enrollment_by_id<H: Host>(h: &H, id: &str) -> Result<Option<Enrollment>, Fault> {
    ensure_schema(h).await?;
    let row = h.db().first("SELECT * FROM enrollments WHERE id = ?", &[Bind::text(id)]).await?;
    Ok(row.as_ref().map(Enrollment::from_row))
}

/// The tenant's enrollments with each one's last delivery per destination, as a JSON array.
pub async fn list_enrollments<H: Host>(h: &H, tenant_id: Option<&str>) -> Result<Val, Fault> {
    ensure_schema(h).await?;
    let db = h.db();
    let (rows, deliveries) = match tenant_id {
        None => (
            db.all("SELECT * FROM enrollments ORDER BY created_at DESC", &[]).await?,
            db.all("SELECT * FROM enrollment_deliveries", &[]).await?,
        ),
        Some(tenant) => (
            db.all("SELECT * FROM enrollments WHERE tenant_id = ? ORDER BY created_at DESC", &[Bind::text(tenant)]).await?,
            db.all(
                "SELECT d.* FROM enrollment_deliveries d JOIN enrollments e ON e.id = d.enrollment_id WHERE e.tenant_id = ?",
                &[Bind::text(tenant)],
            )
            .await?,
        ),
    };
    let mut by: Vec<(String, Val)> = Vec::new();
    for d in &deliveries {
        let state = obj([
            ("ok", Val::Bool(cell(d, "ok").truthy())),
            ("status", cell(d, "status")),
            ("detail", cell(d, "detail")),
            ("kind", cell(d, "kind")),
            ("at", cell(d, "at")),
            ("last_ok_at", cell(d, "last_ok_at")),
            ("fail_streak", cell(d, "fail_streak")),
        ]);
        let enrollment = text(d, "enrollment_id").unwrap_or_default();
        let destination = text(d, "destination").unwrap_or_default();
        match by.iter_mut().find(|(id, _)| *id == enrollment) {
            Some((_, map)) => map.set(&destination, state),
            None => by.push((enrollment, Val::Obj(vec![(destination, state)]))),
        }
    }
    Ok(Val::Arr(
        rows.iter()
            .map(|row| {
                let enrollment = Enrollment::from_row(row);
                let delivery = by.iter().find(|(id, _)| *id == enrollment.id).map_or_else(|| Val::Obj(Vec::new()), |(_, map)| map.clone());
                enrollment.public().put("delivery", delivery).done()
            })
            .collect(),
    ))
}

/// The outcome of one delivery attempt, kept per enrollment and destination so a fleet admin can
/// see a broken SecOps link or webhook instead of detections vanishing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub ok: bool,
    /// HTTP status from the destination; `None` when it was never reached.
    pub status: Option<u16>,
    /// Plain-language reason, shown in the fleet UI. Never contains a secret.
    pub detail: String,
}

impl Delivery {
    pub fn to_val(&self) -> Val {
        obj([
            ("ok", Val::Bool(self.ok)),
            ("status", self.status.map_or(Val::Null, |n| Val::Num(n.to_string()))),
            ("detail", s(&self.detail)),
        ])
    }
}

/// Records the latest attempt for one enrollment and destination; keeps the last success time and
/// a run of consecutive failures so the UI can say "failing since".
pub async fn record_delivery<H: Host>(h: &H, enrollment_id: &str, destination: &str, d: &Delivery, kind: &str) -> Result<(), Fault> {
    let now = h.js().now_iso();
    ensure_schema(h).await?;
    h.db()
        .run(
            "INSERT INTO enrollment_deliveries (enrollment_id, destination, ok, status, detail, kind, at, last_ok_at, fail_streak)\n       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, CASE WHEN ?3 = 1 THEN ?7 END, CASE WHEN ?3 = 1 THEN 0 ELSE 1 END)\n       ON CONFLICT(enrollment_id, destination) DO UPDATE SET\n         ok = excluded.ok, status = excluded.status, detail = excluded.detail, kind = excluded.kind, at = excluded.at,\n         last_ok_at = CASE WHEN excluded.ok = 1 THEN excluded.at ELSE enrollment_deliveries.last_ok_at END,\n         fail_streak = CASE WHEN excluded.ok = 1 THEN 0 ELSE enrollment_deliveries.fail_streak + 1 END",
            &[
                Bind::text(enrollment_id),
                Bind::text(destination),
                Bind::int(i64::from(d.ok)),
                d.status.map_or_else(null, |status| Bind::int(i64::from(status))),
                Bind::text(js_prefix(&d.detail, 200)),
                Bind::text(kind),
                Bind::text(now),
            ],
        )
        .await
}

pub async fn revoke_enrollment<H: Host>(h: &H, id: &str, tenant_id: Option<&str>) -> Result<bool, Fault> {
    ensure_schema(h).await?;
    let now = Bind::text(h.js().now_iso());
    let changes = match tenant_id {
        None => h.db().execute("UPDATE enrollments SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", &[now, Bind::text(id)]).await?,
        Some(tenant) => {
            h.db()
                .execute(
                    "UPDATE enrollments SET revoked_at = ? WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL",
                    &[now, Bind::text(id), Bind::text(tenant)],
                )
                .await?
        }
    };
    Ok(changes > 0)
}

// ---- rate limiting -------------------------------------------------------------------------------

/// Fixed-window counter. Returns false once `max` is exceeded within `window_seconds`.
pub async fn allow<H: Host>(h: &H, key: &str, max: f64, window_seconds: f64) -> Result<bool, Fault> {
    let now = h.js().now_ms();
    ensure_schema(h).await?;
    let row = h.db().first("SELECT window_start, count FROM rate_limits WHERE key = ?", &[Bind::text(key)]).await?;
    let expired = |row: &Object| h.js().parse_date(&text(row, "window_start").unwrap_or_default()) + window_seconds * 1000.0 <= now;
    match row {
        Some(row) if !expired(&row) => {
            if cell(&row, "count").as_f64().unwrap_or(f64::NAN) >= max {
                return Ok(false);
            }
            h.db().run("UPDATE rate_limits SET count = count + 1 WHERE key = ?", &[Bind::text(key)]).await?;
            Ok(true)
        }
        _ => {
            h.db()
                .run(
                    "INSERT INTO rate_limits (key, window_start, count) VALUES (?, ?, 1) ON CONFLICT(key) DO UPDATE SET window_start = excluded.window_start, count = 1",
                    &[Bind::text(key), Bind::text(h.js().iso_from_ms(now))],
                )
                .await?;
            Ok(true)
        }
    }
}
