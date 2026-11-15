//! Shield endpoint agents and EDR: the device registry, the agent channel, device commands, lost
//! mode and the audit log. The design and its safeguards are `docs/shield-edr.md`; the numbers in
//! "Safeguards" there are the constants here.
//!
//! This module has no TypeScript original. It is Rust from the start (docs/rust-migration.md,
//! phase 2), so it keeps its own schema ([`EDR_SCHEMA`]) instead of adding to [`crate::store::SCHEMA`],
//! which must stay byte-identical to the TypeScript's while both Workers share one database.
//!
//! Two kinds of caller reach it:
//!
//! - A signed-in person (session only, never an API key) under `/spyshield/devices`: registers the
//!   device in front of them, lists and inspects devices, issues commands, marks a device lost.
//! - An agent under `/spyshield/agent/*`, holding only its device token (`x-shield-device`). The
//!   token can check in, collect its own commands, report their results and, while a `locate` is
//!   out or lost mode is on, report a position. Nothing else.
//!
//! A device id that is not the caller's answers 404, never 403 (safeguard 9).

use basyrix_auth::permissions::can_manage_users;
use basyrix_auth::{AuthContext, Kind};
use basyrix_http::{Bind, Db, Fault, Object, Raw, Reply, Runtime};

use crate::entitlements::plan_for;
use crate::iocs::load_index;
use crate::js::{Host, Js, Net};
use crate::malware::match_malware;
use crate::routes::After;
use crate::store::{allow, cell, enrollment_by_code, save_scan, sha256_hex, text, NewScan};
use crate::val::{num, obj, s, strs, Builder, Val};
use crate::validate::parse_submission;

/// Every command an agent can be sent. Wipe, kill-process, remote shell and file collection are
/// deliberately absent (safeguard 8).
pub const KINDS: [&str; 6] = ["locate", "scream", "lock", "isolate", "release", "scan"];
/// What a personal device on a consumer plan can be sent (decision 5): `isolate` and remote `scan`
/// are Shield for Business. `release` is always allowed so a downgrade can never strand isolation.
const CONSUMER_KINDS: [&str; 4] = ["locate", "scream", "lock", "release"];
/// What another family member can be allowed, per device and per person (safeguard 4).
const SHAREABLE: [&str; 2] = ["locate", "scream"];
pub const PLATFORMS: [&str; 4] = ["android", "windows", "macos", "linux"];

/// A command the agent has not collected within this long expires.
pub const COMMAND_TTL_MS: f64 = 5.0 * 60_000.0;
/// Agent polling, in seconds: normally, and while lost mode is on or a command is pending.
pub const POLL_NORMAL: f64 = 900.0;
pub const POLL_FAST: f64 = 30.0;
/// Lost mode keeps this much position history, for the lost device only (decision 6).
pub const LOST_HISTORY_MS: f64 = 24.0 * 3_600_000.0;
/// Ending lost mode: wrong password attempts allowed per account per window.
const FOUND_ATTEMPTS: f64 = 5.0;
const FOUND_WINDOW_S: f64 = 900.0;
const NAME_MAX: usize = 64;
const MESSAGE_MAX: usize = 200;
const RESULT_DETAIL_MAX: usize = 500;
const MAX_TOTAL_PBKDF2: u32 = 2_000_000;
const PBKDF2_ROUND: u32 = 100_000;

/// Per device per hour (safeguard 6). `release` and `scan` are not in the design's list; they get
/// limits too so nothing is unbounded.
fn hourly_limit(kind: &str) -> f64 {
    match kind {
        "locate" => 6.0,
        "scream" | "lock" => 3.0,
        "isolate" => 2.0,
        "scan" => 4.0,
        _ => 10.0,
    }
}

pub const EDR_SCHEMA: [&str; 9] = [
    "CREATE TABLE IF NOT EXISTS edr_devices (\n    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, owner_kind TEXT NOT NULL, owner TEXT NOT NULL, enrolled_by TEXT NOT NULL,\n    enrollment_id TEXT, name TEXT NOT NULL, platform TEXT NOT NULL, agent_version TEXT, os_version TEXT,\n    capabilities_json TEXT NOT NULL DEFAULT '[]', token_hash TEXT NOT NULL UNIQUE, lost INTEGER NOT NULL DEFAULT 0, lost_since TEXT,\n    isolated INTEGER NOT NULL DEFAULT 0, battery INTEGER, network TEXT, last_seen_at TEXT, notice_accepted_at TEXT,\n    created_at TEXT NOT NULL, removed_at TEXT)",
    "CREATE INDEX IF NOT EXISTS edr_devices_owner ON edr_devices (owner_kind, owner)",
    "CREATE TABLE IF NOT EXISTS edr_commands (\n    id TEXT PRIMARY KEY, device_id TEXT NOT NULL, kind TEXT NOT NULL, issued_by TEXT NOT NULL, issued_label TEXT NOT NULL,\n    session_id TEXT, payload_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,\n    delivered_at TEXT, completed_at TEXT, result_json TEXT)",
    "CREATE INDEX IF NOT EXISTS edr_commands_device ON edr_commands (device_id, created_at)",
    "CREATE TABLE IF NOT EXISTS edr_command_log (\n    seq INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL, at TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL,\n    detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS edr_command_log_device ON edr_command_log (device_id, seq)",
    "CREATE TABLE IF NOT EXISTS edr_device_shares (device_id TEXT NOT NULL, subject TEXT NOT NULL, can_locate INTEGER NOT NULL, can_scream INTEGER NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (device_id, subject))",
    "CREATE TABLE IF NOT EXISTS edr_locations (\n    id TEXT PRIMARY KEY, device_id TEXT NOT NULL, command_id TEXT, lat REAL NOT NULL, lon REAL NOT NULL, accuracy REAL,\n    source TEXT NOT NULL, recorded_at TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS edr_totp_used (subject TEXT NOT NULL, counter INTEGER NOT NULL, at TEXT NOT NULL, PRIMARY KEY (subject, counter))",
];

pub async fn ensure_edr_schema<H: Host>(h: &H) -> Result<(), Fault> {
    if h.isolate().edr_ready.get() {
        return Ok(());
    }
    for statement in EDR_SCHEMA {
        h.db().run(statement, &[]).await?;
    }
    h.isolate().edr_ready.set(true);
    Ok(())
}

fn t(value: impl Into<String>) -> Bind {
    Bind::text(value)
}

fn null() -> Bind {
    Bind::Json(Raw::null())
}

fn opt(value: Option<&str>) -> Bind {
    value.map_or_else(null, Bind::text)
}

fn n(value: f64) -> Bind {
    Bind::Json(Raw::trusted(crate::text::js_num(value)))
}

fn json(status: u16, value: &Val) -> Result<Reply, Fault> {
    Ok(Reply::json(status, value.to_json()))
}

fn detail(status: u16, message: &str) -> Result<Reply, Fault> {
    Ok(Reply::detail(status, message))
}

fn not_found() -> Result<Reply, Fault> {
    detail(404, "device not found")
}

/// Control characters and runs of whitespace become one space; `None` outside `1..=max` chars.
fn clean(value: Option<&Val>, max: usize) -> Option<String> {
    let raw = value?.as_str()?;
    let mut out = String::with_capacity(raw.len());
    let mut space = false;
    for c in raw.chars() {
        if c.is_control() || c.is_whitespace() {
            if !space {
                out.push(' ');
            }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    }
    let trimmed = out.trim();
    (1..=max).contains(&trimmed.chars().count()).then(|| trimmed.to_owned())
}

fn finite(value: Option<&Val>, min: f64, max: f64) -> Option<f64> {
    value?.as_f64().filter(|v| v.is_finite() && *v >= min && *v <= max)
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let v = u32::from(chunk[0]) << 16 | u32::from(*chunk.get(1).unwrap_or(&0)) << 8 | u32::from(*chunk.get(2).unwrap_or(&0));
        for index in 0..=chunk.len() {
            out.push(ALPHABET[(v >> (18 - 6 * index) & 63) as usize] as char);
        }
    }
    out
}

/// No 0/O/1/I/L: read off a phone and typed on a locked-down laptop.
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

fn release_code<J: Js>(js: &J) -> String {
    js.random_bytes(10).iter().map(|b| CODE_ALPHABET[usize::from(*b) % CODE_ALPHABET.len()] as char).collect()
}

// ---- devices -------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Device {
    pub id: String,
    pub tenant_id: String,
    /// `person` (Family Shield and personal devices) or `tenant` (Shield for Business).
    pub owner_kind: String,
    pub owner: String,
    pub name: String,
    pub platform: String,
    pub agent_version: Option<String>,
    pub os_version: Option<String>,
    pub capabilities: Vec<String>,
    pub lost: bool,
    pub lost_since: Option<String>,
    pub isolated: bool,
    pub battery: Val,
    pub network: Option<String>,
    pub last_seen_at: Option<String>,
    pub created_at: String,
}

impl Device {
    fn from_row(row: &Object) -> Device {
        let required = |name: &str| text(row, name).unwrap_or_default();
        let capabilities = text(row, "capabilities_json")
            .and_then(|raw| Val::parse(&raw))
            .map(|v| v.as_arr().unwrap_or(&[]).iter().filter_map(|c| c.as_str().map(str::to_owned)).collect())
            .unwrap_or_default();
        Device {
            id: required("id"),
            tenant_id: required("tenant_id"),
            owner_kind: required("owner_kind"),
            owner: required("owner"),
            name: required("name"),
            platform: required("platform"),
            agent_version: text(row, "agent_version"),
            os_version: text(row, "os_version"),
            capabilities,
            lost: cell(row, "lost").as_f64() == Some(1.0),
            lost_since: text(row, "lost_since"),
            isolated: cell(row, "isolated").as_f64() == Some(1.0),
            battery: cell(row, "battery"),
            network: text(row, "network"),
            last_seen_at: text(row, "last_seen_at"),
            created_at: required("created_at"),
        }
    }

    fn company(&self) -> bool {
        self.owner_kind == "tenant"
    }

    fn can(&self, kind: &str) -> bool {
        self.capabilities.iter().any(|c| c == kind)
    }
}

async fn device_by_id<H: Host>(h: &H, id: &str) -> Result<Option<Device>, Fault> {
    let row = h.db().first("SELECT * FROM edr_devices WHERE id = ? AND removed_at IS NULL", &[t(id)]).await?;
    Ok(row.as_ref().map(Device::from_row))
}

async fn device_by_token<H: Host>(h: &H, token: &str) -> Result<Option<Device>, Fault> {
    let hash = sha256_hex(h, token).await?;
    let row = h.db().first("SELECT * FROM edr_devices WHERE token_hash = ? AND removed_at IS NULL", &[t(hash)]).await?;
    Ok(row.as_ref().map(Device::from_row))
}

/// What the signed-in caller may do with a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    /// The person who registered a personal device.
    Owner,
    /// `admin` or `tenant_admin` of the organisation that owns a company device.
    FleetAdmin,
    /// A family member the owner allowed `locate` and/or `scream`.
    Shared { locate: bool, scream: bool },
}

async fn access<H: Host>(h: &H, auth: &AuthContext, device: &Device) -> Result<Option<Access>, Fault> {
    if device.company() {
        let admin = device.owner == auth.tenant_id && can_manage_users(&auth.roles) && plan_for(&auth.roles) == "enterprise";
        return Ok(admin.then_some(Access::FleetAdmin));
    }
    if device.owner == auth.subject {
        return Ok(Some(Access::Owner));
    }
    let row = h
        .db()
        .first(
            "SELECT can_locate, can_scream FROM edr_device_shares WHERE device_id = ? AND subject = ?",
            &[t(device.id.as_str()), t(auth.subject.as_str())],
        )
        .await?;
    Ok(row.map(|row| Access::Shared {
        locate: cell(&row, "can_locate").as_f64() == Some(1.0),
        scream: cell(&row, "can_scream").as_f64() == Some(1.0),
    }))
}

/// Which commands this caller could send this device, before the device's own capabilities.
fn permitted(access: Access, plan: &str) -> Vec<&'static str> {
    match access {
        Access::FleetAdmin => KINDS.to_vec(),
        Access::Owner if plan == "enterprise" => KINDS.to_vec(),
        Access::Owner => CONSUMER_KINDS.to_vec(),
        Access::Shared { locate, scream } => {
            SHAREABLE.iter().copied().filter(|k| (*k == "locate" && locate) || (*k == "scream" && scream)).collect()
        }
    }
}

// ---- audit log -----------------------------------------------------------------------------------

/// Appends one entry to a device's log. Each entry carries the SHA-256 of the one before it, so a
/// removed or edited entry breaks the chain that [`verify_chain`] walks.
async fn audit<H: Host>(h: &H, device_id: &str, actor: &str, event: &str, detail_text: &str) -> Result<(), Fault> {
    let at = h.js().now_iso();
    let prev = h
        .db()
        .first("SELECT hash FROM edr_command_log WHERE device_id = ? ORDER BY seq DESC LIMIT 1", &[t(device_id)])
        .await?
        .and_then(|row| text(&row, "hash"))
        .unwrap_or_default();
    let hash = sha256_hex(h, &chain_input(&prev, device_id, &at, actor, event, detail_text)).await?;
    h.db()
        .run(
            "INSERT INTO edr_command_log (device_id, at, actor, event, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
            &[t(device_id), t(at), t(actor), t(event), t(detail_text), t(prev), t(hash)],
        )
        .await
}

fn chain_input(prev: &str, device_id: &str, at: &str, actor: &str, event: &str, detail_text: &str) -> String {
    // Unit separators: no field can end early and shift into the next.
    [prev, device_id, at, actor, event, detail_text].join("\u{1f}")
}

/// Whether a device's log is intact from its first entry.
pub async fn verify_chain<H: Host>(h: &H, device_id: &str) -> Result<bool, Fault> {
    let rows = h.db().all("SELECT * FROM edr_command_log WHERE device_id = ? ORDER BY seq", &[t(device_id)]).await?;
    let mut prev = String::new();
    for row in &rows {
        let field = |name: &str| text(row, name).unwrap_or_default();
        if field("prev_hash") != prev {
            return Ok(false);
        }
        let expected =
            sha256_hex(h, &chain_input(&prev, device_id, &field("at"), &field("actor"), &field("event"), &field("detail"))).await?;
        if field("hash") != expected {
            return Ok(false);
        }
        prev = expected;
    }
    Ok(true)
}

/// How the caller appears in logs and on the device's own screen (safeguard 1 and 4).
async fn label_for<H: Host>(h: &H, auth: &AuthContext, access: Access, device: &Device) -> Result<String, Fault> {
    Ok(match access {
        Access::Owner => "the device owner".to_owned(),
        Access::FleetAdmin => "your organisation's IT administrator".to_owned(),
        Access::Shared { .. } => {
            // The family display name the owner already sees for this person, when there is one.
            let row = h
                .db()
                .first(
                    "SELECT m.display_name AS name FROM family_members m JOIN family_members o ON o.circle_id = m.circle_id WHERE m.subject = ? AND o.subject = ? LIMIT 1",
                    &[t(auth.subject.as_str()), t(device.owner.as_str())],
                )
                .await?;
            row.and_then(|row| text(&row, "name")).map_or_else(|| "a family member".to_owned(), |name| format!("{name} (family)"))
        }
    })
}

// ---- views ---------------------------------------------------------------------------------------

fn nullable(value: &Option<String>) -> Val {
    value.as_deref().map_or(Val::Null, s)
}

fn device_view(device: &Device, access: Access, plan: &str) -> Builder {
    let allowed: Vec<&str> = permitted(access, plan).into_iter().filter(|k| device.can(k)).collect();
    Builder::new()
        .put("id", s(&device.id))
        .put("name", s(&device.name))
        .put("platform", s(&device.platform))
        .put("ownership", s(if device.company() { "organisation" } else { "personal" }))
        .put(
            "access",
            s(match access {
                Access::Owner => "owner",
                Access::FleetAdmin => "fleet_admin",
                Access::Shared { .. } => "shared",
            }),
        )
        .put("agent_version", nullable(&device.agent_version))
        .put("os_version", nullable(&device.os_version))
        .put("capabilities", strs(device.capabilities.iter().cloned()))
        .put("commands_allowed", strs(allowed))
        .put("lost", Val::Bool(device.lost))
        .put("lost_since", nullable(&device.lost_since))
        .put("isolated", Val::Bool(device.isolated))
        .put("battery", device.battery.clone())
        .put("network", nullable(&device.network))
        .put("last_seen_at", nullable(&device.last_seen_at))
        .put("created_at", s(&device.created_at))
}

fn command_view(row: &Object, show_result: bool) -> Val {
    let parsed = |name: &str| text(row, name).and_then(|raw| Val::parse(&raw)).unwrap_or(Val::Null);
    let payload = parsed("payload_json");
    Builder::new()
        .put("id", s(text(row, "id").unwrap_or_default()))
        .put("kind", s(text(row, "kind").unwrap_or_default()))
        .put("status", s(text(row, "status").unwrap_or_default()))
        .put("issued_by", s(text(row, "issued_label").unwrap_or_default()))
        .opt("message", payload.get("message").cloned())
        .put("created_at", s(text(row, "created_at").unwrap_or_default()))
        .put("expires_at", s(text(row, "expires_at").unwrap_or_default()))
        .put("delivered_at", cell(row, "delivered_at"))
        .put("completed_at", cell(row, "completed_at"))
        .put("result", if show_result { parsed("result_json") } else { Val::Null })
        .done()
}

fn location_view(row: &Object) -> Val {
    obj([
        ("lat", cell(row, "lat")),
        ("lon", cell(row, "lon")),
        ("accuracy", cell(row, "accuracy")),
        ("source", cell(row, "source")),
        ("recorded_at", cell(row, "recorded_at")),
    ])
}

/// Marks every pending command past its expiry as expired, and logs each one.
async fn expire_commands<H: Host>(h: &H, device_id: &str) -> Result<(), Fault> {
    let now = h.js().now_iso();
    let stale = h
        .db()
        .all(
            "SELECT id, kind FROM edr_commands WHERE device_id = ? AND status = 'pending' AND expires_at <= ?",
            &[t(device_id), t(now.as_str())],
        )
        .await?;
    for row in &stale {
        let id = text(row, "id").unwrap_or_default();
        h.db().run("UPDATE edr_commands SET status = 'expired' WHERE id = ? AND status = 'pending'", &[t(id.as_str())]).await?;
        audit(h, device_id, "system", "command_expired", &format!("{} {}", text(row, "kind").unwrap_or_default(), id)).await?;
    }
    Ok(())
}

/// Trims stored positions to what is allowed: lost mode keeps 24 hours, otherwise only the latest.
async fn trim_locations<H: Host>(h: &H, device: &Device) -> Result<(), Fault> {
    if device.lost {
        let cutoff = h.js().iso_from_ms(h.js().now_ms() - LOST_HISTORY_MS);
        h.db().run("DELETE FROM edr_locations WHERE device_id = ? AND recorded_at < ?", &[t(device.id.as_str()), t(cutoff)]).await
    } else {
        h.db()
            .run(
                "DELETE FROM edr_locations WHERE device_id = ? AND id NOT IN (SELECT id FROM edr_locations WHERE device_id = ? ORDER BY recorded_at DESC, id DESC LIMIT 1)",
                &[t(device.id.as_str()), t(device.id.as_str())],
            )
            .await
    }
}

// ---- signed-in routes ----------------------------------------------------------------------------

pub struct Call<'a> {
    pub method: &'a str,
    /// The path segments after `/spyshield`, starting with `devices`.
    pub segments: &'a [&'a str],
    pub auth: &'a AuthContext,
    pub body: Val,
}

/// `/spyshield/devices*`.
pub async fn serve<H: Host>(h: &H, call: &Call<'_>) -> Result<Reply, Fault> {
    let auth = call.auth;
    if auth.kind != Kind::Session {
        return detail(401, "sign in to manage devices (API keys cannot reach device commands)");
    }
    ensure_edr_schema(h).await?;
    let js = h.js();
    let plan = plan_for(&auth.roles);
    let body = &call.body;

    match (call.method, call.segments) {
        // Registers the device in front of the signed-in person (safeguard 2). The token is shown
        // once; only its hash is kept.
        ("POST", ["devices"]) => {
            let Some(name) = clean(body.get("name"), NAME_MAX) else {
                return detail(400, &format!("name is required (1 to {NAME_MAX} characters)"));
            };
            let Some(platform) = body.str_of("platform").filter(|p| PLATFORMS.contains(p)) else {
                return detail(400, "platform must be one of android, windows, macos, linux");
            };
            if !allow(h, &format!("edr:register:{}", auth.subject), 10.0, 3600.0).await? {
                return detail(429, "too many devices registered, try again later");
            }
            let (id, token) =
                insert_device(h, &auth.tenant_id, "person", &auth.subject, &auth.subject, None, &name, platform, None).await?;
            audit(h, &id, &auth.subject, "registered", &format!("{platform} device \"{name}\" registered by its owner")).await?;
            json(201, &obj([("id", s(id)), ("token", s(token)), ("poll_seconds", num(POLL_NORMAL))]))
        }

        ("GET", ["devices"]) => {
            let mut rows = h
                .db()
                .all(
                    "SELECT * FROM edr_devices WHERE removed_at IS NULL AND ((owner_kind = 'person' AND owner = ?) OR id IN (SELECT device_id FROM edr_device_shares WHERE subject = ?)) ORDER BY created_at, id",
                    &[t(auth.subject.as_str()), t(auth.subject.as_str())],
                )
                .await?;
            if plan == "enterprise" && can_manage_users(&auth.roles) {
                rows.extend(
                    h.db()
                        .all(
                            "SELECT * FROM edr_devices WHERE removed_at IS NULL AND owner_kind = 'tenant' AND owner = ? ORDER BY created_at, id",
                            &[t(auth.tenant_id.as_str())],
                        )
                        .await?,
                );
            }
            let mut list = Vec::new();
            for device in rows.iter().map(Device::from_row) {
                if let Some(access) = access(h, auth, &device).await? {
                    list.push(device_view(&device, access, plan).done());
                }
            }
            json(200, &obj([("devices", Val::Arr(list))]))
        }

        ("GET", ["devices", id]) => {
            let Some((device, access)) = mine(h, auth, id).await? else { return not_found() };
            expire_commands(h, &device.id).await?;
            let commands = h
                .db()
                .all("SELECT * FROM edr_commands WHERE device_id = ? ORDER BY created_at DESC, id DESC LIMIT 20", &[t(device.id.as_str())])
                .await?;
            let commands: Vec<Val> = commands
                .iter()
                // A family member sees only the commands they sent, with their results.
                .filter(|row| !matches!(access, Access::Shared { .. }) || text(row, "issued_by").as_deref() == Some(auth.subject.as_str()))
                .map(|row| command_view(row, true))
                .collect();
            let shares = if access == Access::Owner {
                let rows =
                    h.db().all("SELECT * FROM edr_device_shares WHERE device_id = ? ORDER BY created_at", &[t(device.id.as_str())]).await?;
                Some(Val::Arr(
                    rows.iter()
                        .map(|row| {
                            obj([
                                ("subject", cell(row, "subject")),
                                ("locate", Val::Bool(cell(row, "can_locate").as_f64() == Some(1.0))),
                                ("scream", Val::Bool(cell(row, "can_scream").as_f64() == Some(1.0))),
                            ])
                        })
                        .collect(),
                ))
            } else {
                None
            };
            json(
                200,
                &device_view(&device, access, plan)
                    .put("location", latest_location(h, &device, access).await?)
                    .put("commands", Val::Arr(commands))
                    .opt("shares", shares)
                    .done(),
            )
        }

        // Owner removes a device, or an organisation retires one of its machines. The token stops
        // working at once.
        ("DELETE", ["devices", id]) => {
            let Some((device, access)) = mine(h, auth, id).await? else { return not_found() };
            if !matches!(access, Access::Owner | Access::FleetAdmin) {
                return detail(403, "only the device owner can remove it");
            }
            remove_device(h, &device.id, &auth.subject, "removed by owner").await?;
            json(200, &obj([("removed", Val::Bool(true))]))
        }

        ("POST", ["devices", id, "commands"]) => {
            let Some((device, access)) = mine(h, auth, id).await? else { return not_found() };
            let Some(kind) = body.str_of("kind").filter(|k| KINDS.contains(k)) else {
                return detail(400, "kind must be one of locate, scream, lock, isolate, release, scan");
            };
            if !permitted(access, plan).contains(&kind) {
                return match access {
                    Access::Shared { .. } => detail(403, &format!("the owner has not allowed you to {kind} this device")),
                    _ => detail(403, &format!("{kind} is part of Basyrix Shield for business")),
                };
            }
            if !device.can(kind) {
                return detail(409, &format!("this device reports that it cannot {kind}"));
            }
            if kind == "release" && !device.isolated {
                return detail(409, "this device is not isolated");
            }
            let message = match body.get("message") {
                None | Some(Val::Null) => None,
                Some(value) => match clean(Some(value), MESSAGE_MAX) {
                    Some(message) if kind == "lock" || kind == "scream" => Some(message),
                    Some(_) => return detail(400, "only lock and scream carry a message"),
                    None => return detail(400, &format!("message must be 1 to {MESSAGE_MAX} characters")),
                },
            };
            if !allow(h, &format!("edr:{kind}:{}", device.id), hourly_limit(kind), 3600.0).await? {
                return detail(429, &format!("too many {kind} commands for this device this hour"));
            }
            let label = label_for(h, auth, access, &device).await?;
            let mut payload = Builder::new().opt("message", message.map(s));
            // Safeguard 7: isolation always has an exit on the device itself. The owner gets a
            // one-time release code now; the agent gets only a salted hash of it.
            let mut code = None;
            if kind == "isolate" {
                let fresh = release_code(js);
                let salt = base64url(&js.random_bytes(16));
                let hash = sha256_hex(h, &format!("{salt}:{fresh}")).await?;
                payload = payload.put("release_check", obj([("salt", s(salt)), ("sha256", s(hash)), ("offline_hours", num(24.0))]));
                code = Some(fresh);
            }
            let id = js.random_uuid();
            let now = js.now_ms();
            h.db()
                .run(
                    "INSERT INTO edr_commands (id, device_id, kind, issued_by, issued_label, session_id, payload_json, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
                    &[
                        t(id.as_str()),
                        t(device.id.as_str()),
                        t(kind),
                        t(auth.subject.as_str()),
                        t(label.as_str()),
                        t(auth.correlation_id.as_str()),
                        t(payload.done().to_json()),
                        t(js.iso_from_ms(now)),
                        t(js.iso_from_ms(now + COMMAND_TTL_MS)),
                    ],
                )
                .await?;
            audit(h, &device.id, &auth.subject, "command_issued", &format!("{kind} {id} by {label}")).await?;
            let row = h.db().first("SELECT * FROM edr_commands WHERE id = ?", &[t(id.as_str())]).await?.unwrap_or_default();
            let mut view = command_view(&row, true);
            if let Some(code) = code {
                view.set("release_code", s(code));
                view.set("release_note", s("Shown once. Typed on the device, it ends isolation after 24 hours without contact."));
            }
            json(201, &view)
        }

        ("GET", ["devices", id, "log"]) => {
            let Some((device, access)) = mine(h, auth, id).await? else { return not_found() };
            if !matches!(access, Access::Owner | Access::FleetAdmin) {
                return not_found();
            }
            let rows = h
                .db()
                .all(
                    "SELECT at, actor, event, detail FROM edr_command_log WHERE device_id = ? ORDER BY seq DESC LIMIT 200",
                    &[t(device.id.as_str())],
                )
                .await?;
            let entries = rows.iter().map(|row| {
                obj([
                    ("at", cell(row, "at")),
                    ("actor", cell(row, "actor")),
                    ("event", cell(row, "event")),
                    ("detail", cell(row, "detail")),
                ])
            });
            json(200, &obj([("intact", Val::Bool(verify_chain(h, &device.id).await?)), ("entries", Val::Arr(entries.collect()))]))
        }

        ("POST", ["devices", id, "lost"]) => {
            let Some((device, access)) = mine(h, auth, id).await? else { return not_found() };
            if !matches!(access, Access::Owner | Access::FleetAdmin) {
                return detail(403, "only the device owner can mark it lost");
            }
            if !device.lost {
                h.db()
                    .run("UPDATE edr_devices SET lost = 1, lost_since = ? WHERE id = ?", &[t(js.now_iso()), t(device.id.as_str())])
                    .await?;
                audit(h, &device.id, &auth.subject, "lost_on", "lost mode turned on").await?;
            }
            json(200, &obj([("lost", Val::Bool(true)), ("poll_seconds", num(POLL_FAST))]))
        }

        // Ending lost mode needs the account password again, and an authenticator code where the
        // account has MFA, so a thief holding a signed-in device cannot cancel it.
        ("POST", ["devices", id, "found"]) => {
            let Some((device, access)) = mine(h, auth, id).await? else { return not_found() };
            if !matches!(access, Access::Owner | Access::FleetAdmin) {
                return detail(403, "only the device owner can end lost mode");
            }
            if !device.lost {
                return detail(409, "this device is not marked lost");
            }
            if !allow(h, &format!("edr:found:{}", auth.subject), FOUND_ATTEMPTS, FOUND_WINDOW_S).await? {
                return detail(429, "too many attempts; try again later");
            }
            if let Some(denied) = step_up(h, &auth.subject, body).await? {
                audit(h, &device.id, &auth.subject, "found_refused", "lost mode end refused: step-up failed").await?;
                return Ok(denied);
            }
            h.db().run("UPDATE edr_devices SET lost = 0, lost_since = NULL WHERE id = ?", &[t(device.id.as_str())]).await?;
            h.db().run("DELETE FROM edr_locations WHERE device_id = ?", &[t(device.id.as_str())]).await?;
            audit(h, &device.id, &auth.subject, "lost_off", "lost mode ended; positions deleted").await?;
            json(200, &obj([("lost", Val::Bool(false))]))
        }

        // Owner allows a family member locate and/or scream on this device (safeguard 4). Only
        // someone in a family circle with the owner can be added.
        ("PUT", ["devices", id, "shares", member]) => {
            let Some((device, access)) = mine(h, auth, id).await? else { return not_found() };
            if access != Access::Owner {
                return detail(403, "only the device owner can share it");
            }
            let member = basyrix_http::hono::param(js, member);
            let related = h
                .db()
                .first(
                    "SELECT 1 AS ok FROM family_members m JOIN family_members o ON o.circle_id = m.circle_id WHERE m.subject = ? AND o.subject = ?",
                    &[t(member.as_str()), t(auth.subject.as_str())],
                )
                .await
                .unwrap_or(None);
            if related.is_none() || member == auth.subject {
                return detail(404, "that person is not in a family circle with you");
            }
            let locate = body.get("locate") == Some(&Val::Bool(true));
            let scream = body.get("scream") == Some(&Val::Bool(true));
            if !locate && !scream {
                h.db()
                    .run("DELETE FROM edr_device_shares WHERE device_id = ? AND subject = ?", &[t(device.id.as_str()), t(member.as_str())])
                    .await?;
            } else {
                h.db()
                    .run(
                        "INSERT INTO edr_device_shares (device_id, subject, can_locate, can_scream, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(device_id, subject) DO UPDATE SET can_locate = excluded.can_locate, can_scream = excluded.can_scream",
                        &[t(device.id.as_str()), t(member.as_str()), n(f64::from(u8::from(locate))), n(f64::from(u8::from(scream))), t(js.now_iso())],
                    )
                    .await?;
            }
            audit(h, &device.id, &auth.subject, "share_changed", &format!("{member}: locate={locate} scream={scream}")).await?;
            json(200, &obj([("subject", s(member)), ("locate", Val::Bool(locate)), ("scream", Val::Bool(scream))]))
        }

        _ => Ok(Reply::not_found()),
    }
}

async fn mine<H: Host>(h: &H, auth: &AuthContext, raw_id: &str) -> Result<Option<(Device, Access)>, Fault> {
    let id = basyrix_http::hono::param(h.js(), raw_id);
    let Some(device) = device_by_id(h, &id).await? else { return Ok(None) };
    Ok(access(h, auth, &device).await?.map(|access| (device, access)))
}

/// The latest position, for who may see it: the owner of a personal device; a fleet admin only
/// while the company device is lost; a family member only from a locate they sent in the last hour.
async fn latest_location<H: Host>(h: &H, device: &Device, access: Access) -> Result<Val, Fault> {
    let row = match access {
        Access::Owner => {
            h.db()
                .first(
                    "SELECT * FROM edr_locations WHERE device_id = ? ORDER BY recorded_at DESC, id DESC LIMIT 1",
                    &[t(device.id.as_str())],
                )
                .await?
        }
        Access::FleetAdmin if device.lost => {
            h.db()
                .first(
                    "SELECT * FROM edr_locations WHERE device_id = ? ORDER BY recorded_at DESC, id DESC LIMIT 1",
                    &[t(device.id.as_str())],
                )
                .await?
        }
        _ => None,
    };
    Ok(row.as_ref().map_or(Val::Null, location_view))
}

#[allow(clippy::too_many_arguments)]
async fn insert_device<H: Host>(
    h: &H,
    tenant_id: &str,
    owner_kind: &str,
    owner: &str,
    enrolled_by: &str,
    enrollment_id: Option<&str>,
    name: &str,
    platform: &str,
    notice_accepted_at: Option<&str>,
) -> Result<(String, String), Fault> {
    let js = h.js();
    let id = js.random_uuid();
    // 256 bits, shown once (docs/shield-edr.md, "Device registry").
    let token = format!("sdt_{}", base64url(&js.random_bytes(32)));
    let hash = sha256_hex(h, &token).await?;
    h.db()
        .run(
            "INSERT INTO edr_devices (id, tenant_id, owner_kind, owner, enrolled_by, enrollment_id, name, platform, token_hash, notice_accepted_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                t(id.as_str()),
                t(tenant_id),
                t(owner_kind),
                t(owner),
                t(enrolled_by),
                opt(enrollment_id),
                t(name),
                t(platform),
                t(hash),
                opt(notice_accepted_at),
                t(js.now_iso()),
            ],
        )
        .await?;
    Ok((id, token))
}

async fn remove_device<H: Host>(h: &H, device_id: &str, actor: &str, why: &str) -> Result<(), Fault> {
    let js = h.js();
    // The token hash is replaced so the old token can never match again; the row stays for the log.
    let dead = format!("removed:{}", js.random_uuid());
    h.db()
        .run("UPDATE edr_devices SET removed_at = ?, token_hash = ?, lost = 0 WHERE id = ?", &[t(js.now_iso()), t(dead), t(device_id)])
        .await?;
    h.db()
        .run("UPDATE edr_commands SET status = 'cancelled' WHERE device_id = ? AND status IN ('pending', 'delivered')", &[t(device_id)])
        .await?;
    h.db().run("DELETE FROM edr_locations WHERE device_id = ?", &[t(device_id)]).await?;
    h.db().run("DELETE FROM edr_device_shares WHERE device_id = ?", &[t(device_id)]).await?;
    audit(h, device_id, actor, "removed", why).await
}

// ---- step-up -------------------------------------------------------------------------------------

/// Checks the password (and the authenticator code where MFA is on) against the identity store,
/// which this Worker reads but never writes. `Some(reply)` is the refusal.
async fn step_up<H: Host>(h: &H, subject: &str, body: &Val) -> Result<Option<Reply>, Fault> {
    let Some(user) = h.auth_db().first("SELECT * FROM users WHERE id = ?", &[t(subject)]).await? else {
        return Ok(Some(Reply::detail(404, "account not found")));
    };
    let Some(stored) = text(&user, "password_hash").filter(|hash| hash.starts_with("pbkdf2:")) else {
        return Ok(Some(Reply::detail(409, "this account has no password to confirm with; set one with a password reset first")));
    };
    let password = body.str_of("password").filter(|p| !p.is_empty() && p.len() <= 1024);
    let Some(password) = password else { return Ok(Some(Reply::detail(403, "password is incorrect"))) };
    if !verify_password(h, password, &stored).await? {
        return Ok(Some(Reply::detail(403, "password is incorrect")));
    }
    let mfa_on = text(&user, "mfa_enabled_at").is_some_and(|at| !at.is_empty());
    if mfa_on {
        let secret = text(&user, "mfa_secret").unwrap_or_default();
        let code = body.str_of("mfa_code").unwrap_or_default();
        match totp_counter(h, &secret, code).await? {
            Some(counter) => {
                // Single use: the same code cannot end lost mode twice.
                let used = h
                    .db()
                    .execute(
                        "INSERT OR IGNORE INTO edr_totp_used (subject, counter, at) VALUES (?, ?, ?)",
                        &[t(subject), n(counter as f64), t(h.js().now_iso())],
                    )
                    .await?;
                if used == 0 {
                    return Ok(Some(Reply::detail(401, "that authenticator code was already used; wait for a fresh one")));
                }
            }
            None => return Ok(Some(Reply::detail(401, "an authenticator code is required (mfa_code)"))),
        }
    }
    Ok(None)
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

/// `verifyPassword` in services/shared/auth/crypto.ts: `pbkdf2:<iterations>:<salt hex>:<hash hex>`,
/// PBKDF2-HMAC-SHA-256 chained in rounds of at most 100,000 (`deriveBits`).
pub async fn verify_password<H: Host>(h: &H, password: &str, stored: &str) -> Result<bool, Fault> {
    let parts: Vec<&str> = stored.split(':').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2" {
        return Ok(false);
    }
    let Ok(total) = parts[1].parse::<u32>() else { return Ok(false) };
    let (Some(salt), expected) = (from_hex(parts[2]), parts[3]) else { return Ok(false) };
    if total == 0 || total > MAX_TOTAL_PBKDF2 {
        return Ok(false);
    }
    let mut remaining = total;
    let mut input = password.as_bytes().to_vec();
    while remaining > 0 {
        let round = remaining.min(PBKDF2_ROUND);
        input = h.net().pbkdf2_sha256(&input, &salt, round).await?;
        remaining -= round;
    }
    let actual = basyrix_auth::encoding::to_hex(&input);
    // Always walks the full string.
    let same = actual.len() == expected.len() && actual.bytes().zip(expected.bytes()).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0;
    Ok(same)
}

fn base32_decode(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits: u32 = 0;
    let mut count = 0;
    let mut out = Vec::new();
    for c in text.trim_end_matches('=').bytes() {
        let value = ALPHABET.iter().position(|a| *a == c.to_ascii_uppercase())? as u32;
        bits = (bits << 5) | value;
        count += 5;
        if count >= 8 {
            out.push((bits >> (count - 8)) as u8);
            count -= 8;
        }
    }
    Some(out)
}

/// RFC 6238 (30 s, 6 digits, HMAC-SHA-1), one step either side, as auth-api accepts codes.
async fn totp_counter<H: Host>(h: &H, secret: &str, code: &str) -> Result<Option<u64>, Fault> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let Some(key) = base32_decode(secret).filter(|k| !k.is_empty()) else { return Ok(None) };
    let now = (h.js().now_ms() / 1000.0 / 30.0).floor() as u64;
    for counter in [now.saturating_sub(1), now, now + 1] {
        let mac = h.net().hmac_sha1(&key, &counter.to_be_bytes()).await?;
        let offset = usize::from(mac[19] & 0x0f);
        let binary = (u32::from(mac[offset]) & 0x7f) << 24
            | u32::from(mac[offset + 1]) << 16
            | u32::from(mac[offset + 2]) << 8
            | u32::from(mac[offset + 3]);
        if format!("{:06}", binary % 1_000_000) == code {
            return Ok(Some(counter));
        }
    }
    Ok(None)
}

// ---- agent channel -------------------------------------------------------------------------------

pub struct AgentCall<'a> {
    pub method: &'a str,
    /// The path segments after `/spyshield/agent`.
    pub segments: &'a [&'a str],
    pub token: Option<&'a str>,
    pub enrollment_code: Option<&'a str>,
    pub body: Val,
    pub country: Option<&'a str>,
}

/// `/spyshield/agent/*`. Authenticated by device token only.
pub async fn agent<H: Host>(h: &H, call: &AgentCall<'_>, after: &mut Vec<After>) -> Result<Reply, Fault> {
    ensure_edr_schema(h).await?;
    let js = h.js();
    let body = &call.body;

    // Shield for Business: a company machine enrols with the organisation's enrollment code, after
    // the person at the device has read and accepted the notice naming what the organisation can do.
    if let ("POST", ["enroll"]) = (call.method, call.segments) {
        let Some(code) = call.enrollment_code.filter(|c| !c.is_empty()) else {
            return detail(401, "an enrollment code is required (x-spyshield-enrollment)");
        };
        let Some(enrollment) = enrollment_by_code(h, code).await? else {
            return detail(401, "unknown or revoked enrollment code");
        };
        if !allow(h, &format!("edr:enroll:{}", enrollment.id), 60.0, 3600.0).await? {
            return detail(429, "too many enrolments for this code, try again later");
        }
        if body.get("notice_accepted") != Some(&Val::Bool(true)) {
            return detail(400, "the person at the device must accept the organisation notice (notice_accepted: true)");
        }
        let Some(name) = clean(body.get("name"), NAME_MAX) else {
            return detail(400, &format!("name is required (1 to {NAME_MAX} characters)"));
        };
        let Some(platform) = body.str_of("platform").filter(|p| PLATFORMS.contains(p)) else {
            return detail(400, "platform must be one of android, windows, macos, linux");
        };
        let now = js.now_iso();
        let (id, token) = insert_device(
            h,
            &enrollment.tenant_id,
            "tenant",
            &enrollment.tenant_id,
            &format!("enrollment:{}", enrollment.id),
            Some(&enrollment.id),
            &name,
            platform,
            Some(&now),
        )
        .await?;
        audit(
            h,
            &id,
            &format!("enrollment:{}", enrollment.id),
            "registered",
            &format!("{platform} company device \"{name}\" enrolled; notice accepted on the device"),
        )
        .await?;
        return json(
            201,
            &obj([
                ("id", s(id)),
                ("token", s(token)),
                ("organisation", s(&enrollment.label)),
                ("notice", s(business_notice(&enrollment.label))),
                ("poll_seconds", num(POLL_NORMAL)),
            ]),
        );
    }

    let Some(token) = call.token.filter(|t| t.starts_with("sdt_")) else {
        return detail(401, "device token required (x-shield-device)");
    };
    let Some(device) = device_by_token(h, token).await? else {
        return detail(401, "unknown or removed device");
    };
    if !allow(h, &format!("edr:agent:{}", device.id), 600.0, 3600.0).await? {
        return detail(429, "too many requests from this device");
    }

    match (call.method, call.segments) {
        ("POST", ["checkin"]) => {
            let capabilities: Vec<String> =
                body.arr_of("capabilities").iter().filter_map(Val::as_str).filter(|c| KINDS.contains(c)).map(str::to_owned).fold(
                    Vec::new(),
                    |mut acc, c| {
                        if !acc.contains(&c) {
                            acc.push(c);
                        }
                        acc
                    },
                );
            let version = clean(body.get("agent_version"), 32);
            let os = clean(body.get("os_version"), 64);
            let battery = finite(body.get("battery"), 0.0, 100.0);
            let network = clean(body.get("network"), 32);
            h.db()
                .run(
                    "UPDATE edr_devices SET capabilities_json = ?, agent_version = ?, os_version = ?, battery = ?, network = ?, last_seen_at = ? WHERE id = ?",
                    &[
                        t(strs(capabilities.iter().cloned()).to_json()),
                        opt(version.as_deref()),
                        opt(os.as_deref()),
                        battery.map_or_else(null, |b| n(b.round())),
                        opt(network.as_deref()),
                        t(js.now_iso()),
                        t(device.id.as_str()),
                    ],
                )
                .await?;
            // The device reports what it observed: isolation it is enforcing, for example after a
            // local release. The flag follows the device, which is the only thing that knows.
            if let Some(Val::Bool(isolated)) = body.get("isolated") {
                if *isolated != device.isolated {
                    h.db()
                        .run(
                            "UPDATE edr_devices SET isolated = ? WHERE id = ?",
                            &[n(f64::from(u8::from(*isolated))), t(device.id.as_str())],
                        )
                        .await?;
                    audit(
                        h,
                        &device.id,
                        "device",
                        if *isolated { "isolation_reported" } else { "isolation_ended_on_device" },
                        "reported by the agent",
                    )
                    .await?;
                }
            }
            expire_commands(h, &device.id).await?;
            let pending = h
                .db()
                .all(
                    "SELECT * FROM edr_commands WHERE device_id = ? AND status = 'pending' ORDER BY created_at, id",
                    &[t(device.id.as_str())],
                )
                .await?;
            let mut commands = Vec::new();
            for row in &pending {
                let id = text(row, "id").unwrap_or_default();
                // Single use: only the check-in that flips it to delivered gets it.
                let flipped = h
                    .db()
                    .execute(
                        "UPDATE edr_commands SET status = 'delivered', delivered_at = ? WHERE id = ? AND status = 'pending'",
                        &[t(js.now_iso()), t(id.as_str())],
                    )
                    .await?;
                if flipped == 0 {
                    continue;
                }
                let payload = text(row, "payload_json").and_then(|raw| Val::parse(&raw)).unwrap_or_else(|| Val::Obj(Vec::new()));
                let kind = text(row, "kind").unwrap_or_default();
                audit(h, &device.id, "device", "command_delivered", &format!("{kind} {id}")).await?;
                commands.push(
                    Builder::new()
                        .put("id", s(id))
                        .put("kind", s(kind))
                        .put("issued_by", cell(row, "issued_label"))
                        .put("issued_at", cell(row, "created_at"))
                        .opt("message", payload.get("message").cloned())
                        .opt("release_check", payload.get("release_check").cloned())
                        .done(),
                );
            }
            let busy = device.lost || !commands.is_empty();
            json(
                200,
                &obj([
                    ("device_id", s(&device.id)),
                    ("name", s(&device.name)),
                    ("ownership", s(if device.company() { "organisation" } else { "personal" })),
                    ("lost", Val::Bool(device.lost)),
                    ("poll_seconds", num(if busy { POLL_FAST } else { POLL_NORMAL })),
                    ("commands", Val::Arr(commands)),
                ]),
            )
        }

        ("POST", ["commands", id, "result"]) => {
            let id = basyrix_http::hono::param(js, id);
            let Some(row) =
                h.db().first("SELECT * FROM edr_commands WHERE id = ? AND device_id = ?", &[t(id.as_str()), t(device.id.as_str())]).await?
            else {
                return detail(404, "command not found");
            };
            if text(&row, "status").as_deref() != Some("delivered") {
                return detail(409, "a result for this command was already reported, or it was never delivered");
            }
            let kind = text(&row, "kind").unwrap_or_default();
            let ok = body.get("ok") == Some(&Val::Bool(true));
            let note = clean(body.get("detail"), RESULT_DETAIL_MAX);
            let mut result = Builder::new().put("ok", Val::Bool(ok)).opt("detail", note.clone().map(s));
            if kind == "scan" && ok {
                result = result.put("scan", scan_result(h, &device, body.get("scan"), call.country, after).await?);
            }
            let flipped = h
                .db()
                .execute(
                    "UPDATE edr_commands SET status = ?, completed_at = ?, result_json = ? WHERE id = ? AND status = 'delivered'",
                    &[t(if ok { "done" } else { "failed" }), t(js.now_iso()), t(result.done().to_json()), t(id.as_str())],
                )
                .await?;
            if flipped == 0 {
                return detail(409, "a result for this command was already reported, or it was never delivered");
            }
            if ok && kind == "isolate" {
                h.db().run("UPDATE edr_devices SET isolated = 1 WHERE id = ?", &[t(device.id.as_str())]).await?;
            }
            if ok && kind == "release" {
                h.db().run("UPDATE edr_devices SET isolated = 0 WHERE id = ?", &[t(device.id.as_str())]).await?;
            }
            let outcome = if ok { "done" } else { "failed" };
            audit(
                h,
                &device.id,
                "device",
                "command_result",
                &format!("{kind} {id} {outcome}{}", note.map(|n| format!(": {n}")).unwrap_or_default()),
            )
            .await?;
            json(200, &obj([("recorded", Val::Bool(true))]))
        }

        // Only while a locate is out (delivered, not yet answered) or lost mode is on (safeguard 5).
        ("POST", ["location"]) => {
            let locate = h
                .db()
                .first(
                    "SELECT id FROM edr_commands WHERE device_id = ? AND kind = 'locate' AND status = 'delivered' ORDER BY created_at DESC LIMIT 1",
                    &[t(device.id.as_str())],
                )
                .await?;
            if locate.is_none() && !device.lost {
                return detail(409, "location is accepted only while a locate is pending or lost mode is on");
            }
            let (Some(lat), Some(lon)) = (finite(body.get("lat"), -90.0, 90.0), finite(body.get("lon"), -180.0, 180.0)) else {
                return detail(400, "lat and lon are required");
            };
            let accuracy = finite(body.get("accuracy"), 0.0, 1_000_000.0);
            // Not `unwrap_or`: any other string is "os" too.
            #[allow(clippy::manual_unwrap_or)]
            let source = match body.str_of("source") {
                Some(src @ ("gps" | "network" | "os" | "ip")) => src,
                _ => "os",
            };
            h.db()
                .run(
                    "INSERT INTO edr_locations (id, device_id, command_id, lat, lon, accuracy, source, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    &[
                        t(js.random_uuid()),
                        t(device.id.as_str()),
                        opt(locate.as_ref().and_then(|row| text(row, "id")).as_deref()),
                        n(lat),
                        n(lon),
                        accuracy.map_or_else(null, n),
                        t(source),
                        t(js.now_iso()),
                    ],
                )
                .await?;
            trim_locations(h, &device).await?;
            json(200, &obj([("recorded", Val::Bool(true))]))
        }

        // The person at the device uninstalled the agent. It shows in the owner's log (safeguard 2).
        ("POST", ["uninstall"]) => {
            remove_device(h, &device.id, "device", "agent uninstalled on the device").await?;
            json(200, &obj([("removed", Val::Bool(true))]))
        }

        _ => Ok(Reply::not_found()),
    }
}

/// The text a company device shows before enrolment, and keeps available afterwards.
pub fn business_notice(organisation: &str) -> String {
    format!(
        "{organisation} manages this device with Basyrix Shield. While the agent runs, an icon is always visible and every command sent to this device is listed on it. {organisation} can ask this device for its location, sound an alarm, lock it with a message, cut it off from the network except for Shield, end that isolation, and scan it for known spyware and malware. Its location is shown to {organisation} only while the device is marked lost. {organisation} cannot read your files, messages or screen, run programs, or wipe the device through Shield."
    )
}

/// A `scan` command's result: the artifacts the agent collected, matched like any other scan.
async fn scan_result<H: Host>(
    h: &H,
    device: &Device,
    raw: Option<&Val>,
    country: Option<&str>,
    after: &mut Vec<After>,
) -> Result<Val, Fault> {
    let artifacts = raw.and_then(|r| r.get("artifacts")).cloned().unwrap_or_else(|| Val::Obj(Vec::new()));
    let os = device.os_version.clone().map_or(Val::Null, s);
    // Detection is platform-aware only in remediation text; android is the closest submission
    // shape, and the platform is set back to the device's own below.
    let submission_body = obj([
        ("platform", s("android")),
        ("source", s("android_app")),
        ("device", obj([("os_version", os), ("label", s(&device.name))])),
        ("artifacts", artifacts),
    ]);
    let Ok(mut submission) = parse_submission(&submission_body) else { return Ok(Val::Null) };
    submission.platform = device.platform.clone();
    let index = load_index(h).await?;
    let extra = match_malware(h, &submission.artifacts).await?;
    let result = crate::detect::detect(h.js(), &submission, &index, extra);
    let subject = if device.company() { format!("device:{}", device.id) } else { device.owner.clone() };
    let scan = save_scan(
        h,
        NewScan { tenant_id: &device.tenant_id, subject: &subject, submission: &submission, result: &result, country, enrollment_id: None },
    )
    .await?;
    // Company devices: detections go to SecOps through the existing ingest key path.
    if device.company() && (scan.verdict == "compromised" || scan.verdict == "suspicious") {
        after.push(After::Secops(scan.clone()));
    }
    Ok(obj([
        ("scan_id", s(&scan.id)),
        ("verdict", s(&scan.verdict)),
        ("findings", num(result.findings.len() as f64)),
        ("summary", s(&result.summary)),
    ]))
}

/// Account deletion removes the person's devices, tokens, commands, logs and shares (safeguard 10).
/// Returns how many devices were removed.
pub async fn delete_edr_data<H: Host>(h: &H, subject: &str) -> Result<usize, Fault> {
    ensure_edr_schema(h).await?;
    let rows = h.db().all("SELECT id FROM edr_devices WHERE owner_kind = 'person' AND owner = ?", &[t(subject)]).await?;
    for row in &rows {
        let id = text(row, "id").unwrap_or_default();
        for sql in [
            "DELETE FROM edr_commands WHERE device_id = ?",
            "DELETE FROM edr_command_log WHERE device_id = ?",
            "DELETE FROM edr_device_shares WHERE device_id = ?",
            "DELETE FROM edr_locations WHERE device_id = ?",
            "DELETE FROM edr_devices WHERE id = ?",
        ] {
            h.db().run(sql, &[t(id.as_str())]).await?;
        }
    }
    h.db().run("DELETE FROM edr_device_shares WHERE subject = ?", &[t(subject)]).await?;
    h.db().run("DELETE FROM edr_totp_used WHERE subject = ?", &[t(subject)]).await?;
    h.db()
        .run("DELETE FROM rate_limits WHERE key = ? OR key = ?", &[t(format!("edr:register:{subject}")), t(format!("edr:found:{subject}"))])
        .await?;
    Ok(rows.len())
}
