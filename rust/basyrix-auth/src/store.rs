//! Reads of the shared identity store (the `auth` D1 database), plus the one write the auth
//! path makes: the best-effort `last_used_at` stamp on an API key.
//!
//! A port of `getSession`, `getUserById`, `getApiKeyByHash` and `touchApiKey` from
//! `services/shared/auth/store.ts`, with one deliberate difference: **this code never migrates
//! the auth database.** The TypeScript functions call `ensureSchema` first, so any consumer
//! Worker can create or alter auth tables on a cold start. auth-api owns that schema and always
//! deploys with it; a Rust consumer only reads. The visible consequence is confined to a
//! database auth-api has never touched, where TypeScript would create empty tables and answer
//! 401 and this code fails the query and answers 500.

use basyrix_http::{Bind, Db, Fault, Object, Raw, Runtime};

pub struct Session {
    pub user_id: Option<String>,
    pub tenant_id: Option<String>,
    pub expires_at: Option<String>,
    /// `revoked_at` is set (JavaScript truthiness: a non-empty string).
    pub revoked: bool,
    pub signed_token: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserStatus {
    Active,
    Pending,
    Disabled,
}

pub struct User {
    pub id: String,
    pub tenant_id: String,
    pub roles: Vec<String>,
    pub status: UserStatus,
}

pub struct ApiKey {
    pub id: String,
    pub tenant_id: String,
    pub label: String,
    pub roles: Vec<String>,
    pub revoked: bool,
    pub created_by_user_id: Option<String>,
    /// `None` means not scoped: a legacy key whose reach is its stored roles.
    pub scopes: Option<Vec<String>>,
    pub expires_at: Option<String>,
}

fn text(row: &Object, column: &str) -> Option<String> {
    row.get(column).and_then(Raw::decode_string)
}

fn truthy(row: &Object, column: &str) -> bool {
    row.get(column).is_some_and(Raw::is_truthy)
}

/// A column the schema declares `NOT NULL` and every reader dereferences.
fn required(row: &Object, table: &str, column: &str) -> Result<String, Fault> {
    text(row, column).ok_or_else(|| Fault::new(format!("{table}.{column} is not text")))
}

/// `JSON.parse(text)` as an array of strings. The TypeScript casts without checking; rows are
/// only ever written by auth-api as arrays of strings, and anything else is treated as a fault.
fn string_list<R: Runtime>(rt: &R, source: &str, what: &str) -> Result<Vec<String>, Fault> {
    let normalised = rt.json_normalize(source).ok_or_else(|| Fault::new(format!("{what} is not JSON")))?;
    serde_json::from_str::<Vec<String>>(normalised.as_str()).map_err(|_| Fault::new(format!("{what} is not an array of strings")))
}

pub async fn get_session<D: Db, R: Runtime>(db: &D, rt: &R, id: &str) -> Result<Option<Session>, Fault> {
    let Some(row) = db.first("SELECT * FROM sessions WHERE id = ?", &[Bind::text(id)]).await? else { return Ok(None) };
    // getSession parses the roles column even though no reader on this path uses it; a row it
    // cannot parse fails the request there, so it fails here.
    let roles = required(&row, "sessions", "roles")?;
    rt.json_normalize(&roles).ok_or_else(|| Fault::new("sessions.roles is not JSON"))?;
    Ok(Some(Session {
        user_id: text(&row, "user_id"),
        tenant_id: text(&row, "tenant_id"),
        expires_at: text(&row, "expires_at"),
        revoked: truthy(&row, "revoked_at"),
        signed_token: text(&row, "signed_token").filter(|token| !token.is_empty()),
    }))
}

pub async fn get_user_by_id<D: Db, R: Runtime>(db: &D, rt: &R, id: &str) -> Result<Option<User>, Fault> {
    parse_user(rt, db.first("SELECT * FROM users WHERE id = ?", &[Bind::text(id)]).await?)
}

/// `getUserBySessionId`: the user a session row belongs to, so both rows cost one round trip.
pub async fn get_user_by_session_id<D: Db, R: Runtime>(db: &D, rt: &R, session_id: &str) -> Result<Option<User>, Fault> {
    let sql = "SELECT * FROM users WHERE id = (SELECT user_id FROM sessions WHERE id = ?)";
    parse_user(rt, db.first(sql, &[Bind::text(session_id)]).await?)
}

fn parse_user<R: Runtime>(rt: &R, row: Option<Object>) -> Result<Option<User>, Fault> {
    let Some(row) = row else { return Ok(None) };
    Ok(Some(User {
        id: required(&row, "users", "id")?,
        tenant_id: required(&row, "users", "tenant_id")?,
        roles: string_list(rt, &required(&row, "users", "roles")?, "users.roles")?,
        // parseStatus: anything that is not pending or disabled is active.
        status: match text(&row, "status").as_deref() {
            Some("pending") => UserStatus::Pending,
            Some("disabled") => UserStatus::Disabled,
            _ => UserStatus::Active,
        },
    }))
}

pub async fn get_api_key_by_hash<D: Db, R: Runtime>(db: &D, rt: &R, hash: &str) -> Result<Option<ApiKey>, Fault> {
    let Some(row) = db.first("SELECT * FROM api_keys WHERE key_hash = ?", &[Bind::text(hash)]).await? else { return Ok(None) };
    let scopes = match text(&row, "scopes").filter(|scopes| !scopes.is_empty()) {
        Some(scopes) => Some(string_list(rt, &scopes, "api_keys.scopes")?),
        None => None,
    };
    Ok(Some(ApiKey {
        id: required(&row, "api_keys", "id")?,
        tenant_id: required(&row, "api_keys", "tenant_id")?,
        label: required(&row, "api_keys", "label")?,
        roles: string_list(rt, &required(&row, "api_keys", "roles")?, "api_keys.roles")?,
        revoked: truthy(&row, "revoked_at"),
        created_by_user_id: text(&row, "created_by_user_id").filter(|owner| !owner.is_empty()),
        scopes,
        // `expires_at ?? null`: an empty string is still a (never valid) expiry.
        expires_at: text(&row, "expires_at"),
    }))
}

/// Best-effort last-seen stamp. The caller ignores a failure: it must never reject a valid key.
pub async fn touch_api_key<D: Db, R: Runtime>(db: &D, rt: &R, id: &str) -> Result<(), Fault> {
    db.run("UPDATE api_keys SET last_used_at = ? WHERE id = ?", &[Bind::text(rt.now_iso()), Bind::text(id)]).await
}
