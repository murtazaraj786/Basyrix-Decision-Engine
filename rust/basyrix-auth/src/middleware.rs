//! The shared authentication entry point: a port of `authenticate` from
//! `services/shared/auth/middleware.ts`.
//!
//! A session cookie is tried first, then an `X-Api-Key` or `Authorization: Bearer` header, and a
//! request that presents neither resolves to the least-privilege `guest` identity. A credential
//! that is presented but wrong is always rejected: the guest fallback never rescues it. Every
//! status code and `detail` string below is part of the contract with the web apps, the Android
//! app and API-key customers, and the checks run in the same order as the TypeScript.

use basyrix_http::text::{is_js_line_terminator, is_js_whitespace, js_trim};
use basyrix_http::{Db, Fault, Reply, Runtime};
use futures_util::future::join;

use crate::keys::{token_key_configured, token_keys, TokenEnv};
use crate::permissions::{grants_for_roles, intersect_grants};
use crate::store::{get_api_key_by_hash, get_session, get_user_by_id, touch_api_key, UserStatus};
use crate::token::{verify_session_cookie, Crypto};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Session,
    ApiKey,
    Guest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthContext {
    pub tenant_id: String,
    pub roles: Vec<String>,
    pub subject: String,
    pub correlation_id: String,
    pub kind: Kind,
    /// Set only for a scoped API key, already clamped to the owner's current roles. When present
    /// it narrows `roles` further (see `require_surface_access`).
    pub grants: Option<Vec<String>>,
}

/// The request headers authentication reads, as `headers.get(name)` returns them.
#[derive(Clone, Copy, Debug, Default)]
pub struct Credentials<'a> {
    pub cookie: Option<&'a str>,
    pub x_api_key: Option<&'a str>,
    pub authorization: Option<&'a str>,
    pub correlation_id: Option<&'a str>,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Identity(AuthContext),
    Rejected(Reply),
}

fn rejected(status: u16, detail: &str) -> Result<Outcome, Fault> {
    Ok(Outcome::Rejected(Reply::detail(status, detail)))
}

/// The `session` cookie's value. `Some("")` means presented but malformed, which is rejected
/// rather than resolved to guest.
fn session_cookie<R: Runtime>(rt: &R, header: Option<&str>) -> Option<String> {
    let header = header.filter(|h| !h.is_empty())?;
    let pair = header.split(';').map(js_trim).find(|part| part.starts_with("session="))?;
    Some(rt.decode_uri_component(&pair["session=".len()..]).unwrap_or_default())
}

/// The API key a request presents. `Some("")` means a header was sent without a usable key.
fn bearer_or_api_key(x_api_key: Option<&str>, authorization: Option<&str>) -> Option<String> {
    if let Some(explicit) = x_api_key {
        return Some(explicit.to_owned());
    }
    let authorization = authorization?;
    // /^bearer\s+(.+)$/i, then trim(). The scheme is ASCII, so ASCII case folding is exact.
    let scheme_matches = authorization.get(..6).is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"));
    let after_scheme = if scheme_matches { &authorization[6..] } else { return Some(String::new()) };
    let token = after_scheme.trim_start_matches(is_js_whitespace);
    // No whitespace after the scheme, nothing after the whitespace, or a line terminator in the
    // token (which `.` does not match): no match, or a match that trims to nothing.
    if token.len() == after_scheme.len() || token.is_empty() || token.chars().any(is_js_line_terminator) {
        return Some(String::new());
    }
    Some(js_trim(token).to_owned())
}

pub async fn authenticate<D: Db, C: Crypto, R: Runtime>(
    db: &D,
    crypto: &C,
    rt: &R,
    env: &TokenEnv,
    credentials: Credentials<'_>,
) -> Result<Outcome, Fault> {
    let correlation_id = credentials.correlation_id.map_or_else(|| rt.random_uuid(), str::to_owned);
    let configured = token_key_configured(env);
    let cookie = session_cookie(rt, credentials.cookie);

    if let Some(cookie) = cookie {
        // A presented cookie on a Worker with no verification key is a server misconfiguration,
        // not an anonymous visitor. Fail loudly instead of treating every user as a guest.
        if !configured {
            return rejected(500, "server is not configured for auth (missing JWT_SIGNING_SECRET or ML-DSA keys)");
        }
        // The primary key first; during a rotation the overlap key too. A fault on the overlap
        // key is a failed match, never an error: only the primary key's faults are the Worker's.
        let mut verified = None;
        for (index, key) in token_keys(env)?.iter().enumerate() {
            let result = verify_session_cookie(db, crypto, rt, &cookie, key).await;
            match (index, result) {
                (_, Ok(Some(claims))) => {
                    verified = Some(claims);
                    break;
                }
                (0, Err(fault)) => return Err(fault),
                _ => {}
            }
        }
        let Some(claims) = verified else {
            return rejected(401, "session expired or invalid");
        };
        // Independent reads, sent to D1 together; both are still checked, in the same order.
        let (session, user) = join(get_session(db, rt, &claims.sid), get_user_by_id(db, rt, &claims.sub)).await;
        let (session, user) = (session?, user?);
        let Some(session) = session.filter(|s| !s.revoked) else { return rejected(401, "session revoked") };
        if session.user_id.as_deref() != Some(claims.sub.as_str())
            || session.tenant_id.as_deref() != Some(claims.tenant_id.as_str())
            || user.as_ref().is_some_and(|u| Some(u.tenant_id.as_str()) != session.tenant_id.as_deref())
        {
            return rejected(401, "session identity mismatch");
        }
        // The stored row is authoritative: a forged long-lived token cannot outlive its session.
        let expiry = session.expires_at.as_deref().map_or(f64::NAN, |text| rt.parse_date(text));
        if !expiry.is_finite() || expiry <= rt.now_ms() {
            return rejected(401, "session expired");
        }
        // Re-read on every request, so pending or disabled accounts and role changes apply at once.
        let Some(user) = user else { return rejected(401, "session user no longer exists") };
        // A pending account signs in as the `pending` role only (see middleware.ts).
        let roles = match user.status {
            UserStatus::Active => user.roles,
            UserStatus::Pending => vec!["pending".to_string()],
            UserStatus::Disabled => return rejected(403, "account disabled"),
        };
        return Ok(Outcome::Identity(AuthContext {
            tenant_id: user.tenant_id,
            roles,
            subject: user.id,
            correlation_id,
            kind: Kind::Session,
            grants: None,
        }));
    }

    if let Some(api_key) = bearer_or_api_key(credentials.x_api_key, credentials.authorization) {
        if api_key.is_empty() {
            return rejected(401, "unauthorized");
        }
        let hash = crypto.sha256_hex(&api_key).await?;
        let Some(record) = get_api_key_by_hash(db, rt, &hash).await?.filter(|r| !r.revoked) else {
            return rejected(401, "unauthorized");
        };
        if let Some(expires_at) = &record.expires_at {
            let expiry = rt.parse_date(expires_at);
            if !expiry.is_finite() || expiry <= rt.now_ms() {
                return rejected(401, "api key expired");
            }
        }
        // A key must never out-rank or out-live the person who minted it: re-read the owner and
        // clamp the key to the owner's current grants. Keys from before ownership was tracked
        // have no owner and fall back to their stored roles.
        let mut roles = record.roles;
        let mut grants = record.scopes;
        if let Some(owner_id) = &record.created_by_user_id {
            let Some(owner) = get_user_by_id(db, rt, owner_id)
                .await?
                .filter(|owner| owner.status == UserStatus::Active && owner.tenant_id == record.tenant_id)
            else {
                return rejected(401, "unauthorized");
            };
            let ceiling = grants_for_roles(&owner.roles);
            let clamped = intersect_grants(&grants.unwrap_or_else(|| grants_for_roles(&roles)), &ceiling);
            if clamped.is_empty() {
                return rejected(401, "unauthorized");
            }
            roles = owner.roles;
            grants = Some(clamped);
        }
        // Awaited, with the failure discarded: a write error must not reject a valid key.
        let _ = touch_api_key(db, rt, &record.id).await;
        return Ok(Outcome::Identity(AuthContext {
            tenant_id: record.tenant_id,
            roles,
            grants,
            subject: format!("api-key:{}", record.label),
            correlation_id,
            kind: Kind::ApiKey,
        }));
    }

    // No credential at all. Any x-tenant-id header is ignored: an anonymous caller must not be
    // able to name the tenant they are read-scoped to.
    Ok(Outcome::Identity(AuthContext {
        tenant_id: "guest".to_owned(),
        roles: vec!["guest".to_owned()],
        subject: "guest".to_owned(),
        correlation_id,
        kind: Kind::Guest,
        grants: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use basyrix_http::testing::TestRuntime;

    #[test]
    fn cookie_parsing() {
        let rt = TestRuntime::new();
        let cookie = |header| session_cookie(&rt, Some(header));
        assert_eq!(cookie("session=abc").as_deref(), Some("abc"));
        assert_eq!(cookie("theme=dark; session=a%20b ;x=1").as_deref(), Some("a b"));
        assert_eq!(cookie("a=b;session=one; session=two").as_deref(), Some("one"));
        assert_eq!(cookie("session=").as_deref(), Some(""));
        assert_eq!(cookie("session=%E0%A4%A").as_deref(), Some(""));
        assert_eq!(cookie("theme=dark"), None);
        assert_eq!(cookie("Session=abc"), None);
        assert_eq!(cookie("xsession=abc"), None);
        assert_eq!(cookie(""), None);
        assert_eq!(session_cookie(&rt, None), None);
    }

    #[test]
    fn api_key_header_parsing() {
        let key = |x, a| bearer_or_api_key(x, a);
        assert_eq!(key(Some("k"), Some("Bearer other")).as_deref(), Some("k"));
        assert_eq!(key(Some(""), Some("Bearer other")).as_deref(), Some(""));
        assert_eq!(key(None, Some("Bearer abc")).as_deref(), Some("abc"));
        assert_eq!(key(None, Some("bEaReR \t abc  ")).as_deref(), Some("abc"));
        assert_eq!(key(None, Some("Bearer a b")).as_deref(), Some("a b"));
        for unusable in ["", "Bearer", "Bearer ", "Bearer   ", "Bearerabc", "Basic abc", "Bear", " Bearer abc", "Bearer a\u{2028}b"] {
            assert_eq!(key(None, Some(unusable)).as_deref(), Some(""), "{unusable:?}");
        }
        assert_eq!(key(None, None), None);
    }
}
