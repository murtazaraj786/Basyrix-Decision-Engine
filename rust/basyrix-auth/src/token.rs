//! Session token verification: a port of `verifySession` (crypto.ts) and `verifySessionCookie`
//! (session-token.ts). Signing is not ported; only auth-api issues sessions.
//!
//! No primitive is implemented here. Signature checks and digests go through [`Crypto`], which a
//! Worker backs with Web Crypto, the same native code the TypeScript Workers call.

use basyrix_http::text::js_length;
use basyrix_http::{Db, Fault, Runtime};
use futures_util::future::join;
use serde_json::Value;

use crate::encoding::{base64url_decode, text_decode};
use crate::keys::{der, TokenKey, MLDSA87_SIGNATURE_LENGTH};
use crate::store::{get_session, get_user_by_id, get_user_by_session_id, Session, User};

#[allow(async_fn_in_trait)] // Workers are single-threaded: these futures are never sent anywhere.
pub trait Crypto {
    /// Lowercase hex SHA-256 of the UTF-8 bytes of `text` (`hashSecret`).
    async fn sha256_hex(&self, text: &str) -> Result<String, Fault>;
    /// HMAC-SHA-256 verification with the UTF-8 bytes of `secret` as the key.
    async fn hmac_sha256_verify(&self, secret: &str, signature: &[u8], data: &[u8]) -> Result<bool, Fault>;
    /// ML-DSA-87 (FIPS 204, empty context) verification against a DER SPKI public key.
    async fn mldsa87_verify(&self, spki_der: &[u8], signature: &[u8], data: &[u8]) -> Result<bool, Fault>;
}

/// The claims of a verified session token.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionClaims {
    pub sub: String,
    pub tenant_id: String,
    pub roles: Vec<String>,
    pub sid: String,
    pub handle_hash: Option<String>,
    pub exp: f64,
}

/// `validTokenHeader(encoded, "JWT", key)`: the wire format is pinned as well as the primitive.
fn valid_header(encoded: &str, key: &TokenKey) -> bool {
    let Some(bytes) = base64url_decode(encoded) else { return false };
    let Ok(Value::Object(header)) = serde_json::from_str::<Value>(&text_decode(&bytes)) else { return false };
    let text = |name: &str| header.get(name).and_then(Value::as_str);
    let (alg, kid_ok) = match key {
        TokenKey::Hs256 { .. } => ("HS256", true),
        TokenKey::MlDsa87 { kid, .. } => ("ML-DSA-87", text("kid") == Some(kid.as_str())),
    };
    text("alg") == Some(alg) && text("typ") == Some("JWT") && !header.contains_key("crit") && !header.contains_key("b64") && kid_ok
}

/// `verifySession(token, key)`. `Ok(None)` is an invalid or expired token; `Err` is a fault the
/// TypeScript would throw on (an undecodable configured key).
pub async fn verify_session<C: Crypto>(crypto: &C, token: &str, key: &TokenKey, now_ms: f64) -> Result<Option<SessionClaims>, Fault> {
    if js_length(token) > 8192 {
        return Ok(None);
    }
    let parts: Vec<&str> = token.split('.').collect();
    let [header, payload, signature] = parts[..] else { return Ok(None) };
    if !valid_header(header, key) {
        return Ok(None);
    }
    let Some(signature) = base64url_decode(signature) else { return Ok(None) };
    let input = format!("{header}.{payload}");
    let valid = match key {
        TokenKey::Hs256 { secret } => crypto.hmac_sha256_verify(secret, &signature, input.as_bytes()).await?,
        TokenKey::MlDsa87 { public_key, .. } => {
            // The length check comes before the key is decoded, as in verifyMlDsa.
            signature.len() == MLDSA87_SIGNATURE_LENGTH && crypto.mldsa87_verify(&der(public_key)?, &signature, input.as_bytes()).await?
        }
    };
    if !valid {
        return Ok(None);
    }
    let Some(bytes) = base64url_decode(payload) else { return Ok(None) };
    let Ok(Value::Object(claims)) = serde_json::from_str::<Value>(&text_decode(&bytes)) else { return Ok(None) };
    // Shape-checked, not just exp: an MFA token is signed with the same key and must never pass.
    let text = |name: &str| claims.get(name).and_then(Value::as_str).map(str::to_owned);
    let exp = match claims.get("exp") {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        _ => return Ok(None),
    };
    if !exp.is_finite() || exp <= (now_ms / 1000.0).floor() {
        return Ok(None);
    }
    let (Some(sub), Some(tenant_id), Some(sid)) = (text("sub"), text("tenant_id"), text("sid")) else { return Ok(None) };
    let Some(Value::Array(role_values)) = claims.get("roles") else { return Ok(None) };
    let mut roles = Vec::with_capacity(role_values.len());
    for role in role_values {
        match role.as_str() {
            Some(role) => roles.push(role.to_owned()),
            None => return Ok(None),
        }
    }
    Ok(Some(SessionClaims { sub, tenant_id, roles, sid, handle_hash: text("handle_hash"), exp }))
}

/// `/^bxps_([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([0-9a-f]{64})$/`:
/// the session id inside an opaque cookie handle.
fn handle_session_id(cookie: &str) -> Option<&str> {
    let lower_hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let (id, secret) = cookie.strip_prefix("bxps_")?.split_once('.')?;
    let groups: Vec<&str> = id.split('-').collect();
    let shape = groups.len() == 5 && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, len)| group.len() == len && lower_hex(group));
    (shape && secret.len() == 64 && lower_hex(secret)).then_some(id)
}

/// `verifySessionCookie(db, cookie, key)`.
///
/// Under the ML-DSA profile the cookie is an opaque handle: the signed envelope lives in the
/// session row, and the handle is bound to it by a SHA-256 the envelope carries. Knowing a
/// session id is not enough to reconstruct the cookie.
pub async fn verify_session_cookie<D: Db, C: Crypto, R: Runtime>(
    db: &D,
    crypto: &C,
    rt: &R,
    cookie: &str,
    key: &TokenKey,
) -> Result<Option<SessionClaims>, Fault> {
    if matches!(key, TokenKey::Hs256 { .. }) {
        return verify_session(crypto, cookie, key, rt.now_ms()).await;
    }
    // The strict profile never accepts a legacy JWT or a signed envelope presented directly.
    let Some(session_id) = handle_session_id(cookie) else { return Ok(None) };
    let session = get_session(db, rt, session_id).await?;
    claims_for_handle(crypto, rt, cookie, session_id, session.as_ref(), key).await
}

/// The claims a handle proves, given the session row its id names.
async fn claims_for_handle<C: Crypto, R: Runtime>(
    crypto: &C,
    rt: &R,
    cookie: &str,
    session_id: &str,
    session: Option<&Session>,
    key: &TokenKey,
) -> Result<Option<SessionClaims>, Fault> {
    let Some(signed_token) = session.filter(|s| !s.revoked).and_then(|s| s.signed_token.as_deref()) else { return Ok(None) };
    let Some(claims) = verify_session(crypto, signed_token, key, rt.now_ms()).await? else { return Ok(None) };
    if claims.sid != session_id || claims.handle_hash.as_deref() != Some(crypto.sha256_hex(cookie).await?.as_str()) {
        return Ok(None);
    }
    Ok(Some(claims))
}

/// A verified cookie with the rows the middleware checks next.
pub struct ResolvedSession {
    pub claims: SessionClaims,
    pub session: Option<Session>,
    pub user: Option<User>,
}

/// `resolveSessionCookie(db, cookie, key)`: verification plus both rows in one round trip, always
/// read from the primary database so revocation and role changes apply on the next request.
pub async fn resolve_session_cookie<D: Db, C: Crypto, R: Runtime>(
    db: &D,
    crypto: &C,
    rt: &R,
    cookie: &str,
    key: &TokenKey,
) -> Result<Option<ResolvedSession>, Fault> {
    if matches!(key, TokenKey::Hs256 { .. }) {
        let Some(claims) = verify_session(crypto, cookie, key, rt.now_ms()).await? else { return Ok(None) };
        let (session, user) = join(get_session(db, rt, &claims.sid), get_user_by_id(db, rt, &claims.sub)).await;
        return Ok(Some(ResolvedSession { claims, session: session?, user: user? }));
    }
    let Some(session_id) = handle_session_id(cookie) else { return Ok(None) };
    let (session, user) = join(get_session(db, rt, session_id), get_user_by_session_id(db, rt, session_id)).await;
    let (session, user) = (session?, user?);
    let claims = claims_for_handle(crypto, rt, cookie, session_id, session.as_ref(), key).await?;
    Ok(claims.map(|claims| ResolvedSession { claims, session, user }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_shape_is_strict() {
        let id = "0123abcd-0123-4abc-8def-0123456789ab";
        let secret = "0f".repeat(32);
        assert_eq!(handle_session_id(&format!("bxps_{id}.{secret}")), Some(id));
        assert_eq!(handle_session_id(&format!("bxps_{}.{secret}", id.to_uppercase())), None);
        assert_eq!(handle_session_id(&format!("bxps_{id}.{}", secret.to_uppercase())), None);
        assert_eq!(handle_session_id(&format!("bxps_{id}.{secret}0")), None);
        assert_eq!(handle_session_id(&format!("bxps_{id}.{secret}\n")), None);
        assert_eq!(handle_session_id(&format!("xbxps_{id}.{secret}")), None);
        assert_eq!(handle_session_id(&format!("bxps_{id}")), None);
        assert_eq!(handle_session_id(&format!("bxps_{}.{secret}", &id[1..])), None);
        assert_eq!(handle_session_id("a.b.c"), None);
        assert_eq!(handle_session_id(""), None);
    }
}
