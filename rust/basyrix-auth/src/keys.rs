//! Which key verifies session tokens, decided from the Worker's environment.
//!
//! A port of `services/shared/auth/token-keys.ts`, verifier side only: these Workers never hold
//! the ML-DSA private key and never sign.

use basyrix_http::text::js_length;
use basyrix_http::Fault;

use crate::encoding::atob;

/// The environment variables and secrets that choose and supply the verification key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenEnv {
    pub auth_token_profile: Option<String>,
    pub jwt_signing_secret: Option<String>,
    pub mldsa_public_key: Option<String>,
    pub mldsa_key_id: Option<String>,
    /// Rotation overlap: a second verification key accepted alongside the first (`*_NEXT`).
    /// Verification only. Unset in normal operation, and ignored if incomplete or too short, so
    /// a half-finished rotation can never take the Worker down or weaken the primary key.
    pub next_jwt_signing_secret: Option<String>,
    pub next_mldsa_public_key: Option<String>,
    pub next_mldsa_key_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenKey {
    /// `AUTH_TOKEN_PROFILE` unset: the pre-cutover profile, an HS256 JWT in the cookie itself.
    Hs256 { secret: String },
    /// `AUTH_TOKEN_PROFILE=ML-DSA-87` (production): an opaque cookie handle backed by a signed
    /// envelope in the session row. No negotiated algorithm and no fallback.
    MlDsa87 { kid: String, public_key: String },
}

pub const MIN_SIGNING_SECRET_LENGTH: usize = 32;
/// An ML-DSA-87 signature is exactly this long; anything else is rejected before any key work.
pub const MLDSA87_SIGNATURE_LENGTH: usize = 4627;

fn valid_key_id(kid: &str) -> bool {
    // /^[A-Za-z0-9_-]{1,64}$/
    (1..=64).contains(&kid.len()) && kid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `tokenKey(env)`. `Err` where the TypeScript throws: an unsupported profile, or the ML-DSA
/// profile without a usable public key and key id.
pub fn token_key(env: &TokenEnv) -> Result<TokenKey, Fault> {
    match env.auth_token_profile.as_deref() {
        None => Ok(TokenKey::Hs256 { secret: env.jwt_signing_secret.clone().unwrap_or_default() }),
        Some("ML-DSA-87") => {
            let public_key = env.mldsa_public_key.as_deref().unwrap_or("");
            let kid = env.mldsa_key_id.as_deref().unwrap_or("");
            if public_key.is_empty() || !valid_key_id(kid) {
                return Err(Fault::new("ML-DSA auth verification key is not configured"));
            }
            Ok(TokenKey::MlDsa87 { kid: kid.to_owned(), public_key: public_key.to_owned() })
        }
        Some(_) => Err(Fault::new("unsupported auth token profile")),
    }
}

/// Every key a session may verify under: the primary first, then the rotation overlap key if one
/// is fully configured for the same profile. An unusable overlap key is skipped, never an error.
pub fn token_keys(env: &TokenEnv) -> Result<Vec<TokenKey>, Fault> {
    let primary = token_key(env)?;
    let next = match &primary {
        TokenKey::Hs256 { secret } => env
            .next_jwt_signing_secret
            .as_deref()
            .filter(|n| js_length(n) >= MIN_SIGNING_SECRET_LENGTH && n != secret)
            .map(|n| TokenKey::Hs256 { secret: n.to_owned() }),
        TokenKey::MlDsa87 { kid, public_key } => {
            let (pk, k) = (env.next_mldsa_public_key.as_deref().unwrap_or(""), env.next_mldsa_key_id.as_deref().unwrap_or(""));
            (!pk.is_empty() && valid_key_id(k) && (k != kid || pk != public_key) && der(pk).is_ok())
                .then(|| TokenKey::MlDsa87 { kid: k.to_owned(), public_key: pk.to_owned() })
        }
    };
    Ok(std::iter::once(primary).chain(next).collect())
}

/// `tokenKeyConfigured(env)` for a verifier: a signing secret of at least 32 characters, or a
/// complete ML-DSA verification key.
pub fn token_key_configured(env: &TokenEnv) -> bool {
    match token_key(env) {
        Ok(TokenKey::Hs256 { secret }) => js_length(&secret) >= MIN_SIGNING_SECRET_LENGTH,
        Ok(TokenKey::MlDsa87 { .. }) => true,
        Err(_) => false,
    }
}

/// `der(value)`: the base64 DER a key is configured as. `Err` where the TypeScript throws.
pub fn der(value: &str) -> Result<Vec<u8>, Fault> {
    // value.length > 16000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)
    let body = value.trim_end_matches('=');
    let well_formed = value.len() <= 16000
        && value.len() - body.len() <= 2
        && !body.is_empty()
        && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    if !well_formed {
        return Err(Fault::new("invalid ML-DSA key encoding"));
    }
    atob(value).ok_or_else(|| Fault::new("invalid ML-DSA key encoding"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(profile: Option<&str>, secret: Option<&str>, public_key: Option<&str>, kid: Option<&str>) -> TokenEnv {
        TokenEnv {
            auth_token_profile: profile.map(str::to_owned),
            jwt_signing_secret: secret.map(str::to_owned),
            mldsa_public_key: public_key.map(str::to_owned),
            mldsa_key_id: kid.map(str::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn an_overlap_key_is_added_only_when_complete_and_different() {
        let mut e = env(None, Some(&"a".repeat(32)), None, None);
        assert_eq!(token_keys(&e).unwrap().len(), 1);
        e.next_jwt_signing_secret = Some("short".into());
        assert_eq!(token_keys(&e).unwrap().len(), 1, "too short is ignored");
        e.next_jwt_signing_secret = Some("a".repeat(32));
        assert_eq!(token_keys(&e).unwrap().len(), 1, "the same key is not a second key");
        e.next_jwt_signing_secret = Some("b".repeat(32));
        assert_eq!(token_keys(&e).unwrap().len(), 2);

        let mut m = env(Some("ML-DSA-87"), None, Some("AAAA"), Some("k1"));
        m.next_mldsa_public_key = Some("AAEC".into());
        assert_eq!(token_keys(&m).unwrap().len(), 1, "a next key without an id is ignored");
        m.next_mldsa_key_id = Some("k2".into());
        assert_eq!(token_keys(&m).unwrap().len(), 2);
        m.next_mldsa_public_key = Some("not base64!".into());
        assert_eq!(token_keys(&m).unwrap().len(), 1, "an undecodable next key is ignored");
        // The strict profile never falls back to HS256, overlap included.
        m.next_jwt_signing_secret = Some("b".repeat(64));
        assert!(token_keys(&m).unwrap().iter().all(|k| matches!(k, TokenKey::MlDsa87 { .. })));
    }

    #[test]
    fn unset_profile_is_hs256_and_needs_a_long_enough_secret() {
        assert!(token_key_configured(&env(None, Some(&"x".repeat(32)), None, None)));
        assert!(!token_key_configured(&env(None, Some(&"x".repeat(31)), None, None)));
        assert!(!token_key_configured(&env(None, None, None, None)));
        // Length is counted the way JavaScript counts it.
        assert!(token_key_configured(&env(None, Some(&"\u{1f600}".repeat(16)), None, None)));
        assert!(!token_key_configured(&env(None, Some(&"\u{e9}".repeat(31)), None, None)));
    }

    #[test]
    fn mldsa_profile_needs_a_public_key_and_a_valid_key_id() {
        assert!(token_key_configured(&env(Some("ML-DSA-87"), None, Some("AAAA"), Some("key-1_A"))));
        assert!(!token_key_configured(&env(Some("ML-DSA-87"), None, None, Some("key-1"))));
        assert!(!token_key_configured(&env(Some("ML-DSA-87"), None, Some(""), Some("key-1"))));
        assert!(!token_key_configured(&env(Some("ML-DSA-87"), None, Some("AAAA"), None)));
        assert!(!token_key_configured(&env(Some("ML-DSA-87"), None, Some("AAAA"), Some("has space"))));
        assert!(!token_key_configured(&env(Some("ML-DSA-87"), None, Some("AAAA"), Some(&"k".repeat(65)))));
        // The strict profile ignores a signing secret: there is no fallback to HS256.
        assert!(!token_key_configured(&env(Some("ML-DSA-87"), Some(&"x".repeat(64)), None, None)));
    }

    #[test]
    fn any_other_profile_is_unsupported() {
        for profile in ["HS256", "", "ml-dsa-87", "ML-DSA-65"] {
            assert!(!token_key_configured(&env(Some(profile), Some(&"x".repeat(64)), Some("AAAA"), Some("k"))), "{profile}");
        }
    }

    #[test]
    fn der_accepts_only_plain_base64() {
        assert_eq!(der("AAEC").unwrap(), [0, 1, 2]);
        assert_eq!(der("AAE=").unwrap(), [0, 1]);
        assert!(der("").is_err());
        assert!(der("=").is_err());
        assert!(der("AA-_").is_err());
        assert!(der("AA E").is_err());
        assert!(der("AAE===").is_err());
        assert!(der("A=AA").is_err());
        assert!(der("AAAAA").is_err()); // passes the pattern, atob rejects the length
        assert!(der(&"A".repeat(16004)).is_err());
    }
}
