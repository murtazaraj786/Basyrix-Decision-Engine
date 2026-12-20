//! Cross-implementation vectors: everything in `tests/vectors/auth.json` was produced by the
//! TypeScript `services/shared/auth` (see `services/contract-tests/vectors/generate.mjs`), and
//! this crate must reach the same answers. A token the TypeScript issuer signed must verify
//! here; a decision the TypeScript matrix makes must be made here.
//!
//! These run on the host, so signatures are checked with pure-Rust primitives (dev-dependencies
//! only). That proves the parsing, the wire-format checks and the binding logic. That the same
//! tokens verify through Web Crypto on workerd is proved by the HTTP contract suite.

use basyrix_auth::keys::{TokenEnv, TokenKey};
use basyrix_auth::middleware::{authenticate, Credentials, Kind, Outcome};
use basyrix_auth::permissions::{
    can_access, can_manage_users, expand_grants, grants_for_roles, has_business_access, intersect_grants, is_cross_tenant, Action, Surface,
};
use basyrix_auth::testing::{row, FakeAuthDb, HostCrypto};
use basyrix_auth::token::{verify_session, verify_session_cookie, Crypto};
use basyrix_http::testing::{iso_from_ms, TestRuntime};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use pollster::block_on;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/auth.json")).expect("auth.json is valid JSON")
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().expect("array").iter().map(|v| v.as_str().expect("string").to_owned()).collect()
}

fn text(value: &Value) -> &str {
    value.as_str().expect("string")
}

/// ML-DSA-87 verification with RustCrypto's `ml-dsa`, for host tests only. The raw public key is
/// the final 2592 bytes of the DER SubjectPublicKeyInfo.
fn mldsa87_verify(spki_der: &[u8], signature: &[u8], data: &[u8]) -> bool {
    const RAW_KEY: usize = 2592;
    if spki_der.len() < RAW_KEY {
        return false;
    }
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa87>::try_from(&spki_der[spki_der.len() - RAW_KEY..]) else { return false };
    let Ok(signature) = Signature::<MlDsa87>::try_from(signature) else { return false };
    VerifyingKey::<MlDsa87>::decode(&encoded).verify_with_context(data, &[], &signature)
}

fn crypto() -> HostCrypto {
    HostCrypto { mldsa87: Some(mldsa87_verify) }
}

#[test]
fn permission_matrix_matches_typescript() {
    let v = vectors();
    let p = &v["permissions"];
    assert_eq!(strings(&p["surfaces"]), Surface::ALL.map(|s| s.as_str().to_owned()));
    let actions = [Action::Read, Action::Write, Action::Execute, Action::Deliberate, Action::Approve];
    assert_eq!(strings(&p["actions"]), actions.map(|a| a.as_str().to_owned()));

    let cases = p["roles"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let roles = strings(&case["roles"]);
        assert_eq!(grants_for_roles(&roles), strings(&case["grants"]), "grants for {roles:?}");
        for (surface, expected) in Surface::ALL.iter().zip(strings(&case["access"])) {
            let actual: String = actions.iter().map(|action| if can_access(&roles, *surface, *action) { '1' } else { '0' }).collect();
            assert_eq!(actual, expected, "{roles:?} on {}", surface.as_str());
        }
        assert_eq!(is_cross_tenant(&roles), case["cross_tenant"].as_bool().unwrap(), "cross-tenant {roles:?}");
        assert_eq!(has_business_access(&roles), case["business"].as_bool().unwrap(), "business {roles:?}");
        assert_eq!(can_manage_users(&roles), case["manages_users"].as_bool().unwrap(), "manages users {roles:?}");
    }
    for case in p["expand"].as_array().unwrap() {
        assert_eq!(expand_grants(&strings(&case["requested"])), strings(&case["grants"]), "expand {}", case["requested"]);
    }
    for case in p["intersect"].as_array().unwrap() {
        let ceiling = grants_for_roles(&strings(&case["ceiling_roles"]));
        assert_eq!(intersect_grants(&strings(&case["grants"]), &ceiling), strings(&case["result"]), "intersect {}", case["grants"]);
    }
}

#[test]
fn api_key_and_handle_digests_match_typescript() {
    let v = vectors();
    let digests = v["digests"].as_array().unwrap();
    assert!(digests.len() >= 5);
    for case in digests {
        assert_eq!(block_on(crypto().sha256_hex(text(&case["input"]))).unwrap(), text(&case["sha256_hex"]), "{}", case["input"]);
    }
}

#[test]
fn hs256_tokens_signed_by_typescript() {
    let v = vectors();
    let hs = &v["hs256"];
    let key = TokenKey::Hs256 { secret: text(&hs["secret"]).to_owned() };
    let now_ms = hs["now_ms"].as_f64().unwrap();
    let cases = hs["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    for case in cases {
        let claims = block_on(verify_session(&crypto(), text(&case["token"]), &key, now_ms)).unwrap();
        assert_eq!(claims.is_some(), case["valid"].as_bool().unwrap(), "{}", case["name"]);
    }
    let valid = block_on(verify_session(&crypto(), text(&cases[0]["token"]), &key, now_ms)).unwrap().unwrap();
    assert_eq!(valid.sub, text(&hs["claims"]["sub"]));
    assert_eq!(valid.tenant_id, text(&hs["claims"]["tenant_id"]));
    assert_eq!(valid.sid, text(&hs["claims"]["sid"]));
    assert_eq!(valid.roles, strings(&hs["claims"]["roles"]));
    assert_eq!(valid.handle_hash, None);
    // The same token one hour and one second later has expired.
    assert!(block_on(verify_session(&crypto(), text(&cases[0]["token"]), &key, now_ms + 3_601_000.0)).unwrap().is_none());
    // And it never verifies under the ML-DSA profile.
    let strict = TokenKey::MlDsa87 { kid: text(&v["mldsa87"]["kid"]).to_owned(), public_key: text(&v["mldsa87"]["public_key"]).to_owned() };
    assert!(block_on(verify_session(&crypto(), text(&cases[0]["token"]), &strict, now_ms)).unwrap().is_none());
}

struct MlDsaFixture {
    db: FakeAuthDb,
    key: TokenKey,
    env: TokenEnv,
    handle: String,
    envelope: String,
    now_ms: f64,
}

fn mldsa_fixture(v: &Value) -> MlDsaFixture {
    let m = &v["mldsa87"];
    let claims = &m["claims"];
    let now_ms = m["now_ms"].as_f64().unwrap();
    let mut db = FakeAuthDb::default();
    db.user(text(&claims["sub"]), text(&claims["tenant_id"]), &["customer", "mail"], "active");
    db.sessions.push(row(&[
        ("signed_token", m["signed_token"].clone()),
        ("id", claims["sid"].clone()),
        ("user_id", claims["sub"].clone()),
        ("tenant_id", claims["tenant_id"].clone()),
        ("roles", "[\"customer\",\"mail\"]".into()),
        ("created_at", iso_from_ms(now_ms).into()),
        ("expires_at", iso_from_ms(now_ms + 3_600_000.0).into()),
        ("revoked_at", Value::Null),
    ]));
    let (kid, public_key) = (text(&m["kid"]).to_owned(), text(&m["public_key"]).to_owned());
    MlDsaFixture {
        db,
        key: TokenKey::MlDsa87 { kid: kid.clone(), public_key: public_key.clone() },
        env: TokenEnv {
            auth_token_profile: Some("ML-DSA-87".into()),
            jwt_signing_secret: None,
            mldsa_public_key: Some(public_key),
            mldsa_key_id: Some(kid),
            ..Default::default()
        },
        handle: text(&m["handle"]).to_owned(),
        envelope: text(&m["signed_token"]).to_owned(),
        now_ms,
    }
}

#[test]
fn mldsa_envelope_signed_by_typescript_verifies() {
    let v = vectors();
    let f = mldsa_fixture(&v);
    let claims = block_on(verify_session(&crypto(), &f.envelope, &f.key, f.now_ms)).unwrap().expect("the TypeScript envelope verifies");
    assert_eq!(claims.sid, text(&v["mldsa87"]["claims"]["sid"]));
    assert_eq!(claims.handle_hash.as_deref(), Some(text(&v["mldsa87"]["handle_sha256_hex"])));
    assert_eq!(block_on(crypto().sha256_hex(&f.handle)).unwrap(), text(&v["mldsa87"]["handle_sha256_hex"]));

    // A different issuer's public key, a wrong key id, a flipped signature character, expiry.
    let other = TokenKey::MlDsa87 { kid: "vector-key".into(), public_key: text(&v["mldsa87"]["other_public_key"]).to_owned() };
    assert!(block_on(verify_session(&crypto(), &f.envelope, &other, f.now_ms)).unwrap().is_none());
    let TokenKey::MlDsa87 { public_key, .. } = &f.key else { unreachable!() };
    let wrong_kid = TokenKey::MlDsa87 { kid: "another-key".into(), public_key: public_key.clone() };
    assert!(block_on(verify_session(&crypto(), &f.envelope, &wrong_kid, f.now_ms)).unwrap().is_none());
    let (head, signature) = f.envelope.rsplit_once('.').unwrap();
    let flipped = format!("{head}.{}{}", if signature.starts_with('A') { 'B' } else { 'A' }, &signature[1..]);
    assert!(block_on(verify_session(&crypto(), &flipped, &f.key, f.now_ms)).unwrap().is_none());
    assert!(block_on(verify_session(&crypto(), &f.envelope, &f.key, f.now_ms + 3_601_000.0)).unwrap().is_none());
    // An undecodable configured key is a fault (the TypeScript throws), not a quiet rejection.
    let garbage = TokenKey::MlDsa87 { kid: "vector-key".into(), public_key: "not base64!".into() };
    assert!(block_on(verify_session(&crypto(), &f.envelope, &garbage, f.now_ms)).is_err());
}

#[test]
fn mldsa_cookie_handle_issued_by_typescript_authenticates() {
    let v = vectors();
    let f = mldsa_fixture(&v);
    let rt = TestRuntime::at(f.now_ms);
    let claims = block_on(verify_session_cookie(&f.db, &crypto(), &rt, &f.handle, &f.key)).unwrap();
    assert!(claims.is_some());

    let cookie = format!("theme=dark; session={}", f.handle);
    let outcome =
        block_on(authenticate(&f.db, &crypto(), &rt, &f.env, Credentials { cookie: Some(&cookie), ..Default::default() })).unwrap();
    let Outcome::Identity(auth) = outcome else { panic!("expected an identity, got {outcome:?}") };
    assert_eq!(auth.kind, Kind::Session);
    assert_eq!(auth.tenant_id, "tenant-a");
    assert_eq!(auth.subject, "user-1");
    assert_eq!(auth.roles, ["customer", "mail"]);
    assert_eq!(auth.grants, None);

    let rejected = |cookie: String| {
        let outcome =
            block_on(authenticate(&f.db, &crypto(), &rt, &f.env, Credentials { cookie: Some(&cookie), ..Default::default() })).unwrap();
        match outcome {
            Outcome::Rejected(reply) => (reply.status, reply.body),
            other => panic!("expected a rejection, got {other:?}"),
        }
    };
    let invalid = (401, "{\"detail\":\"session expired or invalid\"}".to_owned());
    // The right session id with the wrong secret half: the row alone is not the cookie.
    let (id_part, _) = f.handle.split_once('.').unwrap();
    assert_eq!(rejected(format!("session={id_part}.{}", "0".repeat(64))), invalid);
    // The signed envelope presented directly, and a valid HS256 JWT: the strict profile takes neither.
    assert_eq!(rejected(format!("session={}", f.envelope)), invalid);
    assert_eq!(rejected(format!("session={}", text(&v["mldsa87"]["hs256_token"]))), invalid);
    assert_eq!(rejected("session=".to_owned()), invalid);
}

#[test]
fn a_session_signed_by_the_next_key_authenticates_only_during_the_overlap() {
    let v = vectors();
    let f = mldsa_fixture(&v);
    let rt = TestRuntime::at(f.now_ms);
    let cookie = format!("session={}", f.handle);
    let status = |env: &TokenEnv| match block_on(authenticate(
        &f.db,
        &crypto(),
        &rt,
        env,
        Credentials { cookie: Some(&cookie), ..Default::default() },
    ))
    .unwrap()
    {
        Outcome::Identity(_) => 200,
        Outcome::Rejected(reply) => reply.status,
    };
    // The Worker still verifies under the old key; the issuer has moved to the new one.
    let mut env = TokenEnv {
        auth_token_profile: Some("ML-DSA-87".into()),
        mldsa_public_key: Some(text(&v["mldsa87"]["other_public_key"]).to_owned()),
        mldsa_key_id: Some("old-key".into()),
        ..Default::default()
    };
    assert_eq!(status(&env), 401, "the old key alone cannot verify the new key's sessions");
    env.next_mldsa_public_key = f.env.mldsa_public_key.clone();
    env.next_mldsa_key_id = f.env.mldsa_key_id.clone();
    assert_eq!(status(&env), 200, "the overlap key accepts them");
    // Once the new key is the primary and the old one is dropped, nothing else changes.
    assert_eq!(status(&f.env), 200);
    // A broken overlap key never breaks a session the primary key verifies, and never accepts a bad one.
    let mut broken = f.env.clone();
    broken.next_mldsa_public_key = Some("not base64!".into());
    broken.next_mldsa_key_id = Some("k2".into());
    assert_eq!(status(&broken), 200);
    env.next_mldsa_public_key = Some(text(&v["mldsa87"]["other_public_key"]).to_owned());
    assert_eq!(status(&env), 401, "an overlap key that did not sign it verifies nothing");
}
