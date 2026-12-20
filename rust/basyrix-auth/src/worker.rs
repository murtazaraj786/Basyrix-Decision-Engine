//! Web Crypto behind the [`Crypto`] seam, and the token environment read from a Worker's `env`.
//!
//! Compiled only for `wasm32`. Every primitive runs in the runtime's native implementation,
//! exactly as it does for the TypeScript Workers: nothing is computed in WASM.

use std::cell::RefCell;

use basyrix_http::worker::{env_string, fault};
use basyrix_http::Fault;
use js_sys::{Array, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

use crate::encoding::to_hex;
use crate::keys::TokenEnv;
use crate::token::Crypto;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = importKey, catch)]
    fn import_key(format: &str, data: &Uint8Array, algorithm: &JsValue, extractable: bool, usages: &Array) -> Result<Promise, JsValue>;
    #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = verify, catch)]
    fn verify(algorithm: &JsValue, key: &JsValue, signature: &Uint8Array, data: &Uint8Array) -> Result<Promise, JsValue>;
    #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = digest, catch)]
    fn digest(algorithm: &str, data: &Uint8Array) -> Result<Promise, JsValue>;
}

const MLDSA87: &str = "ML-DSA-87";

thread_local! {
    /// Imported ML-DSA public keys, by DER. Keys come from configuration only, so this holds one
    /// entry per isolate in practice; the bound mirrors the TypeScript cache.
    static MLDSA_KEYS: RefCell<Vec<(Vec<u8>, JsValue)>> = const { RefCell::new(Vec::new()) };
}

async fn settle(context: &str, promise: Result<Promise, JsValue>) -> Result<JsValue, Fault> {
    JsFuture::from(promise.map_err(|e| fault(context, e))?).await.map_err(|e| fault(context, e))
}

fn usages(names: &[&str]) -> Array {
    names.iter().map(|name| JsValue::from_str(name)).collect()
}

pub struct WebCrypto;

impl Crypto for WebCrypto {
    async fn sha256_hex(&self, text: &str) -> Result<String, Fault> {
        let digest = settle("SHA-256", digest("SHA-256", &Uint8Array::from(text.as_bytes()))).await?;
        Ok(to_hex(&Uint8Array::new(&digest).to_vec()))
    }

    async fn hmac_sha256_verify(&self, secret: &str, signature: &[u8], data: &[u8]) -> Result<bool, Fault> {
        let algorithm = Object::new();
        Reflect::set(&algorithm, &"name".into(), &"HMAC".into()).map_err(|e| fault("HMAC", e))?;
        Reflect::set(&algorithm, &"hash".into(), &"SHA-256".into()).map_err(|e| fault("HMAC", e))?;
        let key = settle(
            "HMAC importKey",
            import_key("raw", &Uint8Array::from(secret.as_bytes()), &algorithm, false, &usages(&["sign", "verify"])),
        )
        .await?;
        let valid = settle("HMAC verify", verify(&"HMAC".into(), &key, &Uint8Array::from(signature), &Uint8Array::from(data))).await?;
        Ok(valid.is_truthy())
    }

    async fn mldsa87_verify(&self, spki_der: &[u8], signature: &[u8], data: &[u8]) -> Result<bool, Fault> {
        let cached = MLDSA_KEYS.with(|keys| keys.borrow().iter().find(|(der, _)| der == spki_der).map(|(_, key)| key.clone()));
        let key = match cached {
            Some(key) => key,
            None => {
                let key = settle(
                    "ML-DSA importKey",
                    import_key("spki", &Uint8Array::from(spki_der), &MLDSA87.into(), false, &usages(&["verify"])),
                )
                .await?;
                MLDSA_KEYS.with(|keys| {
                    let mut keys = keys.borrow_mut();
                    if keys.len() >= 8 {
                        keys.clear();
                    }
                    keys.push((spki_der.to_vec(), key.clone()));
                });
                key
            }
        };
        let valid = settle("ML-DSA verify", verify(&MLDSA87.into(), &key, &Uint8Array::from(signature), &Uint8Array::from(data))).await?;
        Ok(valid.is_truthy())
    }
}

/// The token profile and verification key material from a Worker's vars and secrets.
pub fn token_env(env: &worker::Env) -> TokenEnv {
    TokenEnv {
        auth_token_profile: env_string(env, "AUTH_TOKEN_PROFILE"),
        jwt_signing_secret: env_string(env, "JWT_SIGNING_SECRET"),
        mldsa_public_key: env_string(env, "MLDSA_PUBLIC_KEY"),
        mldsa_key_id: env_string(env, "MLDSA_KEY_ID"),
        next_jwt_signing_secret: env_string(env, "JWT_SIGNING_SECRET_NEXT"),
        next_mldsa_public_key: env_string(env, "MLDSA_PUBLIC_KEY_NEXT"),
        next_mldsa_key_id: env_string(env, "MLDSA_KEY_ID_NEXT"),
    }
}
