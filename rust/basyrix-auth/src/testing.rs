//! Host-side doubles for tests. Production Workers never link this: they call Web Crypto and D1.

use std::cell::RefCell;

use basyrix_http::{Bind, Db, Fault, Object, Raw};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::encoding::to_hex;
use crate::token::Crypto;

/// `(spki_der, signature, data) -> valid`.
pub type MlDsaVerify = fn(&[u8], &[u8], &[u8]) -> bool;

/// SHA-256 and HMAC from RustCrypto. ML-DSA verification is supplied by the test that needs it
/// (see `tests/vectors.rs`), so only that test pulls in a pure-Rust ML-DSA.
#[derive(Default)]
pub struct HostCrypto {
    pub mldsa87: Option<MlDsaVerify>,
}

pub fn sha256_hex(text: &str) -> String {
    to_hex(&Sha256::digest(text.as_bytes()))
}

impl Crypto for HostCrypto {
    async fn sha256_hex(&self, text: &str) -> Result<String, Fault> {
        Ok(sha256_hex(text))
    }

    async fn hmac_sha256_verify(&self, secret: &str, signature: &[u8], data: &[u8]) -> Result<bool, Fault> {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|e| Fault::new(e.to_string()))?;
        mac.update(data);
        Ok(mac.verify_slice(signature).is_ok())
    }

    async fn mldsa87_verify(&self, spki_der: &[u8], signature: &[u8], data: &[u8]) -> Result<bool, Fault> {
        match self.mldsa87 {
            Some(verify) => Ok(verify(spki_der, signature, data)),
            None => Err(Fault::new("this test double has no ML-DSA verifier")),
        }
    }
}

/// An in-memory `auth` database covering the statements [`crate::store`] issues: the Rust
/// counterpart of the TypeScript services' `test/fake-auth-d1.ts`.
#[derive(Default)]
pub struct FakeAuthDb {
    pub sessions: Vec<Object>,
    pub users: Vec<Object>,
    pub api_keys: RefCell<Vec<Object>>,
    /// Makes the `last_used_at` write fail, to prove a valid key still authenticates.
    pub fail_writes: bool,
}

/// Builds a row from column names and JSON values, in order.
pub fn row(columns: &[(&str, Value)]) -> Object {
    let mut out = Object::new();
    for (name, value) in columns {
        out.set(name, Raw::trusted(value.to_string()));
    }
    out
}

fn json_list(items: &[&str]) -> Value {
    Value::String(Value::from(items.to_vec()).to_string())
}

impl FakeAuthDb {
    pub fn user(&mut self, id: &str, tenant_id: &str, roles: &[&str], status: &str) -> &mut Self {
        self.users.push(row(&[("id", id.into()), ("tenant_id", tenant_id.into()), ("roles", json_list(roles)), ("status", status.into())]));
        self
    }

    /// A key as `createApiKey` stores it, with id `key-<label>`. `owner` and `scopes` are `None`
    /// for a legacy key.
    pub fn api_key(
        &mut self,
        key: &str,
        label: &str,
        tenant_id: &str,
        roles: &[&str],
        owner: Option<&str>,
        scopes: Option<&[&str]>,
    ) -> &mut Self {
        self.api_keys.borrow_mut().push(row(&[
            ("id", format!("key-{label}").into()),
            ("tenant_id", tenant_id.into()),
            ("key_hash", sha256_hex(key).into()),
            ("label", label.into()),
            ("roles", json_list(roles)),
            ("created_at", "2026-01-01T00:00:00.000Z".into()),
            ("revoked_at", Value::Null),
            ("created_by_user_id", owner.map_or(Value::Null, Into::into)),
            ("scopes", scopes.map_or(Value::Null, json_list)),
            ("expires_at", Value::Null),
            ("last_used_at", Value::Null),
        ]));
        self
    }

    pub fn set_api_key_column(&self, label: &str, column: &str, value: Value) {
        let id = Raw::string(&format!("key-{label}"));
        for key in self.api_keys.borrow_mut().iter_mut().filter(|k| k.get("id") == Some(&id)) {
            key.set(column, Raw::trusted(value.to_string()));
        }
    }

    /// A column of a stored key, as JSON text.
    pub fn api_key_column(&self, label: &str, column: &str) -> Option<String> {
        let id = Raw::string(&format!("key-{label}"));
        self.api_keys.borrow().iter().find(|k| k.get("id") == Some(&id)).and_then(|k| k.get(column).map(|v| v.as_str().to_owned()))
    }
}

fn find(rows: &[Object], column: &str, binds: &[Bind]) -> Option<Object> {
    let Bind::Text(wanted) = binds.first()? else { return None };
    let wanted = Raw::string(wanted);
    rows.iter().find(|r| r.get(column) == Some(&wanted)).cloned()
}

impl Db for FakeAuthDb {
    async fn first(&self, sql: &str, binds: &[Bind]) -> Result<Option<Object>, Fault> {
        match sql {
            "SELECT * FROM sessions WHERE id = ?" => Ok(find(&self.sessions, "id", binds)),
            "SELECT * FROM users WHERE id = (SELECT user_id FROM sessions WHERE id = ?)" => {
                let owner = find(&self.sessions, "id", binds).and_then(|s| s.get("user_id").cloned());
                Ok(owner.and_then(|id| self.users.iter().find(|u| u.get("id") == Some(&id)).cloned()))
            }
            "SELECT * FROM users WHERE id = ?" => Ok(find(&self.users, "id", binds)),
            "SELECT * FROM api_keys WHERE key_hash = ?" => Ok(find(&self.api_keys.borrow(), "key_hash", binds)),
            other => Err(Fault::new(format!("FakeAuthDb: unsupported statement for first(): {other}"))),
        }
    }

    async fn all(&self, sql: &str, _binds: &[Bind]) -> Result<Vec<Object>, Fault> {
        Err(Fault::new(format!("FakeAuthDb: unsupported statement for all(): {sql}")))
    }

    async fn run(&self, sql: &str, binds: &[Bind]) -> Result<(), Fault> {
        if self.fail_writes {
            return Err(Fault::new("FakeAuthDb: write refused"));
        }
        match (sql, binds) {
            ("UPDATE api_keys SET last_used_at = ? WHERE id = ?", [Bind::Text(when), Bind::Text(id)]) => {
                let id = Raw::string(id);
                for key in self.api_keys.borrow_mut().iter_mut().filter(|k| k.get("id") == Some(&id)) {
                    key.set("last_used_at", Raw::string(when));
                }
                Ok(())
            }
            (other, _) => Err(Fault::new(format!("FakeAuthDb: unsupported statement for run(): {other}"))),
        }
    }
}
