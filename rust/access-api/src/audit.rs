//! Tamper-evident audit: each event commits to the hash of the one before it, per tenant. Editing
//! or deleting any stored event breaks every hash after it, which `verify` reports.
use basyrix_auth::token::Crypto;
use basyrix_http::Fault;
use serde_json::Value;

pub struct Event<'a> {
    pub seq: i64,
    pub at_ms: i64,
    pub actor: &'a str,
    pub action: &'a str,
    pub target: &'a str,
    pub detail: &'a str,
    pub prev: &'a str,
}
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub async fn hash<C: Crypto>(c: &C, tenant: &str, e: &Event<'_>) -> Result<String, Fault> {
    c.sha256_hex(
        &Value::Array(vec![
            tenant.into(),
            e.seq.into(),
            e.at_ms.into(),
            e.actor.into(),
            e.action.into(),
            e.target.into(),
            e.detail.into(),
            e.prev.into(),
        ])
        .to_string(),
    )
    .await
}
