//! Runs a store's schema migration once per schema version, not once per isolate: a port of
//! `services/shared/migrate.ts`.
//!
//! The marker in `_schema_versions` is shared with the TypeScript Worker on the same database.
//! While both are deployed they must compute the same fingerprint for the same statements,
//! byte for byte, or each would see the other's marker as stale and re-run the migration on
//! every cold start. The fingerprint below is therefore the TypeScript algorithm exactly, and a
//! store's statements must be the TypeScript store's statements exactly.

use crate::db::{Bind, Db};
use crate::runtime::Runtime;

const VERSIONS_TABLE: &str =
    "CREATE TABLE IF NOT EXISTS _schema_versions (name TEXT PRIMARY KEY, version TEXT NOT NULL, applied_at TEXT NOT NULL)";

/// `schemaFingerprint(statements)`: FNV-1a over the UTF-16 code units of the statements joined
/// with U+0000, as eight hex digits, then `:` and the statement count.
pub fn schema_fingerprint(statements: &[&str]) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for unit in statements.join("\u{0}").encode_utf16() {
        hash ^= u32::from(unit);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}:{}", statements.len())
}

/// Whether the recorded version differs from `version` (or cannot be read: a new database has no
/// versions table yet). One query per cold isolate.
pub async fn needs_migration<D: Db>(db: &D, name: &str, version: &str) -> bool {
    match db.first("SELECT version FROM _schema_versions WHERE name = ?", &[Bind::text(name)]).await {
        Ok(Some(row)) => row.get("version").and_then(|v| v.decode_string()).as_deref() != Some(version),
        Ok(None) | Err(_) => true,
    }
}

/// Records `version` after a migration. Best-effort: if it fails, the next cold isolate simply
/// migrates again.
pub async fn record_version<D: Db, R: Runtime>(db: &D, rt: &R, name: &str, version: &str) {
    if db.run(VERSIONS_TABLE, &[]).await.is_ok() {
        let binds = [Bind::text(name), Bind::text(version), Bind::text(rt.now_iso())];
        let _ = db.run("INSERT OR REPLACE INTO _schema_versions (name, version, applied_at) VALUES (?, ?, ?)", &binds).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_fnv1a_over_utf16_units() {
        // Reference values from services/shared/migrate.ts schemaFingerprint().
        assert_eq!(schema_fingerprint(&[]), "811c9dc5:0");
        assert_eq!(schema_fingerprint(&["a"]), "e40c292c:1");
        assert_eq!(schema_fingerprint(&["a", "b"]), "10f3abd2:2");
        // Non-BMP characters hash as two UTF-16 units, as charCodeAt sees them.
        assert_eq!(schema_fingerprint(&["\u{e9}\u{1f600}"]), "44cc4da1:1");
        assert_ne!(schema_fingerprint(&["ab"]), schema_fingerprint(&["a", "b"]));
    }
}
