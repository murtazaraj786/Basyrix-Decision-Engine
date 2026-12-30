/**
 * Runs a store's schema migration once per schema version, not once per Worker isolate.
 *
 * Every store used to re-run its whole migration on every cold isolate: each CREATE TABLE IF NOT
 * EXISTS, each PRAGMA and each guarded ALTER as its own sequential D1 query. The D1 databases
 * sat in ENAM then, so from a London edge each of those was a transatlantic round trip, roughly 80 ms.
 * The shared auth store alone was 21 of them (about 1.7 s), and it runs inside every API Worker's
 * auth middleware, so the first request each Worker served after going cold paid it before doing
 * any real work. SecOps paid it again for its own 22-statement store. Isolates go cold often at
 * this traffic level, which is a large part of why the apps felt slow.
 *
 * Now a cold isolate makes one query: read this store's recorded version from `_schema_versions`.
 * Only if it differs (the statements changed, or the table is new) does the full migration run,
 * after which the new version is recorded. The version is a fingerprint of the statement text, so
 * adding a column to a store's list changes it automatically: nobody has to remember to bump it.
 *
 * Recording the version is best-effort. If it fails, the next cold isolate simply migrates again,
 * which is exactly the old behaviour.
 */

const VERSIONS_TABLE =
  "CREATE TABLE IF NOT EXISTS _schema_versions (name TEXT PRIMARY KEY, version TEXT NOT NULL, applied_at TEXT NOT NULL)";

/** FNV-1a over the statements: stable, synchronous, and plenty to tell two schema lists apart. */
export function schemaFingerprint(statements: readonly string[]): string {
  let hash = 0x811c9dc5;
  const text = statements.join("\u0000");
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, "0") + ":" + statements.length;
}

export async function migrateOnce(
  db: D1Database,
  name: string,
  version: string,
  migrate: () => Promise<void>
): Promise<void> {
  try {
    const row = await db.prepare("SELECT version FROM _schema_versions WHERE name = ?").bind(name).first<{ version: string }>();
    if (row && row.version === version) return;
  } catch {
    // No versions table yet (first run on this database): fall through and migrate.
  }
  await migrate();
  try {
    await db.prepare(VERSIONS_TABLE).run();
    await db
      .prepare("INSERT OR REPLACE INTO _schema_versions (name, version, applied_at) VALUES (?, ?, ?)")
      .bind(name, version, new Date().toISOString())
      .run();
  } catch {
    // Best-effort: an unrecorded version only means the next cold isolate migrates again.
  }
}
