import { describe, expect, it } from "vitest";
import { migrateOnce, schemaFingerprint } from "../../shared/migrate";

/** Just enough D1 to see how many round trips a cold isolate makes. */
function countingDb() {
  const versions = new Map<string, string>();
  let tableExists = false;
  const calls: string[] = [];
  const db = {
    prepare(sql: string) {
      let args: unknown[] = [];
      const stmt = {
        bind(...a: unknown[]) { args = a; return stmt; },
        async first() {
          calls.push(sql);
          if (!tableExists) throw new Error("no such table: _schema_versions");
          const v = versions.get(String(args[0]));
          return v ? { version: v } : null;
        },
        async run() {
          calls.push(sql);
          if (sql.startsWith("CREATE TABLE IF NOT EXISTS _schema_versions")) tableExists = true;
          if (sql.startsWith("INSERT OR REPLACE INTO _schema_versions")) versions.set(String(args[0]), String(args[1]));
          return { success: true };
        },
      };
      return stmt;
    },
  };
  return { db: db as unknown as D1Database, calls };
}

describe("migrateOnce", () => {
  it("migrates on first sight, then costs a cold isolate one query", async () => {
    const { db, calls } = countingDb();
    let ran = 0;
    const version = schemaFingerprint(["CREATE TABLE a (x)"]);
    await migrateOnce(db, "store", version, async () => { ran++; });
    expect(ran).toBe(1);

    calls.length = 0;
    await migrateOnce(db, "store", version, async () => { ran++; });
    expect(ran).toBe(1);
    expect(calls).toHaveLength(1);
  });

  it("migrates again when the statements change", async () => {
    const { db } = countingDb();
    let ran = 0;
    await migrateOnce(db, "store", schemaFingerprint(["CREATE TABLE a (x)"]), async () => { ran++; });
    await migrateOnce(db, "store", schemaFingerprint(["CREATE TABLE a (x)", "ALTER TABLE a ADD COLUMN y"]), async () => { ran++; });
    expect(ran).toBe(2);
  });
});
