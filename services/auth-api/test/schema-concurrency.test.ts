import { beforeEach, describe, expect, it } from "vitest";
import { getSession, getUserById, resetAuthSchemaForTests } from "../../shared/auth";

/**
 * The auth middleware reads the session and the user together. Both reads first run the shared
 * schema migration, so on a cold isolate against a database missing a column, two migrations used
 * to race: both saw the column missing and both ALTERed it, and SQLite rejected the second with a
 * duplicate-column error, turning a sign-in into a 500. This stub behaves like SQLite on that point.
 */
class MigratingD1 {
  columns = new Map<string, Set<string>>([["sessions", new Set(["id"])], ["users", new Set(["id"])], ["api_keys", new Set(["id"])]]);
  alters: string[] = [];
  prepare(sql: string) {
    const db = this;
    const tick = () => new Promise((r) => setTimeout(r, 0));
    return {
      bind() { return this; },
      async run() {
        await tick();
        const m = /^ALTER TABLE (\w+) ADD COLUMN (\w+)/.exec(sql);
        if (m) {
          const cols = db.columns.get(m[1])!;
          if (cols.has(m[2])) throw new Error(`duplicate column name: ${m[2]}`);
          cols.add(m[2]);
          db.alters.push(`${m[1]}.${m[2]}`);
        }
        return { success: true };
      },
      async all() {
        await tick();
        const m = /^PRAGMA table_info\((\w+)\)/.exec(sql);
        return { results: m ? [...(db.columns.get(m[1]) ?? [])].map((name) => ({ name })) : [] };
      },
      async first() {
        await tick();
        return null;
      },
    };
  }
}

describe("shared auth schema migration under concurrent callers", () => {
  beforeEach(() => resetAuthSchemaForTests());

  it("runs once when the session and user reads start together on a cold isolate", async () => {
    const db = new MigratingD1();
    const d1 = db as unknown as D1Database;
    await expect(Promise.all([getSession(d1, "sid"), getUserById(d1, "uid")])).resolves.toEqual([null, null]);
    expect(db.alters).toContain("users.status");
    expect(new Set(db.alters).size).toBe(db.alters.length);
  });

  it("retries after a failed migration instead of caching the failure", async () => {
    const d1 = { prepare: () => ({ bind() { return this; }, run: async () => { throw new Error("D1 unavailable"); }, all: async () => ({ results: [] }), first: async () => null }) } as unknown as D1Database;
    await expect(getSession(d1, "sid")).rejects.toThrow("D1 unavailable");
    const healthy = new MigratingD1();
    await expect(getSession(healthy as unknown as D1Database, "sid")).resolves.toBeNull();
  });
});
