import { describe, expect, it, vi } from "vitest";
import { reapIdleSandboxes } from "../src/sandbox";
import { ensureSchema } from "../src/store";
import type { Env } from "../src/env";
import { sqliteD1 } from "./sqlite-d1";

const HOUR = 3_600_000;
const NOW = Date.parse("2027-01-02T12:00:00.000Z");

async function world() {
  const db = sqliteD1();
  await ensureSchema(db);
  const add = (id: string, hoursIdle: number, lockMs = 0) =>
    db.raw
      .prepare("INSERT INTO cd_sessions (id, tenant_id, kind, title, repo, base_branch, head_sha, created_by, created_at, updated_at, lock_ms) VALUES (?, 't', 'build', 'x', 'o/r', 'main', 'abc', 'u', ?, ?, ?)")
      .run(id, new Date(NOW - hoursIdle * HOUR).toISOString(), new Date(NOW - hoursIdle * HOUR).toISOString(), lockMs);
  const destroyed: string[] = [];
  const env = { CODE_DB: db, SANDBOX: { getByName: (name: string) => ({ fetch: async () => new Response("{}"), destroy: async () => void destroyed.push(name) }) } } as unknown as Env;
  return { db, add, destroyed, env };
}

describe("idle container cleanup", () => {
  it("deallocates sessions idle 24 to 26 hours and leaves the rest alone", async () => {
    const w = await world();
    w.add("active", 1);
    w.add("just-under", 23.9);
    w.add("due", 24.5);
    w.add("due-late", 25.9);
    w.add("older-than-window", 40);
    expect(await reapIdleSandboxes(w.env, NOW)).toBe(2);
    expect(w.destroyed.sort()).toEqual(["due", "due-late"]);
  });

  it("keeps the session and its drafts: only the container goes", async () => {
    const w = await world();
    w.add("due", 25);
    w.db.raw.prepare("INSERT INTO cd_files (session_id, path, content, original, mode) VALUES ('due', 'a.ts', 'x', NULL, '100644')").run();
    await reapIdleSandboxes(w.env, NOW);
    expect(w.db.raw.prepare("SELECT COUNT(*) AS n FROM cd_sessions WHERE id = 'due'").get()).toEqual({ n: 1 });
    expect(w.db.raw.prepare("SELECT COUNT(*) AS n FROM cd_files WHERE session_id = 'due'").get()).toEqual({ n: 1 });
  });

  it("skips a session whose write lock was taken in the last 15 minutes", async () => {
    const w = await world();
    w.add("writing", 25, NOW - 5 * 60_000);
    w.add("stale-lock", 25, NOW - 2 * HOUR);
    await reapIdleSandboxes(w.env, NOW);
    expect(w.destroyed).toEqual(["stale-lock"]);
  });

  it("carries on when one container fails to deallocate", async () => {
    const w = await world();
    w.add("a", 24.2);
    w.add("b", 24.4);
    const seen: string[] = [];
    (w.env as { SANDBOX: unknown }).SANDBOX = { getByName: (name: string) => ({ fetch: async () => new Response("{}"), destroy: async () => { seen.push(name); if (name === "a") throw new Error("boom"); } }) };
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await reapIdleSandboxes(w.env, NOW)).toBe(1);
    expect(seen.sort()).toEqual(["a", "b"]);
    log.mockRestore();
  });

  it("does nothing where there is no container namespace", async () => {
    const w = await world();
    w.add("due", 25);
    expect(await reapIdleSandboxes({ CODE_DB: w.db } as unknown as Env, NOW)).toBe(0);
  });
});
