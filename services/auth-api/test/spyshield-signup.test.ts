import { describe, expect, it } from "vitest";
import { app } from "../src/index";
import { FakeD1, FakeR2 } from "./fake-d1";
import type { Env } from "../src/env";
import { canAccess } from "../../shared/auth";

const SECRET = "test-signing-secret-at-least-32-chars-long";
const TEST_ENV = (db: FakeD1): Env =>
  ({ AUTH_DB: db as unknown as D1Database, JWT_SIGNING_SECRET: SECRET, MAIL_ATTACHMENTS: new FakeR2() as unknown as R2Bucket }) as Env;

function spyshieldSignup(db: FakeD1, body: Record<string, unknown>, ip = "203.0.113.7") {
  return app.request(
    "/auth/signup/spyshield",
    { method: "POST", headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip }, body: JSON.stringify(body) },
    TEST_ENV(db)
  );
}

describe("POST /signup/spyshield", () => {
  it("creates an active consumer account with a session, no approval step", async () => {
    const db = new FakeD1();
    // Burn the bootstrap so this proves it's not riding the first-user path.
    await app.request("/auth/signup", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "op@example.com", password: "correct horse battery" }) }, TEST_ENV(db));
    const res = await spyshieldSignup(db, { email: "worried@example.com", password: "correct horse battery" });
    expect(res.status).toBe(200);
    expect(res.headers.get("set-cookie")).toMatch(/^session=/);
    const body = await res.json();
    expect(body.user.roles).toEqual(["spyshield"]);
  });

  it("never becomes the bootstrap admin, even on an empty deployment", async () => {
    const res = await spyshieldSignup(new FakeD1(), { email: "first@example.com", password: "correct horse battery" });
    expect((await res.json()).user.roles).toEqual(["spyshield"]);
  });

  it("ignores any role in the request body", async () => {
    const res = await spyshieldSignup(new FakeD1(), { email: "sneaky@example.com", password: "correct horse battery", role: "admin", roles: ["admin"] });
    expect((await res.json()).user.roles).toEqual(["spyshield"]);
  });

  it("rejects bad input", async () => {
    expect((await spyshieldSignup(new FakeD1(), { email: "nope", password: "correct horse battery" })).status).toBe(400);
    expect((await spyshieldSignup(new FakeD1(), { email: "a@example.com", password: "short" })).status).toBe(400);
  });

  it("rate limits account creation per network", async () => {
    const db = new FakeD1();
    for (let i = 0; i < 5; i++) {
      expect((await spyshieldSignup(db, { email: `u${i}@example.com`, password: "correct horse battery" })).status).toBe(200);
    }
    const limited = await spyshieldSignup(db, { email: "u6@example.com", password: "correct horse battery" });
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBeTruthy();
    // A different network is unaffected.
    expect((await spyshieldSignup(db, { email: "other@example.com", password: "correct horse battery" }, "198.51.100.9")).status).toBe(200);
  });
});

describe("spyshield roles reach only the spyshield surface", () => {
  it("free and pro consumers can use Basyrix Shield and nothing else", () => {
    for (const role of ["spyshield", "spyshield_pro"]) {
      expect(canAccess([role], "spyshield", "write"), role).toBe(true);
      for (const surface of ["secops", "council", "automation", "deceng", "atlas", "mail"] as const) {
        expect(canAccess([role], surface, "read"), `${role} -> ${surface}`).toBe(false);
      }
    }
  });

  it("existing business roles get Basyrix Shield too; guests do not", () => {
    expect(canAccess(["customer"], "spyshield", "write")).toBe(true);
    expect(canAccess(["tenant_admin"], "spyshield", "write")).toBe(true);
    expect(canAccess(["demo"], "spyshield", "read")).toBe(true);
    expect(canAccess(["demo"], "spyshield", "write")).toBe(false);
    expect(canAccess(["guest"], "spyshield", "read")).toBe(false);
  });
});
