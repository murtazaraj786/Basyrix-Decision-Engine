import { describe, expect, it } from "vitest";
import { app } from "../src/index";
import { FakeD1, FakeR2 } from "./fake-d1";
import type { Env } from "../src/env";
import { TEST_TURNSTILE_PASS, TEST_TURNSTILE_SECRET } from "./setup";

const SECRET = "test-signing-secret-at-least-32-chars-long";
const ENV = (db: FakeD1): Env => ({ AUTH_DB: db as unknown as D1Database, JWT_SIGNING_SECRET: SECRET, MAIL_ATTACHMENTS: new FakeR2() as unknown as R2Bucket, TURNSTILE_SECRET_KEY: TEST_TURNSTILE_SECRET, SIGNUP_MAX_PER_DOMAIN_DAY: "1000", SIGNUP_MAX_PER_DOMAIN_MONTH: "1000" }) as Env;
const json = { "Content-Type": "application/json" };

async function consumer(db: FakeD1, email = "c@example.com") {
  // A Shield signup, its email confirmed, signed in: the basic account people actually delete.
  await app.request("/auth/signup/spyshield", { method: "POST", headers: { ...json, "CF-Connecting-IP": email }, body: JSON.stringify({ email, password: "correct horse battery", turnstile_token: TEST_TURNSTILE_PASS }) }, ENV(db));
  const row = db.users.find((u) => u.email === email);
  if (!row) return "";
  row.email_verify_required = 0;
  const res = await app.request("/auth/login", { method: "POST", headers: { ...json, "CF-Connecting-IP": email }, body: JSON.stringify({ email, password: "correct horse battery" }) }, ENV(db));
  return (res.headers.get("set-cookie") ?? "").split(";")[0];
}
const del = (db: FakeD1, cookie: string, password: string) =>
  app.request("/auth/account/delete", { method: "POST", headers: { ...json, cookie }, body: JSON.stringify({ password }) }, ENV(db));

describe("POST /account/delete", () => {
  it("deletes the account with the right password, and the session stops working", async () => {
    const db = new FakeD1();
    const cookie = await consumer(db);
    expect((await app.request("/auth/me", { headers: { cookie } }, ENV(db))).status).toBe(200);
    const res = await del(db, cookie, "correct horse battery");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ deleted: true });
    expect(res.headers.get("set-cookie")).toMatch(/Max-Age=0/);
    expect((await app.request("/auth/me", { headers: { cookie } }, ENV(db))).status).toBe(401);
    // The email is free to sign up again.
    expect(await consumer(db)).toMatch(/^session=/);
  });

  it("refuses a wrong password", async () => {
    const db = new FakeD1();
    const cookie = await consumer(db);
    expect((await del(db, cookie, "wrong password!")).status).toBe(403);
    expect((await app.request("/auth/me", { headers: { cookie } }, ENV(db))).status).toBe(200);
  });

  it("requires a session", async () => {
    const res = await app.request("/auth/account/delete", { method: "POST", headers: json, body: JSON.stringify({ password: "x" }) }, ENV(new FakeD1()));
    expect(res.status).toBe(401);
  });
});
