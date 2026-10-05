import { describe, expect, it } from "vitest";
import { app } from "../src/index";
import { FakeD1, FakeR2 } from "./fake-d1";
import type { Env } from "../src/env";
import { totpCode } from "../../shared/auth";

const SECRET = "test-signing-secret-at-least-32-chars-long";
const PASSWORD = "correct horse battery";
const ENV = (db: FakeD1): Env => ({ AUTH_DB: db as unknown as D1Database, JWT_SIGNING_SECRET: SECRET, MAIL_ATTACHMENTS: new FakeR2() as unknown as R2Bucket }) as Env;
const json = { "Content-Type": "application/json" };

function cookieFrom(res: Response): string {
  const raw = (res.headers.get("set-cookie") ?? "").split(";")[0];
  if (!raw.startsWith("session=")) throw new Error(`no session cookie: ${res.status}`);
  return raw;
}

async function signup(db: FakeD1, email: string) {
  const res = await app.request("/auth/signup", { method: "POST", headers: json, body: JSON.stringify({ email, password: PASSWORD }) }, ENV(db));
  return (await res.json()) as { user: { id: string; tenant_id: string }; tenant: { id: string; name: string } };
}

/** Password login, walking mandatory MFA enrollment when the account demands it. */
async function login(db: FakeD1, email: string): Promise<string> {
  const res = await app.request("/auth/login", { method: "POST", headers: json, body: JSON.stringify({ email, password: PASSWORD }) }, ENV(db));
  const body = await res.clone().json();
  if (!body.mfa_enrollment_required) return cookieFrom(res);
  const enroll = await app.request("/auth/login/mfa-enroll", { method: "POST", headers: json, body: JSON.stringify({ enrollment_token: body.enrollment_token }) }, ENV(db));
  const { secret } = await enroll.json();
  const confirm = await app.request(
    "/auth/login/mfa-enroll/confirm",
    { method: "POST", headers: json, body: JSON.stringify({ enrollment_token: body.enrollment_token, code: await totpCode(secret) }) },
    ENV(db)
  );
  return cookieFrom(confirm);
}

const call = (db: FakeD1, method: string, path: string, cookie: string, body?: unknown) =>
  app.request(`/auth${path}`, { method, headers: { ...json, cookie }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }, ENV(db));

/** A platform admin in its own tenant, plus an Acme workspace with a tenant_admin, a colleague
 * and an API key, and a second customer (Globex) that must come through untouched. */
async function platform(db: FakeD1) {
  const admin = await signup(db, "platform@example.com");
  const adminCookie = await login(db, "platform@example.com");
  const boss = await signup(db, "boss@acme.example");
  const staff = await signup(db, "staff@acme.example");
  const globex = await signup(db, "owner@globex.example");
  const acme = boss.tenant.id;
  db.users.find((u) => u.email === "staff@acme.example")!.tenant_id = acme;
  db.tenants.find((t) => t.id === acme)!.name = "Acme";
  for (const [id, role] of [[boss.user.id, "tenant_admin"], [staff.user.id, "customer"], [globex.user.id, "tenant_admin"]] as const) {
    await call(db, "PATCH", `/users/${id}`, adminCookie, { status: "active", role });
  }
  const bossCookie = await login(db, "boss@acme.example");
  const staffCookie = await login(db, "staff@acme.example");
  const globexCookie = await login(db, "owner@globex.example");
  expect((await call(db, "PATCH", "/settings", staffCookie, { settings: { council: { byok: "secret" } } })).status).toBe(200);
  expect((await call(db, "POST", "/api-keys", staffCookie, { label: "ci" })).status).toBe(200);
  return { admin, adminCookie, boss, bossCookie, staff, staffCookie, globex, globexCookie, acme };
}

describe("DELETE /users/:id", () => {
  it("lets a tenant_admin permanently remove a colleague, credentials and all", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    expect(db.apiKeys.some((k) => k.created_by_user_id === p.staff.user.id)).toBe(true);

    const res = await call(db, "DELETE", `/users/${p.staff.user.id}`, p.bossCookie, { password: PASSWORD });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ deleted: true, id: p.staff.user.id });
    expect(db.users.find((u) => u.id === p.staff.user.id)).toBeUndefined();
    expect(db.apiKeys.some((k) => k.created_by_user_id === p.staff.user.id)).toBe(false);
    expect((await call(db, "GET", "/me", p.staffCookie)).status).toBe(401);
    // The workspace itself is untouched.
    expect(db.tenants.some((t) => t.id === p.acme)).toBe(true);
  });

  it("requires the manager's password", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    expect((await call(db, "DELETE", `/users/${p.staff.user.id}`, p.bossCookie, { password: "wrong password" })).status).toBe(403);
    expect((await call(db, "DELETE", `/users/${p.staff.user.id}`, p.bossCookie)).status).toBe(403);
    expect(db.users.some((u) => u.id === p.staff.user.id)).toBe(true);
  });

  it("is invisible across tenants and never reaches a platform admin", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    expect((await call(db, "DELETE", `/users/${p.boss.user.id}`, p.globexCookie, { password: PASSWORD })).status).toBe(404);
    // A tenant_admin moved into the platform tenant still can't remove the platform admin.
    db.users.find((u) => u.id === p.boss.user.id)!.tenant_id = p.admin.tenant.id;
    expect((await call(db, "DELETE", `/users/${p.admin.user.id}`, p.bossCookie, { password: PASSWORD })).status).toBe(403);
    expect(db.users.some((u) => u.id === p.admin.user.id)).toBe(true);
  });

  it("refuses deleting yourself and non-managers", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    expect((await call(db, "DELETE", `/users/${p.boss.user.id}`, p.bossCookie, { password: PASSWORD })).status).toBe(409);
    expect((await call(db, "DELETE", `/users/${p.boss.user.id}`, p.staffCookie, { password: PASSWORD })).status).toBe(403);
  });

  it("cleans up the empty workspace left behind by an unapproved signup", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    const pending = await signup(db, "pending@example.com");
    const res = await call(db, "DELETE", `/users/${pending.user.id}`, p.adminCookie, { password: PASSWORD });
    expect(res.status).toBe(200);
    expect(db.tenants.some((t) => t.id === pending.tenant.id)).toBe(false);
  });
});

describe("POST /tenants/:id/delete", () => {
  it("lets a tenant_admin delete their whole workspace with password and typed name", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    const before = { globexUsers: db.users.filter((u) => u.tenant_id === p.globex.tenant.id).length };

    const res = await call(db, "POST", `/tenants/${p.acme}/delete`, p.bossCookie, { password: PASSWORD, confirm_name: "Acme" });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toMatchObject({ deleted: true, tenant_id: p.acme, user_count: 2 });
    expect(res.headers.get("set-cookie")).toMatch(/Max-Age=0/);

    expect(db.tenants.some((t) => t.id === p.acme)).toBe(false);
    expect(db.users.some((u) => u.tenant_id === p.acme)).toBe(false);
    expect(db.sessions.some((s) => s.tenant_id === p.acme)).toBe(false);
    expect(db.apiKeys.some((k) => k.tenant_id === p.acme)).toBe(false);
    expect(db.tenantSettings.some((s) => s.tenant_id === p.acme)).toBe(false);
    expect(db.mfaRecoveryCodes.some((c) => c.user_id === p.boss.user.id || c.user_id === p.staff.user.id)).toBe(false);
    for (const cookie of [p.bossCookie, p.staffCookie]) expect((await call(db, "GET", "/me", cookie)).status).toBe(401);

    // Another customer is untouched.
    expect(db.users.filter((u) => u.tenant_id === p.globex.tenant.id).length).toBe(before.globexUsers);
    expect((await call(db, "GET", "/me", p.globexCookie)).status).toBe(200);

    // The tombstone records the deletion without any member's email.
    expect(db.tenantDeletions).toHaveLength(1);
    expect(db.tenantDeletions[0]).toMatchObject({ tenant_id: p.acme, tenant_name: "Acme", user_count: 2, actor_user_id: p.boss.user.id, downstream_purged_at: null });
    expect(JSON.stringify(db.tenantDeletions)).not.toContain("@acme.example");
  });

  it("refuses a wrong password or a mistyped name, deleting nothing", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    expect((await call(db, "POST", `/tenants/${p.acme}/delete`, p.bossCookie, { password: "nope nope", confirm_name: "Acme" })).status).toBe(403);
    expect((await call(db, "POST", `/tenants/${p.acme}/delete`, p.bossCookie, { password: PASSWORD, confirm_name: "acme" })).status).toBe(400);
    expect(db.tenants.some((t) => t.id === p.acme)).toBe(true);
    expect(db.tenantDeletions).toHaveLength(0);
  });

  it("hides other workspaces from a tenant_admin and refuses non-managers", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    expect((await call(db, "POST", `/tenants/${p.globex.tenant.id}/delete`, p.bossCookie, { password: PASSWORD, confirm_name: p.globex.tenant.name })).status).toBe(404);
    expect((await call(db, "POST", `/tenants/${p.acme}/delete`, p.staffCookie, { password: PASSWORD, confirm_name: "Acme" })).status).toBe(403);
    expect(db.tenants.some((t) => t.id === p.globex.tenant.id)).toBe(true);
  });

  it("lets a platform admin delete a customer workspace, but not their own or one holding an admin", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    expect((await call(db, "POST", `/tenants/${p.admin.tenant.id}/delete`, p.adminCookie, { password: PASSWORD, confirm_name: p.admin.tenant.name })).status).toBe(409);

    await call(db, "PATCH", `/users/${p.globex.user.id}`, p.adminCookie, { role: "admin" });
    expect((await call(db, "POST", `/tenants/${p.globex.tenant.id}/delete`, p.adminCookie, { password: PASSWORD, confirm_name: p.globex.tenant.name })).status).toBe(409);

    const res = await call(db, "POST", `/tenants/${p.acme}/delete`, p.adminCookie, { password: PASSWORD, confirm_name: "Acme" });
    expect(res.status).toBe(200);
    // Not the admin's own workspace, so their cookie stays.
    expect(res.headers.get("set-cookie")).toBeNull();
    expect((await call(db, "GET", "/me", p.adminCookie)).status).toBe(200);
  });
});

describe("tenant deletion purge queue", () => {
  it("lists deletions and lets a platform admin mark downstream data purged", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    await call(db, "POST", `/tenants/${p.acme}/delete`, p.adminCookie, { password: PASSWORD, confirm_name: "Acme" });

    expect((await call(db, "GET", "/tenant-deletions", p.globexCookie)).status).toBe(403);
    const list = await (await call(db, "GET", "/tenant-deletions", p.adminCookie)).json();
    expect(list).toHaveLength(1);
    expect(list[0].downstream_purged_at).toBeNull();

    const marked = await call(db, "POST", `/tenant-deletions/${list[0].id}/purged`, p.adminCookie);
    expect(marked.status).toBe(200);
    expect((await marked.json()).downstream_purged_at).toEqual(expect.any(String));
    expect((await call(db, "POST", "/tenant-deletions/nope/purged", p.adminCookie)).status).toBe(404);
  });
});
