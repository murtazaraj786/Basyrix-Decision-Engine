import { describe, expect, it } from "vitest";
import { app } from "../src/index";
import { FakeD1, FakeR2 } from "./fake-d1";
import type { Env } from "../src/env";
import { totpCode, deleteManagedUser, deleteTenantCascade } from "../../shared/auth";
import { TEST_TURNSTILE_PASS, TEST_TURNSTILE_SECRET } from "./setup";

const SECRET = "test-signing-secret-at-least-32-chars-long";
const PASSWORD = "correct horse battery";
const ENV = (db: FakeD1): Env => ({ AUTH_DB: db as unknown as D1Database, JWT_SIGNING_SECRET: SECRET, MAIL_ATTACHMENTS: new FakeR2() as unknown as R2Bucket, TURNSTILE_SECRET_KEY: TEST_TURNSTILE_SECRET, SIGNUP_MAX_PER_DOMAIN_DAY: "1000", SIGNUP_MAX_PER_DOMAIN_MONTH: "1000" }) as Env;
const json = { "Content-Type": "application/json" };

function cookieFrom(res: Response): string {
  const raw = (res.headers.get("set-cookie") ?? "").split(";")[0];
  if (!raw.startsWith("session=")) throw new Error(`no session cookie: ${res.status}`);
  return raw;
}

let signups = 0;
async function signup(db: FakeD1, email: string) {
  const res = await app.request("/auth/signup", { method: "POST", headers: { ...json, "CF-Connecting-IP": `198.18.0.${++signups}` }, body: JSON.stringify({ email, password: PASSWORD, turnstile_token: TEST_TURNSTILE_PASS }) }, ENV(db));
  const row = db.users.find((u) => u.email === email);
  if (row) row.email_verify_required = 0; // as if the emailed link was followed
  return (await res.json()) as { user: { id: string; tenant_id: string }; tenant: { id: string; name: string } };
}

/** Password login, walking mandatory MFA enrollment when the account demands it. */
async function login(db: FakeD1, email: string): Promise<string> {
  const res = await app.request("/auth/login", { method: "POST", headers: json, body: JSON.stringify({ email, password: PASSWORD }) }, ENV(db));
  const body = await res.clone().json();
  if (body.mfa_required) {
    const user = db.users.find(u => u.email === email)!;
    const verified = await app.request('/auth/login/mfa', { method: 'POST', headers: json,
      body: JSON.stringify({ mfa_token: body.mfa_token, code: await totpCode(user.mfa_secret!) }) }, ENV(db));
    return cookieFrom(verified);
  }
  if (!body.mfa_enrollment_required) return cookieFrom(res);
  const enroll = await app.request("/auth/login/mfa-enroll", { method: "POST", headers: json, body: JSON.stringify({ enrollment_token: body.enrollment_token }) }, ENV(db));
  const { secret } = await enroll.json();
  const confirm = await app.request(
    "/auth/login/mfa-enroll/confirm",
    { method: "POST", headers: json, body: JSON.stringify({ enrollment_token: body.enrollment_token, code: await totpCode(secret, Date.now() / 1000 - 30) }) },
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
  expect((await call(db, "PATCH", "/settings", staffCookie, { settings: { council: { members: [] } } })).status).toBe(200);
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
    expect((await call(db, "GET", "/me", p.bossCookie)).status).toBe(401);
    const movedCookie = await login(db, "boss@acme.example");
    expect((await call(db, "DELETE", `/users/${p.admin.user.id}`, movedCookie, { password: PASSWORD })).status).toBe(403);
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
    db.setupCredentials.push(
      { tenant_id: p.acme, owner: "", provider: "torq", envelope: "encrypted-acme" },
      { tenant_id: p.globex.tenant.id, owner: "", provider: "torq", envelope: "encrypted-globex" },
    );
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
    expect(db.setupCredentials.map(({ tenant_id }) => tenant_id)).toEqual([p.globex.tenant.id]);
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

    // Purged rows leave the default (pending) view, so pending work can't be buried under them.
    expect(await (await call(db, "GET", "/tenant-deletions", p.adminCookie)).json()).toEqual([]);
    expect(await (await call(db, "GET", "/tenant-deletions?include_purged=true", p.adminCookie)).json()).toHaveLength(1);
  });
});

describe("deletion is atomic with its authorisation", () => {
  it("a managed-user delete is a no-op if the target became a platform admin or moved tenant", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    const D = db as unknown as D1Database;
    // Authorised against the old snapshot (a customer in Acme), then promoted before the delete.
    db.users.find((u) => u.id === p.staff.user.id)!.roles = JSON.stringify(["admin"]);
    expect(await deleteManagedUser(D, p.staff.user.id, { tenant_id: p.acme, allowPlatformAdmin: false })).toBe(false);
    expect(db.users.some((u) => u.id === p.staff.user.id)).toBe(true);
    expect(db.sessions.some((s) => s.user_id === p.staff.user.id)).toBe(true);

    db.users.find((u) => u.id === p.staff.user.id)!.roles = JSON.stringify(["customer"]);
    expect(await deleteManagedUser(D, p.staff.user.id, { tenant_id: p.globex.tenant.id, allowPlatformAdmin: false })).toBe(false);
    expect(db.users.some((u) => u.id === p.staff.user.id)).toBe(true);

    expect(await deleteManagedUser(D, p.staff.user.id, { tenant_id: p.acme, allowPlatformAdmin: false })).toBe(true);
  });

  it("a workspace delete touches nothing if a member is a platform admin when the batch runs", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    db.users.find((u) => u.id === p.staff.user.id)!.roles = JSON.stringify(["admin"]);
    const before = { users: db.users.length, sessions: db.sessions.length, keys: db.apiKeys.length, settings: db.tenantSettings.length };
    const result = await deleteTenantCascade(db as unknown as D1Database, p.acme, { user_id: p.boss.user.id, tenant_id: p.acme });
    expect(result.outcome).toBe("has_platform_admin");
    expect({ users: db.users.length, sessions: db.sessions.length, keys: db.apiKeys.length, settings: db.tenantSettings.length }).toEqual(before);
    expect(db.tenantDeletions).toHaveLength(0);
  });
});

describe("rate-limit rows don't outlive the account", () => {
  it("deleting a user removes their login, reset and invite rows and their per-user keys", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    const invited = await call(db, "POST", "/users", p.bossCookie, { email: "Joiner@Acme.example", role: "demo" });
    expect(invited.status).toBe(201);
    const joiner = (await invited.json()).user.id as string;
    for (const email of ["joiner@acme.example", "reset:joiner@acme.example"]) db.loginAttempts.push({ email, failed_count: 1, locked_until: null, updated_at: "now" });
    expect(db.loginAttempts.some((a) => a.email === "invite:joiner@acme.example")).toBe(true);

    expect((await call(db, "DELETE", `/users/${joiner}`, p.bossCookie, { password: PASSWORD })).status).toBe(200);
    expect(db.loginAttempts.filter((a) => a.email.includes("joiner@acme.example"))).toEqual([]);
  });

  it("deleting a workspace removes every email- and id-keyed row of its members", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    for (const email of ["staff@acme.example", "reset:boss@acme.example", "invite:staff@acme.example", `invite-by:${p.boss.user.id}`, `reauth:${p.staff.user.id}`, "owner@globex.example"]) {
      db.loginAttempts.push({ email, failed_count: 1, locked_until: null, updated_at: "now" });
    }
    expect((await call(db, "POST", `/tenants/${p.acme}/delete`, p.bossCookie, { password: PASSWORD, confirm_name: "Acme" })).status).toBe(200);
    // Per-network and per-domain signup budgets and session budgets are not anyone's account data;
    // they stay, so deleting accounts cannot reset them. Globex's owner is untouched.
    expect(db.loginAttempts.map((a) => a.email).filter((e) => !/^(signup-ip|signup-ip-day|signup-domain-day|signup-domain-month|session-ip):/.test(e)).sort()).toEqual(["owner@globex.example", "signup-mailbox:owner@globex.example"]);
  });
});

describe("large workspaces", () => {
  it("deletes 60 members' rate-limit rows in a handful of statements", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    for (let i = 0; i < 60; i++) {
      db.users.push({ ...db.users.find((u) => u.id === p.staff.user.id)!, id: `bulk-${i}`, email: `bulk${i}@acme.example` });
      db.loginAttempts.push({ email: `reset:bulk${i}@acme.example`, failed_count: 1, locked_until: null, updated_at: "now" });
      db.loginAttempts.push({ email: `mail-key-approval:bulk-${i}`, failed_count: 1, locked_until: null, updated_at: "now" });
    }
    const batchSizes: number[] = [];
    const batch = db.batch.bind(db);
    db.batch = async (statements) => (batchSizes.push(statements.length), batch(statements));
    expect((await call(db, "POST", `/tenants/${p.acme}/delete`, p.bossCookie, { password: PASSWORD, confirm_name: "Acme" })).status).toBe(200);
    expect(db.users.filter((u) => u.tenant_id === p.acme)).toEqual([]);
    expect(db.loginAttempts.filter((a) => a.email.includes("@acme.example"))).toEqual([]);
    expect(db.loginAttempts.filter((a) => a.email.startsWith('mail-key-approval:bulk-'))).toEqual([]);
    // 62 members x 8 keys = 496 keys -> 6 chunked statements, plus 10 fixed ones including the credential vault.
    expect(Math.max(...batchSizes)).toBe(16);
  });
});

describe("password re-check", () => {
  it("locks destructive actions after five wrong passwords without locking sign-in", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    for (let i = 0; i < 5; i++) {
      expect((await call(db, "DELETE", `/users/${p.staff.user.id}`, p.bossCookie, { password: "wrong password" })).status).toBe(403);
    }
    const locked = await call(db, "DELETE", `/users/${p.staff.user.id}`, p.bossCookie, { password: PASSWORD });
    expect(locked.status).toBe(429);
    expect(locked.headers.get("retry-after")).toMatch(/^\d+$/);
    expect(db.users.some((u) => u.id === p.staff.user.id)).toBe(true);
    // The login lockout is a different key: the owner can still sign in.
    // (Already enrolled in MFA, so a correct password gets the second-factor challenge, not a 429.)
    const signIn = await app.request("/auth/login", { method: "POST", headers: json, body: JSON.stringify({ email: "boss@acme.example", password: PASSWORD }) }, ENV(db));
    expect(signIn.status).toBe(200);
    expect((await signIn.json()).mfa_required).toBe(true);
  });

  it("tells a historical passwordless account to set a password first", async () => {
    const db = new FakeD1();
    const p = await platform(db);
    db.users.find((u) => u.id === p.admin.user.id)!.password_hash = "access-only:no-password-set";
    const res = await call(db, "DELETE", `/users/${p.staff.user.id}`, p.adminCookie, { password: "anything at all" });
    expect(res.status).toBe(409);
    expect((await res.json()).detail).toMatch(/password reset/);
    const me = await (await call(db, "GET", "/profile", p.adminCookie)).json();
    expect(me.user.password_setup_required).toBe(true);
  });
});
