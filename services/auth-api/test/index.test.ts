import { afterEach, describe, expect, it, vi } from "vitest";
import handler, { app } from "../src/index";
import { FakeD1, FakeR2 } from "./fake-d1";
import type { Env } from "../src/env";
import { verifyPassword, totpCode, qrRows, hashSecret as hashSecretForTest } from "../../shared/auth";
import { TEST_TURNSTILE_PASS, TEST_TURNSTILE_SECRET } from "./setup";

/** Hand-rolled at an arbitrary iteration count, same "pbkdf2:<iterations>:<salt>:<hash>" format
 * hashPassword() produces -- used to simulate a legacy hash from before PBKDF2_ITERATIONS was
 * raised, since hashPassword() itself always hashes at today's target and can't produce one. */
async function hashAtIterations(password: string, iterations: number): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256);
  const toHex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `pbkdf2:${iterations}:${toHex(salt)}:${toHex(bits)}`;
}

const SECRET = "test-signing-secret-at-least-32-chars-long";
const TEST_ENV = (db: FakeD1, overrides: Partial<Env> = {}): Env =>
  ({
    AUTH_DB: db as unknown as D1Database,
    JWT_SIGNING_SECRET: SECRET,
    MAIL_ATTACHMENTS: new FakeR2() as unknown as R2Bucket,
    TURNSTILE_SECRET_KEY: TEST_TURNSTILE_SECRET,
    // Fixtures sign up many accounts at example.com; the per-domain budget has its own tests.
    SIGNUP_MAX_PER_DOMAIN_DAY: "1000",
    SIGNUP_MAX_PER_DOMAIN_MONTH: "1000",
    ...overrides,
  }) as Env;

function sessionCookieFrom(res: Response): string {
  const raw = res.headers.get("set-cookie") ?? "";
  const match = raw.split(";")[0];
  if (!match?.startsWith("session=")) throw new Error(`no session cookie in response: ${raw}`);
  return match;
}

// Each helper signup comes from its own address, so the per-network signup budget only bites in the
// tests that are about it.
let signupNetwork = 0;
const nextNetwork = () => `198.18.${Math.floor(++signupNetwork / 250)}.${signupNetwork % 250}`;

/** Signs up past the CAPTCHA, and (unless `confirm` is false) confirms the email the way following
 * the emailed link would, so tests about something else get an account that can sign in. */
async function signup(db: FakeD1, email = "analyst@example.com", password = "correct horse battery", role?: string, confirm = true) {
  const res = await app.request(
    "/auth/signup",
    {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": nextNetwork() },
      body: JSON.stringify({ email, password, turnstile_token: TEST_TURNSTILE_PASS, ...(role ? { role } : {}) }),
    },
    TEST_ENV(db)
  );
  if (confirm) {
    const row = db.users.find((u) => u.email === email);
    if (row) row.email_verify_required = 0;
  }
  const rawCookie = res.headers.get("set-cookie") ?? "";
  return { res, cookie: rawCookie.includes("session=") ? sessionCookieFrom(res) : "", body: await res.clone().json() };
}

/** Most tests care about a non-admin signup, so burn the first-user admin bootstrap up front. */
async function signupNonFirst(db: FakeD1, email: string, role?: string, password = "correct horse battery") {
  await signup(db, "first-user@example.com", "correct horse battery");
  return signup(db, email, password, role);
}

/** Signing in an already-approved account -- signup only returns a cookie for the bootstrap admin,
 * so any test needing a session for an approved non-first user has to log in for it. */
async function login(db: FakeD1, email: string, password = "correct horse battery") {
  const res = await completeMfaEnrollment(
    db,
    await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) },
      TEST_ENV(db)
    )
  );
  return { res, cookie: sessionCookieFrom(res) };
}

/**
 * New accounts must enroll MFA at their first password login, so a login response may be an
 * enrollment demand rather than a session. Tests about something else just want the session: this
 * walks enrollment with a real TOTP code and returns the response that carries the cookie. Any
 * other response is returned untouched.
 */
async function completeMfaEnrollment(db: FakeD1, res: Response): Promise<Response> {
  const body = await res.clone().json().catch(() => ({}));
  if (!body.mfa_enrollment_required) return res;
  const enroll = await app.request(
    "/auth/login/mfa-enroll",
    { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enrollment_token: body.enrollment_token }) },
    TEST_ENV(db)
  );
  const { secret } = await enroll.json();
  return app.request(
    "/auth/login/mfa-enroll/confirm",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enrollment_token: body.enrollment_token, code: await totpCode(secret) }),
    },
    TEST_ENV(db)
  );
}

describe("GET /health", () => {
  it("reports ok", async () => {
    const res = await app.request("/auth/health", {}, TEST_ENV(new FakeD1()));
    expect(res.status).toBe(200);
    expect((await res.json()).service).toBe("auth-api");
  });
});

describe("POST /signup", () => {
  it("creates the bootstrap tenant + admin user and returns a session cookie", async () => {
    const { res, cookie, body } = await signup(new FakeD1());
    expect(res.status).toBe(200);
    expect(cookie).toMatch(/^session=/);
    expect(body.user.email).toBe("analyst@example.com");
    expect(body.user.status).toBe("active");
    expect(body.tenant.id).toBe(body.user.tenant_id);
  });

  it("makes the very first user an admin regardless of the role they asked for", async () => {
    const { body } = await signup(new FakeD1(), "founder@example.com", "correct horse battery", "shield_atlas");
    expect(body.user.roles).toEqual(["admin"]);
  });

  it("puts the second user into pending approval and records the requested role", async () => {
    const { res, cookie, body } = await signupNonFirst(new FakeD1(), "second@example.com", "shield_atlas");
    expect(res.status).toBe(202);
    expect(cookie).toBe("");
    expect(body.approval_required).toBe(true);
    expect(body.user.status).toBe("pending");
    expect(body.user.roles).toEqual(["pending"]);
    expect(body.user.requested_role).toBe("shield_atlas");
  });

  it("defaults pending signups to the Atlas and Shield customer role when none is requested", async () => {
    const { body } = await signupNonFirst(new FakeD1(), "norole@example.com");
    expect(body.user.status).toBe("pending");
    expect(body.user.roles).toEqual(["pending"]);
    expect(body.user.requested_role).toBe("shield_atlas");
  });

  it("lets signup request only the Atlas and Shield customer role", async () => {
    for (const role of ["customer", "enterprise_customer", "demo", "atlas", "soc", "tenant_admin", "operate", "mail"]) {
      const { res } = await signupNonFirst(new FakeD1(), `req-${role}@example.com`, role);
      expect(res.status, role).toBe(400);
    }
  });

  it("approves a signup that requested the legacy customer role as the basic Atlas and Shield role", async () => {
    // A request filed before `customer` left self-service signup must not become all-access on approval.
    const db = new FakeD1();
    const { cookie: adminCookie } = await signup(db, "first-user@example.com");
    const { body: pending } = await signup(db, "oldrequest@example.com", "correct horse battery", "shield_atlas");
    db.users.find((u) => u.id === pending.user.id)!.requested_role = "customer";
    const res = await app.request(
      `/auth/users/${pending.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    expect((await res.json()).user.roles).toEqual(["shield_atlas"]);
  });

  it("lets an admin grant enterprise_customer, and still accept the legacy customer role", async () => {
    const db = new FakeD1();
    const { cookie: adminCookie } = await signup(db, "first-user@example.com");
    for (const role of ["enterprise_customer", "customer", "shield_atlas", "demo", "atlas", "soc"]) {
      const { body: pending } = await signup(db, `grant-${role}@example.com`, "correct horse battery");
      const res = await app.request(
        `/auth/users/${pending.user.id}`,
        { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active", role }) },
        TEST_ENV(db)
      );
      expect(res.status, role).toBe(200);
      expect((await res.json()).user.roles, role).toEqual([role]);
    }
  });

  it("lets enterprise_customer manage API keys but not shield_atlas", async () => {
    const db = new FakeD1();
    const { cookie: adminCookie } = await signup(db, "first-user@example.com");
    const cookies: Record<string, string> = {};
    for (const role of ["enterprise_customer", "shield_atlas"]) {
      const { body: pending } = await signup(db, `keys-${role}@example.com`, "correct horse battery");
      await app.request(
        `/auth/users/${pending.user.id}`,
        { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active", role }) },
        TEST_ENV(db)
      );
      cookies[role] = (await login(db, `keys-${role}@example.com`)).cookie;
    }
    const mint = (cookie: string) =>
      app.request("/auth/api-keys", { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ label: "bot" }) }, TEST_ENV(db));
    expect((await mint(cookies.enterprise_customer)).status).toBe(200);
    expect((await mint(cookies.shield_atlas)).status).toBe(403);
  });

  it("refuses to grant admin through the signup body", async () => {
    const db = new FakeD1();
    await signup(db, "first-user@example.com");
    const res = await app.request(
      "/auth/signup",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "sneaky@example.com", password: "correct horse battery", role: "admin" }),
      },
      TEST_ENV(db)
    );
    expect(res.status).toBe(400);
  });

  it("rejects an unknown role", async () => {
    const db = new FakeD1();
    await signup(db, "first-user@example.com");
    const res = await app.request(
      "/auth/signup",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "who@example.com", password: "correct horse battery", role: "superuser" }),
      },
      TEST_ENV(db)
    );
    expect(res.status).toBe(400);
  });

  it("rejects an invalid email", async () => {
    const res = await app.request(
      "/auth/signup",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "not-an-email", password: "12345678" }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("rejects a short password", async () => {
    const res = await app.request(
      "/auth/signup",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "a@b.com", password: "short" }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("rejects an oversized password (DoS guard on PBKDF2 cost, not just style)", async () => {
    const res = await app.request(
      "/auth/signup",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "a@b.com", password: "x".repeat(257) }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("rejects an oversized tenant_name", async () => {
    const res = await app.request(
      "/auth/signup",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "a@b.com", password: "12345678", tenant_name: "x".repeat(201) }),
      },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("rejects an oversized email", async () => {
    const res = await app.request(
      "/auth/signup",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: `${"x".repeat(250)}@b.com`, password: "12345678" }),
      },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("rejects a duplicate email with 409", async () => {
    const db = new FakeD1();
    await signup(db, "dupe@example.com");
    const res = await app.request(
      "/auth/signup",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "dupe@example.com", password: "another password", turnstile_token: TEST_TURNSTILE_PASS }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(409);
  });

  it("500s clearly if JWT_SIGNING_SECRET isn't configured", async () => {
    const res = await app.request(
      "/auth/signup",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "a@b.com", password: "12345678" }) },
      TEST_ENV(new FakeD1(), { JWT_SIGNING_SECRET: undefined })
    );
    expect(res.status).toBe(500);
  });
});

describe("POST /login", () => {
  it("logs in with the right password and returns a session cookie", async () => {
    const db = new FakeD1();
    await signup(db, "login@example.com", "correct horse battery");
    // An account that predates mandatory MFA: password alone still yields a session.
    db.users.find((u) => u.email === "login@example.com")!.mfa_required = 0;
    const res = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "login@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    expect(sessionCookieFrom(res)).toMatch(/^session=/);
  });

  it("signs a pending account in as the basic `pending` role only", async () => {
    const db = new FakeD1();
    await signup(db, "admin@example.com", "correct horse battery");
    await signup(db, "pending@example.com", "correct horse battery", "shield_atlas");
    // Even a stray role on the unapproved row must not widen what the session can reach.
    db.users.find((u) => u.email === "pending@example.com")!.roles = JSON.stringify(["pending", "admin"]);

    const { cookie } = await login(db, "pending@example.com");
    const me = await (await app.request("/auth/me", { headers: { cookie } }, TEST_ENV(db))).json();
    expect(me.roles).toEqual(["pending"]);
    const asPending = (method: string, path: string, body?: unknown) =>
      app.request(`/auth${path}`, { method, headers: { cookie, "Content-Type": "application/json" }, ...(body ? { body: JSON.stringify(body) } : {}) }, TEST_ENV(db));
    // No API keys, settings, users, workspaces or mail before approval.
    expect((await asPending("POST", "/api-keys", { label: "bot" })).status).toBe(403);
    expect((await asPending("GET", "/settings")).status).toBe(403);
    expect((await asPending("PATCH", "/settings", { settings: { x: 1 } })).status).toBe(403);
    expect((await asPending("GET", "/users")).status).toBe(403);
    expect((await asPending("GET", "/tenants")).status).toBe(403);
    expect((await asPending("POST", "/mail-key-approval", { challenge_id: "00000000-0000-0000-0000-000000000000" })).status).toBe(403);
  });

  it("refuses to sign in a signup that has not confirmed its email", async () => {
    const db = new FakeD1();
    await signup(db, "admin@example.com", "correct horse battery");
    await signup(db, "unconfirmed@example.com", "correct horse battery", undefined, false);
    const res = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "unconfirmed@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(403);
    expect((await res.json()).email_verification_required).toBe(true);
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("lets an admin approve a pending account into its requested role", async () => {
    const db = new FakeD1();
    const { cookie: adminCookie } = await signup(db, "admin@example.com", "correct horse battery");
    const { body: pending } = await signup(db, "basic@example.com", "correct horse battery", "shield_atlas");

    const approve = await app.request(
      `/auth/users/${pending.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active" }) },
      TEST_ENV(db)
    );
    expect(approve.status).toBe(200);
    expect((await approve.json()).user.roles).toEqual(["shield_atlas"]);

    const login = await completeMfaEnrollment(
      db,
      await app.request(
        "/auth/login",
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "basic@example.com", password: "correct horse battery" }) },
        TEST_ENV(db)
      )
    );
    expect(login.status).toBe(200);
    expect(sessionCookieFrom(login)).toMatch(/^session=/);
  });

  it("rejects a wrong password with 401", async () => {
    const db = new FakeD1();
    await signup(db, "login2@example.com", "correct horse battery");
    const res = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "login2@example.com", password: "wrong password" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(401);
  });

  it("opportunistically upgrades a legacy low-iteration hash on successful login", async () => {
    const db = new FakeD1();
    await signup(db, "legacy@example.com", "correct horse battery");
    const user = db.users.find((u) => u.email === "legacy@example.com")!;
    // Any value below the current target; kept far below so this test doesn't have to move every
    // time the deployment's supported iteration count changes.
    const legacyHash = await hashAtIterations("correct horse battery", 1000);
    user.password_hash = legacyHash;

    const res = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "legacy@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(200);

    const updated = db.users.find((u) => u.email === "legacy@example.com")!;
    expect(updated.password_hash).not.toBe(legacyHash);
    expect(updated.password_hash.split(":")[1]).toBe("600000");
    // The upgrade must not itself change what password logs the account in.
    expect(await verifyPassword("correct horse battery", updated.password_hash)).toBe(true);
  });

  it("leaves an already-current-strength hash untouched on login", async () => {
    const db = new FakeD1();
    await signup(db, "current@example.com", "correct horse battery");
    const before = db.users.find((u) => u.email === "current@example.com")!.password_hash;

    await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "current@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );

    const after = db.users.find((u) => u.email === "current@example.com")!.password_hash;
    expect(after).toBe(before);
  });

  it("rejects an oversized password with 400, not by hashing it", async () => {
    const db = new FakeD1();
    await signup(db, "login3@example.com", "correct horse battery");
    const res = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "login3@example.com", password: "x".repeat(257) }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(400);
  });

  it("rejects an unknown email with the same 401 (no user enumeration)", async () => {
    const res = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "nobody@example.com", password: "whatever1" }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(401);
    expect((await res.json()).detail).toBe("invalid email or password");
  });

  it("locks an email bucket on the fifth failed login attempt", async () => {
    const db = new FakeD1();
    await signup(db, "locked@example.com", "correct horse battery");

    for (let i = 0; i < 4; i++) {
      const res = await app.request(
        "/auth/login",
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "locked@example.com", password: "wrong password", turnstile_token: TEST_TURNSTILE_PASS }) },
        TEST_ENV(db)
      );
      expect(res.status).toBe(401);
      expect((await res.json()).attempts_remaining).toBe(4 - i);
    }

    const locked = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "locked@example.com", password: "wrong password", turnstile_token: TEST_TURNSTILE_PASS }) },
      TEST_ENV(db)
    );
    expect(locked.status).toBe(429);
    expect(locked.headers.get("retry-after")).toBeTruthy();

    const stillLocked = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "locked@example.com", password: "correct horse battery", turnstile_token: TEST_TURNSTILE_PASS }) },
      TEST_ENV(db)
    );
    expect(stillLocked.status).toBe(429);
  });

  it("asks for a CAPTCHA after two wrong passwords, the same for unknown addresses", async () => {
    const db = new FakeD1();
    await signup(db, "guessed@example.com", "correct horse battery");
    const attempt = (email: string, password: string, token?: string) =>
      app.request("/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password, ...(token ? { turnstile_token: token } : {}) }) }, TEST_ENV(db));
    for (const email of ["guessed@example.com", "nobody-here@example.com"]) {
      expect((await (await attempt(email, "wrong one")).json()).captcha_required).toBeUndefined();
      const second = await attempt(email, "wrong two");
      expect(second.status).toBe(401);
      expect((await second.json()).captcha_required).toBe(true);
      // Without a solved token the attempt is refused before the password is checked, and not counted.
      const unsolved = await attempt(email, "correct horse battery");
      expect(unsolved.status).toBe(400);
      expect((await unsolved.json()).captcha_required).toBe(true);
      expect((await attempt(email, "correct horse battery", "forged-token")).status).toBe(400);
    }
    expect(db.loginAttempts.find((a) => a.email === "guessed@example.com")?.failed_count).toBe(2);
    // A solved check lets the right password through to the next step. (The counter clears only once
    // sign-in completes, MFA included, so it is not cleared here.)
    expect((await attempt("guessed@example.com", "correct horse battery", TEST_TURNSTILE_PASS)).status).toBe(200);
  });

  it("clears failed-login state after a successful login", async () => {
    const db = new FakeD1();
    await signup(db, "clear-lock@example.com", "correct horse battery");

    const bad = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "clear-lock@example.com", password: "wrong password" }) },
      TEST_ENV(db)
    );
    expect(bad.status).toBe(401);
    expect(db.loginAttempts).toHaveLength(1);

    const good = await completeMfaEnrollment(db, await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "clear-lock@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    ));
    expect(good.status).toBe(200);
    // Only the per-network session budget remains; the per-account failure count is gone.
    expect(db.loginAttempts.filter((a) => !a.email.startsWith("session-ip:") && !a.email.startsWith("signup-ip"))).toHaveLength(0);
  });
});

describe("signup leaves no empty tenants behind", () => {
  it("rolls the tenant back when the user can't be created", async () => {
    const db = new FakeD1();
    await signup(db, "first-user@example.com", "correct horse battery");
    const tenantsBefore = db.tenants.length;

    // A duplicate email is the reachable way to make createUser fail. The tenant is written before
    // the user, so without the rollback this would strand one empty workspace per attempt -- which
    // is how 14 orphans accumulated in production on 2026-08-11.
    const duplicate = await signup(db, "first-user@example.com", "correct horse battery");
    expect(duplicate.res.status).toBe(409);
    expect(db.tenants).toHaveLength(tenantsBefore);
  });

  it("keeps the tenant when signup succeeds", async () => {
    const db = new FakeD1();
    await signup(db, "first-user@example.com", "correct horse battery");
    const { res } = await signup(db, "second@example.com", "correct horse battery");
    expect(res.status).toBe(202);
    expect(db.tenants).toHaveLength(2);
    expect(db.tenants.every((tenant) => db.users.some((user) => user.tenant_id === tenant.id))).toBe(true);
  });
});

describe("PATCH /users/:id cannot strip the platform's last admin", () => {
  async function patchUser(db: FakeD1, cookie: string, id: string, body: unknown) {
    return app.request(
      `/auth/users/${id}`,
      { method: "PATCH", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify(body) },
      TEST_ENV(db)
    );
  }

  it("refuses to let an admin demote themselves", async () => {
    const db = new FakeD1();
    const { cookie, body } = await signup(db, "boss@example.com", "correct horse battery");

    const res = await patchUser(db, cookie, body.user.id, { role: "demo" });
    expect(res.status).toBe(409);

    const profile = await app.request("/auth/profile", { headers: { cookie } }, TEST_ENV(db));
    expect((await profile.json()).user.roles).toEqual(["admin"]);
  });

  it("refuses to let an admin disable themselves", async () => {
    const db = new FakeD1();
    const { cookie, body } = await signup(db, "boss@example.com", "correct horse battery");

    expect((await patchUser(db, cookie, body.user.id, { status: "disabled" })).status).toBe(409);
    const profile = await app.request("/auth/profile", { headers: { cookie } }, TEST_ENV(db));
    expect((await profile.json()).user.status).toBe("active");
  });

  // The self-check keys off auth.subject being a user id, which holds only because requireAdmin()
  // admits sessions and nothing else. If that ever loosens to accept API keys -- whose subject is
  // "api-key:<label>" -- the guard silently stops matching and self-demotion returns.
  it("keeps admin routes session-only, which is what makes the self-check sound", async () => {
    const db = new FakeD1();
    const { cookie, body } = await signup(db, "boss@example.com", "correct horse battery");
    const keyRes = await app.request(
      "/auth/api-keys",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ label: "ci-bot" }) },
      TEST_ENV(db)
    );
    const { key } = await keyRes.json();

    const res = await app.request(
      `/auth/users/${body.user.id}`,
      { method: "PATCH", headers: { "x-api-key": key, "Content-Type": "application/json" }, body: JSON.stringify({ role: "demo" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(403);
  });

  it("still allows demoting another admin while one remains", async () => {
    const db = new FakeD1();
    const { cookie, body: first } = await signup(db, "boss@example.com", "correct horse battery");
    const { body: second } = await signup(db, "deputy@example.com", "correct horse battery");

    // Promote the second account so there are genuinely two admins, then demote it again.
    expect((await patchUser(db, cookie, second.user.id, { status: "active", role: "admin" })).status).toBe(200);
    const res = await patchUser(db, cookie, second.user.id, { role: "demo" });
    expect(res.status).toBe(200);
    expect((await res.json()).user.roles).toEqual(["demo"]);

    // ...and the original admin is untouched.
    const profile = await app.request("/auth/profile", { headers: { cookie } }, TEST_ENV(db));
    expect((await profile.json()).user.id).toBe(first.user.id);
  });
});

describe("tenant_admin manages its own tenant and nothing beyond it", () => {
  /** A platform admin, plus a tenant_admin in a separate tenant with a colleague alongside them. */
  async function twoTenants(db: FakeD1) {
    const platform = await signup(db, "platform@example.com", "correct horse battery");
    const boss = await signup(db, "boss@acme.example", "correct horse battery");
    const staff = await signup(db, "staff@acme.example", "correct horse battery");

    // Put both Acme accounts in one tenant, and make one of them its tenant_admin.
    const acme = boss.body.tenant.id;
    db.users.find((u) => u.email === "staff@acme.example")!.tenant_id = acme;
    await app.request(
      `/auth/users/${boss.body.user.id}`,
      { method: "PATCH", headers: { cookie: platform.cookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active", role: "tenant_admin" }) },
      TEST_ENV(db)
    );
    await app.request(
      `/auth/users/${staff.body.user.id}`,
      { method: "PATCH", headers: { cookie: platform.cookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active", role: "demo" }) },
      TEST_ENV(db)
    );
    return { platform, boss: { ...boss, cookie: await loginCookie(db, "boss@acme.example") }, staff, acme };
  }

  async function loginCookie(db: FakeD1, email: string) {
    return (await login(db, email)).cookie;
  }

  it("sees only its own tenant's users, never the whole platform", async () => {
    const db = new FakeD1();
    const { platform, boss, acme } = await twoTenants(db);

    const mine = await app.request("/auth/users", { headers: { cookie: boss.cookie } }, TEST_ENV(db));
    const visible = await mine.json();
    expect(mine.status).toBe(200);
    expect(visible.every((user: { tenant_id: string }) => user.tenant_id === acme)).toBe(true);
    expect(visible.map((user: { email: string }) => user.email)).not.toContain("platform@example.com");

    // The platform admin still sees everyone.
    const all = await app.request("/auth/users", { headers: { cookie: platform.cookie } }, TEST_ENV(db));
    expect((await all.json()).length).toBeGreaterThan(visible.length);
  });

  it("can role a colleague inside its own tenant", async () => {
    const db = new FakeD1();
    const { boss, staff } = await twoTenants(db);

    const res = await app.request(
      `/auth/users/${staff.body.user.id}`,
      { method: "PATCH", headers: { cookie: boss.cookie, "Content-Type": "application/json" }, body: JSON.stringify({ role: "tenant_admin" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    expect((await res.json()).user.roles).toEqual(["tenant_admin"]);
  });

  it("cannot touch a user in another tenant, and isn't told they exist", async () => {
    const db = new FakeD1();
    const { boss, platform } = await twoTenants(db);

    const res = await app.request(
      `/auth/users/${platform.body.user.id}`,
      { method: "PATCH", headers: { cookie: boss.cookie, "Content-Type": "application/json" }, body: JSON.stringify({ role: "demo" }) },
      TEST_ENV(db)
    );
    // 404 rather than 403 -- a 403 would confirm the account exists, turning this into a probe.
    expect(res.status).toBe(404);
  });

  it("cannot promote anyone -- including itself -- to platform admin", async () => {
    const db = new FakeD1();
    const { boss, staff } = await twoTenants(db);

    for (const target of [staff.body.user.id, boss.body.user.id]) {
      const res = await app.request(
        `/auth/users/${target}`,
        { method: "PATCH", headers: { cookie: boss.cookie, "Content-Type": "application/json" }, body: JSON.stringify({ role: "admin" }) },
        TEST_ENV(db)
      );
      expect(res.status, target).toBe(403);
    }
  });

  it("cannot remove its own management access either", async () => {
    const db = new FakeD1();
    const { boss } = await twoTenants(db);

    const res = await app.request(
      `/auth/users/${boss.body.user.id}`,
      { method: "PATCH", headers: { cookie: boss.cookie, "Content-Type": "application/json" }, body: JSON.stringify({ role: "demo" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(409);
  });

  function createUserRequest(db: FakeD1, cookie: string, body: Record<string, unknown>, env: Partial<Env> = {}) {
    return app.request(
      "/auth/users",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify(body) },
      TEST_ENV(db, env)
    );
  }

  function inviteTokenFrom(inviteUrl: string): string {
    return new URL(inviteUrl).searchParams.get("invite_token")!;
  }

  async function acceptInvite(db: FakeD1, token: string, password = "invitee chose this one") {
    return app.request(
      "/auth/password-reset/confirm",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token, password }) },
      TEST_ENV(db)
    );
  }

  function loginStatus(db: FakeD1, email: string, password: string) {
    return app
      .request("/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) }, TEST_ENV(db))
      .then((res) => res.status);
  }

  it("invites a user into its own tenant who has no usable password until they accept", async () => {
    const db = new FakeD1();
    const { boss, acme } = await twoTenants(db);

    const res = await createUserRequest(db, boss.cookie, { email: "joiner@acme.example", role: "soc" });
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.user).toMatchObject({
      email: "joiner@acme.example",
      tenant_id: acme,
      roles: ["soc"],
      status: "active",
      approved_by: boss.body.user.id,
      invite_pending: true,
    });
    expect(body.user.password_hash).toBeUndefined();
    // No EMAIL binding in tests, so the link comes back for the manager to pass on.
    expect(body.invite_sent).toBe(false);
    expect(body.invite_url).toContain("/login?invite_token=bxr_");

    // Nothing opens the account yet -- not even an empty or guessed password.
    expect(await loginStatus(db, "joiner@acme.example", "correct horse battery")).toBe(401);

    expect((await acceptInvite(db, inviteTokenFrom(body.invite_url))).status).toBe(200);
    expect(await loginStatus(db, "joiner@acme.example", "invitee chose this one")).toBe(200);

    // The link is single-use.
    expect((await acceptInvite(db, inviteTokenFrom(body.invite_url), "a second attempt here")).status).toBe(400);

    const listed = await (await app.request("/auth/users", { headers: { cookie: boss.cookie } }, TEST_ENV(db))).json();
    expect(listed.find((u: { email: string }) => u.email === "joiner@acme.example").invite_pending).toBe(false);
  });

  it("ignores a password supplied by the manager -- only the invitee ever sets one", async () => {
    const db = new FakeD1();
    const { boss } = await twoTenants(db);
    const res = await createUserRequest(db, boss.cookie, { email: "joiner@acme.example", password: "manager picked this" });
    expect(res.status).toBe(201);
    expect(await loginStatus(db, "joiner@acme.example", "manager picked this")).toBe(401);
  });

  it("emails the invite, and then never hands the link back to the manager", async () => {
    const db = new FakeD1();
    const { boss } = await twoTenants(db);
    const sent: { to: string; text?: string }[] = [];
    const EMAIL = { send: async (message: { to: string; text?: string }) => void sent.push(message) };

    const res = await createUserRequest(db, boss.cookie, { email: "joiner@acme.example" }, { EMAIL } as Partial<Env>);
    const body = await res.json();
    expect(body.invite_sent).toBe(true);
    expect(body.invite_url).toBeUndefined();
    expect(sent).toHaveLength(1);
    expect(sent[0].to).toBe("joiner@acme.example");

    const token = sent[0].text!.match(/invite_token=([^&\s]+)/)![1];
    expect((await acceptInvite(db, decodeURIComponent(token))).status).toBe(200);
  });

  it("re-sends an invite, voiding the old link, but only while it is still pending", async () => {
    const db = new FakeD1();
    const { boss, staff, platform } = await twoTenants(db);
    const first = await (await createUserRequest(db, boss.cookie, { email: "joiner@acme.example" })).json();

    const resend = await app.request(`/auth/users/${first.user.id}/invite`, { method: "POST", headers: { cookie: boss.cookie } }, TEST_ENV(db));
    expect(resend.status).toBe(200);
    const second = await resend.json();
    expect((await acceptInvite(db, inviteTokenFrom(first.invite_url))).status).toBe(400);
    expect((await acceptInvite(db, inviteTokenFrom(second.invite_url))).status).toBe(200);

    // Accepted now, so a "re-invite" would just be a manager-driven password reset. Refused.
    const again = await app.request(`/auth/users/${first.user.id}/invite`, { method: "POST", headers: { cookie: boss.cookie } }, TEST_ENV(db));
    expect(again.status).toBe(409);
    // Same for someone who set their own password at signup.
    const existing = await app.request(`/auth/users/${staff.body.user.id}/invite`, { method: "POST", headers: { cookie: boss.cookie } }, TEST_ENV(db));
    expect(existing.status).toBe(409);
    // And another tenant's user doesn't exist as far as a tenant_admin can tell.
    const foreign = await app.request(`/auth/users/${platform.body.user.id}/invite`, { method: "POST", headers: { cookie: boss.cookie } }, TEST_ENV(db));
    expect(foreign.status).toBe(404);
  });

  it("lets an invite link set a password only once, even when confirmed twice at the same moment", async () => {
    const db = new FakeD1();
    const { boss } = await twoTenants(db);
    const { invite_url } = await (await createUserRequest(db, boss.cookie, { email: "joiner@acme.example" })).json();
    const token = inviteTokenFrom(invite_url);

    const results = await Promise.all([acceptInvite(db, token, "first racer password"), acceptInvite(db, token, "second racer password")]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 400]);
  });

  it("leaves exactly one live invite link when resends race", async () => {
    const db = new FakeD1();
    const { boss } = await twoTenants(db);
    const { user } = await (await createUserRequest(db, boss.cookie, { email: "joiner@acme.example" })).json();
    const resend = () => app.request(`/auth/users/${user.id}/invite`, { method: "POST", headers: { cookie: boss.cookie } }, TEST_ENV(db));

    const responses = await Promise.all([resend(), resend(), resend()]);
    const urls = await Promise.all(responses.map(async (r) => (await r.json()).invite_url as string));
    expect(db.passwordResetTokens.filter((t) => t.user_id === user.id && !t.used_at)).toHaveLength(1);
    const accepted = [];
    for (const url of urls) accepted.push((await acceptInvite(db, inviteTokenFrom(url))).status);
    expect(accepted.filter((s) => s === 200)).toHaveLength(1);
  });

  it("caps invite emails per recipient, so a resend loop can't inbox-bomb anyone", async () => {
    const db = new FakeD1();
    const { boss } = await twoTenants(db);
    const { user } = await (await createUserRequest(db, boss.cookie, { email: "joiner@acme.example" })).json();
    const statuses = [];
    for (let i = 0; i < 5; i++) {
      statuses.push((await app.request(`/auth/users/${user.id}/invite`, { method: "POST", headers: { cookie: boss.cookie } }, TEST_ENV(db))).status);
    }
    // 1 invite + 4 resends is the cap of 5; the 5th resend is refused before any token is minted.
    expect(statuses).toEqual([200, 200, 200, 200, 429]);
    const tokensBefore = db.passwordResetTokens.length;
    expect((await app.request(`/auth/users/${user.id}/invite`, { method: "POST", headers: { cookie: boss.cookie } }, TEST_ENV(db))).status).toBe(429);
    expect(db.passwordResetTokens.length).toBe(tokensBefore);
  });

  it("defaults a new user to the read-only demo role", async () => {
    const db = new FakeD1();
    const { boss } = await twoTenants(db);
    const res = await createUserRequest(db, boss.cookie, { email: "joiner@acme.example" });
    expect(res.status).toBe(201);
    expect((await res.json()).user.roles).toEqual(["demo"]);
  });

  it("can create another tenant_admin, but never a platform admin", async () => {
    const db = new FakeD1();
    const { boss } = await twoTenants(db);
    expect((await createUserRequest(db, boss.cookie, { email: "deputy@acme.example", role: "tenant_admin" })).status).toBe(201);

    const res = await createUserRequest(db, boss.cookie, { email: "sneaky@acme.example", roles: ["demo", "admin"] });
    expect(res.status).toBe(403);
    expect(db.users.find((u) => u.email === "sneaky@acme.example")).toBeUndefined();
  });

  it("cannot create a user in another tenant, whether or not that tenant exists", async () => {
    const db = new FakeD1();
    const { boss, platform } = await twoTenants(db);
    for (const tenant_id of [platform.body.tenant.id, "no-such-tenant"]) {
      const res = await createUserRequest(db, boss.cookie, { email: `x-${tenant_id}@acme.example`, tenant_id });
      // Same answer for real and made-up tenants, so this can't be used to enumerate them.
      expect(res.status, tenant_id).toBe(403);
    }
  });

  it("lets a platform admin create a user in any existing tenant", async () => {
    const db = new FakeD1();
    const { platform, acme } = await twoTenants(db);
    const res = await createUserRequest(db, platform.cookie, { email: "joiner@acme.example", tenant_id: acme, role: "tenant_admin" });
    expect(res.status).toBe(201);
    expect((await res.json()).user).toMatchObject({ tenant_id: acme, roles: ["tenant_admin"] });

    expect((await createUserRequest(db, platform.cookie, { email: "ghost@example.com", tenant_id: "no-such-tenant" })).status).toBe(404);
  });

  it("rejects duplicate emails, bad input, and non-managers", async () => {
    const db = new FakeD1();
    const { boss } = await twoTenants(db);
    expect((await createUserRequest(db, boss.cookie, { email: "staff@acme.example" })).status).toBe(409);
    expect((await createUserRequest(db, boss.cookie, { email: "not-an-email" })).status).toBe(400);
    expect((await createUserRequest(db, boss.cookie, { email: "x@acme.example", role: "pending" })).status).toBe(400);

    // An ordinary member of the workspace can't add people to it.
    expect((await createUserRequest(db, await loginCookie(db, "staff@acme.example"), { email: "friend@acme.example" })).status).toBe(403);
    // Nor can an anonymous caller, which resolves to the guest identity rather than a session.
    expect((await createUserRequest(db, "", { email: "anon@acme.example" })).status).toBe(403);
  });

  /** Two `customer`s invited into Acme alongside its tenant_admin, each signed in. */
  async function teamWithCustomers(db: FakeD1) {
    const team = await twoTenants(db);
    const cookies: Record<string, string> = {};
    for (const name of ["alice", "bob"]) {
      const email = `${name}@acme.example`;
      const { invite_url } = await (await createUserRequest(db, team.boss.cookie, { email, role: "customer" })).json();
      await acceptInvite(db, inviteTokenFrom(invite_url), `${name} password here`);
      cookies[name] = (await login(db, email, `${name} password here`)).cookie;
    }
    return { ...team, alice: cookies.alice, bob: cookies.bob };
  }

  async function mintKey(db: FakeD1, cookie: string, label: string) {
    const res = await app.request(
      "/auth/api-keys",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ label }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    return res.json() as Promise<{ id: string; key: string }>;
  }

  it("lets a customer see and revoke only the API keys they minted themselves", async () => {
    const db = new FakeD1();
    const { alice, bob } = await teamWithCustomers(db);
    const aliceKey = await mintKey(db, alice, "alice bot");
    const bobKey = await mintKey(db, bob, "bob bot");

    const bobSees = await (await app.request("/auth/api-keys", { headers: { cookie: bob } }, TEST_ENV(db))).json();
    expect(bobSees.map((k: { id: string }) => k.id)).toEqual([bobKey.id]);

    // Same 404 as a key that doesn't exist -- and Alice's key keeps working.
    const steal = await app.request(`/auth/api-keys/${aliceKey.id}`, { method: "DELETE", headers: { cookie: bob } }, TEST_ENV(db));
    expect(steal.status).toBe(404);
    expect((await app.request("/auth/me", { headers: { "x-api-key": aliceKey.key } }, TEST_ENV(db))).status).toBe(200);

    expect((await app.request(`/auth/api-keys/${bobKey.id}`, { method: "DELETE", headers: { cookie: bob } }, TEST_ENV(db))).status).toBe(200);
  });

  it("lets the tenant_admin see and revoke every key in its tenant, and none outside it", async () => {
    const db = new FakeD1();
    const { boss, alice, platform } = await teamWithCustomers(db);
    const aliceKey = await mintKey(db, alice, "alice bot");
    const platformKey = await mintKey(db, platform.cookie, "platform bot");

    const bossSees = await (await app.request("/auth/api-keys", { headers: { cookie: boss.cookie } }, TEST_ENV(db))).json();
    expect(bossSees.map((k: { id: string }) => k.id)).toEqual([aliceKey.id]);

    expect((await app.request(`/auth/api-keys/${platformKey.id}`, { method: "DELETE", headers: { cookie: boss.cookie } }, TEST_ENV(db))).status).toBe(404);
    expect((await app.request(`/auth/api-keys/${aliceKey.id}`, { method: "DELETE", headers: { cookie: boss.cookie } }, TEST_ENV(db))).status).toBe(200);
    expect((await app.request("/auth/me", { headers: { "x-api-key": aliceKey.key } }, TEST_ENV(db))).status).toBe(401);
  });

  it("is refused tenant management, which stays platform-operator work", async () => {
    const db = new FakeD1();
    const { boss } = await twoTenants(db);
    expect((await app.request("/auth/tenants", { headers: { cookie: boss.cookie } }, TEST_ENV(db))).status).toBe(403);
  });
});

describe("tenant management", () => {
  it("lists every tenant with its user count, including empty ones", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "platform@example.com", "correct horse battery");
    db.tenants.push({ id: "empty-1", name: "Abandoned", created_at: new Date().toISOString() });

    const res = await app.request("/auth/tenants", { headers: { cookie } }, TEST_ENV(db));
    expect(res.status).toBe(200);
    const tenants = await res.json();
    expect(tenants.find((t: { id: string }) => t.id === "empty-1").user_count).toBe(0);
    expect(tenants.find((t: { name: string }) => t.name !== "Abandoned").user_count).toBe(1);
  });

  it("renames a tenant", async () => {
    const db = new FakeD1();
    const { cookie, body } = await signup(db, "platform@example.com", "correct horse battery");

    const res = await app.request(
      `/auth/tenants/${body.tenant.id}`,
      { method: "PATCH", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ name: "Renamed Co" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    expect((await res.json()).name).toBe("Renamed Co");
  });

  it("deletes an empty tenant but refuses one with users", async () => {
    const db = new FakeD1();
    const { cookie, body } = await signup(db, "platform@example.com", "correct horse battery");
    db.tenants.push({ id: "empty-1", name: "Abandoned", created_at: new Date().toISOString() });

    expect((await app.request("/auth/tenants/empty-1", { method: "DELETE", headers: { cookie } }, TEST_ENV(db))).status).toBe(200);
    expect(db.tenants.find((t) => t.id === "empty-1")).toBeUndefined();

    // The signup's own tenant still has its admin in it, so it must survive.
    const occupied = await app.request(`/auth/tenants/${body.tenant.id}`, { method: "DELETE", headers: { cookie } }, TEST_ENV(db));
    expect(occupied.status).toBe(409);
    expect(db.tenants.find((t) => t.id === body.tenant.id)).toBeDefined();
  });

  it("is admin-only", async () => {
    const db = new FakeD1();
    await signup(db, "first-user@example.com", "correct horse battery");
    const { cookie } = await signup(db, "nobody@example.com", "correct horse battery");
    expect((await app.request("/auth/tenants", { headers: { cookie } }, TEST_ENV(db))).status).toBe(403);
  });
});

describe("MFA enrollment and login", () => {
  async function enrollAndConfirm(env: Env, cookie: string): Promise<string> {
    const enroll = await app.request("/auth/mfa/enroll", { method: "POST", headers: { cookie } }, env);
    const { secret } = await enroll.json();
    await app.request(
      "/auth/mfa/confirm",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ code: await totpCode(secret, Date.now() / 1000 - 30) }) },
      env
    );
    return secret;
  }

  it("requires a session for every MFA route", async () => {
    const db = new FakeD1();
    for (const path of ["/auth/mfa/enroll", "/auth/mfa/confirm", "/auth/mfa/disable"]) {
      const res = await app.request(path, { method: "POST" }, TEST_ENV(db));
      expect(res.status, path).toBe(403);
    }
  });

  it("enroll returns a secret and an otpauth:// URL naming the account, without enabling MFA yet", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "enroll@example.com", "correct horse battery");
    const env = TEST_ENV(db);

    const res = await app.request("/auth/mfa/enroll", { method: "POST", headers: { cookie } }, env);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.secret).toMatch(/^[A-Z2-7]+$/);
    expect(body.otpauth_url).toContain(encodeURIComponent("enroll@example.com"));

    const profile = await app.request("/auth/profile", { headers: { cookie } }, env);
    expect((await profile.json()).user.mfa_enabled).toBe(false);
  });

  it("enroll also returns the otpauth:// URL as a scannable QR grid", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "qr@example.com", "correct horse battery");

    const res = await app.request("/auth/mfa/enroll", { method: "POST", headers: { cookie } }, TEST_ENV(db));
    const { otpauth_url, otpauth_qr } = await res.json();

    // The grid itself is pinned in qr.test.ts; what matters here is that the route hands the page
    // a well-formed square bitmap, and that it encodes *this* enrollment rather than a constant.
    expect(otpauth_qr.rows).toHaveLength(otpauth_qr.size);
    for (const row of otpauth_qr.rows) expect(row).toMatch(new RegExp(`^[01]{${otpauth_qr.size}}$`));
    expect(otpauth_qr).toEqual(qrRows(otpauth_url));
  });

  it("confirm rejects a wrong code and leaves MFA disabled", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "badcode@example.com", "correct horse battery");
    const env = TEST_ENV(db);
    await app.request("/auth/mfa/enroll", { method: "POST", headers: { cookie } }, env);

    const confirm = await app.request(
      "/auth/mfa/confirm",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ code: "000000" }) },
      env
    );
    expect(confirm.status).toBe(401);
    const profile = await app.request("/auth/profile", { headers: { cookie } }, env);
    expect((await profile.json()).user.mfa_enabled).toBe(false);
  });

  it("confirm with the right code enables MFA and returns 10 one-time recovery codes", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "confirm@example.com", "correct horse battery");
    const env = TEST_ENV(db);
    const enroll = await app.request("/auth/mfa/enroll", { method: "POST", headers: { cookie } }, env);
    const { secret } = await enroll.json();

    const confirm = await app.request(
      "/auth/mfa/confirm",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ code: await totpCode(secret) }) },
      env
    );
    expect(confirm.status).toBe(200);
    const body = await confirm.json();
    expect(body.enabled).toBe(true);
    expect(body.recovery_codes).toHaveLength(10);

    const profile = await app.request("/auth/profile", { headers: { cookie } }, env);
    expect((await profile.json()).user.mfa_enabled).toBe(true);
  });

  it("full flow: password login now stalls on mfa_required, and the code finishes it", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "fullflow@example.com", "correct horse battery");
    const env = TEST_ENV(db);
    const secret = await enrollAndConfirm(env, cookie);

    const login = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "fullflow@example.com", password: "correct horse battery" }) },
      env
    );
    expect(login.status).toBe(200);
    const loginBody = await login.json();
    expect(loginBody.mfa_required).toBe(true);
    expect(typeof loginBody.mfa_token).toBe("string");
    expect(login.headers.get("set-cookie")).toBeNull(); // no session yet

    const mfaLogin = await app.request(
      "/auth/login/mfa",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mfa_token: loginBody.mfa_token, code: await totpCode(secret) }) },
      env
    );
    expect(mfaLogin.status).toBe(200);
    expect(sessionCookieFrom(mfaLogin)).toMatch(/^session=/);
  });

  it("rejects a wrong code at /login/mfa without issuing a session", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "wrongcode@example.com", "correct horse battery");
    const env = TEST_ENV(db);
    await enrollAndConfirm(env, cookie);

    const login = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "wrongcode@example.com", password: "correct horse battery" }) },
      env
    );
    const { mfa_token } = await login.json();

    const res = await app.request(
      "/auth/login/mfa",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mfa_token, code: "000000" }) },
      env
    );
    expect(res.status).toBe(401);
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("rejects an expired or forged mfa_token", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/auth/login/mfa",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mfa_token: "not-a-real-token", code: "123456" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(401);
  });

  it("locks out /login/mfa after five wrong codes, same budget as password login", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "mfalockout@example.com", "correct horse battery");
    const env = TEST_ENV(db);
    await enrollAndConfirm(env, cookie);

    const login = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "mfalockout@example.com", password: "correct horse battery" }) },
      env
    );
    const { mfa_token } = await login.json();

    for (let i = 0; i < 4; i++) {
      const res = await app.request(
        "/auth/login/mfa",
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mfa_token, code: "000000" }) },
        env
      );
      expect(res.status).toBe(401);
    }

    const locked = await app.request(
      "/auth/login/mfa",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mfa_token, code: "000000" }) },
      env
    );
    expect(locked.status).toBe(429);
  });

  it("accepts a one-time recovery code in place of a TOTP code, and it can't be reused", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "recovery@example.com", "correct horse battery");
    const env = TEST_ENV(db);
    const enroll = await app.request("/auth/mfa/enroll", { method: "POST", headers: { cookie } }, env);
    const { secret } = await enroll.json();
    const confirm = await app.request(
      "/auth/mfa/confirm",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ code: await totpCode(secret) }) },
      env
    );
    const { recovery_codes: recoveryCodes } = await confirm.json();
    const recoveryCode = recoveryCodes[0];

    const login = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "recovery@example.com", password: "correct horse battery" }) },
      env
    );
    const { mfa_token } = await login.json();

    const firstUse = await app.request(
      "/auth/login/mfa",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mfa_token, code: recoveryCode }) },
      env
    );
    expect(firstUse.status).toBe(200);
    expect(sessionCookieFrom(firstUse)).toMatch(/^session=/);

    // Second login also stalls on MFA, and the same recovery code no longer works.
    const login2 = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "recovery@example.com", password: "correct horse battery" }) },
      env
    );
    const { mfa_token: mfaToken2 } = await login2.json();
    const reuse = await app.request(
      "/auth/login/mfa",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mfa_token: mfaToken2, code: recoveryCode }) },
      env
    );
    expect(reuse.status).toBe(401);
  });

  it("disable requires the current password, not just a valid session", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "disable@example.com", "correct horse battery");
    // MFA is optional only for accounts that predate it being mandatory.
    db.users.find((u) => u.email === "disable@example.com")!.mfa_required = 0;
    const env = TEST_ENV(db);
    await enrollAndConfirm(env, cookie);

    const wrongPassword = await app.request(
      "/auth/mfa/disable",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ password: "not the password" }) },
      env
    );
    expect(wrongPassword.status).toBe(401);
    expect((await (await app.request("/auth/profile", { headers: { cookie } }, env)).json()).user.mfa_enabled).toBe(true);

    const disable = await app.request(
      "/auth/mfa/disable",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ password: "correct horse battery" }) },
      env
    );
    expect(disable.status).toBe(200);
    expect((await (await app.request("/auth/profile", { headers: { cookie } }, env)).json()).user.mfa_enabled).toBe(false);

    // Password login alone is enough again, immediately.
    const login = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "disable@example.com", password: "correct horse battery" }) },
      env
    );
    expect(login.status).toBe(200);
    expect(sessionCookieFrom(login)).toMatch(/^session=/);
  });

  it("requires password setup before enrolling a historical passwordless account", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "passwordless@example.com", "correct horse battery");
    const user = db.users.find((u) => u.email === "passwordless@example.com")!;
    user.password_hash = "access-only:no-password-set";

    const res = await app.request("/auth/mfa/enroll", { method: "POST", headers: { cookie } }, TEST_ENV(db));
    expect(res.status).toBe(409);
  });
});

describe("Password reset", () => {
  it("refuses a password-reset request without a solved CAPTCHA, the same for every address", async () => {
    const db = new FakeD1();
    await signup(db, "reset-captcha@example.com", "correct horse battery");
    const mail: unknown[] = [];
    for (const email of ["reset-captcha@example.com", "unknown-reset-captcha@example.com"]) {
      for (const token of [undefined, "forged-token"]) {
        const res = await app.request(
          "/auth/password-reset/request",
          { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, ...(token ? { turnstile_token: token } : {}) }) },
          TEST_ENV(db, { EMAIL: { send: async (m: unknown) => void mail.push(m) } as unknown as Env["EMAIL"] })
        );
        expect(res.status).toBe(400);
        expect((await res.json()).captcha_required).toBe(true);
      }
    }
    expect(mail).toHaveLength(0);
    expect(db.loginAttempts.filter((a) => a.email.startsWith("reset:"))).toHaveLength(0);
  });

  it("issues a reset token only through the debug test flag and does not enumerate unknown emails", async () => {
    const db = new FakeD1();
    await signup(db, "reset@example.com", "correct horse battery");

    const known = await app.request(
      "/auth/password-reset/request",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ turnstile_token: TEST_TURNSTILE_PASS, email: "reset@example.com" }) },
      TEST_ENV(db, { DEBUG_RETURN_PASSWORD_RESET_TOKEN: "true" })
    );
    expect(known.status).toBe(202);
    expect((await known.json()).reset_token).toMatch(/^bxr_/);

    const unknown = await app.request(
      "/auth/password-reset/request",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ turnstile_token: TEST_TURNSTILE_PASS, email: "unknown-reset@example.com" }) },
      TEST_ENV(db, { DEBUG_RETURN_PASSWORD_RESET_TOKEN: "true" })
    );
    expect(unknown.status).toBe(202);
    expect((await unknown.json()).reset_token).toBeUndefined();
  });

  it("resets the password, revokes old sessions, clears failed attempts, and rejects token reuse", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "change-password@example.com", "correct horse battery");

    await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "change-password@example.com", password: "wrong password" }) },
      TEST_ENV(db)
    );
    expect(db.loginAttempts).toHaveLength(1);

    const request = await app.request(
      "/auth/password-reset/request",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ turnstile_token: TEST_TURNSTILE_PASS, email: "change-password@example.com" }) },
      TEST_ENV(db, { DEBUG_RETURN_PASSWORD_RESET_TOKEN: "true" })
    );
    const { reset_token } = await request.json();

    const confirm = await app.request(
      "/auth/password-reset/confirm",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: reset_token, password: "new correct password" }) },
      TEST_ENV(db)
    );
    expect(confirm.status).toBe(200);
    expect((await confirm.json()).reset).toBe(true);
    expect(db.loginAttempts).toHaveLength(0);

    const oldSession = await app.request("/auth/me", { headers: { cookie } }, TEST_ENV(db));
    expect(oldSession.status).toBe(401);

    const oldPassword = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "change-password@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );
    expect(oldPassword.status).toBe(401);

    const newPassword = await completeMfaEnrollment(
      db,
      await app.request(
        "/auth/login",
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "change-password@example.com", password: "new correct password" }) },
        TEST_ENV(db)
      )
    );
    expect(newPassword.status).toBe(200);
    expect(sessionCookieFrom(newPassword)).toMatch(/^session=/);

    const reused = await app.request(
      "/auth/password-reset/confirm",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: reset_token, password: "another password" }) },
      TEST_ENV(db)
    );
    expect(reused.status).toBe(400);
  });

  it("does not issue reset tokens for pending accounts", async () => {
    const db = new FakeD1();
    await signup(db, "admin-reset@example.com", "correct horse battery");
    await signup(db, "pending-reset@example.com", "correct horse battery", "soc");

    const res = await app.request(
      "/auth/password-reset/request",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ turnstile_token: TEST_TURNSTILE_PASS, email: "pending-reset@example.com" }) },
      TEST_ENV(db, { DEBUG_RETURN_PASSWORD_RESET_TOKEN: "true" })
    );
    expect(res.status).toBe(202);
    expect((await res.json()).reset_token).toBeUndefined();
  });
});

describe("GET /me", () => {
  it("exposes profile and tenant settings to an approved customer", async () => {
    const db = new FakeD1();
    const { cookie: adminCookie } = await signup(db, "admin-settings@example.com", "correct horse battery");
    const { body: pending } = await signup(db, "customer-settings@example.com", "correct horse battery");
    await app.request(
      `/auth/users/${pending.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active", role: "enterprise_customer" }) },
      TEST_ENV(db)
    );

    const { cookie } = await login(db, "customer-settings@example.com");

    const update = await app.request(
      "/auth/settings",
      {
        method: "PATCH",
        headers: { cookie, "Content-Type": "application/json" },
        body: JSON.stringify({ settings: { environments: [{ name: "prod", url: "https://prod.example.com" }], council: { byok_models: ["gpt-4.1"] } } }),
      },
      TEST_ENV(db)
    );
    expect(update.status).toBe(200);

    const profile = await app.request("/auth/profile", { headers: { cookie } }, TEST_ENV(db));
    expect(profile.status).toBe(200);
    expect((await profile.json()).user.email).toBe("customer-settings@example.com");

    const settings = await app.request("/auth/settings", { headers: { cookie } }, TEST_ENV(db));
    expect(settings.status).toBe(200);
    expect((await settings.json()).settings.council.byok_models).toEqual(["gpt-4.1"]);
  });

  it("identifies the caller from a valid session cookie", async () => {
    const db = new FakeD1();
    const { cookie, body: signupBody } = await signup(db, "me@example.com");
    const res = await app.request("/auth/me", { headers: { cookie } }, TEST_ENV(db));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.kind).toBe("session");
    expect(body.tenant_id).toBe(signupBody.tenant.id);
  });

  it("identifies the caller from a valid API key", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "keyholder@example.com");
    const createRes = await app.request(
      "/auth/api-keys",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ label: "ci-bot" }) },
      TEST_ENV(db)
    );
    const { key } = await createRes.json();

    const res = await app.request("/auth/me", { headers: { "x-api-key": key } }, TEST_ENV(db));
    expect(res.status).toBe(200);
    expect((await res.json()).kind).toBe("api_key");
  });

  it("falls back to a least-privileged guest identity when nothing is presented", async () => {
    const res = await app.request("/auth/me", {}, TEST_ENV(new FakeD1()));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.kind).toBe("guest");
    expect(body.roles).toEqual(["guest"]);
  });

  it("ignores a caller-supplied x-tenant-id on the guest path (no self-assigned tenant)", async () => {
    const res = await app.request("/auth/me", { headers: { "x-tenant-id": "someone-elses-tenant" } }, TEST_ENV(new FakeD1()));
    expect(res.status).toBe(200);
    expect((await res.json()).tenant_id).toBe("guest");
  });

  it("401s a forged/garbage session cookie rather than falling back to guest", async () => {
    const res = await app.request("/auth/me", { headers: { cookie: "session=not-a-real-jwt" } }, TEST_ENV(new FakeD1()));
    expect(res.status).toBe(401);
  });
});

describe("POST /logout", () => {
  it("revokes the session so it can no longer authenticate", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "logout@example.com");

    const meBefore = await app.request("/auth/me", { headers: { cookie } }, TEST_ENV(db));
    expect(meBefore.status).toBe(200);

    const logoutRes = await app.request("/auth/logout", { method: "POST", headers: { cookie } }, TEST_ENV(db));
    expect(logoutRes.status).toBe(200);

    // A revoked cookie is a credential that WAS presented and is now invalid -- it must be
    // rejected outright, never silently downgraded to the guest identity.
    const meAfter = await app.request("/auth/me", { headers: { cookie } }, TEST_ENV(db));
    expect(meAfter.status).toBe(401);
  });
});

describe("Abuse limiting and session hardening (Phase 2b)", () => {
  async function requestReset(db: FakeD1, email: string) {
    return app.request(
      "/auth/password-reset/request",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ turnstile_token: TEST_TURNSTILE_PASS, email }) },
      TEST_ENV(db)
    );
  }

  it("stops minting reset tokens after the request limit, without revealing that it did", async () => {
    const db = new FakeD1();
    await signup(db, "reset-target@example.com");

    for (let i = 0; i < 3; i++) expect((await requestReset(db, "reset-target@example.com")).status).toBe(202);
    const tokensAfterLimit = db.passwordResetTokens.length;

    // Over the limit: still a 202 with the same generic body -- a 429 here would confirm the
    // address exists, which is exactly what this route's uniform response prevents.
    const limited = await requestReset(db, "reset-target@example.com");
    expect(limited.status).toBe(202);
    expect(db.passwordResetTokens.length).toBe(tokensAfterLimit); // no new token minted
  });

  it("keeps the reset limiter separate from the login lockout, so reset spam can't lock someone out", async () => {
    const db = new FakeD1();
    await signup(db, "separate@example.com", "correct horse battery");
    for (let i = 0; i < 5; i++) await requestReset(db, "separate@example.com");

    const login = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "separate@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );
    expect(login.status).toBe(200);
  });

  it("rejects a session whose stored row has expired, even with an otherwise valid cookie", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "expiring@example.com");
    expect((await app.request("/auth/me", { headers: { cookie } }, TEST_ENV(db))).status).toBe(200);

    // The JWT is still within its own exp; the database row is what expires here.
    db.sessions.forEach((s) => { s.expires_at = new Date(Date.now() - 1000).toISOString(); });

    const res = await app.request("/auth/me", { headers: { cookie } }, TEST_ENV(db));
    expect(res.status).toBe(401);
    expect((await res.json()).detail).toBe("session expired");
  });

  it("revokes other sessions when MFA is enabled, keeping the one doing the enabling", async () => {
    const db = new FakeD1();
    const { cookie: firstCookie } = await signup(db, "mfa-sessions@example.com", "correct horse battery");
    // A pre-mandatory account, so the second login below is a plain session rather than enrollment.
    db.users.find((u) => u.email === "mfa-sessions@example.com")!.mfa_required = 0;
    // A second, independent login -- this is the session that must be evicted.
    const { cookie: secondCookie } = await login(db, "mfa-sessions@example.com", "correct horse battery");
    expect(db.sessions.filter((s) => !s.revoked_at)).toHaveLength(2);

    const env = TEST_ENV(db);
    const enroll = await app.request("/auth/mfa/enroll", { method: "POST", headers: { cookie: secondCookie } }, env);
    const { secret } = await enroll.json();
    const confirm = await app.request(
      "/auth/mfa/confirm",
      { method: "POST", headers: { cookie: secondCookie, "Content-Type": "application/json" }, body: JSON.stringify({ code: await totpCode(secret) }) },
      env
    );
    expect(confirm.status).toBe(200);
    expect((await confirm.json()).revoked_other_sessions).toBe(1);

    // The enabling session still works; the older one is gone.
    expect((await app.request("/auth/me", { headers: { cookie: secondCookie } }, env)).status).toBe(200);
    expect((await app.request("/auth/me", { headers: { cookie: firstCookie } }, env)).status).toBe(401);
  });
});

describe("Settings audit (Phase 5)", () => {
  it("records who changed whose settings, flags cross-tenant edits, and never stores values", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const env = TEST_ENV(db);

    await app.request(
      "/auth/settings",
      { method: "PATCH", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ settings: { council: { members: [] } } }) },
      env
    );
    const rejected = await app.request(
      "/auth/settings",
      { method: "PATCH", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ settings: { council: { anthropic: "sk-secret-value" } } }) },
      env
    );
    expect(rejected.status).toBe(400);
    expect(await rejected.text()).not.toContain("sk-secret-value");
    db.tenantSettings[0].settings = JSON.stringify({ council: { anthropic: "legacy-secret-value", members: [] } });
    const read = await app.request("/auth/settings", { headers: { cookie } }, env);
    expect((await read.json<{ settings: unknown }>()).settings).toEqual({ council: { members: [] } });
    expect(db.tenantSettings[0].settings).not.toContain("legacy-secret-value");
    // An admin reaching into a different tenant -- the case the audit exists for.
    await app.request(
      "/auth/settings",
      { method: "PATCH", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ tenant_id: "someone-elses-tenant", settings: { automation_tools: { torq: { enabled: true } } } }) },
      env
    );

    const res = await app.request("/auth/settings/audit", { headers: { cookie } }, env);
    expect(res.status).toBe(200);
    const entries = await res.json();
    expect(entries).toHaveLength(2);

    const cross = entries.find((e: { tenant_id: string }) => e.tenant_id === "someone-elses-tenant");
    expect(cross.cross_tenant).toBe(true);
    expect(cross.changed_keys).toEqual(["automation_tools"]);

    // The secret that was written must not appear anywhere in the audit trail.
    expect(JSON.stringify(entries)).not.toContain("sk-secret-value");
  });
});

describe("API key scoping and lifecycle (Phase 3)", () => {
  /** Mints a key as the bootstrap admin. Returns the plaintext plus the created record. */
  async function mintKey(db: FakeD1, cookie: string, body: Record<string, unknown>) {
    const res = await app.request(
      "/auth/api-keys",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ label: "bot", ...body }) },
      TEST_ENV(db)
    );
    return { res, body: await res.json() };
  }

  it("defaults to the creator's full grants and a 90-day expiry", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const { res, body } = await mintKey(db, cookie, {});
    expect(res.status).toBe(200);
    // admin holds every surface, so the default scope set covers secops write.
    expect(body.scopes).toContain("secops:write");
    expect(body.expires_at).toBeTruthy();
    const days = (Date.parse(body.expires_at) - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(89);
    expect(days).toBeLessThan(91);
  });

  it("honours an explicit narrower scope, and write implies every action on that surface", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const { body } = await mintKey(db, cookie, { scopes: ["secops:read"] });
    expect(body.scopes).toEqual(["secops:read"]);

    // council defines a `deliberate` action, so a write scope picks it up automatically -- that's
    // what keeps the MATRIX on read/write while finer actions still exist.
    const { body: writeKey } = await mintKey(db, cookie, { scopes: ["council:write"] });
    expect(writeKey.scopes).toEqual(["council:deliberate", "council:read", "council:write"]);
  });

  it("grants execute without granting write -- the point of the finer vocabulary", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const { body } = await mintKey(db, cookie, { scopes: ["secops:execute"] });
    expect(body.scopes).toEqual(["secops:execute"]);
    expect(body.scopes).not.toContain("secops:write");
  });

  it("expands \"*\" sugar rather than storing a wildcard", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const { body } = await mintKey(db, cookie, { scopes: ["secops:*"] });
    expect(body.scopes).toEqual(["secops:execute", "secops:read", "secops:write"]);
    expect(body.scopes.some((s: string) => s.includes("*"))).toBe(false);
  });

  it("drops an action a surface does not define", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    // `deliberate` is council-only; asking for it on atlas yields nothing valid.
    const res = await app.request(
      "/auth/api-keys",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ label: "bot", scopes: ["atlas:deliberate"] }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(400);
  });

  it("refuses a scope the creator does not hold", async () => {
    const db = new FakeD1();
    await signup(db, "first-user@example.com");
    const { body: pending } = await signup(db, "cust@example.com", "correct horse battery", "shield_atlas");
    const adminCookie = (await login(db, "first-user@example.com")).cookie;
    await app.request(
      `/auth/users/${pending.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active", role: "enterprise_customer" }) },
      TEST_ENV(db)
    );
    const { cookie } = await login(db, "cust@example.com");

    // `enterprise_customer` has no `mail` grant at all -- only admin does.
    const res = await app.request(
      "/auth/api-keys",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ label: "bot", scopes: ["mail:read"] }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(403);
  });

  it("rejects a request once the key's expiry has passed", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const { body } = await mintKey(db, cookie, {});
    const row = db.apiKeys.find((k) => k.id === body.id)!;
    row.expires_at = new Date(Date.now() - 1000).toISOString();

    const res = await app.request("/auth/me", { headers: { "x-api-key": body.key } }, TEST_ENV(db));
    expect(res.status).toBe(401);
    expect((await res.json()).detail).toBe("api key expired");
  });

  it("allows opting out of expiry only explicitly", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const { body } = await mintKey(db, cookie, { expires_in_days: null });
    expect(body.expires_at).toBeNull();

    const bad = await mintKey(db, cookie, { expires_in_days: 0 });
    expect(bad.res.status).toBe(400);
  });

  it("stops working when the owning user is disabled -- without the key itself being revoked", async () => {
    const db = new FakeD1();
    await signup(db, "first-user@example.com");
    const { body: second } = await signup(db, "owner@example.com", "correct horse battery", "shield_atlas");
    const adminCookie = (await login(db, "first-user@example.com")).cookie;
    await app.request(
      `/auth/users/${second.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active", role: "enterprise_customer" }) },
      TEST_ENV(db)
    );
    const { cookie } = await login(db, "owner@example.com");
    const { body: key } = await mintKey(db, cookie, {});

    expect((await app.request("/auth/me", { headers: { "x-api-key": key.key } }, TEST_ENV(db))).status).toBe(200);

    await app.request(
      `/auth/users/${second.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "disabled" }) },
      TEST_ENV(db)
    );

    // This is the point of the phase: the key was never explicitly revoked by id.
    const after = await app.request("/auth/me", { headers: { "x-api-key": key.key } }, TEST_ENV(db));
    expect(after.status).toBe(401);
  });

  it("also marks the disabled user's keys revoked, so they don't linger as live-looking rows", async () => {
    const db = new FakeD1();
    await signup(db, "first-user@example.com");
    const { body: second } = await signup(db, "owner2@example.com", "correct horse battery", "shield_atlas");
    const adminCookie = (await login(db, "first-user@example.com")).cookie;
    await app.request(
      `/auth/users/${second.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active", role: "enterprise_customer" }) },
      TEST_ENV(db)
    );
    const { cookie } = await login(db, "owner2@example.com");
    await mintKey(db, cookie, {});

    const res = await app.request(
      `/auth/users/${second.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "disabled" }) },
      TEST_ENV(db)
    );
    expect((await res.json()).revoked_api_keys).toBe(1);
    expect(db.apiKeys.every((k) => k.revoked_at)).toBe(true);
  });

  it("stamps last_used_at on use", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const { body } = await mintKey(db, cookie, {});
    expect(db.apiKeys.find((k) => k.id === body.id)!.last_used_at).toBeNull();
    await app.request("/auth/me", { headers: { "x-api-key": body.key } }, TEST_ENV(db));
    expect(db.apiKeys.find((k) => k.id === body.id)!.last_used_at).toBeTruthy();
  });
});

describe("API key management", () => {
  it("keeps an existing 192-bit API key usable and revocable after the generator upgrade", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "legacy-key@example.com");
    const response = await app.request("/auth/api-keys", {
      method: "POST", headers: { cookie, "Content-Type": "application/json" },
      body: JSON.stringify({ label: "legacy integration" }),
    }, TEST_ENV(db));
    const created = await response.json();
    const legacy = "bxk_AAECAwQFBgcICQoLDA0ODxAREhMUFRYX";
    const row = db.apiKeys.find((key) => key.id === created.id)!;
    row.key_hash = await hashSecretForTest(legacy);
    expect((await app.request("/auth/me", { headers: { "x-api-key": legacy } }, TEST_ENV(db))).status).toBe(200);
    expect((await app.request(`/auth/api-keys/${created.id}`, { method: "DELETE", headers: { cookie } }, TEST_ENV(db))).status).toBe(200);
    expect((await app.request("/auth/me", { headers: { "x-api-key": legacy } }, TEST_ENV(db))).status).toBe(401);
  });

  it("creates, lists, and revokes an API key -- only the plaintext key is ever shown, only once", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "keys@example.com");

    const createRes = await app.request(
      "/auth/api-keys",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ label: "prod bot" }) },
      TEST_ENV(db)
    );
    expect(createRes.status).toBe(200);
    const created = await createRes.json();
    expect(created.key).toMatch(/^bxk_/);

    const listRes = await app.request("/auth/api-keys", { headers: { cookie } }, TEST_ENV(db));
    const listed = await listRes.json();
    expect(listed).toHaveLength(1);
    expect(listed[0].key).toBeUndefined();
    expect(listed[0].key_hash).toBeUndefined();

    const revokeRes = await app.request(`/auth/api-keys/${created.id}`, { method: "DELETE", headers: { cookie } }, TEST_ENV(db));
    expect(revokeRes.status).toBe(200);

    const meAfterRevoke = await app.request("/auth/me", { headers: { "x-api-key": created.key } }, TEST_ENV(db));
    expect(meAfterRevoke.status).toBe(401);
  });

  it("rejects an oversized label", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "biglabel@example.com");
    const res = await app.request(
      "/auth/api-keys",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ label: "x".repeat(201) }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(400);
  });

  // An API key inherits its creator's roles and never expires, so a read-only trial account
  // minting one would be a permanent credential handed out by a role that can't otherwise write.
  it("rejects api-key management from a read-only role, not just from non-session callers", async () => {
    const db = new FakeD1();
    await signup(db, "first-user@example.com", "correct horse battery");
    const { body: pending } = await signup(db, "readonly@example.com", "correct horse battery");

    // Approve into the demo role so the account is active but read-only.
    const adminCookie = (await login(db, "first-user@example.com", "correct horse battery")).cookie;
    await app.request(
      `/auth/users/${pending.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active", role: "demo" }) },
      TEST_ENV(db)
    );
    const { cookie } = await login(db, "readonly@example.com", "correct horse battery");

    for (const [method, path] of [
      ["POST", "/auth/api-keys"],
      ["GET", "/auth/api-keys"],
      ["DELETE", "/auth/api-keys/some-id"],
    ] as const) {
      const res = await app.request(
        path,
        { method, headers: { cookie, "Content-Type": "application/json" }, ...(method === "POST" ? { body: JSON.stringify({ label: "sneaky" }) } : {}) },
        TEST_ENV(db)
      );
      expect(res.status, `${method} ${path}`).toBe(403);
    }
  });

  it("rejects api-key management from a non-session caller (e.g. another API key)", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "svc@example.com");
    const createRes = await app.request(
      "/auth/api-keys",
      { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify({ label: "first" }) },
      TEST_ENV(db)
    );
    const { key } = await createRes.json();

    const res = await app.request(
      "/auth/api-keys",
      { method: "POST", headers: { "x-api-key": key, "Content-Type": "application/json" }, body: JSON.stringify({ label: "second" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(403);
  });
});

/**
 * Builds a real MIME message so postal-mime has something genuine to parse. text+html siblings
 * must nest under their own multipart/alternative part (not sit directly in multipart/mixed
 * alongside attachments) -- otherwise postal-mime treats the html part as extra plain-text
 * content and concatenates it onto `.text`, which isn't what a real MTA-composed message looks
 * like.
 */
function buildRawMime(input: {
  from: string;
  to: string;
  subject: string;
  text?: string;
  html?: string;
  attachments?: Array<{ filename: string; contentType: string; content: string }>;
}): string {
  const mixedBoundary = "----basyrix-test-mixed";
  const altBoundary = "----basyrix-test-alt";
  const bodyLines = input.html
    ? [
        `--${mixedBoundary}`,
        `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
        "",
        `--${altBoundary}`,
        `Content-Type: text/plain; charset="utf-8"`,
        "",
        input.text ?? "Hello there",
        `--${altBoundary}`,
        `Content-Type: text/html; charset="utf-8"`,
        "",
        input.html,
        `--${altBoundary}--`,
      ]
    : [`--${mixedBoundary}`, `Content-Type: text/plain; charset="utf-8"`, "", input.text ?? "Hello there"];

  const lines = [
    `From: ${input.from}`,
    `To: ${input.to}`,
    `Subject: ${input.subject}`,
    `Message-ID: <test@basyrix.com>`,
    `MIME-Version: 1.0`,
    `Content-Type: multipart/mixed; boundary="${mixedBoundary}"`,
    "",
    ...bodyLines,
  ];
  for (const attachment of input.attachments ?? []) {
    lines.push(
      `--${mixedBoundary}`,
      `Content-Type: ${attachment.contentType}`,
      `Content-Disposition: attachment; filename="${attachment.filename}"`,
      `Content-Transfer-Encoding: base64`,
      "",
      Buffer.from(attachment.content).toString("base64")
    );
  }
  lines.push(`--${mixedBoundary}--`, "");
  return lines.join("\r\n");
}

function fakeInboundMessage(
  overrides: Partial<{
    from: string;
    /** Header From, when it differs from the envelope sender (`from`). */
    headerFrom: string;
    to: string;
    subject: string | null;
    messageId: string | null;
    rawSize: number;
    text: string;
    html: string;
    attachments: Array<{ filename: string; contentType: string; content: string }>;
    raw: string | null;
    forward: ReturnType<typeof vi.fn>;
  }> = {}
) {
  const headers = new Map<string, string>();
  if (overrides.subject !== undefined && overrides.subject !== null) headers.set("subject", overrides.subject);
  if (overrides.messageId !== undefined && overrides.messageId !== null) headers.set("message-id", overrides.messageId);
  const from = overrides.from ?? "someone@example.com";
  const to = overrides.to ?? "support@basyrix.com";
  headers.set("from", overrides.headerFrom ?? from);
  const raw =
    overrides.raw !== undefined
      ? overrides.raw
      : buildRawMime({
          from: overrides.headerFrom ?? from,
          to,
          subject: overrides.subject ?? "Question",
          text: overrides.text,
          html: overrides.html,
          attachments: overrides.attachments,
        });
  return {
    from,
    to,
    rawSize: overrides.rawSize ?? 2048,
    headers: { get: (name: string) => headers.get(name.toLowerCase()) ?? null },
    raw,
    forward: overrides.forward ?? vi.fn().mockResolvedValue(undefined),
  } as unknown as ForwardableEmailMessage;
}

describe("email() -- inbound mail via Cloudflare Email Routing", () => {
  it("records the message and never throws", async () => {
    const db = new FakeD1();
    await expect(
      handler.email(
        fakeInboundMessage({ from: "prospect@example.com", to: "support@basyrix.com", subject: "Question", messageId: "<abc@mail>" }),
        TEST_ENV(db)
      )
    ).resolves.toBeUndefined();
  });

  it("does not throw even if the D1 write fails", async () => {
    const db = new FakeD1();
    const brokenDb = { prepare: () => ({ bind: () => ({ run: () => Promise.reject(new Error("db down")) }) }) } as unknown as D1Database;
    await expect(handler.email(fakeInboundMessage(), { ...TEST_ENV(db), AUTH_DB: brokenDb })).resolves.toBeUndefined();
  });

  it("parses and stores the MIME body", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const env = TEST_ENV(db);

    await handler.email(fakeInboundMessage({ subject: "With a body", text: "plain body", html: "<p>html body</p>" }), env);

    const list = await app.request("/auth/inbound-email", { headers: { cookie } }, env);
    const [summary] = await list.json();
    const detail = await app.request(`/auth/inbound-email/${summary.id}`, { headers: { cookie } }, env);
    expect(detail.status).toBe(200);
    const body = await detail.json();
    expect(body.body_text.trim()).toBe("plain body");
    expect(body.body_html.trim()).toBe("<p>html body</p>");
  });

  it("keeps the header From and a decoded subject, not just the bounce envelope sender", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const env = TEST_ENV(db);

    await handler.email(
      fakeInboundMessage({
        from: "bounces+48456360-58d5-m.rajulawalla=basyrix.com@em7846.x.ai",
        headerFrom: "SpaceXAI <noreply@x.ai>",
        subject: "=?UTF-8?Q?Verify_your_Apple=C2=A0Account_email_address?=",
      }),
      env
    );

    const [summary] = await (await app.request("/auth/inbound-email", { headers: { cookie } }, env)).json();
    expect(summary.from_address).toBe("bounces+48456360-58d5-m.rajulawalla=basyrix.com@em7846.x.ai");
    expect(summary.header_from_address).toBe("noreply@x.ai");
    expect(summary.header_from_name).toBe("SpaceXAI");
    expect(summary.subject).toBe("Verify your Apple\u00a0Account email address");
  });

  it("falls back to the raw From header, decoded, when MIME parsing fails", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const env = TEST_ENV(db);

    await handler.email(
      fakeInboundMessage({ from: "bounce-1@mail.example.net", headerFrom: "=?UTF-8?B?w4lsb2RpZQ==?= <elodie@example.net>", subject: "Hi", raw: null }),
      env
    );

    const [summary] = await (await app.request("/auth/inbound-email", { headers: { cookie } }, env)).json();
    expect(summary.header_from_address).toBe("elodie@example.net");
    expect(summary.header_from_name).toBe("\u00c9lodie");
  });

  it("falls back to a metadata-only record when MIME parsing fails, without throwing", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const env = TEST_ENV(db);

    await expect(handler.email(fakeInboundMessage({ subject: "Unparseable", raw: null }), env)).resolves.toBeUndefined();

    const list = await app.request("/auth/inbound-email", { headers: { cookie } }, env);
    const [summary] = await list.json();
    expect(summary.subject).toBe("Unparseable");
    const detail = await app.request(`/auth/inbound-email/${summary.id}`, { headers: { cookie } }, env);
    const body = await detail.json();
    expect(body.body_text).toBeNull();
    expect(body.body_html).toBeNull();
    expect(body.attachments).toEqual([]);
  });

  it("stores attachments in R2 and lets an admin download the original bytes", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const env = TEST_ENV(db);

    await handler.email(
      fakeInboundMessage({ subject: "Has an attachment", attachments: [{ filename: "notes.txt", contentType: "text/plain", content: "top secret" }] }),
      env
    );

    const list = await app.request("/auth/inbound-email", { headers: { cookie } }, env);
    const [summary] = await list.json();
    expect(summary.has_attachments).toBe(true);

    const detailRes = await app.request(`/auth/inbound-email/${summary.id}`, { headers: { cookie } }, env);
    const detail = await detailRes.json();
    expect(detail.attachments).toHaveLength(1);
    expect(detail.attachments[0].filename).toBe("notes.txt");

    const downloadRes = await app.request(detail.attachments[0].download_url, { headers: { cookie } }, env);
    expect(downloadRes.status).toBe(200);
    expect(await downloadRes.text()).toBe("top secret");
  });

  it("keeps the message and other attachments when one attachment fails to store", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const brokenR2 = new FakeR2();
    let calls = 0;
    const originalPut = brokenR2.put.bind(brokenR2);
    brokenR2.put = async (key: string, value: Uint8Array) => {
      calls += 1;
      if (calls === 1) throw new Error("R2 down");
      return originalPut(key, value);
    };
    const env = TEST_ENV(db, { MAIL_ATTACHMENTS: brokenR2 as unknown as R2Bucket });

    await expect(
      handler.email(
        fakeInboundMessage({
          subject: "Two attachments, one bad",
          attachments: [
            { filename: "bad.txt", contentType: "text/plain", content: "never lands" },
            { filename: "good.txt", contentType: "text/plain", content: "lands fine" },
          ],
        }),
        env
      )
    ).resolves.toBeUndefined();

    const list = await app.request("/auth/inbound-email", { headers: { cookie } }, env);
    const [summary] = await list.json();
    const detail = await (await app.request(`/auth/inbound-email/${summary.id}`, { headers: { cookie } }, env)).json();
    expect(detail.attachments).toHaveLength(1);
    expect(detail.attachments[0].filename).toBe("good.txt");
  });

  it("forwards to FORWARD_TO_ADDRESS and stamps forwarded_at on success", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const forward = vi.fn().mockResolvedValue(undefined);
    const env = TEST_ENV(db, { FORWARD_TO_ADDRESS: "you@example.com" });

    await handler.email(fakeInboundMessage({ subject: "Forward me", forward }), env);

    expect(forward).toHaveBeenCalledWith("you@example.com");
    const list = await app.request("/auth/inbound-email", { headers: { cookie } }, env);
    const [summary] = await list.json();
    expect(summary.forwarded_at).not.toBeNull();
  });

  it("leaves forwarded_at null and does not throw when forwarding fails", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const forward = vi.fn().mockRejectedValue(new Error("no verified destination address"));
    const env = TEST_ENV(db, { FORWARD_TO_ADDRESS: "you@example.com" });

    await expect(handler.email(fakeInboundMessage({ subject: "Forward fails", forward }), env)).resolves.toBeUndefined();

    const list = await app.request("/auth/inbound-email", { headers: { cookie } }, env);
    const [summary] = await list.json();
    expect(summary.forwarded_at).toBeNull();
  });

  it("does not forward when FORWARD_TO_ADDRESS is unset", async () => {
    const db = new FakeD1();
    const forward = vi.fn().mockResolvedValue(undefined);
    await handler.email(fakeInboundMessage({ subject: "No forward configured", forward }), TEST_ENV(db));
    expect(forward).not.toHaveBeenCalled();
  });
});

describe("GET /inbound-email", () => {
  it("requires an admin session", async () => {
    const db = new FakeD1();
    const { cookie } = await signupNonFirst(db, "notadmin@example.com", "shield_atlas");
    const res = await app.request("/auth/inbound-email", { headers: { cookie } }, TEST_ENV(db));
    expect(res.status).toBe(403);
  });

  it("lists recorded mail for an admin, newest first, without full bodies", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const env = TEST_ENV(db);

    await handler.email(fakeInboundMessage({ subject: "First" }), env);
    await handler.email(fakeInboundMessage({ subject: "Second" }), env);

    const res = await app.request("/auth/inbound-email", { headers: { cookie } }, env);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toHaveLength(2);
    expect(body[0].subject).toBe("Second");
    expect(body[0].body_text).toBeUndefined();
    expect(body[0].body_html).toBeUndefined();
  });
});

describe("GET /inbound-email/:id", () => {
  it("requires an admin session", async () => {
    const db = new FakeD1();
    const { cookie } = await signupNonFirst(db, "notadmin@example.com", "shield_atlas");
    const res = await app.request("/auth/inbound-email/does-not-exist", { headers: { cookie } }, TEST_ENV(db));
    expect(res.status).toBe(403);
  });

  it("404s for an admin on an unknown id", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const res = await app.request("/auth/inbound-email/does-not-exist", { headers: { cookie } }, TEST_ENV(db));
    expect(res.status).toBe(404);
  });
});

describe("GET /inbound-email/:id/attachments/:attachmentId", () => {
  it("requires an admin session", async () => {
    const db = new FakeD1();
    const { cookie } = await signupNonFirst(db, "notadmin@example.com", "shield_atlas");
    const res = await app.request("/auth/inbound-email/e/attachments/a", { headers: { cookie } }, TEST_ENV(db));
    expect(res.status).toBe(403);
  });

  it("404s for an admin on an unknown attachment", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const env = TEST_ENV(db);
    await handler.email(fakeInboundMessage({ subject: "No attachments here" }), env);
    const [summary] = await (await app.request("/auth/inbound-email", { headers: { cookie } }, env)).json();

    const res = await app.request(`/auth/inbound-email/${summary.id}/attachments/does-not-exist`, { headers: { cookie } }, env);
    expect(res.status).toBe(404);
  });
});

describe("mandatory MFA for new accounts", () => {
  const post = (db: FakeD1, path: string, body: unknown, headers: Record<string, string> = {}) =>
    app.request(path, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) }, TEST_ENV(db));

  /** An approved, non-bootstrap workspace account that has never logged in. */
  async function newAccount(db: FakeD1, email = "new@example.com") {
    await signup(db, "first-user@example.com");
    const { body } = await signup(db, email, "correct horse battery", "shield_atlas");
    const admin = await login(db, "first-user@example.com");
    await app.request(
      `/auth/users/${body.user.id}`,
      { method: "PATCH", headers: { cookie: admin.cookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active" }) },
      TEST_ENV(db)
    );
    return body.user.id as string;
  }

  it("gives a new account an enrollment token instead of a session at first login", async () => {
    const db = new FakeD1();
    await newAccount(db);
    const sessionsBefore = db.sessions.length;
    const res = await post(db, "/auth/login", { email: "new@example.com", password: "correct horse battery" });
    expect(res.status).toBe(200);
    expect(res.headers.get("set-cookie")).toBeNull();
    const body = await res.json();
    expect(body.mfa_enrollment_required).toBe(true);
    expect(typeof body.enrollment_token).toBe("string");
    expect(db.sessions).toHaveLength(sessionsBefore);
  });

  it("issues the session and recovery codes only after a correct authenticator code", async () => {
    const db = new FakeD1();
    await newAccount(db);
    const { enrollment_token } = await (await post(db, "/auth/login", { email: "new@example.com", password: "correct horse battery" })).json();

    const enroll = await post(db, "/auth/login/mfa-enroll", { enrollment_token });
    expect(enroll.status).toBe(200);
    const { secret, otpauth_qr } = await enroll.json();
    expect(otpauth_qr.rows.length).toBeGreaterThan(0);

    const wrong = await post(db, "/auth/login/mfa-enroll/confirm", { enrollment_token, code: "000000" });
    expect(wrong.status).toBe(401);
    expect(wrong.headers.get("set-cookie")).toBeNull();

    const ok = await post(db, "/auth/login/mfa-enroll/confirm", { enrollment_token, code: await totpCode(secret) });
    expect(ok.status).toBe(200);
    expect(sessionCookieFrom(ok)).toMatch(/^session=/);
    expect((await ok.json()).recovery_codes).toHaveLength(10);

    // From now on it's the ordinary second-factor challenge, and the setup token is spent.
    const next = await (await post(db, "/auth/login", { email: "new@example.com", password: "correct horse battery" })).json();
    expect(next.mfa_required).toBe(true);
    expect((await post(db, "/auth/login/mfa-enroll", { enrollment_token })).status).toBe(401);
  });

  it("keeps the enrollment token and the MFA challenge token from standing in for each other or a session", async () => {
    const db = new FakeD1();
    await newAccount(db);
    const { enrollment_token } = await (await post(db, "/auth/login", { email: "new@example.com", password: "correct horse battery" })).json();

    expect((await post(db, "/auth/login/mfa", { mfa_token: enrollment_token, code: "123456" })).status).toBe(401);
    expect((await app.request("/auth/me", { headers: { cookie: `session=${enrollment_token}` } }, TEST_ENV(db))).status).not.toBe(200);
    expect((await app.request("/auth/me", { headers: { authorization: `Bearer ${enrollment_token}` } }, TEST_ENV(db))).status).not.toBe(200);

    // And the other way round: a legacy account's challenge token can't open enrollment.
    await signup(db, "legacy@example.com", "correct horse battery", "shield_atlas");
    const legacy = db.users.find((u) => u.email === "legacy@example.com")!;
    Object.assign(legacy, { status: "active", roles: JSON.stringify(["customer"]), mfa_required: 0, mfa_secret: "JBSWY3DPEHPK3PXP", mfa_enabled_at: new Date().toISOString() });
    const { mfa_token } = await (await post(db, "/auth/login", { email: "legacy@example.com", password: "correct horse battery" })).json();
    expect((await post(db, "/auth/login/mfa-enroll", { enrollment_token: mfa_token })).status).toBe(401);
  });

  it("voids an outstanding enrollment token when the password is reset", async () => {
    const db = new FakeD1();
    await newAccount(db);
    // An attacker with the old password gets an enrollment token...
    const { enrollment_token } = await (await post(db, "/auth/login", { email: "new@example.com", password: "correct horse battery" })).json();

    // ...the real owner resets their password...
    await post(db, "/auth/password-reset/request", { email: "new@example.com", turnstile_token: TEST_TURNSTILE_PASS });
    const userId = db.users.find((u) => u.email === "new@example.com")!.id;
    const resetToken = db.passwordResetTokens.find((t) => t.user_id === userId && !t.used_at)!;
    // The plaintext token isn't recoverable from its hash, so mint a known one the same way.
    const known = "bxr_known-reset-token-for-this-test";
    resetToken.token_hash = await hashSecretForTest(known);
    expect((await post(db, "/auth/password-reset/confirm", { token: known, password: "owner's new password" })).status).toBe(200);

    // ...and the attacker's token no longer opens enrollment.
    expect((await post(db, "/auth/login/mfa-enroll", { enrollment_token })).status).toBe(401);
    // The owner's own fresh login still works.
    const fresh = await (await post(db, "/auth/login", { email: "new@example.com", password: "owner's new password" })).json();
    expect((await post(db, "/auth/login/mfa-enroll", { enrollment_token: fresh.enrollment_token })).status).toBe(200);
  });

  it("refuses to turn MFA off for an account that requires it", async () => {
    const db = new FakeD1();
    await newAccount(db);
    const { cookie } = await login(db, "new@example.com");
    const res = await post(db, "/auth/mfa/disable", { password: "correct horse battery" }, { cookie });
    expect(res.status).toBe(409);
    expect((await (await app.request("/auth/profile", { headers: { cookie } }, TEST_ENV(db))).json()).user).toMatchObject({ mfa_enabled: true, mfa_required: true });
  });

  it("applies to invited users too, after they set their password", async () => {
    const db = new FakeD1();
    const { cookie: admin } = await signup(db, "first-user@example.com");
    const { invite_url } = await (await post(db, "/auth/users", { email: "invitee@example.com", role: "soc" }, { cookie: admin })).json();
    await post(db, "/auth/password-reset/confirm", { token: new URL(invite_url).searchParams.get("invite_token"), password: "invitee chose this one" });

    const first = await (await post(db, "/auth/login", { email: "invitee@example.com", password: "invitee chose this one" })).json();
    expect(first.mfa_enrollment_required).toBe(true);
  });

  it("leaves Basyrix Shield consumer accounts alone once their email is confirmed", async () => {
    const db = new FakeD1();
    const shield = await post(db, "/auth/signup/spyshield", { email: "worried@example.com", password: "correct horse battery", turnstile_token: TEST_TURNSTILE_PASS });
    expect(shield.status).toBe(202);
    expect(shield.headers.get("set-cookie")).toBeNull();
    db.users.find((u) => u.email === "worried@example.com")!.email_verify_required = 0;
    const again = await post(db, "/auth/login", { email: "worried@example.com", password: "correct horse battery" });
    expect(sessionCookieFrom(again)).toMatch(/^session=/);
  });
});

describe("Setup credential vault", () => {
  it("keeps credentials write-only and binds ciphertext to the workspace, owner and provider", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "operator@example.com");
    const key = "12".repeat(32);
    const env = TEST_ENV(db, { SETUP_VAULT_KEY: key });
    const submit = (provider: string, value: string, origin?: string) => app.request(
      "/auth/setup-credentials/" + provider,
      { method: "PUT", headers: { cookie, "content-type": "application/json", ...(origin ? { origin } : {}) },
        body: JSON.stringify({ value }) },
      env,
    );
    expect((await submit("openai", "test-private-value", "https://other.example")).status).toBe(403);
    expect((await submit("openai", "test-private-value")).status).toBe(204);
    expect((await submit("torq", "test-workspace-value")).status).toBe(204);
    const list = await app.request("/auth/setup-credentials", { headers: { cookie } }, env);
    const response = await list.json<{ configured: string[] }>();
    expect(response.configured.sort()).toEqual(["openai", "torq"]);
    expect(db.setupCredentials.every(({ envelope }) => !envelope.includes("test-"))).toBe(true);
    const { openSetupCredential } = await import("../../shared/auth/setup-vault");
    const row = db.setupCredentials.find(({ provider }) => provider === "openai")!;
    await expect(openSetupCredential(key, row.tenant_id, row.owner, "openai", row.envelope)).resolves.toBe("test-private-value");
    await expect(openSetupCredential(key, "another-tenant", row.owner, "openai", row.envelope)).rejects.toThrow();
    await expect(openSetupCredential(key, row.tenant_id, "another-user", "openai", row.envelope)).rejects.toThrow();
    await expect(openSetupCredential(key, row.tenant_id, row.owner, "anthropic", row.envelope)).rejects.toThrow();
    expect((await app.request("/auth/setup-credentials/openai", { method: "DELETE", headers: { cookie } }, env)).status).toBe(204);
    expect(db.setupCredentials.map(({ provider }) => provider)).toEqual(["torq"]);
  });
});

describe("GET /admin-links", () => {
  const links = JSON.stringify([
    { label: "Runbook", url: "https://ops.basyrix.com/runbook" },
    { label: "Elsewhere", url: "https://example.com/" },
    { label: "Lookalike", url: "https://notbasyrix.com/" },
    { label: "Plain http", url: "http://ops.basyrix.com/" },
    { label: "", url: "https://ops.basyrix.com/" },
  ]);
  const get = (db: FakeD1, cookie: string, value?: string) =>
    app.request("/auth/admin-links", { headers: cookie ? { cookie } : {} }, { ...TEST_ENV(db), ADMIN_LINKS: value } as Env);

  it("gives platform admins only the https basyrix.com links", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const res = await get(db, cookie, links);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ links: [{ label: "Runbook", url: "https://ops.basyrix.com/runbook" }] });
  });

  it("returns no links when the secret is unset or broken", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    for (const value of [undefined, "not json", '{"label":"x"}', '[{"label":"x","url":"nope"}]', "[null]"]) {
      expect(await (await get(db, cookie, value)).json()).toEqual({ links: [] });
    }
  });

  it("refuses everyone else without revealing a link", async () => {
    const db = new FakeD1();
    expect((await get(db, "", links)).ok).toBe(false);
    await signup(db, "admin@example.com");
    for (const role of ["tenant_admin", "enterprise_customer", "shield_atlas"]) {
      const email = `${role}@example.com`;
      await signup(db, email);
      const row = db.users.find((u) => u.email === email)!;
      row.status = "active";
      row.roles = JSON.stringify([role]);
      const { cookie } = await login(db, email);
      const res = await get(db, cookie, links);
      expect(res.status, role).toBe(403);
      expect(await res.text()).not.toContain("ops.basyrix.com");
    }
  });
});
