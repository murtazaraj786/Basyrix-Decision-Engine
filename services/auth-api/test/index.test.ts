import { afterEach, describe, expect, it, vi } from "vitest";
import handler, { app } from "../src/index";
import { FakeD1 } from "./fake-d1";
import type { Env } from "../src/env";
import { TEST_AUD, TEST_JWKS, TEST_TEAM_DOMAIN, VALID_ACCESS_JWT } from "./access-fixtures";

const SECRET = "test-signing-secret";
const TEST_ENV = (db: FakeD1, overrides: Partial<Env> = {}): Env =>
  ({ AUTH_DB: db as unknown as D1Database, JWT_SIGNING_SECRET: SECRET, ...overrides }) as Env;

function sessionCookieFrom(res: Response): string {
  const raw = res.headers.get("set-cookie") ?? "";
  const match = raw.split(";")[0];
  if (!match?.startsWith("session=")) throw new Error(`no session cookie in response: ${raw}`);
  return match;
}

async function signup(db: FakeD1, email = "analyst@example.com", password = "correct horse battery", role?: string) {
  const res = await app.request(
    "/auth/signup",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(role ? { email, password, role } : { email, password }),
    },
    TEST_ENV(db)
  );
  const rawCookie = res.headers.get("set-cookie") ?? "";
  return { res, cookie: rawCookie.includes("session=") ? sessionCookieFrom(res) : "", body: await res.clone().json() };
}

/** Most tests care about a non-admin signup, so burn the first-user admin bootstrap up front. */
async function signupNonFirst(db: FakeD1, email: string, role?: string, password = "correct horse battery") {
  await signup(db, "first-user@example.com", "correct horse battery");
  return signup(db, email, password, role);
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
    const { body } = await signup(new FakeD1(), "founder@example.com", "correct horse battery", "soc");
    expect(body.user.roles).toEqual(["admin"]);
  });

  it("puts the second user into pending approval even when customer access is requested", async () => {
    const { res, cookie, body } = await signupNonFirst(new FakeD1(), "second@example.com", "customer");
    expect(res.status).toBe(202);
    expect(cookie).toBe("");
    expect(body.approval_required).toBe(true);
    expect(body.user.status).toBe("pending");
    expect(body.user.roles).toEqual(["pending"]);
    expect(body.user.requested_role).toBe("customer");
  });

  it("defaults pending signups to the least-privileged requested role when none is requested", async () => {
    const { body } = await signupNonFirst(new FakeD1(), "norole@example.com");
    expect(body.user.status).toBe("pending");
    expect(body.user.roles).toEqual(["pending"]);
    expect(body.user.requested_role).toBe("demo");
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
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "dupe@example.com", password: "another password" }) },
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
    const res = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "login@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    expect(sessionCookieFrom(res)).toMatch(/^session=/);
  });

  it("rejects a pending account before checking out a session", async () => {
    const db = new FakeD1();
    await signup(db, "admin@example.com", "correct horse battery");
    await signup(db, "pending@example.com", "correct horse battery", "soc");

    const res = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "pending@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(403);
    expect((await res.json()).detail).toBe("account pending admin approval");
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("lets an admin approve a pending account into its requested role", async () => {
    const db = new FakeD1();
    const { cookie: adminCookie } = await signup(db, "admin@example.com", "correct horse battery");
    const { body: pending } = await signup(db, "soc@example.com", "correct horse battery", "soc");

    const approve = await app.request(
      `/auth/users/${pending.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active" }) },
      TEST_ENV(db)
    );
    expect(approve.status).toBe(200);
    expect((await approve.json()).user.roles).toEqual(["soc"]);

    const login = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "soc@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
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
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "locked@example.com", password: "wrong password" }) },
        TEST_ENV(db)
      );
      expect(res.status).toBe(401);
      expect((await res.json()).attempts_remaining).toBe(4 - i);
    }

    const locked = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "locked@example.com", password: "wrong password" }) },
      TEST_ENV(db)
    );
    expect(locked.status).toBe(429);
    expect(locked.headers.get("retry-after")).toBeTruthy();

    const stillLocked = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "locked@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );
    expect(stillLocked.status).toBe(429);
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

    const good = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "clear-lock@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );
    expect(good.status).toBe(200);
    expect(db.loginAttempts).toHaveLength(0);
  });
});

describe("Password reset", () => {
  it("issues a reset token only through the debug test flag and does not enumerate unknown emails", async () => {
    const db = new FakeD1();
    await signup(db, "reset@example.com", "correct horse battery");

    const known = await app.request(
      "/auth/password-reset/request",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "reset@example.com" }) },
      TEST_ENV(db, { DEBUG_RETURN_PASSWORD_RESET_TOKEN: "true" })
    );
    expect(known.status).toBe(202);
    expect((await known.json()).reset_token).toMatch(/^bxr_/);

    const unknown = await app.request(
      "/auth/password-reset/request",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "unknown-reset@example.com" }) },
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
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "change-password@example.com" }) },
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

    const newPassword = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "change-password@example.com", password: "new correct password" }) },
      TEST_ENV(db)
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
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "pending-reset@example.com" }) },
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
    const { body: pending } = await signup(db, "customer-settings@example.com", "correct horse battery", "customer");
    await app.request(
      `/auth/users/${pending.user.id}`,
      { method: "PATCH", headers: { cookie: adminCookie, "Content-Type": "application/json" }, body: JSON.stringify({ status: "active" }) },
      TEST_ENV(db)
    );

    const login = await app.request(
      "/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "customer-settings@example.com", password: "correct horse battery" }) },
      TEST_ENV(db)
    );
    const cookie = sessionCookieFrom(login);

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

describe("API key management", () => {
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

describe("GET /access-login", () => {
  const ACCESS_ENV = (db: FakeD1, overrides: Partial<Env> = {}): Env =>
    TEST_ENV(db, { ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN, ACCESS_AUD: TEST_AUD, ...overrides } as Partial<Env>);

  function mockJwksFetch() {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url === `https://${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs`) {
          return new Response(JSON.stringify(TEST_JWKS), { status: 200, headers: { "content-type": "application/json" } });
        }
        throw new Error(`unexpected fetch in test: ${url}`);
      })
    );
  }

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("401s with no Cf-Access-Jwt-Assertion header", async () => {
    const res = await app.request("/auth/access-login", {}, ACCESS_ENV(new FakeD1()));
    expect(res.status).toBe(401);
  });

  it("500s clearly if ACCESS_TEAM_DOMAIN/ACCESS_AUD aren't configured", async () => {
    const res = await app.request(
      "/auth/access-login",
      { headers: { "cf-access-jwt-assertion": VALID_ACCESS_JWT } },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(500);
  });

  it("401s a JWT with the wrong audience rather than trusting it", async () => {
    mockJwksFetch();
    const res = await app.request(
      "/auth/access-login",
      { headers: { "cf-access-jwt-assertion": VALID_ACCESS_JWT } },
      ACCESS_ENV(new FakeD1(), { ACCESS_AUD: "some-other-app" } as Partial<Env>)
    );
    expect(res.status).toBe(401);
  });

  it("bootstraps a new admin account (no password) from a first-time Access identity and issues a session", async () => {
    mockJwksFetch();
    const db = new FakeD1();
    const res = await app.request("/auth/access-login", { headers: { "cf-access-jwt-assertion": VALID_ACCESS_JWT } }, ACCESS_ENV(db));
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/");
    const cookie = sessionCookieFrom(res);

    const meRes = await app.request("/auth/me", { headers: { cookie } }, ACCESS_ENV(db));
    expect(meRes.status).toBe(200);
    const me = await meRes.json();
    expect(me.kind).toBe("session");
    expect(me.roles).toEqual(["admin"]);
  });

  it("reuses the same account on a second Access login instead of creating a duplicate tenant", async () => {
    mockJwksFetch();
    const db = new FakeD1();
    const first = await app.request("/auth/access-login", { headers: { "cf-access-jwt-assertion": VALID_ACCESS_JWT } }, ACCESS_ENV(db));
    const firstMe = await app.request("/auth/me", { headers: { cookie: sessionCookieFrom(first) } }, ACCESS_ENV(db));
    const firstIdentity = await firstMe.json();

    const second = await app.request("/auth/access-login", { headers: { "cf-access-jwt-assertion": VALID_ACCESS_JWT } }, ACCESS_ENV(db));
    const secondMe = await app.request("/auth/me", { headers: { cookie: sessionCookieFrom(second) } }, ACCESS_ENV(db));
    const secondIdentity = await secondMe.json();

    expect(secondIdentity.subject).toBe(firstIdentity.subject);
    expect(secondIdentity.tenant_id).toBe(firstIdentity.tenant_id);
  });

  it("rejects redirect targets that aren't a same-site path (open-redirect guard)", async () => {
    mockJwksFetch();
    const res = await app.request(
      "/auth/access-login?redirect=//evil.example.com",
      { headers: { "cf-access-jwt-assertion": VALID_ACCESS_JWT } },
      ACCESS_ENV(new FakeD1())
    );
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/");
  });

  it("honors a valid same-site redirect target", async () => {
    mockJwksFetch();
    const res = await app.request(
      "/auth/access-login?redirect=/monitor",
      { headers: { "cf-access-jwt-assertion": VALID_ACCESS_JWT } },
      ACCESS_ENV(new FakeD1())
    );
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/monitor");
  });
});

function fakeInboundMessage(overrides: Partial<{ from: string; to: string; subject: string | null; messageId: string | null; rawSize: number }> = {}) {
  const headers = new Map<string, string>();
  if (overrides.subject !== undefined && overrides.subject !== null) headers.set("subject", overrides.subject);
  if (overrides.messageId !== undefined && overrides.messageId !== null) headers.set("message-id", overrides.messageId);
  return {
    from: overrides.from ?? "someone@example.com",
    to: overrides.to ?? "support@basyrix.com",
    rawSize: overrides.rawSize ?? 2048,
    headers: { get: (name: string) => headers.get(name.toLowerCase()) ?? null },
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
});

describe("GET /inbound-email", () => {
  it("requires an admin session", async () => {
    const db = new FakeD1();
    const { cookie } = await signupNonFirst(db, "notadmin@example.com", "customer");
    const res = await app.request("/auth/inbound-email", { headers: { cookie } }, TEST_ENV(db));
    expect(res.status).toBe(403);
  });

  it("lists recorded mail for an admin", async () => {
    const db = new FakeD1();
    const { cookie } = await signup(db, "admin@example.com");
    const env = TEST_ENV(db);

    await handler.email(fakeInboundMessage({ subject: "First" }), env);
    await handler.email(fakeInboundMessage({ subject: "Second" }), env);

    const res = await app.request("/auth/inbound-email", { headers: { cookie } }, env);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toHaveLength(2);
    expect(body.map((r: { subject: string }) => r.subject).sort()).toEqual(["First", "Second"]);
  });
});
