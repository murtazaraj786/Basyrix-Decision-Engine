import { describe, expect, it } from "vitest";
import { app } from "../src/index";
import { FakeD1, FakeR2 } from "./fake-d1";
import type { Env } from "../src/env";
import { canAccess } from "../../shared/auth";
import { TEST_TURNSTILE_PASS, TEST_TURNSTILE_SECRET } from "./setup";

const SECRET = "test-signing-secret-at-least-32-chars-long";
type Sent = { to: string; subject: string; text?: string };
function mailbox() {
  const sent: Sent[] = [];
  return { sent, binding: { send: async (m: Sent) => void sent.push(m) } };
}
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

const json = { "Content-Type": "application/json" };
function spyshieldSignup(db: FakeD1, body: Record<string, unknown>, ip = "203.0.113.7", env: Partial<Env> = {}) {
  return app.request(
    "/auth/signup/spyshield",
    { method: "POST", headers: { ...json, "CF-Connecting-IP": ip }, body: JSON.stringify({ turnstile_token: TEST_TURNSTILE_PASS, ...body }) },
    TEST_ENV(db, env)
  );
}
const post = (db: FakeD1, path: string, body: unknown, headers: Record<string, string> = {}, env: Partial<Env> = {}) =>
  app.request(`/auth${path}`, { method: "POST", headers: { ...json, ...headers }, body: JSON.stringify(body) }, TEST_ENV(db, env));
const PASSWORD = "correct horse battery";

describe("POST /signup/spyshield", () => {
  it("creates a pending account, emails a confirmation link, and gives no session yet", async () => {
    const db = new FakeD1();
    const mail = mailbox();
    const res = await spyshieldSignup(db, { email: "worried@example.com", password: PASSWORD }, "203.0.113.7", { EMAIL: mail.binding });
    expect(res.status).toBe(202);
    expect(res.headers.get("set-cookie")).toBeNull();
    const body = await res.json();
    expect(body).toMatchObject({ approval_required: true, email_verification_required: true, verification_email_sent: true });
    expect(body.user).toMatchObject({ roles: ["pending"], status: "pending", requested_role: "spyshield" });
    expect(mail.sent).toHaveLength(1);
    expect(mail.sent[0].to).toBe("worried@example.com");
    // Shield signups confirm on the Shield site, and the link is only redeemed by the page's POST.
    expect(mail.sent[0].text).toMatch(/https:\/\/spyshield\.basyrix\.com\/login\?verify_token=/);
  });

  it("follows the whole path: confirm, sign in to basic Shield and Atlas only, then approval", async () => {
    const db = new FakeD1();
    // The bootstrap admin's signup response carries its session.
    const adminCookie = (await post(db, "/signup", { email: "op@example.com", password: PASSWORD })).headers.get("set-cookie");
    const signup = await spyshieldSignup(db, { email: "worried@example.com", password: PASSWORD }, "203.0.113.7", { DEBUG_RETURN_PASSWORD_RESET_TOKEN: "true" });
    const { verification_token, user } = await signup.json();

    expect((await post(db, "/login", { email: "worried@example.com", password: PASSWORD })).status).toBe(403);
    // A wrong or reused token verifies nothing.
    expect((await post(db, "/verify-email", { token: "nope" })).status).toBe(400);
    const verified = await post(db, "/verify-email", { token: verification_token });
    expect(verified.status).toBe(200);
    expect(await verified.json()).toMatchObject({ verified: true, approval_required: true });
    expect((await post(db, "/verify-email", { token: verification_token })).status).toBe(400);

    const login = await post(db, "/login", { email: "worried@example.com", password: PASSWORD });
    expect(login.status).toBe(200);
    const cookie = login.headers.get("set-cookie")!.split(";")[0];
    const me = await (await app.request("/auth/me", { headers: { cookie } }, TEST_ENV(db))).json();
    expect(me.roles).toEqual(["pending"]);
    expect(canAccess(me.roles, "spyshield", "write")).toBe(true);
    expect(canAccess(me.roles, "atlas", "read")).toBe(true);
    expect(canAccess(me.roles, "atlas", "write")).toBe(false);
    for (const surface of ["mail", "secops", "council", "automation", "deceng", "operate"] as const) {
      expect(canAccess(me.roles, surface, "read"), surface).toBe(false);
    }

    // The admin approves it: it becomes the Shield consumer role it asked for.
    const approve = await app.request(
      `/auth/users/${user.id}`,
      { method: "PATCH", headers: { ...json, cookie: adminCookie!.split(";")[0] }, body: JSON.stringify({ status: "active" }) },
      TEST_ENV(db)
    );
    expect((await approve.json()).user.roles).toEqual(["spyshield"]);
  });

  it("never becomes the bootstrap admin, even on an empty deployment", async () => {
    const res = await spyshieldSignup(new FakeD1(), { email: "first@example.com", password: PASSWORD });
    expect((await res.json()).user.roles).toEqual(["pending"]);
  });

  it("ignores any role in the request body", async () => {
    const res = await spyshieldSignup(new FakeD1(), { email: "sneaky@example.com", password: PASSWORD, role: "admin", roles: ["admin"] });
    expect((await res.json()).user.roles).toEqual(["pending"]);
  });

  it("rejects bad input", async () => {
    expect((await spyshieldSignup(new FakeD1(), { email: "nope", password: PASSWORD })).status).toBe(400);
    expect((await spyshieldSignup(new FakeD1(), { email: "a@example.com", password: "short" })).status).toBe(400);
  });

  it("requires a solved CAPTCHA, and refuses signup outright when none is configured", async () => {
    const db = new FakeD1();
    const missing = await app.request("/auth/signup/spyshield", { method: "POST", headers: json, body: JSON.stringify({ email: "a@example.com", password: PASSWORD }) }, TEST_ENV(db));
    expect(missing.status).toBe(400);
    expect((await missing.json()).captcha_required).toBe(true);
    expect((await spyshieldSignup(db, { email: "a@example.com", password: PASSWORD, turnstile_token: "forged" })).status).toBe(400);
    expect((await spyshieldSignup(db, { email: "a@example.com", password: PASSWORD }, "203.0.113.7", { TURNSTILE_SECRET_KEY: undefined })).status).toBe(503);
    expect(db.users).toHaveLength(0);
    // Failed CAPTCHAs do not spend the network's signup budget.
    expect(db.loginAttempts.filter((a) => a.email.startsWith("signup-ip"))).toHaveLength(0);
  });

  it("shares one per-network budget across both signup routes, and buckets IPv6 by /64", async () => {
    const db = new FakeD1();
    await post(db, "/signup", { email: "op@example.com", password: PASSWORD }); // bootstrap, not counted
    const ip = "2407:1c00:6300:3f70::1";
    expect((await spyshieldSignup(db, { email: "u1@example.com", password: PASSWORD }, ip)).status).toBe(202);
    expect((await post(db, "/signup", { email: "u2@example.com", password: PASSWORD, turnstile_token: TEST_TURNSTILE_PASS }, { "CF-Connecting-IP": "2407:1c00:6300:3f70:aaaa::2" })).status).toBe(202);
    expect((await spyshieldSignup(db, { email: "u3@example.com", password: PASSWORD }, "2407:1c00:6300:3f70:ffff:1:2:3")).status).toBe(202);
    const limited = await spyshieldSignup(db, { email: "u4@example.com", password: PASSWORD }, "2407:1c00:6300:3f70::9");
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBeTruthy();
    // A different network is unaffected.
    expect((await spyshieldSignup(db, { email: "other@example.com", password: PASSWORD }, "2407:1c00:6300:3f71::1")).status).toBe(202);
  });

  it("limits signups per email domain however many networks they come from", async () => {
    const db = new FakeD1();
    await post(db, "/signup", { email: "op@example.com", password: PASSWORD }); // bootstrap, not counted
    const limits = { SIGNUP_MAX_PER_DOMAIN_DAY: undefined, SIGNUP_MAX_PER_DOMAIN_MONTH: undefined };
    const statuses = [];
    for (let i = 0; i < 5; i++) {
      statuses.push((await spyshieldSignup(db, { email: `atk${i}@rotating.example`, password: PASSWORD }, `198.51.100.${i + 1}`, limits)).status);
    }
    expect(statuses).toEqual([202, 202, 202, 429, 429]);
    // Another company's domain is unaffected, and shared webmail is not domain-capped.
    expect((await spyshieldSignup(db, { email: "a@other.example", password: PASSWORD }, "198.51.100.50", limits)).status).toBe(202);
    // Free webmail is never domain-capped: Shield and Atlas are public, and their users sign up from it.
    for (const [d, domain] of ["gmail.com", "hotmail.com", "hotmail.co.uk", "outlook.com", "yahoo.com", "icloud.com", "proton.me"].entries()) {
      for (let i = 0; i < 4; i++) {
        expect((await spyshieldSignup(db, { email: `person${i}@${domain}`, password: PASSWORD }, `198.51.${100 + d}.${i + 1}`, limits)).status, domain).toBe(202);
      }
    }
  }, 30_000);

  it("folds +tags, capitals and Gmail dots into one mailbox budget", async () => {
    const db = new FakeD1();
    await post(db, "/signup", { email: "op@example.com", password: PASSWORD });
    const aliases = ["Jane.Doe@gmail.com", "janedoe+1@gmail.com", "j.a.n.e.doe+x@googlemail.com", "JANEDOE+2@gmail.com"];
    const statuses = [];
    for (const [i, email] of aliases.entries()) statuses.push((await spyshieldSignup(db, { email, password: PASSWORD }, `192.0.2.${i + 1}`)).status);
    expect(statuses).toEqual([202, 202, 202, 429]);
    // Stored lower-cased.
    expect(db.users.map((u) => u.email)).toContain("jane.doe@gmail.com");
  });

  it("refuses blocked, disposable and undeliverable email domains without spending any budget", async () => {
    const db = new FakeD1();
    await post(db, "/signup", { email: "op@example.com", password: PASSWORD });
    const env = { SIGNUP_BLOCKED_DOMAINS: "pentest-auto-002419.org,*pentest-auto*" };
    for (const email of ["atk1@pentest-auto-002419.org", "x@mail.pentest-auto-002419.org", "y@pentest-auto-777.net", "z@mailinator.com", "q@nomail.example", "r@nullmx.example"]) {
      const res = await spyshieldSignup(db, { email, password: PASSWORD }, "203.0.113.9", env);
      expect(res.status, email).toBe(400);
      expect((await res.json()).detail).toMatch(/not accepted/);
    }
    expect(db.users.filter((u) => u.email !== "op@example.com")).toHaveLength(0);
    expect(db.loginAttempts.filter((a) => a.email.startsWith("signup-"))).toHaveLength(0);
    // The workspace signup route shares the gate.
    expect((await post(db, "/signup", { email: "w@pentest-auto-002419.org", password: PASSWORD, turnstile_token: TEST_TURNSTILE_PASS }, { "CF-Connecting-IP": "203.0.113.10" }, env)).status).toBe(400);
  });

  it("resends a confirmation link without revealing whether the address exists", async () => {
    const db = new FakeD1();
    const mail = mailbox();
    await spyshieldSignup(db, { email: "slow@example.com", password: PASSWORD }, "203.0.113.7", { EMAIL: mail.binding });
    const resend = (email: string) => post(db, "/verify-email/resend", { email, turnstile_token: TEST_TURNSTILE_PASS }, {}, { EMAIL: mail.binding });
    const known = await resend("slow@example.com");
    const unknown = await resend("nobody@example.com");
    expect(known.status).toBe(202);
    expect(unknown.status).toBe(202);
    expect((await known.json()).detail).toBe((await unknown.json()).detail);
    expect(mail.sent.map((m) => m.to)).toEqual(["slow@example.com", "slow@example.com"]);
    // Only the newest link works.
    expect(db.emailVerificationTokens.filter((t) => !t.used_at)).toHaveLength(1);
    // Three resends per address per hour, then 429.
    expect((await resend("slow@example.com")).status).toBe(202);
    expect((await resend("slow@example.com")).status).toBe(202);
    expect((await resend("slow@example.com")).status).toBe(429);
  });

  it("keeps at most three live sessions for an account awaiting approval", async () => {
    const db = new FakeD1();
    await spyshieldSignup(db, { email: "many@example.com", password: PASSWORD });
    db.users.find((u) => u.email === "many@example.com")!.email_verify_required = 0;
    for (let i = 0; i < 5; i++) expect((await post(db, "/login", { email: "many@example.com", password: PASSWORD }, { "CF-Connecting-IP": `192.0.2.${i}` })).status).toBe(200);
    expect(db.sessions.filter((s) => !s.revoked_at)).toHaveLength(3);
  });

  it("limits new sessions per network", async () => {
    const db = new FakeD1();
    await spyshieldSignup(db, { email: "loop@example.com", password: PASSWORD });
    db.users.find((u) => u.email === "loop@example.com")!.email_verify_required = 0;
    const statuses: number[] = [];
    for (let i = 0; i < 31; i++) statuses.push((await post(db, "/login", { email: "loop@example.com", password: PASSWORD }, { "CF-Connecting-IP": "198.51.100.20" })).status);
    expect(statuses.slice(0, 30).every((s) => s === 200)).toBe(true);
    expect(statuses[30]).toBe(429);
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
