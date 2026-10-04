import { describe, expect, it } from "vitest";
import handler, { app } from "../src/index";
import { FakeD1, FakeR2 } from "./fake-d1";
import type { Env } from "../src/env";

const SECRET = "test-signing-secret-at-least-32-chars-long";
const ENV = (db: FakeD1, overrides: Partial<Env> = {}): Env =>
  ({ AUTH_DB: db as unknown as D1Database, JWT_SIGNING_SECRET: SECRET, MAIL_ATTACHMENTS: new FakeR2() as unknown as R2Bucket, ...overrides }) as Env;

const REDIRECT = "https://chatgpt.com/connector/oauth/abc123";
const RESOURCE = "https://spyshield.basyrix.com/mcp";
const VERIFIER = "v".repeat(20) + "-verifier_with.allowed~chars-" + "x".repeat(10);

function b64url(bytes: ArrayBuffer): string {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function challengeFor(verifier: string) {
  return b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
}

const json = (body: unknown) => ({ method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
const form = (body: Record<string, string>, cookie = "") => ({
  method: "POST",
  headers: { "Content-Type": "application/x-www-form-urlencoded", ...(cookie ? { cookie } : {}) },
  body: new URLSearchParams(body).toString(),
});

/** A signed-in Basyrix Shield consumer: the free account the plugin is mostly for. */
async function shieldUser(db: FakeD1, email = "worried@example.com") {
  const res = await app.request("/auth/signup/spyshield", json({ email, password: "correct horse battery" }), ENV(db));
  const cookie = (res.headers.get("set-cookie") ?? "").split(";")[0];
  return { cookie, id: (await res.json()).user.id as string };
}

async function register(db: FakeD1, redirect_uris = [REDIRECT]) {
  return app.request("/auth/oauth/register", json({ client_name: "ChatGPT", redirect_uris }), ENV(db));
}

async function authorizeQuery(clientId: string, extra: Record<string, string> = {}) {
  return new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: REDIRECT,
    code_challenge: await challengeFor(VERIFIER),
    code_challenge_method: "S256",
    scope: "spyshield",
    resource: RESOURCE,
    state: "st-123",
    ...extra,
  }).toString();
}

/** Consent page → the hidden fields its form would post back. */
function consentFields(html: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) out[m[1]] = m[2].replace(/&amp;/g, "&").replace(/&quot;/g, '"');
  return out;
}

/** Full happy path up to an authorization code. */
async function getCode(db: FakeD1) {
  const user = await shieldUser(db);
  const client = await (await register(db)).json();
  const consent = await app.request(`/auth/oauth/authorize?${await authorizeQuery(client.client_id)}`, { headers: { cookie: user.cookie } }, ENV(db));
  const fields = consentFields(await consent.text());
  const decision = await app.request("/auth/oauth/authorize", form({ ...fields, decision: "allow" }, user.cookie), ENV(db));
  const location = new URL(decision.headers.get("location")!);
  return { user, client, code: location.searchParams.get("code")!, location, fields };
}

async function exchange(db: FakeD1, clientId: string, code: string, verifier = VERIFIER) {
  return app.request(
    "/auth/oauth/token",
    form({ grant_type: "authorization_code", code, client_id: clientId, redirect_uri: REDIRECT, code_verifier: verifier, resource: RESOURCE }),
    ENV(db)
  );
}

describe("OAuth discovery and registration", () => {
  it("publishes RFC 8414 metadata at the issuer root, advertising PKCE S256 and public clients", async () => {
    const res = await handler.fetch(new Request("https://spyshield.basyrix.com/.well-known/oauth-authorization-server"), ENV(new FakeD1()), {} as ExecutionContext);
    const meta = await res.json();
    expect(meta.issuer).toBe("https://spyshield.basyrix.com");
    expect(meta.code_challenge_methods_supported).toEqual(["S256"]);
    expect(meta.token_endpoint_auth_methods_supported).toEqual(["none"]);
    expect(meta.registration_endpoint).toBe("https://spyshield.basyrix.com/auth/oauth/register");
    expect(meta.scopes_supported).toEqual(["spyshield"]);
  });

  it("registers a public client with a ChatGPT redirect URI", async () => {
    const res = await register(new FakeD1());
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.client_id).toMatch(/^bxc_/);
    expect(body.token_endpoint_auth_method).toBe("none");
    expect(body.redirect_uris).toEqual([REDIRECT]);
  });

  it("refuses redirect URIs off the allowlist, over http, or with a client secret", async () => {
    const db = new FakeD1();
    expect((await register(db, ["https://evil.example/cb"])).status).toBe(400);
    expect((await register(db, ["http://chatgpt.com/cb"])).status).toBe(400);
    expect((await register(db, ["https://chatgpt.com.evil.example/cb"])).status).toBe(400);
    expect((await app.request("/auth/oauth/register", json({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "client_secret_basic" }), ENV(db))).status).toBe(400);
  });

  it("rate-limits registration per network", async () => {
    const db = new FakeD1();
    const statuses = [];
    for (let i = 0; i < 21; i++) statuses.push((await register(db)).status);
    expect(statuses.slice(0, 19).every((s) => s === 201)).toBe(true);
    expect(statuses.at(-1)).toBe(429);
  });
});

describe("OAuth authorization (consent)", () => {
  it("shows an error page -- never a redirect -- for an unknown client or unregistered redirect URI", async () => {
    const db = new FakeD1();
    const { cookie } = await shieldUser(db);
    const unknown = await app.request(`/auth/oauth/authorize?${await authorizeQuery("bxc_nope")}`, { headers: { cookie } }, ENV(db));
    expect(unknown.status).toBe(400);
    expect(unknown.headers.get("location")).toBeNull();

    const client = await (await register(db)).json();
    const wrongRedirect = await app.request(
      `/auth/oauth/authorize?${await authorizeQuery(client.client_id, { redirect_uri: "https://chatgpt.com/connector/oauth/other" })}`,
      { headers: { cookie } },
      ENV(db)
    );
    expect(wrongRedirect.status).toBe(400);
    expect(wrongRedirect.headers.get("location")).toBeNull();
  });

  it("sends protocol errors back to the client's registered redirect URI", async () => {
    const db = new FakeD1();
    const client = await (await register(db)).json();
    for (const [extra, error] of [
      [{ code_challenge_method: "plain" }, "invalid_request"],
      [{ code_challenge: "" }, "invalid_request"],
      [{ scope: "secops" }, "invalid_scope"],
      [{ resource: "https://evil.example/mcp" }, "invalid_target"],
    ] as const) {
      const res = await app.request(`/auth/oauth/authorize?${await authorizeQuery(client.client_id, extra)}`, {}, ENV(db));
      const location = new URL(res.headers.get("location")!);
      expect(location.origin + location.pathname, JSON.stringify(extra)).toBe(REDIRECT);
      expect(location.searchParams.get("error")).toBe(error);
      expect(location.searchParams.get("state")).toBe("st-123");
    }
  });

  it("sends a signed-out user to the Shield sign-in, which returns them to the same request", async () => {
    const db = new FakeD1();
    const client = await (await register(db)).json();
    const res = await app.request(`/auth/oauth/authorize?${await authorizeQuery(client.client_id)}`, {}, ENV(db));
    expect(res.status).toBe(302);
    const location = res.headers.get("location")!;
    expect(location.startsWith("/?oauth_next=")).toBe(true);
    expect(decodeURIComponent(location.slice("/?oauth_next=".length)).startsWith("/auth/oauth/authorize?")).toBe(true);
  });

  it("renders a consent page that can't be framed, naming the client and the account", async () => {
    const db = new FakeD1();
    const { cookie } = await shieldUser(db);
    const client = await (await register(db)).json();
    const res = await app.request(`/auth/oauth/authorize?${await authorizeQuery(client.client_id)}`, { headers: { cookie } }, ENV(db));
    expect(res.status).toBe(200);
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    const html = await res.text();
    expect(html).toContain("ChatGPT wants to use your Basyrix Shield account");
    expect(html).toContain("worried@example.com");
  });

  it("escapes a hostile client name on the consent page", async () => {
    const db = new FakeD1();
    const { cookie } = await shieldUser(db);
    const client = await (await app.request("/auth/oauth/register", json({ client_name: '<img src=x onerror=alert(1)>', redirect_uris: [REDIRECT] }), ENV(db))).json();
    const html = await (await app.request(`/auth/oauth/authorize?${await authorizeQuery(client.client_id)}`, { headers: { cookie } }, ENV(db))).text();
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;img src=x");
  });

  it("issues a code with state and iss on Allow, and access_denied on Deny", async () => {
    const db = new FakeD1();
    const { location, client, user, fields } = await getCode(db);
    expect(location.origin + location.pathname).toBe(REDIRECT);
    expect(location.searchParams.get("code")).toMatch(/^bxa_/);
    expect(location.searchParams.get("state")).toBe("st-123");
    expect(location.searchParams.get("iss")).toBe("https://spyshield.basyrix.com");

    const deny = await app.request("/auth/oauth/authorize", form({ ...fields, decision: "deny" }, user.cookie), ENV(db));
    expect(new URL(deny.headers.get("location")!).searchParams.get("error")).toBe("access_denied");
    expect(client.client_id).toBeTruthy();
  });

  it("rejects a consent POST with a forged or mismatched CSRF token", async () => {
    const db = new FakeD1();
    const { fields, user } = await getCode(db);
    const forged = await app.request("/auth/oauth/authorize", form({ ...fields, csrf: "forged", decision: "allow" }, user.cookie), ENV(db));
    expect(forged.status).toBe(403);
    // A valid token for different parameters doesn't carry over (here: a swapped PKCE challenge).
    const swapped = await app.request(
      "/auth/oauth/authorize",
      form({ ...fields, code_challenge: await challengeFor("a".repeat(50)), decision: "allow" }, user.cookie),
      ENV(db)
    );
    expect(swapped.status).toBe(403);
  });
});

describe("OAuth token endpoint", () => {
  it("exchanges a code for an access + refresh token pair once, and only with the right verifier", async () => {
    const db = new FakeD1();
    const { client, code } = await getCode(db);
    const res = await exchange(db, client.client_id, code);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = await res.json();
    expect(body.access_token).toMatch(/^bxo_/);
    expect(body.refresh_token).toMatch(/^bxt_/);
    expect(body.token_type).toBe("Bearer");
    expect(body.scope).toBe("spyshield");

    expect((await (await exchange(db, client.client_id, code)).json()).error).toBe("invalid_grant");
  });

  it("burns a code presented with the wrong PKCE verifier", async () => {
    const db = new FakeD1();
    const { client, code } = await getCode(db);
    expect((await (await exchange(db, client.client_id, code, "w".repeat(50))).json()).error).toBe("invalid_grant");
    expect((await (await exchange(db, client.client_id, code)).json()).error).toBe("invalid_grant");
  });

  it("refuses a code redeemed by a different client", async () => {
    const db = new FakeD1();
    const { code } = await getCode(db);
    const other = await (await register(db)).json();
    expect((await (await exchange(db, other.client_id, code)).json()).error).toBe("invalid_grant");
  });

  it("issues tokens that reach Shield and nothing else", async () => {
    const db = new FakeD1();
    const { client, code } = await getCode(db);
    const { access_token } = await (await exchange(db, client.client_id, code)).json();
    const me = await app.request("/auth/me", { headers: { authorization: `Bearer ${access_token}` } }, ENV(db));
    expect(me.status).toBe(200);
    const identity = await me.json();
    expect(identity.kind).toBe("oauth");
    expect(identity.grants.sort()).toEqual(["spyshield:read", "spyshield:write"]);
    expect(identity.audience).toBe(RESOURCE);
    // Account-level routes stay session-only.
    expect((await app.request("/auth/profile", { headers: { authorization: `Bearer ${access_token}` } }, ENV(db))).status).toBe(403);
    expect((await app.request("/auth/api-keys", { headers: { authorization: `Bearer ${access_token}` } }, ENV(db))).status).toBe(403);
  });

  it("clamps a platform admin's token to Shield too", async () => {
    const db = new FakeD1();
    const signup = await app.request("/auth/signup", json({ email: "root@example.com", password: "correct horse battery" }), ENV(db));
    const cookie = (signup.headers.get("set-cookie") ?? "").split(";")[0];
    const client = await (await register(db)).json();
    const consent = await app.request(`/auth/oauth/authorize?${await authorizeQuery(client.client_id)}`, { headers: { cookie } }, ENV(db));
    const decision = await app.request("/auth/oauth/authorize", form({ ...consentFields(await consent.text()), decision: "allow" }, cookie), ENV(db));
    const code = new URL(decision.headers.get("location")!).searchParams.get("code")!;
    const { access_token } = await (await exchange(db, client.client_id, code)).json();
    const identity = await (await app.request("/auth/me", { headers: { authorization: `Bearer ${access_token}` } }, ENV(db))).json();
    expect(identity.roles).toContain("admin");
    expect(identity.grants.every((g: string) => g.startsWith("spyshield:"))).toBe(true);
    expect((await app.request("/auth/users", { headers: { authorization: `Bearer ${access_token}` } }, ENV(db))).status).toBe(403);
  });

  it("rotates refresh tokens and revokes the whole family when an old one is replayed", async () => {
    const db = new FakeD1();
    const { client, code } = await getCode(db);
    const first = await (await exchange(db, client.client_id, code)).json();
    const refresh = (token: string) => app.request("/auth/oauth/token", form({ grant_type: "refresh_token", refresh_token: token, client_id: client.client_id }), ENV(db));

    const second = await (await refresh(first.refresh_token)).json();
    expect(second.access_token).toMatch(/^bxo_/);
    expect(second.refresh_token).not.toBe(first.refresh_token);
    // The rotated-out access token is dead; the new one works.
    expect((await app.request("/auth/me", { headers: { authorization: `Bearer ${first.access_token}` } }, ENV(db))).status).toBe(401);
    expect((await app.request("/auth/me", { headers: { authorization: `Bearer ${second.access_token}` } }, ENV(db))).status).toBe(200);

    // Replaying the first refresh token: refused, and the live pair dies with it.
    expect((await (await refresh(first.refresh_token)).json()).error).toBe("invalid_grant");
    expect((await app.request("/auth/me", { headers: { authorization: `Bearer ${second.access_token}` } }, ENV(db))).status).toBe(401);
    expect((await (await refresh(second.refresh_token)).json()).error).toBe("invalid_grant");
  });

  it("revokes on request, and on a password reset", async () => {
    const db = new FakeD1();
    const { client, code, user } = await getCode(db);
    const tokens = await (await exchange(db, client.client_id, code)).json();
    expect((await app.request("/auth/oauth/revoke", form({ token: tokens.refresh_token }), ENV(db))).status).toBe(200);
    expect((await app.request("/auth/me", { headers: { authorization: `Bearer ${tokens.access_token}` } }, ENV(db))).status).toBe(401);

    // A fresh grant, then the user resets their password through the real reset flow.
    const again = await getCodeFor(db, client.client_id, user.cookie);
    const live = await (await exchange(db, client.client_id, again)).json();
    expect((await app.request("/auth/me", { headers: { authorization: `Bearer ${live.access_token}` } }, ENV(db))).status).toBe(200);
    const debugEnv = ENV(db, { DEBUG_RETURN_PASSWORD_RESET_TOKEN: "true" });
    const { reset_token } = await (await app.request("/auth/password-reset/request", json({ email: "worried@example.com" }), debugEnv)).json();
    expect((await app.request("/auth/password-reset/confirm", json({ token: reset_token, password: "a brand new password" }), debugEnv)).status).toBe(200);
    expect((await app.request("/auth/me", { headers: { authorization: `Bearer ${live.access_token}` } }, ENV(db))).status).toBe(401);
  });

  it("stops working the moment the account is disabled", async () => {
    const db = new FakeD1();
    const { client, code, user } = await getCode(db);
    const { access_token } = await (await exchange(db, client.client_id, code)).json();
    db.users.find((u) => u.id === user.id)!.status = "disabled";
    expect((await app.request("/auth/me", { headers: { authorization: `Bearer ${access_token}` } }, ENV(db))).status).toBe(401);
  });
});

async function getCodeFor(db: FakeD1, clientId: string, cookie: string) {
  const consent = await app.request(`/auth/oauth/authorize?${await authorizeQuery(clientId)}`, { headers: { cookie } }, ENV(db));
  const decision = await app.request("/auth/oauth/authorize", form({ ...consentFields(await consent.text()), decision: "allow" }, cookie), ENV(db));
  return new URL(decision.headers.get("location")!).searchParams.get("code")!;
}
