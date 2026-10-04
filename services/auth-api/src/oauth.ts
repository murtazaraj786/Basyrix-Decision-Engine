/**
 * OAuth 2.1 authorization server for third-party clients acting on a Basyrix user's behalf --
 * today, the Basyrix Shield ChatGPT plugin (services/shield-mcp). Storage and token checking live
 * in services/shared/auth/oauth.ts and middleware.ts; this file is the HTTP side.
 *
 *   GET  /.well-known/oauth-authorization-server   RFC 8414 metadata (served at the issuer root)
 *   POST /auth/oauth/register                       RFC 7591 dynamic client registration
 *   GET  /auth/oauth/authorize                      consent screen (needs a Basyrix session)
 *   POST /auth/oauth/authorize                      the user's Allow / Deny
 *   POST /auth/oauth/token                          authorization_code (PKCE S256) and refresh_token
 *   POST /auth/oauth/revoke                         RFC 7009
 *
 * Deliberately narrow:
 *  - Public clients only, PKCE S256 mandatory, no implicit flow, no client secrets.
 *  - Redirect URIs must be https on an allowlisted host (OAUTH_REDIRECT_HOSTS, ChatGPT by
 *    default), so open registration can't be used to mint a consent screen that sends codes
 *    anywhere an attacker likes.
 *  - Tokens are bound to one resource from OAUTH_RESOURCES (the plugin's MCP endpoint), and to
 *    a scope whose grants are fixed in OAUTH_SCOPES.
 */
import type { Context, Hono } from "hono";
import {
  authenticate,
  canAccess,
  claimOAuthCode,
  claimOAuthTokenForRotation,
  createOAuthClient,
  createOAuthCode,
  createOAuthToken,
  getLoginAttempt,
  getOAuthClient,
  getOAuthTokenByAccessHash,
  getOAuthTokenByRefreshHash,
  getUserById,
  hashSecret,
  OAUTH_ACCESS_TTL_SECONDS,
  OAUTH_SCOPES,
  recordFailedLoginAttempt,
  revokeOAuthTokenFamily,
  verifySession,
  type OAuthToken,
} from "../../shared/auth";
import type { Env } from "./env";

type C = Context<{ Bindings: Env }>;

const DEFAULT_ISSUER = "https://spyshield.basyrix.com";
const DEFAULT_RESOURCES = "https://spyshield.basyrix.com/mcp";
const DEFAULT_REDIRECT_HOSTS = "chatgpt.com,chat.openai.com";
const DEFAULT_SCOPE = "spyshield";
const REGISTRATIONS_PER_HOUR = 20;

export function oauthIssuer(env: Env): string {
  return (env.OAUTH_ISSUER ?? DEFAULT_ISSUER).replace(/\/+$/, "");
}

function allowedResources(env: Env): string[] {
  return (env.OAUTH_RESOURCES ?? DEFAULT_RESOURCES).split(",").map((r) => r.trim()).filter(Boolean);
}

function allowedRedirectHosts(env: Env): string[] {
  return (env.OAUTH_REDIRECT_HOSTS ?? DEFAULT_REDIRECT_HOSTS).split(",").map((h) => h.trim().toLowerCase()).filter(Boolean);
}

export function authorizationServerMetadata(env: Env) {
  const issuer = oauthIssuer(env);
  return {
    issuer,
    authorization_endpoint: `${issuer}/auth/oauth/authorize`,
    token_endpoint: `${issuer}/auth/oauth/token`,
    registration_endpoint: `${issuer}/auth/oauth/register`,
    revocation_endpoint: `${issuer}/auth/oauth/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    revocation_endpoint_auth_methods_supported: ["none"],
    scopes_supported: Object.keys(OAUTH_SCOPES),
    authorization_response_iss_parameter_supported: true,
  };
}

function base64url(bytes: ArrayBuffer | Uint8Array): string {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (const b of data) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function opaqueToken(prefix: string): string {
  return `${prefix}${base64url(crypto.getRandomValues(new Uint8Array(32)))}`;
}

async function pkceS256(verifier: string): Promise<string> {
  return base64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
}

function timingSafeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hmac(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return base64url(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]!);
}

/** Scope string → the known scope names it contains, or null if it names anything unknown. */
function parseScope(raw: string | undefined): string | null {
  const names = (raw ?? DEFAULT_SCOPE).split(/\s+/).filter(Boolean);
  if (names.length === 0) return DEFAULT_SCOPE;
  if (names.some((n) => !OAUTH_SCOPES[n])) return null;
  return [...new Set(names)].join(" ");
}

function validRedirectUri(env: Env, value: unknown): value is string {
  if (typeof value !== "string" || value.length > 2000) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  return url.protocol === "https:" && !url.hash && !url.username && !url.password && allowedRedirectHosts(env).includes(url.hostname.toLowerCase());
}

const tokenHeaders = { "cache-control": "no-store", pragma: "no-cache" };

function oauthError(c: C, error: string, description: string, status = 400) {
  return c.json({ error, error_description: description }, status as 400, tokenHeaders);
}

/** Bodies may arrive form-encoded (the spec) or as JSON (some clients); accept both. */
async function readParams(c: C): Promise<Record<string, string>> {
  const type = c.req.header("content-type") ?? "";
  if (type.includes("application/json")) {
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    return Object.fromEntries(Object.entries(body).filter(([, v]) => typeof v === "string")) as Record<string, string>;
  }
  const form = await c.req.parseBody().catch(() => ({}));
  return Object.fromEntries(Object.entries(form).filter(([, v]) => typeof v === "string")) as Record<string, string>;
}

function page(title: string, body: string, formTargets: string[] = []) {
  // Consent is exactly what clickjacking targets, so this page can never be framed; and nothing on
  // it loads from anywhere. form-action names the client's redirect origin too, because some
  // browsers apply it to the redirect that follows the Allow/Deny POST.
  const formAction = ["'self'", ...formTargets].join(" ");
  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="referrer" content="no-referrer"><title>${escapeHtml(title)}</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#0A0C10;color:#E2E8F0;font:13px -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
.card{width:100%;max-width:420px;background:#161B26;border:1px solid #1E2D40;border-radius:12px;padding:28px}
.brand{color:#00D9FF;font-weight:800;letter-spacing:.08em;font-size:12px;margin-bottom:14px}
h1{font-size:17px;margin-bottom:8px;line-height:1.35}p{color:#94A3B8;line-height:1.55;margin-bottom:12px}
ul{margin:4px 0 16px 18px;color:#E2E8F0;line-height:1.6}li{margin-bottom:4px}
.who{background:#1E2433;border:1px solid #1E2D40;border-radius:6px;padding:8px 10px;margin-bottom:14px;color:#E2E8F0}
.row{display:flex;gap:8px;margin-top:6px}button{flex:1;padding:10px;border-radius:6px;border:0;font:700 13px inherit;cursor:pointer}
.allow{background:#00D9FF;color:#000}.deny{background:#1E2433;color:#E2E8F0;border:1px solid #1E2D40}
.note{font-size:11.5px;color:#64748B;margin-top:14px}
</style></head><body><div class="card"><div class="brand">BASYRIX SHIELD</div>${body}</div></body></html>`;
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
    },
  });
}

function errorPage(message: string, status = 400) {
  const res = page("Can't connect", `<h1>This connection request can't be completed</h1><p>${escapeHtml(message)}</p>`);
  return new Response(res.body, { status, headers: res.headers });
}

interface AuthorizeRequest {
  client_id: string;
  client_name: string;
  redirect_uri: string;
  state: string | null;
  code_challenge: string;
  scope: string;
  resource: string;
}

/**
 * Validates an authorization request in the order RFC 6749 section 4.1.2.1 requires: a bad client
 * or redirect URI is shown to the user and never redirected (redirecting would turn this into an
 * open redirector); anything else wrong is reported back to the (now trusted) redirect URI.
 */
async function validateAuthorize(c: C, params: Record<string, string | undefined>): Promise<AuthorizeRequest | Response> {
  const client = params.client_id ? await getOAuthClient(c.env.AUTH_DB, params.client_id) : null;
  if (!client) return errorPage("The app asking to connect isn't registered with Basyrix.");
  const redirect_uri = params.redirect_uri ?? (client.redirect_uris.length === 1 ? client.redirect_uris[0] : undefined);
  if (!redirect_uri || !client.redirect_uris.includes(redirect_uri)) return errorPage("The app's return address doesn't match what it registered.");

  const fail = (error: string, description: string) => redirectWith(c, redirect_uri, { error, error_description: description, state: params.state ?? null });
  if (params.response_type !== "code") return fail("unsupported_response_type", "only response_type=code is supported");
  if (!params.code_challenge || !/^[A-Za-z0-9_-]{43}$/.test(params.code_challenge)) return fail("invalid_request", "a PKCE code_challenge is required");
  if (params.code_challenge_method !== "S256") return fail("invalid_request", "code_challenge_method must be S256");
  const scope = parseScope(params.scope);
  if (!scope) return fail("invalid_scope", "unknown scope");
  const resources = allowedResources(c.env);
  const resource = params.resource ?? resources[0];
  if (!resources.includes(resource)) return fail("invalid_target", "unknown resource");

  return { client_id: client.client_id, client_name: client.client_name, redirect_uri, state: params.state ?? null, code_challenge: params.code_challenge, scope, resource };
}

function redirectWith(c: C, redirectUri: string, values: Record<string, string | null>, status: 302 | 303 = 302) {
  const url = new URL(redirectUri);
  for (const [key, value] of Object.entries(values)) if (value !== null) url.searchParams.set(key, value);
  url.searchParams.set("iss", oauthIssuer(c.env));
  return new Response(null, { status, headers: { location: url.toString(), "cache-control": "no-store" } });
}

async function sessionId(c: C): Promise<string | null> {
  const cookie = (c.req.header("cookie") ?? "").split(";").map((p) => p.trim()).find((p) => p.startsWith("session="));
  if (!cookie || !c.env.JWT_SIGNING_SECRET) return null;
  const claims = await verifySession(decodeURIComponent(cookie.slice("session=".length)), c.env.JWT_SIGNING_SECRET);
  return claims?.sid ?? null;
}

/** Ties the consent form to this session and these exact request parameters. SameSite=Lax already
 * stops a cross-site POST carrying the cookie; this also stops a same-site page posting an Allow
 * for parameters the user never saw. */
async function consentToken(c: C, sid: string, req: AuthorizeRequest): Promise<string> {
  return hmac(c.env.JWT_SIGNING_SECRET!, ["oauth-consent", sid, req.client_id, req.redirect_uri, req.code_challenge, req.scope, req.resource, req.state ?? ""].join("|"));
}

async function issueTokens(c: C, input: { client_id: string; user_id: string; scope: string; resource: string; family_id?: string }) {
  const access = opaqueToken("bxo_");
  const refresh = opaqueToken("bxt_");
  await createOAuthToken(c.env.AUTH_DB, { ...input, access_hash: await hashSecret(access), refresh_hash: await hashSecret(refresh) });
  return c.json(
    { access_token: access, token_type: "Bearer", expires_in: OAUTH_ACCESS_TTL_SECONDS, refresh_token: refresh, scope: input.scope },
    200,
    tokenHeaders
  );
}

/** A user may hold a token only while their account is active and can still use the scope's surface. */
async function userMayHoldToken(c: C, userId: string): Promise<boolean> {
  const user = await getUserById(c.env.AUTH_DB, userId);
  return Boolean(user && user.status === "active" && canAccess(user.roles, "spyshield", "read"));
}

export function registerOAuthRoutes(app: Hono<{ Bindings: Env }>) {
  // Also reachable under /auth for clients that try the path-relative form first.
  app.get("/.well-known/oauth-authorization-server", (c) => c.json(authorizationServerMetadata(c.env)));

  app.post("/oauth/register", async (c) => {
    const ip = c.req.header("cf-connecting-ip") ?? "unknown";
    const limitKey = `oauth-register:${ip}`;
    const prior = await getLoginAttempt(c.env.AUTH_DB, limitKey);
    if (prior?.locked_until && Date.parse(prior.locked_until) > Date.now()) return oauthError(c, "slow_down", "too many registrations from this network", 429);
    await recordFailedLoginAttempt(c.env.AUTH_DB, { email: limitKey, maxAttempts: REGISTRATIONS_PER_HOUR, lockoutSeconds: 60 * 60 });

    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const uris = body.redirect_uris;
    if (!Array.isArray(uris) || uris.length === 0 || uris.length > 5 || !uris.every((u) => validRedirectUri(c.env, u))) {
      return oauthError(c, "invalid_redirect_uri", "redirect_uris must be 1-5 https URLs on an allowed host");
    }
    if (body.token_endpoint_auth_method !== undefined && body.token_endpoint_auth_method !== "none") {
      return oauthError(c, "invalid_client_metadata", "only public clients (token_endpoint_auth_method=none) are supported");
    }
    if (Array.isArray(body.grant_types) && body.grant_types.some((g) => g !== "authorization_code" && g !== "refresh_token")) {
      return oauthError(c, "invalid_client_metadata", "unsupported grant type");
    }
    if (Array.isArray(body.response_types) && body.response_types.some((r) => r !== "code")) {
      return oauthError(c, "invalid_client_metadata", "unsupported response type");
    }
    const name = typeof body.client_name === "string" && body.client_name.trim() ? body.client_name.trim().slice(0, 100) : "An app";
    const client = await createOAuthClient(c.env.AUTH_DB, { client_name: name, redirect_uris: [...new Set(uris as string[])] });
    return c.json(
      {
        client_id: client.client_id,
        client_id_issued_at: Math.floor(Date.parse(client.created_at) / 1000),
        client_name: client.client_name,
        redirect_uris: client.redirect_uris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      },
      201,
      tokenHeaders
    );
  });

  app.get("/oauth/authorize", async (c) => {
    const req = await validateAuthorize(c, c.req.query());
    if (req instanceof Response) return req;

    const auth = await authenticate(c);
    if (auth instanceof Response || auth.kind !== "session") {
      // Not signed in: hand over to the Shield page's own sign-in / free sign-up, which comes back
      // here when done. Only this path is ever passed through, so it can't become an open redirect.
      const next = `/auth/oauth/authorize?${new URL(c.req.url).searchParams.toString()}`;
      return new Response(null, { status: 302, headers: { location: `/?oauth_next=${encodeURIComponent(next)}`, "cache-control": "no-store" } });
    }
    if (!canAccess(auth.roles, "spyshield", "read")) return errorPage("Your Basyrix account doesn't include Basyrix Shield.", 403);
    const user = await getUserById(c.env.AUTH_DB, auth.subject);
    const sid = await sessionId(c);
    if (!user || !sid) return errorPage("Please sign in again.", 401);

    const csrf = await consentToken(c, sid, req);
    const hidden = Object.entries({
      client_id: req.client_id,
      redirect_uri: req.redirect_uri,
      state: req.state ?? "",
      code_challenge: req.code_challenge,
      scope: req.scope,
      resource: req.resource,
      csrf,
    })
      .map(([k, v]) => `<input type="hidden" name="${k}" value="${escapeHtml(v)}">`)
      .join("");
    const scopes = req.scope
      .split(" ")
      .map((s) => `<li>${escapeHtml(OAUTH_SCOPES[s].description)}</li>`)
      .join("");
    const target = new URL(req.redirect_uri);
    return page(
      "Connect to Basyrix Shield",
      `<h1>${escapeHtml(req.client_name)} wants to use your Basyrix Shield account</h1>
<div class="who">Signed in as ${escapeHtml(user.email)}</div>
<p>If you allow it, ${escapeHtml(req.client_name)} can:</p><ul>${scopes}</ul>
<p>It sees the results of checks you run through it, and the scan history on this account. It can't see your password or change your account.</p>
<form method="post" action="/auth/oauth/authorize">${hidden}<div class="row">
<button class="deny" type="submit" name="decision" value="deny">Deny</button>
<button class="allow" type="submit" name="decision" value="allow">Allow</button></div></form>
<p class="note">You'll return to ${escapeHtml(target.hostname)}. You can disconnect at any time by removing the plugin there, or by changing your Basyrix password.</p>`,
      [target.origin]
    );
  });

  app.post("/oauth/authorize", async (c) => {
    const form = await readParams(c);
    const req = await validateAuthorize(c, { ...form, response_type: "code", code_challenge_method: "S256" });
    if (req instanceof Response) return req;

    const auth = await authenticate(c);
    const sid = await sessionId(c);
    if (auth instanceof Response || auth.kind !== "session" || !sid) return errorPage("Please sign in again.", 401);
    if (!form.csrf || !timingSafeEqualStr(form.csrf, await consentToken(c, sid, req))) return errorPage("This consent form expired or was tampered with. Start the connection again.", 403);
    if (!canAccess(auth.roles, "spyshield", "read")) return errorPage("Your Basyrix account doesn't include Basyrix Shield.", 403);

    if (form.decision !== "allow") return redirectWith(c, req.redirect_uri, { error: "access_denied", state: req.state }, 303);

    const code = opaqueToken("bxa_");
    await createOAuthCode(c.env.AUTH_DB, {
      code_hash: await hashSecret(code),
      client_id: req.client_id,
      user_id: auth.subject,
      redirect_uri: req.redirect_uri,
      code_challenge: req.code_challenge,
      scope: req.scope,
      resource: req.resource,
    });
    return redirectWith(c, req.redirect_uri, { code, state: req.state }, 303);
  });

  app.post("/oauth/token", async (c) => {
    const p = await readParams(c);

    if (p.grant_type === "authorization_code") {
      if (!p.code || !p.client_id || !p.code_verifier || !p.redirect_uri) return oauthError(c, "invalid_request", "code, client_id, redirect_uri and code_verifier are required");
      if (!/^[A-Za-z0-9._~-]{43,128}$/.test(p.code_verifier)) return oauthError(c, "invalid_grant", "malformed code_verifier");
      const code = await claimOAuthCode(c.env.AUTH_DB, await hashSecret(p.code));
      if (!code) return oauthError(c, "invalid_grant", "authorization code is invalid, expired or already used");
      // Checked after the claim on purpose: a code presented with the wrong verifier is burnt, so an
      // intercepted code can't be retried against the verifier.
      if (code.client_id !== p.client_id || code.redirect_uri !== p.redirect_uri) return oauthError(c, "invalid_grant", "code was issued to a different client or redirect_uri");
      if (!timingSafeEqualStr(await pkceS256(p.code_verifier), code.code_challenge)) return oauthError(c, "invalid_grant", "PKCE verification failed");
      if (p.resource && p.resource !== code.resource) return oauthError(c, "invalid_target", "resource does not match the authorization request");
      if (!(await userMayHoldToken(c, code.user_id))) return oauthError(c, "invalid_grant", "account is not active");
      return issueTokens(c, { client_id: code.client_id, user_id: code.user_id, scope: code.scope, resource: code.resource });
    }

    if (p.grant_type === "refresh_token") {
      if (!p.refresh_token || !p.client_id) return oauthError(c, "invalid_request", "refresh_token and client_id are required");
      const token = await getOAuthTokenByRefreshHash(c.env.AUTH_DB, await hashSecret(p.refresh_token));
      if (!token || token.client_id !== p.client_id) return oauthError(c, "invalid_grant", "refresh token is invalid");
      if (token.revoked_at) {
        // Already rotated (or revoked) and presented again: someone has a copy. Kill the family.
        await revokeOAuthTokenFamily(c.env.AUTH_DB, token.family_id);
        return oauthError(c, "invalid_grant", "refresh token is invalid");
      }
      if (Date.parse(token.refresh_expires_at) <= Date.now()) return oauthError(c, "invalid_grant", "refresh token expired");
      if (p.resource && p.resource !== token.resource) return oauthError(c, "invalid_target", "resource does not match the original grant");
      if (!(await claimOAuthTokenForRotation(c.env.AUTH_DB, token.id))) {
        await revokeOAuthTokenFamily(c.env.AUTH_DB, token.family_id);
        return oauthError(c, "invalid_grant", "refresh token is invalid");
      }
      if (!(await userMayHoldToken(c, token.user_id))) {
        await revokeOAuthTokenFamily(c.env.AUTH_DB, token.family_id);
        return oauthError(c, "invalid_grant", "account is not active");
      }
      return issueTokens(c, { client_id: token.client_id, user_id: token.user_id, scope: token.scope, resource: token.resource, family_id: token.family_id });
    }

    return oauthError(c, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token");
  });

  // RFC 7009: always 200, whether or not the token existed, so this can't probe for valid tokens.
  app.post("/oauth/revoke", async (c) => {
    const p = await readParams(c);
    if (p.token) {
      const hash = await hashSecret(p.token);
      const token: OAuthToken | null = (await getOAuthTokenByAccessHash(c.env.AUTH_DB, hash)) ?? (await getOAuthTokenByRefreshHash(c.env.AUTH_DB, hash));
      if (token && (!p.client_id || token.client_id === p.client_id)) await revokeOAuthTokenFamily(c.env.AUTH_DB, token.family_id);
    }
    return c.body(null, 200, tokenHeaders);
  });
}
