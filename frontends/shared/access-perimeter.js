/**
 * Cloudflare Zero Trust (Access) perimeter for the internal Basyrix apps: SecOps, Decision Engine,
 * Council, Hyper-Automation, Operate, Mail and Labs. Atlas, Basyrix Shield and the marketing site
 * stay public and do not use this.
 *
 * Access is a *perimeter*, not a login. A valid Access token only lets the request reach the app;
 * the app still requires its own Basyrix session (password + MFA), and the Access identity never
 * creates, upgrades or replaces one. That keeps the 2026-10-18 decision that an edge header is
 * never an authentication path (docs/security/authentication-review.md).
 *
 * Why re-verify in the Worker when the Access application already gates the hostname: every
 * Worker also answers on its *.workers.dev hostname (or on any route someone adds later), and
 * Access never sees those requests. Checking the RS256 token here, against the team's published
 * keys, the application AUD tag, expiry and issuer, means a request that did not pass the Access
 * policy is refused whichever hostname it arrived on.
 *
 * Configuration (Worker vars, both public values):
 *   ACCESS_TEAM_DOMAIN  e.g. "basyrix.cloudflareaccess.com"
 *   ACCESS_AUD          the Access application's AUD tag; comma-separate several if one Worker
 *                       serves more than one Access application (Labs + sandbox).
 * With both set, enforcement is on and fails closed. With either missing, requests pass and a
 * warning is logged once, unless ACCESS_REQUIRED = "true", which turns a missing config into 503.
 */

const JWKS_CACHE_MS = 60 * 60 * 1000;
const CLOCK_SKEW_SECONDS = 60;
let cachedJwks = null;
let warnedUnconfigured = false;

function b64urlToBytes(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function decodeJson(part) {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(part)));
}

async function getJwks(teamDomain, fetchImpl, forceRefresh) {
  if (!forceRefresh && cachedJwks && cachedJwks.teamDomain === teamDomain && Date.now() - cachedJwks.at < JWKS_CACHE_MS) return cachedJwks.keys;
  const response = await fetchImpl(`https://${teamDomain}/cdn-cgi/access/certs`);
  if (!response.ok) throw new Error(`Access certs ${response.status}`);
  const body = await response.json();
  cachedJwks = { teamDomain, keys: Array.isArray(body.keys) ? body.keys : [], at: Date.now() };
  return cachedJwks.keys;
}

/** Test hook: forget cached signing keys. */
export function resetAccessKeyCache() {
  cachedJwks = null;
}

/** Verifies an Access token. Returns the identity claims, or null on any failure. */
export async function verifyAccessToken(token, { teamDomain, audiences, fetchImpl = fetch, now = Date.now() }) {
  if (typeof token !== "string" || token.length > 8192) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  let header, payload;
  try {
    header = decodeJson(parts[0]);
    payload = decodeJson(parts[1]);
  } catch {
    return null;
  }
  if (header.alg !== "RS256" || typeof header.kid !== "string") return null;

  let keys;
  try {
    keys = await getJwks(teamDomain, fetchImpl, false);
    // A key we have never seen may be a fresh rotation: refetch once before refusing.
    if (!keys.some((k) => k.kid === header.kid)) keys = await getJwks(teamDomain, fetchImpl, true);
  } catch (error) {
    console.error("Access signing keys unavailable:", error instanceof Error ? error.message : error);
    return null;
  }
  const jwk = keys.find((k) => k.kid === header.kid && k.kty === "RSA");
  if (!jwk) return null;

  try {
    const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlToBytes(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
    if (!ok) return null;
  } catch {
    return null;
  }

  const seconds = Math.floor(now / 1000);
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.some((a) => audiences.includes(a))) return null;
  if (typeof payload.exp !== "number" || payload.exp + CLOCK_SKEW_SECONDS < seconds) return null;
  if (typeof payload.nbf === "number" && payload.nbf - CLOCK_SKEW_SECONDS > seconds) return null;
  if (payload.iss !== `https://${teamDomain}`) return null;
  return { email: typeof payload.email === "string" ? payload.email : null, sub: payload.sub ?? null, type: payload.type ?? "app" };
}

function tokenFrom(request) {
  const header = request.headers.get("cf-access-jwt-assertion");
  if (header) return header;
  const cookie = request.headers.get("cookie") || "";
  const match = cookie.match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

function refuse(request, status, detail) {
  const accept = request.headers.get("accept") || "";
  if (accept.includes("text/html")) {
    return new Response(
      `<!doctype html><meta charset="utf-8"><title>Basyrix | Access required</title><body style="background:#0A0C10;color:#E2E8F0;font:16px -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;padding:48px 16px"><h1 style="font-size:20px">Access required</h1><p style="color:#94A3B8">This Basyrix app is only reachable through Basyrix Zero Trust. Open it from its basyrix.com address and sign in to Access first.</p></body>`,
      { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } },
    );
  }
  return Response.json({ detail, code: "access_required" }, { status, headers: { "cache-control": "no-store" } });
}

/**
 * Wraps a Worker's fetch handler. `bypass` lists path prefixes that stay reachable without Access
 * (they need a matching Bypass policy on the Access application too), e.g. Mail's secure links
 * for external recipients.
 */
export function withAccessPerimeter(worker, { bypass = [] } = {}) {
  return {
    ...worker,
    async fetch(request, env, ctx) {
      const teamDomain = (env.ACCESS_TEAM_DOMAIN || "").trim().replace(/^https?:\/\//, "").replace(/\/$/, "");
      const audiences = String(env.ACCESS_AUD || "").split(",").map((a) => a.trim()).filter(Boolean);
      if (!teamDomain || audiences.length === 0) {
        if (env.ACCESS_REQUIRED === "true") return refuse(request, 503, "Zero Trust is required but not configured for this app");
        if (!warnedUnconfigured) {
          warnedUnconfigured = true;
          console.warn("Access perimeter not enforced: set ACCESS_TEAM_DOMAIN and ACCESS_AUD");
        }
        return worker.fetch(request, env, ctx);
      }
      const { pathname } = new URL(request.url);
      if (bypass.some((prefix) => pathname === prefix || pathname.startsWith(prefix.endsWith("/") ? prefix : `${prefix}/`) || pathname.startsWith(prefix + "."))) {
        return worker.fetch(request, env, ctx);
      }
      const identity = await verifyAccessToken(tokenFrom(request), { teamDomain, audiences });
      if (!identity) return refuse(request, 403, "sign in through Basyrix Zero Trust to reach this app");
      return worker.fetch(request, env, ctx);
    },
  };
}
