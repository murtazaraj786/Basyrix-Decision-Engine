import { createFrontendWorker } from "../../shared/frontend.js";

const SHIELD_ORIGIN = "https://spyshield.basyrix.com";
const OWN_LOCATION = "/my-location";
const OWN_LOCATION_ASSET = "/spyshield-web/own-location";
const NO_GEO = "geolocation=()";
const LOCATION_CSP = [
  "default-src 'none'",
  "script-src " + SHIELD_ORIGIN + "/spyshield-web/own-location.js " + SHIELD_ORIGIN + "/spyshield-web/location-roads.generated.js",
  "style-src " + SHIELD_ORIGIN + "/spyshield-web/own-location.css",
  "img-src data:",
  "connect-src 'none'", "worker-src 'none'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'",
].join("; ");

function locationPolicy(response, value) {
  const copy = new Response(response.body, response);
  const existing = copy.headers.get("permissions-policy")?.split(",").map((entry) => entry.trim())
    .filter((entry) => entry && !/^geolocation\s*=/i.test(entry)) || [];
  copy.headers.set("permissions-policy", [...existing, value].join(", "));
  return copy;
}

async function serveOwnLocation(request, env) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(null, { status: 405, headers: { allow: "GET, HEAD", "permissions-policy": NO_GEO } });
  }
  // Direct asset lookup: the general page decorator would add shared UI/scripts.
  // Use only the exact canonical path and do not forward cookies, queries or user headers.
  const asset = await env.ASSETS?.fetch(new Request(SHIELD_ORIGIN + OWN_LOCATION_ASSET, { method: request.method }));
  if (!asset?.ok || !/^text\/html\b/i.test(asset.headers.get("content-type") || "")) {
    return new Response("Location view unavailable", { status: 503, headers: { "permissions-policy": NO_GEO } });
  }
  return new Response(request.method === "HEAD" ? null : asset.body, { headers: {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": LOCATION_CSP,
    "permissions-policy": "geolocation=(self), camera=(), microphone=()",
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
  } });
}

// spyshield.basyrix.com -- the public mobile-spyware scanner. Deliberately no requiredSurface:
// anyone can land on it, read how it works and check a link; scanning needs a (free) account,
// which spyshield-api enforces per route. Business features (fleet, God's Eye) are gated by plan
// inside the API, not by hiding this page.
const site = createFrontendWorker({
  page: "/spyshield.html",
  aliases: ["/spyshield.html", "/scan", "/check"],
  // Keep the original fleet aggregate/demo view alongside the full application.
  pages: { "/fleet-map": "/spyshield-godseye.html", "/protection": "/spyshield-protection.html" },
  protectedRoutes: [
    { exact: ["/protection", "/spyshield-protection", "/spyshield-protection.html"], surface: "spyshield", need: "read", page: true, label: "Endpoint and AI protection" },
  ],
  redirects: {
    "/godseye": "https://spyshield.basyrix.com/fleet-map",
    "/secops": "https://secops.basyrix.com/",
    "/council": "https://council.basyrix.com/",
    "/privacy": "https://spyshield.basyrix.com/spyshield-privacy",
    "/delete-account": "https://spyshield.basyrix.com/spyshield-delete-account",
  },
  apiRoutes: [
    // The endpoint preview is opt-in. Keep scan traffic on the existing APIs during Rust rollout.
    { binding: "SPYSHIELD_ENDPOINT_API", prefixes: ["/spyshield/devices", "/spyshield/agent", "/spyshield/security"] },
    // First match wins: Shield for Business has its own Worker. Enrolled devices post scans to
    // /spyshield/scans with an enrollment code; that still goes to the consumer Worker below.
    { binding: "SPYSHIELD_BUSINESS_API", prefixes: ["/spyshield/enrollments", "/spyshield/godseye"] },
    { binding: "SPYSHIELD_API", prefixes: ["/spyshield"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
});

// Release builds of the Android app live in R2 (uploaded by .github/workflows/release-android.yml),
// not in app/, so a frontend redeploy can never drop the download. Only these exact keys are
// served -- the bucket is not browsable.
const DOWNLOADS = {
  "/downloads/spyshield.apk": "application/vnd.android.package-archive",
  "/downloads/spyshield.apk.sha256": "text/plain; charset=utf-8",
  "/downloads/spyshield-release.json": "application/json",
};

export async function serveDownload(request, env) {
  const url = new URL(request.url);
  const type = DOWNLOADS[url.pathname];
  if (!type) return null;
  if (request.method !== "GET" && request.method !== "HEAD") return new Response("method not allowed", { status: 405 });
  const obj = env.DOWNLOADS ? await env.DOWNLOADS.get(url.pathname.slice(1)) : null;
  // No R2 copy yet: fall through to the build bundled in app/downloads/ (1.0.0 was published
  // that way, before the release workflow had its signing secrets). R2 wins once it has one.
  if (!obj) return null;
  const headers = new Headers({
    "content-type": type,
    "cache-control": "public, max-age=300",
    "x-content-type-options": "nosniff",
    etag: obj.httpEtag,
  });
  if (url.pathname.endsWith(".apk")) headers.set("content-disposition", 'attachment; filename="Basyrix-Shield.apk"');
  return new Response(request.method === "HEAD" ? null : obj.body, { headers });
}

// Shield preview agents (uploaded by .github/workflows/release-shield-agents.yml). The metadata is
// public so the page can show versions and checksums before sign-in; the files themselves are only
// served to signed-in accounts an admin has approved, since they are unsigned previews that talk to
// a customer's own Shield workspace. Only these exact keys are served.
const AGENT_METADATA = "/downloads/agents/shield-agents-release.json";
const AGENT_FILES = {
  "/downloads/agents/basyrix-shield-windows-x64.exe": { type: "application/vnd.microsoft.portable-executable", name: "basyrix-shield-windows-x64.exe" },
  "/downloads/agents/basyrix-shield-browser.zip": { type: "application/zip", name: "basyrix-shield-browser.zip" },
};

/** The caller's identity via auth-api, or null when it is not a signed-in session. */
async function sessionIdentity(request, env) {
  if (!env.AUTH_API || typeof env.AUTH_API.fetch !== "function") return null;
  const me = new URL("/auth/me", request.url);
  const response = await env.AUTH_API.fetch(new Request(me.toString(), { method: "GET", headers: request.headers }));
  if (!response.ok) return null;
  const auth = await response.json().catch(() => null);
  return auth && auth.kind === "session" ? auth : null;
}

export async function serveAgentDownload(request, env) {
  const url = new URL(request.url);
  const file = AGENT_FILES[url.pathname];
  if (url.pathname !== AGENT_METADATA && !file) return null;
  if (request.method !== "GET" && request.method !== "HEAD") return new Response("method not allowed", { status: 405 });
  if (file) {
    const auth = await sessionIdentity(request, env);
    if (!auth) {
      // A download link followed while signed out: sign in, then land where the agents are offered.
      const login = new URL("/login.html", url.origin);
      login.searchParams.set("redirect", "/protection#agents");
      return Response.redirect(login.toString(), 302);
    }
    if (Array.isArray(auth.roles) && auth.roles.includes("pending")) {
      return Response.json({ detail: "the Shield agents are available once an admin approves your account" }, { status: 403, headers: { "cache-control": "no-store" } });
    }
  }
  const obj = env.DOWNLOADS ? await env.DOWNLOADS.get(url.pathname.slice(1)) : null;
  if (!obj) {
    return Response.json({ detail: "no Shield agent release has been published yet" }, { status: 404, headers: { "cache-control": "no-store" } });
  }
  const headers = new Headers({
    "content-type": file ? file.type : "application/json",
    // Files are per-account (signed-in only), so no shared cache may keep them.
    "cache-control": file ? "private, no-store" : "public, max-age=300",
    "x-content-type-options": "nosniff",
    etag: obj.httpEtag,
  });
  if (file) headers.set("content-disposition", `attachment; filename="${file.name}"`);
  return new Response(request.method === "HEAD" ? null : obj.body, { headers });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.origin === SHIELD_ORIGIN && url.pathname === OWN_LOCATION && !url.search) {
      return serveOwnLocation(request, env);
    }
    if (url.origin === SHIELD_ORIGIN &&
        [OWN_LOCATION, "/walk", "/walk.html"].includes(url.pathname) &&
        (request.method === "GET" || request.method === "HEAD")) {
      return locationPolicy(Response.redirect(SHIELD_ORIGIN + OWN_LOCATION, 302), NO_GEO);
    }
    // Once the preview binding is activated, account erasure must cover the new device tables too.
    if (url.pathname === "/spyshield/account/delete" && env.SPYSHIELD_ENDPOINT_API) {
      return env.SPYSHIELD_ENDPOINT_API.fetch(request);
    }
    const download = (await serveAgentDownload(request, env)) ?? (await serveDownload(request, env));
    if (download) return download;
    const response = await site.fetch(request, env, ctx);
    // Keep the dedicated self-location service as the only Shield document allowed geolocation.
    return (response.headers.get("content-type") || "").includes("text/html")
      ? locationPolicy(response, NO_GEO) : response;
  },
};

