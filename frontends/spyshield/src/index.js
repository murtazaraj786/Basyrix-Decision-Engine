import { createFrontendWorker } from "../../shared/frontend.js";

// spyshield.basyrix.com -- the public mobile-spyware scanner. Deliberately no requiredSurface:
// anyone can land on it, read how it works and check a link; scanning needs a (free) account,
// which spyshield-api enforces per route. Business features (fleet, God's Eye) are gated by plan
// inside the API, not by hiding this page.
const site = createFrontendWorker({
  page: "/spyshield.html",
  aliases: ["/spyshield.html", "/scan", "/check"],
  redirects: {
    "/secops": "https://secops.basyrix.com/",
    "/council": "https://council.basyrix.com/",
    "/privacy": "https://spyshield.basyrix.com/spyshield-privacy",
    "/delete-account": "https://spyshield.basyrix.com/spyshield-delete-account",
  },
  apiRoutes: [
    { binding: "SPYSHIELD_API", prefixes: ["/spyshield"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
    // The ChatGPT plugin (services/shield-mcp) and its OAuth discovery. This site is the OAuth
    // issuer (auth-api) and the protected resource (shield-mcp) at once, so ChatGPT, the consent
    // screen and the Shield sign-in all share one origin and one session cookie.
    { binding: "AUTH_API", exact: ["/.well-known/oauth-authorization-server"] },
    { binding: "SHIELD_MCP", exact: ["/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"] },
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

export default {
  async fetch(request, env, ctx) {
    return (await serveDownload(request, env)) ?? site.fetch(request, env, ctx);
  },
};
