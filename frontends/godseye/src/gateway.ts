interface Identity { kind: string; subject: string; tenant_id: string; roles: string[] }
export interface Env {
  ASSETS: Fetcher; AUTH_API: Fetcher; SPYSHIELD_API: Fetcher; GODSEYE: DurableObjectNamespace;
  GOOGLE_MAPS_API_KEY?: string; GOOGLE_MAPS_SERVER_API_KEY?: string; CESIUM_ION_TOKEN?: string;
  OPENAI_API_KEY?: string; AISSTREAM_API_KEY?: string; FIRMS_MAP_KEY?: string;
  TOMTOM_API_KEY?: string; MAPILLARY_CLIENT_TOKEN?: string;
  OPENSKY_CLIENT_ID?: string; OPENSKY_CLIENT_SECRET?: string; LL2_API_TOKEN?: string; OPENSKY_LICENSED?: string;
}
// Mirrors BUSINESS_ROLES in services/shared/auth/permissions.ts (a test keeps the two identical).
export const BUSINESS_ROLES = ["admin", "tenant_admin", "customer", "enterprise_customer"];
const json = (body: unknown, status = 200) => Response.json(body, { status, headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" } });
const fail = (detail: string, status: number) => json({ detail }, status);
export function sessionKey(auth: Identity) { return JSON.stringify([auth.tenant_id, auth.subject]); }
export function rejectCrossOrigin(request: Request) {
  const origin = request.headers.get("origin");
  if (origin && origin !== new URL(request.url).origin) return true;
  const site = request.headers.get("sec-fetch-site");
  return Boolean(site && !["same-origin", "none"].includes(site));
}
export async function fetchGodseye(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === "/login" || url.pathname === "/login.html" || ["/basyrix-logo.png", "/favicon.ico", "/favicon.svg", "/apple-touch-icon.png"].includes(url.pathname)) {
    if (!["GET", "HEAD"].includes(request.method)) return fail("Method not allowed", 405);
    const asset = new URL(url);
    if (asset.pathname === "/login.html") asset.pathname = "/login";
    return env.ASSETS.fetch(new Request(asset, request));
  }
  if (url.pathname.startsWith("/auth/")) {
    if (rejectCrossOrigin(request)) return fail("Cross-origin requests are not allowed", 403);
    return env.AUTH_API.fetch(request);
  }
  const signIn = () => {
    const login = new URL("/login", url);
    login.searchParams.set("redirect", "/" + url.search + url.hash);
    return Response.redirect(login.href, 302);
  };
  // The existing shared session cookie covers *.basyrix.com. Every request,
  // including assets, upgrades and paid token endpoints, revalidates it.
  const credentials = new Headers();
  for (const name of ["cookie", "authorization"]) { const value = request.headers.get(name); if (value) credentials.set(name, value); }
  let identity: Response;
  try { identity = await env.AUTH_API.fetch(new Request(new URL("/auth/me", url), { headers: credentials })); }
  catch { return fail("Basyrix sign-in is temporarily unavailable", 502); }
  if ([401, 403].includes(identity.status) && request.method === "GET" && request.headers.get("sec-fetch-dest") === "document") return signIn();
  if (!identity.ok) return fail("Sign in to use God's Eye View", [401, 403].includes(identity.status) ? identity.status : 502);
  let auth: Identity;
  try { auth = await identity.json() as Identity; } catch { return fail("Basyrix sign-in is temporarily unavailable", 502); }
  if (!auth || typeof auth !== "object") return fail("Basyrix sign-in is temporarily unavailable", 502);
  if (auth.kind !== "session" || !auth.subject || !auth.tenant_id) {
    if (request.method === "GET" && request.headers.get("sec-fetch-dest") === "document") {
      return signIn();
    }
    return fail("Sign in to use God's Eye View", 401);
  }
  // Share the authoritative business-plan role rule with Shield. No API keys,
  // anonymous demos or non-business roles can broker provider credentials.
  if (!(auth.roles || []).some((role) => BUSINESS_ROLES.includes(role))) return fail("God's Eye View requires Shield for Business", 403);
  if ((url.pathname.startsWith("/api/") || url.pathname.startsWith("/basyrix/") || !["GET", "HEAD"].includes(request.method) || request.headers.get("upgrade")) && rejectCrossOrigin(request)) return fail("Cross-origin requests are not allowed", 403);
  if (url.pathname === "/basyrix/config") {
    if (request.method !== "GET") return fail("Method not allowed", 405);
    // Google Maps browser keys are public by design. Restrict this key to
    // godseye.basyrix.com and the Maps APIs in the Google Cloud console.
    return json({ googleApiKey: env.GOOGLE_MAPS_API_KEY || "", cesiumToken: env.CESIUM_ION_TOKEN || "", mapillaryToken: env.MAPILLARY_CLIENT_TOKEN || "",
      connections: [
        { id: "google", name: "Google 3D imagery", ready: Boolean(env.GOOGLE_MAPS_API_KEY || env.CESIUM_ION_TOKEN) },
        { id: "voice", name: "AI voice (optional)", ready: Boolean(env.OPENAI_API_KEY) },
        { id: "ships", name: "AIS ship tracking", ready: Boolean(env.AISSTREAM_API_KEY) },
        { id: "fires", name: "NASA FIRMS", ready: Boolean(env.FIRMS_MAP_KEY) },
        { id: "traffic", name: "TomTom traffic", ready: Boolean(env.TOMTOM_API_KEY) },
        { id: "street", name: "Mapillary street imagery", ready: Boolean(env.MAPILLARY_CLIENT_TOKEN) },
        { id: "opensky", name: "OpenSky global flights", ready: env.OPENSKY_LICENSED === "true" },
      ], imagery: env.GOOGLE_MAPS_API_KEY ? "google-3d" : "basyrix-earth" });
  }
  if (url.pathname === "/basyrix/fleet") {
    if (request.method !== "GET") return fail("Method not allowed", 405);
    const target = new URL("/spyshield/godseye", url);
    target.searchParams.set("scope", "tenant");
    const days = Number(url.searchParams.get("days") || 30);
    if (![1, 7, 30, 90].includes(days)) return fail("Invalid time window", 400);
    target.searchParams.set("days", String(days));
    const response = await env.SPYSHIELD_API.fetch(new Request(target, { headers: credentials }));
    return new Response(response.body, { status: response.status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
  }
  // Host credential editing/MCP stay local. Browser voice is implemented by
  // Basyrix without a model key; configured native AI voice stays available.
  if (/^\/api\/(?:setup|mcp)(?:\/|$)/.test(url.pathname)) return fail("Host configuration is managed through Basyrix", 409);
  if (url.pathname.startsWith("/api/realtime/oauth-")) return fail("Use the configured AI voice connection or browser commands", 409);
  if (url.pathname === "/api/flights/track" && env.OPENSKY_LICENSED !== "true") return fail("Historical OpenSky tracks require a data agreement. Observed local trails remain available.", 409);
  if (url.pathname.startsWith("/events/bhote-koshi-2026/")) return fail("Import an event scene with data you own or may use commercially", 404);
  const target = new URL(url.pathname + url.search, "http://localhost:4173");
  const headers = new Headers(request.headers);
  for (const name of [...headers.keys()]) {
    if (/^(?:cookie|authorization|forwarded|via|cf-|x-forwarded-|x-real-ip|host)/i.test(name)) headers.delete(name);
  }
  // This is done only AFTER the public-origin check. Provider middleware sees
  // a same-origin request, never client-supplied proxy headers or credentials.
  if (headers.has("origin")) headers.set("origin", target.origin);
  headers.set("host", target.host);
  const stub = env.GODSEYE.get(env.GODSEYE.idFromName(sessionKey(auth)));
  try {
    const forwarded = new Request(target, request);
    for (const name of [...forwarded.headers.keys()]) forwarded.headers.delete(name);
    for (const [name, value] of headers) forwarded.headers.set(name, value);
    const result = await stub.fetch(forwarded);
    // WebSocket upgrades must preserve the native response/webSocket handle.
    if (result.status === 101) return result;
    const out = new Headers(result.headers);
    out.set("cache-control", "private, no-store");
    out.delete("set-cookie");
    return new Response(result.body, { status: result.status, statusText: result.statusText, headers: out });
  } catch {
    return fail("God's Eye View is starting. Try again shortly.", 503);
  }
}
