import { describe, expect, it, vi } from "vitest";
import { BUSINESS_ROLES, fetchGodseye, sessionKey, type Env } from "../src/gateway";
import { BUSINESS_ROLES as SHARED_BUSINESS_ROLES } from "../../../services/shared/auth/permissions";
import { parseCommand } from "../../../integrations/gods-eye-view/commands.js";
const user = { kind: "session", subject: "u1", tenant_id: "t1", roles: ["customer"] };
function setup(auth = user) {
  const fetchContainer = vi.fn(async () => new Response("globe", { headers: { "set-cookie": "upstream=bad" } }));
  const idFromName = vi.fn((name) => name);
  const env = {
    ASSETS: { fetch: vi.fn(async () => new Response("login shell")) },
    AUTH_API: { fetch: vi.fn(async () => Response.json(auth)) },
    SPYSHIELD_API: { fetch: vi.fn(async () => Response.json({ scope: "tenant", totals: { scans: 2 } })) },
    GODSEYE: { idFromName, get: vi.fn(() => ({ fetch: fetchContainer })) },
    GOOGLE_MAPS_API_KEY: "browser-key", OPENAI_API_KEY: "server-only-key", AISSTREAM_API_KEY: "server-only-ais",
  };
  return { env: env as unknown as Env, fetchContainer, idFromName };
}
const request = (path = "/", init?: RequestInit) => new Request(`https://godseye.basyrix.com${path}`, init);
describe("authenticated full God's Eye gateway", () => {
  it("refuses anonymous and non-business callers before touching a Container", async () => {
    for (const auth of [{ ...user, kind: "guest" }, { ...user, roles: ["spyshield_pro"] }, { ...user, roles: ["demo"] }, { ...user, roles: ["shield_atlas"] }, { ...user, roles: ["shield_atlas", "spyshield_pro"] }]) {
      const { env, fetchContainer } = setup(auth);
      expect((await fetchGodseye(request("/api/realtime/token"), env)).status).toBeGreaterThanOrEqual(401);
      expect(fetchContainer).not.toHaveBeenCalled();
    }
  });
  it("admits every business role, including enterprise_customer, and never shield_atlas", async () => {
    for (const roles of [["enterprise_customer"], ["customer"], ["tenant_admin"], ["admin"]]) {
      const { env } = setup({ ...user, roles });
      expect((await fetchGodseye(request("/basyrix/config"), env)).status, roles.join()).toBe(200);
    }
    const { env } = setup({ ...user, roles: ["shield_atlas"] });
    expect((await fetchGodseye(request("/basyrix/config"), env)).status).toBe(403);
  });
  it("uses exactly the business roles Shield uses", () => {
    expect([...BUSINESS_ROLES].sort()).toEqual([...SHARED_BUSINESS_ROLES].sort());
  });
  it("keeps sign-in on the globe origin and returns there after login", async () => {
    const { env, fetchContainer } = setup({ ...user, kind: "guest" });
    const response = await fetchGodseye(request("/?scene=test", { headers: { "sec-fetch-dest": "document" } }), env);
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location")!);
    expect(location.origin).toBe("https://godseye.basyrix.com");
    expect(location.pathname).toBe("/login");
    expect(location.searchParams.get("redirect")).toBe("/?scene=test");
    expect(await (await fetchGodseye(request("/login"), env)).text()).toBe("login shell");
    expect(fetchContainer).not.toHaveBeenCalled();
  });
  it("isolates sessions by both tenant and user with unambiguous IDs", async () => {
    expect(sessionKey({ ...user, tenant_id: "a:b", subject: "c" })).not.toEqual(sessionKey({ ...user, tenant_id: "a", subject: "b:c" }));
    const { env, idFromName } = setup();
    await fetchGodseye(request(), env);
    expect(idFromName).toHaveBeenCalledWith('["t1","u1"]');
  });
  it("refuses foreign, opaque and same-site sibling-origin spending requests", async () => {
    for (const headers of [{ origin: "https://evil.example" }, { origin: "null" }, { "sec-fetch-site": "same-site" }, { "sec-fetch-site": "cross-site" }]) {
      const { env, fetchContainer } = setup();
      expect((await fetchGodseye(request("/api/realtime/token", { method: "POST", headers }), env)).status).toBe(403);
      expect(fetchContainer).not.toHaveBeenCalled();
    }
  });
  it("accepts same-origin voice while removing browser credentials and proxy headers", async () => {
    const { env, fetchContainer } = setup();
    const response = await fetchGodseye(request("/api/realtime/token", { method: "POST", headers: { origin: "https://godseye.basyrix.com", cookie: "session=private", authorization: "Bearer private", "x-forwarded-host": "evil.example", "cf-ray": "fake" }, body: "{}" }), env);
    const forwarded = fetchContainer.mock.calls[0][0] as unknown as Request;
    expect(forwarded.url).toBe("http://localhost:4173/api/realtime/token");
    for (const name of ["cookie", "authorization", "x-forwarded-host", "cf-ray"]) expect(forwarded.headers.has(name)).toBe(false);
    expect(forwarded.headers.get("origin")).toBe("http://localhost:4173");
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(response.headers.get("cache-control")).toContain("no-store");
  });
  it("returns only public browser tokens and presence flags", async () => {
    const { env } = setup();
    const response = await fetchGodseye(request("/basyrix/config"), env);
    const body = await response.text();
    expect(body).toContain("browser-key");
    expect(body).not.toContain("server-only");
    expect(response.headers.get("cache-control")).toBe("no-store");
  });
  it("pins fleet reads to tenant scope and validates the time window", async () => {
    const { env } = setup();
    expect((await fetchGodseye(request("/basyrix/fleet?scope=global&days=7"), env)).status).toBe(200);
    const target = vi.mocked(env.SPYSHIELD_API.fetch).mock.calls[0][0] as Request;
    expect(new URL(target.url).searchParams.get("scope")).toBe("tenant");
    expect((await fetchGodseye(request("/basyrix/fleet?days=99999"), env)).status).toBe(400);
  });
  it("keeps host credential editing and local OAuth off the hosted surface", async () => {
    const { env, fetchContainer } = setup();
    for (const path of ["/api/setup/keys", "/api/mcp", "/api/realtime/oauth-login"]) expect((await fetchGodseye(request(path), env)).status).toBe(409);
    expect(fetchContainer).not.toHaveBeenCalled();
  });
  it("reports Container startup failures without leaking exception details", async () => {
    const { env, fetchContainer } = setup();
    fetchContainer.mockRejectedValueOnce(new Error("private provider details"));
    const response = await fetchGodseye(request(), env);
    expect(response.status).toBe(503);
    expect(await response.text()).not.toContain("private provider details");
  });
  it("fails closed on broken identity transport or malformed responses", async () => {
    const { env, fetchContainer } = setup();
    vi.mocked(env.AUTH_API.fetch).mockRejectedValueOnce(new Error("binding down"));
    expect((await fetchGodseye(request(), env)).status).toBe(502);
    vi.mocked(env.AUTH_API.fetch).mockResolvedValueOnce(new Response("invalid"));
    expect((await fetchGodseye(request(), env)).status).toBe(502);
    expect(fetchContainer).not.toHaveBeenCalled();
  });
  it("refuses a failed identity lookup even for an asset", async () => {
    const { env, fetchContainer } = setup();
    vi.mocked(env.AUTH_API.fetch).mockResolvedValueOnce(new Response("failed", { status: 503 }));
    expect((await fetchGodseye(request("/assets/client.js"), env)).status).toBe(502);
    expect(fetchContainer).not.toHaveBeenCalled();
  });
});
describe("browser commands without a model key", () => {
  it("routes navigation, styles and layer visibility through upstream actions", () => {
    expect(parseCommand("fly to London")).toEqual({ name: "fly_to_location", args: { query: "London" } });
    expect(parseCommand("hide flights")).toEqual({ name: "set_layer_visibility", args: { layerId: "flights", enabled: false } });
    expect(parseCommand("show ships")).toEqual({ name: "set_layer_visibility", args: { layerId: "ais-live-vessels", enabled: true } });
    expect(parseCommand("show weather")).toEqual({ name: "set_layer_visibility", args: { layerId: "weather-radar", enabled: true } });
    expect(parseCommand("FLIR")).toEqual({ name: "set_visual_style", args: { style: "thermal" } });
    expect(parseCommand("reset globe")).toEqual({ name: "zoom_to_globe", args: {} });
    expect(parseCommand("invent 1000 ships")).toBeNull();
  });
});
