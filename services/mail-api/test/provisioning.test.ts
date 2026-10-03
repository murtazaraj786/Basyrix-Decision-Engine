import { afterEach, describe, expect, it, vi } from "vitest";
import { CloudflareProvisioner, GraphProvisioner, reconcileUpstream, toUpstreamRoute, type UpstreamRoute } from "../src/provisioning";

const route = (overrides: Partial<UpstreamRoute>): UpstreamRoute => ({
  provider_id: "r1",
  name: "",
  enabled: true,
  address: "support@basyrix.com",
  catch_all: false,
  destinations: ["worker:auth-api"],
  reaches_portal: true,
  ...overrides,
});

describe("toUpstreamRoute", () => {
  it("reads a single-address rule and whether it reaches the inbound Worker", () => {
    const parsed = toUpstreamRoute(
      {
        id: "abc",
        name: "Route support@basyrix.com to auth-api",
        enabled: true,
        matchers: [{ type: "literal", field: "to", value: "Support@Basyrix.com" }],
        actions: [{ type: "worker", value: ["auth-api"] }],
      },
      "auth-api"
    );
    expect(parsed).toMatchObject({ provider_id: "abc", address: "support@basyrix.com", catch_all: false, reaches_portal: true });
  });

  it("flags a forward off-domain as not reaching the portal", () => {
    const parsed = toUpstreamRoute(
      { id: "f", matchers: [{ type: "literal", field: "to", value: "ceo@basyrix.com" }], actions: [{ type: "forward", value: ["x@gmail.com"] }] },
      "auth-api"
    );
    expect(parsed?.reaches_portal).toBe(false);
    expect(parsed?.destinations).toEqual(["forward:x@gmail.com"]);
  });

  it("recognises the catch-all, and accepts the deprecated tag as an id", () => {
    const parsed = toUpstreamRoute({ tag: "ca", matchers: [{ type: "all" }], actions: [{ type: "drop" }] }, "auth-api");
    expect(parsed).toMatchObject({ provider_id: "ca", catch_all: true, address: null, destinations: ["drop"] });
  });

  it("drops a rule with no id rather than inventing one", () => {
    expect(toUpstreamRoute({ matchers: [] }, "auth-api")).toBeNull();
  });
});

describe("reconcileUpstream", () => {
  it("lists only rules the portal does not already manage, across every tenant", () => {
    const { external } = reconcileUpstream(
      [route({ provider_id: "mine" }), route({ provider_id: "other", address: "soc@basyrix.com" })],
      new Set(["mine"]),
      [],
      "basyrix.com"
    );
    expect(external.map((r) => r.provider_id)).toEqual(["other"]);
    expect(external[0].adoptable).toBe(true);
  });

  it("refuses to adopt a catch-all, another domain, a reserved name, or an address any tenant already has", () => {
    const { external } = reconcileUpstream(
      [
        route({ provider_id: "ca", catch_all: true, address: null }),
        route({ provider_id: "dom", address: "a@example.com" }),
        route({ provider_id: "res", address: "postmaster@basyrix.com" }),
        route({ provider_id: "dup", address: "soc@basyrix.com" }),
      ],
      new Set(),
      [{ address: "soc@basyrix.com", provider_id: "original" }],
      "basyrix.com"
    );
    const byId = Object.fromEntries(external.map((r) => [r.provider_id, r]));
    expect(Object.values(byId).every((r) => !r.adoptable)).toBe(true);
    expect(byId.ca.adopt_blocker).toMatch(/catch-all/i);
    expect(byId.dom.adopt_blocker).toMatch(/only be created on basyrix\.com/);
    expect(byId.res.adopt_blocker).toMatch(/reserved/);
    expect(byId.dup.adopt_blocker).toMatch(/duplicate/);
  });

  it("reports a managed mailbox whose rule has been deleted upstream", () => {
    const { missing } = reconcileUpstream(
      [route({ provider_id: "still-here" })],
      new Set(["still-here", "gone"]),
      [
        { address: "support@basyrix.com", provider_id: "still-here" },
        { address: "old@basyrix.com", provider_id: "gone" },
      ],
      "basyrix.com"
    );
    expect([...missing]).toEqual(["gone"]);
  });

  it("returns the live state of managed rules, so a rule disabled in the dashboard is visible", () => {
    const { live } = reconcileUpstream(
      [route({ provider_id: "mine", enabled: false }), route({ provider_id: "theirs", address: "x@basyrix.com" })],
      new Set(["mine"]),
      [{ address: "support@basyrix.com", provider_id: "mine" }],
      "basyrix.com"
    );
    expect([...live.keys()]).toEqual(["mine"]);
    expect(live.get("mine")?.enabled).toBe(false);
  });
});

describe("CloudflareProvisioner.listUpstream", () => {
  afterEach(() => vi.unstubAllGlobals());

  const ok = (result: unknown, result_info?: unknown) =>
    new Response(JSON.stringify({ success: true, result, result_info }), { status: 200 });

  it("pages through every rule and folds in the catch-all once", async () => {
    const rule = (id: string) => ({ id, matchers: [{ type: "literal", field: "to", value: `${id}@basyrix.com` }], actions: [] });
    const catchAll = { id: "ca", matchers: [{ type: "all" }], actions: [{ type: "drop" }] };
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith("/catch_all")) return ok(catchAll);
      if (url.includes("page=1&")) return ok([rule("a"), catchAll], { total_pages: 2 });
      if (url.includes("page=2&")) return ok([rule("b")], { total_pages: 2 });
      throw new Error(`unexpected ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);

    const { routes, warnings } = await new CloudflareProvisioner("t", "zone", "auth-api").listUpstream();
    expect(routes.map((r) => r.provider_id).sort()).toEqual(["a", "b", "ca"]);
    expect(warnings).toEqual([]);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("keeps the literal rules when the catch-all cannot be read, and says the list is partial", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        url.endsWith("/catch_all")
          ? new Response(JSON.stringify({ success: false, errors: [{ message: "Authentication error" }] }), { status: 403 })
          : ok([{ id: "a", matchers: [{ type: "literal", field: "to", value: "a@basyrix.com" }], actions: [] }], { total_pages: 1 })
      )
    );
    const { routes, warnings } = await new CloudflareProvisioner("t", "zone", "auth-api").listUpstream();
    expect(routes.map((r) => r.provider_id)).toEqual(["a"]);
    // A skipped catch-all must not read as a clean listing -- it is the security-relevant rule.
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatch(/catch-all.*Authentication error.*incomplete/);
  });

  it("treats a missing catch-all (404) as nothing to report", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        url.endsWith("/catch_all")
          ? new Response(JSON.stringify({ success: false, errors: [{ message: "not found" }] }), { status: 404 })
          : ok([], { total_pages: 1 })
      )
    );
    const { routes, warnings } = await new CloudflareProvisioner("t", "zone", "auth-api").listUpstream();
    expect(routes).toEqual([]);
    expect(warnings).toEqual([]);
  });

  it("treats deleting a rule that is already gone as done, not as a failure", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ success: false, errors: [{ message: "not found" }] }), { status: 404 })));
    const result = await new CloudflareProvisioner("t", "zone", "auth-api").remove("gone");
    expect(result.notes[0]).toMatch(/already gone/);
  });
});

describe("GraphProvisioner.create", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("keeps the account, its id and its password when only the licence assignment fails", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.includes("login.microsoftonline.com")) return new Response(JSON.stringify({ access_token: "tok" }), { status: 200 });
        if (url.endsWith("/users")) return new Response(JSON.stringify({ id: "entra-1" }), { status: 201 });
        if (url.includes("/assignLicense")) {
          return new Response(JSON.stringify({ error: { code: "Request_BadRequest", message: "License unavailable" } }), { status: 400 });
        }
        throw new Error(`unexpected ${url}`);
      })
    );
    const provisioner = new GraphProvisioner({ tenant_id: "t", client_id: "c", client_secret: "s", mailbox: "soc@basyrix.com" });
    const result = await provisioner.create({ address: "new@basyrix.com", display_name: "New", kind: "user", license_sku_id: "sku" });
    expect(result.provider_id).toBe("entra-1");
    expect(result.status).toBe("pending_manual");
    expect(result.initial_password).toBeTruthy();
    expect(result.manual_steps[0]).toMatch(/licence failed.*License unavailable/);
  });
});

