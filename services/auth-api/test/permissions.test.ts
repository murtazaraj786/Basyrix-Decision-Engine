import { describe, expect, it } from "vitest";
import {
  canAccess,
  isAssignableRole,
  isCrossTenant,
  requireSurfaceAccess,
  tenantFilter,
  type Surface,
} from "../../shared/auth";
import type { AuthContext, MinimalContext } from "../../shared/auth";

/** Minimal stand-in for Hono's Context -- requireSurfaceAccess only ever calls c.json(). */
const ctx = {
  req: { header: () => undefined },
  env: {},
  json: (data: unknown, status = 200) => new Response(JSON.stringify(data), { status }),
} as unknown as MinimalContext;

function auth(roles: string[], kind: AuthContext["kind"] = "session", tenant_id = "tenant-a"): AuthContext {
  return { tenant_id, roles, subject: "test", correlation_id: "corr", kind };
}

const ALL_SURFACES: Surface[] = ["secops", "council", "automation", "deceng", "atlas", "mail"];

describe("role -> surface matrix", () => {
  it("gives admin write on everything", () => {
    for (const surface of ALL_SURFACES) {
      expect(canAccess(["admin"], surface, "write"), surface).toBe(true);
    }
  });

  it("gives customer write on every surface except mail", () => {
    for (const surface of ALL_SURFACES.filter((s) => s !== "mail")) {
      expect(canAccess(["customer"], surface, "write"), surface).toBe(true);
    }
    expect(canAccess(["customer"], "mail", "read")).toBe(false);
    expect(canAccess(["customer"], "mail", "write")).toBe(false);
  });

  it("gives demo read but never write, except mail which it can't reach at all", () => {
    for (const surface of ALL_SURFACES.filter((s) => s !== "mail")) {
      expect(canAccess(["demo"], surface, "read"), surface).toBe(true);
      expect(canAccess(["demo"], surface, "write"), surface).toBe(false);
    }
    expect(canAccess(["demo"], "mail", "read")).toBe(false);
  });

  it("locks atlas out of council entirely -- not even read", () => {
    expect(canAccess(["atlas"], "council", "read")).toBe(false);
    expect(canAccess(["atlas"], "council", "write")).toBe(false);
  });

  it("gives mail access to admin only -- not even customer", () => {
    expect(canAccess(["admin"], "mail", "write")).toBe(true);
    for (const role of ["customer", "demo", "atlas", "soc", "guest"]) {
      expect(canAccess([role], "mail", "read"), role).toBe(false);
    }
  });

  it("gives atlas read elsewhere and write only on atlas", () => {
    for (const surface of ["secops", "automation", "deceng"] as Surface[]) {
      expect(canAccess(["atlas"], surface, "read"), surface).toBe(true);
      expect(canAccess(["atlas"], surface, "write"), surface).toBe(false);
    }
    expect(canAccess(["atlas"], "atlas", "write")).toBe(true);
  });

  it("gives soc atlas only, nothing else at any level", () => {
    expect(canAccess(["soc"], "atlas", "write")).toBe(true);
    for (const surface of ["secops", "council", "automation", "deceng"] as Surface[]) {
      expect(canAccess(["soc"], surface, "read"), surface).toBe(false);
    }
  });

  // The unauthenticated fallback identity. Atlas is the public ATT&CK/D3FEND reference site and is
  // meant to be readable without an account; everything else must require signing in, because each
  // backend Worker is reachable directly on its own *.workers.dev hostname -- a guest `read` grant
  // on secops/council/automation is the open internet, not just a logged-out browser tab.
  it("gives guest read on atlas and nothing else, at any level", () => {
    expect(canAccess(["guest"], "atlas", "read")).toBe(true);
    expect(canAccess(["guest"], "atlas", "write")).toBe(false);
    for (const surface of ALL_SURFACES.filter((s) => s !== "atlas")) {
      expect(canAccess(["guest"], surface, "read"), surface).toBe(false);
      expect(canAccess(["guest"], surface, "write"), surface).toBe(false);
    }
  });

  it("treats an unknown role as no access rather than defaulting open", () => {
    for (const surface of ALL_SURFACES) {
      expect(canAccess(["wizard"], surface, "read"), surface).toBe(false);
    }
  });

  it("takes the union when a user holds several roles", () => {
    expect(canAccess(["soc", "demo"], "council", "read")).toBe(true);
    expect(canAccess(["soc", "demo"], "council", "write")).toBe(false);
  });
});

describe("tenant scoping", () => {
  it("marks only admin as cross-tenant", () => {
    expect(isCrossTenant(["admin"])).toBe(true);
    for (const role of ["customer", "demo", "atlas", "soc", "guest"]) {
      expect(isCrossTenant([role]), role).toBe(false);
    }
  });

  it("returns null (all tenants) for admin and the caller's own tenant otherwise", () => {
    expect(tenantFilter(auth(["admin"]))).toBeNull();
    expect(tenantFilter(auth(["customer"]))).toBe("tenant-a");
  });
});

describe("requireSurfaceAccess", () => {
  it("returns null when access is allowed", () => {
    expect(requireSurfaceAccess(ctx, auth(["admin"]), "council", "write")).toBeNull();
  });

  it("401s an anonymous caller -- signing in could actually fix it", async () => {
    const res = requireSurfaceAccess(ctx, auth(["guest"], "guest", "guest"), "secops", "write");
    expect(res?.status).toBe(401);
  });

  it("403s an authenticated caller whose role will never allow it", async () => {
    const res = requireSurfaceAccess(ctx, auth(["soc"]), "council", "read");
    expect(res?.status).toBe(403);
    expect((await res!.json()).surface).toBe("council");
  });
});

describe("isAssignableRole", () => {
  it("accepts the four self-service roles", () => {
    for (const role of ["customer", "demo", "atlas", "soc"]) {
      expect(isAssignableRole(role), role).toBe(true);
    }
  });

  it("never accepts admin -- that would be a privilege-escalation hole", () => {
    expect(isAssignableRole("admin")).toBe(false);
  });

  it("rejects unknown values and non-strings", () => {
    expect(isAssignableRole("guest")).toBe(false);
    expect(isAssignableRole(undefined)).toBe(false);
    expect(isAssignableRole(["admin"])).toBe(false);
  });
});
