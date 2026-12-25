import { describe, expect, it } from "vitest";
import {
  BUSINESS_ROLES,
  canAccess,
  grantsForRoles,
  hasBusinessAccess,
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
  it("accepts only the Atlas and Shield customer role for self-service", () => {
    expect(isAssignableRole("shield_atlas")).toBe(true);
    for (const role of ["demo", "atlas", "soc", "customer", "enterprise_customer", "operate", "mail"]) {
      expect(isAssignableRole(role), role).toBe(false);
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

describe("shield_atlas, the role new signups receive", () => {
  const OTHER: Surface[] = ["secops", "council", "automation", "deceng", "operate", "mail"];

  it("reaches Atlas and Shield and nothing else", () => {
    for (const need of ["read", "write"] as const) {
      expect(canAccess(["shield_atlas"], "atlas", need)).toBe(true);
      expect(canAccess(["shield_atlas"], "spyshield", need)).toBe(true);
      for (const surface of OTHER) expect(canAccess(["shield_atlas"], surface, need), `${surface}:${need}`).toBe(false);
    }
  });

  it("is a self-service signup role, and the all-access roles are not", () => {
    expect(isAssignableRole("shield_atlas")).toBe(true);
    for (const role of ["customer", "enterprise_customer", "tenant_admin", "admin", "operate", "mail"]) {
      expect(isAssignableRole(role), role).toBe(false);
    }
  });

  it("is not a business role for Shield", () => {
    expect(hasBusinessAccess(["shield_atlas"])).toBe(false);
    expect(hasBusinessAccess(["shield_atlas", "spyshield_pro"])).toBe(false);
  });
});

describe("enterprise_customer, the everything role", () => {
  it("reaches every security product surface for writing", () => {
    for (const surface of ["secops", "council", "automation", "deceng", "atlas", "spyshield"] as Surface[]) {
      expect(canAccess(["enterprise_customer"], surface, "write"), surface).toBe(true);
    }
  });

  it("gets Operate only when an admin grants it per person, alongside the role", () => {
    expect(canAccess(["enterprise_customer"], "operate", "read")).toBe(false);
    expect(canAccess(["enterprise_customer", "operate"], "operate", "write")).toBe(true);
    expect(canAccess(["enterprise_customer", "operate_approver"], "operate", "approve")).toBe(true);
  });

  it("never reaches the platform-operator mail surface, and is not a manager or cross-tenant role", () => {
    expect(canAccess(["enterprise_customer"], "mail", "read")).toBe(false);
    expect(isCrossTenant(["enterprise_customer"])).toBe(false);
    expect(grantsForRoles(["enterprise_customer"]).some((g) => g.startsWith("mail:"))).toBe(false);
  });

  it("is a business role for Shield", () => {
    expect(hasBusinessAccess(["enterprise_customer"])).toBe(true);
  });
});

describe("Basyrix Code", () => {
  it("comes with the admin and enterprise roles, never with signup or the legacy role", () => {
    for (const role of ["admin", "tenant_admin", "enterprise_customer", "code"]) expect(canAccess([role], "code", "approve"), role).toBe(true);
    for (const role of ["customer", "shield_atlas", "soc", "atlas", "operate", "mail", "pending", "guest"]) expect(canAccess([role], "code", "read"), role).toBe(false);
  });
  it("lets a developer in without SecOps, and an approver sign off without preparing work", () => {
    expect(canAccess(["code"], "secops", "read")).toBe(false);
    expect(canAccess(["code_approver"], "code", "approve")).toBe(true);
    expect(canAccess(["code_approver"], "code", "write")).toBe(false);
    expect(canAccess(["demo"], "code", "write")).toBe(false);
  });
});

describe("legacy customer role", () => {
  it("is unchanged: every product except mail and operate, still a Shield business role", () => {
    for (const surface of ["secops", "council", "automation", "deceng", "atlas", "spyshield"] as Surface[]) {
      expect(canAccess(["customer"], surface, "write"), surface).toBe(true);
    }
    expect(canAccess(["customer"], "operate", "read")).toBe(false);
    expect(canAccess(["customer"], "mail", "read")).toBe(false);
    expect(hasBusinessAccess(["customer"])).toBe(true);
  });

  it("BUSINESS_ROLES is exactly the four roles that unlock Shield for business", () => {
    expect([...BUSINESS_ROLES].sort()).toEqual(["admin", "customer", "enterprise_customer", "tenant_admin"]);
  });
});

describe("pending and basic-only accounts", () => {
  it("gives a pending account Shield and read-only Atlas, and nothing else (no mail)", async () => {
    const { canAccess: can } = await import("../../shared/auth");
    expect(can(["pending"], "spyshield", "write")).toBe(true);
    expect(can(["pending"], "atlas", "read")).toBe(true);
    expect(can(["pending"], "atlas", "write")).toBe(false);
    for (const surface of ["mail", "secops", "council", "automation", "deceng", "operate"] as const) {
      expect(can(["pending"], surface, "read"), surface).toBe(false);
    }
  });

  it("treats only roles confined to Shield and Atlas as having no settings page", async () => {
    const { BASIC_ONLY_ROLES, hasSettingsPage } = await import("../../shared/auth");
    for (const role of BASIC_ONLY_ROLES) {
      const surfaces = new Set(grantsForRoles([role]).map((g) => g.split(":")[0]));
      for (const surface of surfaces) expect(["spyshield", "atlas"], `${role} -> ${surface}`).toContain(surface);
      expect(hasSettingsPage([role]), role).toBe(false);
    }
    expect(hasSettingsPage(["shield_atlas", "spyshield"])).toBe(false);
    expect(hasSettingsPage(["atlas"])).toBe(true); // also reads SecOps, Automation, Decision Engine
    expect(hasSettingsPage(["shield_atlas", "enterprise_customer"])).toBe(true);
  });

  it("keeps the frontend copies of BASIC_ONLY_ROLES identical", async () => {
    const { BASIC_ONLY_ROLES } = await import("../../shared/auth");
    const { readFileSync } = await import("node:fs");
    const expected = JSON.stringify(BASIC_ONLY_ROLES);
    for (const file of ["../../frontends/shared/frontend.js", "../../design/app-menu/app-menu.html"]) {
      const text = readFileSync(new URL(file, `file://${process.cwd()}/`), "utf8");
      const match = text.match(/BASIC_ONLY_ROLES = (\[[^\]]*\])/);
      expect(match, file).toBeTruthy();
      expect(JSON.stringify(JSON.parse(match![1])), file).toBe(expected);
    }
  });
});
