import { describe, expect, it } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../shared/auth";
import { evaluatePolicy, latestDecisions } from "../src/engine";
import { POLICIES } from "../src/data";
import {
  BASELINE_CATALOG,
  BASELINE_CONTROLS,
  BASELINE_POLICIES,
  BASELINE_POLICY_META,
  baselineStatus,
  buildPosture,
  queryCatalog,
  summarize,
} from "../src/baselines";
import type { Env } from "../src/env";

const SECRET = "test-signing-secret-at-least-32-chars-long";
const WRITER_KEY = "baseline-writer-key";
const OTHER_TENANT_KEY = "baseline-other-tenant-key";

async function seedAuthDb(): Promise<D1Database> {
  const db = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(db, { tenant_id: "tenant-a", key_hash: await hashApiKey(WRITER_KEY), label: "alice", roles: ["customer"] });
  await createApiKey(db, { tenant_id: "tenant-b", key_hash: await hashApiKey(OTHER_TENANT_KEY), label: "bob", roles: ["customer"] });
  return db;
}

async function TEST_ENV(db: FakeD1): Promise<Env> {
  return { AUDIT_DB: db as unknown as D1Database, AUTH_DB: await seedAuthDb(), JWT_SIGNING_SECRET: SECRET } as Env;
}

const WRITER = { "Content-Type": "application/json", "X-Api-Key": WRITER_KEY };

/** A context that satisfies every condition of the given posture policy, built from the policy's
 * own conditions so it cannot drift out of step with them. */
function compliantContext(policyRef: string): Record<string, unknown> {
  const context: Record<string, unknown> = {};
  for (const condition of BASELINE_POLICIES[policyRef].conditions) {
    const value = condition.operator === "in" ? (condition.value as unknown[])[0] : condition.value;
    const path = condition.field.split(".");
    let cursor = context;
    for (const segment of path.slice(0, -1)) {
      cursor[segment] = cursor[segment] ?? {};
      cursor = cursor[segment] as Record<string, unknown>;
    }
    cursor[path.at(-1)!] = value;
  }
  return context;
}

describe("generated catalog", () => {
  it("carries every product the SecurityBaselines repo ships", () => {
    const products = new Set(BASELINE_CATALOG.map((item) => item.product));
    expect([...products].sort()).toEqual(["intune", "mdca", "mde", "mdo", "purview"]);
  });

  it("gives every item a unique id, a description and a provenance record", () => {
    const ids = BASELINE_CATALOG.map((item) => item.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const item of BASELINE_CATALOG) {
      expect(item.description, item.id).toBeTruthy();
      expect(item.source.path, item.id).toMatch(/^(INTUNE|DEFENDER_ENDPOINT|DEFENDER_O365|DEFENDER_CLOUD_APPS|PURVIEW)\//);
      // Provenance is only worth having if it can actually be checked against the source repo.
      expect(item.source.sha256, item.id).toMatch(/^[0-9a-f]{64}$/);
      expect(item.source.bytes, item.id).toBeGreaterThan(0);
    }
  });

  it("never assigns a severity to an item no posture policy claims", () => {
    for (const item of BASELINE_CATALOG) {
      if (item.policy_refs.length === 0) expect(item.severity, item.id).toBeNull();
      else expect(item.severity, item.id).not.toBeNull();
    }
  });

  it("only maps an item to a policy that exists and covers the item's product and platform", () => {
    for (const item of BASELINE_CATALOG) {
      for (const ref of item.policy_refs) {
        const meta = BASELINE_POLICY_META[ref];
        expect(meta, `${item.id} -> ${ref}`).toBeDefined();
        expect(BASELINE_POLICIES[ref], `${item.id} -> ${ref}`).toBeDefined();
        expect(meta.product).toBe(item.product);
        if (meta.platforms.length > 0 && item.platform !== null) expect(meta.platforms).toContain(item.platform);
      }
    }
  });

  it("filters by product, platform, policy and free text", () => {
    expect(queryCatalog({ product: "purview" }).every((item) => item.product === "purview")).toBe(true);
    expect(queryCatalog({ platform: "macos" }).every((item) => item.platform === "macos")).toBe(true);
    expect(queryCatalog({ policy_ref: "governance.security.mde.asr_v1" }).length).toBeGreaterThan(0);
    expect(queryCatalog({ q: "bitlocker" }).length).toBeGreaterThan(0);
    expect(queryCatalog({ unmapped: true }).every((item) => item.policy_refs.length === 0)).toBe(true);
  });

  it("reports unmapped items rather than folding them into the mapped count", () => {
    const summary = summarize();
    expect(summary.mapped + summary.unmapped).toBe(summary.total);
    expect(summary.total).toBe(BASELINE_CATALOG.length);
    for (const product of summary.by_product) expect(product.mapped).toBeLessThanOrEqual(product.items);
  });
});

describe("posture policies", () => {
  it("gives every policy a meta entry and every meta entry a policy", () => {
    expect(Object.keys(BASELINE_POLICIES).sort()).toEqual(Object.keys(BASELINE_POLICY_META).sort());
  });

  it("keeps posture policies out of the action-gate policy set, which requires a reasoner", () => {
    for (const id of Object.keys(BASELINE_POLICIES)) expect(POLICIES[id], id).toBeUndefined();
  });

  it("declares evidence fields that match the conditions actually evaluated", () => {
    for (const meta of Object.values(BASELINE_POLICY_META)) {
      const fields = BASELINE_POLICIES[meta.policy_ref].conditions.map((condition) => condition.field);
      expect(meta.evidence_fields.sort(), meta.policy_ref).toEqual(fields.sort());
    }
  });

  it("allows a fully compliant context and denies a partially reported one", () => {
    for (const ref of Object.keys(BASELINE_POLICIES)) {
      expect(evaluatePolicy(BASELINE_POLICIES, ref, compliantContext(ref)).result, ref).toBe("allow");
    }
    const decision = evaluatePolicy(BASELINE_POLICIES, "governance.data.purview.dlp_v1", {
      tenant: { purview: { dlp: { o365_policy_active: true } } },
    });
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(true);
  });

  it("routes remediation only to workflows that exist", async () => {
    const { WORKFLOW_DOCUMENTS } = await import("../src/data");
    const ids = new Set(WORKFLOW_DOCUMENTS.map((doc) => doc.workflow.id));
    for (const meta of Object.values(BASELINE_POLICY_META)) {
      if (meta.remediation.workflow_ref) expect(ids, meta.policy_ref).toContain(meta.remediation.workflow_ref);
    }
  });

  it("maps every baseline control to a real posture policy", () => {
    for (const control of Object.values(BASELINE_CONTROLS)) {
      expect(control.mapped_policies.length).toBeGreaterThan(0);
      for (const ref of control.mapped_policies) expect(BASELINE_POLICIES[ref], `${control.id} -> ${ref}`).toBeDefined();
    }
  });
});

describe("posture status", () => {
  const now = new Date("2026-08-12T12:00:00Z");

  it("treats a never-evaluated policy as unproven, not compliant", () => {
    expect(baselineStatus(undefined, 24, now)).toBe("unproven");
  });

  it("separates a fresh denial from stale evidence", () => {
    expect(baselineStatus({ result: "deny", timestamp: "2026-08-12T11:00:00Z" }, 24, now)).toBe("violation");
    expect(baselineStatus({ result: "allow", timestamp: "2026-08-12T11:00:00Z" }, 24, now)).toBe("compliant");
    expect(baselineStatus({ result: "allow", timestamp: "2026-08-09T11:00:00Z" }, 24, now)).toBe("drift");
    // Stale beats the recorded verdict: an allow nobody has re-proven is not a pass.
    expect(baselineStatus({ result: "deny", timestamp: "2026-08-09T11:00:00Z" }, 24, now)).toBe("drift");
  });

  it("totals every policy exactly once across the four states", () => {
    const posture = buildPosture(new Map([["governance.security.mde.asr_v1", { result: "allow", timestamp: now.toISOString() }]]), now);
    const { compliant, violation, drift, unproven, total } = posture.summary;
    expect(compliant + violation + drift + unproven).toBe(total);
    expect(total).toBe(Object.keys(BASELINE_POLICIES).length);
    expect(compliant).toBe(1);
  });
});

describe("HTTP surface", () => {
  it("serves the catalog, summary and a single item with its policies", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);

    const list = await app.request("/baselines?product=mde", { headers: WRITER }, env);
    expect(list.status).toBe(200);
    const listBody = (await list.json()) as { count: number; items: Array<{ product: string }>; source: { commit: string } };
    expect(listBody.count).toBeGreaterThan(0);
    expect(listBody.items.every((item) => item.product === "mde")).toBe(true);
    expect(listBody.source.commit).toBeTruthy();

    const summary = await app.request("/baselines/summary", { headers: WRITER }, env);
    expect((await summary.json() as { total: number }).total).toBe(BASELINE_CATALOG.length);

    const mapped = BASELINE_CATALOG.find((item) => item.policy_refs.length > 0)!;
    const single = await app.request(`/baselines/${mapped.id}`, { headers: WRITER }, env);
    const singleBody = (await single.json()) as { item: { id: string }; policies: Array<{ id: string; requirement: string }> };
    expect(singleBody.item.id).toBe(mapped.id);
    expect(singleBody.policies.length).toBe(mapped.policy_refs.length);
    expect(singleBody.policies[0].requirement).toBeTruthy();
  });

  it("404s an unknown baseline id rather than falling through to a route with the same shape", async () => {
    const env = await TEST_ENV(new FakeD1());
    expect((await app.request("/baselines/not-a-real-baseline", { headers: WRITER }, env)).status).toBe(404);
    // ...and the static routes still win over /baselines/:id.
    expect((await app.request("/baselines/posture", { headers: WRITER }, env)).status).toBe(200);
  });

  it("records an evaluation and reflects it in posture", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const ref = "governance.security.mde.tamper_protection_v1";

    const before = (await (await app.request("/baselines/posture", { headers: WRITER }, env)).json()) as {
      policies: Array<{ policy_ref: string; status: string }>;
    };
    expect(before.policies.find((entry) => entry.policy_ref === ref)!.status).toBe("unproven");

    const res = await app.request(
      "/baselines/evaluate",
      { method: "POST", headers: WRITER, body: JSON.stringify({ policy_ref: ref, context: compliantContext(ref) }) },
      env
    );
    expect(res.status).toBe(200);
    const decision = (await res.json()) as { result: string; audit_id: string; product: string; remediation: { workflow_ref: string | null } };
    expect(decision.result).toBe("allow");
    expect(decision.product).toBe("mde");
    expect(decision.remediation.workflow_ref).toBe("wf-011");
    expect(db.rows).toHaveLength(1);
    expect(db.rows[0].tenant_id).toBe("tenant-a");
    expect(JSON.parse(db.rows[0].log_fields)["baseline.policy_ref"]).toBe(ref);

    const after = (await (await app.request("/baselines/posture", { headers: WRITER }, env)).json()) as {
      policies: Array<{ policy_ref: string; status: string; last_result: string }>;
      summary: { compliant: number };
    };
    const entry = after.policies.find((candidate) => candidate.policy_ref === ref)!;
    expect(entry.status).toBe("compliant");
    expect(entry.last_result).toBe("allow");
    expect(after.summary.compliant).toBe(1);
  });

  it("fails closed on an incomplete context and still writes the denial to the audit trail", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const res = await app.request(
      "/baselines/evaluate",
      {
        method: "POST",
        headers: WRITER,
        body: JSON.stringify({ policy_ref: "governance.identity.intune.bitlocker_v1", context: { device: { encryption: {} } } }),
      },
      env
    );
    const decision = (await res.json()) as { result: string; fail_closed: boolean };
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(true);
    expect(db.rows[0].result).toBe("deny");
  });

  it("rejects an array context instead of spreading it into a junk audit payload", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const res = await app.request(
      "/baselines/evaluate",
      {
        method: "POST",
        headers: WRITER,
        body: JSON.stringify({ policy_ref: "governance.identity.intune.bitlocker_v1", context: [{ device: {} }] }),
      },
      env
    );
    // `typeof [] === "object"`, so without the Array.isArray guard this reaches evaluatePolicy,
    // fail-closes on evidence it cannot find, and writes a deny against {0: {...}} -- a recorded
    // policy denial that is really a malformed request.
    expect(res.status).toBe(400);
    expect(db.rows).toHaveLength(0);
  });

  it("does not leak one tenant's posture evidence into another's", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const ref = "governance.data.purview.audit_v1";
    await app.request(
      "/baselines/evaluate",
      { method: "POST", headers: WRITER, body: JSON.stringify({ policy_ref: ref, context: compliantContext(ref) }) },
      env
    );

    const other = (await (
      await app.request("/baselines/posture", { headers: { "X-Api-Key": OTHER_TENANT_KEY } }, env)
    ).json()) as { policies: Array<{ policy_ref: string; status: string }> };
    expect(other.policies.find((entry) => entry.policy_ref === ref)!.status).toBe("unproven");
  });

  it("rejects an unknown policy_ref instead of silently writing an audit row for it", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const res = await app.request(
      "/baselines/evaluate",
      { method: "POST", headers: WRITER, body: JSON.stringify({ policy_ref: "governance.made.up_v1", context: {} }) },
      env
    );
    expect(res.status).toBe(404);
    expect(db.rows).toHaveLength(0);
  });

  it("requires a credential", async () => {
    const env = await TEST_ENV(new FakeD1());
    expect((await app.request("/baselines", {}, env)).status).toBe(401);
    expect((await app.request("/baselines/posture", {}, env)).status).toBe(401);
  });

  it("ages baseline controls through the shared drift machinery", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const res = await app.request("/baselines/compliance", { headers: WRITER }, env);
    const body = (await res.json()) as { controls: Array<{ id: string; status: string; framework: string }> };
    expect(body.controls.length).toBeGreaterThan(0);
    // No evidence anywhere yet, so every control is a gap -- not a pass.
    expect(body.controls.every((control) => control.status === "gap")).toBe(true);
    expect(body.controls.some((control) => control.framework === "ISO_27001_2022")).toBe(true);
  });
});

describe("latestDecisions", () => {
  it("returns the newest row per policy, scoped to the tenant when one is given", async () => {
    const db = new FakeD1();
    db.rows.push(
      { audit_id: "1", tenant_id: "tenant-a", ts: "2026-08-01T00:00:00Z", workflow_id: null, policy_id: "p1", policy_version: "1.0", result: "deny", log_fields: "{}" },
      { audit_id: "2", tenant_id: "tenant-a", ts: "2026-08-02T00:00:00Z", workflow_id: null, policy_id: "p1", policy_version: "1.0", result: "allow", log_fields: "{}" },
      { audit_id: "3", tenant_id: "tenant-b", ts: "2026-08-03T00:00:00Z", workflow_id: null, policy_id: "p1", policy_version: "1.0", result: "deny", log_fields: "{}" }
    );

    const scoped = await latestDecisions(db as unknown as D1Database, ["p1", "p2"], "tenant-a");
    expect(scoped.get("p1")).toEqual({ result: "allow", timestamp: "2026-08-02T00:00:00Z" });
    expect(scoped.has("p2")).toBe(false);

    const all = await latestDecisions(db as unknown as D1Database, ["p1"]);
    expect(all.get("p1")!.result).toBe("deny");

    expect((await latestDecisions(db as unknown as D1Database, [])).size).toBe(0);
  });
});
