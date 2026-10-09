import { describe, expect, it } from "vitest";
import { analyzeSituation, councilBrief, gateContext, intelFindings, MIN_LABELLED_PRECEDENTS, outlookFor, overview, proposeAction, type Precedent, type SituationVerdict, type Verdict } from "../src/bashir";
import type { OperationalSituation, SituationEntity } from "../src/situations";
import { app } from "../src/index";
import { upsertSituation } from "../src/store";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../../../services/shared/auth";
import type { Env } from "../src/env";

const now = Date.now();
const iso = (minsAgo: number) => new Date(now - minsAgo * 60_000).toISOString();

function sit(id: string, title: string, entities: SituationEntity[], over: Partial<OperationalSituation> = {}): OperationalSituation {
  return {
    id, tenant_id: "tenant-a", correlation_id: id, customer_id: "customer-a", title, category: "identity", severity: "high",
    confidence: 0.8, status: "open", entities, source_systems: ["sentinel"], alert_ids: ["e-" + id], duplicate_alert_ids: [],
    indicator_ids: [], workflow_result_ids: [], council_review_ids: [], decision_audit_ids: [], case_id: null,
    grouping_reasons: [], first_seen: iso(60), last_seen: iso(10), created_at: iso(60), updated_at: iso(10), ...over,
  };
}

function verdicts(entries: Array<[string, Verdict]>): Map<string, SituationVerdict> {
  return new Map(entries.map(([id, verdict]) => [id, { situation_id: id, tenant_id: "tenant-a", verdict, note: null, decided_by: "analyst", decided_at: iso(5) }]));
}

const alice = { kind: "user", value: "alice@example.com" } as const;
const torIp = { kind: "ip", value: "185.220.101.42" } as const;
const gateway = { kind: "domain", value: "mail.example.com" } as const;

describe("recall", () => {
  it("finds precedents through shared entities and says why", () => {
    const target = sit("sit-t", "Impossible travel for alice", [alice, torIp]);
    const past = sit("sit-p", "Token reuse from Tor exit", [torIp], { status: "closed", category: "threat" });
    const unrelated = sit("sit-u", "Printer offline", [{ kind: "host", value: "prn-1" }], { category: "ops" });
    const r = analyzeSituation(target, [target, past, unrelated], new Map());
    expect(r.precedents.map((p) => p.id)).toEqual(["sit-p"]);
    expect(r.precedents[0].why).toContain("shares ip 185.220.101.42");
  });

  it("matches near-identical titles even without a shared entity", () => {
    const target = sit("sit-t", "Mailbox rule forwarding invoices externally", [{ kind: "user", value: "ap@example.com" }], { category: "email" });
    const past = sit("sit-p", "Mailbox rule forwarding invoices externally", [{ kind: "user", value: "finance@example.com" }], { category: "email" });
    const r = analyzeSituation(target, [past], new Map());
    expect(r.precedents[0]?.id).toBe("sit-p");
    expect(r.precedents[0].why.join(" ")).toMatch(/title 100% similar/);
  });

  it("weights rare entities above common ones", () => {
    const target = sit("sit-t", "Suspicious sign-in", [alice, gateway]);
    const sharesRare = sit("sit-r", "Other thing", [alice]);
    const sharesCommon = sit("sit-c", "Other thing", [gateway]);
    const filler = Array.from({ length: 6 }, (_, i) => sit("sit-f" + i, "Noise " + i, [gateway]));
    const r = analyzeSituation(target, [sharesRare, sharesCommon, ...filler], new Map());
    const ids = r.precedents.map((p) => p.id);
    expect(ids[0]).toBe("sit-r");
  });

  it("remembers what analysts concluded about each entity", () => {
    const target = sit("sit-t", "Impossible travel", [torIp]);
    const a = sit("sit-a", "Tor sign-in", [torIp], { status: "closed" });
    const b = sit("sit-b", "Tor sign-in again", [torIp], { status: "closed" });
    const r = analyzeSituation(target, [a, b], verdicts([["sit-a", "true_positive"], ["sit-b", "true_positive"]]));
    expect(r.memory[0]).toMatchObject({ value: "185.220.101.42", seen_in: 2, open: 0, verdicts: { true_positive: 2, false_positive: 0, benign: 0 } });
  });
});

describe("outlook", () => {
  const p = (id: string, verdict: Verdict | null): Precedent => ({ id, title: id, severity: "high", status: "closed", category: "x", last_seen: iso(1), verdict, score: 0.5, why: [] });

  it("stays silent below the labelled-precedent minimum", () => {
    const o = outlookFor([p("a", "false_positive"), p("b", "false_positive"), p("c", null)]);
    expect(MIN_LABELLED_PRECEDENTS).toBe(3);
    expect(o.lean).toBeNull();
    expect(o.summary).toMatch(/2 of 3 labelled precedents/);
  });

  it("leans when analysts agree, and says on how many", () => {
    const o = outlookFor([p("a", "false_positive"), p("b", "false_positive"), p("c", "false_positive"), p("d", "benign")]);
    expect(o.lean).toBe("false_positive");
    expect(o.summary).toBe("Analysts marked 3 of 4 similar situations false positive.");
    expect(o.confidence).toBeGreaterThan(0);
    expect(o.confidence).toBeLessThan(1);
  });

  it("does not lean on a split", () => {
    const o = outlookFor([p("a", "false_positive"), p("b", "true_positive"), p("c", "benign")]);
    expect(o.lean).toBeNull();
    expect(o.summary).toMatch(/split/);
  });

  it("always carries the guardrail", () => {
    const t = sit("sit-t", "x", []);
    expect(analyzeSituation(t, [], new Map()).guardrail).toMatch(/never acts/);
  });
});

describe("campaigns", () => {
  it("links situations through shared entities into one campaign", () => {
    const a = sit("sit-a", "Phish", [alice], { first_seen: iso(300) });
    const b = sit("sit-b", "Token theft", [alice, torIp], { severity: "critical" });
    const c = sit("sit-c", "Tor beacon", [torIp]);
    const lone = sit("sit-l", "Lone", [{ kind: "host", value: "ws-9" }]);
    const o = overview([a, b, c, lone], new Map());
    expect(o.campaigns).toHaveLength(1);
    expect(o.campaigns[0].id).toBe("sit-a");
    expect(o.campaigns[0].situations.map((s) => s.id).sort()).toEqual(["sit-a", "sit-b", "sit-c"]);
    expect(o.campaigns[0].severity).toBe("critical");
  });

  it("does not let an entity every situation shares merge the queue", () => {
    const many = Array.from({ length: 8 }, (_, i) => sit("sit-" + i, "Mail " + i, [gateway, { kind: "user", value: `u${i}@example.com` }]));
    const o = overview(many, new Map());
    expect(o.campaigns).toHaveLength(0);
    expect(o.ignored_common_entities).toContain("domain:mail.example.com");
  });

  it("reports how much of the queue analysts have labelled", () => {
    const a = sit("sit-a", "a", [], { status: "closed" });
    const b = sit("sit-b", "b", [], { status: "closed" });
    const o = overview([a, b], verdicts([["sit-a", "benign"]]));
    expect(o.learning).toMatchObject({ situations: 2, labelled: 1, closed_unlabelled: 1, verdicts: { benign: 1 } });
  });
});

describe("hand-offs", () => {
  const fp = (id: string) => sit(id, "Impossible travel after VPN reconnect", [alice], { status: "closed" });
  const labelled = verdicts([["sit-1", "false_positive"], ["sit-2", "false_positive"], ["sit-3", "false_positive"], ["sit-4", "false_positive"], ["sit-5", "false_positive"]]);

  it("proposes closing as a false positive only when Bashir leans that way", () => {
    const target = sit("sit-t", "Impossible travel after VPN reconnect", [alice]);
    const history = ["sit-1", "sit-2", "sit-3", "sit-4", "sit-5"].map(fp);
    const r = analyzeSituation(target, history, labelled);
    expect(r.outlook.lean).toBe("false_positive");
    expect(proposeAction(target, r)).toMatchObject({ policy_ref: "governance.triage.close_false_positive_v1", action: "Close as false positive" });
    expect(gateContext(r)).toMatchObject({ lean: "false_positive", labelled: 5 });
  });

  it("otherwise proposes the response policy for the situation's type, or nothing", () => {
    const empty = analyzeSituation(sit("sit-t", "x", []), [], new Map());
    expect(proposeAction({ title: "Beaconing to known Cobalt Strike infrastructure", category: "threat" }, empty)?.policy_ref).toBe("governance.network.c2_block_v1");
    expect(proposeAction({ title: "Mailbox rule forwarding invoices externally", category: "email" }, empty)?.policy_ref).toBe("governance.email.quarantine_v1");
    expect(proposeAction({ title: "Printer offline", category: "ops" }, empty)).toBeNull();
  });

  it("briefs Council in plain prose, with verdicts and no format instruction", () => {
    const target = sit("sit-t", "Impossible travel", [torIp]);
    const past = sit("sit-p", "Tor sign-in", [torIp], { status: "closed" });
    const lines = councilBrief(analyzeSituation(target, [past], verdicts([["sit-p", "true_positive"]])));
    const text = lines.join("\n");
    expect(text).toContain("analyst verdict true positive");
    expect(text).toContain("ip 185.220.101.42 appeared in 1 earlier situation");
    expect(text).not.toMatch(/VERDICT:|JSON/);
    expect(councilBrief(analyzeSituation(target, [], new Map()))).toEqual([]);
  });
});

describe("threat intel in Bashir", () => {
  const hit = (value: string, source: string, family: string, type = "ip:port", iv = `${value}:443`) => ({
    kind: "ip", value, indicator: { source, feed_source: family, indicator_type: type, value: iv, threat_level: "critical", confidence: 0.9, last_seen: "2026-10-08T00:00:00Z" },
  });

  it("speaks from the feeds when the workspace has no history", () => {
    const target = sit("sit-t", "Beaconing from finance workstation", [{ kind: "ip", value: "1.2.3.4" }]);
    const r = analyzeSituation(target, [], new Map(), intelFindings([hit("1.2.3.4", "ThreatFox", "Cobalt Strike")]));
    expect(r.outlook.summary).toContain("ip 1.2.3.4 is listed by ThreatFox as Cobalt Strike");
    expect(r.intel[0]).toMatchObject({ actionable: true, source: "ThreatFox" });
    expect(gateContext(r)).toMatchObject({ intel_matches: 1, intel_actionable: 1 });
  });

  it("proposes blocking a C2 the feeds name, and briefs Council with it", () => {
    const target = sit("sit-t", "Odd outbound traffic", [{ kind: "ip", value: "1.2.3.4" }], { category: "network" });
    const r = analyzeSituation(target, [], new Map(), intelFindings([hit("1.2.3.4", "Feodo Tracker", "QakBot")]));
    expect(proposeAction(target, r)).toMatchObject({ policy_ref: "governance.network.c2_block_v1", action: "Block 1.2.3.4" });
    expect(councilBrief(r).join("\n")).toContain("Feodo Tracker lists it as QakBot");
  });

  it("treats a Tor exit as context, not a reason to block", () => {
    const target = sit("sit-t", "Sign-in from new location", [{ kind: "ip", value: "5.6.7.8" }], { category: "identity" });
    const r = analyzeSituation(target, [], new Map(), intelFindings([hit("5.6.7.8", "Tor Project", "Tor exit node", "ip", "5.6.7.8")]));
    expect(r.intel[0].actionable).toBe(false);
    expect(proposeAction(target, r)?.policy_ref).not.toBe("governance.network.c2_block_v1");
  });

  it("collapses repeat hits and keeps the strongest", () => {
    const a = hit("1.2.3.4", "ThreatFox", "Cobalt Strike");
    const b = { ...a, indicator: { ...a.indicator, confidence: 0.5 } };
    expect(intelFindings([b, a])).toHaveLength(1);
    expect(intelFindings([b, a])[0].confidence).toBe(0.9);
  });
});

// ---- HTTP ----

const A = { "content-type": "application/json", "X-Api-Key": "tenant-a-key" };
const B = { "content-type": "application/json", "X-Api-Key": "tenant-b-key" };

async function env(db: FakeD1): Promise<Env> {
  const auth = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(auth, { tenant_id: "tenant-a", key_hash: await hashApiKey("tenant-a-key"), label: "a", roles: ["customer"] });
  await createApiKey(auth, { tenant_id: "tenant-b", key_hash: await hashApiKey("tenant-b-key"), label: "b", roles: ["customer"] });
  return { SOC_MONITOR_DB: db as unknown as D1Database, AUTH_DB: auth, JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long", TORQ_INGEST_API_KEY: "k", MISP_INGEST_API_KEY: "k" } as Env;
}

describe("Bashir routes", () => {
  async function seeded() {
    const db = new FakeD1();
    const d1 = db as unknown as D1Database;
    await upsertSituation(d1, sit("sit-t", "Impossible travel", [torIp]));
    await upsertSituation(d1, sit("sit-p", "Tor sign-in", [torIp], { status: "closed" }));
    await upsertSituation(d1, sit("sit-b", "Tor sign-in", [torIp], { tenant_id: "tenant-b" }));
    return { db, e: await env(db) };
  }

  it("records a verdict and uses it in recall", async () => {
    const { e } = await seeded();
    const v = await app.request("/situations/sit-p/verdict", { method: "POST", headers: A, body: JSON.stringify({ verdict: "true_positive", note: "confirmed with user" }) }, e);
    expect(v.status).toBe(200);
    const res = await app.request("/situations/sit-t/bashir", { headers: A }, e);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { precedents: Precedent[]; guardrail: string };
    expect(body.precedents.map((p) => p.id)).toEqual(["sit-p"]);
    expect(body.precedents[0].verdict).toBe("true_positive");
  });

  it("never recalls another tenant's situations", async () => {
    const { e } = await seeded();
    const res = await app.request("/situations/sit-t/bashir", { headers: A }, e);
    const body = (await res.json()) as { precedents: Precedent[] };
    expect(body.precedents.map((p) => p.id)).not.toContain("sit-b");
    const cross = await app.request("/situations/sit-t/bashir", { headers: B }, e);
    expect(cross.status).toBe(404);
    const write = await app.request("/situations/sit-t/verdict", { method: "POST", headers: B, body: JSON.stringify({ verdict: "benign" }) }, e);
    expect(write.status).toBe(404);
  });

  it("rejects an unknown verdict", async () => {
    const { e } = await seeded();
    const res = await app.request("/situations/sit-t/verdict", { method: "POST", headers: A, body: JSON.stringify({ verdict: "maybe" }) }, e);
    expect(res.status).toBe(400);
  });

  it("serves the tenant overview", async () => {
    const { e } = await seeded();
    const res = await app.request("/bashir", { headers: A }, e);
    const body = (await res.json()) as { campaigns: Array<{ situations: Array<{ id: string }> }> };
    expect(body.campaigns).toHaveLength(1);
    expect(body.campaigns[0].situations.map((s) => s.id).sort()).toEqual(["sit-p", "sit-t"]);
  });
});
