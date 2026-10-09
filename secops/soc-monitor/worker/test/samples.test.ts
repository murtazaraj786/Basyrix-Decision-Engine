import { beforeEach, describe, expect, it } from "vitest";
import { app } from "../src/index";
import { bulkUpsertIndicators, resetSchemaCacheForTests, type Indicator } from "../src/store";
import { buildSampleAlerts, SAMPLE_SOURCE } from "../src/samples";
import { sqliteD1 } from "./sqlite-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../../../services/shared/auth";
import type { Env } from "../src/env";

const A = { "content-type": "application/json", "X-Api-Key": "tenant-a-key" };
const B = { "content-type": "application/json", "X-Api-Key": "tenant-b-key" };

const feed = (value: string, indicator_type: string, source: string, feed_source: string): Indicator => ({
  id: `${source}-${value}`, value, indicator_type, source, feed_source, threat_level: "critical", confidence: 0.9, region: null,
  first_seen: new Date().toISOString(), last_seen: new Date().toISOString(), ingested_at: new Date().toISOString(),
});

async function env(): Promise<Env & { SOC_MONITOR_DB: ReturnType<typeof sqliteD1> }> {
  const auth = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(auth, { tenant_id: "tenant-a", key_hash: await hashApiKey("tenant-a-key"), label: "a", roles: ["customer"] });
  await createApiKey(auth, { tenant_id: "tenant-b", key_hash: await hashApiKey("tenant-b-key"), label: "b", roles: ["customer"] });
  const db = sqliteD1();
  await bulkUpsertIndicators(db, [
    feed("45.61.136.7:443", "ip:port", "Feodo Tracker", "QakBot"),
    feed("cdn-sync.example", "domain", "ThreatFox", "Cobalt Strike"),
    feed("https://office-login.example/verify", "url", "OpenPhish", "Phishing"),
  ]);
  return { SOC_MONITOR_DB: db, AUTH_DB: auth, JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long", TORQ_INGEST_API_KEY: "k", MISP_INGEST_API_KEY: "k" } as unknown as Env & { SOC_MONITOR_DB: ReturnType<typeof sqliteD1> };
}

type Sit = { id: string; title: string; status: string; source_systems: string[] };

describe("sample situations", () => {
  beforeEach(() => resetSchemaCacheForTests());

  it("are all marked as samples, with fictional people and no real company", () => {
    const alerts = buildSampleAlerts("t", new Date("2026-10-09T12:00:00Z"), { c2Ip: null, c2Domain: null, phishUrl: null });
    expect(alerts.every((a) => a.event.event_id.startsWith("sample-t-") && a.event.source_systems.includes(SAMPLE_SOURCE))).toBe(true);
    expect(alerts.every((a) => a.event.summary.startsWith("Sample: "))).toBe(true);
  });

  it("load into the caller's workspace and give Bashir something real to say", async () => {
    const e = await env();
    const res = await app.request("/samples", { method: "POST", headers: A }, e);
    expect(res.status).toBe(200);

    const all = (await (await app.request("/situations", { headers: A }, e)).json()) as Sit[];
    const open = all.filter((s) => s.status === "open");
    expect(all.filter((s) => s.status === "closed")).toHaveLength(8);
    expect(open.map((s) => s.title).sort()).toEqual([
      "Beaconing to known C2 infrastructure",
      "Impossible travel after VPN reconnect",
      "Impossible travel: token reuse from two countries",
      "Mailbox rule forwarding invoices externally",
      "User opened a phishing page",
    ]);

    // The VPN case: five labelled false-positive precedents, so Bashir leans and proposes the close.
    const vpn = open.find((s) => s.title === "Impossible travel after VPN reconnect")!;
    const vpnReport = (await (await app.request(`/situations/${vpn.id}/bashir`, { headers: A }, e)).json()) as Record<string, any>;
    expect(vpnReport.outlook.lean).toBe("false_positive");
    expect(vpnReport.outlook.confidence).toBeGreaterThanOrEqual(0.8);
    expect(vpnReport.proposal.policy_ref).toBe("governance.triage.close_false_positive_v1");

    // The beacon: a live feed lists its C2, so Bashir proposes the block.
    const beacon = open.find((s) => s.title === "Beaconing to known C2 infrastructure")!;
    const beaconReport = (await (await app.request(`/situations/${beacon.id}/bashir`, { headers: A }, e)).json()) as Record<string, any>;
    expect(beaconReport.intel.map((f: any) => f.source)).toEqual(expect.arrayContaining(["Feodo Tracker", "ThreatFox"]));
    expect(beaconReport.proposal.policy_ref).toBe("governance.network.c2_block_v1");

    // The token reuse: recall finds last week's confirmed Tor replay.
    const token = open.find((s) => s.title.startsWith("Impossible travel: token"))!;
    const tokenReport = (await (await app.request(`/situations/${token.id}/bashir`, { headers: A }, e)).json()) as Record<string, any>;
    expect(tokenReport.precedents[0]).toMatchObject({ title: "Token replay from Tor exit node", verdict: "true_positive" });

    // Another workspace sees none of it.
    expect((await (await app.request("/situations", { headers: B }, e)).json()) as Sit[]).toHaveLength(0);
  });

  it("reload without duplicating and remove cleanly", async () => {
    const e = await env();
    await app.request("/samples", { method: "POST", headers: A }, e);
    await app.request("/samples", { method: "POST", headers: A }, e);
    expect(((await (await app.request("/situations", { headers: A }, e)).json()) as Sit[])).toHaveLength(13);
    const del = (await (await app.request("/samples", { method: "DELETE", headers: A }, e)).json()) as { removed: number };
    expect(del.removed).toBe(13);
    expect(((await (await app.request("/situations", { headers: A }, e)).json()) as Sit[])).toHaveLength(0);
    const left = e.SOC_MONITOR_DB.raw.prepare("SELECT COUNT(*) AS n FROM situation_verdicts").get() as { n: number };
    expect(left.n).toBe(0);
  });
});
