#!/usr/bin/env node
// Records the looping product clips and posters used on the marketing site
// (marketing/public/product/*.webm, *.mp4 + *.jpg) from the real app/ pages.
//
//   cd app && npm ci            # provides @playwright/test
//   node scripts/capture-product-media.mjs [scene ...]
//
// Each scene serves app/ locally, stubs the backend with realistic demo data,
// drives the product with a visible cursor, captures a Chrome screencast and
// encodes it with ffmpeg (H.264, yuv420p, faststart) so it plays everywhere,
// Safari included. Requires ffmpeg with libx264 on PATH.

import { createRequire } from "node:module";
import { spawn, execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const root = new URL("..", import.meta.url).pathname;
const require = createRequire(join(root, "app/package.json"));
const { chromium } = require("@playwright/test");

const OUT = join(root, "marketing/public/product");
const PORT = 4180;
const BASE = `http://localhost:${PORT}`;
const W = 1440;
const H = 900;
const sandboxChromium = process.env.GODSEYE_CHROMIUM || "/opt/pw-browsers/chromium";
const fullGodseyeBase = process.env.GODSEYE_BASE_URL;

// ── demo data ────────────────────────────────────────────────────────────────
const now = Date.now();
const iso = (minsAgo) => new Date(now - minsAgo * 60000).toISOString();

const SITUATIONS = [
  { id: "sit-1", title: "Impossible travel: token reuse from two countries", severity: "critical", category: "identity", confidence: 0.94, status: "open",
    entities: [{ kind: "user", value: "j.okafor@northwind.co" }, { kind: "ip", value: "185.220.101.42" }], source_systems: ["sentinel", "entra"],
    alert_ids: ["e1", "e2", "e3", "e4"], duplicate_alert_ids: ["e2", "e3"], first_seen: iso(19), last_seen: iso(2),
    grouping_reasons: ["opened by e1: no open situation shares user 'j.okafor@northwind.co' within 24h", "suppressed e2: duplicate of e1", "suppressed e3: duplicate of e1", "grouped e4: same OIDC token id within 9 minutes"] },
  { id: "sit-2", title: "Beaconing to known Cobalt Strike infrastructure", severity: "high", category: "threat", confidence: 0.88, status: "open",
    entities: [{ kind: "host", value: "fin-ws-114" }, { kind: "domain", value: "cdn-update.live" }], source_systems: ["defender", "misp"],
    alert_ids: ["e5", "e6"], duplicate_alert_ids: [], first_seen: iso(44), last_seen: iso(6), grouping_reasons: ["grouped e6: shares host 'fin-ws-114' with e5"] },
  { id: "sit-3", title: "Mailbox rule forwarding invoices externally", severity: "high", category: "email", confidence: 0.81, status: "acknowledged",
    entities: [{ kind: "user", value: "ap-team@northwind.co" }], source_systems: ["defender-o365"], alert_ids: ["e7"], duplicate_alert_ids: [], first_seen: iso(70), last_seen: iso(31), grouping_reasons: [] },
  { id: "sit-4", title: "Spyware indicator on enrolled phone (Predator)", severity: "critical", category: "mobile", confidence: 0.97, status: "open",
    entities: [{ kind: "device", value: "iPhone 15 · exec-07" }], source_systems: ["basyrix-shield"], alert_ids: ["e8", "e9"], duplicate_alert_ids: ["e9"], first_seen: iso(12), last_seen: iso(4), grouping_reasons: ["suppressed e9: duplicate of e8"] },
].map((s) => ({ tenant_id: "northwind", correlation_id: s.id, customer_id: "northwind", indicator_ids: [], workflow_result_ids: [], council_review_ids: [], decision_audit_ids: [], case_id: null, created_at: s.first_seen, updated_at: s.last_seen, ...s }));

const RELIEF = { raw_alerts: 1284, situations: 96, situations_open: 31, situations_acknowledged: 42, situations_closed: 23, alerts_grouped: 776, duplicates_suppressed: 412, queue_reduction: 0.925, situations_with_council_review: 18, situations_with_policy_decision: 64, situations_with_workflow_run: 57 };

const PLACES = [[51.5, -0.12, "United Kingdom", "London"], [50.11, 8.68, "Germany", "Frankfurt"], [1.35, 103.82, "Singapore", "Singapore"], [-23.55, -46.63, "Brazil", "São Paulo"], [38.9, -77.04, "United States", "Ashburn"], [6.52, 3.38, "Nigeria", "Lagos"], [35.68, 139.69, "Japan", "Tokyo"], [55.75, 37.62, "Russia", "Moscow"], [52.37, 4.9, "Netherlands", "Amsterdam"]];
const INDICATORS = ["cdn-update.live", "auth-verify.click", "185.220.101.42", "weather4free.com", "45.142.212.61", "invoice-share.top", "update-sync.net", "91.219.236.18", "pay-portal.icu"].map((value, n) => ({
  id: `i-${n + 1}`, value, indicator_type: /^\d/.test(value) ? "ip" : "domain", threat_level: ["critical", "high", "high", "critical", "medium", "high", "low", "critical", "medium"][n],
  confidence: 0.6 + (n % 4) * 0.1, source: ["urlhaus", "threatfox", "misp", "amnesty"][n % 4], feed_source: ["URLhaus", "ThreatFox", "MISP", "Amnesty Tech"][n % 4],
  region: PLACES[n][2], first_seen: iso(600 + n * 40), last_seen: iso(n * 7), ingested_at: iso(n * 5),
}));

async function stubMonitor(page) {
  await page.route(/\/dashboard\/summary$/, (r) => r.fulfill({ json: { total_events: 48211, active_threats: 7, high_severity_alerts: 12, open_incidents: 4, assets_at_risk: 9, workflow_runs: 1867, workflow_failures: 2 } }));
  await page.route(/\/integrations\/feeds\/status$/, (r) => r.fulfill({ json: { scheduler_enabled: true, interval_seconds: 3600, last_sync_completed_at: iso(14), next_scheduled_run_at: iso(-46), last_sync_upserts: 1342 } }));
  await page.route(/\/dashboard\/workflows$/, (r) => r.fulfill({ json: [] }));
  await page.route(/\/council-reviews$/, (r) => r.fulfill({ json: [] }));
  await page.route(/\/metrics\/relief$/, (r) => r.fulfill({ json: RELIEF }));
  await page.route(/\/situations(\?.*)?$/, (r) => r.fulfill({ json: SITUATIONS }));
  await page.route(/\/situations\/sit-\d$/, (r) => {
    const s = SITUATIONS.find((x) => r.request().url().endsWith(x.id));
    return r.fulfill({ json: { ...s, evidence: { alerts: [{ event_id: "e1", timestamp: s.first_seen, title: s.title, severity: s.severity, summary: "Sign-in from Lagos 9 minutes after London, same OIDC token" }, { event_id: "e4", timestamp: s.last_seen, title: "Token replay against Graph API", severity: "high", summary: "Mail.Read scope, 312 requests" }], indicators: [], workflow_results: [], council_reviews: [] } } });
  });
  await page.route(/\/situations\/sit-\d\/status$/, (r) => r.fulfill({ json: { ...SITUATIONS[1], status: "acknowledged" } }));
  await page.route(/\/situations\/sit-\d\/decide$/, async (r) => { await sleep(500); return r.fulfill({ json: { situation: SITUATIONS[0], decision: { policy_id: "governance.identity.auto_isolate_v2", result: "allow", reason: "risk 0.94 above 0.85; authority soc-tier2", audit_id: "aud-7f3a91" }, context: {} } }); });
  await page.route(/\/indicators(\?.*)?$/, (r) => r.fulfill({ json: INDICATORS }));
  await page.route(/\/indicators\/geo\?/, (r) => {
    const ids = new URL(r.request().url()).searchParams.get("ids").split(",").filter(Boolean);
    return r.fulfill({ json: { requested: ids.length, results: ids.map((id) => { const n = Number(id.split("-")[1]) - 1; const [lat, lng, country, city] = PLACES[n % PLACES.length]; return { located: true, indicator_id: id, value: INDICATORS[n].value, severity: INDICATORS[n].threat_level, ip: "203.0.113." + (n + 10), lat, lng, country, city, provider: "freeipapi.com", cached: true }; }) } });
  });
  await page.route(/\/baselines.*/, (r) => r.fulfill({ json: [] }));
  await page.route(/\/spyshield\/godseye/, (r) => r.fulfill({ json: GODSEYE }));
  await page.route(/\/spyshield\/enrollments$/, (r) => r.fulfill({ json: [{ id: "enr-1", label: "CFO iPhone", created_at: "2026-09-02T09:00:00Z", revoked_at: null }, { id: "enr-2", label: "Treasury Pixel 9", created_at: "2026-09-14T09:00:00Z", revoked_at: null }] }));
  await page.route(/\/situations\/sit-\d\/bashir$/, (r) => r.fulfill({ json: BASHIR_SIT }));
  await page.route(/\/situations\/sit-\d\/ask$/, async (r) => {
    await sleep(1400);
    return r.fulfill({ json: {
      question: r.request().postDataJSON().question,
      answer: "Yes. This matches sit-81 from last week, which your team confirmed as token theft: same Tor exit 185.220.101.42, same OIDC token reused within minutes. Revoke j.okafor's sessions now, then reset credentials and review Graph API access from that token.",
      rationale: "Two of three members cited the shared exit node and token id.", consensus_score: 0.88, verification_score: 0.93, review_id: "rev-41",
      used: { precedents: ["sit-81", "sit-77", "sit-64", "sit-59"], outlook: BASHIR_SIT.outlook },
      proposal: { policy_ref: "governance.identity.auto_isolate_v2", action: "Revoke the session token", why: "Analysts marked 3 of 4 similar situations true positive. The gate checks the triage before anything runs." },
      guardrail: BASHIR_SIT.guardrail,
    } });
  });
  await page.route(/\/situations\/sit-\d\/verdict$/, (r) => r.fulfill({ json: { verdict: r.request().postDataJSON().verdict } }));
  await page.route(/\/\/[^/]+\/bashir$/, (r) => r.fulfill({ json: BASHIR }));
}

// Bashir: what this tenant's analysts have already seen and decided.
const BASHIR_SIT = {
  situation_id: "sit-1",
  precedents: [
    { id: "sit-81", title: "Token replay from Tor exit node", severity: "critical", status: "closed", category: "identity", last_seen: iso(2900), verdict: "true_positive", score: 0.72, why: ["shares ip 185.220.101.42", "same category (identity)"] },
    { id: "sit-77", title: "Impossible travel: sign-in from two countries", severity: "high", status: "closed", category: "identity", last_seen: iso(8600), verdict: "true_positive", score: 0.51, why: ["title 67% similar", "same category (identity)"] },
    { id: "sit-64", title: "Impossible travel after VPN reconnect", severity: "medium", status: "closed", category: "identity", last_seen: iso(19000), verdict: "benign", score: 0.34, why: ["title 50% similar", "same category (identity)"] },
    { id: "sit-59", title: "Session token reuse from new ASN", severity: "high", status: "closed", category: "identity", last_seen: iso(26000), verdict: "true_positive", score: 0.31, why: ["shares user j.okafor@northwind.co"] },
  ],
  memory: [
    { kind: "ip", value: "185.220.101.42", seen_in: 2, open: 0, verdicts: { true_positive: 2, false_positive: 0, benign: 0 }, last_seen: iso(2900), situation_ids: ["sit-81", "sit-70"] },
    { kind: "user", value: "j.okafor@northwind.co", seen_in: 1, open: 0, verdicts: { true_positive: 1, false_positive: 0, benign: 0 }, last_seen: iso(26000), situation_ids: ["sit-59"] },
  ],
  intel: [
    { kind: "ip", value: "185.220.101.42", source: "Tor Project", family: "Tor exit node", indicator_type: "ip", indicator_value: "185.220.101.42", threat_level: "low", confidence: 1, last_seen: iso(300), actionable: false },
    { kind: "ip", value: "185.220.101.42", source: "IPsum", family: "On 3+ blocklists", indicator_type: "ip", indicator_value: "185.220.101.42", threat_level: "medium", confidence: 0.75, last_seen: iso(300), actionable: false },
  ],
  outlook: { labelled: 4, verdicts: { true_positive: 3, false_positive: 0, benign: 1 }, lean: "true_positive", confidence: 0.6, summary: "Analysts marked 3 of 4 similar situations true positive." },
  guardrail: "Bashir suggests, it never acts. Closing or containing still needs an analyst, and every action crosses a policy gate that writes an audit row.",
  verdict: null,
  proposal: { policy_ref: "governance.identity.auto_isolate_v2", action: "Revoke the session token", why: "Analysts marked 3 of 4 similar situations true positive. The gate checks the triage before anything runs." },
};
const BASHIR = {
  learning: { situations: 96, labelled: 58, verdicts: { true_positive: 21, false_positive: 29, benign: 8 }, closed_unlabelled: 4 },
  campaigns: [
    { id: "sit-1", severity: "critical", open: 2, first_seen: iso(1500), last_seen: iso(2), situations: [
      { id: "sit-1", title: "Impossible travel: token reuse from two countries", severity: "critical", status: "open", verdict: null, last_seen: iso(2) },
      { id: "sit-2", title: "Beaconing to known Cobalt Strike infrastructure", severity: "high", status: "open", verdict: null, last_seen: iso(6) },
      { id: "sit-81", title: "Token replay from Tor exit node", severity: "critical", status: "closed", verdict: "true_positive", last_seen: iso(1500) },
    ], shared_entities: [{ kind: "ip", value: "185.220.101.42", situations: 2 }, { kind: "user", value: "j.okafor@northwind.co", situations: 2 }, { kind: "host", value: "fin-ws-114", situations: 2 }] },
    { id: "sit-3", severity: "high", open: 1, first_seen: iso(4000), last_seen: iso(31), situations: [
      { id: "sit-3", title: "Mailbox rule forwarding invoices externally", severity: "high", status: "acknowledged", verdict: null, last_seen: iso(31) },
      { id: "sit-48", title: "OAuth consent to unverified mail app", severity: "medium", status: "closed", verdict: "true_positive", last_seen: iso(4000) },
    ], shared_entities: [{ kind: "user", value: "ap-team@northwind.co", situations: 2 }] },
  ],
  recurring_entities: [
    { kind: "ip", value: "185.220.101.42", situations: 3, open: 1, verdicts: { true_positive: 2, false_positive: 0, benign: 0 } },
    { kind: "user", value: "j.okafor@northwind.co", situations: 3, open: 1, verdicts: { true_positive: 1, false_positive: 0, benign: 0 } },
    { kind: "host", value: "fin-ws-114", situations: 2, open: 1, verdicts: { true_positive: 0, false_positive: 1, benign: 0 } },
    { kind: "user", value: "ap-team@northwind.co", situations: 2, open: 1, verdicts: { true_positive: 1, false_positive: 0, benign: 0 } },
  ],
  ignored_common_entities: ["domain:northwind.co"],
};

// God's Eye inside SecOps: a 1,200-phone fleet, a handful of real spyware families.
const GODSEYE = {
  scope: "tenant", window_days: 30,
  totals: { scans: 1214, compromised: 3, suspicious: 11, at_risk: 96, clean: 1104, ios: 742, android: 472 },
  countries: [["GB", 512, 1, 4], ["AE", 88, 1, 3], ["US", 301, 0, 2], ["DE", 140, 0, 1], ["SG", 97, 1, 1], ["IN", 76, 0, 0]].map(([country, scans, compromised, suspicious]) => ({ country, scans, compromised, suspicious })),
  families: [["Predator", 3], ["Pegasus", 2], ["Stalkerware: TheTruthSpy", 6], ["Hermit (RCS Lab)", 1]].map(([family, hits]) => ({ family, hits })),
  timeline: [],
  recent: [
    { ts: iso(4), country: "GB", platform: "ios", verdict: "compromised", families: ["Predator"] },
    { ts: iso(52), country: "AE", platform: "ios", verdict: "compromised", families: ["Pegasus"] },
    { ts: iso(190), country: "GB", platform: "android", verdict: "suspicious", families: ["Stalkerware: TheTruthSpy"] },
    { ts: iso(420), country: "SG", platform: "ios", verdict: "compromised", families: ["Predator"] },
    { ts: iso(980), country: "US", platform: "android", verdict: "suspicious", families: [] },
    { ts: iso(1650), country: "DE", platform: "android", verdict: "suspicious", families: ["Hermit (RCS Lab)"] },
  ],
  intel: { indicators: 11480, feeds: [] },
};

async function stubAutomation(page) {
  await page.route(/\/automations(\/.*)?$/, (r) => r.fulfill({ json: [] }));
  await page.route(/\/workflows\/compile$/, async (r) => {
    const doc = r.request().postDataJSON();
    await sleep(650);
    return r.fulfill({ json: { workflow: { nodes: doc.workflow.nodes } } });
  });
  await page.route(/\/runs$/, async (r) => {
    const { workflow } = r.request().postDataJSON();
    await sleep(1100);
    const nodes = {};
    for (const node of workflow.nodes) {
      nodes[node.id] = {
        type: node.type, status: "executed", branch: "true", audit_id: "aud-7f3a91",
        output: { decision: "contain", confidence: 0.94, rationale: "Token reuse from two countries within 9 minutes" },
        decision: { result: "allow", reason: "risk 0.94 above 0.85; authority soc-tier2" },
        dispatch: node.type === "action" ? { mode: "native", target: "sentinel", operation: "isolate_host" } : undefined,
      };
    }
    return r.fulfill({ json: { halted: false, nodes } });
  });
}

const MEMBERS = [
  { id: "m1", provider: "workers_ai", model: "@cf/nvidia/nemotron-3-120b-a12b" },
  { id: "m2", provider: "workers_ai", model: "@cf/qwen/qwen3-30b-a3b-fp8" },
  { id: "m3", provider: "workers_ai", model: "@cf/meta/llama-4-scout-17b-16e-instruct" },
];
async function stubCouncil(page) {
  await page.route(/\/auth\/settings$/, (r) => r.fulfill({ json: { settings: { council: { members: MEMBERS, chairman: { id: "chairman", provider: "workers_ai", model: "@cf/google/gemma-4-26b-a4b-it" } } } } }));
  await page.route(/\/workspaces\/main.*/, (r) => r.fulfill({ json: { tasks: [], context: "" } }));
  await page.route(/\/council\/chat$/, (r) => r.fulfill({ json: { thread_id: "main:t1", messages: [] } }));
  // Earlier deliberations, as the Recent deliberations panel lists them (demo questions only).
  const ago = (min) => new Date(Date.now() - min * 60000).toISOString();
  await page.route(/\/council\/sessions\?limit=\d+$/, (r) => r.fulfill({ json: [
    { session_id: "cs-3f90", created_at: ago(95), query: "Is the new admin role grant for svc-backup expected?", answer: "", consensus_score: 0.92, verification_score: 1, gate_result: "allow", halted: false, member_count: 3 },
    { session_id: "cs-2e11", created_at: ago(26 * 60), query: "Rank this week's three critical CVEs by patch priority.", answer: "", consensus_score: 0.71, verification_score: 0.67, gate_result: "deny", halted: true, member_count: 3 },
  ] }));
  await page.route(/\/council\/deliberate$/, async (r) => {
    await sleep(2200);
    return r.fulfill({ json: {
      session_id: "cs-41b2", query: "fin-ws-114 is beaconing to cdn-update.live every 60s. Isolate it, or is this a false positive?", created_at: new Date().toISOString(),
      consensus_score: 0.86, verification_score: 0.91,
      responses: [
        { member_id: "nemotron-3-120b", label: "A", answer: "Isolate fin-ws-114 now and revoke the session token.", rationale: "Beacon interval of 60s ±2s to infrastructure listed by two feeds; no business owner for the domain." },
        { member_id: "qwen3-30b", label: "B", answer: "Isolate, then image the disk before reboot.", rationale: "Process tree shows rundll32 spawned from Excel; matches the Cobalt Strike loader pattern." },
        { member_id: "llama-4-scout", label: "C", answer: "Contain. False positive is unlikely.", rationale: "Domain registered 3 days ago, TLS cert self-signed, no prior traffic from this tenant." },
      ],
      rankings: [{ ranker_id: "nemotron-3-120b", ranked_labels: ["B", "A", "C"] }, { ranker_id: "qwen3-30b", ranked_labels: ["B", "C", "A"] }, { ranker_id: "llama-4-scout", ranked_labels: ["A", "B", "C"] }],
      synthesis: { chairman_id: "gemma-4-26b", final_answer: "Isolate fin-ws-114, revoke its tokens, and capture a disk image before any reboot.", rationale: "All three members agree on containment; B adds evidence preservation, which ranked highest." },
      verifications: [{ member_id: "nemotron-3-120b", verified: true, rationale: "Synthesis matches the evidence." }, { member_id: "qwen3-30b", verified: true, rationale: "No unsupported claims." }, { member_id: "llama-4-scout", verified: true, rationale: "Consistent with the ranked answers." }],
      gate_decision: { result: "allow", reason: "consensus 0.86 and verification 0.91 both clear 0.7", fail_closed: false },
    } });
  });
}

async function stubGodseye() { /* ?demo mode renders its own sample data */ }

// ── capture harness ──────────────────────────────────────────────────────────
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const CURSOR = `
addEventListener("DOMContentLoaded", () => {
  const c = document.createElement("div");
  c.style.cssText = "position:fixed;left:0;top:0;z-index:2147483647;pointer-events:none;transform:translate(-60px,-60px);will-change:transform";
  c.innerHTML = '<svg viewBox="0 0 24 24" width="22" height="22"><path d="M5 3l13 7.5-5.5 1.5L10 18z" fill="#E2E8F0" stroke="#0A0C10" stroke-width="1.5" stroke-linejoin="miter"/></svg>';
  document.documentElement.appendChild(c);
  addEventListener("mousemove", (e) => { c.style.transform = "translate(" + (e.clientX - 4) + "px," + (e.clientY - 3) + "px)"; }, true);
  addEventListener("mousedown", () => c.animate([{ scale: 1 }, { scale: 0.82 }, { scale: 1 }], { duration: 260 }), true);
});`;

async function glide(page, locator, { click = true, pause = 350 } = {}) {
  const box = await locator.boundingBox();
  if (!box) throw new Error("no box for " + locator);
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 28 });
  await sleep(pause);
  if (click) await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
}

async function typeSlow(page, locator, text) {
  await glide(page, locator);
  await page.keyboard.type(text, { delay: 28 });
}

const SCENES = {
  "decision-fabric": {
    path: "/fabric.html",
    async run(page) {
      await page.locator(".node-card").first().waitFor();
      await page.mouse.move(700, 450);
      await sleep(600);
      const ids = await page.locator(".node-card").evaluateAll((els) => els.map((e) => e.dataset.id));
      for (const id of ids.slice(0, 5)) {
        await glide(page, page.locator(`.node-card[data-id="${id}"]`));
        await sleep(900);
      }
      await poster(page);
      for (const label of ["DSL", "Policy", "Compliance", "Canvas"]) {
        await glide(page, page.locator(".tab", { hasText: label }));
        await sleep(1400);
      }
    },
  },
  "hyper-automation": {
    path: "/automation.html",
    stub: stubAutomation,
    async run(page) {
      await page.locator("#sim-btn").waitFor();
      await page.mouse.move(700, 500);
      await sleep(700);
      const steps = page.locator(".step-node");
      const n = Math.min(await steps.count(), 3);
      for (let i = 0; i < n; i++) { await glide(page, steps.nth(i)); await sleep(800); }
      await glide(page, page.locator("#sim-btn"));
      await page.locator(".log-e.ok").last().waitFor({ timeout: 10000 });
      await sleep(2600);
      await poster(page);
      await sleep(1600);
    },
  },
  "secops-monitor": {
    path: "/monitor.html",
    stub: stubMonitor,
    async run(page) {
      await page.locator("#summary-tiles .tile").first().waitFor();
      await page.mouse.move(700, 400);
      await sleep(900);
      await glide(page, page.locator('.mode-tab[data-tab="situations"]'));
      await page.locator("#relief-tiles").waitFor();
      await sleep(1300);
      const row = page.locator('#tbl-situations tbody tr[data-id="sit-1"]');
      await glide(page, row);
      await page.locator('.sit-detail[data-for="sit-1"]').waitFor();
      await sleep(1800);
      await page.locator("#sit-panel .bx-sq").first().waitFor();
      await glide(page, page.locator("#sit-panel .bx-sq").first());
      await page.locator("#sit-panel .bx-answer").waitFor({ timeout: 10000 });
      await sleep(2400);
      await poster(page);
      await glide(page, page.locator("#sit-panel .bx-propose"));
      await page.locator("#sit-panel .verdict").waitFor();
      await sleep(2200);
      await glide(page, page.locator('.mode-tab[data-tab="bashir"]'));
      await page.locator("#bx-body .camp-graph").first().waitFor();
      await sleep(2600);
      await glide(page, page.locator('.mode-tab[data-tab="godseye"]'));
      await page.locator("#ge-map canvas").waitFor({ timeout: 10000 }).catch(() => {});
      await sleep(6000);
      await glide(page, page.locator('.mode-tab[data-tab="overview"]'));
      await sleep(4200);
    },
  },
  "policy-council": {
    path: "/council.html",
    stub: stubCouncil,
    async run(page) {
      await page.locator("#query-input").waitFor();
      await page.mouse.move(700, 450);
      await sleep(600);
      await typeSlow(page, page.locator("#query-input"), "fin-ws-114 is beaconing to cdn-update.live every 60s. Isolate it, or is this a false positive?");
      await sleep(400);
      await glide(page, page.locator("#deliberate-btn"));
      await page.locator(".scores").waitFor({ timeout: 10000 });
      await sleep(1200);
      await page.mouse.wheel(0, 380);
      await sleep(1600);
      await page.mouse.wheel(0, 520);
      await sleep(1800);
      await poster(page);
      await page.mouse.wheel(0, -900);
      await sleep(1200);
    },
  },
  "godseye": {
    base: fullGodseyeBase,
    path: fullGodseyeBase ? "/?welcome=0" : "/spyshield-godseye.html?demo",
    stub: fullGodseyeBase ? async (page) => {
      await page.route("**/basyrix/config", r => r.fulfill({ json: { googleApiKey: "", cesiumToken: "", connections: [] } }));
      await page.route("**/basyrix/fleet?*", r => r.fulfill({ json: GODSEYE }));
    } : stubGodseye,
    network: true,
    prepare: fullGodseyeBase ? async (page) => {
      await page.waitForFunction(() => /Ready\./.test(document.querySelector("#bx-command-result")?.textContent), null, { timeout: 120000 });
      await page.locator("#loading-screen.hidden").waitFor({ timeout: 120000 });
    } : undefined,
    async run(page) {
      if (fullGodseyeBase) {
        await page.waitForFunction(() => /Ready\./.test(document.querySelector("#bx-command-result")?.textContent), null, { timeout: 120000 });
        await page.locator("#loading-screen.hidden").waitFor({ timeout: 120000 });
        await page.keyboard.press("Escape");
        await sleep(1000);
        await page.locator("#basyrix-console summary").click();
        await sleep(1500);
        await poster(page);
        await page.locator("#bx-query").fill("FLIR");
        await page.locator("#bx-command button[type=submit]").click();
        await sleep(2200);
        await page.locator("#bx-query").fill("normal");
        await page.locator("#bx-command button[type=submit]").click();
        await sleep(2000);
        return;
      }
      await sleep(6500);
      await poster(page);
      await sleep(3500);
    },
  },
};

let posterTarget = null;
async function poster(page) {
  await page.screenshot({ path: posterTarget, type: "jpeg", quality: 84 });
}

async function capture(browser, name, scene) {
  const dir = join(tmpdir(), `bx-capture-${name}`);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  posterTarget = join(OUT, `${name}.jpg`);

  const context = await browser.newContext({ viewport: { width: W, height: H }, deviceScaleFactor: 1, reducedMotion: "no-preference" });
  const page = await context.newPage();
  await page.addInitScript(CURSOR);
  if (scene.stub) await scene.stub(page);
  await page.goto((scene.base || BASE) + scene.path, { waitUntil: "load" });
  await sleep(scene.network ? 2500 : 800);

  if (scene.prepare) await scene.prepare(page);
  const cdp = await context.newCDPSession(page);
  const frames = [];
  cdp.on("Page.screencastFrame", async ({ data, metadata, sessionId }) => {
    const file = join(dir, `f${String(frames.length).padStart(5, "0")}.jpg`);
    writeFileSync(file, Buffer.from(data, "base64"));
    frames.push({ file, t: metadata.timestamp });
    await cdp.send("Page.screencastFrameAck", { sessionId }).catch(() => {});
  });
  await cdp.send("Page.startScreencast", { format: "jpeg", quality: 92, maxWidth: W, maxHeight: H, everyNthFrame: 1 });
  await scene.run(page);
  await sleep(400);
  await cdp.send("Page.stopScreencast");
  await context.close();

  // Frames only arrive when pixels change, so each one is held until the next.
  // Software rendering can stall between interactions. Keep this product
  // preview short while preserving the recorded frames and their order.
  const span = frames.at(-1).t - frames[0].t + 0.6;
  const timeScale = fullGodseyeBase && name === "godseye" ? Math.min(1, 18 / span) : 1;
  const list = frames.map((f, i) => {
    const next = frames[i + 1]?.t ?? f.t + 0.6;
    return `file '${f.file}'\nduration ${Math.max((next - f.t) * timeScale, 1 / 60).toFixed(4)}`;
  }).join("\n") + `\nfile '${frames.at(-1).file}'\n`;
  writeFileSync(join(dir, "list.txt"), list);
  const mp4 = join(OUT, `${name}.mp4`);
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", join(dir, "list.txt"),
    "-vf", `fps=30,scale=${W}:${H}:flags=lanczos,format=yuv420p`, "-c:v", "libx264", "-preset", "slow", "-crf", "24",
    "-profile:v", "high", "-movflags", "+faststart", "-an", mp4]);
  // VP9 WebM first for browsers without H.264 (some Linux Chromium/Firefox builds); MP4 covers Safari.
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-i", mp4, "-c:v", "libvpx-vp9", "-crf", "34", "-b:v", "0",
    "-row-mt", "1", "-deadline", "good", "-cpu-used", "2", "-an", join(OUT, `${name}.webm`)]);
  rmSync(dir, { recursive: true, force: true });
  console.log(`${name}: ${frames.length} frames -> ${mp4} (+ .webm)`);
}

const wanted = process.argv.slice(2);
mkdirSync(OUT, { recursive: true });
const server = spawn("npx", ["--yes", "http-server", join(root, "app"), "-p", String(PORT), "-c-1", "-s"], { stdio: "ignore" });
try {
  for (let i = 0; i < 60; i++) {
    try { await fetch(BASE + "/fabric.html"); break; } catch { await sleep(250); }
  }
  const browser = await chromium.launch({ ...(existsSync(sandboxChromium) ? { executablePath: sandboxChromium } : {}), ...(fullGodseyeBase ? { args: ["--no-sandbox", "--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader"] } : {}) });
  for (const [name, scene] of Object.entries(SCENES)) {
    if (wanted.length && !wanted.includes(name)) continue;
    await capture(browser, name, scene);
  }
  await browser.close();
} finally {
  server.kill();
}
