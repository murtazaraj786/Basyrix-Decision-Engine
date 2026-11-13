#!/usr/bin/env node
// Keeps one Cloudflare WAF custom rule on the basyrix.com zone: machine endpoints skip the bot
// challenge. Without it, every non-browser caller (GitHub runners, an external SIEM/SOAR posting to
// SecOps, anyone curling Atlas's static API) gets "Just a moment..." (cf-mitigated: challenge).
//
// What the rule skips: Security Level, Browser Integrity Check, the remaining custom rules and Super
// Bot Fight Mode. What it does NOT skip: the managed WAF ruleset, so attack signatures are still
// blocked on these paths. Every /ingest route still requires its key; /api is public static data
// (Atlas's /api/detections is gated inside the Worker, after the edge).
//
// Plan note: on the Free plan, Bot Fight Mode challenges these paths regardless and no custom rule can
// exempt them; the rule takes effect on Pro and above (Super Bot Fight Mode is skippable). The SecOps
// key rotation does not depend on this rule (it verifies on the portal's workers.dev hostname).
//
// Idempotent: creates the rule, or updates it in place, and keeps it first in the custom-rules phase.
// Usage: node scripts/cloudflare-edge-rules.mjs [--dry-run]
// Env: CLOUDFLARE_API_TOKEN (needs Zone > WAF/Firewall Services: Edit), CF_ZONE_ID, CF_API_BASE (tests)

export const RULE_REF = "basyrix_machine_endpoints";
export const RULE_EXPRESSION = [
  '(http.host eq "secops.basyrix.com" and starts_with(http.request.uri.path, "/ingest/") and http.request.method eq "POST")',
  '(http.host eq "atlas.basyrix.com" and starts_with(http.request.uri.path, "/api/") and http.request.method in {"GET" "HEAD"})',
].join(" or ");
export const RULE = {
  ref: RULE_REF,
  description: "Machine endpoints: no bot challenge (managed WAF still applies)",
  expression: RULE_EXPRESSION,
  action: "skip",
  action_parameters: {
    ruleset: "current",
    phases: ["http_request_sbfm"],
    products: ["bic", "securityLevel"],
  },
  logging: { enabled: true },
  enabled: true,
};

const PHASE = "http_request_firewall_custom";

/** Minimal Cloudflare API client; never prints the token. */
export function client(token, base = "https://api.cloudflare.com/client/v4", fetcher = fetch) {
  return async function cf(method, path, body) {
    const res = await fetcher(`${base}${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body ? { "content-type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const json = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok && json.success !== false, json };
  };
}

const errors = (r) => (r.json.errors ?? []).map((e) => `${e.code}: ${e.message}`).join("; ") || `HTTP ${r.status}`;

/** Ensures the rule exists, matches RULE and is first. Returns a short description of what changed. */
export async function ensureRule(cf, zone, { dryRun = false, log = console.log } = {}) {
  const entry = await cf("GET", `/zones/${zone}/rulesets/phases/${PHASE}/entrypoint`);
  if (entry.status === 404) {
    if (dryRun) return "would create the custom-rules entrypoint with the rule";
    const put = await cf("PUT", `/zones/${zone}/rulesets/phases/${PHASE}/entrypoint`, { rules: [RULE] });
    if (!put.ok) throw new Error(`create entrypoint failed: ${errors(put)}`);
    return "created the custom-rules entrypoint with the rule";
  }
  if (!entry.ok) throw new Error(`read custom rules failed: ${errors(entry)}`);
  const ruleset = entry.json.result;
  const rules = ruleset.rules ?? [];
  const idx = rules.findIndex((r) => r.ref === RULE_REF);
  log(`custom rules: ${rules.length} (ours at position ${idx < 0 ? "none" : idx + 1})`);
  if (idx < 0) {
    if (dryRun) return "would add the rule at position 1";
    const add = await cf("POST", `/zones/${zone}/rulesets/${ruleset.id}/rules`, { ...RULE, position: { index: 1 } });
    if (!add.ok) throw new Error(`add rule failed: ${errors(add)}`);
    return "added the rule at position 1";
  }
  const cur = rules[idx];
  const same = cur.expression === RULE.expression && cur.action === RULE.action && cur.enabled !== false &&
    JSON.stringify(cur.action_parameters ?? {}) === JSON.stringify(RULE.action_parameters);
  if (same && idx === 0) return "rule already present, up to date and first";
  if (dryRun) return "would update the rule and move it to position 1";
  const patch = await cf("PATCH", `/zones/${zone}/rulesets/${ruleset.id}/rules/${cur.id}`, { ...RULE, position: { index: 1 } });
  if (!patch.ok) throw new Error(`update rule failed: ${errors(patch)}`);
  return "updated the rule and moved it to position 1";
}

/** Plan and bot settings, so a challenge that a custom rule cannot skip (free Bot Fight Mode) is named. */
export async function describeZone(cf, zone) {
  const z = await cf("GET", `/zones/${zone}`);
  const b = await cf("GET", `/zones/${zone}/bot_management`);
  const plan = z.ok ? z.json.result?.plan?.legacy_id ?? z.json.result?.plan?.name : `unknown (${errors(z)})`;
  const bm = b.ok ? b.json.result ?? {} : null;
  return {
    plan,
    bot_fight_mode: bm ? Boolean(bm.fight_mode) : `unknown (${errors(b)})`,
    super_bot_fight_mode: bm ? { definitely_automated: bm.sbfm_definitely_automated ?? null, likely_automated: bm.sbfm_likely_automated ?? null } : null,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const token = process.env.CLOUDFLARE_API_TOKEN, zone = process.env.CF_ZONE_ID;
  if (!token || !zone) { console.error("CLOUDFLARE_API_TOKEN and CF_ZONE_ID are required"); process.exit(2); }
  const cf = client(token, process.env.CF_API_BASE);
  try {
    console.log("zone:", JSON.stringify(await describeZone(cf, zone)));
    console.log(await ensureRule(cf, zone, { dryRun: process.argv.includes("--dry-run") }));
  } catch (e) {
    console.error(String(e.message ?? e));
    if (/10000|9109|Authentication|permission/i.test(String(e.message))) console.error("The deploy token cannot edit WAF rules on this zone. Grant it Zone > Firewall Services (WAF): Edit, or add the rule in the dashboard.");
    process.exit(1);
  }
}
