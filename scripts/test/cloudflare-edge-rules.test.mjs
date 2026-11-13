import { test } from "node:test";
import assert from "node:assert/strict";
import { client, ensureRule, describeZone, RULE, RULE_REF, RULE_EXPRESSION } from "../cloudflare-edge-rules.mjs";

/** In-memory Rulesets API: records every call. */
function mock({ entry = null, fail = null } = {}) {
  const calls = [];
  let rs = entry && { id: "rs1", rules: entry.map((r, i) => ({ id: `r${i}`, ...r })) };
  const fetcher = async (url, init) => {
    const path = url.replace("https://cf.test", "");
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push(`${init.method} ${path}`);
    const reply = (status, obj) => new Response(JSON.stringify(obj), { status });
    if (fail && path.includes(fail)) return reply(403, { success: false, errors: [{ code: 10000, message: "Authentication error" }] });
    if (path.endsWith("/entrypoint") && init.method === "GET") return rs ? reply(200, { success: true, result: rs }) : reply(404, { success: false, errors: [{ code: 10003, message: "not found" }] });
    if (path.endsWith("/entrypoint") && init.method === "PUT") { rs = { id: "rs1", rules: body.rules.map((r, i) => ({ id: `n${i}`, ...r })) }; return reply(200, { success: true, result: rs }); }
    if (init.method === "POST") { const { position, ...r } = body; rs.rules.splice(position.index - 1, 0, { id: "new", ...r }); return reply(200, { success: true, result: rs }); }
    if (init.method === "PATCH") { const id = path.split("/").pop(); const { position, ...r } = body; rs.rules = rs.rules.filter((x) => x.id !== id); rs.rules.splice(position.index - 1, 0, { id, ...r }); return reply(200, { success: true, result: rs }); }
    if (path.endsWith("/bot_management")) return reply(200, { success: true, result: { fight_mode: true } });
    if (/\/zones\/z$/.test(path)) return reply(200, { success: true, result: { plan: { legacy_id: "free" } } });
    return reply(404, { success: false });
  };
  return { cf: client("tok", "https://cf.test", fetcher), calls, state: () => rs };
}
const quiet = { log: () => {} };
const other = { ref: "other", expression: 'ip.src eq 192.0.2.1', action: "block" };

test("expression covers exactly the machine paths", () => {
  assert.match(RULE_EXPRESSION, /secops\.basyrix\.com.*"\/ingest\/".*"POST"/);
  assert.match(RULE_EXPRESSION, /atlas\.basyrix\.com.*"\/api\/".*\{"GET" "HEAD"\}/);
  assert.deepEqual(RULE.action_parameters.products.sort(), ["bic", "securityLevel"]);
  assert.ok(!JSON.stringify(RULE.action_parameters).includes("http_request_firewall_managed"), "managed WAF is never skipped");
});

test("creates the entrypoint when the zone has no custom rules", async () => {
  const m = mock();
  assert.equal(await ensureRule(m.cf, "z", quiet), "created the custom-rules entrypoint with the rule");
  assert.equal(m.state().rules[0].ref, RULE_REF);
});

test("adds the rule first, keeping existing rules", async () => {
  const m = mock({ entry: [other] });
  assert.equal(await ensureRule(m.cf, "z", quiet), "added the rule at position 1");
  assert.deepEqual(m.state().rules.map((r) => r.ref), [RULE_REF, "other"]);
});

test("is a no-op when already present, current and first", async () => {
  const m = mock({ entry: [RULE, other] });
  assert.equal(await ensureRule(m.cf, "z", quiet), "rule already present, up to date and first");
  assert.ok(!m.calls.some((c) => !c.startsWith("GET")), "no writes");
});

test("updates a stale rule in place and moves it first", async () => {
  const m = mock({ entry: [other, { ...RULE, expression: "true", action_parameters: { ruleset: "current" } }] });
  assert.equal(await ensureRule(m.cf, "z", quiet), "updated the rule and moved it to position 1");
  assert.deepEqual(m.state().rules.map((r) => r.ref), [RULE_REF, "other"]);
  assert.equal(m.state().rules[0].expression, RULE_EXPRESSION);
  assert.equal(m.state().rules.length, 2, "no duplicate");
});

test("dry run writes nothing", async () => {
  const m = mock({ entry: [other] });
  assert.equal(await ensureRule(m.cf, "z", { ...quiet, dryRun: true }), "would add the rule at position 1");
  assert.ok(m.calls.every((c) => c.startsWith("GET")));
});

test("a token without WAF permission fails loudly", async () => {
  const m = mock({ entry: [other], fail: "/rulesets/rs1/rules" });
  await assert.rejects(ensureRule(m.cf, "z", quiet), /add rule failed: 10000: Authentication error/);
});

test("describes plan and Bot Fight Mode", async () => {
  const m = mock();
  assert.deepEqual(await describeZone(m.cf, "z"), { plan: "free", bot_fight_mode: true, super_bot_fight_mode: { definitely_automated: null, likely_automated: null } });
});
