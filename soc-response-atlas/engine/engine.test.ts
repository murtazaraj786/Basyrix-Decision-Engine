import { test } from "node:test";
import assert from "node:assert/strict";
import { extractIocs, refang, iocSpecs } from "./ioc.ts";
import { fires, runTests } from "./evaluate.ts";
import { validateSpec } from "./validate.ts";
import { sentinel } from "./sentinel.ts";
import { ruleGuid } from "./guid.ts";
import { loadCatalogue, loadMapping, loadPacks, loadSpecs, loadReports } from "./load.ts";

const [catalogue, mapping, packs, specs, reports] = await Promise.all([
  loadCatalogue(), loadMapping("sentinel"), loadPacks(), loadSpecs(), loadReports(),
]);
const get = (id: string) => specs.find((s) => s.id === id)!;

test("every authored spec validates and passes its own tests", () => {
  for (const s of specs) {
    assert.deepEqual(validateSpec(s, catalogue, packs), [], s.id);
    for (const r of runTests(s)) assert.ok(r.pass, `${s.id} ${r.name}`);
  }
});

test("refang + extraction: defanged indicators, private IPs and benign domains filtered", () => {
  const t = "C2 at hxxps://evil-cdn[.]top/x and 203[.]0[.]113[.]9, internal 10.0.0.5, see attack.mitre.org and microsoft.com";
  const got = extractIocs(t).map((i) => `${i.type}:${i.value}`);
  assert.ok(got.includes("domain:evil-cdn.top"));
  assert.ok(got.includes("ip:203.0.113.9"));
  assert.ok(!got.some((g) => g.includes("10.0.0.5") || g.includes("mitre") || g.includes("microsoft")));
  assert.equal(refang("a[.]b"), "a.b");
});

test("unreviewed reports generate nothing; expired IOCs are dropped", () => {
  const r = reports.find((x) => x.id === "SAMPLE-001")!;
  assert.equal(iocSpecs({ ...r, reviewed: false }).specs.length, 0);
  const g = iocSpecs(r);
  const hash = g.specs.find((s) => s.id.endsWith("-HASH"))!;
  assert.ok(JSON.stringify(hash.logic).includes("bc967898"), "live hash present");
  assert.ok(!JSON.stringify(hash.logic).includes("44fc80e1"), "expired hash dropped");
  assert.ok(!JSON.stringify(g.specs).includes("10.1.2.3"), "private IP dropped");
});

test("domain IOC rule matches subdomains but not lookalike suffixes", () => {
  const d = iocSpecs(reports.find((x) => x.id === "SAMPLE-001")!).specs.find((s) => s.id.endsWith("-DOMAIN"))!;
  assert.ok(fires(d, [{ "destination.domain": "x.cdn-sync.sample-actor.test" }]));
  assert.ok(!fires(d, [{ "destination.domain": "evilcdn-sync.sample-actor.test" }]));
});

test("type mismatch is rejected (string ResultType vs number)", () => {
  const bad = structuredClone(get("ATL-002"));
  (bad.logic.where as { all: { value?: unknown }[] }).all[1].value = [50126];
  assert.ok(validateSpec(bad, catalogue, packs).some((e) => e.includes("type mismatch")));
});

test("sentinel: compiles to disabled ARM rule, string-safe ResultType, header contract", () => {
  const a = sentinel.compile(get("ATL-002"), { mapping, pack: packs.get("T1110")!, atlasBase: "https://x", ruleGuid: "00000000-0000-8000-8000-000000000000" });
  const kql = a.files["ATL-002.kql"];
  assert.match(kql, /tostring\(ResultType\)/);
  assert.match(kql, /dcount\(user_name\)/);
  assert.match(kql, /IPCustomEntity = source_ip/);
  assert.match(kql, /^\/\/ ATL-002 - /);
  const arm = JSON.parse(a.files["ATL-002.json"]).resources[0].properties;
  assert.equal(arm.enabled, false);
  assert.equal(arm.queryPeriod, "PT30M");
  assert.ok(arm.query.length < 15000 && !arm.query.includes("//"));
  assert.deepEqual(arm.tactics, ["CredentialAccess"]);
});

test("sentinel: unmapped field fails closed", () => {
  assert.throws(() => sentinel.compile(get("ATL-001"), {
    mapping: { ...mapping, logsources: { "endpoint.process_creation": { table: "T", fields: { "process.name": "x" } } } },
    pack: packs.get("T1059")!, atlasBase: "", ruleGuid: "00000000-0000-8000-8000-000000000000",
  }), /cannot map/);
});

test("match rule queryPeriod covers run interval plus ingestion allowance", () => {
  const a = sentinel.compile(get("ATL-001"), { mapping, pack: packs.get("T1059")!, atlasBase: "", ruleGuid: "00000000-0000-8000-8000-000000000000" });
  assert.equal(JSON.parse(a.files["ATL-001.json"]).resources[0].properties.queryPeriod, "PT30M");
});

test("rule GUIDs are stable (golden) and well-formed", async () => {
  // Value that shipped in the first release; changing it would detach deployed rules.
  assert.equal(await ruleGuid("atlas-detection:ATL-001"), "4408e83e-e117-8835-a226-dc6f08e56bc0");
  assert.match(await ruleGuid("x"), /^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
});

test("domain extraction covers real-world TLDs and reserved test TLDs, not file names", () => {
  const t = "C2 cdn-sync[.]sample-actor[.]test, update[.]evil-host[.]nl, a[.]b[.]cn and mail[.]phish[.]ir. Files: invoice.docm, setup.exe, script.js, readme.md, deploy.sh, index.html, attack.mitre.org";
  const domains = extractIocs(t).filter((i) => i.type === "domain").map((i) => i.value).sort();
  assert.deepEqual(domains, ["a.b.cn", "cdn-sync.sample-actor.test", "mail.phish.ir", "update.evil-host.nl"]);
});

test("report bundle: strict parsing drops hostile fields and keeps good reports", async () => {
  const { parseBundle, makeBundle, IOC_TYPES } = await import("./report-bundle.ts");
  const { IOC_TYPES: schemaTypes } = await import("../schemas/threat-intel.ts");
  assert.deepEqual([...IOC_TYPES], [...schemaTypes], "browser IOC types stay in step with the schema");
  const good = { id: "R-1", title: "t", published: "2026-01-01", tlp: "CLEAR", iocs: [{ type: "ip", value: "203.0.113.5", confidence: "high" }], ttps: [{ technique_id: "T1059", behaviour: "x" }] };
  const evil = { id: "R-2", title: "<b>x</b>", published: "2026-01-01", url: "javascript:alert(1)", iocs: [{ type: "bogus", value: "x" }, { type: "ip", value: "1.2.3.4" }], ttps: [], extra: 1 };
  const r = parseBundle(JSON.stringify({ schema: 1, exportedAt: "x", reports: [{ report: good }, { report: evil }, { report: { id: "bad id" } }, 7] }));
  assert.ok(r.ok);
  if (r.ok) {
    assert.equal(r.reports.length, 2); assert.equal(r.skipped, 2);
    assert.equal(r.reports[1].report.url, undefined, "javascript: URL dropped");
    assert.equal(r.reports[1].report.iocs.length, 1, "unknown IOC type dropped");
    assert.ok(!("extra" in r.reports[1].report));
  }
  assert.equal(parseBundle("not json").ok, false);
  assert.equal(parseBundle(JSON.stringify({ schema: 2, reports: [] })).ok, false);
  assert.equal(makeBundle([]).schema, 1);
});
