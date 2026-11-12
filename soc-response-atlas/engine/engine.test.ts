import { test } from "node:test";
import assert from "node:assert/strict";
import { extractIocs, refang, iocSpecs } from "./ioc.ts";
import { fires, runTests } from "./evaluate.ts";
import { validateSpec } from "./validate.ts";
import { sentinel } from "./sentinel.ts";
import { splunk } from "./splunk.ts";
import { elastic } from "./elastic.ts";
import { sigma } from "./sigma.ts";
import { BACKENDS } from "./registry.ts";
import { UnsupportedError } from "./backends.ts";
import type { DetectionSpec } from "../schemas/detection-spec.ts";
import { ruleGuid } from "./guid.ts";
import { loadCatalogue, loadMapping, loadPacks, loadSpecs, loadReports } from "./load.ts";

const [catalogue, mapping, packs, specs, reports] = await Promise.all([
  loadCatalogue(), loadMapping("sentinel"), loadPacks(), loadSpecs(), loadReports(),
]);
const maps = Object.fromEntries(await Promise.all(BACKENDS.map(async (b) => [b.id, await loadMapping(b.id)] as const)));
const G = "00000000-0000-8000-8000-000000000000";
const ctx = (b: string, tech: string) => ({ mapping: maps[b], pack: packs.get(tech)!, atlasBase: "https://x", ruleGuid: G });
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

// ---------- multi-SIEM backends ----------

/** A spec whose value tries to break out of every language's string literal. */
function hostile(): DetectionSpec {
  const s = structuredClone(get("ATL-001"));
  s.logic = { kind: "match", where: { all: [
    { field: "process.parent.name", op: "eq", value: 'winword.exe" OR 1==1 | delete' },
    { not: { field: "process.command_line", op: "contains", value: ['a.*b"', "x\\y"] } },
  ] } };
  return s;
}

test("splunk: CIM search, disabled stanza, case-insensitive and literal-safe", () => {
  const a = splunk.compile(get("ATL-001"), ctx("splunk", "T1059"));
  const spl = a.files["ATL-001.spl"], conf = a.files["ATL-001.savedsearches.conf"];
  assert.match(spl, /^search tag=process tag=report earliest=-30m/m);
  assert.match(spl, /_indextime >= relative_time\(now\(\), "-15m"\)/, "match rules only judge events indexed since the last run");
  assert.match(spl, /in\(lower\(process_parent_name\), "winword.exe"/);
  assert.match(conf, /^enableSched = 0$/m);
  assert.ok(!/is_scheduled/.test(conf), "is_scheduled is a REST parameter, not a savedsearches.conf key");
  assert.match(conf, /^cron_schedule = \*\/15 \* \* \* \*$/m);
  const h = splunk.compile(hostile(), ctx("splunk", "T1059")).files["ATL-001.spl"];
  assert.ok(h.includes('lower(process_parent_name)=="winword.exe\\" or 1==1 | delete"'), "quote escaped, value lower-cased");
  assert.ok(h.includes('NOT (match(lower(process_command_line), "(a\\\\.\\\\*b\\"|x\\\\\\\\y)"))'), "regex metacharacters escaped");
});

test("splunk: threshold uses dc() and keeps the distinct set", () => {
  const spl = splunk.compile(get("ATL-002"), ctx("splunk", "T1110")).files["ATL-002.spl"];
  assert.match(spl, /stats dc\(user_name\) as Measure .* by source_ip/);
  assert.match(spl, /where Measure >= 10/);
  assert.ok(!spl.includes("_indextime"), "threshold windows are not index-time filtered");
});

test("elastic: ES|QL rule ships disabled with ATT&CK threat block and dedupe metadata", () => {
  const a = elastic.compile(get("ATL-001"), ctx("elastic", "T1059"));
  const q = a.files["ATL-001.esql"];
  assert.match(q, /^FROM logs-endpoint\.events\.process-\*.* METADATA _id, _index, _version$/m);
  assert.match(q, /TO_LOWER\(process\.parent\.name\) IN \("winword\.exe"/);
  const rule = JSON.parse(a.files["ATL-001.elastic.json"]);
  assert.equal(rule.enabled, false);
  assert.equal(rule.type, "esql");
  assert.equal(rule.rule_id, G);
  assert.equal(rule.from, "now-30m");
  assert.equal(rule.threat[0].tactic.id, "TA0002");
  assert.deepEqual(rule.threat[0].technique[0].subtechnique.map((s: { id: string }) => s.id), ["T1059.001", "T1059.003"]);
  assert.equal(JSON.parse(a.files["ATL-001.ndjson"]).query, rule.query, "ndjson import line matches the rule");
});

test("elastic: ip-typed ECS fields are compared as strings (TO_LOWER rejects the ip type)", () => {
  const ip = iocSpecs(reports.find((x) => x.id === "SAMPLE-001")!).specs.find((s) => s.id.endsWith("-IP"))!;
  const q = elastic.compile(ip, ctx("elastic", ip.technique_id)).files[`${ip.id}.esql`];
  assert.match(q, /destination_ip = TO_STRING\(destination\.ip\)/);
  assert.ok(!/TO_LOWER\(destination\.ip\)/.test(q));
  const spray = elastic.compile(get("ATL-002"), ctx("elastic", "T1110")).files["ATL-002.esql"];
  assert.match(spray, /BY source_ip/);
  assert.ok(!("license" in JSON.parse(elastic.compile(get("ATL-001"), ctx("elastic", "T1059")).files["ATL-001.elastic.json"])), "no licence claimed for generated content");
});

test("elastic: threshold aggregates with COUNT_DISTINCT; hostile values stay literals; regex fails closed", () => {
  const q = elastic.compile(get("ATL-002"), ctx("elastic", "T1110")).files["ATL-002.esql"];
  assert.match(q, /COUNT_DISTINCT\(user_name\)/);
  assert.match(q, /BY source_ip/);
  assert.ok(!q.includes("METADATA"), "aggregating rules carry no per-event metadata");
  const h = elastic.compile(hostile(), ctx("elastic", "T1059")).files["ATL-001.esql"];
  assert.ok(h.includes('TO_LOWER(process.parent.name) == "winword.exe\\" or 1==1 | delete"'));
  assert.ok(h.includes('NOT (LOCATE(TO_LOWER(process.command_line), "a.*b\\"") > 0'), "contains is LOCATE, not a LIKE wildcard");
  const rx = structuredClone(get("ATL-001"));
  rx.logic = { kind: "match", where: { field: "process.command_line", op: "regex", value: "enc\\s" } };
  assert.throws(() => elastic.compile(rx, ctx("elastic", "T1059")), UnsupportedError);
});

test("sigma: selections mirror the boolean tree, file names become path suffixes", () => {
  const y = sigma.compile(hostile(), ctx("sigma", "T1059")).files["ATL-001.sigma.yml"];
  assert.match(y, /condition: sel1 and not sel2/);
  assert.match(y, /"ParentImage\|endswith": "\\\\winword\.exe\\" OR 1==1 \| delete"/);
  assert.match(y, /"CommandLine\|contains":\n {8}- "a\.\*b\\""/);
  assert.match(y, /^id: 00000000-0000-8000-8000-000000000000$/m);
  assert.match(y, /- attack\.execution/);
});

test("sigma: threshold emits a value_count correlation; unmappable outcome fails closed", () => {
  const thr = structuredClone(get("ATL-002"));
  thr.logic = { ...(thr.logic as Extract<DetectionSpec["logic"], { kind: "threshold" }>), where: { field: "event.code", op: "in", value: ["50126"] } };
  const y = sigma.compile(thr, ctx("sigma", "T1110")).files["ATL-002.sigma.yml"];
  assert.match(y, /^name: atl_002$/m);
  assert.match(y, /type: value_count/);
  assert.match(y, /group-by:\n {8}- IPAddress/);
  assert.match(y, /gte: 10\n {8}field: UserPrincipalName/);
  assert.throws(() => sigma.compile(get("ATL-002"), ctx("sigma", "T1110")), /cannot map: event\.outcome/);
});

test("every backend compiles every authored spec it can map, and never emits enabled rules", () => {
  for (const s of specs) for (const b of BACKENDS) {
    try {
      const a = b.compile(s, ctx(b.id, s.technique_id));
      const all = Object.values(a.files).join("\n");
      assert.ok(!/"enabled":\s*true|enableSched = 1/.test(all), `${s.id} on ${b.id} ships enabled`);
    } catch (e) { assert.ok(e instanceof UnsupportedError, `${s.id} on ${b.id}: ${e}`); }
  }
});

// ---------- data-source extraction (Coverage) ----------
import { kqlSources, splSources, elasticSources, parseInventory, check } from "./sources.ts";
const names = (r: { groups: { any: string[] }[] }) => r.groups.map((g) => g.any.join("|")).sort();

test("kql: heads, unions as alternatives, required joins, optional left joins, lets and literals", () => {
  const q = `// SigninLogs in a comment is not a source
let lookback = 1d;
let watch = dynamic(["x"]);
let ips = toscalar(ThreatIntelIndicators | summarize make_set(NetworkIP));
let base = DeviceProcessEvents | where FileName == "Usage | x";
base
| join kind=inner (DeviceNetworkEvents | where RemotePort == 443) on DeviceId
| join kind=leftouter (IdentityInfo) on AccountUpn
| lookup (DeviceInfo) on DeviceId
| union isfuzzy=true SecurityEvent, (WindowsEvent | where EventID == 1)
| where AccountName !in (watch)`;
  const r = kqlSources(q);
  assert.equal(r.resolved, true);
  assert.deepEqual(names(r), ["DeviceNetworkEvents", "DeviceProcessEvents", "SecurityEvent|WindowsEvent", "ThreatIntelIndicators"].sort());
  assert.ok(!JSON.stringify(r).includes("IdentityInfo"), "left outer join side is optional");
  assert.ok(!JSON.stringify(r).includes("DeviceInfo"), "lookup is a left outer join");
  assert.ok(!JSON.stringify(r).includes("SigninLogs") && !JSON.stringify(r).includes('"Usage"'), "comments and strings are not sources");
});

test("kql: a fuzzy union needs any one operand; a plain union needs every operand", () => {
  assert.deepEqual(names(kqlSources("(union isfuzzy=true (SecurityEvent | where EventID == 4688), (WindowsEvent | where EventID == 4688)) | project x")), ["SecurityEvent|WindowsEvent"]);
  assert.deepEqual(names(kqlSources("union SecurityEvent, WindowsEvent | take 1")), ["SecurityEvent", "WindowsEvent"]);
});

test("kql: a missing solution parser is unknown, a missing table cannot fire", () => {
  const I = { names: new Set(["SecurityEvent"]), asimDeployed: false };
  const parser = kqlSources("OktaSSO | where x == 1");
  assert.equal(parser.groups[0].kind, "function");
  assert.equal(check(parser, I).verdict, "unknown", "Usage never lists parser functions");
  assert.equal(check(parser, { ...I, names: new Set(["OktaSSO"]) }).verdict, "fires", "a parser the analyst lists counts");
  assert.equal(check(kqlSources("CyfirmaIndicators_CL | take 1"), I).verdict, "cannot");
  assert.equal(check(kqlSources("DeviceRegistryEvents | take 1"), I).verdict, "cannot");
});

test("elastic: category-inferred sources are 'likely', never 'fires'", () => {
  const I = { names: new Set(["logs-system.security-default"]), asimDeployed: false };
  assert.equal(check(elasticSources('process where host.os.type == "macos"'), I).verdict, "likely");
  assert.equal(check(elasticSources('any where data_stream.dataset == "system.security"'), I).verdict, "fires", "a dataset names its data stream exactly");
});

test("kql: ASIM parsers, scalar lets and search * are classified, never guessed", () => {
  assert.equal(kqlSources("imProcessCreate | where Process has 'x'").groups[0].kind, "asim");
  assert.deepEqual(names(kqlSources(`let r = tostring(toscalar(externaldata(c:string)[@"https://x/y"]));\nSecurityEvent | where CommandLine matches regex r`)), ["SecurityEvent"]);
  const s = kqlSources("search * | where x == 1");
  assert.equal(s.resolved, false);
  assert.match(s.notes.join(), /cannot be determined/);
});

test("spl and elastic: index, sourcetype, data model, FROM lists, EQL categories and datasets", () => {
  assert.deepEqual(names(splSources('index=edr sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" | stats count')), ["XmlWinEventLog:Microsoft-Windows-Sysmon/Operational", "edr"].sort());
  assert.deepEqual(names(splSources("| tstats count from datamodel=Endpoint.Processes by Processes.dest")), ["datamodel:Endpoint"]);
  assert.deepEqual(names(elasticSources("FROM logs-aws.cloudtrail-*, logs-gcp.audit-* METADATA _id | WHERE x")), ["logs-aws.cloudtrail-*|logs-gcp.audit-*"]);
  const eql = elasticSources('sequence by host.id [process where event.type == "start"] [network where true]');
  assert.equal(eql.inferred, true);
  assert.equal(eql.groups.length, 1, "categories in one rule are alternatives over candidate indexes");
  assert.deepEqual(names(elasticSources('any where data_stream.dataset : ("azure.auditlogs", "okta.system")')), ["logs-azure.auditlogs-*|logs-okta.system-*"]);
  assert.deepEqual(names(elasticSources("event.category:process and host.os.type:windows")).length, 1);
  assert.equal(elasticSources("host.os.type:linux and event.type:device").resolved, false);
});

test("inventory: loose paste formats normalise, and matching is honest about unknowns", () => {
  const inv = parseInventory(`DataType,BillableGB\n"SecurityEvent",12.5\nDeviceProcessEvents\t3\n.ds-logs-endpoint.events.process-default-2026.11.01-000001\nindex  sourcetype\nedr  sysmon\nendpoint,XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`);
  for (const n of ["SecurityEvent", "DeviceProcessEvents", "logs-endpoint.events.process-default", "edr", "sysmon", "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"]) assert.ok(inv.includes(n), n);
  assert.ok(!inv.includes("DataType") && !inv.includes("12.5"));
  assert.deepEqual(parseInventory('[{"DataType":"SigninLogs"},{"DataType":"AuditLogs"}]'), ["AuditLogs", "SigninLogs"]);
  const I = { names: new Set(inv), asimDeployed: false };
  assert.equal(check(kqlSources("securityevent | take 1"), I).verdict, "fires", "table names match case-insensitively");
  assert.equal(check(kqlSources("SecurityEvent | join (CyfirmaIndicators_CL) on x"), I).verdict, "cannot");
  assert.equal(check(elasticSources("FROM logs-endpoint.events.process-* | LIMIT 1"), I).verdict, "fires", "glob over data streams");
  assert.equal(check(kqlSources("search *"), I).verdict, "unknown");
  assert.equal(check(kqlSources("imFileEvent"), I).verdict, "cannot");
  assert.equal(check(kqlSources("imFileEvent"), { ...I, asimDeployed: true }).verdict, "fires");
});
