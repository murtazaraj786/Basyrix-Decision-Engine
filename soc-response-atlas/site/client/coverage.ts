import { check, parseInventory, type Group, type Inventory, type Verdict } from "../../engine/sources.ts";

// Coverage: intersect /api/coverage.json (built from every Atlas detection query) with the
// inventory the analyst pastes. Pure browser work; the inventory stays in this tab, plus a
// per-browser copy in localStorage so a reload does not lose it.

type Siem = "sentinel" | "splunk" | "elastic";
interface Q { id: string; siem: Siem; name: string; origin: "pack" | "atlas"; groups: Group[]; resolved: boolean; inferred: boolean; notes: string[]; techniques: string[] }
interface T { id: string; name: string; tactics: string[]; priority: "low" | "medium" | "high"; status: string; q: Record<Siem, string[]> }
interface Data { siems: Record<Siem, { label: string }>; tactics: { id: string; name: string; techniques: string[] }[]; techniques: T[]; queries: Q[] }
type TV = Verdict | "none";

const $ = <E extends HTMLElement>(id: string) => document.getElementById(id) as E;
function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls = "", text = ""): HTMLElementTagNameMap[K] {
  const n = document.createElement(tag); if (cls) n.className = cls; if (text) n.textContent = text; return n;
}
const store = {
  get: (k: string) => { try { return localStorage.getItem(k); } catch { return null; } },
  set: (k: string, v: string) => { try { localStorage.setItem(k, v); } catch { /* storage blocked: still works for this tab */ } },
};

const HELP: Record<Siem, { query: string; note: string; sample: string }> = {
  sentinel: {
    query: `Usage
| where TimeGenerated > ago(30d)
| summarize GB = round(sum(Quantity) / 1024, 2) by DataType
| sort by GB desc`,
    note: "Run it in Logs. Usage lists every table that received data in the last 30 days. It never lists solution parser functions (OktaSSO, ClarotyEvent and similar): add the ones you have deployed, or their detections show as unknown. If you hunt in Defender XDR rather than Sentinel, add the Device*, Email* and Identity* tables you can query there.",
    sample: "SecurityEvent\nSigninLogs\nAADNonInteractiveUserSignInLogs\nAuditLogs\nAzureActivity\nOfficeActivity\nDeviceProcessEvents\nDeviceNetworkEvents\nDeviceFileEvents\nDeviceLogonEvents\nCommonSecurityLog\nSyslog\nHeartbeat\nSecurityAlert\nSecurityIncident\nThreatIntelIndicators",
  },
  splunk: {
    query: `| tstats count where index=* earliest=-30d by index, sourcetype
| append [| tstats count from datamodel=Endpoint earliest=-30d | eval index="datamodel:Endpoint"]
| append [| tstats count from datamodel=Authentication earliest=-30d | eval index="datamodel:Authentication"]
| append [| tstats count from datamodel=Network_Traffic earliest=-30d | eval index="datamodel:Network_Traffic"]
| where count > 0 | table index, sourcetype`,
    note: "Run it in Search. The appended lines report which CIM data models have data, which Atlas's own generated Splunk rules need.",
    sample: "index,sourcetype\nwineventlog,WinEventLog:Security\nendpoint,XmlWinEventLog:Microsoft-Windows-Sysmon/Operational\nauthentication,azure:aad:signin\ndatamodel:Endpoint\ndatamodel:Authentication",
  },
  elastic: {
    query: "GET _data_stream?filter_path=data_streams.name",
    note: "Run it in Kibana Dev Tools and paste the JSON response. GET _cat/indices?h=index works too.",
    sample: '{"data_streams":[{"name":"logs-endpoint.events.process-default"},{"name":"logs-endpoint.events.network-default"},{"name":"logs-endpoint.events.file-default"},{"name":"logs-system.security-default"},{"name":"logs-azure.signinlogs-default"},{"name":"logs-aws.cloudtrail-default"},{"name":"logs-okta.system-default"}]}',
  },
};

let data: Data;
let siem: Siem = (["sentinel", "splunk", "elastic"].includes(store.get("atlas.cov.siem") ?? "") ? store.get("atlas.cov.siem") : "sentinel") as Siem;
let result: ReturnType<typeof evaluate> | null = null;
let deadShown = 25;

// ---------------------------------------------------------------- evaluation

function evaluate(inv: Inventory) {
  const qs = data.queries.filter((q) => q.siem === siem);
  const qv = new Map(qs.map((q) => [q.id, { q, ...check(q, inv) }]));
  const tv = new Map<string, TV>();
  for (const t of data.techniques) {
    const vs = t.q[siem].map((id) => qv.get(id)!.verdict);
    tv.set(t.id, !vs.length ? "none" : vs.includes("fires") ? "fires" : vs.includes("likely") ? "likely" : vs.includes("unknown") ? "unknown" : "cannot");
  }
  // One source that alone unlocks a dead query. Alternatives in a group (A or B) are one option.
  const weight = { high: 3, medium: 2, low: 1 } as const;
  const tech = new Map(data.techniques.map((t) => [t.id, t]));
  const opts = new Map<string, { group: Group; queries: Set<string>; techniques: Set<string> }>();
  let multi = 0;
  for (const r of qv.values()) {
    if (r.verdict !== "cannot") continue;
    if (r.missing.length !== 1) { multi++; continue; }
    const g = r.missing[0];
    const key = g.kind + ":" + [...g.any].sort().join("|");
    const o = opts.get(key) ?? opts.set(key, { group: g, queries: new Set(), techniques: new Set() }).get(key)!;
    o.queries.add(r.q.id);
    for (const t of r.q.techniques) if (tv.get(t) !== "fires") o.techniques.add(t);
  }
  const next = [...opts.values()].map((o) => ({ ...o, score: [...o.techniques].reduce((n, t) => n + weight[tech.get(t)?.priority ?? "low"], 0) }))
    .filter((o) => o.techniques.size).sort((a, b) => b.score - a.score || b.queries.size - a.queries.size).slice(0, 10);
  const count = (v: TV) => [...tv.values()].filter((x) => x === v).length;
  const qcount = (v: Verdict) => [...qv.values()].filter((x) => x.verdict === v).length;
  return { qv, tv, next, multi, counts: { fires: count("fires"), likely: count("likely"), cannot: count("cannot"), unknown: count("unknown"), none: count("none") }, q: { total: qs.length, fires: qcount("fires"), likely: qcount("likely"), cannot: qcount("cannot"), unknown: qcount("unknown") } };
}

const groupLabel = (g: Group) => (g.any.length === 1 ? g.any[0] : `${g.any[0]} or ${g.any.length - 1} other${g.any.length > 2 ? "s" : ""}`);

// ---------------------------------------------------------------- rendering

function renderSiem() {
  const box = $("cov-siem"); box.replaceChildren();
  for (const s of ["sentinel", "splunk", "elastic"] as Siem[]) {
    const b = el("button", "seg__btn", data?.siems[s].label ?? s); b.type = "button"; b.setAttribute("aria-pressed", String(s === siem));
    b.onclick = () => { siem = s; store.set("atlas.cov.siem", s); renderSiem(); loadInput(); if (($("cov-input") as HTMLTextAreaElement).value.trim()) run(); else { $("cov-results").hidden = true; result = null; } };
    box.append(b);
  }
  $("cov-helper").textContent = HELP[siem].query;
  $("cov-siem-note").textContent = HELP[siem].note;
  $("cov-asim-wrap").hidden = siem !== "sentinel";
}
function loadInput() {
  ($("cov-input") as HTMLTextAreaElement).value = store.get(`atlas.cov.inv.${siem}`) ?? "";
  ($("cov-asim") as HTMLInputElement).checked = store.get("atlas.cov.asim") === "1";
}

function tile(label: string, value: string, sub: string, tone = "") {
  const d = el("div", `stat ${tone}`.trim());
  d.append(el("div", "stat__label", label), el("div", "stat__value", value), el("div", "stat__sub", sub));
  return d;
}

function techLink(id: string) {
  const t = data.techniques.find((x) => x.id === id);
  const a = el("a", "pill", id); a.href = `/attack/${id}`; if (t) a.title = t.name; return a;
}

function render() {
  const r = result!;
  const total = data.techniques.length;
  $("cov-tiles").replaceChildren(
    tile("Techniques that can fire", `${r.counts.fires} of ${total}`, r.counts.likely ? `plus ${r.counts.likely} likely (sources inferred from the event category)` : `${r.q.fires} of ${r.q.total} distinct detections`, "stat--ok"),
    tile("Cannot fire", String(r.counts.cannot), `techniques whose every detection lacks a source`, r.counts.cannot ? "stat--bad" : ""),
    tile("Unknown", String(r.counts.unknown), siem === "sentinel" ? "sources not determinable, or a parser function you have not listed" : "sources could not be determined", ""),
    tile("No detection yet", String(r.counts.none), `for ${data.siems[siem].label}`, ""),
  );

  const next = $("cov-next"); next.replaceChildren();
  if (!r.next.length) next.append(el("p", "muted", r.counts.cannot ? "Every dead detection needs two or more missing sources; see the table below." : "No single source unlocks anything: every detection Atlas has for this SIEM can already fire or is unknown."));
  r.next.forEach((o, i) => {
    const row = el("div", "next");
    const head = el("div", "next__head");
    head.append(el("span", "next__rank", String(i + 1)), el("span", "next__src mono", groupLabel(o.group)),
      el("span", "pill pill--ok", `+${o.techniques.size} technique${o.techniques.size === 1 ? "" : "s"}`),
      el("span", "pill", `${o.queries.size} detection${o.queries.size === 1 ? "" : "s"}`));
    const hi = [...o.techniques].filter((t) => data.techniques.find((x) => x.id === t)?.priority === "high").length;
    if (hi) head.append(el("span", "pill", `${hi} high priority`));
    row.append(head);
    if (o.group.any.length > 1) row.append(el("p", "muted next__alt", `Any one of: ${o.group.any.join(", ")}`));
    const chips = el("div", "row next__chips"); [...o.techniques].sort().forEach((t) => chips.append(techLink(t))); row.append(chips);
    next.append(row);
  });

  const m = $("cov-matrix"); m.replaceChildren();
  const tmap = new Map(data.techniques.map((t) => [t.id, t]));
  for (const tac of data.tactics) {
    const col = el("div", "matrix__col"); col.append(el("h2", "", tac.name));
    const list = el("div", "matrix__list");
    for (const id of tac.techniques) {
      const t = tmap.get(id); if (!t) continue;
      const a = el("a", "tile"); a.href = `/attack/${id}`; a.dataset.verdict = r.tv.get(id)!;
      const n = t.q[siem].length;
      a.title = `${id} ${t.name}: ${{ fires: "can fire", likely: "likely to fire (sources inferred)", cannot: "cannot fire, sources missing", unknown: "sources unknown", none: "no detection for this SIEM" }[r.tv.get(id)!]} (${n} detection${n === 1 ? "" : "s"})`;
      a.append(el("span", "tile__id", id), el("span", "tile__name", t.name));
      list.append(a);
    }
    col.append(list); m.append(col);
  }
  renderDead();
  handoffs();
}

function deadRows() {
  const f = ($("cov-filter") as HTMLInputElement).value.trim().toLowerCase();
  return [...result!.qv.values()].filter((x) => x.verdict === "cannot")
    .filter((x) => !f || [x.q.name, ...x.q.techniques, ...x.missing.flatMap((g) => g.any)].some((s) => s.toLowerCase().includes(f)))
    .sort((a, b) => b.q.techniques.length - a.q.techniques.length || a.q.name.localeCompare(b.q.name));
}
function renderDead() {
  const rows = deadRows(); const body = $("cov-dead"); body.replaceChildren();
  for (const x of rows.slice(0, deadShown)) {
    const tr = el("tr");
    const name = el("td"); name.append(el("div", "", x.q.name)); if (x.q.origin === "atlas") name.append(el("span", "pill pill--info", "Atlas detection")); if (x.q.inferred) name.append(el("span", "pill", "sources inferred"));
    const techs = el("td"); const row = el("div", "row"); row.style.gap = "var(--s1)"; x.q.techniques.forEach((t) => row.append(techLink(t))); techs.append(row);
    const miss = el("td", "mono"); miss.style.fontSize = "12px"; miss.textContent = x.missing.map((g) => (g.any.length > 3 ? `${g.any.slice(0, 3).join(" or ")} or ${g.any.length - 3} more` : g.any.join(" or "))).join(" and ");
    tr.append(name, techs, miss); body.append(tr);
  }
  if (!rows.length) { const tr = el("tr"); const td = el("td", "muted", "Nothing here."); td.colSpan = 3; tr.append(td); body.append(tr); }
  $("cov-more").hidden = rows.length <= deadShown;
  $("cov-dead-count").textContent = `${Math.min(rows.length, deadShown)} of ${rows.length} shown`;
}

// ---------------------------------------------------------------- exports and hand-offs

function download(name: string, text: string, type: string) {
  const a = el("a"); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name;
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
const stamp = () => new Date().toISOString().slice(0, 10);
const label = () => data.siems[siem].label;

function navigatorLayer() {
  const COLOR = { fires: "#10B981", likely: "#37C3EC", unknown: "#F59E0B", cannot: "#EF4444", none: "" } as const;
  const SCORE = { fires: 100, likely: 75, unknown: 50, cannot: 0, none: 0 } as const;
  return {
    name: `Atlas coverage, ${label()}, ${stamp()}`,
    versions: { layer: "4.5", navigator: "5.1.0" },
    domain: "enterprise-attack",
    description: "Generated by Basyrix Atlas from a pasted data-source inventory. Green: a detection can fire. Cyan: likely, sources inferred. Amber: sources unknown. Red: detections exist but none can fire.",
    techniques: data.techniques.filter((t) => result!.tv.get(t.id) !== "none").map((t) => {
      const v = result!.tv.get(t.id)!;
      return { techniqueID: t.id, score: SCORE[v], color: COLOR[v], comment: `${v}: ${t.q[siem].length} detection(s)`, enabled: true, showSubtechniques: false };
    }),
    gradient: { colors: ["#EF4444", "#F59E0B", "#10B981"], minValue: 0, maxValue: 100 },
    legendItems: [{ label: "Can fire", color: "#10B981" }, { label: "Likely", color: "#37C3EC" }, { label: "Unknown", color: "#F59E0B" }, { label: "Cannot fire", color: "#EF4444" }],
  };
}
function markdown() {
  const r = result!;
  const L = [`# Detection coverage, ${label()}`, "", `Generated by Basyrix Atlas on ${stamp()} from a pasted inventory.`, "",
    `| | Techniques |`, `| --- | --- |`, `| Can fire | ${r.counts.fires} |`, `| Likely (sources inferred) | ${r.counts.likely} |`, `| Cannot fire | ${r.counts.cannot} |`, `| Unknown | ${r.counts.unknown} |`, `| No detection | ${r.counts.none} |`, "",
    `Distinct detections: ${r.q.fires} of ${r.q.total} can fire, ${r.q.likely} likely, ${r.q.cannot} cannot, ${r.q.unknown} unknown.`, "", "## Onboard next", ""];
  r.next.forEach((o, i) => L.push(`${i + 1}. \`${o.group.any.join("` or `")}\`: +${o.techniques.size} techniques (${[...o.techniques].sort().join(", ")}), ${o.queries.size} detections`));
  L.push("", "## Detections that cannot fire", "", "| Detection | Techniques | Missing |", "| --- | --- | --- |");
  for (const x of deadRows()) L.push(`| ${x.q.name.replace(/\|/g, "/")} | ${x.q.techniques.join(", ")} | ${x.missing.map((g) => g.any.join(" or ")).join(" and ")} |`);
  return L.join("\n") + "\n";
}
function csv() {
  const c = (s: string) => `"${s.replace(/"/g, '""')}"`;
  return ["detection,techniques,missing", ...deadRows().map((x) => [x.q.name, x.q.techniques.join(" "), x.missing.map((g) => g.any.join(" or ")).join(" and ")].map(c).join(","))].join("\n") + "\n";
}
function handoffs() {
  const r = result!;
  const top = r.next.slice(0, 3).map((o) => `${o.group.any[0]} (+${o.techniques.size} techniques)`).join(", ");
  const q = `My ${label()} estate can fire detections for ${r.counts.fires} of ${data.techniques.length} ATT&CK techniques; ${r.counts.cannot} techniques have detections that cannot fire because their data source is not ingested. The sources that unlock the most are: ${top || "none"}. Give me a prioritised onboarding plan, with cost and noise trade-offs for each source.`;
  ($("cov-council") as HTMLAnchorElement).href = `https://council.basyrix.com/?q=${encodeURIComponent(q)}`;
  const body = `Hi,\n\nAtlas checked our ${label()} detections against what we ingest. ${r.q.cannot} of ${r.q.total} detection queries cannot return results because their data source is missing.\n\nOnboarding these, in order, brings the most ATT&CK techniques back into coverage:\n${r.next.slice(0, 5).map((o, i) => `${i + 1}. ${o.group.any.join(" or ")}: +${o.techniques.size} techniques`).join("\n")}\n\nCan we scope the first one?\n`;
  ($("cov-mail") as HTMLAnchorElement).href = `https://mail.basyrix.com/?compose=1&subject=${encodeURIComponent(`Log source onboarding request, ${label()}`)}&body=${encodeURIComponent(body)}`;
}

// ---------------------------------------------------------------- wiring

function run() {
  const text = ($("cov-input") as HTMLTextAreaElement).value;
  const names = parseInventory(text);
  if (!names.length) { $("cov-status").textContent = "Paste at least one table, index or data stream name."; return; }
  store.set(`atlas.cov.inv.${siem}`, text);
  const asim = ($("cov-asim") as HTMLInputElement).checked; store.set("atlas.cov.asim", asim ? "1" : "0");
  result = evaluate({ names: new Set(names), asimDeployed: siem === "sentinel" && asim });
  deadShown = 25;
  $("cov-status").textContent = `Checked ${result.q.total} ${label()} detections against ${names.length} source${names.length === 1 ? "" : "s"}.`;
  $("cov-results").hidden = false;
  render();
}

fetch("/api/coverage.json").then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`)))).then((d: Data) => {
  data = d;
  renderSiem(); loadInput();
  $("cov-run").onclick = run;
  $("cov-sample").onclick = () => { ($("cov-input") as HTMLTextAreaElement).value = HELP[siem].sample; run(); $("cov-status").textContent += " This is a fictional estate (northwind.example); paste your own to see yours."; };
  ($("cov-input") as HTMLTextAreaElement).onkeydown = (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) run(); };
  $("cov-copy").onclick = async () => {
    try { await navigator.clipboard.writeText(HELP[siem].query); $("cov-copy-status").textContent = "Copied."; } catch { $("cov-copy-status").textContent = "Copy was blocked. Select the query and copy it manually."; }
    setTimeout(() => ($("cov-copy-status").textContent = ""), 3000);
  };
  ($("cov-filter") as HTMLInputElement).oninput = () => { deadShown = 25; renderDead(); };
  $("cov-more").onclick = () => { deadShown += 50; renderDead(); };
  $("cov-nav").onclick = () => download(`atlas-coverage-${siem}-${stamp()}.json`, JSON.stringify(navigatorLayer(), null, 2), "application/json");
  $("cov-md").onclick = () => download(`atlas-coverage-${siem}-${stamp()}.md`, markdown(), "text/markdown");
  $("cov-csv").onclick = () => download(`atlas-dead-detections-${siem}-${stamp()}.csv`, csv(), "text/csv");
  if (($("cov-input") as HTMLTextAreaElement).value.trim()) run();
}).catch(() => { $("cov-status").textContent = "Coverage data is unavailable right now."; });
