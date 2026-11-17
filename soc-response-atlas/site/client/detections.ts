import { setupAtlasDeployment } from "./atlas-deploy.ts";
import { extractIocs, isPublicIPv4, refang } from "../../engine/ioc.ts";
import { generateFromReport, type EngineData, type Generated, type RuleResult } from "../../engine/generate.ts";
import { BACKENDS, SIEM_LABEL, viewFor } from "../../engine/registry.ts";
import { IOC_TYPES, makeBundle, parseBundle, type SavedReport } from "../../engine/report-bundle.ts";
import { deleteReport, listReports, putReport } from "./report-store.ts";
import type { Ioc, ThreatReport } from "../../schemas/threat-intel.ts";

type Technique = { technique_id: string; name: string; tactics: string[] };
const data = JSON.parse(document.getElementById("engine-data")!.textContent!) as EngineData & { techniques: Technique[] };

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls = "", text = ""): HTMLElementTagNameMap[K] {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text) n.textContent = text;
  return n;
}
const pill = (text: string, kind = "") => el("span", `pill ${kind}`.trim(), text);
const say = (id: string, msg: string) => { $(id).textContent = msg; };

interface Row { include: boolean; type: Ioc["type"]; value: string; confidence: Ioc["confidence"]; valid_until: string; context?: string; technique_id?: string }
interface Ttp { technique_id: string; behaviour: string }
const state = { id: newId(), rows: [] as Row[], ttps: [] as Ttp[], last: null as Generated | null };

function newId(): string {
  const b = crypto.getRandomValues(new Uint8Array(3));
  return `RPT-${new Date().toISOString().slice(0, 10).replaceAll("-", "")}-${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("").toUpperCase()}`;
}
const today = () => new Date().toISOString().slice(0, 10);

// ---------- form <-> report ----------
const val = (id: string) => ($(id) as HTMLInputElement).value.trim();
function currentReport(): ThreatReport {
  const url = val("r-url");
  return {
    id: state.id, title: val("r-title") || "Untitled report", published: val("r-published") || today(),
    ...(url && /^https?:\/\//i.test(url) ? { url } : {}),
    ...(val("r-actor") ? { actor: val("r-actor") } : {}),
    tlp: val("r-tlp") as ThreatReport["tlp"], reviewed: true, sample: false, summary: "",
    iocs: state.rows.filter((r) => r.include && r.value).map((r) => ({
      type: r.type, value: r.value, confidence: r.confidence,
      ...(r.context ? { context: r.context } : {}), ...(r.technique_id ? { technique_id: r.technique_id } : {}),
      ...(r.valid_until ? { valid_until: r.valid_until } : {}),
    })),
    ttps: state.ttps.map((t) => ({ technique_id: t.technique_id, behaviour: t.behaviour })),
  };
}
function loadReport(r: ThreatReport) {
  state.id = r.id;
  ($("r-title") as HTMLInputElement).value = r.title;
  ($("r-published") as HTMLInputElement).value = r.published;
  ($("r-url") as HTMLInputElement).value = r.url ?? "";
  ($("r-actor") as HTMLInputElement).value = r.actor ?? "";
  ($("r-tlp") as HTMLSelectElement).value = r.tlp;
  state.rows = r.iocs.map((i) => ({ include: true, type: i.type, value: i.value, confidence: i.confidence, valid_until: i.valid_until ?? "", context: i.context, technique_id: i.technique_id }));
  state.ttps = r.ttps.map((t) => ({ technique_id: t.technique_id, behaviour: t.behaviour }));
  reveal(); renderIocs(); renderTtps(); schedule();
}
function reveal() { for (const id of ["step-iocs", "step-ttps", "step-output"]) $(id).hidden = false; }

// ---------- step 2: indicators ----------
const UNSUPPORTED = new Set(["url", "email"]);
function renderIocs() {
  const body = $("ioc-body");
  body.replaceChildren();
  state.rows.forEach((row, i) => {
    const tr = el("tr");
    const inc = el("input"); inc.type = "checkbox"; inc.checked = row.include; inc.setAttribute("aria-label", `Include ${row.value}`);
    inc.onchange = () => { row.include = inc.checked; summarize(); schedule(); };
    const valueInput = el("input", "input input--sm mono"); valueInput.value = row.value; valueInput.setAttribute("aria-label", "Indicator value");
    valueInput.onchange = () => { row.value = refang(valueInput.value.trim()); valueInput.value = row.value; summarize(); schedule(); };
    const conf = el("select", "select select--sm");
    for (const c of ["low", "medium", "high"]) { const o = el("option", "", c); o.value = c; conf.append(o); }
    conf.value = row.confidence; conf.setAttribute("aria-label", "Confidence");
    conf.onchange = () => { row.confidence = conf.value as Row["confidence"]; schedule(); };
    const until = el("input", "input input--sm"); until.type = "date"; until.value = row.valid_until; until.setAttribute("aria-label", "Valid until");
    until.onchange = () => { row.valid_until = until.value; schedule(); };
    const rm = el("button", "btn btn--sm", "Remove"); rm.type = "button"; rm.setAttribute("aria-label", `Remove ${row.value}`);
    rm.onclick = () => { state.rows.splice(i, 1); renderIocs(); schedule(); };
    const cells = [inc, UNSUPPORTED.has(row.type) ? pill(`${row.type} (report only)`, "pill--warn") : pill(row.type), valueInput, conf, until, rm];
    for (const c of cells) { const td = el("td"); td.append(c); tr.append(td); }
    body.append(tr);
  });
  summarize();
}
function summarize() {
  const on = state.rows.filter((r) => r.include);
  const skipped = on.filter((r) => UNSUPPORTED.has(r.type)).length;
  say("ioc-summary", `${on.length} of ${state.rows.length} indicators included${skipped ? `, ${skipped} cannot be compiled yet (kept in the report only)` : ""}.`);
}
function addIoc() {
  const type = ($("ioc-type") as HTMLSelectElement).value as Ioc["type"];
  let value = refang(($("ioc-value") as HTMLInputElement).value.trim());
  if (!value) return say("ioc-status", "Enter an indicator first.");
  if (type !== "url" && type !== "email") value = value.toLowerCase();
  if (type === "ip" && !isPublicIPv4(value)) return say("ioc-status", "That is not a public IPv4 address.");
  if (type === "sha256" && !/^[a-f0-9]{64}$/.test(value)) return say("ioc-status", "A SHA-256 is 64 hex characters.");
  if (type === "sha1" && !/^[a-f0-9]{40}$/.test(value)) return say("ioc-status", "A SHA-1 is 40 hex characters.");
  if (type === "md5" && !/^[a-f0-9]{32}$/.test(value)) return say("ioc-status", "An MD5 is 32 hex characters.");
  if (state.rows.some((r) => r.type === type && r.value === value)) return say("ioc-status", "Already in the list.");
  state.rows.push({ include: true, type, value, confidence: "medium", valid_until: "" });
  ($("ioc-value") as HTMLInputElement).value = ""; say("ioc-status", "");
  renderIocs(); schedule();
}

// ---------- step 3: techniques ----------
function renderTtps() {
  const list = $("ttp-list");
  list.replaceChildren();
  state.ttps.forEach((t, i) => {
    const pack = data.packs[t.technique_id];
    const card = el("div", "ttp");
    const head = el("div", "row");
    const name = el("a", "", `${t.technique_id} ${pack?.name ?? ""}`.trim()); name.href = `/attack/${t.technique_id}`; name.style.fontWeight = "600";
    const covered = data.authored[t.technique_id] ?? [];
    head.append(name, covered.length ? pill(`Authored: ${covered.map((c) => c.id).join(", ")}`, "pill--ok") : pill("No authored detection yet", "pill--warn"));
    const rm = el("button", "btn btn--sm", "Remove"); rm.type = "button"; rm.style.marginLeft = "auto";
    rm.onclick = () => { state.ttps.splice(i, 1); renderTtps(); schedule(); };
    head.append(rm);
    const ta = el("textarea", "textarea"); ta.style.minHeight = "64px"; ta.style.fontFamily = "var(--font-sans)"; ta.value = t.behaviour;
    ta.placeholder = "What the report says the actor did with this technique"; ta.setAttribute("aria-label", `Behaviour for ${t.technique_id}`);
    ta.oninput = () => { t.behaviour = ta.value; schedule(); };
    card.append(head, ta); list.append(card);
  });
}
function searchTechniques() {
  const q = ($("ttp-search") as HTMLInputElement).value.trim().toLowerCase();
  const box = $("ttp-results");
  box.replaceChildren();
  box.hidden = !q;
  if (!q) return;
  const have = new Set(state.ttps.map((t) => t.technique_id));
  const hits = data.techniques.filter((t) => !have.has(t.technique_id) && (t.technique_id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q) || t.tactics.join(" ").toLowerCase().includes(q))).slice(0, 8);
  if (!hits.length) { box.append(el("p", "muted", "No matching technique.")); return; }
  for (const h of hits) {
    const b = el("button"); b.type = "button";
    b.append(el("span", "mono", h.technique_id), el("span", "", h.name), el("span", "muted", h.tactics.join(", ")));
    b.onclick = () => { state.ttps.push({ technique_id: h.technique_id, behaviour: "" }); ($("ttp-search") as HTMLInputElement).value = ""; searchTechniques(); renderTtps(); schedule(); };
    box.append(b);
  }
}

// ---------- step 4: generation ----------
// Target SIEM: one picker for every card (Hick's law), remembered in this browser only.
let siem = "sentinel";
try { const v = localStorage.getItem("atlas.siem"); if (v && BACKENDS.some((b) => b.id === v)) siem = v; } catch { /* storage blocked */ }
function renderSiemPicker() {
  const box = $("siem-pick"); box.replaceChildren();
  for (const b of BACKENDS) {
    const btn = el("button", "seg__btn", SIEM_LABEL[b.id]); btn.type = "button"; btn.setAttribute("aria-pressed", String(b.id === siem));
    btn.onclick = () => { siem = b.id; try { localStorage.setItem("atlas.siem", siem); } catch { /* storage blocked */ } renderSiemPicker(); if (state.last) renderOutput(state.last); };
    box.append(btn);
  }
}
let timer = 0;
let seq = 0;
function schedule() {
  say("gen-status", "Generating...");
  clearTimeout(timer);
  timer = window.setTimeout(generate, 200);
}
async function generate() {
  const mine = ++seq;
  try {
    const out = await generateFromReport(currentReport(), data, location.origin);
    if (mine !== seq) return;
    state.last = out;
    renderOutput(out);
    const n = (b: string) => out.rules.filter((r) => r.outputs[b]).length;
    say("gen-status", `${out.rules.length} rule${out.rules.length === 1 ? "" : "s"} generated: ${BACKENDS.map((b) => `${n(b.id)} ${SIEM_LABEL[b.id]}`).join(", ")}.`);
  } catch (e) {
    if (mine === seq) say("gen-status", `Generation failed: ${(e as Error).message}`);
  }
}
function download(name: string, text: string, type: string) {
  const a = el("a"); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name;
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
async function copy(text: string, statusEl: HTMLElement) {
  try { await navigator.clipboard.writeText(text); statusEl.textContent = "Copied."; }
  catch { statusEl.textContent = "Copy was blocked. Select the text and copy it manually."; }
  setTimeout(() => (statusEl.textContent = ""), 3000);
}
function ruleCard(r: RuleResult): HTMLElement {
  const card = el("article", "card card--flush");
  const head = el("div", "card__head");
  const passed = r.tests.filter((t) => t.pass).length;
  head.append(el("h3", "card__title", r.title), pill(r.id), pill(r.technique_id), pill(r.severity, r.severity === "high" ? "pill--bad" : "pill--warn"),
    r.tests.length ? pill(`${passed}/${r.tests.length} tests pass`, passed === r.tests.length ? "pill--ok" : "pill--bad") : pill("not tested", "pill--bad"));
  card.append(head);
  if (r.problems.length) {
    const n = el("div", "card__body"); const ul = el("ul", "dim");
    r.problems.forEach((p) => ul.append(el("li", "", p))); n.append(el("p", "pill pill--bad", "Cannot be generated"), ul); card.append(n); return card;
  }
  const views: [string, string, string, string][] = [["Pseudo-code", r.pseudo, `${r.id}.txt`, "text/plain"]];
  const target = r.outputs[siem];
  if (target) for (const [name, content] of Object.entries(target.files)) { const [, label, type] = viewFor(name); views.push([label, content, name, type]); }
  const parity = el("div", "row parity"); parity.setAttribute("aria-label", "Compiles for");
  for (const b of BACKENDS) {
    const okB = !!r.outputs[b.id];
    const p = pill(`${okB ? "\u2713" : "\u2715"} ${SIEM_LABEL[b.id]}`, okB ? "pill--ok" : "pill--warn");
    if (!okB && r.unsupported[b.id]) p.title = r.unsupported[b.id];
    parity.append(p);
  }
  card.append(parity);
  const tabs = el("div", "tabs tabs--inline"); tabs.setAttribute("role", "tablist");
  const pre = el("pre", "code code--tall"); pre.tabIndex = 0;
  const statusEl = el("span", "status-line"); statusEl.setAttribute("role", "status");
  let cur = views[0];
  const buttons = views.map((v) => {
    const b = el("button", "tab", v[0]); b.type = "button"; b.setAttribute("role", "tab");
    b.onclick = () => { cur = v; pre.textContent = v[1]; buttons.forEach((x) => x.setAttribute("aria-selected", String(x === b))); };
    return b;
  });
  buttons.forEach((b, i) => b.setAttribute("aria-selected", String(i === 0)));
  tabs.append(...buttons); pre.textContent = cur[1];
  const actions = el("div", "row"); actions.style.marginTop = "var(--s3)";
  const cp = el("button", "btn btn--sm", "Copy"); cp.type = "button"; cp.onclick = () => copy(cur[1], statusEl);
  const dl = el("button", "btn btn--sm", "Download selected file"); dl.type = "button"; dl.onclick = () => download(cur[2], cur[1], cur[3]);
  actions.append(cp, dl, statusEl);
  const body = el("div", "card__body"); body.append(pre, actions);
  if (r.unsupported[siem]) body.append(el("p", "notice notice--warn", `Not compiled for ${SIEM_LABEL[siem]}: ${r.unsupported[siem]}. Atlas does not emit a rule it cannot express faithfully.`));
  for (const w of target?.warnings ?? []) body.append(el("p", "muted", w));
  card.append(tabs, body);
  return card;
}
const deployment = setupAtlasDeployment(() => state.last?.rules.flatMap(r => Object.entries(r.outputs.sentinel?.files ?? {}).filter(([name]) => name.endsWith(".json")).map(([, content]) => JSON.parse(content))) ?? []);
function renderOutput(out: Generated) {
  deployment.invalidate();
  const rules = $("rules"); rules.replaceChildren(...out.rules.map(ruleCard));
  if (!out.rules.length) rules.append(el("p", "muted", "No rules yet. Include at least one IP, domain or hash indicator. Hash indicators also need a technique, either on the indicator or from the techniques you add."));
  const notes = $("notes"); notes.replaceChildren(); notes.hidden = !out.notes.length;
  if (out.notes.length) { const ul = el("ul", "dim"); out.notes.forEach((n) => ul.append(el("li", "", n))); notes.append(el("p", "label", "Notes"), ul); }
  const cov = $("coverage"); cov.replaceChildren(); cov.hidden = !out.coverage.length;
  if (out.coverage.length) {
    cov.append(el("h3", "", "Technique coverage"));
    const ul = el("ul", "stack"); ul.style.gap = "var(--s2)"; ul.style.listStyle = "none"; ul.style.padding = "0";
    for (const c of out.coverage) {
      const li = el("li", "row"); const a = el("a", "", `${c.technique_id} ${c.name}`); a.href = `/attack/${c.technique_id}`;
      li.append(a, c.gap ? pill("Gap: author a detection for this behaviour", "pill--warn") : pill(`Covered by ${c.covered_by.map((x) => x.id).join(", ")}`, "pill--ok"));
      ul.append(li);
    }
    cov.append(ul);
  }
  ($("btn-bundle") as HTMLButtonElement).disabled = !out.rules.some((r) => Object.keys(r.outputs).length);
}

// ---------- saved reports ----------
async function renderSaved() {
  const box = $("saved-list"); box.replaceChildren();
  let items: SavedReport[] = [];
  try { items = await listReports(); } catch { say("saved-status", "Saving is unavailable in this browser session (private mode or blocked storage). Use Export to keep a copy."); return; }
  if (!items.length) { box.append(el("p", "muted", "No saved reports yet.")); return; }
  for (const s of items) {
    const row = el("div", "ttp"); const top = el("div", "row");
    top.append(el("strong", "", s.report.title), pill(s.report.tlp), pill(`${s.report.iocs.length} indicators`), el("span", "muted", new Date(s.savedAt).toLocaleString()));
    const open = el("button", "btn btn--sm", "Open"); open.type = "button"; open.style.marginLeft = "auto";
    open.onclick = () => { loadReport(s.report); say("saved-status", `Opened "${s.report.title}".`); window.scrollTo({ top: 0, behavior: "smooth" }); };
    const del = el("button", "btn btn--sm", "Delete"); del.type = "button";
    del.onclick = async () => { if (!confirm(`Delete "${s.report.title}" from this browser?`)) return; await deleteReport(s.id); say("saved-status", "Deleted."); renderSaved(); };
    top.append(open, del); row.append(top); box.append(row);
  }
}
async function saveCurrent() {
  const r = currentReport();
  try { await putReport({ id: r.id, savedAt: new Date().toISOString(), report: r }); say("saved-status", `Saved "${r.title}" in this browser.`); renderSaved(); }
  catch { say("saved-status", "Could not save in this browser. Use Export to keep a copy."); }
}
async function exportAll() {
  try {
    const all = await listReports();
    if (!all.length) return say("saved-status", "Nothing saved yet.");
    download(`atlas-reports-${today()}.json`, JSON.stringify(makeBundle(all), null, 2), "application/json");
    say("saved-status", `Exported ${all.length} report${all.length === 1 ? "" : "s"}.`);
  } catch { say("saved-status", "Could not read saved reports from this browser."); }
}
async function importFile(file: File) {
  const parsed = parseBundle(await file.text());
  if (!parsed.ok) return say("saved-status", parsed.error);
  try {
    for (const r of parsed.reports) await putReport(r);
    say("saved-status", `Imported ${parsed.reports.length} report${parsed.reports.length === 1 ? "" : "s"}${parsed.skipped ? `, skipped ${parsed.skipped} invalid` : ""}.`);
    renderSaved();
  } catch { say("saved-status", "Could not save the imported reports in this browser."); }
}

// ---------- wiring ----------
const SAMPLE = `Sample campaign write-up (synthetic data for demonstration only).
A phishing email delivered invoice.docm. The macro launched PowerShell from WINWORD.EXE, which downloaded a loader from hxxp://cdn-sync[.]sample-actor[.]test/a/b.bin hosted at 203[.]0[.]113[.]45.
The loader then beaconed to 198.51.100.77 and the domain cdn-sync[.]sample-actor[.]test.
Dropper SHA256: bc9678982664da7f3562d5da213f2ee7a76bc72cbfb374e9c68e7c5da7e10200
An internal host 10.1.2.3 appears in the logs. See attack.mitre.org for technique details.`;

function extract() {
  const text = ($("r-text") as HTMLTextAreaElement).value;
  if (!text.trim()) return say("extract-status", "Paste some text first.");
  const found = extractIocs(text);
  state.id = newId();
  state.rows = found.map((i) => ({ include: true, type: i.type, value: i.value, confidence: i.confidence, valid_until: "" }));
  state.ttps = [];
  say("extract-status", found.length ? `Found ${found.length} indicator${found.length === 1 ? "" : "s"}. Review them below.` : "No indicators found. You can add them by hand below.");
  reveal(); renderIocs(); renderTtps(); schedule();
}

($("r-published") as HTMLInputElement).value = today();
$("btn-extract").onclick = extract;
$("btn-sample").onclick = () => {
  ($("r-title") as HTMLInputElement).value = "Sample campaign, macro dropper to staged loader";
  ($("r-actor") as HTMLInputElement).value = "SAMPLE-ACTOR";
  ($("r-tlp") as HTMLSelectElement).value = "CLEAR";
  ($("r-text") as HTMLTextAreaElement).value = SAMPLE;
  extract();
  for (const id of ["T1566", "T1059", "T1105"]) if (data.packs[id]) state.ttps.push({ technique_id: id, behaviour: "" });
  renderTtps(); schedule();
};
$("btn-add-ioc").onclick = addIoc;
($("ioc-value") as HTMLInputElement).onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); addIoc(); } };
($("ttp-search") as HTMLInputElement).oninput = searchTechniques;
for (const id of ["r-title", "r-published", "r-url", "r-actor", "r-tlp"]) $(id).addEventListener("change", schedule);
$("btn-bundle").onclick = () => {
  if (!state.last) return;
  const rep = currentReport();
  download(`${rep.id}-detections.json`, JSON.stringify({ report: rep, rules: state.last.rules.filter((r) => Object.keys(r.outputs).length).map((r) => ({ id: r.id, title: r.title, technique_id: r.technique_id, pseudo: r.pseudo, tests: r.tests, siems: Object.fromEntries(Object.entries(r.outputs).map(([k, v]) => [k, v.files])), not_expressible: r.unsupported })) }, null, 2), "application/json");
};
$("btn-save").onclick = saveCurrent;
$("btn-export").onclick = exportAll;
const fileInput = $("file-import") as HTMLInputElement;
$("btn-import").onclick = () => fileInput.click();
fileInput.onchange = () => { const f = fileInput.files?.[0]; if (f) importFile(f); fileInput.value = ""; };
IOC_TYPES.forEach((t) => { const o = el("option", "", t); o.value = t; $("ioc-type").append(o); });
renderSiemPicker();
renderSaved();
