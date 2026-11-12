import { arrow, esc } from "../shell.ts";
import type { RecommendationPack } from "../../schemas/recommendation-pack.ts";

const ul = (items: string[], tag: "ul" | "ol" = "ul") =>
  `<${tag} class="dim stack" style="gap:var(--s1)">${items.map((i) => `<li>${esc(i)}</li>`).join("")}</${tag}>`;
const h3 = (t: string) => `<h3 style="margin-bottom:var(--s2)">${t}</h3>`;

type Src = { name: string; groups: { any: string[] }[]; resolved: boolean; inferred: boolean };
const SIEM_LABEL: Record<string, string> = { sentinel: "Microsoft Sentinel", splunk: "Splunk", elastic: "Elastic Security" };

/** One line per SIEM: the distinct sources its queries for this technique need. */
function sourcesBlock(sources: Record<string, Src[]>): string {
  const rows = Object.entries(sources).filter(([, qs]) => qs.length).map(([siem, qs]) => {
    const names = new Map<string, number>();
    let unknown = 0;
    for (const q of qs) { if (!q.resolved) unknown++; for (const g of q.groups) { const k = g.any.length > 3 ? `${g.any[0]} (or ${g.any.length - 1} alternatives)` : g.any.join(" or "); names.set(k, (names.get(k) ?? 0) + 1); } }
    const list = [...names].sort((a, b) => b[1] - a[1]).map(([n, c]) => `<code>${esc(n)}</code>${c > 1 ? ` <span class="muted">x${c}</span>` : ""}`).join(", ");
    return `<tr><td>${SIEM_LABEL[siem] ?? esc(siem)}</td><td class="mono" style="font-variant-numeric:tabular-nums">${qs.length}</td><td style="font-size:13px">${list || '<span class="muted">-</span>'}${unknown ? ` <span class="muted">(${unknown} with sources not determinable)</span>` : ""}</td></tr>`;
  });
  if (!rows.length) return '<p class="muted">No detection queries for this technique yet.</p>';
  return `<div class="table-wrap"><table class="table"><thead><tr><th>SIEM</th><th>Detections</th><th>Data sources they need</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
}

export function techniquePage(pack: RecommendationPack, confluenceMd: string, sources: Record<string, Src[]> = {}) {
  const id = pack.technique_id;
  const apiFiles = [`/api/techniques/${id}.json`, `/api/recommendations/${id}.json`, `/api/d3fend/${id}.json`, `/api/mappings/${id}.json`, `/api/confluence/${id}.md`];
  const tabs: [string, string][] = [["overview", "Overview"], ["d3fend", "D3FEND"], ["mapping", "Mapping"], ["recommendations", "Recommendations"], ["confluence", "Confluence export"], ["api", "Static API preview"]];
  const tabBar = tabs.map(([k, label], i) => `<button class="tab" role="tab" id="tab-btn-${k}" aria-controls="tab-${k}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}" data-tab="${k}">${label}</button>`).join("");
  const table = (head: string[], rows: string[][]) => `<div class="table-wrap"><table class="table"><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  return {
    title: `${id}, ${pack.name}`,
    nav: "matrix",
    description: pack.summary,
    scripts: ["/assets/technique.js"],
    body: `
<div class="page-head">
  <p class="kicker">${esc(pack.tactics.join(" / "))}</p>
  <h1>${esc(id)}: ${esc(pack.name)}</h1>
  <p>${esc(pack.summary)}</p>
</div>
<div class="tabs" role="tablist" aria-label="Technique sections">${tabBar}</div>

<section id="tab-overview" role="tabpanel" aria-labelledby="tab-btn-overview" class="stack">
  <p class="measure">${esc(pack.soc_recommendation)}</p>
  <div class="grid-2">
    <div>${h3("Platforms")}<p class="dim">${esc(pack.platforms.join(", "))}</p></div>
    <div>${h3("Priority and status")}<p class="dim">${esc(pack.priority)} / ${esc(pack.status)}</p></div>
  </div>
  <div>${h3("Evidence to collect")}${ul(pack.evidence_to_collect)}</div>
  <div>${h3("Data sources the detections need")}<p class="dim measure" style="margin-bottom:var(--s2)">A detection only fires if its source is ingested. <a href="/coverage">Check these against your estate ${arrow}</a></p>${sourcesBlock(sources)}</div>
  <div>${h3("Take it further")}<p class="dim measure" style="margin-bottom:var(--s3)">Opens the other Basyrix apps with this technique filled in. Nothing runs or sends until you press the button there.</p>
    <div class="row">${handoffs(pack)}</div></div>
</section>

<section id="tab-d3fend" role="tabpanel" aria-labelledby="tab-btn-d3fend" class="stack" hidden>
  ${pack.d3fend_mappings.map((m) => `<div class="card"><p class="mono" style="font-size:12px;color:var(--amber)">${esc(m.id)} / ${esc(m.relationship)}</p><p style="font-weight:600;margin-top:var(--s1)">${esc(m.name)}</p><p class="dim" style="margin-top:var(--s2)">${esc(m.practical_action)}</p><p class="muted" style="font-size:13px;margin-top:var(--s2)">Tooling: ${esc(m.tooling.join(", "))}</p></div>`).join("")}
</section>

<section id="tab-mapping" role="tabpanel" aria-labelledby="tab-btn-mapping" class="stack" hidden>
  ${table(["ATT&amp;CK technique", "D3FEND technique", "Practical SOC action", "Tooling"], pack.d3fend_mappings.map((m) => [`${esc(id)} ${esc(pack.name)}`, esc(m.name), esc(m.practical_action), esc(m.tooling.join(", "))]))}
  <p class="loop">${esc(id)} ${esc(pack.name)} ${arrow} D3FEND ${arrow} SOC action</p>
</section>

<section id="tab-recommendations" role="tabpanel" aria-labelledby="tab-btn-recommendations" class="stack stack--lg" hidden>
  <div>${h3("Investigation steps, Microsoft")}${ul(pack.investigation_steps.microsoft, "ol")}</div>
  <div>${h3("Investigation steps, generic")}${ul(pack.investigation_steps.generic, "ol")}</div>
  <div>${h3("Response actions")}${table(["Action", "Risk", "Automation safe", "Approval required"], pack.response_actions.map((a) => [esc(a.name), esc(a.risk), a.automation_safe ? "Yes" : "No", a.approval_required ? "Yes" : "No"]))}</div>
  <div>${h3("KQL")}<div class="stack">${pack.queries.kql.map((q) => `<div><p class="dim" style="font-size:14px">${esc(q.name)}</p><pre class="code code--cyan" style="margin-top:var(--s1)">${esc(q.query.trim())}</pre></div>`).join("") || '<p class="muted">No query for this technique yet.</p>'}</div></div>
  <div class="grid-2">
    <div>${h3("Escalation criteria")}${ul(pack.escalation_criteria)}</div>
    <div>${h3("False positive considerations")}${ul(pack.false_positive_considerations)}</div>
  </div>
</section>

<section id="tab-confluence" role="tabpanel" aria-labelledby="tab-btn-confluence" class="stack" hidden>
  <div class="row">
    <button class="btn btn--sm" id="copy-md-btn" type="button">Copy Markdown</button>
    <a class="btn btn--sm" href="/api/confluence/${esc(id)}.md">View Markdown</a>
    <a class="btn btn--sm" href="/api/confluence/${esc(id)}.md" download>Download Markdown</a>
    <button class="btn btn--sm" id="copy-api-url-btn" type="button" data-url="/api/confluence/${esc(id)}.md">Copy API URL</button>
    <span id="copy-status" class="status-line" role="status" aria-live="polite"></span>
  </div>
  <pre id="confluence-md" class="code code--tall">${esc(confluenceMd)}</pre>
</section>

<section id="tab-api" role="tabpanel" aria-labelledby="tab-btn-api" class="stack" hidden>
  <ul class="api-list">${apiFiles.map((f) => `<li><a href="${f}">${f}</a></li>`).join("")}</ul>
  <p class="dim">Example:</p>
  <pre class="code">curl https://atlas.basyrix.com/api/recommendations/${esc(id)}.json</pre>
  <p class="dim">Response:</p>
  <pre class="code code--tall">${esc(JSON.stringify(pack, null, 2))}</pre>
</section>`,
  };
}

/** Cross-app hand-offs (CLAUDE.md "Hand-offs between apps"): URL parameters only, never auto-run. */
function handoffs(p: RecommendationPack): string {
  const id = p.technique_id, url = `https://atlas.basyrix.com/attack/${id}`;
  const q = `We may be seeing ${id} ${p.name} (${p.tactics.join(", ")}). Atlas recommends: ${p.soc_recommendation.trim()} Which of these response actions should we take first, what needs approval, and what would make you escalate?`;
  const payload = JSON.stringify({
    technique_id: id, technique: p.name, atlas: url,
    automation_safe: p.response_actions.filter((a) => a.automation_safe && !a.approval_required).map((a) => a.name),
    approval_required: p.response_actions.filter((a) => a.approval_required).map((a) => a.name),
  });
  const body = `${id} ${p.name}\n\n${p.summary.trim()}\n\nRecommended response: ${p.soc_recommendation.trim()}\n\nFull runbook: ${url}\n`;
  const link = (href: string, label: string) => `<a class="btn btn--sm" href="${esc(href)}">${label}</a>`;
  return [
    link(`https://council.basyrix.com/?q=${encodeURIComponent(q)}`, "Ask Council"),
    link(`https://auto.basyrix.com/?name=${encodeURIComponent(`Respond to ${id} ${p.name}`)}&payload=${encodeURIComponent(payload)}`, "Build a response workflow"),
    link(`https://mail.basyrix.com/?compose=1&subject=${encodeURIComponent(`Runbook: ${id} ${p.name}`)}&body=${encodeURIComponent(body)}`, "Share the runbook by mail"),
  ].join("");
}
