import { esc } from "../shell.ts";
import type { MatrixTactic } from "../data.ts";

export function matrixPage(tactics: MatrixTactic[]) {
  const total = tactics.reduce((n, t) => n + t.techniques.length, 0);
  const cols = tactics.map((t) => `
    <div class="matrix__col">
      <h2>${esc(t.name)}</h2>
      <div class="matrix__list">${t.techniques.map((q) => {
        const status = q.status === "purple" ? "complete" : q.status === "amber" ? "draft" : "none";
        const inner = `<span class="tile__id">${esc(q.technique_id)}</span><span class="tile__name">${esc(q.name)}</span>`;
        const attrs = `data-technique-id="${esc(q.technique_id)}" data-status="${status}"${q.priority === "high" ? ' data-priority="high"' : ""}`;
        return q.has_recommendation
          ? `<a class="tile" href="/attack/${esc(q.technique_id)}" ${attrs}>${inner}</a>`
          : `<div class="tile" ${attrs}>${inner}</div>`;
      }).join("")}</div>
    </div>`).join("");
  return {
    title: "ATT&CK Matrix",
    nav: "matrix",
    description: "Browse the MITRE ATT&CK Enterprise matrix with SOC response coverage indicators.",
    scripts: ["/assets/matrix.js"],
    body: `
<div class="page-head">
  <h1>ATT&amp;CK Enterprise matrix</h1>
  <p>All ${tactics.length} MITRE ATT&amp;CK Enterprise tactics and ${total} top-level techniques. Each tile shows how deep the SOC recommendation is. See the <a href="/docs">docs</a> for what is covered.</p>
</div>
<div class="field" style="max-width:560px;margin-bottom:var(--s4)">
  <label for="matrix-search">Search techniques</label>
  <input id="matrix-search" class="input" type="search" placeholder="Technique ID, name, tactic, platform, tooling" autocomplete="off">
  <p id="matrix-search-count" class="status-line" role="status" aria-live="polite"></p>
</div>
<div class="legend">
  <span><span class="dot"></span>ATT&amp;CK metadata only</span>
  <span><span class="dot dot--draft"></span>D3FEND-mapped, generated guidance</span>
  <span><span class="dot dot--complete"></span>Documented recommendation and Confluence export</span>
  <span><span class="dot dot--high"></span>High priority</span>
</div>
<div class="matrix-scroll"><div class="matrix">${cols}</div></div>`,
  };
}
