import { arrow } from "../shell.ts";

export const docsPage = (c: { sentinel: number; elastic: number; neither: number; total: number }) => ({
  title: "Docs",
  nav: "docs",
  description: "How the Atlas static API and detection generator work.",
  body: `
<div class="page-head">
  <h1>Docs</h1>
  <p>Atlas has no backend and no database. Every technique's data is generated at build time from a YAML source pack into plain static JSON and Markdown files under <code>/api</code>. The site calls the exact same files an external caller can <code>curl</code> directly.</p>
</div>
<div class="stack stack--lg">
<section class="stack">
  <h2>Available files, per technique</h2>
  <ul class="api-list">
    <li>/api/index.json: list of every technique with a recommendation pack</li>
    <li>/api/matrix-enterprise.json: the full 15-tactic ATT&amp;CK matrix with coverage status</li>
    <li>/api/search-index.json: flattened technique list used to power client-side search</li>
    <li>/api/techniques/{id}.json: technique metadata (name, tactics, platforms, summary)</li>
    <li>/api/recommendations/{id}.json: the full SOC response pack</li>
    <li>/api/d3fend/{id}.json: D3FEND defensive mappings only</li>
    <li>/api/mappings/{id}.json: ATT&amp;CK ${arrow} D3FEND ${arrow} SOC action mapping table</li>
    <li>/api/confluence/{id}.md: Confluence-ready runbook Markdown</li>
    <li>/api/coverage.json: every distinct detection query per SIEM and the data sources it needs (powers <a href="/coverage">Coverage</a>)</li>
    <li>/api/detections/index.json: compiled detections per SIEM (Sentinel KQL and ARM, Splunk SPL and savedsearches.conf, Elastic ES|QL and Kibana rule, Sigma), with pseudo-code and test results (needs an account)</li>
  </ul>
  <pre class="code">curl https://atlas.basyrix.com/api/recommendations/T1078.json
curl https://atlas.basyrix.com/api/confluence/T1078.md</pre>
</section>
<section class="stack">
  <h2>Confluence export</h2>
  <p class="dim measure">Each technique's Confluence Export tab has Copy, View and Download buttons for the generated Markdown. Paste it into a Confluence page: headings, tables and the KQL code block carry over cleanly.</p>
</section>
<section class="stack">
  <h2>Detection generator</h2>
  <p class="dim measure">The <a href="/detections">detection generator</a> takes a blog post, advisory or IOC list, extracts indicators, and lets you review them and attach ATT&amp;CK techniques. It then generates tested detections from one spec for Microsoft Sentinel, Splunk, Elastic Security and Sigma (which converts to most other SIEMs). When a SIEM cannot express a rule faithfully, the rule is not emitted for that SIEM and the reason is shown. It runs entirely in your browser: nothing you paste is uploaded. Browsing Atlas is public, but the generator and the <code>/api/detections</code> files need an account: create one from the sign-in page and an admin approves it. Saved reports are stored in this browser only, and can be exported and imported as a file. Generated rules are disabled by default; validate them in a workspace you own before enabling.</p>
</section>
<section class="stack">
  <h2>Coverage</h2>
  <p class="dim measure"><a href="/coverage">Coverage</a> checks every Atlas detection query against the tables, indexes or data streams you paste, in your browser. Each query is marked can fire, likely (sources inferred from an Elastic event category), cannot fire (a named table or index is missing) or unknown (sources not determinable, or a Sentinel parser function you have not listed). It ranks the single data sources that would bring the most techniques back and exports an ATT&amp;CK Navigator layer. Source extraction is static and conservative: it never reports a query as covered when it cannot tell.</p>
</section>
<section class="stack">
  <h2>What's covered</h2>
  <p class="dim measure">The matrix is the real MITRE ATT&amp;CK Enterprise catalog: all 15 tactics and ${c.total} top-level techniques, imported from MITRE's own STIX data (<code>scripts/import-mitre.ts</code>). Every technique has a recommendation pack, at two depths shown as different tile colors:</p>
  <ul class="dim measure">
    <li><strong style="color:var(--status-complete-text)">Complete</strong>: real investigation steps and response actions.</li>
    <li><strong style="color:var(--amber)">Draft</strong>: generated. The real MITRE description and D3FEND mappings are fetched per technique, but investigation steps and escalation criteria are templated rather than documented.</li>
  </ul>
  <p class="dim measure">KQL and ES|QL are not gated behind that split: ${c.sentinel} packs have real Sentinel detection rules and ${c.elastic} have real Elastic detection rules (from Microsoft's official Azure-Sentinel Detections, the community reprise99/Sentinel-Queries repo, and Elastic's official detection-rules repo). ${c.neither} techniques had no match in either source and keep a generic placeholder query.</p>
</section>
</div>`,
});
