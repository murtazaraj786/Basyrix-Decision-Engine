import { arrow } from "../shell.ts";

export const indexPage = () => ({
  title: "Atlas",
  body: `
<section class="hero">
  <h1>Turn MITRE ATT&amp;CK into SOC-ready response guidance.</h1>
  <p class="lead">Search any ATT&amp;CK technique and get D3FEND mappings, investigation steps, containment actions, queries, and Confluence-ready runbook content. Check which detections can actually fire against what your SIEM ingests. Paste a threat report and generate tested detections for Microsoft Sentinel, Splunk, Elastic Security and Sigma from one spec.</p>
  <div class="row">
    <a class="btn btn--primary" href="/attack">Search ATT&amp;CK techniques</a>
    <a class="btn" href="/coverage">Check your coverage</a>
    <a class="btn" href="/detections">Generate detections</a>
  </div>
</section>
<section class="section grid-2">
  <div>
    <h2>What it does</h2>
    <p class="dim">For a given ATT&amp;CK technique, Atlas gives you the D3FEND defensive mapping, concrete investigation steps for Microsoft-centric environments, ready-to-run KQL, and a Confluence-ready runbook block, all served as plain static JSON and Markdown files. The detection generator turns a threat report into Sentinel detections in your browser.</p>
  </div>
  <div>
    <h2>The core loop</h2>
    <p class="loop">ATT&amp;CK technique ${arrow} D3FEND mapping ${arrow} SOC recommendation ${arrow} KQL ${arrow} Confluence export</p>
  </div>
</section>
<section class="section">
  <h2>Example: T1078, Valid Accounts</h2>
  <p class="dim measure">Adversaries may obtain and abuse credentials of existing accounts. Start here to see the full response pack, D3FEND mappings, and static API output for this technique.</p>
  <p style="margin-top:var(--s4)"><a href="/attack/T1078">Open T1078 ${arrow}</a></p>
</section>
<section class="section">
  <h2>Included</h2>
  <ul class="checklist" style="margin-top:var(--s3)">
    <li>Public technique pages with D3FEND mappings</li>
    <li>Practical, Microsoft-focused investigation steps</li>
    <li>KQL, SPL and ES|QL query snippets, each with the data sources it needs</li>
    <li>A coverage check: paste the tables or indexes you ingest and see which detections can fire, which cannot, and the one source that would unlock the most techniques</li>
    <li>Confluence-ready Markdown export</li>
    <li>A static JSON API you can curl directly</li>
    <li>A detection generator that compiles one tested spec to Sentinel (KQL and ARM), Splunk (SPL and savedsearches.conf), Elastic (ES|QL and a Kibana rule) and Sigma, entirely in your browser (needs an account; the rest of Atlas is public)</li>
  </ul>
</section>`,
});
