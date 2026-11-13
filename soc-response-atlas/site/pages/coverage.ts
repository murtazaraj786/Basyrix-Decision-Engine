const num = (n: number, title: string, id: string) => `<div class="step__head"><span class="step__num" aria-hidden="true">${n}</span><h2 id="${id}">${title}</h2></div>`;

export function coveragePage(stats: { sentinel: number; splunk: number; elastic: number; techniques: number }) {
  return {
    title: "Coverage",
    nav: "coverage",
    description: "Paste the tables or indexes your SIEM ingests and see which ATT&CK detections can fire, which cannot, and the one data source that would unlock the most.",
    scripts: ["/assets/coverage.js"],
    body: `
<div class="page-head">
  <h1>Which detections can fire in your estate</h1>
  <p>A detection that queries a table you do not ingest validates, runs without error and returns zero rows forever. Paste what your SIEM actually ingests and Atlas checks every one of its ${stats.sentinel + stats.splunk + stats.elastic} detection queries against it: which can fire, which cannot, and which single data source would bring the most ATT&amp;CK techniques back to life. It runs in this browser; your inventory is never uploaded.</p>
</div>
<div class="steps">
  <section class="card" aria-labelledby="c1">
    ${num(1, "Pick your SIEM", "c1")}
    <div id="cov-siem" class="seg" role="group" aria-label="SIEM"></div>
    <p id="cov-siem-note" class="dim measure" style="margin-top:var(--s3)"></p>
  </section>

  <section class="card" aria-labelledby="c2">
    ${num(2, "List what it ingests", "c2")}
    <p class="dim measure" style="margin-bottom:var(--s3)">Run this, then paste the result below. CSV, TSV, a JSON response or one name per line all work; headers and counts are ignored.</p>
    <pre id="cov-helper" class="code"></pre>
    <div class="row" style="margin-top:var(--s3)">
      <button id="cov-copy" class="btn btn--sm" type="button">Copy query</button>
      <span id="cov-copy-status" class="status-line" role="status" aria-live="polite"></span>
    </div>
    <div class="field" style="margin-top:var(--s4)">
      <label for="cov-input">Tables, indexes or data streams</label>
      <textarea id="cov-input" class="textarea" spellcheck="false" placeholder="SecurityEvent&#10;SigninLogs&#10;DeviceProcessEvents"></textarea>
    </div>
    <label id="cov-asim-wrap" class="check" style="margin-top:var(--s3)"><input id="cov-asim" type="checkbox"> ASIM parsers are deployed in this workspace (imProcessCreate, _Im_WebSession and the rest)</label>
    <div class="row" style="margin-top:var(--s4)">
      <button id="cov-run" class="btn btn--primary" type="button">Check coverage</button>
      <button id="cov-sample" class="btn" type="button">Try a sample estate</button>
      <span id="cov-status" class="status-line" role="status" aria-live="polite"></span>
    </div>
  </section>

  <section id="cov-results" aria-labelledby="c3" hidden>
    ${num(3, "What can fire", "c3")}
    <div id="cov-tiles" class="stat-row"></div>

    <section class="card" style="margin-top:var(--s4)" aria-labelledby="c-next">
      <h3 id="c-next">Onboard next</h3>
      <p class="dim measure" style="margin:var(--s1) 0 var(--s3)">Each row is one data source that, on its own, turns detections that cannot fire today into ones that can. Ranked by the ATT&amp;CK techniques it brings back, high-priority techniques counted three times.</p>
      <div id="cov-next"></div>
    </section>

    <section class="section" aria-labelledby="c-matrix">
      <div class="row" style="justify-content:space-between;align-items:flex-end;margin-bottom:var(--s3)">
        <h3 id="c-matrix">Your matrix</h3>
        <div class="row">
          <button id="cov-nav" class="btn btn--sm" type="button">Download ATT&amp;CK Navigator layer</button>
          <button id="cov-md" class="btn btn--sm" type="button">Download report (Markdown)</button>
          <button id="cov-csv" class="btn btn--sm" type="button">Download dead detections (CSV)</button>
        </div>
      </div>
      <div class="legend">
        <span><span class="dot dot--fires"></span>At least one detection can fire</span>
        <span><span class="dot dot--likely"></span>Likely: sources inferred</span>
        <span><span class="dot dot--unknown"></span>Sources could not be determined</span>
        <span><span class="dot dot--cannot"></span>Detections exist, none can fire</span>
        <span><span class="dot"></span>No detection for this SIEM yet</span>
      </div>
      <div class="matrix-scroll"><div id="cov-matrix" class="matrix"></div></div>
    </section>

    <section class="card" aria-labelledby="c-dead">
      <h3 id="c-dead">Detections that cannot fire</h3>
      <p class="dim measure" style="margin:var(--s1) 0 var(--s3)">Every query here names a table or index your inventory does not have, so it returns zero rows however long it runs. Onboard the source or retire the rule; leaving it enabled hides a gap behind a green status.</p>
      <div class="field" style="max-width:400px;margin-bottom:var(--s3)"><label for="cov-filter">Filter</label><input id="cov-filter" class="input" type="search" autocomplete="off" placeholder="Technique, rule or source"></div>
      <div class="table-wrap"><table class="table table--pad"><thead><tr><th>Detection</th><th>Techniques</th><th>Missing</th></tr></thead><tbody id="cov-dead"></tbody></table></div>
      <div class="row" style="margin-top:var(--s3)"><button id="cov-more" class="btn btn--sm" type="button" hidden>Show more</button><span id="cov-dead-count" class="status-line"></span></div>
    </section>

    <section class="card" style="margin-top:var(--s4)" aria-labelledby="c-handoff">
      <h3 id="c-handoff">Take it further</h3>
      <p class="dim measure" style="margin:var(--s1) 0 var(--s3)">These open the other Basyrix apps with this result filled in. Nothing runs or sends until you press the button there.</p>
      <div class="row">
        <a id="cov-council" class="btn btn--sm" href="https://council.basyrix.com/">Ask Council for an onboarding plan</a>
        <a id="cov-mail" class="btn btn--sm" href="https://mail.basyrix.com/">Draft the request to the platform team</a>
      </div>
    </section>
  </section>
</div>
<p class="muted measure" style="margin-top:var(--s5);font-size:13px">How sources are found: KQL is parsed for table heads, union operands (any one is enough), inner joins (required) and left joins (optional); let-bound names, comments and string literals are ignored. SPL contributes index, sourcetype and data model. ES|QL contributes its FROM list; EQL and Kibana queries contribute the dataset they filter on, or failing that the default Elastic integration indexes for their event category, and a match on those is reported as likely, not as firing. In Sentinel, a name that is neither a known table nor a custom *_CL table may be a solution parser, which Usage never lists, so a missing one is unknown rather than dead. A query with no identifiable source is reported as unknown, never as covered. The full index is <a href="/api/coverage.json">/api/coverage.json</a>.</p>`,
  };
}
