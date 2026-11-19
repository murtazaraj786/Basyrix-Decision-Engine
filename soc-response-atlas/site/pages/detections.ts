const num = (n: number, title: string) => `<div class="step__head"><span class="step__num" aria-hidden="true">${n}</span><h2>${title}</h2></div>`;

export function detectionsPage(engineJson: string) {
  return {
    title: "Detection generator",
    nav: "detections",
    description: "Turn a threat report into ATT&CK-mapped detections for Microsoft Sentinel, Splunk, Elastic Security and Sigma, in your browser.",
    scripts: ["/assets/detections.js"],
    body: `
<div class="page-head">
  <h1>Detection generator</h1>
  <p>Paste a blog post, advisory or IOC list. Atlas extracts the indicators, you review them and attach ATT&amp;CK techniques, and it generates tested detections for Microsoft Sentinel, Splunk, Elastic Security and Sigma from one spec. Where a SIEM cannot express a rule faithfully, Atlas says why instead of emitting a rule that can never fire. Report parsing, generation and saved reports stay in this browser. Paid deployment sends only your selected ARM templates to Basyrix and your connected Azure subscription for validation and deployment.</p>
  <p id="atlas-context" class="notice" hidden></p>
</div>
<div class="steps">
  <section class="card" aria-labelledby="s1">
    ${num(1, '<span id="s1">Report</span>')}
    <div class="form-grid">
      <div class="field span-2"><label for="r-title">Title</label><input id="r-title" class="input" autocomplete="off" placeholder="Name of the post or advisory"></div>
      <div class="field"><label for="r-published">Published</label><input id="r-published" class="input" type="date"></div>
      <div class="field"><label for="r-tlp">TLP</label><select id="r-tlp" class="select"><option>CLEAR</option><option>GREEN</option><option selected>AMBER</option><option>RED</option></select></div>
      <div class="field span-2"><label for="r-url">Source URL</label><input id="r-url" class="input" type="url" autocomplete="off" placeholder="https://"></div>
      <div class="field span-2"><label for="r-actor">Actor or campaign</label><input id="r-actor" class="input" autocomplete="off"></div>
      <div class="field span-4"><label for="r-text">Report text or indicators</label><textarea id="r-text" class="textarea" spellcheck="false" placeholder="Paste the text here. Defanged indicators such as hxxp and [.] are handled."></textarea></div>
    </div>
    <div class="row" style="margin-top:var(--s4)">
      <button id="btn-extract" class="btn btn--primary" type="button">Extract indicators</button>
      <button id="btn-sample" class="btn" type="button">Load sample report</button>
      <span id="extract-status" class="status-line" role="status" aria-live="polite"></span>
    </div>
  </section>

  <section id="step-iocs" class="card" aria-labelledby="s2" hidden>
    ${num(2, '<span id="s2">Review indicators</span>')}
    <p class="dim measure" style="margin-bottom:var(--s3)">Drop anything that is victim or reference infrastructure. Set a confidence and a valid-until date so stale indicators expire. Private addresses and well-known benign domains are already filtered out.</p>
    <p id="ioc-summary" class="status-line" role="status" aria-live="polite"></p>
    <div class="table-wrap"><table class="table table--pad">
      <thead><tr><th>Use</th><th>Type</th><th>Value</th><th>Confidence</th><th>Valid until</th><th><span class="sr-only">Remove</span></th></tr></thead>
      <tbody id="ioc-body"></tbody>
    </table></div>
    <div class="row" style="margin-top:var(--s4)">
      <label class="sr-only" for="ioc-type">Indicator type</label><select id="ioc-type" class="select select--sm" style="width:auto"></select>
      <label class="sr-only" for="ioc-value">Indicator value</label><input id="ioc-value" class="input input--sm mono" style="flex:1;min-width:200px;width:auto" autocomplete="off" placeholder="Add an indicator">
      <button id="btn-add-ioc" class="btn btn--sm" type="button">Add indicator</button>
      <span id="ioc-status" class="status-line" role="status" aria-live="polite"></span>
    </div>
  </section>

  <section id="step-ttps" class="card" aria-labelledby="s3" hidden>
    ${num(3, '<span id="s3">ATT&amp;CK techniques</span>')}
    <p class="dim measure" style="margin-bottom:var(--s3)">Add the techniques the report describes. Hash indicators take their technique from here, and each technique is checked against the detections Atlas already has.</p>
    <div class="field" style="max-width:560px"><label for="ttp-search">Find a technique</label><input id="ttp-search" class="input" type="search" autocomplete="off" placeholder="T1059, PowerShell, persistence"></div>
    <div id="ttp-results" class="pick" style="max-width:560px;margin-top:var(--s2)" hidden></div>
    <div id="ttp-list" class="stack" style="margin-top:var(--s4)"></div>
  </section>

  <section id="step-output" aria-labelledby="s4" hidden>
    ${num(4, '<span id="s4">Detections</span>')}
    <div class="row" style="margin-bottom:var(--s3)">
      <div id="siem-pick" class="seg" role="group" aria-label="Target SIEM"></div>
    </div>
    <div class="row" style="margin-bottom:var(--s3)">
      <span id="gen-status" class="status-line" role="status" aria-live="polite"></span>
      <button id="btn-bundle" class="btn btn--sm" type="button" style="margin-left:auto" disabled>Download all (JSON)</button>
    </div>
    <p class="notice notice--warn" style="margin-bottom:var(--s4)">Generated rules ship disabled. Validate each one against data you own, and confirm its source has events (the Coverage page checks this for you), before enabling.</p>
    <div id="notes" class="notice" hidden style="margin-bottom:var(--s4);flex-direction:column"></div>
    <div id="rules" class="rule-list"></div>
    <section id="atlas-deploy" class="card" aria-labelledby="deploy-title" style="margin-top:var(--s5)">
      <h2 id="deploy-title">Deploy to Microsoft Sentinel</h2>
      <p class="dim">Download each rule's ARM file for your repository, or use a paid Atlas connection to validate and deploy the generated Sentinel rules. Rules stay disabled until you enable them in Sentinel.</p>
      <p id="deploy-access" class="status-line" role="status">Checking deployment access...</p>
      <div id="deploy-controls" hidden>
        <div class="field"><label for="deploy-connection">Azure connection</label><select id="deploy-connection" class="select"></select></div>
        <p><a href="https://secops.basyrix.com/connectors?provider=azure-sentinel">Open workspace Connections</a></p>
        <details style="margin:var(--s4) 0"><summary>Add your Azure connection in Atlas</summary>
          <p class="dim">Use a customer-owned Entra application with admin consent. Assign Microsoft Sentinel Contributor and permission to validate, what-if and create resource-group deployments at the chosen scope. Keep credentials limited to this workspace. Credentials are encrypted on the server and never included in downloads.</p>
          <form id="deploy-connect-form" class="form-grid" style="margin-top:var(--s3)">
            <div class="field"><label for="az-label">Connection name</label><input id="az-label" class="input" required maxlength="100" autocomplete="off"></div>
            <div class="field"><label for="az-tenant">Entra tenant ID</label><input id="az-tenant" class="input" required autocomplete="off"></div>
            <div class="field"><label for="az-client">Application client ID</label><input id="az-client" class="input" required autocomplete="off"></div>
            <div class="field"><label for="az-secret">Client secret</label><input id="az-secret" class="input" type="password" required autocomplete="new-password"></div>
            <div class="field"><label for="az-subscription">Subscription ID</label><input id="az-subscription" class="input" required autocomplete="off"></div>
            <div class="field"><label for="az-group">Resource group</label><input id="az-group" class="input" required autocomplete="off"></div>
            <div class="field"><label for="az-workspace">Sentinel workspace name</label><input id="az-workspace" class="input" required autocomplete="off"></div>
            <div class="field"><button class="btn" type="submit">Save connection</button></div>
          </form>
        </details>
        <div class="row" style="margin-top:var(--s4)">
          <button id="deploy-test" class="btn" type="button">Test connection</button>
          <button id="deploy-prepare" class="btn btn--primary" type="button">Review deployment</button>
          <button id="deploy-revoke" class="btn" type="button">Remove connection</button>
        </div>
        <div id="deploy-review" hidden style="margin-top:var(--s4)">
          <h3>Target and immutable template</h3><div id="deploy-target" class="stack" style="margin-bottom:var(--s3)"></div>
          <div class="row"><button id="deploy-download" class="btn" type="button">Download ARM for repository</button><button id="deploy-validate" class="btn" type="button">Validate and preview Azure changes</button></div>
          <div id="deploy-preview" class="stack" hidden style="margin-top:var(--s3)"></div>
          <label class="row" style="margin-top:var(--s3)"><input id="deploy-consent" type="checkbox" disabled> I reviewed the target and Azure changes and authorize this deployment of disabled rules.</label>
          <button id="deploy-confirm" class="btn btn--primary" type="button" disabled style="margin-top:var(--s3)">Deploy disabled rules</button>
        </div>
        <p id="deploy-status" class="status-line" role="status" aria-live="polite"></p>
        <details style="margin-top:var(--s4)"><summary>Deployment history</summary><button id="deploy-refresh" class="btn btn--sm" type="button">Refresh history</button><div id="deploy-history" class="stack"></div></details>
      </div>
    </section>
    <div id="coverage" class="card" style="margin-top:var(--s5)" hidden></div>
  </section>

  <section class="card" aria-labelledby="s5">
    <div class="step__head"><h2 id="s5">Saved reports</h2></div>
    <p class="dim measure" style="margin-bottom:var(--s3)">Saved in this browser only. Clearing site data removes them, so export a copy to keep or move them.</p>
    <div class="row" style="margin-bottom:var(--s4)">
      <button id="btn-save" class="btn btn--sm" type="button">Save this report</button>
      <button id="btn-export" class="btn btn--sm" type="button">Export all</button>
      <button id="btn-import" class="btn btn--sm" type="button">Import</button>
      <input id="file-import" type="file" accept="application/json,.json" class="sr-only" tabindex="-1" aria-label="Import reports file">
      <span id="saved-status" class="status-line" role="status" aria-live="polite"></span>
    </div>
    <div id="saved-list" class="stack"></div>
  </section>
</div>
<script type="application/json" id="engine-data">${engineJson.replaceAll("&", "\\u0026").replaceAll("<", "\\u003c").replaceAll(">", "\\u003e")}</script>`,
  };
}
