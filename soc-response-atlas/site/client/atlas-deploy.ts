// Only explicit user actions send generated templates. Report text and credentials never enter URLs/storage.
type Json = Record<string, any>;
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const value = (id: string) => $<HTMLInputElement>(id).value.trim();
async function api(path: string, method = 'GET', body?: Json): Promise<Json> {
  const response = await fetch(`/hub/v1/${path}`, { method, credentials: 'same-origin', redirect: 'error', headers: body ? {'content-type':'application/json'} : {}, ...(body ? {body:JSON.stringify(body)} : {}) });
  const result = await response.json();
  if (!response.ok) throw Error(result.detail || 'The request failed. Check your access and connection.');
  return result;
}
function textNode(tag: string, text: string) { const n = document.createElement(tag); n.textContent = text; return n; }
function save(name: string, data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)+'\n'], {type:'application/json'}));
  const a = document.createElement('a'); a.href = url; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export function setupAtlasDeployment(templates: () => unknown[]) {
  let prepared: Json | null = null;
  let generation = 0;
  let busy = false;
  const status = (s: string) => { $('deploy-status').textContent = s; };
  const consent = $<HTMLInputElement>('deploy-consent');
  const confirm = $<HTMLButtonElement>('deploy-confirm');
  const connection = $<HTMLSelectElement>('deploy-connection');
  function invalidate() { generation++; prepared = null; $('deploy-review').hidden = true; consent.checked = false; consent.disabled = true; confirm.disabled = true; }
  function action(id: string, fn: () => Promise<void>) {
    $(id).addEventListener('click', async () => {
      if (busy) return;
      busy = true; $(id).setAttribute('aria-busy','true');
      try { await fn(); } catch(e) { status((e as Error).message); }
      finally { busy = false; $(id).removeAttribute('aria-busy'); }
    });
  }
  async function connections(selected?: string) {
    const result = await api('atlas/connections'); connection.replaceChildren();
    for (const c of result.connections) { const option = document.createElement('option'); option.value = c.id; option.textContent = `${c.label} (${c.status})`; connection.append(option); }
    if (selected) connection.value = selected;
    if (!connection.options.length) { const option = document.createElement('option'); option.value = ''; option.textContent = 'Add your Azure connection first'; connection.append(option); }
  }
  function chosen() { if (!connection.value) throw Error('Add and test an Azure connection first.'); return encodeURIComponent(connection.value); }
  connection.addEventListener('change', invalidate);
  consent.addEventListener('change', () => { confirm.disabled = !consent.checked || consent.disabled; });
  $('deploy-connect-form').addEventListener('submit', async event => {
    event.preventDefault(); if (busy) return; busy = true;
    try {
      const secret = value('az-secret'); $<HTMLInputElement>('az-secret').value = '';
      const c = await api('atlas/connections','POST',{label:value('az-label'), config:{tenant_id:value('az-tenant'), client_id:value('az-client'), subscription_id:value('az-subscription'), resource_group:value('az-group'), workspace:value('az-workspace')}, secrets:{client_secret:secret}});
      invalidate(); await connections(c.id); status('Connection saved. Test its access before preparing rules.');
    } catch(e) { status((e as Error).message); } finally { busy = false; }
  });
  action('deploy-test', async () => { status('Checking Azure authentication and workspace access...'); await api(`atlas/connections/${chosen()}/test`,'POST',{}); await connections(connection.value); status('Connection ready. Review the rules and target next.'); });
  action('deploy-revoke', async () => { const id = chosen(); if (!window.confirm('Remove this Azure connection and its credentials?')) return; await api(`atlas/connections/${id}`,'DELETE'); invalidate(); await connections(); status('Connection removed.'); });
  action('deploy-prepare', async () => {
    const id = chosen(); const files = templates(); if (!files.length) throw Error('Generate at least one Sentinel ARM rule first.');
    invalidate(); status('Preparing the immutable template...');
    prepared = await api('atlas/prepare','POST',{connection_id:decodeURIComponent(id), request_key:crypto.randomUUID(),templates:files});
    const target=$('deploy-target');target.replaceChildren();
    const scope=document.createElement('dl');scope.className='form-grid';
    for(const [label,v] of [['Subscription',prepared.target.subscription_id],['Resource group',prepared.target.resource_group],['Workspace',prepared.target.workspace],['Rules',`${prepared.template.resources.length} scheduled rules, all disabled`]]){
      const field=document.createElement('div');field.append(textNode('dt',label),textNode('dd',String(v)));field.lastElementChild!.setAttribute('style','margin:4px 0 0;overflow-wrap:anywhere');scope.append(field);
    }
    target.append(scope);
    const rules=document.createElement('ul');rules.className='dim';rules.style.overflowWrap='anywhere';
    for(const r of prepared.template.resources)rules.append(textNode('li',r.properties.displayName));target.append(rules);
    const evidence=document.createElement('details');evidence.append(textNode('summary','Template fingerprint and confirmation expiry'));
    const fingerprint=textNode('p',`SHA-256 ${prepared.deployment.digest}`);fingerprint.className='mono';fingerprint.style.overflowWrap='anywhere';evidence.append(fingerprint,textNode('p',`Confirm before ${new Date(prepared.expires_ms).toLocaleString()}`));target.append(evidence);
    $('deploy-preview').hidden = true; $('deploy-review').hidden = false;
    status('Review the exact target, then validate it with Azure. Preparing does not deploy.');
  });
  action('deploy-download', async () => { if (!prepared) return; save('atlas-sentinel.rules.arm.json',prepared.template); status('ARM file downloaded. Commit it to your own repository and review it before enabling rules.'); });
  action('deploy-validate', async () => {
    if (!prepared) return; const current = prepared; const version = generation; consent.disabled = true; confirm.disabled = true;
    for (let i = 0; i < 120; i++) {
      if (version !== generation) return;
      const result = await api(`atlas/deployments/${encodeURIComponent(current.deployment.id)}/validate`,'POST',{});
      if (version !== generation) return;
      if (result.state === 'validated') {
        const preview=$('deploy-preview');preview.replaceChildren(textNode('h3','Azure change preview'));
        const changes=result.preview?.changes;if(!Array.isArray(changes))throw Error('Azure did not return a completed change preview. Prepare and validate again.');
        if(!changes.length)preview.append(textNode('p','Azure reports no resource differences.'));
        for(const change of changes){const row=document.createElement('div');row.className='ttp';row.append(textNode('strong',String(change.change_type||'Change')));const resource=textNode('p',String(change.resource_id||''));resource.className='mono';resource.style.overflowWrap='anywhere';row.append(resource);preview.append(row);}
        preview.hidden = false; consent.disabled = false;
        status('Azure validation and what-if completed. Review these changes and explicitly authorize deployment.'); return;
      }
      status(`Azure is processing ${result.phase || 'validation'}. No deployment has been submitted.`);
      await new Promise(resolve => setTimeout(resolve,5000));
    }
    status('Azure is still processing. Press Validate again to resume.');
  });
  action('deploy-confirm', async () => {
    if (!prepared || !consent.checked || consent.disabled) return;
    const current = prepared; consent.disabled = true; confirm.disabled = true;
    status('Submitting the approved template to Azure...');
    try {
      const result = await api(`atlas/deployments/${encodeURIComponent(current.deployment.id)}/confirm`,'POST',{digest:current.deployment.digest,confirm:true});
      status(`Deployment ${result.state}. Refresh history to check Azure's result. Rules remain disabled.`);
    } finally { await history(); }
  });
  async function history() {
    const result = await api('atlas/deployments'); const list = $('deploy-history'); list.replaceChildren();
    if (!result.deployments.length) list.append(textNode('p','No deployment attempts yet.'));
    for (const d of result.deployments) {
      const row = document.createElement('div'); row.className = 'ttp';
      row.append(textNode('strong',`${d.state} · ${new Date(d.created_ms).toLocaleString()}`), textNode('p',`Deployment ${d.id}`));
      const button = document.createElement('button'); button.className='btn btn--sm'; button.textContent='Check Azure status';
      button.onclick=async () => {button.disabled=true;try {const result=await api(`atlas/deployments/${encodeURIComponent(d.id)}`);row.firstChild!.textContent=`${result.state}${result.azure_state ? ` (${result.azure_state})` : ''}`;}catch(e){status((e as Error).message);}finally{button.disabled=false;}};
      row.append(button); list.append(row);
    }
  }
  action('deploy-refresh',history);
  api('me').then(async me => {
    if (!me.atlas_deploy) { $('deploy-access').textContent='Downloads are included. Azure deployment requires a paid Atlas or enterprise entitlement. Contact your workspace administrator for access.'; return; }
    $('deploy-access').textContent='Paid deployment enabled. Your Azure permissions determine the available target.'; $('deploy-controls').hidden=false;
    await connections(); await history();
  }).catch(() => { $('deploy-access').textContent='Sign in with an approved paid Atlas account to deploy. Downloads are available from each generated rule.'; });
  // Context is informational only. Nothing is generated or deployed on arrival.
  const source = new URLSearchParams(location.search).get('source');
  if (source) { const context=$('atlas-context');context.textContent=`Opened from ${source.slice(0,80)}. Review the evidence in that app and paste only the indicators needed for your rule. Nothing is generated or deployed automatically.`;context.hidden=false; }
  return {invalidate};
}
