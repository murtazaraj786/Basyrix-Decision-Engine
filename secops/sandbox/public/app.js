// ---------------------------------------------------------------------------
// API helpers
// ---------------------------------------------------------------------------

async function api(path, method = 'GET', body) {
  const response = await fetch(path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || data.blocked_reason || 'Request failed');
  }
  return data;
}

async function apiUpload(path, formData) {
  const response = await fetch(path, { method: 'POST', body: formData });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || data.blocked_reason || 'Upload failed');
  }
  return data;
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

const FILE_TYPES = new Set(['exe', 'dll', 'msi', 'docm', 'xlsm', 'ps1', 'js', 'vbs', 'html', 'htm', 'file', 'pdf', 'zip']);
let allItems = [];
let selectedReportId = '';
const pollSet = new Set(); // IDs of in-flight CAPE tasks being polled

// ---------------------------------------------------------------------------
// Live polling — auto-updates record when CAPE finishes
// ---------------------------------------------------------------------------

async function pollTaskStatus(id) {
  if (!pollSet.has(id)) return;
  try {
    const result = await fetch(`/api/submissions/${id}/task-status`).then((r) => r.json());
    if (result.status === 'completed' || result.submission_status === 'analyzed') {
      pollSet.delete(id);
      await refreshWorkbench();
      return;
    }
  } catch { /* non-fatal */ }
  if (pollSet.has(id)) setTimeout(() => pollTaskStatus(id), 5000);
}

function startPollingIfNeeded(items) {
  for (const item of items) {
    if (item.selected_engine === 'cape' && item.engine_status === 'submitted' && !pollSet.has(item.id)) {
      pollSet.add(item.id);
      setTimeout(() => pollTaskStatus(item.id), 3000);
    }
  }
}

// ---------------------------------------------------------------------------
// Display helpers
// ---------------------------------------------------------------------------

function verdictBadge(verdict) {
  if (!verdict) return { label: '', cls: '' };
  const map = {
    malicious: { label: 'MALICIOUS', cls: 'badge-malicious' },
    suspicious: { label: 'SUSPICIOUS', cls: 'badge-suspicious' },
    clean: { label: 'CLEAN', cls: 'badge-clean' },
    unknown: { label: 'UNKNOWN', cls: 'badge-unknown' }
  };
  return map[verdict] || { label: verdict.toUpperCase(), cls: 'badge-unknown' };
}

function severityLabel(sev) {
  return ['', 'info', 'warning', 'critical'][sev] || 'info';
}

function escHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function compactDate(value) {
  if (!value) return 'never';
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'
    }).format(new Date(value));
  } catch { return value; }
}

// ---------------------------------------------------------------------------
// Screenshot lightbox
// ---------------------------------------------------------------------------

let _lbUrls = [];
let _lbIdx  = 0;

function openLightbox(urls, startIndex, title) {
  _lbUrls = urls;
  _lbIdx  = Math.max(0, Math.min(startIndex, urls.length - 1));
  document.getElementById('lightbox-title').textContent = title || '';
  _lbRender();
  document.getElementById('lightbox').classList.remove('hidden');
  document.addEventListener('keydown', _lbKey);
}

function _lbRender() {
  document.getElementById('lightbox-img').src     = _lbUrls[_lbIdx] || '';
  document.getElementById('lightbox-img').alt     = `Screenshot ${_lbIdx + 1}`;
  document.getElementById('lightbox-counter').textContent = `${_lbIdx + 1} / ${_lbUrls.length}`;
  document.getElementById('lightbox-prev').disabled = _lbIdx === 0;
  document.getElementById('lightbox-next').disabled = _lbIdx === _lbUrls.length - 1;
}

function _lbClose() {
  document.getElementById('lightbox').classList.add('hidden');
  document.getElementById('lightbox-img').src = '';
  document.removeEventListener('keydown', _lbKey);
}

function _lbKey(e) {
  if (e.key === 'Escape')      { _lbClose(); }
  else if (e.key === 'ArrowRight' && _lbIdx < _lbUrls.length - 1) { _lbIdx++; _lbRender(); }
  else if (e.key === 'ArrowLeft'  && _lbIdx > 0)                  { _lbIdx--; _lbRender(); }
}

document.getElementById('lightbox-close').addEventListener('click', _lbClose);
document.getElementById('lightbox-prev').addEventListener('click', () => { if (_lbIdx > 0) { _lbIdx--; _lbRender(); } });
document.getElementById('lightbox-next').addEventListener('click', () => { if (_lbIdx < _lbUrls.length - 1) { _lbIdx++; _lbRender(); } });
document.getElementById('lightbox').addEventListener('click', (e) => { if (e.target === e.currentTarget) _lbClose(); });

// ---------------------------------------------------------------------------
// Queue filter
// ---------------------------------------------------------------------------

function matchesQueueFilters(item) {
  const search = document.getElementById('queue-search').value.trim().toLowerCase();
  const status = document.getElementById('queue-status').value;
  const verdict = document.getElementById('queue-verdict').value;
  const itemVerdict = item.verdict || 'pending';
  const haystack = [
    item.id, item.sampleName, item.source, item.sha256,
    item.url, item.fileName, item.selected_engine, item.engine_job_id, item.notes
  ].filter(Boolean).join(' ').toLowerCase();

  return (!search || haystack.includes(search))
    && (!status || item.status === status)
    && (!verdict || itemVerdict === verdict);
}

// ---------------------------------------------------------------------------
// Ops overview
// ---------------------------------------------------------------------------

function renderOpsOverview(overview) {
  const queue = overview.queue || {};
  const running = allItems.filter((i) => i.engine_status === 'submitted').length;

  document.getElementById('ops-summary').innerHTML = [
    ['Total', queue.total || 0],
    ['Queued', queue.queued || 0],
    ['Analyzed', queue.analyzed || 0],
    ['Running', running],
    ['Sensitive', queue.sensitive || 0],
    ['Updated', compactDate(queue.lastUpdatedUtc)]
  ].map(([label, value]) => `
    <div class="metric-card${label === 'Running' && running > 0 ? ' metric-active' : ''}">
      <span>${label}</span>
      <strong>${value}</strong>
    </div>
  `).join('');

  document.getElementById('engine-status').innerHTML = (overview.engines || []).map((engine) => {
    const cls = engine.configured ? 'ready' : (engine.enabled ? 'partial' : 'offline');
    const label = engine.configured ? 'ready' : (engine.enabled ? 'needs config' : 'off');
    return `<span class="engine-chip ${cls}" title="Base URL present: ${engine.base_url_present}">${engine.name}: ${label}</span>`;
  }).join('');

  renderInteractiveSandbox(overview.interactiveSandbox || {});
}

// ---------------------------------------------------------------------------
// Interactive sandbox panel
// ---------------------------------------------------------------------------

function renderInteractiveSandbox(sandbox) {
  const vmName = sandbox.target?.vm_name || '';
  const privateIp = sandbox.target?.private_ip || '';
  const protocol = sandbox.target?.protocol || 'rdp';
  const targetLabel = vmName
    ? `${vmName}${privateIp ? ` (${privateIp})` : ''}`
    : 'not configured';
  const bastionLabel = sandbox.bastion?.configured
    ? [sandbox.bastion.name, sandbox.bastion.resource_group].filter(Boolean).join(' / ')
    : 'not deployed';
  const sessionUrl = sandbox.session_url || '';
  const activeTask = allItems.find((i) => i.engine_status === 'submitted' && i.selected_engine === 'cape');

  document.getElementById('interactive-status').textContent = sandbox.enabled
    ? 'Bastion handoff ready'
    : activeTask
      ? `Worker busy — task ${activeTask.engine_job_id || '?'}`
      : 'Worker idle';
  document.getElementById('interactive-detail').textContent = sandbox.notes
    || (sandbox.enabled
      ? 'Click Open Session to connect via Azure Bastion.'
      : 'Deploy Azure Bastion into the VNet to enable browser-based RDP to the sandbox worker.');
  document.getElementById('interactive-mode').textContent = protocol.toUpperCase();
  document.getElementById('interactive-target').textContent = targetLabel;
  document.getElementById('interactive-bastion').textContent = bastionLabel;

  const open = document.getElementById('interactive-open');
  open.disabled = !sessionUrl;
  open.textContent = sessionUrl ? 'Open Session →' : 'Bastion not configured';
  open.onclick = sessionUrl
    ? () => window.open(sessionUrl, '_blank', 'noopener,noreferrer')
    : null;
}

// ---------------------------------------------------------------------------
// Evidence dashboard (Codex-built, preserved)
// ---------------------------------------------------------------------------

function screenshotEvidenceFor(item) {
  return (item.evidence_refs || [])
    .filter((ref) => {
      const label = `${ref.evidence_type || ref.type || ref.name || ref.file_name || ''}`.toLowerCase();
      return label.includes('screenshot') || label.includes('screen');
    })
    .map((ref) => ({
      item,
      ref,
      label: ref.file_name || ref.name || ref.evidence_type || ref.type || 'Screenshot',
      url: ref.url || ref.storage_path || ''
    }));
}

function renderScreenshotPanel(items) {
  const panel = document.getElementById('screenshot-panel');
  const screenshots = items.flatMap(screenshotEvidenceFor);
  document.getElementById('screenshot-count').textContent = String(screenshots.length);

  if (screenshots.length === 0) {
    panel.innerHTML = '<div class="empty-state compact">No screenshots have been attached yet.</div>';
    return;
  }

  panel.innerHTML = screenshots.slice(0, 8).map(({ item, ref, label, url }, index) => {
    const isImage = /\.(png|jpg|jpeg|webp|gif)$/i.test(label) || /^https?:\/\//i.test(url);
    const safeTitle = escHtml(`${item.sampleName} - ${label}`);
    const preview = isImage && !url.startsWith('mock://')
      ? `<img src="${url}" alt="${safeTitle}" loading="lazy" />`
      : `<div class="screenshot-placeholder">SCR-${String(index + 1).padStart(2, '0')}</div>`;
    return `
      <article class="screenshot-card screenshot-clickable" data-item-id="${item.id}" data-url="${escHtml(url)}" title="Click to open viewer">
        ${preview}
        <div>
          <strong>${escHtml(item.sampleName)}</strong>
          <span>${escHtml(ref.evidence_type || ref.type || label)}</span>
        </div>
      </article>
    `;
  }).join('');

  panel.onclick = (e) => {
    const card = e.target.closest('.screenshot-card[data-item-id]');
    if (!card) return;
    const item = allItems.find((i) => i.id === card.dataset.itemId);
    if (!item) return;
    const urls = screenshotEvidenceFor(item).map((s) => s.url).filter(Boolean);
    const clickedUrl = card.dataset.url;
    const startIdx = urls.indexOf(clickedUrl);
    openLightbox(urls, startIdx >= 0 ? startIdx : 0, item.sampleName);
  };
}

function reportPayloadFor(item) {
  if (!item) return null;
  return {
    id: item.id,
    sampleName: item.sampleName,
    source: item.source,
    artifact_type: item.artifact_type,
    url: item.url,
    sha256: item.sha256,
    status: item.status,
    verdict: item.verdict,
    confidence: item.confidence,
    selected_engine: item.selected_engine,
    engine_job_id: item.engine_job_id,
    engine_status: item.engine_status,
    routing_reason: item.routing_reason,
    evidence_refs: item.evidence_refs || [],
    normalized_summary: item.normalized_summary || null,
    analysis_result: item.analysis_result || null,
    updatedUtc: item.updatedUtc
  };
}

function renderReportPanel(items) {
  const select = document.getElementById('report-select');
  const output = document.getElementById('report-output');
  const copy = document.getElementById('copy-report');
  const reportItems = items.filter((item) => item.analysis_result || item.normalized_summary);

  if (reportItems.length === 0) {
    selectedReportId = '';
    select.innerHTML = '<option value="">No reports</option>';
    select.disabled = true;
    copy.disabled = true;
    output.textContent = 'No analysis report available.';
    return;
  }

  if (!selectedReportId || !reportItems.some((item) => item.id === selectedReportId)) {
    selectedReportId = reportItems[0].id;
  }

  select.disabled = false;
  copy.disabled = false;
  select.innerHTML = reportItems.map((item) => `
    <option value="${item.id}" ${item.id === selectedReportId ? 'selected' : ''}>
      ${escHtml(item.sampleName)} - ${escHtml(item.selected_engine || 'engine pending')} - ${escHtml(item.verdict || 'unknown')}
    </option>
  `).join('');

  const selected = reportItems.find((item) => item.id === selectedReportId);
  output.textContent = JSON.stringify(reportPayloadFor(selected), null, 2);
}

function renderEvidenceDashboard(items) {
  renderScreenshotPanel(items);
  renderReportPanel(items);
}

// ---------------------------------------------------------------------------
// Per-item detail expansion (screenshots proxy, signatures, network, downloads)
// ---------------------------------------------------------------------------

async function loadScreenshots(submissionId, container) {
  container.innerHTML = '<span class="loading-text">Loading screenshots…</span>';
  try {
    const data = await api(`/api/submissions/${submissionId}/screenshots`);
    if (!data.urls || data.urls.length === 0) {
      container.innerHTML = '<span class="no-data">No screenshots captured</span>';
      return;
    }
    const urls = data.urls;
    const item = allItems.find((i) => i.id === submissionId);
    const title = item ? item.sampleName : submissionId;
    container.innerHTML = urls.map((url, i) =>
      `<button class="screenshot-link screenshot-clickable" data-idx="${i}" aria-label="Screenshot ${i + 1}">
        <img src="${url}" alt="Screenshot ${i + 1}" class="screenshot-thumb" loading="lazy" />
      </button>`
    ).join('');
    container.onclick = (e) => {
      const btn = e.target.closest('[data-idx]');
      if (!btn) return;
      openLightbox(urls, parseInt(btn.dataset.idx, 10), title);
    };
  } catch {
    container.innerHTML = '<span class="no-data">Screenshots unavailable</span>';
  }
}

function renderItemDetails(node, item) {
  const summary = item.normalized_summary || {};
  let screenshotsLoaded = false;

  // Signatures
  const sigs = summary.signatures || [];
  if (sigs.length > 0) {
    node.querySelector('.signatures-section').classList.remove('hidden');
    node.querySelector('.signatures-list').innerHTML = sigs.map((s) => {
      const sevCls = `sig-${severityLabel(s.severity)}`;
      return `<div class="sig-row">
        <span class="sig-sev ${sevCls}">${severityLabel(s.severity)}</span>
        <span class="sig-name">${escHtml(s.name)}</span>
        <span class="sig-desc">${escHtml(s.description)}</span>
      </div>`;
    }).join('');
  }

  // Network hosts + domains
  const hosts = summary.network?.hosts || [];
  const domains = summary.network?.domains || [];
  if (hosts.length > 0 || domains.length > 0) {
    node.querySelector('.network-section').classList.remove('hidden');
    const hostChips = hosts.map((h) => {
      const ip = typeof h === 'string' ? h : (h.ip || h.hostname || JSON.stringify(h));
      return `<span class="net-chip">${escHtml(ip)}</span>`;
    }).join('');
    const domainChips = domains.slice(0, 10).map((d) => {
      const name = typeof d === 'string' ? d : (d.domain || d.hostname || JSON.stringify(d));
      return `<span class="net-chip net-chip-domain">${escHtml(name)}</span>`;
    }).join('');
    node.querySelector('.network-hosts').innerHTML = hostChips + domainChips;
  }

  // Processes
  const procs = summary.processes || [];
  if (procs.length > 0) {
    node.querySelector('.process-section').classList.remove('hidden');
    const shown = procs.slice(0, 12);
    const more = procs.length > 12 ? `<span class="net-chip">+${procs.length - 12} more</span>` : '';
    node.querySelector('.process-list').innerHTML =
      shown.map((p) => `<span class="proc-chip">${escHtml(p.name || '?')}${p.pid ? ` <em>${p.pid}</em>` : ''}</span>`).join('') + more;
  }

  // Downloads + CAPE report link (CAPE tasks only)
  if (item.engine_job_id && item.selected_engine === 'cape') {
    node.querySelector('.downloads-section').classList.remove('hidden');
    const base = `/api/submissions/${item.id}/evidence`;
    node.querySelector('.download-row').innerHTML = `
      <a class="dl-btn" href="${base}/pcap" download="dump.pcap">PCAP</a>
      <a class="dl-btn" href="${base}/shots" download="screenshots.zip">Screenshots.zip</a>
      <a class="dl-btn" href="${base}/dropped" download="dropped.zip">Dropped Files</a>
    `;

    // Screenshots loaded lazily on first expand
    node.querySelector('.screenshots-section').classList.remove('hidden');
  }

  // Toggle expand/collapse
  const detailsEl = node.querySelector('.item-details');
  const toggleBtn = node.querySelector('.toggle-details');
  toggleBtn.addEventListener('click', () => {
    const isNowHidden = detailsEl.classList.toggle('hidden');
    toggleBtn.textContent = isNowHidden ? '▶ Details' : '▼ Details';
    if (!isNowHidden && !screenshotsLoaded && item.engine_job_id && item.selected_engine === 'cape') {
      screenshotsLoaded = true;
      loadScreenshots(item.id, node.querySelector('.screenshots-gallery'));
    }
  });
}

// ---------------------------------------------------------------------------
// Queue item list
// ---------------------------------------------------------------------------

function renderQueueItems(items) {
  const list = document.getElementById('list');
  list.innerHTML = '';

  if (items.length === 0) {
    list.innerHTML = '<div class="empty-state">No queue items match the current view.</div>';
    return;
  }

  const tpl = document.getElementById('item-template');

  for (const item of items) {
    const node = tpl.content.cloneNode(true);

    node.querySelector('.name').textContent = item.sampleName;

    const badge = verdictBadge(item.verdict);
    const badgeEl = node.querySelector('.verdict-badge');
    if (badge.label) {
      badgeEl.textContent = badge.label;
      badgeEl.classList.add(badge.cls);
    }

    // Malscore badge
    const malscore = item.normalized_summary?.malscore;
    if (malscore != null) {
      const msEl = node.querySelector('.malscore-badge');
      msEl.textContent = `${Number(malscore).toFixed(1)} / 10`;
      msEl.classList.remove('hidden');
      msEl.classList.add(malscore >= 7 ? 'badge-malicious' : malscore >= 3 ? 'badge-suspicious' : 'badge-clean');
    }

    // Analyzing spinner
    if (item.engine_status === 'submitted') {
      node.querySelector('.analyzing-indicator').classList.remove('hidden');
    }

    const type = item.artifact_type ? ` | ${item.artifact_type}` : '';
    const sensitive = item.sensitive ? ' | sensitive' : '';
    node.querySelector('.meta').textContent = `${item.id} | ${item.source}${type} | ${item.status}${sensitive}`;

    const riskPart = item.riskScore ? `Risk ${item.riskScore}/99` : 'Risk pending';
    const confPart = item.confidence != null ? ` | Engine confidence ${item.confidence}%` : '';
    node.querySelector('.score').textContent = riskPart + confPart;

    const engEl = node.querySelector('.engine-row');
    if (item.selected_engine) {
      const jobPart = item.engine_job_id ? ` — job ${item.engine_job_id}` : '';
      const statusPart = item.engine_status ? ` — ${item.engine_status}` : '';
      engEl.textContent = `Engine: ${item.selected_engine}${jobPart}${statusPart}`;
      engEl.title = item.routing_reason || '';
    } else {
      engEl.textContent = 'Engine: not yet routed';
    }

    node.querySelector('.iocs').textContent =
      item.iocs && item.iocs.length > 0
        ? `IOCs: ${item.iocs.map((ioc) => `${ioc.type}:${ioc.value}`).join(', ')}`
        : 'IOCs: pending';

    node.querySelector('.intel').textContent = item.intelligence
      ? `Intel: ${item.intelligence.priority} priority | confidence ${item.intelligence.aggregateConfidence}`
      : 'Intel: pending';

    const fileInfoEl = node.querySelector('.file-info');
    if (item.fileName) {
      const size = item.fileSizeBytes ? ` — ${(item.fileSizeBytes / 1024).toFixed(1)} KB` : '';
      fileInfoEl.textContent = `File: ${item.fileName}${size}`;
    }

    const evidenceEl = node.querySelector('.evidence-refs');
    if (item.evidence_refs && item.evidence_refs.length > 0) {
      evidenceEl.classList.remove('hidden');
      evidenceEl.innerHTML =
        '<span class="evidence-label">Evidence:</span> ' +
        item.evidence_refs
          .map((ref) => `<span class="evidence-chip" title="${ref.storage_path || ref.url || ''}">${ref.evidence_type || ref.type || ref.name || 'artifact'}</span>`)
          .join(' ');
    }

    node.querySelector('.main').textContent = item.mainPlatform?.published
      ? `Published → ${item.mainPlatform.caseUrl || item.mainPlatform.target}`
      : 'Not published';

    renderItemDetails(node, item);
    wireItemActions(node, item);
    list.appendChild(node);
  }
}

// ---------------------------------------------------------------------------
// Action button wiring
// ---------------------------------------------------------------------------

function wireItemActions(node, item) {
  node.querySelector('.analyze').addEventListener('click', async (event) => {
    event.target.disabled = true;
    event.target.textContent = 'Analyzing…';
    try {
      await api(`/api/submissions/${item.id}/analyze`, 'POST');
    } catch (err) {
      alert(`Analyze failed: ${err.message}`);
    }
    await refreshWorkbench();
  });

  node.querySelector('.enrich').addEventListener('click', async (event) => {
    event.target.disabled = true;
    try {
      await api(`/api/submissions/${item.id}/enrich-intel`, 'POST');
    } catch (err) {
      alert(`Enrich failed: ${err.message}`);
    }
    await refreshWorkbench();
  });

  node.querySelector('.publish-main').addEventListener('click', async (event) => {
    event.target.disabled = true;
    try {
      const result = await api(`/api/submissions/${item.id}/publish-main`, 'POST');
      alert(`Publish ${result.published ? 'complete' : 'failed'} via ${result.mode}`);
    } catch (err) {
      alert(`Publish failed: ${err.message}`);
    }
    await refreshWorkbench();
  });

  node.querySelector('.export').addEventListener('click', async (event) => {
    event.target.disabled = true;
    try {
      const result = await api(`/api/submissions/${item.id}/export-secops`, 'POST');
      alert(`Export ${result.exported ? 'complete' : 'failed'} via ${result.mode}`);
    } catch (err) {
      alert(`Export failed: ${err.message}`);
    }
    event.target.disabled = false;
  });

  node.querySelector('.delete-item').addEventListener('click', async (event) => {
    if (!confirm(`Purge backend analysis and delete "${item.sampleName}" from the queue?`)) return;
    event.target.disabled = true;
    try {
      await api(`/api/submissions/${item.id}`, 'DELETE');
      pollSet.delete(item.id);
    } catch (err) {
      alert(`Delete failed: ${err.message}`);
    } finally {
      event.target.disabled = false;
    }
    await refreshWorkbench();
  });
}

// ---------------------------------------------------------------------------
// Load & refresh
// ---------------------------------------------------------------------------

async function loadItems() {
  allItems = await api('/api/submissions');
  startPollingIfNeeded(allItems);
  renderEvidenceDashboard(allItems);
  renderQueueItems(allItems.filter(matchesQueueFilters));
}

async function refreshWorkbench() {
  const overview = await api('/api/ops/overview');
  renderOpsOverview(overview);
  await loadItems();
}

// ---------------------------------------------------------------------------
// Submission form
// ---------------------------------------------------------------------------

function updateArtifactFields(type) {
  const urlRow = document.getElementById('url-row');
  const fileRow = document.getElementById('file-row');
  const urlInput = document.getElementById('url');
  const fileInput = document.getElementById('file');

  urlRow.classList.toggle('hidden', type !== 'url');
  urlInput.required = type === 'url';

  const showFile = FILE_TYPES.has(type);
  fileRow.classList.toggle('hidden', !showFile);
  fileInput.required = showFile;
}

document.getElementById('artifact_type').addEventListener('change', function () {
  updateArtifactFields(this.value);
  document.getElementById('file-label').textContent = 'Choose file or drag here';
  document.getElementById('file').value = '';
});

document.getElementById('file').addEventListener('change', function () {
  const label = document.getElementById('file-label');
  if (this.files && this.files[0]) {
    const f = this.files[0];
    label.textContent = `${f.name} (${(f.size / 1024).toFixed(1)} KB)`;
  } else {
    label.textContent = 'Choose file or drag here';
  }
});

document.getElementById('submission-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const artifactType = document.getElementById('artifact_type').value;
  const fileInput = document.getElementById('file');
  const hasFile = fileInput.files && fileInput.files[0];

  try {
    if (hasFile) {
      const fd = new FormData();
      fd.append('sampleName', document.getElementById('sampleName').value);
      fd.append('source', document.getElementById('source').value);
      fd.append('sha256', document.getElementById('sha256').value);
      fd.append('notes', document.getElementById('notes').value);
      fd.append('artifact_type', artifactType);
      fd.append('sensitive', document.getElementById('sensitive').checked ? 'true' : 'false');
      const override = document.getElementById('requested_engine').value;
      if (override) fd.append('requested_engine', override);
      fd.append('file', fileInput.files[0]);
      await apiUpload('/api/submissions', fd);
    } else {
      const body = {
        sampleName: document.getElementById('sampleName').value,
        source: document.getElementById('source').value,
        sha256: document.getElementById('sha256').value,
        notes: document.getElementById('notes').value,
        artifact_type: artifactType,
        sensitive: document.getElementById('sensitive').checked,
        requested_engine: document.getElementById('requested_engine').value || undefined
      };
      if (artifactType === 'url') {
        body.url = document.getElementById('url').value;
      }
      await api('/api/submissions', 'POST', body);
    }

    event.target.reset();
    document.getElementById('url-row').classList.add('hidden');
    document.getElementById('file-row').classList.add('hidden');
    document.getElementById('file-label').textContent = 'Choose file or drag here';
    await refreshWorkbench();
  } catch (err) {
    alert(`Submission failed: ${err.message}`);
  }
});

// ---------------------------------------------------------------------------
// Event listeners
// ---------------------------------------------------------------------------

document.getElementById('refresh-btn').addEventListener('click', () => {
  refreshWorkbench().catch((err) => alert(`Refresh failed: ${err.message}`));
});

document.getElementById('report-select').addEventListener('change', (event) => {
  selectedReportId = event.target.value;
  renderReportPanel(allItems);
});

document.getElementById('copy-report').addEventListener('click', async () => {
  const output = document.getElementById('report-output').textContent;
  try {
    await navigator.clipboard.writeText(output);
  } catch {
    alert('Clipboard access was blocked by the browser.');
  }
});

['queue-search', 'queue-status', 'queue-verdict'].forEach((id) => {
  document.getElementById(id).addEventListener('input', () => renderQueueItems(allItems.filter(matchesQueueFilters)));
  document.getElementById(id).addEventListener('change', () => renderQueueItems(allItems.filter(matchesQueueFilters)));
});

// Auto-refresh every 30 s
setInterval(() => { refreshWorkbench().catch(() => {}); }, 30000);

// Initial load
refreshWorkbench().catch((err) => alert(err.message));
