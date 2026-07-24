const express = require('express');
const path = require('path');
const fs = require('fs');
const helmet = require('helmet');
const multer = require('multer');
const unzipper = require('unzipper');
const { nanoid } = require('nanoid');
const { route: routeToEngine } = require('./services/engineRouter');
const { getEngine } = require('./engines');
const { buildEnginesStatus, getEngineConfig } = require('./config/engineConfig');

// File upload — memory storage only; no files are written to disk here.
// Max 50 MB matches practical CAPE/Assemblyline sample size limits.
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024 }
});

const app = express();
const port = process.env.PORT || 8080;
const MAX_ZIP_ENTRIES = Number(process.env.ZIP_MAX_ENTRIES || 25);
const MAX_ZIP_EXTRACTED_FILE_BYTES = Number(process.env.ZIP_MAX_EXTRACTED_FILE_BYTES || 50 * 1024 * 1024);
const MAX_ZIP_TOTAL_EXTRACTED_BYTES = Number(process.env.ZIP_MAX_TOTAL_EXTRACTED_BYTES || 100 * 1024 * 1024);

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc:  ["'self'"],
      styleSrc:   ["'self'", 'https://fonts.googleapis.com'],
      fontSrc:    ["'self'", 'https://fonts.gstatic.com'],
      imgSrc:     ["'self'", 'data:', 'blob:'],
      connectSrc: ["'self'"],
      objectSrc:  ["'none'"],
      frameAncestors: ["'none'"],
    }
  }
}));

// Optional HTTP Basic Auth — set APP_AUTH_USER and APP_AUTH_PASS env vars to enable.
// Browsers show a native login dialog; Azure health probes hit /api/health unauthenticated.
const _authUser = process.env.APP_AUTH_USER || '';
const _authPass = process.env.APP_AUTH_PASS || '';
if (_authUser && _authPass) {
  const _expected = 'Basic ' + Buffer.from(`${_authUser}:${_authPass}`).toString('base64');
  app.use((req, res, next) => {
    if (req.path === '/api/health') return next();
    if ((req.headers['authorization'] || '') !== _expected) {
      res.setHeader('WWW-Authenticate', 'Basic realm="SecOps Triage Workbench"');
      return res.status(401).send('Unauthorized');
    }
    next();
  });
  console.log('[auth] HTTP Basic Auth enabled');
} else {
  console.warn('[auth] WARNING: APP_AUTH_USER/APP_AUTH_PASS not set — app is unauthenticated');
}
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Persistent submission store — survives app restarts.
// Wraps Map so all existing route code works unchanged.
const configuredStorePath = process.env.SUBMISSIONS_DB_PATH || process.env.WEBAPP_SUBMISSIONS_DB_PATH;
const STORE_FILE = configuredStorePath
  ? configuredStorePath.replace(/\.db$/, '.json')
  : (fs.existsSync('/home') ? '/home/data/secops-triage/submissions.json' : path.join(__dirname, 'data', 'submissions.json'));

function _saveStore(map) {
  try {
    fs.mkdirSync(path.dirname(STORE_FILE), { recursive: true });
    const tmp = STORE_FILE + '.tmp';
    const obj = {};
    for (const [k, v] of map) {
      const { fileBuffer: _buf, ...safe } = v;
      obj[k] = safe;
    }
    fs.writeFileSync(tmp, JSON.stringify(obj), 'utf8');
    fs.renameSync(tmp, STORE_FILE);
  } catch (err) {
    console.error('[store] persist failed:', err.message);
  }
}

function _loadStore() {
  try {
    const data = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8'));
    return new Map(Object.entries(data));
  } catch {
    return new Map();
  }
}

class PersistentMap {
  constructor(initial) { this._m = initial; }
  get(id) { return this._m.get(id); }
  has(id) { return this._m.has(id); }
  set(id, v) { this._m.set(id, v); _saveStore(this._m); return this; }
  delete(id) { this._m.delete(id); _saveStore(this._m); return this; }
  values() { return this._m.values(); }
  keys() { return this._m.keys(); }
  entries() { return this._m.entries(); }
  [Symbol.iterator]() { return this._m[Symbol.iterator](); }
}

const submissions = new PersistentMap(_loadStore());
console.log(`[store] loaded ${[...submissions.keys()].length} submissions from ${STORE_FILE}`);

function safeSubmission(record) {
  const { fileBuffer: _buf, ...safe } = record;
  return safe;
}

function artifactTypeFromFileName(fileName) {
  const ext = String(fileName || '').split('.').pop().toLowerCase();
  return ext || 'file';
}

function isZipSubmission(record) {
  const type = String(record.artifact_type || '').toLowerCase();
  const fileName = String(record.fileName || '').toLowerCase();
  const mime = String(record.fileMimeType || '').toLowerCase();
  return type === 'zip' || fileName.endsWith('.zip') || mime.includes('zip');
}

function safeZipEntryName(entryPath) {
  const normalized = String(entryPath || '').replace(/\\/g, '/');
  if (!normalized || normalized.startsWith('/') || normalized.includes('\0')) return null;
  const parts = normalized.split('/').filter(Boolean);
  if (parts.length === 0 || parts.some((part) => part === '.' || part === '..')) return null;
  return parts.join('/');
}

async function readZipEntries(buffer) {
  const directory = await unzipper.Open.buffer(buffer);
  const entries = [];
  let totalBytes = 0;

  for (const entry of directory.files) {
    if (entry.type === 'Directory') continue;
    const safeName = safeZipEntryName(entry.path);
    if (!safeName) continue;
    if (entries.length >= MAX_ZIP_ENTRIES) {
      entries.push({ skipped: true, fileName: safeName, reason: 'zip_entry_limit_reached' });
      continue;
    }

    const size = Number(entry.vars?.uncompressedSize || entry.uncompressedSize || 0);
    if (size > MAX_ZIP_EXTRACTED_FILE_BYTES) {
      entries.push({ skipped: true, fileName: safeName, reason: 'file_too_large' });
      continue;
    }
    if (totalBytes + size > MAX_ZIP_TOTAL_EXTRACTED_BYTES) {
      entries.push({ skipped: true, fileName: safeName, reason: 'zip_total_size_limit_reached' });
      continue;
    }

    const fileBuffer = await entry.buffer();
    totalBytes += fileBuffer.length;
    entries.push({
      fileName: safeName,
      fileBuffer,
      fileSizeBytes: fileBuffer.length,
      artifact_type: artifactTypeFromFileName(safeName)
    });
  }

  return entries;
}

async function analyzeSingleSubmission(existing, id, options = {}) {
  const score = scoreSubmission(existing);
  const iocs = buildIocs(existing);

  const routing = routeToEngine({
    artifact_type: existing.artifact_type || 'unknown',
    url: existing.url || '',
    sha256: existing.sha256 || '',
    fileName: existing.fileName || '',
    requested_engine: options.requested_engine || existing.requested_engine || '',
    sensitive: existing.sensitive || false
  });

  const engine = getEngine(routing.selected_engine);
  const submitInput = {
    artifact_type: existing.artifact_type,
    url: existing.url,
    sha256: existing.sha256,
    sampleName: existing.sampleName,
    source: existing.source,
    fileBuffer: existing.fileBuffer || null,
    fileName: existing.fileName || null,
    fileMimeType: existing.fileMimeType || null
  };

  let engineJobResult = { engine_job_id: null, status: 'not_submitted' };
  let normalizedSummary = null;
  let evidenceRefs = [];

  try {
    engineJobResult = await engine.submit(submitInput);
    if (engineJobResult.engine_job_id && engineJobResult.status !== 'submitted') {
      normalizedSummary = await engine.getSummary(engineJobResult.engine_job_id);
      evidenceRefs = await engine.getEvidence(engineJobResult.engine_job_id, id);
    }
  } catch (err) {
    console.error(`[engine:${routing.selected_engine}] error during analyze:`, err.message);
    engineJobResult = { engine_job_id: null, status: 'engine_error' };
  }

  return {
    ...existing,
    status: 'analyzed',
    riskScore: score,
    iocs,
    selected_engine: routing.selected_engine,
    routing_reason: routing.routing_reason,
    fallback_used: routing.fallback_used,
    engine_job_id: engineJobResult.engine_job_id,
    engine_status: engineJobResult.status,
    verdict: normalizedSummary ? normalizedSummary.verdict : null,
    confidence: normalizedSummary ? normalizedSummary.confidence : null,
    normalized_summary: normalizedSummary,
    evidence_refs: evidenceRefs,
    analysis_result: {
      engine: routing.selected_engine,
      engine_job_id: engineJobResult.engine_job_id,
      status: engineJobResult.status,
      verdict: normalizedSummary ? normalizedSummary.verdict : null,
      confidence: normalizedSummary ? normalizedSummary.confidence : null,
      summary: normalizedSummary ? (normalizedSummary.summary || null) : null,
      evidence_refs: evidenceRefs,
    },
    updatedUtc: new Date().toISOString()
  };
}

function buildQueueMetrics() {
  const items = [...submissions.values()];
  const byStatus = {};
  const byVerdict = {};
  const byEngine = {};

  for (const item of items) {
    byStatus[item.status || 'unknown'] = (byStatus[item.status || 'unknown'] || 0) + 1;
    byVerdict[item.verdict || 'pending'] = (byVerdict[item.verdict || 'pending'] || 0) + 1;
    byEngine[item.selected_engine || 'unrouted'] = (byEngine[item.selected_engine || 'unrouted'] || 0) + 1;
  }

  const lastUpdatedUtc = items
    .map((item) => item.updatedUtc || item.createdUtc)
    .filter(Boolean)
    .sort()
    .at(-1) || null;

  return {
    total: items.length,
    queued: byStatus.queued || 0,
    analyzed: byStatus.analyzed || 0,
    published: items.filter((item) => item.mainPlatform && item.mainPlatform.published).length,
    sensitive: items.filter((item) => item.sensitive).length,
    byStatus,
    byVerdict,
    byEngine,
    lastUpdatedUtc
  };
}

function buildInteractiveSandboxStatus() {
  const enabled = ['true', '1', 'yes', 'on'].includes(String(process.env.INTERACTIVE_SANDBOX_ENABLED || '').toLowerCase());
  return {
    enabled,
    mode: process.env.INTERACTIVE_SANDBOX_MODE || 'placeholder',
    status: enabled ? 'ready_to_configure' : 'placeholder',
    bastion: {
      configured: Boolean(process.env.AZURE_BASTION_NAME || process.env.AZURE_BASTION_PORTAL_URL),
      name: process.env.AZURE_BASTION_NAME || '',
      resource_group: process.env.AZURE_RESOURCE_GROUP || '',
      portal_url: process.env.AZURE_BASTION_PORTAL_URL || ''
    },
    target: {
      vm_name: process.env.INTERACTIVE_SANDBOX_VM_NAME || process.env.CAPE_WORKER_VM_NAME || '',
      private_ip: process.env.INTERACTIVE_SANDBOX_PRIVATE_IP || process.env.CAPE_WORKER_PRIVATE_IP || '',
      protocol: process.env.INTERACTIVE_SANDBOX_PROTOCOL || 'rdp'
    },
    session_url: process.env.INTERACTIVE_SANDBOX_URL || process.env.AZURE_BASTION_PORTAL_URL || '',
    notes: 'Interactive console handoff is intentionally disabled until Bastion or an approved browser isolation endpoint is wired in.'
  };
}

function buildMainPlatformCaseUrl(caseId) {
  const base = process.env.SECOPS_PLATFORM_URL || process.env.SOC_MONITOR_PLATFORM_URL;
  if (!base) {
    return '';
  }

  return `${base.replace(/\/$/, '')}/cases/${caseId}`;
}

// Stub functions for optional features not available in sandbox mode
function scoreSubmission() {
  return 0; // No local scoring in sandbox mode
}

function buildIocs() {
  return []; // IOCs come from engine results
}

function enrichSubmission() {
  return null; // No intelligence enrichment in sandbox mode
}

async function pushToSecOps() {
  return { mode: 'sandbox', target: 'SecOps not configured' };
}

async function publishToMainPlatform() {
  return { mode: 'sandbox', target: 'main platform not configured' };
}

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'secops-triage-webapp' });
});

// Health/debug view of engine availability. Never exposes secrets
// (API keys, usernames). Built from config/engineConfig.buildEnginesStatus().
app.get('/api/engines/status', (_req, res) => {
  res.json({ engines: buildEnginesStatus() });
});

app.get('/api/ops/overview', (_req, res) => {
  res.json({
    health: { status: 'ok', service: 'secops-triage-webapp' },
    generatedUtc: new Date().toISOString(),
    queue: buildQueueMetrics(),
    engines: buildEnginesStatus(),
    interactiveSandbox: buildInteractiveSandboxStatus()
  });
});

app.get('/api/interactive-sandbox/status', (_req, res) => {
  res.json(buildInteractiveSandboxStatus());
});

// POST /api/submissions
// Accepts either:
//   application/json          — API / SecOps integration
//   multipart/form-data       — browser file upload (operator UI)
//
// The multer middleware only runs when the request is multipart;
// for JSON requests it is skipped and express.json() has already parsed the body.
app.post('/api/submissions', upload.single('file'), (req, res) => {
  // Merge body fields regardless of content-type
  const fields = req.body || {};
  const { sampleName, source, sha256, notes, artifact_type, url, sensitive, requested_engine } = fields;

  if (!sampleName || !source) {
    return res.status(400).json({ error: 'sampleName and source are required.' });
  }

  // File upload metadata (only present for multipart requests with a file)
  const uploadedFile = req.file || null;
  const fileName = uploadedFile ? uploadedFile.originalname : null;
  const fileMimeType = uploadedFile ? uploadedFile.mimetype : null;
  const fileSizeBytes = uploadedFile ? uploadedFile.size : null;

  // Buffer is held in memory for the lifetime of the submission object so the
  // engine adapter can forward it. It is intentionally NOT persisted to disk
  // by the Sandbox app itself.
  const fileBuffer = uploadedFile ? uploadedFile.buffer : null;

  // Derive artifact_type from file extension when not explicitly provided
  const resolvedType = (() => {
    if (artifact_type && artifact_type !== 'unknown') return artifact_type;
    if (fileName) {
      const ext = fileName.split('.').pop().toLowerCase();
      return ext || 'unknown';
    }
    return 'unknown';
  })();

  const id = nanoid(10);
  const createdUtc = new Date().toISOString();
  const record = {
    id,
    sampleName,
    source,
    sha256: sha256 || 'unknown',
    notes: notes || '',
    artifact_type: resolvedType,
    url: url || '',
    sensitive: sensitive === true || sensitive === 'true',
    requested_engine: requested_engine || '',
    // File upload fields (null when submitted as JSON without a file)
    fileName,
    fileMimeType,
    fileSizeBytes,
    fileBuffer, // not serialised to JSON responses (Buffer is excluded by JSON.stringify)
    status: 'queued',
    riskScore: null,
    iocs: [],
    intelligence: null,
    mainPlatform: {
      published: false,
      target: '',
      caseUrl: ''
    },
    selected_engine: null,
    routing_reason: null,
    fallback_used: null,
    engine_job_id: null,
    engine_status: null,
    verdict: null,
    confidence: null,
    normalized_summary: null,
    evidence_refs: [],
    analysis_result: null,
    createdUtc,
    updatedUtc: createdUtc
  };

  submissions.set(id, record);

  // Return the record without the fileBuffer (keeps response JSON-safe and small)
  const { fileBuffer: _buf, ...safeRecord } = record;
  return res.status(201).json(safeRecord);
});

app.get('/api/submissions', (_req, res) => {
  const items = [...submissions.values()]
    .sort((a, b) => (a.createdUtc < b.createdUtc ? 1 : -1))
    .map(safeSubmission);
  res.json(items);
});

app.post('/api/submissions/:id/analyze', async (req, res) => {
  const { id } = req.params;
  const existing = submissions.get(id);
  if (!existing) {
    return res.status(404).json({ error: 'Submission not found.' });
  }

  if (isZipSubmission(existing) && existing.fileBuffer && Buffer.isBuffer(existing.fileBuffer)) {
    let extracted;
    try {
      extracted = await readZipEntries(existing.fileBuffer);
    } catch (err) {
      const failed = {
        ...existing,
        status: 'analyzed',
        selected_engine: 'zipExtractor',
        engine_status: 'extract_failed',
        analysis_result: {
          engine: 'zipExtractor',
          status: 'extract_failed',
          summary: err.message
        },
        updatedUtc: new Date().toISOString()
      };
      submissions.set(id, failed);
      return res.status(400).json(safeSubmission(failed));
    }

    const children = [];
    const skipped = [];
    for (const entry of extracted) {
      if (entry.skipped) {
        skipped.push(entry);
        continue;
      }

      const childId = nanoid(10);
      const createdUtc = new Date().toISOString();
      const child = {
        id: childId,
        parent_id: id,
        parent_zip_name: existing.fileName || existing.sampleName,
        zip_entry_path: entry.fileName,
        sampleName: `${existing.sampleName} / ${path.basename(entry.fileName)}`,
        source: `${existing.source}:zip`,
        sha256: 'unknown',
        notes: `Extracted from ${existing.fileName || 'uploaded ZIP'} at ${entry.fileName}`,
        artifact_type: entry.artifact_type,
        url: '',
        sensitive: existing.sensitive,
        requested_engine: existing.requested_engine || 'cape',
        fileName: path.basename(entry.fileName),
        fileMimeType: 'application/octet-stream',
        fileSizeBytes: entry.fileSizeBytes,
        fileBuffer: entry.fileBuffer,
        status: 'queued',
        riskScore: null,
        iocs: [],
        intelligence: null,
        mainPlatform: {
          published: false,
          target: '',
          caseUrl: ''
        },
        selected_engine: null,
        routing_reason: null,
        fallback_used: null,
        engine_job_id: null,
        engine_status: null,
        verdict: null,
        confidence: null,
        normalized_summary: null,
        evidence_refs: [],
        analysis_result: null,
        createdUtc,
        updatedUtc: createdUtc
      };

      const analyzedChild = await analyzeSingleSubmission(child, childId, { requested_engine: child.requested_engine });
      submissions.set(childId, analyzedChild);
      children.push(safeSubmission(analyzedChild));
    }

    const updatedZip = {
      ...existing,
      status: 'analyzed',
      selected_engine: 'zipExtractor',
      routing_reason: 'artifact_type:zip',
      engine_status: 'expanded',
      riskScore: scoreSubmission(existing),
      iocs: buildIocs(existing),
      zip_children: children.map((child) => ({
        id: child.id,
        fileName: child.fileName,
        artifact_type: child.artifact_type,
        selected_engine: child.selected_engine,
        engine_job_id: child.engine_job_id,
        engine_status: child.engine_status
      })),
      zip_skipped: skipped,
      analysis_result: {
        engine: 'zipExtractor',
        status: 'expanded',
        summary: `Extracted ${children.length} file(s) from ZIP. Skipped ${skipped.length}.`,
        children: children.map((child) => ({
          id: child.id,
          fileName: child.fileName,
          artifact_type: child.artifact_type,
          selected_engine: child.selected_engine,
          engine_job_id: child.engine_job_id,
          engine_status: child.engine_status
        })),
        skipped
      },
      updatedUtc: new Date().toISOString()
    };

    submissions.set(id, updatedZip);
    return res.json(safeSubmission(updatedZip));
  }

  const updatedSingle = await analyzeSingleSubmission(existing, id);
  submissions.set(id, updatedSingle);
  return res.json(safeSubmission(updatedSingle));
});

app.post('/api/submissions/:id/enrich-intel', (req, res) => {
  const { id } = req.params;
  const existing = submissions.get(id);
  if (!existing) {
    return res.status(404).json({ error: 'Submission not found.' });
  }

  const intelligence = enrichSubmission(existing);
  const updated = {
    ...existing,
    status: existing.riskScore ? 'enriched' : existing.status,
    intelligence,
    updatedUtc: new Date().toISOString()
  };

  submissions.set(id, updated);
  return res.json(updated);
});

async function exportToSecOps(req, res) {
  const { id } = req.params;
  const existing = submissions.get(id);
  if (!existing) {
    return res.status(404).json({ error: 'Submission not found.' });
  }

  if (!existing.riskScore) {
    return res.status(400).json({ error: 'Run analysis before export.' });
  }

  const payload = {
    eventType: 'threat-triage.case.created',
    submittedAtUtc: existing.createdUtc,
    exportedAtUtc: new Date().toISOString(),
    case: {
      caseId: existing.id,
      sampleName: existing.sampleName,
      source: existing.source,
      url: existing.url || '',
      sha256: existing.sha256,
      status: existing.status,
      riskScore: existing.riskScore,
      iocs: existing.iocs,
      intelligence: existing.intelligence,
      notes: existing.notes
    }
  };

  try {
    const response = await pushToSecOps(payload);
    return res.json({ exported: true, target: response.target, mode: response.mode });
  } catch (error) {
    return res.status(502).json({ exported: false, error: error.message });
  }
}

app.post('/api/submissions/:id/export-secops', exportToSecOps);
app.post('/api/submissions/:id/export-soc', exportToSecOps); // compatibility alias for older sandbox UI builds

app.post('/api/submissions/:id/publish-main', async (req, res) => {
  const { id } = req.params;
  const existing = submissions.get(id);
  if (!existing) {
    return res.status(404).json({ error: 'Submission not found.' });
  }

  if (!existing.riskScore) {
    return res.status(400).json({ error: 'Run analysis before publishing.' });
  }

  const payload = {
    eventType: 'sandbox.case.publish',
    publishedAtUtc: new Date().toISOString(),
    sourceSystem: 'cyber-sandbox',
    case: {
      caseId: existing.id,
      sampleName: existing.sampleName,
      source: existing.source,
      sha256: existing.sha256,
      status: existing.status,
      riskScore: existing.riskScore,
      iocs: existing.iocs,
      intelligence: existing.intelligence,
      notes: existing.notes
    }
  };

  try {
    const response = await publishToMainPlatform(payload);
    const updated = {
      ...existing,
      mainPlatform: {
        published: true,
        target: response.target,
        caseUrl: buildMainPlatformCaseUrl(existing.id)
      },
      updatedUtc: new Date().toISOString()
    };
    submissions.set(id, updated);
    return res.json({ published: true, target: response.target, mode: response.mode, caseUrl: updated.mainPlatform.caseUrl });
  } catch (error) {
    return res.status(502).json({ published: false, error: error.message });
  }
});

// GET /api/submissions/:id/screenshots — probe CAPE for available screenshot indices
app.get('/api/submissions/:id/screenshots', async (req, res) => {
  const existing = submissions.get(req.params.id);
  if (!existing || !existing.engine_job_id || existing.selected_engine !== 'cape') {
    return res.json({ count: 0, urls: [] });
  }
  const cfg = getEngineConfig().cape;
  if (!cfg.baseUrl) return res.json({ count: 0, urls: [] });
  const urls = [];
  for (let i = 0; i < 10; i++) {
    try {
      const r = await fetch(`${cfg.baseUrl}/apiv2/tasks/get/screenshot/${existing.engine_job_id}/${i}/`);
      if (!r.ok) break;
      urls.push(`/api/submissions/${existing.id}/screenshot/${i}`);
    } catch { break; }
  }
  res.json({ count: urls.length, urls });
});

// GET /api/submissions/:id/screenshot/:num — proxy individual screenshot PNG from CAPE
app.get('/api/submissions/:id/screenshot/:num', async (req, res) => {
  const existing = submissions.get(req.params.id);
  if (!existing || !existing.engine_job_id) return res.sendStatus(404);
  const cfg = getEngineConfig().cape;
  if (!cfg.baseUrl) return res.sendStatus(503);
  const num = parseInt(req.params.num, 10);
  if (!Number.isFinite(num) || num < 1 || num > 50) return res.sendStatus(400);
  try {
    const r = await fetch(`${cfg.baseUrl}/apiv2/tasks/get/screenshot/${existing.engine_job_id}/${num}/`);
    if (!r.ok) return res.sendStatus(404);
    // CAPE returns JSON ({"error":true,"error_value":"No screenshots..."}) with HTTP 200
    // when the frame doesn't exist — don't pass that through as a broken image.
    const ct = r.headers.get('content-type') || '';
    if (ct.includes('application/json')) return res.sendStatus(404);
    const buf = Buffer.from(await r.arrayBuffer());
    res.setHeader('Content-Type', ct.includes('image') ? ct : 'image/jpeg');
    res.setHeader('Cache-Control', 'public, max-age=3600');
    res.send(buf);
  } catch { res.sendStatus(502); }
});

// GET /api/submissions/:id/task-status — poll live CAPE task status; updates record when complete
app.get('/api/submissions/:id/task-status', async (req, res) => {
  const existing = submissions.get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'not found' });
  if (!existing.engine_job_id || existing.selected_engine !== 'cape') {
    return res.json({ submission_status: existing.status, cape_status: null, engine_job_id: null });
  }
  const engine = getEngine('cape');
  const taskStatus = await engine.getStatus(existing.engine_job_id);
  const needsRefresh = existing.verdict == null
    || existing.engine_status === 'submitted'
    || (existing.normalized_summary && existing.normalized_summary.error)
    || (existing.normalized_summary && existing.normalized_summary.malscore == null);
  if (taskStatus.status === 'completed' && needsRefresh) {
    try {
      const summary = await engine.getSummary(existing.engine_job_id);
      const evidence = await engine.getEvidence(existing.engine_job_id, req.params.id);
      const okSummary = summary && !summary.error;
      const updated = {
        ...existing,
        status: 'analyzed',
        verdict: okSummary ? (summary.verdict || null) : null,
        confidence: okSummary ? (summary.confidence || null) : null,
        normalized_summary: okSummary ? summary : existing.normalized_summary,
        evidence_refs: evidence,
        engine_status: 'completed',
        analysis_result: {
          engine: existing.selected_engine,
          engine_job_id: existing.engine_job_id,
          status: 'completed',
          verdict: okSummary ? (summary.verdict || null) : null,
          confidence: okSummary ? (summary.confidence || null) : null,
          summary: okSummary ? (summary.summary || null) : null,
          evidence_refs: evidence,
        },
        updatedUtc: new Date().toISOString()
      };
      submissions.set(req.params.id, updated);
    } catch { /* non-fatal — status still returned */ }
  }
  res.json({ submission_status: existing.status, ...taskStatus });
});

// DELETE /api/submissions/:id — purge engine-side analysis, then remove from queue.
app.delete('/api/submissions/:id', async (req, res) => {
  const existing = submissions.get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'not found' });

  const related = [existing, ...[...submissions.values()].filter((item) => item.parent_id === existing.id)];
  const cleanup = [];
  for (const item of related) {
    if (item.selected_engine && item.engine_job_id) {
      const engine = getEngine(item.selected_engine);
      const result = await engine.cleanup(item.engine_job_id);
      cleanup.push({ id: item.id, ...result });
      if (!result.cleaned) {
      return res.status(502).json({
        error: 'backend purge failed; queue item was kept',
        cleanup
      });
      }
    }
  }

  for (const item of related) {
    submissions.delete(item.id);
  }
  res.json({ deleted: true, id: req.params.id, deleted_ids: related.map((item) => item.id), cleanup });
});

// POST /api/submissions/:id/resync — force-refresh summary + evidence from CAPE
app.post('/api/submissions/:id/resync', async (req, res) => {
  const existing = submissions.get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'not found' });
  if (!existing.engine_job_id) return res.status(400).json({ error: 'no engine job id' });

  const engine = getEngine(existing.selected_engine || 'cape');
  try {
    const summary = await engine.getSummary(existing.engine_job_id);
    const evidence = await engine.getEvidence(existing.engine_job_id, req.params.id);
    const updated = {
      ...existing,
      status: 'analyzed',
      verdict: summary && !summary.error ? (summary.verdict || null) : existing.verdict,
      confidence: summary && !summary.error ? (summary.confidence || null) : existing.confidence,
      normalized_summary: summary && !summary.error ? summary : existing.normalized_summary,
      // Always replace evidence with the freshly probed set — an empty array is a
      // valid result (e.g. non-detonating samples) and must clear stale phantom refs.
      evidence_refs: evidence,
      engine_status: 'completed',
      updatedUtc: new Date().toISOString()
    };
    submissions.set(req.params.id, updated);
    return res.json(safeSubmission(updated));
  } catch (err) {
    return res.status(502).json({ error: err.message });
  }
});

// GET /api/submissions/:id/evidence/:evidenceType — proxy binary evidence files from CAPE
app.get('/api/submissions/:id/evidence/:evidenceType', async (req, res) => {
  const existing = submissions.get(req.params.id);
  if (!existing || !existing.engine_job_id) return res.sendStatus(404);
  const cfg = getEngineConfig().cape;
  if (!cfg.baseUrl) return res.sendStatus(503);
  // capePath maps our short evidence type → the real CAPE endpoint segment.
  // Note: the screenshots ZIP lives at /get/screenshot/<id>/ (NOT /get/shots/).
  const allowed = {
    pcap: { capePath: 'pcap', filename: 'dump.pcap', mime: 'application/vnd.tcpdump.pcap' },
    dropped: { capePath: 'dropped', filename: 'dropped.zip', mime: 'application/zip' },
    shots: { capePath: 'screenshot', filename: 'screenshots.zip', mime: 'application/zip' }
  };
  const info = allowed[req.params.evidenceType];
  if (!info) return res.sendStatus(400);
  try {
    const r = await fetch(`${cfg.baseUrl}/apiv2/tasks/get/${info.capePath}/${existing.engine_job_id}/`);
    if (!r.ok) return res.sendStatus(404);
    // CAPE returns JSON ({"error":true,...}) with HTTP 200 when the artifact doesn't exist.
    const ct = r.headers.get('content-type') || '';
    if (ct.includes('application/json')) return res.sendStatus(404);
    const buf = Buffer.from(await r.arrayBuffer());
    res.setHeader('Content-Disposition', `attachment; filename="${info.filename}"`);
    res.setHeader('Content-Type', info.mime);
    res.send(buf);
  } catch { res.sendStatus(502); }
});

// Background poller — auto-finalises CAPE submissions once their task is reported.
// Runs every 30s; finds any submission that is still pending/unresolved and refreshes
// it from CAPE without requiring the UI to poll /task-status manually.
async function _pollPendingTasks() {
  const engine = getEngine('cape');
  for (const sub of submissions.values()) {
    if (sub.selected_engine !== 'cape' || !sub.engine_job_id) continue;
    const needsRefresh = !sub.verdict
      || sub.engine_status === 'submitted'
      || (sub.normalized_summary && sub.normalized_summary.malscore == null);
    if (!needsRefresh) continue;

    try {
      const taskStatus = await engine.getStatus(sub.engine_job_id);
      if (taskStatus.status !== 'completed') continue;

      const summary = await engine.getSummary(sub.engine_job_id);
      const evidence = await engine.getEvidence(sub.engine_job_id, sub.id);
      const okSummary = summary && !summary.error;
      submissions.set(sub.id, {
        ...sub,
        status: 'analyzed',
        verdict: okSummary ? (summary.verdict || null) : sub.verdict,
        confidence: okSummary ? (summary.confidence || null) : sub.confidence,
        normalized_summary: okSummary ? summary : sub.normalized_summary,
        evidence_refs: evidence,
        engine_status: 'completed',
        analysis_result: {
          engine: sub.selected_engine,
          engine_job_id: sub.engine_job_id,
          status: 'completed',
          verdict: okSummary ? (summary.verdict || null) : sub.verdict,
          confidence: okSummary ? (summary.confidence || null) : sub.confidence,
          summary: okSummary ? (summary.summary || null) : null,
          evidence_refs: evidence,
        },
        updatedUtc: new Date().toISOString()
      });
      console.log(`[poller] auto-closed submission ${sub.id} (task ${sub.engine_job_id}) verdict=${okSummary ? summary.verdict : 'n/a'}`);
    } catch (err) {
      console.error(`[poller] error refreshing ${sub.id}:`, err.message);
    }
  }
}

setInterval(_pollPendingTasks, 30_000);

app.listen(port, () => {
  console.log(`SecOps triage web app listening on port ${port}`);
});
