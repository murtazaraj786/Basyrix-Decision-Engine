const axios = require('axios');

function toSeverity(riskScore) {
  if (riskScore >= 85) {
    return 'critical';
  }
  if (riskScore >= 70) {
    return 'high';
  }
  if (riskScore >= 45) {
    return 'medium';
  }
  return 'low';
}

function toConfidence(riskScore) {
  const normalized = (Number(riskScore || 0) / 99);
  return Math.max(0, Math.min(1, Number(normalized.toFixed(2))));
}

function toDashboardEventPayload(payload) {
  const c = payload.case || {};
  const timestamp = payload.publishedAtUtc || new Date().toISOString();
  const severity = toSeverity(c.riskScore);
  const confidence = toConfidence(c.riskScore);

  return {
    event_id: `sandbox-${c.caseId || 'unknown'}`,
    timestamp,
    customer_id: process.env.SOC_MONITOR_CUSTOMER_ID || 'Customer A',
    category: 'Threat Intel',
    title: c.sampleName || 'Sandbox Submission',
    severity,
    confidence,
    source_systems: ['cyber-sandbox', c.source || 'sandbox'],
    status: c.status || 'open',
    summary: `Sandbox case ${c.caseId || 'unknown'} scored ${c.riskScore || 0}.`,
    linked_records: {
      case_id: c.caseId || '',
      sha256: c.sha256 || '',
      source: c.source || '',
      ioc_count: Array.isArray(c.iocs) ? c.iocs.length : 0,
      notes: c.notes || ''
    }
  };
}

function toSandboxSubmitUrlPayload(payload) {
  const c = payload.case || {};

  return {
    customer_id: process.env.SOC_MONITOR_CUSTOMER_ID || 'local-sandbox',
    submitted_by: process.env.SOC_MONITOR_SUBMITTED_BY || 'sandbox-test',
    url: c.url || 'http://example.com',
    environment_profile: process.env.SOC_MONITOR_ENVIRONMENT_PROFILE || 'windows-latest',
    network_profile: process.env.SOC_MONITOR_NETWORK_PROFILE || 'default'
  };
}

function buildOutboundPayload(payload) {
  const ingestMode = (process.env.SOC_MONITOR_INGEST_MODE || 'dashboard-event').toLowerCase();
  if (ingestMode === 'dashboard-event') {
    return toDashboardEventPayload(payload);
  }

  if (ingestMode === 'sandbox-submit-url') {
    return toSandboxSubmitUrlPayload(payload);
  }

  return payload;
}

async function publishToMainPlatform(payload) {
  const baseUrl = process.env.SOC_MONITOR_PLATFORM_URL;
  const ingestUrl = process.env.SOC_MONITOR_INGEST_URL;

  if (!baseUrl && !ingestUrl) {
    return { mode: 'dry-run', target: 'SOC monitor platform not configured' };
  }

  const target = ingestUrl || 'http://127.0.0.1:8000/ingest/torq/dashboard-event';
  const token = process.env.SOC_MONITOR_TOKEN || '';
  const authType = (process.env.SOC_MONITOR_AUTH_TYPE || 'bearer').toLowerCase();
  const apiKeyHeader = process.env.SOC_MONITOR_API_KEY_HEADER || 'x-api-key';
  const headers = { 'Content-Type': 'application/json' };

  if (token && authType === 'bearer') {
    headers.Authorization = `Bearer ${token}`;
  }
  if (token && authType === 'apikey') {
    headers[apiKeyHeader] = token;
  }

  const outbound = buildOutboundPayload(payload);
  await axios.post(target, outbound, { headers, timeout: 10000 });
  return { mode: 'live', target };
}

module.exports = {
  publishToMainPlatform
};
