const { requestJson } = require('./httpClient');

async function pushToSecOps(payload) {
  const target = process.env.SECOPS_WEBHOOK_URL || process.env.SOC_WEBHOOK_URL;
  if (!target) {
    return { mode: 'dry-run', target: 'SECOPS_WEBHOOK_URL not set' };
  }

  const token = process.env.SECOPS_WEBHOOK_TOKEN || process.env.SOC_WEBHOOK_TOKEN || '';
  const headers = {
    'Content-Type': 'application/json'
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  await requestJson(target, {
    method: 'POST',
    headers,
    body: payload,
    timeoutMs: 10000
  });
  return { mode: 'live', target };
}

module.exports = {
  pushToSecOps,
  pushToSoc: pushToSecOps
};
