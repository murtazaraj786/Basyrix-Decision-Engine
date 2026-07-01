const { requestJson } = require('./httpClient');

async function pushToSoc(payload) {
  const target = process.env.SOC_WEBHOOK_URL;
  if (!target) {
    return { mode: 'dry-run', target: 'SOC_WEBHOOK_URL not set' };
  }

  const token = process.env.SOC_WEBHOOK_TOKEN || '';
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
  pushToSoc
};
