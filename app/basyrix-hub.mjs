/** Basyrix community collector SDK. Apache-2.0. Node 20+ / Workers / modern fetch runtimes.
 * Run collectors in infrastructure you control. Never publish credentials in a manifest. */
export class HubClient {
  constructor({ url, key, fetch: send = globalThis.fetch, sleep = ms => new Promise(r => setTimeout(r, ms)), maxRetries = 4 }) {
    const target = new URL(url);
    if (target.protocol !== 'https:' || target.username || target.password || target.search || target.hash || !/^\/hub\/v1\/receive\/[a-zA-Z0-9-]+$/.test(target.pathname)) throw new Error('Use the HTTPS source URL returned by Basyrix');
    if (!/^[0-9a-f]{64}$/i.test(key)) throw new Error('Use the one-time 256-bit source credential');
    this.url = target.href; this.key = key; this.fetch = send; this.sleep = sleep; this.maxRetries = Number.isInteger(maxRetries) ? Math.max(0, Math.min(8, maxRetries)) : 4;
  }
  async send(events) {
    if (!Array.isArray(events) || !events.length) throw new Error('Send a non-empty event array');
    let accepted = 0; let batch = []; let bytes = 16;
    const flush = async () => { if (!batch.length) return; const response = await this.submit(batch); accepted += response.accepted; batch = []; bytes = 16; };
    for (const event of events) {
      if (!event || typeof event !== 'object' || Array.isArray(event)) throw new Error('Each event must be a JSON object');
      const id = event.id ?? event._id ?? event.SystemAlertId;
      if (typeof id !== 'string' || !id || id.length > 128) throw new Error('Supply a stable string event ID for safe retries');
      const size = new TextEncoder().encode(JSON.stringify(event)).length;
      if (size > 16384) throw new Error('Event exceeds 16 KiB; normalize it before sending');
      if (batch.length === 100 || bytes + size + 1 > 240000) await flush();
      batch.push(event); bytes += size + 1;
    }
    await flush(); return { accepted };
  }
  async submit(events) {
    const body = JSON.stringify({ events });
    for (let attempt = 0; ; attempt++) {
      let response;
      try { response = await this.fetch(this.url, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(30000), headers: { 'content-type': 'application/json', 'x-api-key': this.key }, body }); }
      catch { if (attempt >= this.maxRetries) throw new Error('Basyrix source unavailable; retain your collector checkpoint and retry later'); await this.sleep(Math.min(30000, 1000 * 2 ** attempt)); continue; }
      if (response.status === 202) { const result = await response.json(); if (result.accepted !== events.length) throw new Error('Incomplete source acknowledgement; retain your checkpoint'); return result; }
      if ((response.status === 429 || response.status >= 500) && attempt < this.maxRetries) { const retry = Number(response.headers.get('retry-after')); await this.sleep(Number.isFinite(retry) && retry > 0 ? Math.min(60000, retry * 1000) : Math.min(30000, 1000 * 2 ** attempt)); continue; }
      // Never follow redirects or include response bodies that might contain sensitive evidence.
      throw new Error(`Basyrix rejected the batch (${response.status}); retain your checkpoint`);
    }
  }
}

export function manifest({ name, kind = 'integration', license = 'Apache-2.0', content = {}, permissions = ['write:tenant-logs'] }) {
  if (!name || !['integration','detection','playbook','dashboard','parser','hunt','policy','pack','runbook'].includes(kind)) throw new Error('Choose a name and supported content kind');
  return { schema_version: '1.0', name, kind, license, permissions, execution: kind === 'integration' ? 'external-sdk' : 'content-only', content };
}
