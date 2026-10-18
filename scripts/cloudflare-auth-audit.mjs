import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export function discoverAuthWorkers(root = '.') {
  const candidates = readdirSync(`${root}/services`, { withFileTypes: true }).filter(x => x.isDirectory()).map(x => `services/${x.name}/wrangler.toml`);
  candidates.push('secops/soc-monitor/worker/wrangler.toml');
  return candidates.flatMap(path => {
    let text; try { text = readFileSync(`${root}/${path}`, 'utf8'); } catch { return []; }
    if (!/^binding\s*=\s*"AUTH_DB"\s*$/m.test(text)) return [];
    const name = text.match(/^name\s*=\s*"([a-z0-9-]+)"/m)?.[1];
    return name ? [{ name, source: path }] : [];
  });
}

export function bindingSummary(settings) {
  const bindings = Array.isArray(settings?.bindings) ? settings.bindings : [];
  const signing = bindings.find(b => b.name === 'JWT_SIGNING_SECRET');
  const authDb = bindings.find(b => b.name === 'AUTH_DB');
  const textValue = name => bindings.find(b => b.name === name && b.type === 'plain_text')?.text;
  return { signingSecretBindingPresent: signing?.type === 'secret_text', authDatabaseBindingPresent: authDb?.type === 'd1',
    mldsa: { profile: textValue('AUTH_TOKEN_PROFILE') === 'ML-DSA-87' ? 'ML-DSA-87' : (bindings.some(b => b.name === 'AUTH_TOKEN_PROFILE') ? 'unverified' : 'not-configured'),
      publicKeyBindingPresent: bindings.some(b => b.name === 'MLDSA_PUBLIC_KEY'),
      privateKeyBindingPresent: bindings.some(b => b.name === 'MLDSA_PRIVATE_KEY'),
      keyIdBindingPresent: bindings.some(b => b.name === 'MLDSA_KEY_ID'),
      note: 'Presence only; key material, matching pairs and runtime authentication remain unverified' },
    debugResetTokenEnabled: textValue('DEBUG_RETURN_PASSWORD_RESET_TOKEN') === 'true',
    legacyAccessBindingNames: bindings.filter(b => ['ACCESS_TEAM_DOMAIN', 'ACCESS_AUD'].includes(b.name)).map(b => b.name),
    secretEntropy: 'unverified; secret values are not retrieved or compared' };
}

export function policySummary(policy) {
  const selectors = field => (Array.isArray(policy?.[field]) ? policy[field] : []).flatMap(rule => rule && typeof rule === 'object' ? Object.keys(rule) : []);
  return { decision: ['allow', 'deny', 'bypass', 'non_identity'].includes(policy?.decision) ? policy.decision : 'unknown',
    includeSelectors: selectors('include'), requireSelectors: selectors('require'), excludeSelectors: selectors('exclude'),
    includesEveryone: selectors('include').includes('everyone'),
    explicitMfaRequirement: Array.isArray(policy?.require) && policy.require.some(rule => rule?.auth_method?.auth_method === 'mfa'),
    note: 'Selector metadata only; no policy email addresses, identities, tokens or secret values' };
}

export async function auditAuthentication({ request, accountId, workers, requestSource }) {
  const report = { observedAt: new Date().toISOString(), scope: 'Read-only deployed Worker binding presence, source markers and legacy Access app/policy metadata',
    limits: ['Binding presence does not prove signing key entropy, equality between Workers, deployed source revision, or authentication success.', 'No authentication database rows, secret values, passwords, MFA seeds, credentials or login tokens are requested.', 'Cloudflare Access is removed from the feature branch; deployed remnants are inventoried for retirement only.'], workers: [] };
  let audience, legacyBindingNames = [];
  for (const worker of workers) {
    const response = await request(`/accounts/${accountId}/workers/scripts/${worker.name}/settings`);
    const row = { name: worker.name, source: worker.source, httpStatus: response.status, status: response.ok ? 'read' : 'unknown' };
    if (response.ok) {
      const settings = response.data.result?.settings ?? response.data.result;
      Object.assign(row, bindingSummary(settings));
      if (worker.name === 'auth-api') {
        const bindings = settings?.bindings ?? [];
        legacyBindingNames = row.legacyAccessBindingNames;
        audience = bindings.find(b => b.name === 'ACCESS_AUD' && b.type === 'plain_text')?.text;
      }
    }
    report.workers.push(row);
  }
  report.legacyAccess = { teamBindingPresent: legacyBindingNames.includes('ACCESS_TEAM_DOMAIN'), audienceBindingPresent: legacyBindingNames.includes('ACCESS_AUD'), sourceStatus: 'Removed from this branch; production removal requires reviewed deployment' };
  if (requestSource) {
    const source = await requestSource(`/accounts/${accountId}/workers/scripts/auth-api`);
    report.deployedAuthSource = { status: source.ok ? 'read' : 'unknown', httpStatus: source.status };
    if (source.ok && typeof source.body === 'string') Object.assign(report.deployedAuthSource, {
      legacyLoginMarkerPresent: source.body.includes('/access-login'),
      customAuthRemovalMarkerPresent: source.body.includes('password_setup_required') && source.body.includes('session identity mismatch'),
      sha256: createHash('sha256').update(source.body).digest('hex'),
    });
  }
  const appRows = [];
  report.legacyAccess.appInventory = { status: 'unknown', complete: false, matchingApps: [], pagesRead: 0 };
  for (let page = 1; page <= 20; page++) {
    const apps = await request(`/accounts/${accountId}/access/apps?per_page=100&page=${page}`);
    report.legacyAccess.appInventory.httpStatus = apps.status;
    if (!apps.ok || !Array.isArray(apps.data.result)) break;
    report.legacyAccess.appInventory.status = 'read';
    report.legacyAccess.appInventory.pagesRead++;
    appRows.push(...apps.data.result);
    const info = apps.data.result_info;
    if (apps.data.result.length === 0 ||
      typeof info?.total_pages === 'number' && page >= info.total_pages ||
      typeof info?.total_count === 'number' && appRows.length >= info.total_count) {
      report.legacyAccess.appInventory.complete = true;
      break;
    }
  }
  if (report.legacyAccess.appInventory.status === 'read') {
    const exactLegacyPath = domain => typeof domain === 'string' && /^(?:(?:auth|secops|auto|council|deceng|mail|operate|spyshield|atlas|labs|sandbox|godseye)\.)?basyrix\.com\/auth\/access-login\/?$/.test(domain);
    const matched = appRows.filter(app => (audience && app.aud === audience) || exactLegacyPath(app.domain));
    for (const app of matched) {
      const policies = await request(`/accounts/${accountId}/access/apps/${app.id}/policies`);
      report.legacyAccess.appInventory.matchingApps.push({ id: app.id, domain: app.domain, type: app.type, sessionDuration: app.session_duration, exactLegacyPath: exactLegacyPath(app.domain),
        audienceFingerprint: audience ? createHash('sha256').update(audience).digest('hex') : undefined, policiesStatus: policies.ok ? 'read' : 'unknown',
        policies: policies.ok && Array.isArray(policies.data.result) ? policies.data.result.map(policySummary) : undefined });
    }
  }
  return report;
}

async function main() {
  const token = process.env.CLOUDFLARE_API_TOKEN;
  const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
  if (!token || !accountId || !/^[a-f0-9]{20,40}$/.test(accountId)) throw new Error('Configured Cloudflare access is required');
  const report = await auditAuthentication({ accountId, workers: discoverAuthWorkers(), request: async path => {
    const response = await fetch(`https://api.cloudflare.com/client/v4${path}`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(20000), redirect: 'error' });
    const data = await response.json();
    return { ok: response.ok && data.success === true, status: response.status, data };
  }, requestSource: async path => {
    const response = await fetch(`https://api.cloudflare.com/client/v4${path}`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(20000), redirect: 'error' });
    return { ok: response.ok, status: response.status, body: await response.text() };
  } });
  mkdirSync('security-reports', { recursive: true });
  writeFileSync('security-reports/cloudflare-auth.json', JSON.stringify(report, null, 2) + '\n');
  for (const worker of report.workers) console.log(`${worker.name}: ${worker.status}; signing-secret binding=${worker.signingSecretBindingPresent ?? 'unknown'}; AUTH_DB binding=${worker.authDatabaseBindingPresent ?? 'unknown'}`);
  console.log(`Access app/policy read status: ${report.legacyAccess.appInventory.status}. Secret entropy remains unverified.`);
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main().catch(() => {
  console.error('Deployed auth audit could not complete; no credentials or raw provider responses logged.'); process.exitCode = 1;
});
