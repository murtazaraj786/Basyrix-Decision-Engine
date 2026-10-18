import { X509Certificate } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export function certificateMetadata(pem) {
  if (typeof pem !== 'string' || !pem.includes('-----BEGIN CERTIFICATE-----')) return { keyAlgorithm: 'unknown', reason: 'public certificate unavailable' };
  try {
    const cert = new X509Certificate(pem);
    const keyAlgorithm = cert.publicKey.asymmetricKeyType ?? 'unknown';
    return { keyAlgorithm, fips204Key: /^ml-dsa-(44|65|87)$/.test(keyAlgorithm),
      signatureAlgorithm: cert.signatureAlgorithm ?? 'unknown', signatureAlgorithmOid: cert.signatureAlgorithmOid ?? 'unknown',
      fingerprint256: cert.fingerprint256,
      validFrom: cert.validFrom, validTo: cert.validTo };
  } catch { return { keyAlgorithm: 'unknown', reason: 'certificate could not be parsed by this runtime' }; }
}

export function safeSettings(rows) {
  // Zone settings do not contain key material, but use an allowlist anyway.
  return (Array.isArray(rows) ? rows : []).filter(row => row && typeof row.id === 'string' &&
    (/^(?:ssl|tls_1_3|min_tls_version|always_use_https|automatic_https_rewrites)$/.test(row.id) || /key_exchange|compliance|post_quantum/.test(row.id)))
    .map(({ id, value, editable }) => ({ id, value, editable }));
}

export function safeErrorReasons(errors) {
  // Classify known provider errors without retaining arbitrary response text,
  // which can include account details or user-controlled input.
  return [...new Set((Array.isArray(errors) ? errors : []).map(error => {
    const message = typeof error?.message === 'string' ? error.message : '';
    if (/permission|authentication|authorization|not authorized|access denied/i.test(message)) return 'access-restricted';
    if (/advanced certificate manager/i.test(message) &&
      /not (?:enabled|activated)|must (?:be|have)|requires? advanced certificate manager|only available (?:for|to)|enable advanced certificate manager/i.test(message)) {
      return 'advanced-certificate-manager-required';
    }
    if (/advanced certificate manager/i.test(message)) return 'advanced-certificate-manager-access-unresolved';
    return 'provider-error-unclassified';
  }))];
}

export async function auditCloudflare({ request, zoneId, accountId }) {
  const calls = [
    ['settings', `/zones/${zoneId}/settings`],
    ['aopSettings', `/zones/${zoneId}/origin_tls_client_auth/settings`],
    ['aopCertificates', `/zones/${zoneId}/origin_tls_client_auth`],
    ['aopHostnames', `/zones/${zoneId}/origin_tls_client_auth/hostnames`],
    ['aopHostnameCertificates', `/zones/${zoneId}/origin_tls_client_auth/hostnames/certificates`],
    ['customTrustStore', `/zones/${zoneId}/acm/custom_trust_store`],
    ['workerRoutes', `/zones/${zoneId}/workers/routes`],
    ['dns', `/zones/${zoneId}/dns_records?per_page=100&page=1`],
    ...(accountId ? [['workerDomains', `/accounts/${accountId}/workers/domains`]] : []),
  ];
  const report = { schemaVersion: 1, observedAt: new Date().toISOString(), zoneId,
    scope: 'Cloudflare API configuration and public certificates only; no private key retrieval; no configuration mutations',
    limits: ['Key algorithm does not establish use on an active handshake or FIPS module certification.', 'Worker routes and custom domains do not require customer-managed origin TLS keys.', 'Missing permissions and absent public certificates mean unknown, not noncompliance.'], endpoints: {} };
  for (const [name, path] of calls) {
    const response = await request(path);
    const section = { status: response.ok ? 'read' : 'unknown', httpStatus: response.status };
    if (!response.ok) {
      section.errorCodes = (response.data?.errors ?? []).map(e => e.code).filter(x => typeof x === 'number');
      section.errorReasons = safeErrorReasons(response.data?.errors);
      report.endpoints[name] = section; continue;
    }
    const result = response.data.result;
    if (name === 'settings') section.settings = safeSettings(result);
    else if (name === 'aopSettings') section.enabled = typeof result?.enabled === 'boolean' ? result.enabled : 'unknown';
    else if (['aopCertificates', 'aopHostnameCertificates', 'customTrustStore'].includes(name)) {
      const rows = Array.isArray(result) ? result : Array.isArray(result?.certificates) ? result.certificates : result?.id ? [result] : [];
      section.certificates = rows.map(row => ({ id: row.id, status: row.status, expiresOn: row.expires_on,
        ...certificateMetadata(row.certificate ?? row.certificates ?? row.pem) }));
      section.fips204KeyEvidence = section.certificates.some(c => c.fips204Key === true);
    } else if (name === 'dns') {
      section.records = (Array.isArray(result) ? result : []).filter(r => ['A', 'AAAA', 'CNAME'].includes(r.type))
        .map(({ name, type, proxied }) => ({ name, type, proxied }));
      section.totalPages = response.data.result_info?.total_pages;
      section.complete = response.data.result_info?.total_pages === 1;
      // Do not output record contents (origin addresses or verification tokens).
    } else {
      section.records = (Array.isArray(result) ? result : Array.isArray(result?.hostnames) ? result.hostnames : [])
        .map(row => Object.fromEntries(['id', 'hostname', 'pattern', 'service', 'script', 'enabled', 'cert_id'].filter(k => row[k] !== undefined).map(k => [k, row[k]])));
    }
    report.endpoints[name] = section;
  }
  return report;
}

async function main() {
  const token = process.env.CLOUDFLARE_API_TOKEN;
  const zoneId = process.env.CLOUDFLARE_ZONE_ID;
  const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
  if (!token || !zoneId) throw new Error('CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID must be configured; values are never logged.');
  if (!/^[a-f0-9]{20,40}$/.test(zoneId) || accountId && !/^[a-f0-9]{20,40}$/.test(accountId)) throw new Error('Invalid Cloudflare identifiers');
  const report = await auditCloudflare({ zoneId, accountId, request: async path => {
    const response = await fetch(`https://api.cloudflare.com/client/v4${path}`, {
      headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(20000), redirect: 'error',
    });
    const data = await response.json();
    return { ok: response.ok && data.success === true, status: response.status, data };
  } });
  mkdirSync('security-reports', { recursive: true });
  writeFileSync('security-reports/cloudflare-pqc.json', JSON.stringify(report, null, 2) + '\n');
  console.log('Cloudflare read-only audit saved to security-reports/cloudflare-pqc.json. No key material or configuration changes.');
  for (const [name, section] of Object.entries(report.endpoints)) console.log(`${name}: ${section.status} (HTTP ${section.httpStatus})`);
  if (report.endpoints.settings.status !== 'read') process.exitCode = 1;
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch(() => { console.error('Cloudflare audit failed; check configured access and provider availability. No response bodies or credentials logged.'); process.exitCode = 1; });
}
