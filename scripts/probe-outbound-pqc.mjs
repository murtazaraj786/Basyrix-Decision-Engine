import tls from 'node:tls';
import https from 'node:https';
import { mkdirSync, writeFileSync } from 'node:fs';

// Public, read-only destinations wired into the SecOps scheduled feed and geo paths.
const endpoints = [
  ['URLhaus', 'https://urlhaus.abuse.ch/downloads/csv_recent/'],
  ['ThreatFox', 'https://threatfox.abuse.ch/export/json/recent/'],
  ['Feodo Tracker', 'https://feodotracker.abuse.ch/downloads/ipblocklist.json'],
  ['MalwareBazaar', 'https://bazaar.abuse.ch/export/csv/recent/'],
  ['OpenPhish', 'https://openphish.com/feed.txt'],
  ['IPsum', 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt'],
  ['Emerging Threats', 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt'],
  ['Tor Project', 'https://check.torproject.org/torbulkexitlist'],
  ['Spamhaus DROP', 'https://www.spamhaus.org/drop/drop_v4.json'],
  ['GeoIP', 'https://freeipapi.com/api/json/1.1.1.1'],
  ['Cloudflare DNS', 'https://cloudflare-dns.com/dns-query?name=example.com&type=A'],
  // No API keys sent. HTTP rejection is expected; TLS support is independent.
  ['Google Map Tiles (browser)', 'https://tile.googleapis.com/'],
  ['Google Maps JavaScript (browser)', 'https://maps.googleapis.com/'],
  ['Google Places (server)', 'https://places.googleapis.com/'],
  ['Google Maps static assets (browser)', 'https://maps.gstatic.com/'],
];

function handshake(hostname, group) {
  return new Promise(resolve => {
    let socket, settled = false;
    const finish = result => {
      if (settled) return;
      settled = true;
      socket?.destroy();
      resolve(result);
    };
    try {
      socket = tls.connect({ host: hostname, port: 443, servername: hostname,
        rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
        ecdhCurve: group }, () => finish({ success: socket.authorized,
        protocol: socket.getProtocol(), group: socket.getEphemeralKeyInfo()?.name,
        certificateVerified: socket.authorized,
        certificateKey: socket.getPeerX509Certificate()?.publicKey.asymmetricKeyType }));
      socket.setTimeout(15000, () => finish({ success: false, error: 'timeout' }));
      socket.on('error', e => finish({ success: false, error: e.code ?? 'TLS_ERROR' }));
    } catch { finish({ success: false, error: 'GROUP_UNAVAILABLE' }); }
  });
}

function get(url, depth = 0) {
  return new Promise(resolve => {
    const req = https.get(url, { headers: { 'user-agent': 'Basyrix-PQC-Compatibility-Check/1.0', accept: new URL(url).hostname === 'cloudflare-dns.com' ? 'application/dns-json' : '*/*' } }, res => {
      const location = res.headers.location;
      const status = res.statusCode;
      const transport = { url, protocol: res.socket.getProtocol(),
        group: res.socket.getEphemeralKeyInfo()?.name ?? 'unknown',
        certificateVerified: res.socket.authorized };
      res.destroy();
      if (status >= 300 && status < 400 && location && depth < 4) {
        const next = new URL(location, url);
        if (next.protocol !== 'https:') { resolve({ status, error: 'non-HTTPS redirect' }); return; }
        get(next.href, depth + 1).then(result => resolve({ ...result,
          transports: [transport, ...(result.transports ?? [])],
          redirects: [next.href, ...(result.redirects ?? [])] }));
      } else resolve({ status, finalUrl: url, transports: [transport] });
    });
    req.setTimeout(15000, () => req.destroy(Object.assign(new Error('timeout'), { code: 'TIMEOUT' })));
    req.on('error', e => resolve({ error: e.code ?? 'HTTP_ERROR' }));
  });
}

if (process.env.HTTPS_PROXY || process.env.HTTP_PROXY || process.env.ALL_PROXY) {
  throw new Error('TLS evidence requires an unintercepted runner');
}
const report = { observedAt: new Date().toISOString(), node: process.version,
  openssl: process.versions.openssl,
  limits: ['Independent runner handshakes, not Cloudflare-origin connection evidence.',
    'No assertion of FIPS module validation or PQ certificate authentication.',
    'Known feed/geo paths only; optional customer-configured integrations excluded.'], endpoints: [] };
for (const [name, url] of endpoints) {
  const hostname = new URL(url).hostname;
  const [hybrid, nistCurveHybrids, classicalControl, http] = await Promise.all([
    handshake(hostname, 'X25519MLKEM768'),
    handshake(hostname, 'SecP256r1MLKEM768:SecP384r1MLKEM1024'),
    handshake(hostname, 'X25519:P-256:P-384'), get(url),
  ]);
  const redirectHosts = [...new Set((http.redirects ?? []).map(u => new URL(u).hostname))].filter(h => h !== hostname);
  const redirectTls = [];
  for (const host of redirectHosts) redirectTls.push({ hostname: host, hybrid: await handshake(host, 'X25519MLKEM768') });
  const row = { name, url, hybrid, nistCurveHybrids, classicalControl, http, redirectTls };
  report.endpoints.push(row);
  console.log(JSON.stringify(row));
}
mkdirSync('security-reports', { recursive: true });
writeFileSync('security-reports/outbound-pqc.json', JSON.stringify(report, null, 2) + '\n');
