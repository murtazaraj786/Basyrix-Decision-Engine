import tls from 'node:tls';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { certificateMetadata } from './cloudflare-pqc.mjs';

export function requiredHybridOptions(hostname) {
  if (!/^(?:[a-z0-9-]+\.)*basyrix\.com$/.test(hostname)) throw new Error('Only Basyrix hostnames may be probed');
  return { host: hostname, port: 443, servername: hostname, rejectUnauthorized: true,
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' };
}

export function probe(hostname) {
  return new Promise(resolve => {
    let socket;
    let settled = false;
    const finish = result => {
      if (settled) return;
      settled = true;
      socket?.destroy();
      resolve({ hostname, observedAt: new Date().toISOString(), ...result });
    };
    try {
      socket = tls.connect(requiredHybridOptions(hostname), () => {
        const group = socket.getEphemeralKeyInfo()?.name ?? 'unknown';
        const cert = socket.getPeerCertificate();
        const pem = cert.raw ? `-----BEGIN CERTIFICATE-----\n${cert.raw.toString('base64')}\n-----END CERTIFICATE-----` : null;
        finish({ status: socket.authorized && group === 'X25519MLKEM768' ? 'verified-hybrid-key-exchange' : 'unverified',
          protocol: socket.getProtocol(), group, certificateVerified: socket.authorized,
          certificate: certificateMetadata(pem),
          scope: 'One visitor-to-edge handshake; no claim about origin TLS, accepted alternative algorithms, or FIPS module validation' });
      });
      socket.setTimeout(15000, () => finish({ status: 'failed', reason: 'timeout; no classical retry' }));
      socket.on('error', error => finish({ status: 'failed', reason: error.code ?? 'TLS handshake error', classicalRetry: false }));
    } catch { finish({ status: 'failed', reason: 'required hybrid group unavailable or invalid hostname', classicalRetry: false }); }
  });
}

async function main() {
  // This tool must run on a runner whose network path is not intercepted. Never
  // mistake an HTTPS CONNECT proxy's leaf certificate for Cloudflare evidence.
  if (process.env.HTTPS_PROXY || process.env.HTTP_PROXY || process.env.ALL_PROXY) throw new Error('Use an unintercepted runner for TLS evidence');
  const path = 'security-reports/cloudflare-pqc.json';
  const report = JSON.parse(readFileSync(path, 'utf8'));
  const hostnames = [...new Set((report.endpoints.dns.records ?? []).map(r => r.name))].filter(h => /^(?:[a-z0-9-]+\.)*basyrix\.com$/.test(h));
  report.edgeHandshakes = [];
  for (let i = 0; i < hostnames.length; i += 4) report.edgeHandshakes.push(...await Promise.all(hostnames.slice(i, i + 4).map(probe)));
  report.edgeProbeRuntime = { node: process.version, openssl: process.versions.openssl };
  writeFileSync(path, JSON.stringify(report, null, 2) + '\n');
  for (const p of report.edgeHandshakes) console.log(`${p.hostname}: ${p.status}; group=${p.group ?? 'unknown'}; certificate key=${p.certificate?.keyAlgorithm ?? 'unknown'}; signature=${p.certificate?.signatureAlgorithm ?? 'unknown'}`);
  // A successful workflow must never mean "no hostnames" or conceal a failed
  // required-group handshake. This is only the edge key-exchange acceptance gate.
  if (!report.edgeHandshakes.length || report.edgeHandshakes.some(p => p.status !== 'verified-hybrid-key-exchange')) process.exitCode = 1;
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main().catch(() => {
  console.error('TLS evidence unavailable; use an unintercepted runner with hybrid-capable TLS support.');
  process.exitCode = 1;
});
