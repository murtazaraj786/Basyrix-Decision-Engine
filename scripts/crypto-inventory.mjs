import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

// Heuristics, not an AST or a proof of absence. Never emit source text or URLs:
// literals in source can contain credentials. Review changes using git diff.
export const rules = [
  ['webcrypto', /(?:crypto\.)?subtle\s*\./, 'Algorithm-dependent; inspect primitive and key handling'],
  ['random', /(?:crypto\.)?getRandomValues\s*\(|\brandomUUID\s*\(|\brandom_bytes\s*\(|\bnew_v4\s*\(|\bSecureRandom\b/, 'Entropy and output length require review'],
  ['native-crypto', /\b(?:createHmac|createHash|generateKeyPair|pbkdf2|scrypt|MessageDigest\.getInstance|Cipher\.getInstance|Signature\.getInstance)\s*\(/, 'Algorithm-dependent'],
  ['classical-public-key', /\b(?:RSA-OAEP|RSASSA|RS256|ES256|ECDH|ECDSA|Ed25519|X25519|SMIME|S\/MIME|OpenPGP)\b/, 'Classical public key; provider/library migration needed'],
  ['transport', /\bfetch\s*\(|\breqwest::|\bsecops_post\s*\(|\b(?:https|tls)\s*\.\s*(?:request|connect|get)\s*\(|\brequests\.(?:get|post|request)\s*\(/, 'TLS negotiation unknown from source'],
  ['os-credential-protection', /ProtectedData\]::(?:Protect|Unprotect)/, 'Windows DPAPI CurrentUser boundary; OS account compromise remains in scope'],
  ['tls-bypass', /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED/, 'Certificate validation bypass; inspect scope'],
  ['platform-storage', /\b(?:D1Database|R2Bucket|KVNamespace|DurableObjectNamespace)\b/, 'Provider encryption and backup policy unverified'],
];

export function scanSources(sources) {
  const findings = [];
  for (const { path, text } of sources) {
    const lines = text.split(/\r?\n/);
    for (const [rule, pattern, risk] of rules) {
      const matches = lines.flatMap((line, index) => pattern.test(line) ? [{ line, number: index + 1 }] : []);
      if (!matches.length) continue;
      findings.push({ path, rule, risk, lines: matches.map(m => m.number),
        fingerprint: createHash('sha256').update(matches.map(m => m.line.trim()).join('\n')).digest('hex') });
    }
  }
  return findings.sort((a, b) => `${a.path}:${a.rule}`.localeCompare(`${b.path}:${b.rule}`, 'en'));
}

export function compareBaseline(findings, baseline) {
  const normalize = rows => rows.map(({ path, rule, fingerprint }) => ({ path, rule, fingerprint }));
  return JSON.stringify(normalize(findings)) === JSON.stringify(normalize(baseline));
}

export function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

export function renderReport(findings, boundaries, css) {
  const rows = boundaries.map(b => `<tr><th scope="row">${escapeHtml(b.id)}</th>${['algorithm', 'owner', 'control', 'hndl', 'status', 'next'].map(k => `<td>${escapeHtml(b[k])}</td>`).join('')}</tr>`).join('');
  const files = findings.map(f => `<tr><td>${escapeHtml(f.path)}</td><td>${escapeHtml(f.rule)}</td><td>${f.lines.join(', ')}</td><td>${escapeHtml(f.risk)}</td></tr>`).join('');
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Basyrix | Cryptography migration</title><style>${css}\nbody{background:var(--bg);color:var(--text);font-family:var(--font-sans);margin:24px}h1{font-size:24px}p{max-width:80ch;color:var(--muted)}.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;vertical-align:top;padding:12px;border:1px solid var(--border)}th{color:var(--cyan)}h2{margin-top:32px}td:first-child{overflow-wrap:anywhere}</style><h1>Cryptography migration</h1><p>Source review only. Basyrix is not verified quantum-safe. No live TLS, provider configuration, secret entropy, or backup attestation has been verified. Passing the inventory check means reviewed source matches its baseline.</p><h2>Trust boundaries</h2><div class="scroll"><table><thead><tr>${['Boundary', 'Algorithm / dependency', 'Owner', 'Control', 'Harvest risk', 'Migration status', 'Next evidence'].map(v => `<th>${v}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table></div><h2>Source evidence</h2><p>Heuristic matches include comments, examples and test fixtures. Line references identify review candidates; no code or credential values are included. Dynamic algorithms, dependencies and unsupported languages can escape detection.</p><div class="scroll"><table><thead><tr><th>File</th><th>Rule</th><th>Lines</th><th>Review</th></tr></thead><tbody>${files}</tbody></table></div></html>`;
}

function main() {
  const update = process.argv.includes('--update-baseline');
  if (update && process.argv.includes('--check')) throw new Error('Choose --check or --update-baseline');
  const paths = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' }).split('\0').filter(Boolean);
  const sources = paths.filter(p => /\.(?:ts|tsx|js|mjs|html|py|kt|java|sh|ps1|rs|ya?ml|toml)$/.test(p) &&
    !/(?:^|\/)(?:vendor|node_modules|test|tests)\//.test(p) && !/\.(?:test|spec)\./.test(p) &&
    !p.startsWith('scripts/crypto-inventory.mjs'))
    .map(path => ({ path, text: readFileSync(path, 'utf8') }));
  const findings = scanSources(sources);
  const baselinePath = 'docs/security/crypto-baseline.json';
  if (update) writeFileSync(baselinePath, JSON.stringify(findings.map(({ path, rule, fingerprint }) => ({ path, rule, fingerprint })), null, 2) + '\n');
  const baseline = JSON.parse(readFileSync(baselinePath, 'utf8'));
  const boundaries = JSON.parse(readFileSync('docs/security/crypto-boundaries.json', 'utf8'));
  for (const b of boundaries) {
    for (const key of ['id', 'algorithm', 'owner', 'control', 'hndl', 'status', 'next', 'sources']) {
      if (!b[key]?.length) throw new Error(`Missing boundary metadata: ${b.id}/${key}`);
    }
    for (const path of b.sources) if (!paths.includes(path)) throw new Error(`Missing boundary source: ${b.id}/${path}`);
  }
  mkdirSync('security-reports', { recursive: true });
  const report = { schemaVersion: 1, verification: 'source-only; live posture unknown', boundaries, findings };
  writeFileSync('security-reports/crypto-inventory.json', JSON.stringify(report, null, 2) + '\n');
  writeFileSync('security-reports/crypto-inventory.html', renderReport(findings, boundaries, readFileSync('design/tokens.css', 'utf8')));
  if (!compareBaseline(findings, baseline)) {
    console.error('Cryptographic source changed. Review git diff, update boundaries, then explicitly run --update-baseline.');
    process.exitCode = 1;
  } else console.log(`Cryptographic inventory: ${findings.length} reviewed file/rule findings; ${boundaries.length} trust boundaries. Live posture unknown.`);
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main();
