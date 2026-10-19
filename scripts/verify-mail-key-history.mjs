import { readFileSync } from 'node:fs';
import { fingerprint, verify } from '../services/mail-api/client/crypto.mjs';
const [file, anchor] = process.argv.slice(2);
if (!file || !/^[a-f0-9]{128}$/.test(anchor ?? '')) throw new Error('Usage: node scripts/verify-mail-key-history.mjs public-history.json independently-trusted-fingerprint');
const history = JSON.parse(readFileSync(file, 'utf8'));
if (!history.complete || !Array.isArray(history.entries) || history.entries.length > 1000) throw new Error('History is incomplete');
const start = history.entries.findIndex(key => key.fingerprint === anchor);
if (start < 0) throw new Error('Independently trusted anchor not found');
for (let index = start; index < history.entries.length; index++) {
  const key = history.entries[index];
  if (key.address !== history.address || await fingerprint(key.public_key) !== key.fingerprint) throw new Error('Invalid key binding');
  if (index > start) {
    const previous = history.entries[index - 1], payload = JSON.parse(key.transition_payload);
    if (key.previous !== previous.fingerprint || payload.domain !== 'BX-MAIL-REGISTER-2' || payload.address !== key.address || payload.public_key !== key.public_key || !verify(payload, key.transition_signature, previous.public_key)) throw new Error('Invalid forward key transition');
  }
}
console.log(JSON.stringify({ passed: true, independentlyTrustedAnchor: anchor, forwardTransitions: history.entries.length - start - 1, priorEntriesVerified: false, independentTransparencyWitness: false }));
