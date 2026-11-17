// Idempotent release provisioning. Key material only enters wrangler over stdin.
// Refuse to invent a replacement when ciphertext exists: restore the original key instead.
import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
const cwd = new URL('../rust/secops-data/', import.meta.url);
function wrangler(args, input) { return execFileSync('npx',['--yes','wrangler@4.158.0',...args],{cwd,input,encoding:'utf8',stdio:['pipe','pipe','pipe']}); }
const keys = JSON.parse(wrangler(['secret','list']));
if (keys.some(k => k.name === 'HUB_SEAL_KEY')) { console.log('Connector encryption key already provisioned.'); }
else {
  const query=sql => JSON.parse(wrangler(['d1','execute','SOC_MONITOR_DB','--remote','--json','--command',sql]))[0].results;
  const exists=query("SELECT name FROM sqlite_master WHERE type='table' AND name='hub_connections'");
  if (exists.length && query('SELECT count(*) AS n FROM hub_connections')[0].n > 0) throw Error('Encrypted connections exist. Restore HUB_SEAL_KEY from approved recovery storage; a replacement was not generated.');
  try { wrangler(['secret','put','HUB_SEAL_KEY'],randomBytes(32).toString('hex')); }
  catch { throw Error('Connector encryption key provisioning failed; provider output withheld.'); }
  console.log('Provisioned a new connector encryption key.');
}
