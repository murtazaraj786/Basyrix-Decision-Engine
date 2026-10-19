import { SUITE, unb64, verify, canonical } from '../client/crypto.mjs';
import { migrateOnce, schemaFingerprint } from '../../shared/migrate';
import { ensureMailboxSchema } from './store';

export function validatePqcEnvelope(value: unknown): void {
  const e = value as Record<string, any>;
  const exact = (object: Record<string, unknown>, fields: string[]) => {
    if (!object || typeof object !== 'object' || Array.isArray(object) || Object.keys(object).sort().join(',') !== fields.sort().join(',')) throw new Error('Unknown or missing envelope fields');
  };
  exact(e, ['version', 'suite', 'algorithm', 'message_id', 'sender', 'iv', 'ciphertext', 'signature', 'recipients']);
  if (e.version !== 2 || e.suite !== SUITE || e.algorithm !== 'AES-256-GCM' || !/^msg-[a-f0-9-]{36}$/.test(e.message_id)) throw new Error('Unsupported PQ envelope');
  exact(e.sender, ['address', 'public_key', 'fingerprint']);
  if (typeof e.sender.address !== 'string' || e.sender.address.length > 254 || e.sender.address !== e.sender.address.trim().toLowerCase() || !e.sender.address.includes('@') || !/^[a-f0-9]{128}$/.test(e.sender.fingerprint)) throw new Error('Invalid sender');
  if (typeof e.sender.public_key !== 'string' || e.sender.public_key.length > 6000) throw new Error('Invalid public identity');
  if (typeof e.ciphertext !== 'string' || e.ciphertext.length > 1000000 || unb64(e.ciphertext).length < 16) throw new Error('Invalid ciphertext');
  unb64(e.iv, 12); unb64(e.signature, 4627);
  if (!Array.isArray(e.recipients) || !e.recipients.length || e.recipients.length > 101) throw new Error('Invalid recipient count');
  const addresses = new Set();
  for (const slot of e.recipients) {
    if (slot.method === 'pq-hpke') { exact(slot, ['address', 'method', 'key_fingerprint', 'enc', 'wrapped_key', 'signature']); unb64(slot.enc, 1568); if (!/^[a-f0-9]{128}$/.test(slot.key_fingerprint)) throw new Error('Invalid key ID'); }
    else if (slot.method === 'secret-256') { exact(slot, ['address', 'method', 'salt', 'iv', 'wrapped_key', 'signature']); unb64(slot.salt, 32); unb64(slot.iv, 12); }
    else throw new Error('Classical wrapping is forbidden in version 2');
    unb64(slot.wrapped_key, 48); unb64(slot.signature, 4627);
    if (typeof slot.address !== 'string' || slot.address.length > 254 || slot.address !== slot.address.trim().toLowerCase() || !slot.address.includes('@') || addresses.has(slot.address)) throw new Error('Invalid or duplicate recipient');
    addresses.add(slot.address);
  }
}

import { PQC_SCHEMA as SCHEMA } from './pqc-schema';

const ready = new WeakSet<object>();
export async function ensurePqc(db: D1Database): Promise<void> {
  if (ready.has(db)) return;
  await migrateOnce(db, 'mail-pqc', schemaFingerprint(SCHEMA), async () => { for (const sql of SCHEMA) await db.prepare(sql).run(); });
  ready.add(db);
}
export interface PqKey { fingerprint: string; tenant_id: string; address: string; public_key: string; owner: string; previous: string | null; transition_signature: string | null; created_at: string; disabled: number }
export interface PqChallenge { id: string; tenant_id: string; owner: string; address: string; public_key: string; fingerprint: string; nonce_hash: string; expires: number; commit_token: string | null; purpose: 'enroll' | 'suspend' }
export async function activePqKey(db: D1Database, tenant: string, address: string, includeDisabled = false): Promise<PqKey | null> {
  await ensurePqc(db);
  await ensureMailboxSchema(db);
  const validOwner = `EXISTS (SELECT 1 FROM users u JOIN mail_mailbox_member mm ON mm.user_id = u.id JOIN mail_mailbox mb ON mb.id = mm.mailbox_id WHERE u.id = k.owner AND u.status = 'active' AND mm.can_send = 1 AND mb.tenant_id = k.tenant_id AND mb.address = k.address AND mb.status IN ('active', 'pending_manual'))`;
  return db.prepare(`SELECT k.*, CASE WHEN h.disabled = 1 OR NOT ${validOwner} THEN 1 ELSE 0 END AS disabled FROM mail_pq_key k JOIN mail_pq_head h ON h.fingerprint = k.fingerprint AND h.tenant_id = k.tenant_id AND h.address = k.address WHERE h.tenant_id = ? AND h.address = ?` + (includeDisabled ? '' : ` AND h.disabled = 0 AND ${validOwner}`)).bind(tenant, address.toLowerCase()).first<PqKey>();
}
export async function commitIdentity(db: D1Database, challenge: PqChallenge, proof: { nonce: string; signature: string; previous_signature?: string; approval_hash: string }, prior: PqKey | null): Promise<boolean> {
  const registration = { domain: 'BX-MAIL-REGISTER-2', challenge_id: challenge.id, address: challenge.address, public_key: challenge.public_key, nonce: proof.nonce };
  if (!verify(registration, proof.signature, challenge.public_key) || (prior && !verify(registration, proof.previous_signature ?? '', prior.public_key))) return false;
  const token = crypto.randomUUID(), now = new Date().toISOString();
  const results = await db.batch([
    db.prepare(`UPDATE mail_pq_challenge SET commit_token = ? WHERE id = ? AND commit_token IS NULL AND expires > ? AND COALESCE((SELECT fingerprint FROM mail_pq_head WHERE tenant_id = ? AND address = ?), '') = ? AND NOT EXISTS (SELECT 1 FROM mail_pq_key WHERE fingerprint = ?) AND approval_hash = ? AND approval_expires > ?`)
      .bind(token, challenge.id, Date.now(), challenge.tenant_id, challenge.address, prior?.fingerprint ?? '', challenge.fingerprint, proof.approval_hash, Date.now()),
    db.prepare(`INSERT OR IGNORE INTO mail_pq_key (fingerprint, tenant_id, address, public_key, owner, previous, transition_signature, transition_payload, created_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM mail_pq_challenge WHERE id = ? AND commit_token = ?)`)
      .bind(challenge.fingerprint, challenge.tenant_id, challenge.address, challenge.public_key, challenge.owner, prior?.fingerprint ?? null, proof.previous_signature ?? null, prior ? canonical(registration) : null, now, challenge.id, token),
    db.prepare(`INSERT INTO mail_pq_head (tenant_id, address, fingerprint) SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM mail_pq_challenge WHERE id = ? AND commit_token = ?) ON CONFLICT(tenant_id, address) DO UPDATE SET fingerprint = excluded.fingerprint, disabled = 0`)
      .bind(challenge.tenant_id, challenge.address, challenge.fingerprint, challenge.id, token),
  ]);
  return results[0].meta.changes === 1;
}
export const registrationContext = (id: string, address: string, public_key: string) => ({ domain: 'BX-MAIL-ENROLL-2', challenge_id: id, address, public_key });
