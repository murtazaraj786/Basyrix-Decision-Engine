import { Hono } from 'hono';
import type { Env } from './env';
import type { AuthContext } from '../../shared/auth';
import { accessibleMailboxes, sendableView } from './access';
import * as store from './store';
import { activePqKey, ensurePqc } from './pqc';
import { validateEnvelope } from './encryption';
import { verifyEnvelope } from '../client/crypto.mjs';

const app = new Hono<{ Bindings: Env; Variables: { auth: AuthContext } }>();
interface Migration { id: string; message_id: string; tenant_id: string; owner: string; revision: string; expires: number; committed: string | null }
interface Stage { migration_id: string; media_id: string; r2_key: string; size: number }
async function removeQueued(env: Env, row: { r2_key: string }): Promise<boolean> {
  try { await env.MAIL_ATTACHMENTS.delete(row.r2_key); await env.AUTH_DB.prepare('DELETE FROM mail_pq_cleanup WHERE r2_key = ?').bind(row.r2_key).run(); return true; }
  catch { return false; }
}
export async function cleanupPqc(env: Env, auth: AuthContext) {
  await ensurePqc(env.AUTH_DB);
  const { results: expired } = await env.AUTH_DB.prepare('SELECT * FROM mail_pq_migration WHERE owner = ? AND tenant_id = ? AND expires < ? AND committed IS NULL LIMIT 20').bind(auth.subject, auth.tenant_id, Date.now()).all<Migration>();
  for (const item of expired) {
    const marker = 'expired:' + crypto.randomUUID();
    await env.AUTH_DB.batch([
      env.AUTH_DB.prepare('UPDATE mail_pq_migration SET committed = ? WHERE id = ? AND committed IS NULL AND expires < ?').bind(marker, item.id, Date.now()),
      env.AUTH_DB.prepare(`INSERT OR IGNORE INTO mail_pq_cleanup (r2_key, tenant_id, owner, message_id, reason, created_at) SELECT r2_key, ?, ?, ?, 'expired-stage', ? FROM mail_pq_stage WHERE migration_id = ? AND EXISTS (SELECT 1 FROM mail_pq_migration WHERE id = ? AND committed = ?)`).bind(auth.tenant_id, auth.subject, item.message_id, new Date().toISOString(), item.id, item.id, marker),
    ]);
  }
  const { results } = await env.AUTH_DB.prepare('SELECT r2_key FROM mail_pq_cleanup WHERE owner = ? AND tenant_id = ? LIMIT 50').bind(auth.subject, auth.tenant_id).all<{ r2_key: string }>();
  const deleted = await Promise.all(results.map(row => removeQueued(env, row)));
  return { checked: results.length, deleted: deleted.filter(Boolean).length, remaining_in_batch: deleted.filter(v => !v).length };
}
async function owned(c: any, id: string) {
  const auth: AuthContext = c.get('auth');
  const message = await store.getMessage(c.env.AUTH_DB, id, auth.tenant_id);
  if (!message || !sendableView(await accessibleMailboxes(c.env, auth), message.from_address)) return null;
  return message;
}
app.post('/:messageId', async c => {
  const message = await owned(c, c.req.param('messageId'));
  if (!message || message.envelope?.version !== 1 || message.encryption_mode !== 'portal' || message.folder === 'outbox') return c.json({ detail: 'Legacy secure message unavailable for migration.' }, 409);
  const auth = c.get('auth'); await ensurePqc(c.env.AUTH_DB);
  const id = crypto.randomUUID();
  await c.env.AUTH_DB.prepare('INSERT INTO mail_pq_migration (id, message_id, tenant_id, owner, revision, expires) VALUES (?, ?, ?, ?, ?, ?)').bind(id, message.id, auth.tenant_id, auth.subject, message.updated_at, Date.now() + 1800000).run();
  return c.json({ migration_id: id, message });
});
async function migration(c: any): Promise<Migration | null> {
  const auth: AuthContext = c.get('auth'); await ensurePqc(c.env.AUTH_DB);
  return c.env.AUTH_DB.prepare('SELECT * FROM mail_pq_migration WHERE id = ? AND owner = ? AND tenant_id = ? AND expires > ? AND committed IS NULL').bind(c.req.param('migrationId'), auth.subject, auth.tenant_id, Date.now()).first();
}
app.put('/staging/:migrationId/media/:mediaId', async c => {
  const item = await migration(c);
  const message = item && await owned(c, item.message_id);
  const original = message?.media.find(v => v.id === c.req.param('mediaId'));
  if (!item || !message || !original || message.updated_at !== item.revision) return c.json({ detail: 'Migration unavailable or message changed.' }, 409);
  if (c.req.header('content-type') !== 'application/octet-stream' || c.req.header('x-mail-encrypted') !== '2') return c.json({ detail: 'Encrypted file required.' }, 400);
  const data = await c.req.arrayBuffer();
  if (data.byteLength < 16 || data.byteLength > 25 * 1048576 + 416) return c.json({ detail: 'Invalid encrypted file size.' }, 400);
  const r2_key = `outbound-pqc/${item.message_id}/${crypto.randomUUID()}`;
  await c.env.MAIL_ATTACHMENTS.put(r2_key, data, { httpMetadata: { contentType: 'application/octet-stream' } });
  const old = await c.env.AUTH_DB.prepare('SELECT * FROM mail_pq_stage WHERE migration_id = ? AND media_id = ?').bind(item.id, original.id).first<Stage>();
  const staged = old ? null : await c.env.AUTH_DB.prepare(`INSERT OR IGNORE INTO mail_pq_stage (migration_id, media_id, r2_key, size) SELECT ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM mail_pq_migration WHERE id = ? AND committed IS NULL AND expires > ?)`).bind(item.id, original.id, r2_key, data.byteLength, item.id, Date.now()).run();
  if (!staged || staged.meta.changes !== 1) {
    await c.env.MAIL_ATTACHMENTS.delete(r2_key).catch(() => {});
    return c.json({ detail: 'This attachment is already staged or migration has closed.' }, 409);
  }
  return c.json({ id: original.id, content_id: original.content_id });
});
app.post('/staging/:migrationId/commit', async c => {
  const item = await migration(c), auth = c.get('auth');
  const message = item && await owned(c, item.message_id);
  if (!item || !message || message.envelope?.version !== 1 || message.updated_at !== item.revision) return c.json({ detail: 'Migration unavailable or message changed.' }, 409);
  const body = await c.req.json().catch(() => ({}));
  let envelope;
  try { envelope = validateEnvelope(body.envelope); if (envelope.version !== 2) throw new Error(); await verifyEnvelope(envelope); }
  catch { return c.json({ detail: 'Invalid version-2 envelope.' }, 400); }
  const key = await activePqKey(c.env.AUTH_DB, auth.tenant_id, message.from_address);
  if (!key || key.fingerprint !== envelope.sender?.fingerprint || key.public_key !== envelope.sender.public_key || envelope.sender.address !== message.from_address || envelope.message_id !== message.id) return c.json({ detail: 'Verified sending identity required.' }, 400);
  const required = new Set([...message.to, ...message.cc, ...message.bcc, message.from_address].map(v => v.toLowerCase()));
  if (required.size !== envelope.recipients.length || envelope.recipients.some(v => !required.has(v.address))) return c.json({ detail: 'Migration must retain all delivery recipients and sender access.' }, 400);
  for (const slot of envelope.recipients) {
    const recipient = await activePqKey(c.env.AUTH_DB, auth.tenant_id, slot.address);
    if ((slot.method === 'pq-hpke' && recipient?.fingerprint !== slot.key_fingerprint) || (slot.method === 'secret-256' && recipient)) return c.json({ detail: 'Recipient key changed. Restart sealing.' }, 409);
  }
  const { results } = await c.env.AUTH_DB.prepare('SELECT * FROM mail_pq_stage WHERE migration_id = ?').bind(item.id).all<Stage>();
  if (results.length !== message.media.length || message.media.some(m => !results.some(s => s.media_id === m.id))) return c.json({ detail: 'Every legacy attachment must be re-encrypted.' }, 400);
  const commit = crypto.randomUUID(), now = new Date().toISOString();
  const statements = [
    c.env.AUTH_DB.prepare(`UPDATE mail_pq_migration SET committed = ? WHERE id = ? AND committed IS NULL AND expires > ? AND EXISTS (SELECT 1 FROM mail_message WHERE id = ? AND updated_at = ? AND envelope_json = ? AND folder <> 'outbox')`).bind(commit, item.id, Date.now(), message.id, item.revision, JSON.stringify(message.envelope)),
    c.env.AUTH_DB.prepare(`UPDATE mail_message SET envelope_json = ?, subject = 'Secure message', body_html = NULL, body_text = NULL, updated_at = ? WHERE id = ? AND EXISTS (SELECT 1 FROM mail_pq_migration WHERE id = ? AND committed = ?)`).bind(JSON.stringify(envelope), now, message.id, item.id, commit),
  ];
  statements.push(c.env.AUTH_DB.prepare(`INSERT OR IGNORE INTO mail_pq_cleanup (r2_key, tenant_id, owner, message_id, reason, created_at) SELECT r2_key, ?, ?, ?, 'legacy-plaintext', ? FROM mail_media WHERE message_id = ? AND EXISTS (SELECT 1 FROM mail_pq_migration WHERE id = ? AND committed = ?)`).bind(auth.tenant_id, auth.subject, message.id, now, message.id, item.id, commit));
  statements.push(c.env.AUTH_DB.prepare(`UPDATE mail_media SET r2_key = (SELECT s.r2_key FROM mail_pq_stage s WHERE s.migration_id = ? AND s.media_id = mail_media.id), size = (SELECT s.size FROM mail_pq_stage s WHERE s.migration_id = ? AND s.media_id = mail_media.id), filename = 'encrypted', content_type = 'application/octet-stream', kind = 'file' WHERE message_id = ? AND EXISTS (SELECT 1 FROM mail_pq_migration WHERE id = ? AND committed = ?)`).bind(item.id, item.id, message.id, item.id, commit));
  statements.push(c.env.AUTH_DB.prepare(`INSERT OR IGNORE INTO mail_pq_media (media_id, message_id, created_at) SELECT media_id, ?, ? FROM mail_pq_stage WHERE migration_id = ? AND EXISTS (SELECT 1 FROM mail_pq_migration WHERE id = ? AND committed = ?)`).bind(message.id, now, item.id, item.id, commit));
  const updated = await c.env.AUTH_DB.batch(statements);
  if (updated[0].meta.changes !== 1) return c.json({ detail: 'Message changed; migration was not committed.' }, 409);
  const cleanup = await Promise.all(message.media.map(m => removeQueued(c.env, m)));
  return c.json({ migrated: true, prior_exposure_reversed: false, plaintext_objects_deleted: cleanup.every(Boolean), cleanup_retry_available: true, backup_retention_unverified: true });
});
app.delete('/staging/:migrationId', async c => {
  const item = await migration(c);
  if (!item) return c.json({ detail: 'Migration unavailable.' }, 409);
  const marker = 'aborted:' + crypto.randomUUID();
  const stopped = await c.env.AUTH_DB.batch([
    c.env.AUTH_DB.prepare('UPDATE mail_pq_migration SET committed = ? WHERE id = ? AND committed IS NULL').bind(marker, item.id),
    c.env.AUTH_DB.prepare(`INSERT OR IGNORE INTO mail_pq_cleanup (r2_key, tenant_id, owner, message_id, reason, created_at) SELECT r2_key, ?, ?, ?, 'aborted-stage', ? FROM mail_pq_stage WHERE migration_id = ? AND EXISTS (SELECT 1 FROM mail_pq_migration WHERE id = ? AND committed = ?)`).bind(item.tenant_id, item.owner, item.message_id, new Date().toISOString(), item.id, item.id, marker),
  ]);
  if (stopped[0].meta.changes !== 1) return c.json({ detail: 'Migration already committed.' }, 409);
  const { results } = await c.env.AUTH_DB.prepare('SELECT * FROM mail_pq_stage WHERE migration_id = ?').bind(item.id).all<Stage>();
  const cleanup = await Promise.all(results.map(row => removeQueued(c.env, row)));
  return c.json({ aborted: true, staged_objects_deleted: cleanup.every(Boolean) });
});
export default app;
