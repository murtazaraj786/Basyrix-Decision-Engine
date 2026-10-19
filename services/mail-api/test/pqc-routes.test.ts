import { beforeEach, describe, expect, it, vi } from 'vitest';
const session = vi.hoisted(() => ({ subject: 'alice', tenant_id: 't1', roles: ['mail'], correlation_id: 'test', kind: 'session' }));
vi.mock('../../shared/auth', async importOriginal => ({ ...await importOriginal<any>(), authenticate: async () => session, requireSurfaceAccess: () => null }));
import { app } from '../src/index';
import { sqliteD1 } from './sqlite-d1';
import * as store from '../src/store';
import { activePqKey, ensurePqc } from '../src/pqc';
import * as C from '../client/crypto.mjs';
import type { Env } from '../src/env';

let db: ReturnType<typeof sqliteD1>, env: Env;
let objects: Map<string, ArrayBuffer>;
const address = 'alice@basyrix.com';
function request(path: string, body?: unknown, method = 'POST', headers = {}) {
  return app.request('/mail' + path, { method, headers: { 'content-type': 'application/json', ...headers }, ...(body === undefined ? {} : { body: body instanceof ArrayBuffer ? body : JSON.stringify(body) }) }, env);
}
beforeEach(async () => {
  session.subject = 'alice'; session.tenant_id = 't1'; session.kind = 'session';
  db = sqliteD1(); store.resetSchemaCacheForTests(); store.resetMailboxSchemaCacheForTests(); objects = new Map();
  db.raw.exec("CREATE TABLE users (id TEXT PRIMARY KEY, status TEXT NOT NULL); INSERT INTO users (id, status) VALUES ('alice', 'active');");
  env = { AUTH_DB: db, MAIL_PQC_ENABLED: 'true', MAIL_PQC_STRICT: 'true', MAIL_ATTACHMENTS: {
    put: async (key: string, data: ArrayBuffer) => { objects.set(key, data); },
    get: async (key: string) => objects.has(key) ? { body: objects.get(key) } : null,
    delete: async (key: string) => { objects.delete(key); },
  } } as unknown as Env;
  const mailbox = await store.createMailbox(db, { tenant_id: 't1', address, display_name: 'Alice', kind: 'routing', backend: 'cloudflare', provider_id: 'rule-alice', status: 'active', manual_steps: [], created_by: 'admin' });
  await store.setMember(db, { mailbox_id: mailbox.id, user_id: 'alice', can_send: true, added_by: 'admin' });
});
async function challenge(identity: any) {
  const response = await request('/pqc/challenge', { address, public_key: identity.public_key });
  expect(response.status).toBe(200);
  const data: any = await response.json();
  const context = { domain: 'BX-MAIL-ENROLL-2', challenge_id: data.challenge_id, address, public_key: identity.public_key };
  const nonce = C.b64(await C.hpkeOpen(identity, data, context));
  const proof = { domain: 'BX-MAIL-REGISTER-2', challenge_id: data.challenge_id, address, public_key: identity.public_key, nonce };
  // Simulate only the approval row auth-api owns; mail-api still checks its
  // purpose binding, TTL and atomic consumption against real SQLite.
  const approval = 'test-only-approval-' + crypto.randomUUID();
  const approvalHash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(approval)))].map(v => v.toString(16).padStart(2, '0')).join('');
  await db.prepare('UPDATE mail_pq_challenge SET approval_hash = ?, approval_expires = ? WHERE id = ?').bind(approvalHash, Date.now() + 60000, data.challenge_id).run();
  return { proof, body: { challenge_id: data.challenge_id, nonce, signature: C.sign(proof, identity), approval } };
}
async function enroll(identity: any, previous?: any) {
  const item = await challenge(identity);
  if (previous) (item.body as any).previous_signature = C.sign(item.proof, previous);
  const response = await request('/pqc/identities', item.body); expect(response.status).toBe(200); return item;
}

describe('PQ mail authorization, storage and migration', () => {
  it('keeps enrollment and new PQ writes behind the release gate', async () => {
    env.MAIL_PQC_ENABLED = 'false';
    expect((await request('/pqc/challenge', { address, public_key: 'none' })).status).toBe(409);
    const status = await request('/pqc/status', undefined, 'GET');
    expect((await status.json() as any).enabled).toBe(false);
  });
  it('requires ownership, session authentication, both private keys and fresh approval', async () => {
    const identity = await C.createIdentity(address);
    session.subject = 'mallory';
    expect((await request('/pqc/challenge', { address, public_key: identity.public_key })).status).toBe(403);
    session.subject = 'alice'; session.kind = 'api_key';
    expect((await request('/pqc/challenge', { address, public_key: identity.public_key })).status).toBe(403);
    session.kind = 'session';
    const item = await challenge(identity);
    expect((await request('/pqc/identities', { ...item.body, approval: 'wrong' })).status).toBe(409);
    expect((await request('/pqc/identities', { ...item.body, nonce: C.b64(new Uint8Array(32)) })).status).toBe(400);
    expect((await request('/pqc/identities', item.body)).status).toBe(200);
    expect((await request('/pqc/identities', item.body)).status).toBe(409);
    session.tenant_id = 'other'; expect(await activePqKey(db, session.tenant_id, address)).toBeNull();
  });

  it('requires the previous identity signature for rotation and rejects stale enrollment', async () => {
    const first = await C.createIdentity(address), second = await C.createIdentity(address);
    await enroll(first);
    const item = await challenge(second);
    expect((await request('/pqc/identities', item.body)).status).toBe(409);
    expect((await request('/pqc/identities', { ...item.body, previous_signature: C.sign(item.proof, first) })).status).toBe(200);
    expect((await activePqKey(db, 't1', address))?.fingerprint).toBe(second.fingerprint);
    expect(await db.prepare('SELECT fingerprint FROM mail_pq_key WHERE fingerprint = ?').bind(first.fingerprint).first()).not.toBeNull();
    const expired = await challenge(await C.createIdentity(address));
    await db.prepare('UPDATE mail_pq_challenge SET approval_expires = 0 WHERE id = ?').bind(expired.body.challenge_id).run();
    expect((await request('/pqc/identities', { ...expired.body, previous_signature: C.sign(expired.proof, second) })).status).toBe(409);
  });

  it('persists ciphertext-only secure drafts and rejects plaintext upload and downgrade', async () => {
    const identity = await C.createIdentity(address); await enroll(identity);
    const id = 'msg-' + crypto.randomUUID();
    const sealed = await C.seal({ subject: 'PRIVATE SUBJECT', body_html: '<p>PRIVATE BODY</p>', media: [] }, [{ address, public_key: identity.public_key }], identity, id);
    const body = { id, from: address, to: ['external@example.com'], subject: 'Secure message', encryption_mode: 'portal', envelope: sealed.envelope };
    expect((await request('/drafts', { ...body, subject: 'PRIVATE SUBJECT' })).status).toBe(400);
    expect((await request('/drafts', { ...body, body_html: 'PRIVATE BODY' })).status).toBe(400);
    const saved = await request('/drafts', body); expect(saved.status).toBe(200);
    const row = await db.prepare('SELECT * FROM mail_message WHERE id = ?').bind(id).first();
    expect(JSON.stringify(row)).not.toContain('PRIVATE');
    expect((await request('/drafts/' + id + '/media', new TextEncoder().encode('PRIVATE FILE').buffer, 'POST', { 'content-type': 'application/pdf', 'x-filename': 'PRIVATE.pdf' })).status).toBe(400);
    expect(objects.size).toBe(0);
    const file = await C.encryptFile(new File(['PRIVATE FILE'], 'PRIVATE.pdf', { type: 'application/pdf' }));
    const uploaded = await request('/drafts/' + id + '/media', await file.blob.arrayBuffer(), 'POST', { 'content-type': 'application/octet-stream', 'x-filename': 'encrypted', 'x-mail-encrypted': '2' });
    expect(uploaded.status).toBe(200);
    for (const data of objects.values()) expect(new TextDecoder().decode(data)).not.toContain('PRIVATE');
    expect((await request('/drafts', { ...body, envelope: { ...sealed.envelope, recipients: [{ ...sealed.envelope.recipients[0], method: 'public-key' }] } })).status).toBe(400);
  });

  it('suspends new encryption without erasing history or allowing unsigned replacement', async () => {
    const identity = await C.createIdentity(address); await enroll(identity);
    const item = await challenge(identity);
    // Enrollment approval cannot be repurposed to suspend a key.
    expect((await request('/pqc/revoke', item.body)).status).toBe(409);
    await db.prepare("UPDATE mail_pq_challenge SET purpose = 'suspend' WHERE id = ?").bind(item.body.challenge_id).run();
    expect((await request('/pqc/revoke', item.body)).status).toBe(200);
    expect(await activePqKey(db, 't1', address)).toBeNull();
    expect((await activePqKey(db, 't1', address, true))?.fingerprint).toBe(identity.fingerprint);
    const replacement = await C.createIdentity(address), next = await challenge(replacement);
    expect((await request('/pqc/identities', next.body)).status).toBe(409);
    expect((await request('/pqc/identities', { ...next.body, previous_signature: C.sign(next.proof, identity) })).status).toBe(200);
    expect((await activePqKey(db, 't1', address))?.fingerprint).toBe(replacement.fingerprint);
    await db.prepare("UPDATE users SET status = 'disabled' WHERE id = 'alice'").run();
    expect(await activePqKey(db, 't1', address)).toBeNull();
    expect((await activePqKey(db, 't1', address, true))?.disabled).toBe(1);
  });

  it('atomically migrates legacy mail and files, preserves recipient links and refuses stage overwrite', async () => {
    const identity = await C.createIdentity(address); await enroll(identity);
    const id = 'msg-' + crypto.randomUUID();
    const legacy: any = { version: 1, algorithm: 'AES-256-GCM', iv: C.b64(new Uint8Array(12)), ciphertext: C.b64(new Uint8Array(32)), recipients: [{ address: 'external@example.com', method: 'public-key', wrapped_key: C.b64(new Uint8Array(256)) }] };
    await store.saveMessage(db, { id, tenant_id: 't1', user_id: 'alice', folder: 'sent', provider: 'cloudflare', from_address: address, to: ['external@example.com'], subject: 'PRIVATE LEGACY SUBJECT', encryption_mode: 'portal', envelope: legacy });
    const original = new TextEncoder().encode('PRIVATE LEGACY FILE').buffer;
    objects.set('legacy-object', original);
    const media = await store.addMedia(db, { message_id: id, tenant_id: 't1', content_id: 'old@basyrix.com', filename: 'PRIVATE-LEGACY.pdf', content_type: 'application/pdf', size: original.byteLength, r2_key: 'legacy-object', kind: 'file', disposition: 'attachment' });
    const started: any = await (await request('/pqc/migrate/' + id, {})).json();
    const encrypted = await C.encryptFile(new File([original], media.filename, { type: media.content_type }));
    const descriptor = { ...encrypted.descriptor, media_id: media.id, content_id: media.content_id, disposition: media.disposition };
    const payload = { subject: 'PRIVATE LEGACY SUBJECT', body_html: '<p>PRIVATE LEGACY BODY</p>', media: [descriptor] };
    const sealed = await C.seal(payload, [{ address, public_key: identity.public_key }, { address: 'external@example.com' }], identity, id);
    const commitPath = '/pqc/migrate/staging/' + started.migration_id + '/commit';
    expect((await request(commitPath, { envelope: sealed.envelope })).status).toBe(400);
    const path = '/pqc/migrate/staging/' + started.migration_id + '/media/' + media.id;
    expect((await request(path, await encrypted.blob.arrayBuffer(), 'PUT', { 'content-type': 'application/octet-stream', 'x-mail-encrypted': '2' })).status).toBe(200);
    expect((await request(path, await encrypted.blob.arrayBuffer(), 'PUT', { 'content-type': 'application/octet-stream', 'x-mail-encrypted': '2' })).status).toBe(409);
    const committed = await request(commitPath, { envelope: sealed.envelope }); expect(committed.status).toBe(200);
    expect((await committed.json() as any).prior_exposure_reversed).toBe(false);
    expect(objects.has('legacy-object')).toBe(false);
    const current = (await store.getMessage(db, id, 't1'))!;
    expect(JSON.stringify(current)).not.toContain('PRIVATE');
    expect(await (await C.decryptFile(new Blob([objects.get(current.media[0].r2_key)!]), descriptor)).text()).toBe('PRIVATE LEGACY FILE');
    const token = 'test-only-link', hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token)))].map(v => v.toString(16).padStart(2, '0')).join('');
    await store.createSecureLink(db, { message_id: id, tenant_id: 't1', recipient_address: 'external@example.com', token_hash: hash, expires_at: new Date(Date.now() + 3600000).toISOString(), max_opens: 10 });
    const publicResponse = await request('/secure/' + token, undefined, 'GET'); expect(publicResponse.status).toBe(200);
    const publicView: any = await publicResponse.json(); expect(publicView.envelope.recipients).toHaveLength(1);
    expect(await C.open(publicView.envelope, publicView.envelope.recipients[0], sealed.passcodes[0].passcode)).toEqual(payload);
    expect((await request(commitPath, { envelope: sealed.envelope })).status).toBe(409);
  });

  it.each(['expired', 'aborted'])('retries %s staging cleanup if recording the deletion queue fails', async kind => {
    await ensurePqc(db);
    const id = crypto.randomUUID(), key = 'staged-' + id;
    objects.set(key, new Uint8Array(32).buffer);
    await db.prepare('INSERT INTO mail_pq_migration (id, message_id, tenant_id, owner, revision, expires) VALUES (?, ?, ?, ?, ?, ?)').bind(id, 'msg-' + id, 't1', 'alice', 'original', Date.now() + (kind === 'expired' ? -1000 : 60000)).run();
    await db.prepare('INSERT INTO mail_pq_stage (migration_id, media_id, r2_key, size) VALUES (?, ?, ?, ?)').bind(id, 'media-test', key, 32).run();
    db.raw.exec("CREATE TRIGGER fail_cleanup BEFORE INSERT ON mail_pq_cleanup BEGIN SELECT RAISE(ABORT, 'test queue failure'); END");
    const path = kind === 'expired' ? '/pqc/cleanup' : '/pqc/migrate/staging/' + id;
    const method = kind === 'expired' ? 'POST' : 'DELETE';
    expect((await request(path, {}, method)).status).toBe(500);
    expect((await db.prepare('SELECT committed FROM mail_pq_migration WHERE id = ?').bind(id).first<any>()).committed).toBeNull();
    expect(objects.has(key)).toBe(true);
    db.raw.exec('DROP TRIGGER fail_cleanup');
    expect((await request(path, {}, method)).status).toBe(200);
    expect(objects.has(key)).toBe(false);
  });

  it('leaves the original untouched when a migration revision becomes stale', async () => {
    const identity = await C.createIdentity(address); await enroll(identity);
    const id = 'msg-' + crypto.randomUUID();
    const legacy: any = { version: 1, algorithm: 'AES-256-GCM', iv: C.b64(new Uint8Array(12)), ciphertext: C.b64(new Uint8Array(32)), recipients: [{ address, method: 'public-key', wrapped_key: C.b64(new Uint8Array(256)) }] };
    await store.saveMessage(db, { id, tenant_id: 't1', user_id: 'alice', folder: 'draft', provider: 'cloudflare', from_address: address, to: [address], subject: 'original subject', encryption_mode: 'portal', envelope: legacy });
    const started: any = await (await request('/pqc/migrate/' + id, {})).json();
    await db.prepare('UPDATE mail_message SET updated_at = ? WHERE id = ?').bind('changed-revision', id).run();
    const envelope = (await C.seal({ subject: 'new', media: [] }, [{ address, public_key: identity.public_key }], identity, id)).envelope;
    expect((await request('/pqc/migrate/staging/' + started.migration_id + '/commit', { envelope })).status).toBe(409);
    expect((await store.getMessage(db, id, 't1'))?.envelope?.version).toBe(1);
    session.subject = 'mallory';
    expect((await request('/pqc/migrate/' + id, {})).status).toBe(409);
  });
});
