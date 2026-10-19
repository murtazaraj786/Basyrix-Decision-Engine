import { describe, it, expect } from 'vitest';
import { app } from '../src/index';
import { sqliteD1 } from '../../mail-api/test/sqlite-d1';
import { PQC_SCHEMA } from '../../mail-api/src/pqc-schema';
import { totpCode } from '../../shared/auth';
import type { Env } from '../src/env';

describe('purpose-bound mail key approval with real SQL', () => {
  it('requires password, fresh single-use MFA, an owned challenge and a session', async () => {
    const db = sqliteD1();
    const env = { AUTH_DB: db, JWT_SIGNING_SECRET: 'test-only-auth-secret-with-at-least-32-characters' } as unknown as Env;
    const password = 'correct horse battery staple';
    let cookie = '';
    const post = (path: string, body: unknown, signedIn = true) => app.request('/auth' + path, { method: 'POST', headers: { 'content-type': 'application/json', ...(signedIn && cookie ? { cookie } : {}) }, body: JSON.stringify(body) }, env);
    const signup = await post('/signup', { email: 'mail-approval@example.com', password });
    expect(signup.status).toBe(200); cookie = signup.headers.get('set-cookie')!.split(';')[0];
    const enrollment: any = await (await post('/mfa/enroll', {})).json();
    expect((await post('/mfa/confirm', { code: await totpCode(enrollment.secret, Date.now() / 1000 - 30) })).status).toBe(200);
    const user: any = await db.prepare('SELECT id, tenant_id FROM users WHERE email = ?').bind('mail-approval@example.com').first();
    db.raw.exec(PQC_SCHEMA.join(';') + ';');
    const id = crypto.randomUUID(), other = crypto.randomUUID();
    for (const [challenge, owner] of [[id, user.id], [other, 'other-user']]) await db.prepare('INSERT INTO mail_pq_challenge (id, tenant_id, owner, address, public_key, fingerprint, nonce_hash, expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').bind(challenge, user.tenant_id, owner, 'mail@basyrix.com', 'test-only-public-material', 'test-fingerprint', 'test-nonce-hash', Date.now() + 300000).run();
    expect((await post('/mail-key-approval', { challenge_id: id, purpose: 'enroll', password }, false)).status).toBe(403);
    expect((await post('/mail-key-approval', { challenge_id: other, purpose: 'enroll', password })).status).toBe(409);
    expect((await post('/mail-key-approval', { challenge_id: id, purpose: 'enroll', password: 'wrong', code: await totpCode(enrollment.secret) })).status).toBe(403);
    expect((await post('/mail-key-approval', { challenge_id: id, purpose: 'enroll', password, code: '000000' })).status).toBe(401);
    const code = await totpCode(enrollment.secret);
    const approved = await post('/mail-key-approval', { challenge_id: id, purpose: 'enroll', password, code });
    expect(approved.status).toBe(200);
    const value: any = await approved.json(); expect(value.approval).toMatch(/^bxr_/); expect(value.expires_in).toBe(60);
    const row: any = await db.prepare('SELECT approval_hash, approval_expires FROM mail_pq_challenge WHERE id = ?').bind(id).first();
    expect(row.approval_hash).not.toBe(value.approval); expect(row.approval_hash).toHaveLength(64);
    expect((await post('/mail-key-approval', { challenge_id: id, purpose: 'enroll', password, code })).status).toBe(401);
  });
});
