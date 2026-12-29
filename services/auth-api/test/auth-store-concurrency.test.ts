import { DatabaseSync } from 'node:sqlite';
import { beforeEach, afterEach, expect, it } from 'vitest';
import { recordFailedLoginAttempt, getLoginAttempt, resetAuthSchemaForTests, consumeTotpCounter } from '../../shared/auth';

// Exercise the actual SQL on SQLite (D1's engine), rather than a pattern-matching fake.
let sqlite: DatabaseSync;
let d1: D1Database;
beforeEach(() => {
  resetAuthSchemaForTests();
  sqlite = new DatabaseSync(':memory:');
  const prepare = (sql: string, values: unknown[] = []): any => ({
    bind: (...args: unknown[]) => prepare(sql, args),
    first: async () => sqlite.prepare(sql).get(...values as any[]) ?? null,
    all: async () => ({ results: sqlite.prepare(sql).all(...values as any[]) }),
    run: async () => ({ success: true, meta: { changes: Number(sqlite.prepare(sql).run(...values as any[]).changes) } }),
  });
  d1 = { prepare } as unknown as D1Database;
});
afterEach(() => sqlite.close());
it('records all concurrent failed attempts and preserves the lockout', async () => {
  const input = { email: 'parallel@example.com', maxAttempts: 5, lockoutSeconds: 900 };
  await recordFailedLoginAttempt(d1, input);
  const results = await Promise.all(Array.from({ length: 6 }, () => recordFailedLoginAttempt(d1, input)));
  expect(results.map(r => r.failed_count).sort((a, b) => a - b)).toEqual([2, 3, 4, 5, 6, 7]);
  const stored = await getLoginAttempt(d1, input.email);
  expect(stored?.failed_count).toBe(7);
  expect(Date.parse(stored!.locked_until!)).toBeGreaterThan(Date.now());
});
it('starts a fresh budget after an expired lockout', async () => {
  const input = { email: 'expired@example.com', maxAttempts: 1, lockoutSeconds: 900 };
  await recordFailedLoginAttempt(d1, input);
  sqlite.prepare('UPDATE login_attempts SET locked_until = ? WHERE email = ?').run('2000-01-01T00:00:00.000Z', input.email);
  const result = await recordFailedLoginAttempt(d1, { ...input, maxAttempts: 5 });
  expect(result.failed_count).toBe(1);
  expect(result.locked_until).toBeNull();
});

it('redeems a time step once and rejects stale seeds using actual SQLite', async () => {
  await getLoginAttempt(d1, 'initialize-schema');
  sqlite.prepare("INSERT INTO users (id, tenant_id, email, password_hash, roles, created_at, mfa_secret) VALUES ('u', 't', 'test@example.com', 'unused', '[]', 'now', 'test-seed')").run();
  const results = await Promise.all([1, 2].map(() => consumeTotpCounter(d1, 'u', 'test-seed', 100)));
  expect(results.sort()).toEqual([false, true]);
  expect(await consumeTotpCounter(d1, 'u', 'test-seed', 99)).toBe(false);
  expect(await consumeTotpCounter(d1, 'u', 'stale-seed', 101)).toBe(false);
  expect(await consumeTotpCounter(d1, 'u', 'test-seed', 101)).toBe(true);
});

it('persists a signed opaque session once and enforces revocation on actual SQLite', async () => {
  const { createSession, signSessionCookie, verifySessionCookie, setSessionToken, revokeSession } = await import('../../shared/auth');
  const pair = await crypto.subtle.generateKey('ML-DSA-87',true,['sign','verify']) as CryptoKeyPair;
  const key = { algorithm:'ML-DSA-87' as const,kid:'sqlite-test',
    publicKey:Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64'),
    privateKey:Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64') };
  const session = await createSession(d1,{user_id:'user',tenant_id:'tenant',roles:['customer'],ttlSeconds:300});
  const cookie = await signSessionCookie(d1,{sub:'user',tenant_id:'tenant',roles:['customer'],sid:session.id,exp:Math.floor(Date.now()/1000)+300},key);
  const verifier = {...key,privateKey:undefined};
  expect((await verifySessionCookie(d1,cookie,verifier))?.sid).toBe(session.id);
  expect(sqlite.prepare('SELECT signed_token FROM sessions WHERE id = ?').get(session.id)!.signed_token).not.toContain(cookie);
  await expect(setSessionToken(d1,session.id,'overwrite')).rejects.toThrow('could not be installed');
  await revokeSession(d1,session.id);
  expect(await verifySessionCookie(d1,cookie,verifier)).toBeNull();
});

it('authenticates in one round trip and rejects revoked, disabled, moved and forged sessions on actual SQLite', async () => {
  const { authenticate, createSession, signSessionCookie, revokeSession } = await import('../../shared/auth');
  const pair = await crypto.subtle.generateKey('ML-DSA-87',true,['sign','verify']) as CryptoKeyPair;
  const MLDSA_PUBLIC_KEY = Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
  const key = { algorithm:'ML-DSA-87' as const,kid:'one-trip',publicKey:MLDSA_PUBLIC_KEY,
    privateKey:Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64') };
  await getLoginAttempt(d1, 'initialize-schema');
  for (const id of ['user','other']) sqlite.prepare("INSERT INTO users (id, tenant_id, email, password_hash, roles, created_at) VALUES (?, 'tenant', ?, 'unused', '[\"customer\"]', 'now')").run(id, `${id}@example.com`);
  const session = await createSession(d1,{user_id:'user',tenant_id:'tenant',roles:['customer'],ttlSeconds:300});
  const cookie = await signSessionCookie(d1,{sub:'user',tenant_id:'tenant',roles:['customer'],sid:session.id,exp:Math.floor(Date.now()/1000)+300},key);

  // Count the waves of queries: reads issued together share a wave, a read that waits starts a new one.
  let waves = 0, open = 0;
  const counted = { prepare: (sql: string) => ({ bind: (...args: unknown[]) => ({ first: async () => {
    if (open++ === 0) waves++;
    await new Promise(r => setTimeout(r, 5));
    open--;
    return d1.prepare(sql).bind(...args).first();
  } }) }) } as unknown as D1Database;
  const call = (value: string, db = d1) => authenticate({
    req: { header: (name: string) => name === 'cookie' ? `session=${value}` : undefined },
    env: { AUTH_DB: db, AUTH_TOKEN_PROFILE: 'ML-DSA-87', MLDSA_PUBLIC_KEY, MLDSA_KEY_ID: 'one-trip' } as any,
    json: (data: unknown, status = 200) => Response.json(data, { status }),
  });
  const status = async (value: string) => { const r = await call(value); return r instanceof Response ? r.status : r.subject; };

  expect(await call(cookie, counted)).toMatchObject({ subject:'user', tenant_id:'tenant', roles:['customer'], kind:'session' });
  expect(waves).toBe(1);
  expect(await status(cookie.slice(0,-1) + (cookie.endsWith('0') ? '1' : '0'))).toBe(401);
  sqlite.prepare("UPDATE sessions SET user_id = 'other'").run();
  expect(await status(cookie)).toBe(401);
  sqlite.prepare("UPDATE sessions SET user_id = 'user'").run();
  sqlite.prepare("UPDATE users SET roles = '[\"soc\"]' WHERE id = 'user'").run();
  expect(await call(cookie)).toMatchObject({ roles:['soc'] });
  sqlite.prepare("UPDATE users SET status = 'disabled' WHERE id = 'user'").run();
  expect(await status(cookie)).toBe(403);
  sqlite.prepare("UPDATE users SET status = 'active' WHERE id = 'user'").run();
  expect(await status(cookie)).toBe('user');
  await revokeSession(d1,session.id);
  expect(await status(cookie)).toBe(401);
});
