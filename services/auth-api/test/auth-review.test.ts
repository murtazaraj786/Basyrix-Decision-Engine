import { describe, expect, it } from 'vitest';
import { app } from '../src/index';
import { FakeD1, FakeR2 } from './fake-d1';
import type { Env } from '../src/env';
import { hashPassword, hashSecret, totpCode } from '../../shared/auth';
import { TEST_TURNSTILE_PASS, TEST_TURNSTILE_SECRET } from './setup';

const password = 'correct horse battery';
const signingSecret = 'test-signing-secret-at-least-32-chars-long';
async function account(email = 'auth-review@example.com') {
  const db = new FakeD1();
  const env = { AUTH_DB: db, MAIL_ATTACHMENTS: new FakeR2(), JWT_SIGNING_SECRET: signingSecret, TURNSTILE_SECRET_KEY: TEST_TURNSTILE_SECRET } as unknown as Env;
  const signup = await app.request('/auth/signup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password }) }, env);
  expect(signup.status).toBe(200);
  const cookie = signup.headers.get('set-cookie')!.split(';')[0];
  const post = (path: string, body: unknown, useCookie = false) => app.request(`/auth${path}`, {
    method: 'POST', headers: { 'content-type': 'application/json', ...(useCookie ? { cookie } : {}) }, body: JSON.stringify(body),
  }, env);
  return { db, env, cookie, post, email };
}
async function mfaAccount() {
  const a = await account();
  const enrollment = await a.post('/mfa/enroll', {}, true);
  const { secret } = await enrollment.json();
  const confirmation = await a.post('/mfa/confirm', { code: await totpCode(secret, Date.now() / 1000 - 30) }, true);
  expect(confirmation.status).toBe(200);
  const { recovery_codes: recoveryCodes } = await confirmation.json();
  return { ...a, secret, recoveryCodes };
}

describe('authentication review regressions', () => {
  it('limits password guessing when disabling optional MFA', async () => {
    const a = await mfaAccount();
    a.db.users[0].mfa_required = 0;
    for (let attempt = 0; attempt < 5; attempt++) {
      expect((await a.post('/mfa/disable', { password: 'incorrect' }, true)).status).toBe(401);
    }
    const blocked = await a.post('/mfa/disable', { password }, true);
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(a.db.users[0].mfa_enabled_at).toBeTruthy();
  });
  it('accepts a valid authenticator time step only once across login challenges', async () => {
    const a = await mfaAccount();
    const code = await totpCode(a.secret);
    const first = await (await a.post('/login', { email: a.email, password })).json();
    expect((await a.post('/login/mfa', { mfa_token: first.mfa_token, code })).status).toBe(200);
    const second = await (await a.post('/login', { email: a.email, password })).json();
    expect((await a.post('/login/mfa', { mfa_token: second.mfa_token, code })).status).toBe(401);
  });
  it.each([{ 'x-api-key': '' }, { authorization: 'Bearer' }, { authorization: 'Basic unrecognized' }])('rejects an invalid presented API credential: %j', async headers => {
    const a = await account();
    expect((await app.request('/auth/me', { headers }, a.env)).status).toBe(401);
  });
  it.each(['expiry', 'owner-tenant'])('rejects an API key with invalid %s binding', async invalid => {
    const a = await account();
    const { key } = await (await a.post('/api-keys', { label: 'audit' }, true)).json();
    if (invalid === 'expiry') a.db.apiKeys[0].expires_at = 'invalid-date';
    else a.db.users[0].tenant_id = 'moved-tenant';
    expect((await app.request('/auth/me', { headers: { 'x-api-key': key } }, a.env)).status).toBe(401);
  });
  it('replaces legacy recovery codes only after password and TOTP proof, with 256-bit codes', async () => {
    const a = await mfaAccount();
    const oldHashes = a.db.mfaRecoveryCodes.map(code => code.code_hash);
    const wrong = await a.post('/mfa/recovery-codes', { password: 'incorrect', code: await totpCode(a.secret) }, true);
    expect(wrong.status).toBe(403);
    expect(a.db.mfaRecoveryCodes.map(code => code.code_hash)).toEqual(oldHashes);
    const response = await a.post('/mfa/recovery-codes', { password, code: await totpCode(a.secret) }, true);
    expect(response.status).toBe(200);
    const { recovery_codes } = await response.json();
    expect(recovery_codes).toHaveLength(10);
    for (const code of recovery_codes) expect(code).toMatch(/^[0-9a-f]{8}(?:-[0-9a-f]{8}){7}$/);
    expect(a.db.mfaRecoveryCodes.map(code => code.code_hash).some(hash => oldHashes.includes(hash))).toBe(false);
  });
  it('does not reset the replacement-code MFA budget after a correct password', async () => {
    const a = await mfaAccount();
    for (let attempt = 1; attempt <= 5; attempt++) {
      const response = await a.post('/mfa/recovery-codes', { password, code: 'invalid' }, true);
      expect(response.status).toBe(attempt === 5 ? 429 : 401);
    }
    expect((await a.post('/mfa/recovery-codes', { password, code: await totpCode(a.secret) }, true)).status).toBe(429);
  });
  it('has no legacy Access login endpoint and ignores asserted edge identity as an app credential', async () => {
    const a = await account();
    const fetchResponse = await app.request('/auth/access-login', { headers: { 'cf-access-jwt-assertion': 'untrusted' } }, a.env);
    expect(fetchResponse.status).toBe(404);
    expect(fetchResponse.headers.get('set-cookie')).toBeNull();
    const identity = await (await app.request('/auth/me', { headers: { 'cf-access-jwt-assertion': 'untrusted' } }, a.env)).json();
    expect(identity.kind).toBe('guest');
  });
  it('migrates a historical passwordless account through reset and mandatory MFA, without another login path', async () => {
    const a = await account();
    a.db.users[0].password_hash = 'access-only:no-password-set';
    a.db.users[0].mfa_required = 0;
    a.env.DEBUG_RETURN_PASSWORD_RESET_TOKEN = 'true';
    const { reset_token } = await (await a.post('/password-reset/request', { email: a.email, turnstile_token: TEST_TURNSTILE_PASS })).json();
    expect((await a.post('/password-reset/confirm', { token: reset_token, password: 'new custom authentication password' })).status).toBe(200);
    const login = await a.post('/login', { email: a.email, password: 'new custom authentication password' });
    expect((await login.json()).mfa_enrollment_required).toBe(true);
    expect(login.headers.get('set-cookie')).toBeNull();
  });
  it('allows only one concurrent redemption of the same recovery code', async () => {
    const a = await mfaAccount();
    const { mfa_token } = await (await a.post('/login', { email: a.email, password })).json();
    // Force both reads to see an unused snapshot before either update runs.
    // A single-threaded fake otherwise hides the real database race.
    const prepare = a.db.prepare.bind(a.db);
    let reads = 0;
    let release!: () => void;
    const bothRead = new Promise<void>(resolve => { release = resolve; });
    a.db.prepare = sql => {
      const statement = prepare(sql);
      if (sql.startsWith('SELECT * FROM mfa_recovery_codes')) {
        const bind = statement.bind.bind(statement);
        statement.bind = (...values) => {
          const bound = bind(...values);
          const first = bound.first.bind(bound);
          bound.first = async () => {
            const row = await first();
            const snapshot = row ? { ...row } : null;
            if (++reads === 2) release();
            await bothRead;
            return snapshot;
          };
          return bound;
        };
      }
      return statement;
    };
    const responses = await Promise.all([1, 2].map(() => a.post('/login/mfa', { mfa_token, code: a.recoveryCodes[0] })));
    expect(reads).toBe(2);
    expect(responses.map(r => r.status).sort()).toEqual([200, 401]);
  });
  it('preserves legacy recovery code lookup and single-use behavior', async () => {
    const a = await mfaAccount();
    const legacy = '12345-abcde';
    a.db.mfaRecoveryCodes[0].code_hash = await hashSecret(legacy);
    const { mfa_token } = await (await a.post('/login', { email: a.email, password })).json();
    expect((await a.post('/login/mfa', { mfa_token, code: legacy })).status).toBe(200);
    expect((await a.post('/login/mfa', { mfa_token, code: legacy })).status).toBe(401);
  });
  it('cannot reset the MFA failure budget by repeating the correct password step', async () => {
    const a = await mfaAccount();
    for (let attempt = 1; attempt <= 5; attempt++) {
      // Wrong MFA codes share the wrong-password budget, so from the third round on the password
      // step also needs a solved CAPTCHA.
      const firstFactor = await a.post('/login', { email: a.email, password, turnstile_token: TEST_TURNSTILE_PASS });
      expect(firstFactor.status).toBe(200);
      const { mfa_token } = await firstFactor.json();
      const secondFactor = await a.post('/login/mfa', { mfa_token, code: 'not-a-valid-recovery-code' });
      expect(secondFactor.status).toBe(attempt === 5 ? 429 : 401);
    }
    expect((await a.post('/login', { email: a.email, password, turnstile_token: TEST_TURNSTILE_PASS })).status).toBe(429);
  });
  it('invalidates an in-flight MFA challenge when the password hash changes', async () => {
    const a = await mfaAccount();
    const { mfa_token } = await (await a.post('/login', { email: a.email, password })).json();
    a.db.users[0].password_hash = await hashPassword('changed after the challenge');
    const response = await a.post('/login/mfa', { mfa_token, code: await totpCode(a.secret) });
    expect(response.status).toBe(401);
    expect(response.headers.get('set-cookie')).toBeNull();
  });
  it.each(['user_id', 'tenant_id'] as const)('binds the signed session to its persisted %s', async field => {
    const a = await account();
    a.db.sessions[0][field] = 'another-identity';
    expect((await app.request('/auth/me', { headers: { cookie: a.cookie } }, a.env)).status).toBe(401);
  });
  it('fails closed if a persisted session expiry is malformed', async () => {
    const a = await account();
    a.db.sessions[0].expires_at = 'invalid-date';
    expect((await app.request('/auth/me', { headers: { cookie: a.cookie } }, a.env)).status).toBe(401);
  });
  it.each(['session=%', 'session='])('rejects a malformed or empty presented cookie: %s', async cookie => {
    const a = await account();
    expect((await app.request('/auth/me', { headers: { cookie } }, a.env)).status).toBe(401);
  });
  it('clears failures only after successfully completing both factors', async () => {
    const a = await mfaAccount();
    const { mfa_token } = await (await a.post('/login', { email: a.email, password })).json();
    expect((await a.post('/login/mfa', { mfa_token, code: 'not-a-valid-recovery-code' })).status).toBe(401);
    const response = await a.post('/login/mfa', { mfa_token, code: await totpCode(a.secret) });
    expect(response.status).toBe(200);
    expect((await a.post('/login', { email: a.email, password })).status).toBe(200);
  });
});
