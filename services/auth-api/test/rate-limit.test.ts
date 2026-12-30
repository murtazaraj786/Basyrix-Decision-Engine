import { describe, expect, it, vi } from 'vitest';
import { Hono } from 'hono';
import { app as authApp } from '../src/index';
import { FakeD1, FakeR2 } from './fake-d1';
import { clientKey, limitAccount, networkBucket, rateLimit, strictClass, type RateLimitEnv, type RateLimiter } from '../../shared/rate-limit';
import type { Env } from '../src/env';
import { TEST_TURNSTILE_PASS, TEST_TURNSTILE_SECRET } from './setup';

// A limiter with Cloudflare's shape: `limit` calls allowed per key, then refusals. Keys are recorded
// so tests can assert what is (and is not) used to count.
function fakeLimiter(limit: number) {
  const counts = new Map<string, number>();
  const limiter: RateLimiter = { async limit({ key }) { const n = (counts.get(key) ?? 0) + 1; counts.set(key, n); return { success: n <= limit }; } };
  return { limiter, counts };
}
const ip = (address: string) => ({ 'cf-connecting-ip': address });
function build(env: RateLimitEnv) {
  const app = new Hono<{ Bindings: RateLimitEnv }>();
  app.use('*', rateLimit());
  app.all('*', (c) => c.json({ ok: true }));
  return (path: string, init: RequestInit = {}) => app.request(path, init, env);
}

describe('rate limit middleware', () => {
  it('refuses once the general budget for a client is spent, with Retry-After, and counts clients separately', async () => {
    const { limiter } = fakeLimiter(3);
    const call = build({ RL_GENERAL: limiter });
    for (let i = 0; i < 3; i++) expect((await call('/x', { headers: ip('203.0.113.9') })).status).toBe(200);
    const refused = await call('/x', { headers: ip('203.0.113.9') });
    expect(refused.status).toBe(429);
    expect(refused.headers.get('retry-after')).toBe('60');
    expect(refused.headers.get('cache-control')).toBe('no-store');
    expect(await refused.json()).toMatchObject({ scope: 'general', retry_after: 60 });
    expect((await call('/x', { headers: ip('203.0.113.10') })).status).toBe(200);
  });

  it('applies the strict budget only to credential and account writes, per class, ahead of the general one', async () => {
    const general = fakeLimiter(1000), strict = fakeLimiter(2);
    const call = build({ RL_GENERAL: general.limiter, RL_STRICT: strict.limiter });
    const post = (path: string) => call(path, { method: 'POST', headers: ip('198.51.100.1') });
    expect((await post('/auth/login')).status).toBe(200);
    expect((await post('/auth/login/mfa')).status).toBe(200); // same class: login
    const third = await post('/auth/login');
    expect(third.status).toBe(429);
    expect(await third.json()).toMatchObject({ scope: 'login' });
    expect(general.counts.get('ip:198.51.100.1')).toBe(2); // the refused call did not spend the general budget
    // another class has its own budget; reads never touch the strict limiter
    expect((await post('/auth/password-reset/request')).status).toBe(200);
    for (let i = 0; i < 5; i++) expect((await call('/auth/login', { headers: ip('198.51.100.1') })).status).toBe(200);
    expect(strict.counts.get('ip:198.51.100.1:login')).toBe(3);
  });

  it('classifies the real credential, account and key endpoints, and nothing else', () => {
    const post = (p: string) => strictClass(p, 'POST');
    expect(post('/auth/login')).toBe('login');
    expect(post('/auth/login/mfa-enroll/confirm')).toBe('login');
    expect(post('/auth/signup/spyshield')).toBe('signup');
    expect(post('/auth/verify-email/resend')).toBe('signup');
    expect(post('/auth/password-reset/confirm')).toBe('reset');
    expect(post('/auth/mfa/disable')).toBe('mfa');
    expect(post('/auth/api-keys')).toBe('apikeys');
    expect(strictClass('/auth/api-keys/abc', 'DELETE')).toBe('apikeys');
    expect(post('/auth/account/delete')).toBe('account');
    expect(post('/auth/users/u1/invite')).toBe('account');
    expect(post('/auth/logout')).toBeNull();
    expect(post('/mail/messages')).toBeNull();
    expect(strictClass('/auth/login', 'GET')).toBeNull();
    expect(post('/auth/login/')).toBe('login'); // a trailing slash is not an escape
  });

  it('never limits health checks or preflights', async () => {
    const call = build({ RL_GENERAL: fakeLimiter(0).limiter, RL_STRICT: fakeLimiter(0).limiter });
    expect((await call('/auth/health')).status).toBe(200);
    expect((await call('/x', { method: 'OPTIONS' })).status).toBe(200);
    expect((await call('/x')).status).toBe(429);
  });

  it('passes when no binding is configured and when the limiter itself fails', async () => {
    expect((await build({})('/x')).status).toBe(200);
    const broken: RateLimiter = { async limit() { throw new Error('limiter down'); } };
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    expect((await build({ RL_GENERAL: broken, RL_STRICT: broken })('/auth/login', { method: 'POST' })).status).toBe(200);
    expect(spy).toHaveBeenCalled();
    spy.mockRestore();
  });

  it('keys by /64 for IPv6, by hashed credential when there is no address, and never stores a credential', async () => {
    expect(networkBucket('2001:db8:1:2:aaaa:bbbb:cccc:dddd')).toBe(networkBucket('2001:db8:1:2::1'));
    expect(networkBucket('2001:db8:1:3::1')).not.toBe(networkBucket('2001:db8:1:2::1'));
    expect(networkBucket('198.51.100.7')).toBe('198.51.100.7');
    const req = (headers: Record<string, string>) => ({ req: { header: (n: string) => headers[n.toLowerCase()] } });
    const a = await clientKey(req({ 'x-api-key': 'bxk_secret-one' }));
    expect(a).toMatch(/^cred:[0-9a-f]{24}$/);
    expect(a).not.toContain('secret');
    expect(await clientKey(req({ 'x-api-key': 'bxk_secret-two' }))).not.toBe(a);
    expect(await clientKey(req({}))).toBe('ip:unknown');
    expect(await clientKey(req({ 'cf-connecting-ip': '198.51.100.7', 'x-api-key': 'bxk_x' }))).toBe('ip:198.51.100.7'); // an address wins
  });

  it('counts per account on a hashed, case-insensitive key', async () => {
    const { limiter, counts } = fakeLimiter(2);
    const env = { RL_STRICT: limiter };
    expect(await limitAccount(env, 'login', 'Victim@Example.com')).toBeNull();
    expect(await limitAccount(env, 'login', ' victim@example.com ')).toBeNull();
    const refused = await limitAccount(env, 'login', 'VICTIM@example.com');
    expect(refused?.status).toBe(429);
    expect([...counts.keys()].every((k) => !k.includes('victim') && /^acct:login:[0-9a-f]{24}$/.test(k))).toBe(true);
    expect(await limitAccount(env, 'reset', 'victim@example.com')).toBeNull(); // separate scope
  });
});

describe('rate limits on the auth API', () => {
  const env = (db: FakeD1, extra: Partial<Env> = {}) => ({ AUTH_DB: db, MAIL_ATTACHMENTS: new FakeR2(), JWT_SIGNING_SECRET: 'a'.repeat(44), TURNSTILE_SECRET_KEY: TEST_TURNSTILE_SECRET, ...extra }) as Env;
  const login = (db: FakeD1, e: Partial<Env>, address: string, email = 'target@example.com') =>
    authApp.request('/auth/login', { method: 'POST', headers: { 'content-type': 'application/json', ...ip(address) }, body: JSON.stringify({ email, password: 'wrong password here' }) }, env(db, e));

  it('stops a guessing run from one address even before the D1 lockout does', async () => {
    const db = new FakeD1();
    const strict = fakeLimiter(4);
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await login(db, { RL_STRICT: strict.limiter }, '203.0.113.50', `user${i}@example.com`)).status);
    expect(statuses.slice(0, 4)).not.toContain(429);
    expect(statuses.slice(4)).toEqual([429, 429]);
  });

  it('stops guesses spread over many addresses at one account', async () => {
    const db = new FakeD1();
    const strict = fakeLimiter(3);
    const statuses: number[] = [];
    for (let i = 0; i < 5; i++) statuses.push((await login(db, { RL_STRICT: strict.limiter }, `203.0.113.${100 + i}`)).status);
    expect(statuses.slice(0, 3)).not.toContain(429);
    expect(statuses.slice(3)).toEqual([429, 429]);
  });

  it('answers an over-budget password reset exactly like a normal one and sends no mail', async () => {
    const db = new FakeD1();
    const mail: unknown[] = [];
    const strict = fakeLimiter(1000);
    const reset = (address: string) => authApp.request('/auth/password-reset/request',
      { method: 'POST', headers: { 'content-type': 'application/json', ...ip(address) }, body: JSON.stringify({ turnstile_token: TEST_TURNSTILE_PASS, email: 'inbox@example.com' }) },
      env(db, { RL_STRICT: { limit: async (o: { key: string }) => (o.key.startsWith('acct:reset:') ? { success: false } : strict.limiter.limit(o)) }, EMAIL: { send: async (m: unknown) => void mail.push(m) } as unknown as Env['EMAIL'] }));
    const res = await reset('203.0.113.77');
    expect(res.status).toBe(202);
    expect(mail).toHaveLength(0);
  });
});
