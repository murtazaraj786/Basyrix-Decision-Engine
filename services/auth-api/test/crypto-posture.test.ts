import { createHmac } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { generateApiKey, hashApiKey, signSession, verifySession, verifyMfaChallenge, verifyMfaEnrollment, signMfaEnrollment, verifyAccessJwt } from '../../shared/auth';
import { TEST_JWKS, TEST_AUD, TEST_TEAM_DOMAIN, VALID_ACCESS_JWT } from './access-fixtures';

const secret = 'test-signing-secret-at-least-32-chars-long';
const now = 1_800_000_000;
const claims = { sub: 'u', tenant_id: 't', roles: ['admin'], sid: 's', exp: now + 60 };
// Independent implementation exercises the wire contract, including correctly MAC'd
// malformed tokens that production signing helpers intentionally cannot create.
function token(header: unknown, payload: unknown, rawPayload?: string) {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(rawPayload ?? JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.${createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url')}`;
}
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe('credential migration compatibility', () => {
  it('issues 256-bit API keys while keeping legacy SHA-256 lookup compatible', async () => {
    const key = generateApiKey();
    expect(key).toMatch(/^bxk_[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(key.slice(4), 'base64url')).toHaveLength(32);
    const legacy = 'bxk_AAECAwQFBgcICQoLDA0ODxAREhMUFRYX';
    const { createHash } = await import('node:crypto');
    expect(await hashApiKey(legacy)).toBe(createHash('sha256').update(legacy).digest('hex'));
  });
  it('accepts the existing HS256 wire format and current signed sessions', async () => {
    vi.useFakeTimers(); vi.setSystemTime(now * 1000);
    expect(await verifySession(token({ alg: 'HS256', typ: 'JWT' }, claims), secret)).toEqual(claims);
    expect(await verifySession(await signSession(claims, secret), secret)).toEqual(claims);
  });
  it.each([null, [], { alg: 'none', typ: 'JWT' }, { alg: 'RS256', typ: 'JWT' }, { alg: 'HS256', typ: 'MFA' }, { alg: 'HS256', typ: 'JWT', crit: ['unknown'] }])('rejects an unsupported header even with a valid HMAC: %j', async header => {
    expect(await verifySession(token(header, claims), secret)).toBeNull();
  });
  it('rejects null, nonfinite expiration, mixed roles, and expiration at the current second', async () => {
    vi.useFakeTimers(); vi.setSystemTime(now * 1000);
    const header = { alg: 'HS256', typ: 'JWT' };
    for (const value of [null, [], { ...claims, roles: ['admin', 7] }, { ...claims, exp: now }]) {
      expect(await verifySession(token(header, value), secret)).toBeNull();
    }
    expect(await verifySession(token(header, null, '{"exp":1e400,"sub":"u","tenant_id":"t","roles":[],"sid":"s"}'), secret)).toBeNull();
  });
  it('rejects tampering and tokens signed with the previous key after rotation', async () => {
    vi.useFakeTimers(); vi.setSystemTime(now * 1000);
    const signed = await signSession(claims, secret);
    expect(await verifySession(signed, 'a-new-rotation-secret-at-least-32-characters')).toBeNull();
    const [h, p, s] = signed.split('.');
    expect(await verifySession(`${h}.${p}x.${s}`, secret)).toBeNull();
  });
  it('preserves enrollment credential binding and purpose separation', async () => {
    const signed = await signMfaEnrollment('u', secret, 'fingerprint');
    expect(await verifyMfaEnrollment(signed, secret)).toEqual({ sub: 'u', credential: 'fingerprint' });
    expect(await verifyMfaChallenge(signed, secret)).toBeNull();
    expect(await verifySession(signed, secret)).toBeNull();
  });
  it('fails closed for malformed MFA claims and expiry at the boundary', async () => {
    vi.useFakeTimers(); vi.setSystemTime(now * 1000);
    for (const value of [null, { sub: 'u', purpose: 'mfa_challenge', exp: now }]) {
      expect(await verifyMfaChallenge(token({ alg: 'HS256', typ: 'MFA' }, value), secret)).toBeNull();
    }
  });
});

describe('issuer-controlled classical signature compatibility', () => {
  it('continues verifying Access RS256 and rejects wrong audience and issuer', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => Response.json(TEST_JWKS)));
    expect(await verifyAccessJwt(VALID_ACCESS_JWT, TEST_TEAM_DOMAIN, TEST_AUD)).toEqual({ email: 'admin@example.com' });
    expect(await verifyAccessJwt(VALID_ACCESS_JWT, TEST_TEAM_DOMAIN, 'wrong')).toBeNull();
    expect(await verifyAccessJwt(VALID_ACCESS_JWT, 'other.cloudflareaccess.com', TEST_AUD)).toBeNull();
  });
  it('does not trust an unverified payload or crash on JSON null', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => Response.json(TEST_JWKS)));
    expect(await verifyAccessJwt(token({ alg: 'RS256', kid: 'test-kid' }, { email: 'admin@example.com' }), TEST_TEAM_DOMAIN, TEST_AUD)).toBeNull();
    expect(await verifyAccessJwt(token(null, null), TEST_TEAM_DOMAIN, TEST_AUD)).toBeNull();
  });
  it('fails closed on provider outage and malformed JWKS without another authentication attempt', async () => {
    const fetchMock = vi.fn(async () => { throw new Error('timeout'); });
    vi.stubGlobal('fetch', fetchMock);
    expect(await verifyAccessJwt(VALID_ACCESS_JWT, 'outage.cloudflareaccess.com', TEST_AUD)).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    vi.stubGlobal('fetch', vi.fn(async () => Response.json({ keys: null })));
    expect(await verifyAccessJwt(VALID_ACCESS_JWT, 'malformed.cloudflareaccess.com', TEST_AUD)).toBeNull();
  });
});
