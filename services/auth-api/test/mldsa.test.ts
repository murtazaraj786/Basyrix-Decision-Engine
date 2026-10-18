import { beforeAll, describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { app } from '../src/index';
import { FakeD1, FakeR2 } from './fake-d1';
import type { Env } from '../src/env';
import { signSession, verifySession, signMfaChallenge, verifyMfaChallenge, verifyMfaEnrollment, signMfaEnrollment, tokenKey, tokenKeyConfigured, totpCode, type MlDsaTokenKey } from '../../shared/auth';
import vectors from './fixtures/nist-mldsa87-sigver.json';
let key: MlDsaTokenKey;
const claims = () => ({ sub: 'user', tenant_id: 'tenant', roles: ['customer'], sid: crypto.randomUUID(), exp: Math.floor(Date.now()/1000)+300 });
const b64 = (bytes: ArrayBuffer) => Buffer.from(bytes).toString('base64');
beforeAll(async () => {
  const pair = await crypto.subtle.generateKey('ML-DSA-87', true, ['sign', 'verify']) as CryptoKeyPair;
  key = { algorithm: 'ML-DSA-87', kid: 'test-ephemeral', publicKey: b64(await crypto.subtle.exportKey('spki', pair.publicKey)), privateKey: b64(await crypto.subtle.exportKey('pkcs8', pair.privateKey)) };
});
describe('native ML-DSA-87 strict token profile', () => {
  it('uses public-only verification and independently verifies the exact JWS with OpenSSL', async () => {
    const token = await signSession(claims(), key);
    const verifier = { ...key, privateKey: undefined };
    expect(await verifySession(token, verifier)).toBeTruthy();
    expect(Buffer.from(token.split('.')[2], 'base64url')).toHaveLength(4627);
    const dir = mkdtempSync(join(tmpdir(), 'mldsa-'));
    try {
      const [header, payload, signature] = token.split('.');
      writeFileSync(join(dir, 'public.der'), Buffer.from(key.publicKey, 'base64'));
      writeFileSync(join(dir, 'message'), `${header}.${payload}`);
      writeFileSync(join(dir, 'signature'), Buffer.from(signature, 'base64url'));
      expect(execFileSync('openssl', ['pkeyutl', '-verify', '-pubin', '-inkey', join(dir, 'public.der'), '-keyform', 'DER', '-rawin', '-in', join(dir, 'message'), '-sigfile', join(dir, 'signature')], { encoding: 'utf8' })).toContain('Successfully');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  it('rejects HS256, wrong keys, tampering, type confusion and expiry', async () => {
    const token = await signSession(claims(), key);
    expect(await verifySession(await signSession(claims(), 'a'.repeat(44)), key)).toBeNull();
    expect(await verifySession(token, { ...key, kid: 'other' })).toBeNull();
    const [h,p,s] = token.split('.');
    const changed = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p,'base64url').toString()), roles: ['admin'] })).toString('base64url');
    expect(await verifySession(`${h}.${changed}.${s}`, key)).toBeNull();
    expect(await verifySession(await signSession({ ...claims(), exp: 1 }, key), key)).toBeNull();
    expect(await verifySession(await signMfaChallenge('user', key, 'fingerprint'), key)).toBeNull();
    expect(await verifyMfaChallenge(token, key)).toBeNull();
    expect(await verifyMfaChallenge(await signMfaEnrollment('user', key, 'fingerprint'), key)).toBeNull();
    expect(await verifyMfaEnrollment(await signMfaEnrollment('user', key, 'fingerprint'), key)).toEqual({ sub: 'user', credential: 'fingerprint' });
    const other = await crypto.subtle.generateKey('ML-DSA-87', true, ['sign','verify']) as CryptoKeyPair;
    expect(await verifySession(token, { ...key, publicKey: b64(await crypto.subtle.exportKey('spki',other.publicKey)) })).toBeNull();
    await expect(signSession(claims(), { ...key, privateKey: b64(await crypto.subtle.exportKey('pkcs8',other.privateKey)) })).rejects.toThrow('mismatch');
  });
  it('fails closed for missing or unknown configuration even when a legacy secret exists', () => {
    expect(tokenKeyConfigured({ AUTH_TOKEN_PROFILE: 'ML-DSA-87', JWT_SIGNING_SECRET: 'a'.repeat(44) })).toBe(false);
    expect(() => tokenKey({ AUTH_TOKEN_PROFILE: 'unknown', JWT_SIGNING_SECRET: 'a'.repeat(44) })).toThrow();
  });
  it.each(vectors.tests)('matches NIST ACVP sigVer tcId=$tcId, expected=$expected', async vector => {
    const pub = await crypto.subtle.importKey('raw-public' as KeyFormat, Buffer.from(vector.pk, 'hex'), key.algorithm, false, ['verify']);
    const result = await crypto.subtle.verify({ name: key.algorithm, context: Buffer.from(vector.context, 'hex') } as Algorithm, pub, Buffer.from(vector.signature,'hex'), Buffer.from(vector.message,'hex'));
    expect(result).toBe(vector.expected);
  });
  it('completes signup, MFA, login and revocation with a compact opaque cookie', async () => {
    const db = new FakeD1();
    const env = { AUTH_DB: db, MAIL_ATTACHMENTS: new FakeR2(), AUTH_TOKEN_PROFILE: key.algorithm, MLDSA_KEY_ID: key.kid, MLDSA_PRIVATE_KEY: key.privateKey, MLDSA_PUBLIC_KEY: key.publicKey } as Env;
    let cookie = '';
    const post = (path: string, body: unknown) => app.request(`/auth${path}`, { method:'POST', headers:{'content-type':'application/json', ...(cookie ? {cookie}: {})}, body:JSON.stringify(body) }, env);
    const signup = await post('/signup', {email:'mldsa@example.com',password:'test-only strong password'});
    expect(signup.status).toBe(200);
    cookie = signup.headers.get('set-cookie')!.split(';')[0];
    expect(cookie.length).toBeLessThan(150);
    expect(cookie).toMatch(/^session=bxps_/);
    expect(db.sessions[0].signed_token!.length).toBeGreaterThan(6000);
    expect(db.sessions[0].signed_token).not.toContain(cookie.slice(8));
    const enrollment = await (await post('/mfa/enroll', {})).json();
    expect((await post('/mfa/confirm', {code:await totpCode(enrollment.secret,Date.now()/1000-30)})).status).toBe(200);
    const login = await (await post('/login',{email:'mldsa@example.com',password:'test-only strong password'})).json();
    expect(await verifyMfaChallenge(login.mfa_token,key)).toBeTruthy();
    const mfa = await post('/login/mfa',{mfa_token:login.mfa_token,code:await totpCode(enrollment.secret)});
    expect(mfa.status).toBe(200);
    cookie=mfa.headers.get('set-cookie')!.split(';')[0];
    // A verifying Worker holds no issuer private key or legacy HMAC secret.
    const verifier = { ...env, MLDSA_PRIVATE_KEY:undefined };
    expect((await app.request('/auth/me',{headers:{cookie}},verifier)).status).toBe(200);
    const invalid = cookie.slice(0,-1)+(cookie.endsWith('0')?'1':'0');
    expect((await app.request('/auth/me',{headers:{cookie:invalid}},verifier)).status).toBe(401);
    const signed=db.sessions.at(-1)!.signed_token!;
    expect((await app.request('/auth/me',{headers:{cookie:`session=${signed}`}},verifier)).status).toBe(401);
    expect((await post('/logout',{})).status).toBe(200);
    expect((await app.request('/auth/me',{headers:{cookie}},verifier)).status).toBe(401);
  });
});
