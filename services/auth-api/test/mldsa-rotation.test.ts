import { beforeAll, describe, expect, it } from 'vitest';
import { app } from '../src/index';
import { FakeD1, FakeR2 } from './fake-d1';
import type { Env } from '../src/env';
import { signSession, verifySession, signMfaChallenge, verifyMfaChallenge, tokenKey, tokenKeyConfigured, type MlDsaTokenKey } from '../../shared/auth';

// Rotation never reads a secret back and never signs anyone out: slot A (original names) and slot B
// (MLDSA_B_*) both verify, and MLDSA_ACTIVE_SLOT picks the one that signs.
const b64 = (bytes: ArrayBuffer) => Buffer.from(bytes).toString('base64');
const claims = () => ({ sub: 'user', tenant_id: 'tenant', roles: ['customer'], sid: crypto.randomUUID(), exp: Math.floor(Date.now() / 1000) + 300 });
interface Pair { kid: string; publicKey: string; privateKey: string }
async function pair(kid: string): Promise<Pair> {
  const p = await crypto.subtle.generateKey('ML-DSA-87', true, ['sign', 'verify']) as CryptoKeyPair;
  return { kid, publicKey: b64(await crypto.subtle.exportKey('spki', p.publicKey)), privateKey: b64(await crypto.subtle.exportKey('pkcs8', p.privateKey)) };
}
let a: Pair, b: Pair;
beforeAll(async () => { a = await pair('key-a'); b = await pair('key-b'); });

const base = { AUTH_TOKEN_PROFILE: 'ML-DSA-87' };
const issuerA = () => ({ ...base, MLDSA_KEY_ID: a.kid, MLDSA_PUBLIC_KEY: a.publicKey, MLDSA_PRIVATE_KEY: a.privateKey });
const consumerA = () => ({ ...base, MLDSA_KEY_ID: a.kid, MLDSA_PUBLIC_KEY: a.publicKey });
// stage: new public key everywhere, new private key on the issuer, still signing with A
const stagedIssuer = () => ({ ...issuerA(), MLDSA_B_KEY_ID: b.kid, MLDSA_B_PUBLIC_KEY: b.publicKey, MLDSA_B_PRIVATE_KEY: b.privateKey });
const stagedConsumer = () => ({ ...consumerA(), MLDSA_B_KEY_ID: b.kid, MLDSA_B_PUBLIC_KEY: b.publicKey });
// activate: issuer flips to B; A stays as a verifier
const activeIssuer = () => ({ ...stagedIssuer(), MLDSA_ACTIVE_SLOT: 'B' });
// retire: slot A removed everywhere
const retiredIssuer = () => ({ ...base, MLDSA_ACTIVE_SLOT: 'B', MLDSA_B_KEY_ID: b.kid, MLDSA_B_PUBLIC_KEY: b.publicKey, MLDSA_B_PRIVATE_KEY: b.privateKey });
const retiredConsumer = () => ({ ...base, MLDSA_ACTIVE_SLOT: 'B', MLDSA_B_KEY_ID: b.kid, MLDSA_B_PUBLIC_KEY: b.publicKey });
const key = (env: object) => tokenKey(env) as MlDsaTokenKey;
const kidOf = (token: string) => JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString()).kid;

describe('ML-DSA key rotation slots', () => {
  it('leaves an unrotated deployment exactly as it was', () => {
    const k = key(issuerA());
    expect(k.kid).toBe(a.kid);
    expect(k.verifiers).toBeUndefined();
    expect(tokenKeyConfigured(issuerA(), true)).toBe(true);
    expect(tokenKeyConfigured(consumerA(), true)).toBe(false); // consumers still hold no private key
  });

  it('stage: the new key verifies everywhere before anything signs with it', async () => {
    const token = await signSession(claims(), key(stagedIssuer()));
    expect(kidOf(token)).toBe(a.kid); // still signing with A
    expect(await verifySession(token, key(stagedConsumer()))).toBeTruthy();
    // a consumer that has the staged public key already accepts B-signed tokens
    const early = await signSession(claims(), key(activeIssuer()));
    expect(kidOf(early)).toBe(b.kid);
    expect(await verifySession(early, key(stagedConsumer()))).toBeTruthy();
    // a consumer that has NOT been staged yet rejects B (this is why stage must finish first)
    expect(await verifySession(early, key(consumerA()))).toBeNull();
  });

  it('activate: new tokens use B, tokens issued under A keep verifying', async () => {
    const old = await signSession(claims(), key(stagedIssuer()));
    const fresh = await signSession(claims(), key(activeIssuer()));
    expect(kidOf(old)).toBe(a.kid);
    expect(kidOf(fresh)).toBe(b.kid);
    for (const env of [stagedConsumer(), activeIssuer()]) {
      expect(await verifySession(old, key(env))).toBeTruthy();
      expect(await verifySession(fresh, key(env))).toBeTruthy();
    }
    // MFA challenges and enrollment tokens follow the same rule
    const mfa = await signMfaChallenge('user', key(stagedIssuer()), 'fp');
    expect(await verifyMfaChallenge(mfa, key(activeIssuer()))).toEqual({ sub: 'user', credential: 'fp' });
  });

  it('retire: the old key stops verifying, the new one keeps working', async () => {
    const old = await signSession(claims(), key(stagedIssuer()));
    const fresh = await signSession(claims(), key(retiredIssuer()));
    expect(await verifySession(old, key(retiredConsumer()))).toBeNull();
    expect(await verifySession(fresh, key(retiredConsumer()))).toBeTruthy();
    expect(key(retiredConsumer()).verifiers).toBeUndefined();
  });

  it('a verifier slot never signs and a kid cannot borrow another key', async () => {
    // The issuer must hold the active slot's private key; the standby slot is not a signing key
    await expect(signSession(claims(), { ...key(stagedConsumer()), privateKey: undefined })).rejects.toThrow('private key');
    // a token signed by B but relabelled with A's kid fails on the signature, not just the header
    const token = await signSession(claims(), key(activeIssuer()));
    const [h, p, s] = token.split('.');
    const relabelled = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(h, 'base64url').toString()), kid: a.kid })).toString('base64url');
    expect(await verifySession(`${relabelled}.${p}.${s}`, key(stagedConsumer()))).toBeNull();
    // an unknown kid is rejected outright
    const unknown = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(h, 'base64url').toString()), kid: 'attacker' })).toString('base64url');
    expect(await verifySession(`${unknown}.${p}.${s}`, key(stagedConsumer()))).toBeNull();
  });

  it('fails closed on inconsistent slot configuration', () => {
    expect(() => tokenKey({ ...issuerA(), MLDSA_B_PUBLIC_KEY: b.publicKey })).toThrow('rotation slot');
    expect(() => tokenKey({ ...issuerA(), MLDSA_B_KEY_ID: b.kid })).toThrow('rotation slot');
    expect(() => tokenKey({ ...issuerA(), MLDSA_B_KEY_ID: a.kid, MLDSA_B_PUBLIC_KEY: b.publicKey })).toThrow('rotation slot');
    expect(() => tokenKey({ ...issuerA(), MLDSA_B_KEY_ID: 'bad id!', MLDSA_B_PUBLIC_KEY: b.publicKey })).toThrow('rotation slot');
    expect(() => tokenKey({ ...issuerA(), MLDSA_ACTIVE_SLOT: 'C' })).toThrow('active slot');
    expect(() => tokenKey({ ...base, MLDSA_ACTIVE_SLOT: 'B', MLDSA_KEY_ID: a.kid, MLDSA_PUBLIC_KEY: a.publicKey })).toThrow('not configured');
    expect(tokenKeyConfigured({ ...issuerA(), MLDSA_B_PUBLIC_KEY: b.publicKey }, true)).toBe(false);
  });

  it('keeps a live session signed in across a full rotation', async () => {
    const db = new FakeD1();
    const withDb = (e: object) => ({ AUTH_DB: db, MAIL_ATTACHMENTS: new FakeR2(), ...e }) as Env;
    const signup = await app.request('/auth/signup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'rotate@example.com', password: 'test-only strong password' }) }, withDb(issuerA()));
    expect(signup.status).toBe(200);
    const cookie = signup.headers.get('set-cookie')!.split(';')[0];
    const me = (e: object) => app.request('/auth/me', { headers: { cookie } }, withDb(e)).then(r => r.status);
    expect(await me(consumerA())).toBe(200);
    expect(await me(stagedConsumer())).toBe(200);       // stage
    expect(await me(activeIssuer())).toBe(200);         // activate: session signed under A still valid
    expect(await me(retiredConsumer())).toBe(401);      // retire: old-key sessions end, by design
  });

  it('issues new sessions under the new key once activated, and only staged consumers verify them', async () => {
    const db = new FakeD1();
    const withDb = (e: object) => ({ AUTH_DB: db, MAIL_ATTACHMENTS: new FakeR2(), ...e }) as Env;
    const signup = await app.request('/auth/signup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'rotate2@example.com', password: 'test-only strong password' }) }, withDb(activeIssuer()));
    expect(signup.status, await signup.clone().text()).toBe(200);
    const cookie = signup.headers.get('set-cookie')!.split(';')[0];
    expect(kidOf(db.sessions[0].signed_token!)).toBe(b.kid);
    expect((await app.request('/auth/me', { headers: { cookie } }, withDb(retiredConsumer()))).status).toBe(200);
    expect((await app.request('/auth/me', { headers: { cookie } }, withDb(stagedConsumer()))).status).toBe(200);
    expect((await app.request('/auth/me', { headers: { cookie } }, withDb(consumerA()))).status).toBe(401); // unstaged consumer cannot verify B
  });
});
