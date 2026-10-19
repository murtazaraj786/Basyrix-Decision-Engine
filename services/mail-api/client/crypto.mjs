import { CipherSuite, Aes256Gcm, HkdfSha512 } from '@hpke/core';
import { MlKem1024 } from '@hpke/ml-kem';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const SUITE = 'BX-MAIL-2-HPKE-MLKEM1024-HKDFSHA512-AES256GCM-MLDSA87';
export const IDENTITY = 'BX-PQ-IDENTITY-1';
export const hpke = new CipherSuite({ kem: new MlKem1024(), kdf: new HkdfSha512(), aead: new Aes256Gcm() });
const utf8 = new TextEncoder();
const decode = new TextDecoder('utf-8', { fatal: true });
const CHUNK = 1024 * 1024;
export const bytes = value => utf8.encode(value);
export const random = n => crypto.getRandomValues(new Uint8Array(n));
export function b64(value) {
  const data = new Uint8Array(value instanceof ArrayBuffer ? value : value.buffer, value.byteOffset ?? 0, value.byteLength);
  let text = '';
  for (let i = 0; i < data.length; i += 8192) text += String.fromCharCode(...data.subarray(i, i + 8192));
  return btoa(text);
}
export function unb64(value, length) {
  if (typeof value !== 'string' || value.length > 12000000 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw new Error('Invalid base64');
  const result = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  if (length !== undefined && result.length !== length) throw new Error('Invalid cryptographic length');
  return result;
}
export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
}
export const packed = value => bytes(canonical(value));
export async function fingerprint(publicKey) {
  return [...new Uint8Array(await crypto.subtle.digest('SHA-512', bytes(publicKey)))].map(x => x.toString(16).padStart(2, '0')).join('');
}
export function validatePublic(publicKey) {
  const key = JSON.parse(publicKey);
  if (key.version !== 1 || canonical(key) !== publicKey || Object.keys(key).sort().join(',') !== 'kem,sign,version') throw new Error('Invalid identity encoding');
  unb64(key.kem, 1568); unb64(key.sign, 2592);
  return key;
}
export async function createIdentity(address) {
  const kem = await hpke.kem.generateKeyPair();
  const sign = ml_dsa87.keygen();
  const public_key = canonical({ version: 1, kem: b64(await hpke.kem.serializePublicKey(kem.publicKey)), sign: b64(sign.publicKey) });
  return { version: 1, address: address.trim().toLowerCase(), public_key, fingerprint: await fingerprint(public_key),
    kem_secret: b64(await hpke.kem.serializePrivateKey(kem.privateKey)), sign_secret: b64(sign.secretKey) };
}
export function sign(value, identity) {
  return b64(ml_dsa87.sign(packed(value), unb64(identity.sign_secret, 4896)));
}
export function verify(value, signature, publicKey) {
  try { return ml_dsa87.verify(unb64(signature, 4627), packed(value), unb64(validatePublic(publicKey).sign, 2592)); }
  catch { return false; }
}
export async function hpkeSeal(publicKey, plaintext, context) {
  const key = await hpke.kem.deserializePublicKey(unb64(validatePublic(publicKey).kem, 1568));
  const result = await hpke.seal({ recipientPublicKey: key, info: packed(context) }, plaintext, packed(context));
  return { enc: b64(result.enc), wrapped_key: b64(result.ct) };
}
export async function hpkeOpen(identity, slot, context) {
  const key = await hpke.kem.deserializePrivateKey(unb64(identity.kem_secret, 64));
  return new Uint8Array(await hpke.open({ recipientKey: key, enc: unb64(slot.enc, 1568), info: packed(context) }, unb64(slot.wrapped_key, 48), packed(context)));
}
async function aes(raw, operation, input, iv, aad) {
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [operation]);
  return new Uint8Array(await crypto.subtle[operation]({ name: 'AES-GCM', iv, additionalData: packed(aad), tagLength: 128 }, key, input));
}
export function makeSecret() { return [...random(32)].map(v => v.toString(16).padStart(2, '0')).join('').toUpperCase().match(/.{8}/g).join('-'); }
function parseSecret(value) {
  const text = String(value).trim().replace(/-/g, '').toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(text)) throw new Error('A generated 256-bit secret is required');
  return Uint8Array.from(text.match(/../g), v => parseInt(v, 16));
}
async function secretKey(secret, salt, context) {
  const base = await crypto.subtle.importKey('raw', parseSecret(secret), 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-512', salt, info: packed(context) }, base, 256));
}
const baseContext = envelope => ({ version: 2, suite: SUITE, message_id: envelope.message_id,
  sender: { address: envelope.sender.address, fingerprint: envelope.sender.fingerprint } });
const coreContext = envelope => ({ ...baseContext(envelope), iv: envelope.iv, ciphertext: envelope.ciphertext });
const slotContext = (envelope, slot) => ({ domain: 'BX-MAIL-SLOT-2', ...baseContext(envelope), address: slot.address,
  method: slot.method, key_fingerprint: slot.key_fingerprint ?? null });
export async function seal(payload, recipients, identity, messageId) {
  if (recipients.length < 1 || recipients.length > 101) throw new Error('At most 100 delivery recipients plus sender are supported');
  if (packed(payload).length > 749000) throw new Error('Message body is too large. Add large content as encrypted attachments.');
  validatePublic(identity.public_key);
  const envelope = { version: 2, suite: SUITE, algorithm: 'AES-256-GCM', message_id: messageId,
    sender: { address: identity.address, public_key: identity.public_key, fingerprint: identity.fingerprint }, iv: b64(random(12)), ciphertext: '', signature: '', recipients: [] };
  const raw = random(32);
  try {
    envelope.ciphertext = b64(await aes(raw, 'encrypt', packed(payload), unb64(envelope.iv, 12), baseContext(envelope)));
    envelope.signature = sign({ domain: 'BX-MAIL-CONTENT-2', ...coreContext(envelope) }, identity);
    const digest = b64(await crypto.subtle.digest('SHA-512', packed(coreContext(envelope))));
    const secrets = [];
    for (const recipient of recipients) {
      const slot = { address: recipient.address.toLowerCase(), method: recipient.public_key ? 'pq-hpke' : 'secret-256' };
      if (recipient.public_key) {
        slot.key_fingerprint = await fingerprint(recipient.public_key);
        Object.assign(slot, await hpkeSeal(recipient.public_key, raw, slotContext(envelope, slot)));
      } else {
        const secret = makeSecret(); slot.salt = b64(random(32)); slot.iv = b64(random(12));
        const key = await secretKey(secret, unb64(slot.salt, 32), slotContext(envelope, slot));
        try { slot.wrapped_key = b64(await aes(key, 'encrypt', raw, unb64(slot.iv, 12), slotContext(envelope, slot))); }
        finally { key.fill(0); }
        secrets.push({ address: slot.address, passcode: secret });
      }
      slot.signature = sign({ domain: 'BX-MAIL-RECIPIENT-2', digest, slot }, identity);
      envelope.recipients.push(slot);
    }
    return { envelope, passcodes: secrets };
  } finally { raw.fill(0); }
}
export async function verifyEnvelope(envelope) {
  if (envelope.version !== 2 || envelope.suite !== SUITE || envelope.algorithm !== 'AES-256-GCM') throw new Error('Unsupported encrypted message');
  if (!envelope.sender || typeof envelope.sender.public_key !== 'string' || envelope.sender.public_key.length > 6000 || typeof envelope.ciphertext !== 'string' || envelope.ciphertext.length > 1000000 || !Array.isArray(envelope.recipients) || !envelope.recipients.length || envelope.recipients.length > 101) throw new Error('Invalid message size or structure');
  if (await fingerprint(envelope.sender.public_key) !== envelope.sender.fingerprint ||
      !verify({ domain: 'BX-MAIL-CONTENT-2', ...coreContext(envelope) }, envelope.signature, envelope.sender.public_key)) throw new Error('Invalid message signature');
  const digest = b64(await crypto.subtle.digest('SHA-512', packed(coreContext(envelope))));
  for (const signed of envelope.recipients) {
    const { signature, ...slot } = signed;
    if (!verify({ domain: 'BX-MAIL-RECIPIENT-2', digest, slot }, signature, envelope.sender.public_key)) throw new Error('Invalid recipient signature');
  }
  return true;
}
export async function open(envelope, slot, credential) {
  await verifyEnvelope(envelope);
  if (!envelope.recipients.some(entry => canonical(entry) === canonical(slot))) throw new Error('Recipient slot is not part of this envelope');
  let raw;
  if (slot.method === 'pq-hpke') {
    if (credential.fingerprint !== slot.key_fingerprint || credential.address !== slot.address) throw new Error('Wrong recipient key');
    raw = await hpkeOpen(credential, slot, slotContext(envelope, slot));
  } else if (slot.method === 'secret-256') {
    const key = await secretKey(credential, unb64(slot.salt, 32), slotContext(envelope, slot));
    try { raw = await aes(key, 'decrypt', unb64(slot.wrapped_key, 48), unb64(slot.iv, 12), slotContext(envelope, slot)); }
    finally { key.fill(0); }
  } else throw new Error('Unsupported recipient method');
  try { return JSON.parse(decode.decode(await aes(raw, 'decrypt', unb64(envelope.ciphertext), unb64(envelope.iv, 12), baseContext(envelope)))); }
  finally { raw.fill(0); }
}

export async function encryptFile(file) {
  const key = random(32), prefix = random(8), id = crypto.randomUUID();
  const count = Math.max(1, Math.ceil(file.size / CHUNK));
  const descriptor = { version: 2, id, key: b64(key), nonce: b64(prefix), size: file.size, chunks: count,
    filename: file.name || 'attachment', content_type: file.type || 'application/octet-stream' };
  const parts = [];
  try {
    for (let index = 0; index < count; index++) {
      const plain = await file.slice(index * CHUNK, (index + 1) * CHUNK).arrayBuffer();
      const iv = new Uint8Array(12); iv.set(prefix); new DataView(iv.buffer).setUint32(8, index);
      parts.push(await aes(key, 'encrypt', plain, iv, { domain: 'BX-MAIL-FILE-2', id, index, count, size: file.size }));
    }
    return { descriptor, blob: new Blob(parts, { type: 'application/octet-stream' }) };
  } finally { key.fill(0); }
}
export async function decryptFile(blob, descriptor) {
  const { id, size, chunks } = descriptor;
  if (descriptor.version !== 2 || !Number.isSafeInteger(size) || size < 0 || size > 25 * CHUNK || chunks !== Math.max(1, Math.ceil(size / CHUNK)) || blob.size !== size + chunks * 16) throw new Error('Invalid encrypted file framing');
  const key = unb64(descriptor.key, 32), prefix = unb64(descriptor.nonce, 8), parts = [];
  try {
    for (let index = 0; index < chunks; index++) {
      const iv = new Uint8Array(12); iv.set(prefix); new DataView(iv.buffer).setUint32(8, index);
      const ciphertext = await blob.slice(index * (CHUNK + 16), Math.min(blob.size, (index + 1) * (CHUNK + 16))).arrayBuffer();
      parts.push(await aes(key, 'decrypt', ciphertext, iv, { domain: 'BX-MAIL-FILE-2', id, index, count: chunks, size }));
    }
    return new Blob(parts, { type: descriptor.content_type });
  } finally { key.fill(0); }
}

export async function encryptVault(identity, secret) {
  const aad = { domain: 'BX-MAIL-VAULT-1', version: 1, fingerprint: identity.fingerprint, address: identity.address };
  const salt = random(32), iv = random(12), key = await secretKey(secret, salt, aad);
  try { return { ...aad, salt: b64(salt), iv: b64(iv), ciphertext: b64(await aes(key, 'encrypt', packed(identity), iv, aad)) }; }
  finally { key.fill(0); }
}
export async function decryptVault(vault, secret) {
  const aad = { domain: 'BX-MAIL-VAULT-1', version: 1, fingerprint: vault.fingerprint, address: vault.address };
  if (vault.version !== 1 || vault.domain !== aad.domain) throw new Error('Unsupported vault');
  const key = await secretKey(secret, unb64(vault.salt, 32), aad);
  try {
    const identity = JSON.parse(decode.decode(await aes(key, 'decrypt', unb64(vault.ciphertext), unb64(vault.iv, 12), aad)));
    if (identity.fingerprint !== vault.fingerprint || identity.address !== vault.address || await fingerprint(identity.public_key) !== vault.fingerprint ||
        !verify({ domain: 'vault-check' }, sign({ domain: 'vault-check' }, identity), identity.public_key)) throw new Error('Vault identity mismatch');
    const check = random(32), challenge = { domain: 'vault-kem-check' };
    const sealed = await hpkeSeal(identity.public_key, check, challenge);
    const result = await hpkeOpen(identity, sealed, challenge);
    if (!check.every((v, i) => v === result[i])) throw new Error('Vault KEM mismatch');
    return identity;
  } finally { key.fill(0); }
}

// Stores ciphertext and public trust pins only. No recovery secret or unlocked key persists.
async function database() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('basyrix-mail-keys', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('records');
    req.onsuccess = () => resolve(req.result); req.onerror = () => reject(req.error);
  });
}
async function record(key, value) {
  const db = await database();
  try { return await new Promise((resolve, reject) => {
    const tx = db.transaction('records', value === undefined ? 'readonly' : 'readwrite');
    const store = tx.objectStore('records'), req = value === undefined ? store.get(key) : store.put(value, key);
    let result; req.onsuccess = () => { result = req.result; };
    tx.oncomplete = () => resolve(result); tx.onerror = () => reject(tx.error); tx.onabort = () => reject(tx.error);
  }); } finally { db.close(); }
}
export const saveVault = vault => record('vault:' + vault.fingerprint, vault);
export const loadVault = fingerprint => record('vault:' + fingerprint);
export const saveHead = (address, fingerprint) => record('head:' + address.toLowerCase(), fingerprint);
export const loadHead = address => record('head:' + address.toLowerCase());
export async function trustedPins(address) {
  const value = await record('pin:' + address.toLowerCase());
  return Array.isArray(value) ? value : value ? [value] : [];
}
export async function loadPin(address) { return (await trustedPins(address)).at(-1); }
export async function savePin(address, fingerprint) {
  const pins = await trustedPins(address);
  if (!pins.includes(fingerprint)) pins.push(fingerprint);
  return record('pin:' + address.toLowerCase(), pins);
}

let unlocked = null, timer;
export function lock() { unlocked = null; clearTimeout(timer); }
export function unlock(identity) { lock(); unlocked = identity; timer = setTimeout(lock, 5 * 60 * 1000); return identity; }
export function currentIdentity() { return unlocked; }
if (typeof window !== 'undefined') window.addEventListener('pagehide', lock);
