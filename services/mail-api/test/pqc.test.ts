import { describe, it, expect } from 'vitest';
import { createPublicKey, generateKeyPairSync, decapsulate, encapsulate, verify as nodeVerify } from 'node:crypto';
import * as C from '../client/crypto.mjs';
import { validateEnvelope } from '../src/encryption';
import kemVectors from './fixtures/nist-mlkem1024-encap.json';
import signatureVectors from '../../auth-api/test/fixtures/nist-mldsa87-sigver.json';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

describe('production browser PQ mail cryptography', () => {
  it('matches five pinned independent NIST ML-KEM-1024 encapsulation vectors', async () => {
    const { hpke } = await import('../client/crypto.mjs');
    const hex = (value: string) => Uint8Array.from(value.match(/../g)!, byte => parseInt(byte, 16));
    for (const vector of kemVectors.tests) {
      const publicKey = await hpke.kem.deserializePublicKey(hex(vector.ek));
      const result = await hpke.kem.encap({ recipientPublicKey: publicKey, ekm: hex(vector.m) });
      expect(Buffer.from(result.enc).toString('hex')).toBe(vector.c.toLowerCase());
      expect(Buffer.from(result.sharedSecret).toString('hex')).toBe(vector.k.toLowerCase());
    }
  });
  it('passes fifteen pinned NIST ML-DSA-87 verification vectors including invalid signatures', () => {
    const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], byte => parseInt(byte, 16));
    for (const vector of signatureVectors.tests) expect(ml_dsa87.verify(hex(vector.signature), hex(vector.message), hex(vector.pk), { context: hex(vector.context) })).toBe(vector.expected);
  });
  it('interoperates with independent OpenSSL ML-KEM-1024 in both directions', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('ml-kem-1024');
    const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-1568);
    const { hpke } = await import('../client/crypto.mjs');
    const key = await hpke.kem.deserializePublicKey(raw);
    const enc = await hpke.kem.encap({ recipientPublicKey: key });
    expect(Buffer.from(enc.sharedSecret)).toEqual(decapsulate(privateKey, Buffer.from(enc.enc)));
    // OpenSSL ciphertext can also be processed by the browser KEM using its own
    // seed-derived key, with the public key interpreted independently by OpenSSL.
    const pair = await hpke.kem.generateKeyPair();
    const pub = Buffer.from(await hpke.kem.serializePublicKey(pair.publicKey));
    const prefix = Buffer.from('30820632300b06096086480165030404030382062100', 'hex');
    const independent = createPublicKey({ key: Buffer.concat([prefix, pub]), type: 'spki', format: 'der' });
    const result = encapsulate(independent);
    expect(Buffer.from(await hpke.kem.decap({ recipientKey: pair.privateKey, enc: result.ciphertext }))).toEqual(result.sharedKey);
  });

  it('verifies browser ML-DSA-87 signatures with independent OpenSSL', async () => {
    const sender = await C.createIdentity('sender@example.com');
    const raw = C.unb64(C.validatePublic(sender.public_key).sign, 2592);
    const prefix = Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex');
    const publicKey = createPublicKey({ key: Buffer.concat([prefix, raw]), type: 'spki', format: 'der' });
    const message = { domain: 'independent-mail-signature', id: 'proof' };
    expect(nodeVerify(null, C.packed(message), publicKey, C.unb64(C.sign(message, sender)))).toBe(true);
  });

  it('decrypts PQ and random-secret recipient slots without revealing other recipients', async () => {
    const sender = await C.createIdentity('sender@example.com'), recipient = await C.createIdentity('recipient@example.com');
    const payload = { subject: 'PRIVATE-SUBJECT-MARKER', body_html: '<p>PRIVATE-BODY-MARKER</p>', media: [] };
    const { envelope, passcodes } = await C.seal(payload, [
      { address: sender.address, public_key: sender.public_key }, { address: recipient.address, public_key: recipient.public_key }, { address: 'external@example.com' },
    ], sender, 'msg-' + crypto.randomUUID());
    expect(() => validateEnvelope(envelope)).not.toThrow();
    expect(JSON.stringify(envelope)).not.toContain('PRIVATE-');
    const oneRecipient = { ...envelope, recipients: [envelope.recipients[1]] };
    expect(await C.open(oneRecipient, oneRecipient.recipients[0], recipient)).toEqual(payload);
    const external = { ...envelope, recipients: [envelope.recipients[2]] };
    expect(await C.open(external, external.recipients[0], passcodes[0].passcode)).toEqual(payload);
    await expect(C.open(external, external.recipients[0], C.makeSecret())).rejects.toThrow();
    await expect(C.open(oneRecipient, oneRecipient.recipients[0], sender)).rejects.toThrow();
    for (const change of [
      (e: any) => { e.suite = 'RSA'; }, (e: any) => { e.message_id = 'msg-' + crypto.randomUUID(); },
      (e: any) => { e.recipients[0].address = 'attacker@example.com'; },
      (e: any) => { e.recipients[0].wrapped_key = envelope.recipients[0].wrapped_key; },
      (e: any) => { e.ciphertext = e.ciphertext.slice(4); },
      (e: any) => { e.signature = e.signature.slice(4); },
    ]) {
      const bad = structuredClone(oneRecipient); change(bad);
      await expect(C.open(bad, bad.recipients[0], recipient)).rejects.toThrow();
    }
    const downgraded = structuredClone(envelope); downgraded.recipients[0].method = 'public-key';
    expect(() => validateEnvelope(downgraded)).toThrow();
  });

  it('authenticates attachment chunks, identity, order, size and completeness', async () => {
    const data = crypto.getRandomValues(new Uint8Array(32000));
    const file = new File([new Uint8Array(1048576), data], 'PRIVATE-FILENAME.bin', { type: 'application/octet-stream' });
    const a = await C.encryptFile(file), b = await C.encryptFile(file);
    expect(a.descriptor.key).not.toEqual(b.descriptor.key);
    expect(await (await C.decryptFile(a.blob, a.descriptor)).arrayBuffer()).toEqual(await file.arrayBuffer());
    const bytes = new Uint8Array(await a.blob.arrayBuffer()); bytes[100] ^= 1;
    await expect(C.decryptFile(new Blob([bytes]), a.descriptor)).rejects.toThrow();
    await expect(C.decryptFile(a.blob.slice(0, -1), a.descriptor)).rejects.toThrow();
    await expect(C.decryptFile(a.blob, { ...a.descriptor, id: crypto.randomUUID() })).rejects.toThrow();
    await expect(C.decryptFile(b.blob, a.descriptor)).rejects.toThrow();
    await expect(C.decryptFile(new Blob([a.blob.slice(1048592), a.blob.slice(0, 1048592)]), a.descriptor)).rejects.toThrow();
  });

  it('restores encrypted key backups only with the separate strong secret', async () => {
    const identity = await C.createIdentity('recipient@example.com'), secret = C.makeSecret();
    const vault = await C.encryptVault(identity, secret);
    expect(JSON.stringify(vault)).not.toContain(identity.sign_secret);
    expect(await C.decryptVault(vault, secret)).toEqual(identity);
    await expect(C.decryptVault(vault, C.makeSecret())).rejects.toThrow();
    await expect(C.decryptVault({ ...vault, address: 'attacker@example.com' }, secret)).rejects.toThrow();
    await expect(C.encryptVault(identity, 'password123')).rejects.toThrow();
  });
});
