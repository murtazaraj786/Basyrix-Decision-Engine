// Ephemeral local workerd probe. No deployed resources or production bindings.
import * as C from '../../services/mail-api/client/crypto.mjs';
export default { async fetch(request) {
  const input = await request.json(), started = Date.now();
  const sender = await C.createIdentity('sender@proof.invalid');
  const recipient = await C.createIdentity('recipient@proof.invalid');
  const payload = { subject: 'ephemeral-runtime-proof', body_html: '<p>proof</p>', media: [] };
  const sealed = await C.seal(payload, [{ address: recipient.address, public_key: recipient.public_key }, { address: 'external@proof.invalid' }], sender, 'msg-' + crypto.randomUUID());
  const pq = await C.open(sealed.envelope, sealed.envelope.recipients[0], recipient);
  const external = await C.open(sealed.envelope, sealed.envelope.recipients[1], sealed.passcodes[0].passcode);
  let wrongSecretRejected = false;
  try { await C.open(sealed.envelope, sealed.envelope.recipients[1], C.makeSecret()); } catch { wrongSecretRejected = true; }
  const file = await C.encryptFile(new File(['ephemeral file'], 'proof.txt', { type: 'text/plain' }));
  const fileRoundTrip = await (await C.decryptFile(file.blob, file.descriptor)).text() === 'ephemeral file';
  const secret = C.makeSecret(), vault = await C.encryptVault(sender, secret);
  const backupRoundTrip = (await C.decryptVault(vault, secret)).fingerprint === sender.fingerprint;
  const key = await C.hpke.kem.deserializePublicKey(C.unb64(input.publicKey, 1568));
  const kem = await C.hpke.kem.encap({ recipientPublicKey: key });
  const sharedSecretHash = C.b64(await crypto.subtle.digest('SHA-512', kem.sharedSecret));
  const message = { domain: 'independent-workerd-mail-proof', suite: C.SUITE };
  const passed = pq.subject === payload.subject && external.subject === payload.subject && wrongSecretRejected && fileRoundTrip && backupRoundTrip;
  return Response.json({ passed, suite: C.SUITE, elapsedMs: Date.now() - started, tests: { pqRoundTrip: pq.subject === payload.subject, secretRoundTrip: external.subject === payload.subject, wrongSecretRejected, fileRoundTrip, backupRoundTrip },
    interop: { signature: C.sign(message, sender), message, publicKey: C.validatePublic(sender.public_key).sign, kemCiphertext: C.b64(kem.enc), sharedSecretHash } });
} };
