export * from './crypto.mjs';
import * as C from './crypto.mjs';

async function api(path, body) {
  const response = await fetch('/mail' + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const value = await response.json();
  if (!response.ok) throw new Error(value.detail || 'Mail key operation failed');
  return value;
}
export function dialog(title, description, fields = [], actions = [{ id: 'ok', label: 'Continue' }]) {
  return new Promise(resolve => {
    const box = document.createElement('dialog');
    box.style.cssText = 'background:var(--surface,#0F1117);color:var(--text,#E2E8F0);border:1px solid var(--border,#1E2D40);border-radius:8px;padding:24px;max-width:560px;width:calc(100% - 48px);font:14px system-ui';
    box.setAttribute('aria-label', title);
    const heading = document.createElement('h2'); heading.textContent = title; heading.style.fontSize = '20px'; box.append(heading);
    const text = document.createElement('p'); text.textContent = description; text.style.cssText = 'white-space:pre-wrap;overflow-wrap:anywhere'; box.append(text);
    const inputs = {};
    for (const field of fields) {
      const label = document.createElement('label'); label.textContent = field.label; label.style.display = 'block';
      const input = document.createElement(field.multiline ? 'textarea' : 'input');
      input.setAttribute('aria-label', field.label); input.type = field.type || 'text'; input.autocomplete = 'off'; input.spellcheck = false;
      input.style.cssText = 'display:block;box-sizing:border-box;width:100%;padding:8px;margin:8px 0 16px;background:var(--bg,#0A0C10);color:inherit;border:1px solid var(--border,#1E2D40);border-radius:6px';
      label.append(input); box.append(label); inputs[field.id] = input;
    }
    const finish = id => { const values = Object.fromEntries(Object.entries(inputs).map(([key, input]) => [key, input.type === 'file' ? input.files[0] : input.value])); box.close(); box.remove(); resolve({ action: id, ...values }); };
    for (const action of [...actions, { id: 'cancel', label: 'Cancel' }]) {
      const button = document.createElement('button'); button.textContent = action.label; button.type = 'button';
      button.style.cssText = 'min-height:44px;margin:8px 8px 0 0;padding:8px 16px;background:var(--surface2,#161B26);color:inherit;border:1px solid var(--border,#1E2D40);border-radius:6px;cursor:pointer';
      button.onclick = () => finish(action.id); box.append(button);
    }
    box.addEventListener('cancel', event => { event.preventDefault(); finish('cancel'); });
    document.body.append(box); box.showModal();
  });
}
export function download(value, name, type = 'application/json') {
  const blob = value instanceof Blob ? value : new Blob([typeof value === 'string' ? value : JSON.stringify(value)], { type });
  const url = URL.createObjectURL(blob), link = document.createElement('a'); link.href = url; link.download = name; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}
export async function verifyContact(address, fingerprint) {
  const pin = await C.loadPin(address);
  if ((await C.trustedPins(address)).includes(fingerprint)) return;
  const result = await dialog(pin ? 'Recipient key changed' : 'Verify recipient identity',
    address + '\nFingerprint: ' + fingerprint + '\nCompare the full fingerprint over an independent trusted channel. Paste that independently obtained fingerprint below. A fingerprint from this page alone is not independent verification.',
    [{ id: 'fingerprint', label: 'Independently verified fingerprint' }], [{ id: 'verify', label: 'Trust this identity' }]);
  if (result.action !== 'verify' || result.fingerprint.trim().toLowerCase().replace(/\s/g, '') !== fingerprint) throw new Error('Recipient identity has not been independently verified');
  await C.savePin(address, fingerprint);
}
export async function unlockFor(address, fingerprint) {
  const current = C.currentIdentity();
  if (current?.address === address && (!fingerprint || current.fingerprint === fingerprint)) return current;
  const keyId = fingerprint || await C.loadHead(address);
  let vault = keyId ? await C.loadVault(keyId) : null;
  const result = await dialog('Unlock mail keys', vault ? 'Enter the generated recovery secret for this mail identity. It stays in this browser session.' : 'Import your encrypted mail-key backup and enter its separate recovery secret.',
    [...(!vault ? [{ id: 'file', label: 'Encrypted key backup', type: 'file' }] : []), { id: 'secret', label: '256-bit recovery secret', type: 'password' }], [{ id: 'unlock', label: 'Unlock' }]);
  if (result.action !== 'unlock') throw new Error('Mail keys remain locked');
  if (!vault && result.file) {
    if (result.file.size > 100000) throw new Error('Invalid key backup');
    vault = JSON.parse(await result.file.text());
  }
  if (!vault || vault.address !== address || (fingerprint && vault.fingerprint !== fingerprint)) throw new Error('This backup is for a different recipient identity');
  const identity = await C.decryptVault(vault, result.secret);
  await C.saveVault(vault); await C.saveHead(address, identity.fingerprint);
  return C.unlock(identity);
}
async function approveChallenge(challenge, purpose = 'enroll') {
  const credentials = await dialog(purpose === 'suspend' ? 'Suspend mail identity' : 'Approve mail key enrollment', 'Confirm your account password and a fresh authenticator code. These are sent only to the authentication service; they do not encrypt or recover your mail keys.',
    [{ id: 'password', label: 'Account password', type: 'password' }, { id: 'code', label: 'Fresh authenticator code' }], [{ id: 'approve', label: 'Approve enrollment' }]);
  if (credentials.action !== 'approve') throw new Error('Enrollment was not approved');
  const approved = await fetch('/auth/mail-key-approval', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: challenge.challenge_id, purpose, password: credentials.password, code: credentials.code }) });
  const approval = await approved.json();
  if (!approved.ok) throw new Error(approval.detail || 'Enrollment approval failed');
  return approval.approval;
}

export async function enroll(address, previous = null) {
  address = address.toLowerCase();
  const identity = await C.createIdentity(address), secret = C.makeSecret(), vault = await C.encryptVault(identity, secret);
  // A recovery test is mandatory before activation, not a reminder after losing access.
  download(vault, 'basyrix-mail-key-' + identity.fingerprint.slice(0, 12) + '.json');
  const result = await dialog('Save and verify mail recovery',
    'Store the downloaded encrypted backup separately from this recovery secret:\n\n' + secret + '\n\nCopy the secret into safe storage, then paste it below to prove recovery before activating this key. Basyrix cannot recover it or decrypt old mail after a password reset.',
    [{ id: 'secret', label: 'Repeat the saved recovery secret', type: 'password' }], [{ id: 'activate', label: previous ? 'Rotate mail identity' : 'Activate mail identity' }]);
  if (result.action !== 'activate') throw new Error('Mail identity was not activated');
  await C.decryptVault(vault, result.secret);
  const challenge = await api('/pqc/challenge', { address, public_key: identity.public_key });
  const context = { domain: 'BX-MAIL-ENROLL-2', challenge_id: challenge.challenge_id, address, public_key: identity.public_key };
  const nonce = C.b64(await C.hpkeOpen(identity, challenge, context));
  const proof = { domain: 'BX-MAIL-REGISTER-2', challenge_id: challenge.challenge_id, address, public_key: identity.public_key, nonce };
  const approvalToken = await approveChallenge(challenge);
  await api('/pqc/identities', { challenge_id: challenge.challenge_id, nonce, approval: approvalToken, signature: C.sign(proof, identity), ...(previous ? { previous_signature: C.sign(proof, previous) } : {}) });
  await C.saveVault(vault); await C.saveHead(address, identity.fingerprint); await C.savePin(address, identity.fingerprint);
  return C.unlock(identity);
}
export async function requireIdentity(address) {
  const [key] = await api('/pqc/lookup', { addresses: [address] });
  if (!key.found) {
    if (await C.loadHead(address)) throw new Error('Your previously enrolled identity is missing from the directory. Restore or investigate it before creating another identity.');
    const result = await dialog('Create secure mail keys', 'Secure drafts need your own mail identity so you can reopen sent messages and drafts. Create and save an encrypted recovery backup before continuing.', [], [{ id: 'create', label: 'Create mail keys' }]);
    if (result.action !== 'create') throw new Error('Mail identity required');
    return enroll(address);
  }
  if (key.disabled) throw new Error('Mail identity suspended. Restore and rotate it in the key manager.');
  const identity = await unlockFor(address, key.fingerprint);
  if (identity.public_key !== key.public_key) throw new Error('Server key does not match your private identity');
  return identity;
}
export async function manage(address) {
  const result = await dialog('Mail encryption keys', 'Keep your encrypted backups and recovery secret separately. Old backups remain necessary for mail sent to retired keys. Fingerprints should be compared over an independent channel.', [],
    [{ id: 'unlock', label: 'Unlock or set up' }, { id: 'backup', label: 'Export encrypted backup' }, { id: 'restore', label: 'Restore backup' }, { id: 'rotate', label: 'Rotate identity' }, { id: 'suspend', label: 'Suspend new encryption' }, { id: 'history', label: 'Export public key history' }, { id: 'lock', label: 'Lock keys' }]);
  if (result.action === 'lock') return C.lock();
  if (result.action === 'history') {
    const history = await api('/pqc/history', { address });
    return download(history, 'basyrix-mail-public-history.json');
  }
  if (result.action === 'restore') {
    const restore = await dialog('Restore encrypted backup', 'Import a backup for this mailbox and its separate recovery secret. This does not replace the registered identity.',
      [{ id: 'file', label: 'Encrypted key backup', type: 'file' }, { id: 'secret', label: '256-bit recovery secret', type: 'password' }], [{ id: 'restore', label: 'Restore' }]);
    if (restore.action !== 'restore') return;
    if (!restore.file || restore.file.size > 100000) throw new Error('Invalid backup');
    const vault = JSON.parse(await restore.file.text()), identity = await C.decryptVault(vault, restore.secret);
    if (identity.address !== address) throw new Error('Backup belongs to another mailbox');
    await C.saveVault(vault); await C.saveHead(address, identity.fingerprint); return C.unlock(identity);
  }
  if (result.action === 'cancel') return;
  if (result.action === 'suspend' || result.action === 'rotate') {
    const [key] = await api('/pqc/lookup', { addresses: [address] });
    if (!key.found) throw new Error('No mail identity is registered');
    if (result.action === 'rotate') return enroll(address, await unlockFor(address, key.fingerprint));
    const challenge = await api('/pqc/challenge', { address, public_key: key.public_key, purpose: 'suspend' });
    const approval = await approveChallenge(challenge, 'suspend');
    await api('/pqc/revoke', { challenge_id: challenge.challenge_id, approval });
    C.lock(); return dialog('Mail identity suspended', 'New encryption to this identity is blocked. Existing ciphertext remains decryptable with its old private key. Rotation requires the old encrypted backup and recovery secret.');
  }
  const identity = await requireIdentity(address);
  if (result.action === 'backup') download(await C.loadVault(identity.fingerprint), 'basyrix-mail-key-' + identity.fingerprint.slice(0, 12) + '.json');
  if (result.action === 'rotate') return enroll(address, identity);
  await dialog('Mail identity unlocked', address + '\nFingerprint: ' + identity.fingerprint + '\nKeys lock after five minutes.');
}

function cleanDocument(html) {
  const doc = new DOMParser().parseFromString(html || '', 'text/html');
  doc.querySelectorAll('script,iframe,object,embed,link,style,base,meta,form,svg,math').forEach(node => node.remove());
  // No remote network requests, forms, navigations or active content inside decrypted mail.
  for (const node of doc.querySelectorAll('*')) {
    for (const attribute of [...node.attributes]) {
      if (/^on/i.test(attribute.name) || /:href$/i.test(attribute.name) || ['srcset', 'style', 'href', 'action', 'formaction', 'poster'].includes(attribute.name)) node.removeAttribute(attribute.name);
    }
    if (node.hasAttribute('src') && !node.getAttribute('src').startsWith('cid:')) node.removeAttribute('src');
  }
  return doc;
}
export const editableHtml = html => cleanDocument(html).body.innerHTML;

export async function openLegacy(envelope, slot, credential) {
  if (envelope.version !== 1 || envelope.algorithm !== 'AES-256-GCM') throw new Error('Unsupported legacy message');
  let raw;
  if (slot.method === 'passcode') {
    if (!Number.isInteger(slot.kdf?.iterations) || slot.kdf.iterations < 310000 || slot.kdf.iterations > 2000000 || slot.kdf.algorithm !== 'PBKDF2-SHA256') throw new Error('Unsupported legacy KDF');
    const base = await crypto.subtle.importKey('raw', C.bytes(credential.trim().toUpperCase()), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: C.unb64(slot.kdf.salt, 16), iterations: slot.kdf.iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const wrapped = C.unb64(slot.wrapped_key, 60);
    raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: wrapped.slice(0, 12) }, key, wrapped.slice(12));
  } else if (slot.method === 'public-key') {
    const pem = credential.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
    const key = await crypto.subtle.importKey('pkcs8', C.unb64(pem), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    raw = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, key, C.unb64(slot.wrapped_key));
  } else throw new Error('Unsupported legacy slot');
  try {
    const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: C.unb64(envelope.iv, 12) }, key, C.unb64(envelope.ciphertext))));
  } finally { new Uint8Array(raw).fill(0); }
}

export async function migrateLegacy(detail) {
  if (detail.envelope?.version !== 1) throw new Error('Only legacy portal envelopes can be migrated');
  const result = await dialog('Upgrade legacy secure mail', 'This makes a fresh encrypted copy in place. It cannot erase earlier plaintext exposure, copied ciphertext or notification subjects. Recipients may need newly generated separate secrets. Enter an address with an existing key slot and its old passcode, or import its RSA PKCS#8 private key.',
    [{ id: 'address', label: 'Legacy recipient address' }, { id: 'secret', label: 'Old passcode', type: 'password' }, { id: 'file', label: 'RSA private key file (only for RSA slots)', type: 'file' }], [{ id: 'migrate', label: 'Decrypt and migrate locally' }]);
  if (result.action !== 'migrate') return;
  const slot = detail.envelope.recipients.find(entry => entry.address.toLowerCase() === result.address.trim().toLowerCase());
  if (!slot) throw new Error('No matching legacy recipient');
  if (result.file && result.file.size > 20000) throw new Error('Invalid private key file');
  const credential = slot.method === 'public-key' && result.file ? await result.file.text() : result.secret;
  const payload = await openLegacy(detail.envelope, slot, credential);
  const identity = await requireIdentity(detail.from_address);
  const addresses = [...new Set([...detail.to, ...detail.cc, ...detail.bcc].map(v => v.toLowerCase()))].filter(v => v !== identity.address);
  const keys = await api('/pqc/lookup', { addresses });
  const external = keys.filter(k => !k.found);
  if (external.length) {
    const decision = await dialog('Replace external recipient secrets', 'These recipients need a new 256-bit secret delivered separately:\n' + external.map(k => k.address).join('\n'), [], [{ id: 'continue', label: 'Generate new secrets' }]);
    if (decision.action !== 'continue') return;
  }
  const recipients = [{ address: identity.address, public_key: identity.public_key }];
  for (const key of keys) {
    if (key.disabled) throw new Error('Recipient mail identity is suspended');
    if (key.found) { if (await C.fingerprint(key.public_key) !== key.fingerprint) throw new Error('Key mismatch'); await verifyContact(key.address, key.fingerprint); }
    else if (await C.loadPin(key.address)) throw new Error('A previously trusted identity is missing');
    recipients.push({ address: key.address, public_key: key.found ? key.public_key : null });
  }
  const started = await api('/pqc/migrate/' + detail.id, {});
  let migrated = false;
  try {
    const files = [];
    for (const item of started.message.media) {
      const response = await fetch('/mail/media/' + item.id, { cache: 'no-store' });
      if (!response.ok) throw new Error('Legacy attachment unavailable');
      const file = new File([await response.blob()], item.filename, { type: item.content_type });
      const encrypted = await C.encryptFile(file);
      const staged = await fetch('/mail/pqc/migrate/staging/' + started.migration_id + '/media/' + item.id, { method: 'PUT', headers: { 'content-type': 'application/octet-stream', 'x-mail-encrypted': '2' }, body: encrypted.blob });
      if (!staged.ok) throw new Error('Encrypted attachment staging failed');
      files.push({ ...encrypted.descriptor, media_id: item.id, content_id: item.content_id, disposition: item.disposition });
    }
    const sealed = await C.seal({ ...payload, media: files }, recipients, identity, detail.id);
    const committed = await api('/pqc/migrate/staging/' + started.migration_id + '/commit', { envelope: sealed.envelope });
    if (!committed.migrated) throw new Error('Migration was not committed');
    migrated = true;
    if (sealed.passcodes.length) await dialog('Deliver replacement secrets separately', sealed.passcodes.map(entry => entry.address + '\n' + entry.passcode).join('\n\n'), [], [{ id: 'saved', label: 'Secrets saved' }]);
    await dialog('Legacy message migrated', 'The current copy uses the new profile. Earlier exposure is not reversed. Backup retention is unverified.' + (committed.plaintext_objects_deleted ? '' : ' Some old object deletions failed and need operator cleanup.'));
  } finally {
    if (!migrated) await fetch('/mail/pqc/migrate/staging/' + started.migration_id, { method: 'DELETE' }).catch(() => {});
  }
}

export async function renderPayload(payload, media, frame, tray) {
  const urls = [], descriptors = payload.media || [];
  const doc = cleanDocument(payload.body_html);
  if (!payload.body_html && payload.body_text) { const pre = doc.createElement('pre'); pre.textContent = payload.body_text; doc.body.append(pre); }
  for (const descriptor of descriptors) {
    const item = media.find(m => m.id === descriptor.media_id);
    if (!item) throw new Error('Encrypted attachment is missing');
    if (!/^\/mail\/(?:secure\/[^/]+\/media\/|media\/)[a-zA-Z0-9-]+$/.test(item.url)) throw new Error('Invalid attachment location');
    const get = async () => {
      const response = await fetch(item.url, { cache: 'no-store' });
      if (!response.ok) throw new Error('Encrypted attachment unavailable');
      return C.decryptFile(await response.blob(), descriptor);
    };
    if (descriptor.disposition === 'inline' && /^(image\/(?:png|jpeg|gif|webp)|video\/(?:mp4|webm)|audio\/(?:mpeg|ogg|wav|webm))$/.test(descriptor.content_type)) {
      const url = URL.createObjectURL(await get()); urls.push(url);
      for (const node of doc.querySelectorAll('[src]')) if (node.getAttribute('src') === 'cid:' + descriptor.content_id) node.setAttribute('src', url);
    } else {
      const button = document.createElement('button'); button.type = 'button'; button.textContent = 'Decrypt attachment: ' + descriptor.filename;
      button.className = 'attachment'; button.onclick = async () => {
        button.disabled = true;
        try { download(await get(), descriptor.filename, descriptor.content_type); }
        catch { button.textContent = 'Attachment could not be authenticated'; }
        finally { button.disabled = false; }
      }; tray.append(button);
    }
  }
  frame.setAttribute('sandbox', ''); frame.setAttribute('referrerpolicy', 'no-referrer');
  frame.srcdoc = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; img-src blob:; media-src blob:; style-src \'unsafe-inline\'; form-action \'none\'; base-uri \'none\'"><style>body{font:14px system-ui;color:#111;padding:18px}img,video{max-width:100%}</style>' + doc.body.innerHTML;
  window.addEventListener('pagehide', () => urls.forEach(url => URL.revokeObjectURL(url)), { once: true });
}
