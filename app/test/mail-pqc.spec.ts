import { expect, test } from '@playwright/test';

test('enrolls recoverable keys, encrypts drafts and files before upload, and decrypts an external message', async ({ page }) => {
  // WebKit's interception protocol omits Blob request bodies. Capture the exact
  // body passed to fetch as well, without replacing or modifying the upload.
  await page.addInitScript(() => {
    const originalFetch = window.fetch;
    (window as any).__mailUploadBodies = [];
    window.fetch = async function (input, init) {
      if (/\/mail\/drafts\/msg-[^/]+\/media$/.test(String(input)) && init?.body instanceof Blob) {
        (window as any).__mailUploadBodies.push(Array.from(new Uint8Array(await init.body.arrayBuffer())));
      }
      return originalFetch.call(this, input, init);
    };
  });
  const pageErrors: string[] = []; page.on('pageerror', error => pageErrors.push(error.stack || error.message));
  const mailbox = { id: 'mb-pqc', address: 'sender@example.com', display_name: 'Sender', can_send: true, access: 'member' };
  const keys = new Map<string, any>();
  const challenges = new Map<string, any>();
  let finalEnvelope: any, fileCiphertext: Buffer | null = null;
  const uploaded: Buffer[] = [];
  await page.route('**/mail/capabilities', route => route.fulfill({ json: { pqc: { enabled: true }, provider: { name: 'cloudflare', display: 'Cloudflare', supportedEncryption: ['none', 'portal'], notes: [] }, encryption: [{ mode: 'none', available: true }, { mode: 'portal', available: true }], labels: [], limits: { max_media_bytes: 26214400 } } }));
  await page.route('**/mail/mailboxes', route => route.fulfill({ json: [mailbox] }));
  await page.route(/\/mail\/folders\?/, route => route.fulfill({ json: [] }));
  await page.route(/\/mail\/messages\?/, route => route.fulfill({ json: [] }));
  await page.route('**/mail/pqc/lookup', async route => {
    const body = route.request().postDataJSON();
    await route.fulfill({ json: body.addresses.map((address: string) => keys.get(address) || { address, found: false }) });
  });
  await page.route('**/mail/pqc/challenge', async route => {
    const body = route.request().postDataJSON(), id = crypto.randomUUID();
    const value = await page.evaluate(async ({ id, body }) => {
      const C = (window as any).BasyrixMailCrypto, nonce = C.random(32);
      const sealed = await C.hpkeSeal(body.public_key, nonce, { domain: 'BX-MAIL-ENROLL-2', challenge_id: id, address: body.address, public_key: body.public_key });
      return { ...sealed, nonce: C.b64(nonce) };
    }, { id, body });
    challenges.set(id, { ...body, nonce: value.nonce });
    await route.fulfill({ json: { challenge_id: id, address: body.address, public_key: body.public_key, enc: value.enc, wrapped_key: value.wrapped_key } });
  });
  await page.route('**/auth/mail-key-approval', async route => {
    const body = route.request().postDataJSON();
    expect(body.password).toBe('test-only-account-password'); expect(body.code).toBe('123456'); expect(body.purpose).toBe('enroll');
    await route.fulfill({ json: { approval: 'test-only-approval', expires_in: 60 } });
  });
  await page.route('**/mail/pqc/identities', async route => {
    const body = route.request().postDataJSON(), challenge = challenges.get(body.challenge_id);
    expect(body.nonce).toBe(challenge.nonce);
    const identity = await page.evaluate(async ({ body, challenge }) => {
      const C = (window as any).BasyrixMailCrypto;
      const proof = { domain: 'BX-MAIL-REGISTER-2', challenge_id: body.challenge_id, address: challenge.address, public_key: challenge.public_key, nonce: body.nonce };
      if (!C.verify(proof, body.signature, challenge.public_key)) throw new Error('Bad enrollment signature');
      return { address: challenge.address, public_key: challenge.public_key, fingerprint: await C.fingerprint(challenge.public_key), found: true };
    }, { body, challenge });
    keys.set(identity.address, identity); await route.fulfill({ json: identity });
  });
  await page.route('**/mail/drafts', async route => {
    uploaded.push(route.request().postDataBuffer()!);
    const body = route.request().postDataJSON(); expect(body.subject).toBe('Secure message'); expect(body.body_html).toBeNull(); expect(body.envelope.version).toBe(2);
    finalEnvelope = body.envelope;
    await route.fulfill({ json: { id: body.id, media: [] } });
  });
  await page.route(/\/mail\/drafts\/msg-[^/]+\/media$/, async route => {
    const request = route.request();
    const captured = Buffer.from(await page.evaluate(() => (window as any).__mailUploadBodies.shift()));
    expect(captured.length).toBeGreaterThan(16);
    const intercepted = request.postDataBuffer();
    if (intercepted) expect(intercepted).toEqual(captured);
    fileCiphertext = intercepted ?? captured; uploaded.push(fileCiphertext);
    expect(request.headers()['x-filename']).toBe('encrypted'); expect(request.headers()['x-mail-encrypted']).toBe('2');
    await route.fulfill({ json: { id: 'med-pqc-test', content_id: 'file@basyrix.com', filename: 'encrypted', content_type: 'application/octet-stream', size: fileCiphertext.length, kind: 'file', disposition: 'attachment' } });
  });
  await page.route('**/mail/send', route => route.fulfill({ json: { secure_links: [{ address: 'recipient@example.com', url: '/secure.html#pqc-proof', passcode_required: true, expires_at: new Date(Date.now() + 86400000).toISOString() }] } }));
  // Intermittent in CI only (2026-11-13): the subject filled below read back empty, and only
  // openComposer() clears it. Record every write to #fSubject with its stack so a failure names the
  // caller instead of leaving it to guesswork. Test instrumentation only; the page is unchanged.
  await page.addInitScript(() => {
    const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!;
    (window as any).__subjectWrites = [];
    Object.defineProperty(HTMLInputElement.prototype, 'value', {
      get() { return desc.get!.call(this); },
      set(v) {
        if (this.id === 'fSubject') (window as any).__subjectWrites.push({ at: Math.round(performance.now()), value: String(v), stack: String(new Error().stack).split('\n').slice(2, 7).join(' | ') });
        desc.set!.call(this, v);
      },
      configurable: true,
    });
  });
  await page.goto('/mail.html');
  await expect(page.locator('#selMailbox')).toContainText(mailbox.address);
  await page.locator('#btnKeys').click();
  await page.getByRole('button', { name: 'Unlock or set up', exact: true }).click();
  await page.getByRole('button', { name: 'Create mail keys', exact: true }).click();
  const recovery = page.getByRole('dialog', { name: 'Save and verify mail recovery', exact: true });
  const secret = (await recovery.textContent())!.match(/[0-9A-F]{8}(?:-[0-9A-F]{8}){7}/)![0];
  await recovery.getByLabel('Repeat the saved recovery secret').fill(secret);
  await recovery.getByRole('button', { name: 'Activate mail identity', exact: true }).click();
  const approval = page.getByRole('dialog', { name: 'Approve mail key enrollment', exact: true });
  await approval.getByLabel('Account password').fill('test-only-account-password');
  await approval.getByLabel('Fresh authenticator code').fill('123456');
  await approval.getByRole('button', { name: 'Approve enrollment', exact: true }).click();
  await page.getByRole('dialog', { name: 'Mail identity unlocked', exact: true }).getByRole('button', { name: 'Continue', exact: true }).click();
  await page.locator('#btnCompose').click();
  await page.locator('#fTo').fill('recipient@example.com');
  await page.locator('#fSubject').fill('PRIVATE-SUBJECT-MARKER');
  await page.locator('#editor').fill('PRIVATE-BODY-MARKER');
  try {
    await expect(page.locator('#fSubject')).toHaveValue('PRIVATE-SUBJECT-MARKER');
  } catch (error) {
    const writes = await page.evaluate(() => (window as any).__subjectWrites);
    throw new Error(`${(error as Error).message}\nProgrammatic writes to #fSubject (oldest first): ${JSON.stringify(writes, null, 1)}`);
  }
  expect(pageErrors).toEqual([]);
  await page.locator('#filePicker').setInputFiles({ name: 'PRIVATE-FILENAME.txt', mimeType: 'text/plain', buffer: Buffer.from('PRIVATE-FILE-MARKER') });
  await expect(page.locator('#tray')).not.toContainText('uploading');
  await expect(page.locator('#fSubject')).toHaveValue('PRIVATE-SUBJECT-MARKER');
  await page.locator('#btnSave').click();
  await expect(page.locator('#draftState')).toContainText('draft saved');
  await page.locator('#btnSend').click();
  expect(pageErrors).toEqual([]);
  await page.getByRole('dialog', { name: 'External recipient secrets', exact: true }).getByRole('button', { name: 'Use separate secrets', exact: true }).click();
  const links = page.locator('#modalCard'); await expect(links).toContainText('recipient@example.com');
  const passcode = (await links.textContent())!.match(/[0-9A-F]{8}(?:-[0-9A-F]{8}){7}/)![0];
  for (const buffer of uploaded) expect(buffer.toString()).not.toContain('PRIVATE-');
  expect(finalEnvelope.recipients).toHaveLength(2);
  const recipient = finalEnvelope.recipients.find((slot: any) => slot.address === 'recipient@example.com');
  const decrypted = await page.evaluate(async ({ envelope, recipient, passcode }) => (window as any).BasyrixMailCrypto.open(envelope, recipient, passcode), { envelope: finalEnvelope, recipient, passcode });
  expect(decrypted.subject).toBe('PRIVATE-SUBJECT-MARKER');
  await page.route('**/mail/secure/pqc-proof', route => route.fulfill({ json: { from_address: mailbox.address, sent_at: new Date().toISOString(), expires_at: new Date(Date.now() + 86400000).toISOString(), opens_remaining: 1, envelope: { ...finalEnvelope, recipients: [recipient] }, media: [{ id: 'med-pqc-test', url: '/mail/secure/pqc-proof/media/med-pqc-test' }] } }));
  await page.route('**/mail/secure/pqc-proof/media/med-pqc-test', route => route.fulfill({ body: fileCiphertext!, contentType: 'application/octet-stream' }));
  await page.goto('/secure.html#pqc-proof');
  await page.locator('#bd input').fill(passcode);
  await page.getByRole('button', { name: 'Open message', exact: true }).click();
  expect(pageErrors).toEqual([]);
  await expect(page.locator('#hTitle')).toHaveText('PRIVATE-SUBJECT-MARKER');
  await expect(page.frameLocator('iframe').locator('body')).toContainText('PRIVATE-BODY-MARKER');
  const downloaded = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Decrypt attachment: PRIVATE-FILENAME.txt', exact: true }).click();
  const download = await downloaded;
  const stream = await download.createReadStream(); const chunks: Buffer[] = []; for await (const chunk of stream!) chunks.push(Buffer.from(chunk));
  expect(Buffer.concat(chunks).toString()).toBe('PRIVATE-FILE-MARKER');
});
