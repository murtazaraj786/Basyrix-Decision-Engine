import { expect, test, type Page } from "@playwright/test";

// mail.html felt laggy because it loaded in a strict chain (capabilities, then mailboxes, then
// folders, then messages) and refetched every folder and message on each click. These pin the
// fixes: independent requests overlap, and an opened message is not fetched twice.

const MAILBOX = { id: "mb-1", address: "soc@basyrix.com", display_name: "SOC", can_send: true, access: "member" };
const MESSAGES = [
  { id: "m-1", from_address: "a@example.com", from_name: "A", to_addresses: ["soc@basyrix.com"], subject: "First", preview: "one", received_at: new Date().toISOString(), has_attachments: false, is_read: true, encryption_hint: null, local: false },
  { id: "m-2", from_address: "b@example.com", from_name: "B", to_addresses: ["soc@basyrix.com"], subject: "Second", preview: "two", received_at: new Date().toISOString(), has_attachments: false, is_read: true, encryption_hint: null, local: false },
];

async function stub(page: Page, log: Array<{ path: string; start: number; end: number }>) {
  const delayed = (path: string, json: unknown, ms = 300) => async (route: import("@playwright/test").Route) => {
    const start = Date.now();
    await new Promise((r) => setTimeout(r, ms));
    log.push({ path, start, end: Date.now() });
    await route.fulfill({ json });
  };
  await page.route(/\/mail\/capabilities$/, delayed("capabilities", { provider: { name: "cloudflare", display: "Cloudflare", supportedEncryption: ["none"], notes: [] }, encryption: [], labels: [], limits: {} }));
  await page.route(/\/mail\/mailboxes$/, delayed("mailboxes", [MAILBOX]));
  await page.route(/\/mail\/folders\?/, delayed("folders", [{ id: "inbox", display: "Inbox", unread: 0, total: 2 }]));
  await page.route(/\/mail\/messages\?/, delayed("messages", MESSAGES));
  await page.route(/\/mail\/messages\/m-\d(\?.*)?$/, async (route) => {
    const id = new URL(route.request().url()).pathname.split("/").pop();
    log.push({ path: "detail:" + id, start: Date.now(), end: Date.now() });
    await route.fulfill({ json: { ...MESSAGES.find((m) => m.id === id), body_html: "<p>body " + id + "</p>", attachments: [], cc_addresses: [], blocked_remote_refs: 0 } });
  });
}

test.describe("mail.html responsiveness", () => {
  test("starts independent requests together instead of one after another", async ({ page }) => {
    const log: Array<{ path: string; start: number; end: number }> = [];
    await stub(page, log);
    await page.goto("/mail.html");
    await expect(page.locator("#list")).toContainText("Second");
    const at = (p: string) => log.find((l) => l.path === p)!;
    // Mailboxes started before capabilities finished.
    expect(at("mailboxes").start).toBeLessThan(at("capabilities").end);
    // Folders and messages started before either finished.
    expect(at("messages").start).toBeLessThan(at("folders").end);
  });

  test("does not refetch a message that was already opened", async ({ page }) => {
    const log: Array<{ path: string; start: number; end: number }> = [];
    await stub(page, log);
    await page.goto("/mail.html");
    await page.locator('#list .row[data-id="m-1"]').click();
    await expect(page.locator("#detail")).toContainText("First");
    await page.locator('#list .row[data-id="m-2"]').click();
    await expect(page.locator("#detail")).toContainText("Second");
    await page.locator('#list .row[data-id="m-1"]').click();
    await expect(page.locator('#list .row[data-id="m-1"]')).toHaveClass(/active/);
    expect(log.filter((l) => l.path === "detail:m-1")).toHaveLength(1);
  });
});

for (const legacy of [false, true]) {
  test(`secure mail decrypts ${legacy ? 'legacy' : '256-bit generated'} passcodes`, async ({ page }) => {
    await stub(page, []);
    await page.route('**/mail.html', async route => {
      const response = await route.fetch();
      const body = (await response.text()).replace('function randomPasscode() {', 'window.__mailCrypto = { sealMessage, wrapWithPasscode, b64 };\nfunction randomPasscode() {');
      await route.fulfill({response,body});
    });
    await page.goto('/mail.html');
    const encrypted = await page.evaluate(async old => {
      const api = (window as any).__mailCrypto;
      const C = (window as any).BasyrixMailCrypto;
      if (!old) {
        const identity = await C.createIdentity('sender@example.com');
        await C.savePin(identity.address, identity.fingerprint);
        return C.seal({ subject:'Passcode interoperability proof', body_text:'test-only plaintext', body_html:'<p>test-only plaintext</p>', media:[] }, [{ address:'recipient@example.com' }], identity, 'msg-' + crypto.randomUUID());
      }
      const passcode = 'ABCDE-FGHJK';
      const cek = await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt']);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt({name:'AES-GCM',iv},cek,new TextEncoder().encode(JSON.stringify({subject:'Passcode interoperability proof',body_text:'legacy test plaintext',attachments:[]})));
      const slot = await api.wrapWithPasscode(await crypto.subtle.exportKey('raw',cek),passcode);
      return { envelope:{version:1,algorithm:'AES-256-GCM',iv:api.b64(iv),ciphertext:api.b64(ciphertext),recipients:[{...slot,address:'recipient@example.com',method:'passcode'}]},passcodes:[{passcode}] };
    }, legacy);
    const passcode=encrypted.passcodes[0].passcode;
    if (!legacy) expect(passcode).toMatch(/^[0-9A-F]{8}(?:-[0-9A-F]{8}){7}$/);
    await page.route('**/mail/secure/test-only-link', route => route.fulfill({json:{from_address:'sender@example.com',sent_at:new Date().toISOString(),expires_at:new Date(Date.now()+86400000).toISOString(),opens_remaining:1,envelope:encrypted.envelope}}));
    await page.goto('/secure.html#test-only-link');
    const input=page.locator('#bd input');
    await input.fill(passcode);
    await expect(input).toHaveValue(passcode);
    await page.getByRole('button',{name:'Open message'}).click();
    await expect(page.locator('#hTitle')).toHaveText('Passcode interoperability proof');
  });
}

// The composer focuses To (or the body) 40ms after opening. It must not take focus from a field
// already chosen in that window: that moved typed text out of Subject and failed mail-pqc.spec.ts
// intermittently in CI (2026-11-13), when the timer landed between fill()'s focus and its typing.
test.describe("composer focus", () => {
  test("opening the composer never steals focus from a field already chosen", async ({ page }) => {
    await stub(page, []);
    await page.goto("/mail.html");
    await expect(page.locator("#list")).toContainText("Second");
    // Hold the composer's 40ms autofocus timer so it can be released at the exact moment CI hit:
    // after fill() focused Subject, before it typed.
    await page.evaluate(() => {
      const w = window as any, real = window.setTimeout;
      w.__held = [];
      (window as any).setTimeout = (fn: () => void, ms?: number, ...rest: unknown[]) => (ms === 40 ? (w.__held.push(fn), 0) : real(fn, ms, ...rest));
    });
    await page.locator("#btnCompose").click();
    await page.locator("#fSubject").focus();
    expect(await page.evaluate(() => { const held = (window as any).__held; held.forEach((fn: () => void) => fn()); return held.length; })).toBe(1);
    await page.keyboard.insertText("Quarterly report");
    await expect(page.locator("#fSubject")).toHaveValue("Quarterly report");
    await expect(page.locator("#editor")).not.toContainText("Quarterly report");
  });

  test("still focuses To when the composer opens untouched", async ({ page }) => {
    await stub(page, []);
    await page.goto("/mail.html");
    await expect(page.locator("#list")).toContainText("Second");
    await page.locator("#btnCompose").click();
    await expect(page.locator("#fTo")).toBeFocused();
  });
});
