/** Explicitly authorized production verification using one disposable learner and real Containers. */
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { mkdir } from 'node:fs/promises';
import { totpCode } from '../services/shared/auth/crypto.ts';
const { chromium, request } = createRequire(new URL('../app/package.json', import.meta.url))('playwright');
const base = 'https://labs.basyrix.com';
assert.match(process.env.GITHUB_RUN_ID ?? '', /^\d+$/);
const engineering = process.env.LIVE_LABS_MODE === 'engineering';
const email = `labs-check-${process.env.GITHUB_RUN_ID}@example.invalid`;
const password = randomBytes(32).toString('hex');
console.log(`::add-mask::${password}`);
const account = '4c06be3dd92e053ee2f9415862f8e6ee';
const authDb = '5c1204c5-999b-4f07-946c-b0ce2015d439';
const labsDb = '0f79e7d8-421c-4ee3-b6f0-8ac08930b22b';
let learner, tenant, browser;
const sessions = [];
const client = await request.newContext({ baseURL: base, timeout: 180000 });
async function api(path, data) {
  const res = data === undefined ? await client.get(path) : await client.post(path, { data });
  const body = await res.json();
  if (!res.ok()) throw new Error(`${path}: HTTP ${res.status()} ${body.detail || 'request failed'}`);
  return body;
}
async function sql(db, query, params) {
  const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/d1/database/${db}/query`, { method: 'POST', headers: { authorization: `Bearer ${process.env.CLOUDFLARE_API_TOKEN}`, 'content-type': 'application/json' }, body: JSON.stringify({ sql: query, params }) });
  const out = await res.json();
  if (!res.ok || !out.success) throw new Error(`Test identity SQL failed: ${JSON.stringify(out.errors)}`);
  return out.result;
}
async function removeIdentity(userId, tenantId, testEmail) {
  for (const query of ['DELETE FROM training_lab_operations WHERE session_id IN (SELECT id FROM training_lab_sessions WHERE tenant_id=? AND user_id=?)','DELETE FROM training_lab_sessions WHERE tenant_id=? AND user_id=?','DELETE FROM training_lab_daily_usage WHERE tenant_id=? AND user_id=?']) {
    try { await sql(labsDb, query, [tenantId,userId]); } catch (error) { if (!error.message.includes('no such table')) throw error; }
  }
  await sql(authDb, 'DELETE FROM sessions WHERE user_id=? AND tenant_id=?', [userId,tenantId]);
  await sql(authDb, 'DELETE FROM mfa_recovery_codes WHERE user_id=?', [userId]);
  await sql(authDb, 'DELETE FROM users WHERE id=? AND tenant_id=? AND email=?', [userId,tenantId,testEmail]);
  await sql(authDb, 'DELETE FROM tenants WHERE id=? AND NOT EXISTS(SELECT 1 FROM users WHERE tenant_id=?)', [tenantId,tenantId]);
}
if (process.env.CLEANUP_RUN_ID) {
  assert.match(process.env.CLEANUP_RUN_ID, /^\d+$/);
  const oldEmail = `labs-check-${process.env.CLEANUP_RUN_ID}@example.invalid`;
  const found = await sql(authDb, "SELECT u.id,u.tenant_id FROM users u JOIN tenants t ON t.id=u.tenant_id WHERE u.email=? AND t.name=?", [oldEmail,`Authorized labs check ${process.env.CLEANUP_RUN_ID}`]);
  for (const row of found[0]?.results ?? []) await removeIdentity(row.id,row.tenant_id,oldEmail);
  console.log('PASS previous interrupted test identity cleaned up');
}
await mkdir('live-labs-results', { recursive: true });
try {
  const signup = await api('/auth/signup', { email, password, tenant_name: `Authorized labs check ${process.env.GITHUB_RUN_ID}`, role: 'customer' });
  learner = signup.user.id; tenant = signup.tenant.id;
  assert.equal(signup.approval_required, true);
  assert.match(learner, /^[0-9a-f-]{36}$/i); assert.match(tenant, /^[0-9a-f-]{36}$/i);
  await sql(authDb, "UPDATE users SET status='active',roles='[\"customer\"]',approved_at=?,approved_by='owner-authorized-live-check' WHERE id=? AND tenant_id=? AND email=? AND status='pending'", [new Date().toISOString(), learner, tenant, email]);
  const login = await api('/auth/login', { email, password });
  assert.equal(login.mfa_enrollment_required, true);
  const enrollment = await api('/auth/login/mfa-enroll', { enrollment_token: login.enrollment_token });
  const signedIn = await api('/auth/login/mfa-enroll/confirm', { enrollment_token: login.enrollment_token, code: await totpCode(enrollment.secret) });
  assert.deepEqual(signedIn.user.roles, ['customer']);
  assert.equal((await api('/auth/me')).kind, 'session');
  console.log('PASS signup, scoped approval, mandatory MFA enrollment, and session authentication');
  const portal = await client.get(base);
  assert.equal(portal.status(), 200); assert.match(await portal.text(), /id="cloudConsole"/);
  assert.match(portal.headers()['content-security-policy'] ?? '', /frame-src https:\/\/sandbox\.basyrix\.com/);
  console.log('PASS signed-in portal HTML and embedded-console frame policy');
  const catalog = await api('/api/labs');
  console.log('PASS authenticated live curriculum API');
  let page = null; const errors = [];
  if (process.env.LIVE_LABS_BROWSER === '1') {
    browser = await chromium.launch();
    const context = await browser.newContext({ storageState: await client.storageState(), viewport: { width: 1440, height: 1000 } });
    page = await context.newPage();
    page.on('pageerror', e => errors.push(e.message));
    page.on('response', res => console.log(`HTTP ${res.status()} ${new URL(res.url()).pathname}`));
    page.on('requestfailed', req => console.log(`FAILED ${new URL(req.url()).pathname}: ${req.failure()?.errorText}`));
    await page.goto(base, { waitUntil: 'domcontentloaded', timeout: 60000 });
    if ((await page.title()) === 'Just a moment...') {
      console.log('LIMITATION Cloudflare challenges browser automation from this runner; browser captures skipped');
      await context.close(); page = null;
    } else {
      assert.equal(await page.title(), 'Basyrix | Labs');
      await page.locator('#labCards .card').first().waitFor();
      assert.equal(await page.locator('#labCards .card').count(), 4);
      await page.screenshot({ path: 'live-labs-results/catalog-desktop.png', fullPage: true });
    }
  } else console.log('LIMITATION browser captures not requested; production verification covers authenticated APIs and Containers');
  for (const lab of engineering ? catalog.playgrounds : catalog.exercises) {
    const session = await api('/api/labs', { exercise_id: lab.id }); sessions.push(session.id);
    console.log(`START ${lab.provider} private Container`);
    if (engineering) {
      const result = await api(`/api/labs/${session.id}/deploy`, catalog.playground_recipes[lab.provider]);
      assert.equal(result.passed, true, `${lab.provider} native deployment checks`);
      const journal = await api(`/api/labs/${session.id}/playground`); assert.ok(journal.operations.length > 0);
      const consoleBase = `https://sandbox.basyrix.com`;
      const scoped = path => `${consoleBase}${path}${path.includes('?') ? '&' : '?'}lab=${session.id}`;
      const html = await client.get(scoped('/'));
      assert.equal(html.status(), 200); assert.match(await html.text(), /url.searchParams.set\('lab',lab\)/);
      assert.ok(html.headers()['content-security-policy'].includes('frame-ancestors https://labs.basyrix.com'));
      const clouds = await (await client.get(scoped('/api/clouds'))).json();
      assert.deepEqual(clouds.map(cloud => cloud.id), [lab.provider]);
      const storagePath = `/api/clouds/${lab.provider}/services/storage/resources`;
      const values = lab.provider === 'azure' ? {containerName: 'console-verification'} : {bucketName: 'console-verification'};
      const created = await client.post(scoped(storagePath), {data: values, headers: {origin: consoleBase}});
      assert.equal(created.status(), 201, `${lab.provider} console creation: ${await created.text()}`);
      const resource = await created.json();
      assert.match(await (await client.get(scoped(storagePath))).text(), /console-verification/);
      const deleted = await client.delete(scoped(storagePath+'/'+encodeURIComponent(resource.id)), {headers: {origin: consoleBase}});
      assert.ok(deleted.ok(), `${lab.provider} console deletion`);
      assert.ok((await api(`/api/labs/${session.id}/playground`)).operations.some(operation => operation.console));
      console.log(`PASS ${lab.provider} official console HTML, provider isolation, live resource creation/deletion, durable journal`);
      const options = await api('/api/labs/pricing');
      const region = options.options.find((option) => option.provider === lab.provider).regions[0];
      for (const service of ['compute', 'storage']) {
        const quote = await api('/api/labs/pricing', { provider: lab.provider, region, service });
        if (lab.provider === 'gcp' && !options.gcp_configured) { assert.equal(quote.status, 'unavailable'); assert.equal(quote.total_usd, null); assert.ok(quote.setup_required); }
        else { assert.equal(quote.status, 'available', `${lab.provider} ${service}: ${quote.detail}`); assert.ok(quote.total_usd > 0); }
      }
      await api(`/api/labs/${session.id}/end`, {});
      assert.equal((await api(`/api/labs/${session.id}`)).status, 'ended');
      assert.equal((await client.get(scoped('/api/clouds'))).status(), 410);
      assert.ok((await api(`/api/labs/${session.id}/playground`)).operations.length > 0);
      console.log(`PASS ${lab.provider} engineering Container, native deployment checks, journal, live compute/storage pricing, termination`);
      continue;
    }
    let assessed = await api(`/api/labs/${session.id}/scan`, {});
    assert.equal(assessed.results.score, 0);
    assert.ok(assessed.results.objectives.every(o => o.status === 'fail'));
    for (const objective of lab.objectives) assert.equal((await api(`/api/labs/${session.id}/inspect`, { path: objective.inspect })).status, 200);
    for (const objective of lab.objectives) await api(`/api/labs/${session.id}/fix`, { objective_id: objective.id });
    assessed = await api(`/api/labs/${session.id}/scan`, {});
    assert.equal(assessed.results.score, 100); assert.equal(assessed.results.complete, true);
    const report = await api(`/api/labs/${session.id}/report`);
    assert.ok(report.assessment || report.results || report.score !== undefined, 'report contains an assessment');
    if (page) {
    await page.goto(base, { waitUntil: 'domcontentloaded', timeout: 60000 });
    await page.locator(`[data-start="${lab.id}"]`).click();
    await page.locator('#sessionScore').filter({ hasText: '100%' }).waitFor();
    await page.screenshot({ path: `live-labs-results/${lab.provider}-desktop.png`, fullPage: true });
    await page.setViewportSize({ width: 390, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    await page.screenshot({ path: `live-labs-results/${lab.provider}-mobile.png`, fullPage: true });
    await page.setViewportSize({ width: 1440, height: 1000 });
    }
    await api(`/api/labs/${session.id}/end`, {});
    assert.equal((await api(`/api/labs/${session.id}`)).status, 'ended');
    await api(`/api/labs/${session.id}/report`);
    console.log(`PASS ${lab.provider} startup, initial failures, live inspection, all repairs, 100% scan, retained report, termination`);
  }
  assert.deepEqual(errors, []);
  if (page) console.log('PASS no browser JavaScript errors and desktop/mobile UI');
} finally {
  if (browser) await browser.close();
  const cleanupFailures = [];
  for (const id of sessions) {
    try { await api(`/api/labs/${id}/end`, {}); } catch (e) { cleanupFailures.push(`${id}: ${e.message}`); }
  }
  if (cleanupFailures.length) throw new Error(`Container cleanup requires retry before identity removal: ${cleanupFailures.join('; ')}`);
  if (learner && tenant) {
    await removeIdentity(learner,tenant,email);
    console.log('PASS temporary learner, tenant, sessions, MFA recovery codes, and training data removed');
  }
  await client.dispose();
}
