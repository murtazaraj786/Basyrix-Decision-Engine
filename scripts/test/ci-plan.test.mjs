import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { planChanges, changedPaths, releaseRange, readReleaseRuns, services, apps } from '../ci/plan.mjs';

const selected = plan => Object.entries(plan.checks).filter(([, value]) => value).map(([key]) => key);
const noBackends = deploy => {
  assert.deepEqual(deploy.apis, []);
  for (const key of ['portal', 'auth', 'rust']) assert.equal(deploy[key], false, key);
  for (const key of ['api', 'biz', 'endpoint']) assert.equal(deploy.shield[key], false, key);
  assert.equal(deploy.secops.backend, false);
};
test('documentation changes have a passing lightweight gate and no deployments', () => {
  const p = planChanges(['memory.md', 'docs/secops-data-plane.md']);
  assert.deepEqual(selected(p), []);
  assert.deepEqual(p.services, []);
  assert.deepEqual(p.frontends, []);
  noBackends(p.deploy);
  assert.deepEqual(p.deploy.apps, []);
  assert.equal(p.deploy.shield.web, false);
  assert.equal(p.deploy.secops.web, false);
});
test('SecOps search UI deploys only its shell, without Rust or endpoint builds', () => {
  const p = planChanges(['app/secops-search.html']);
  assert.deepEqual(selected(p), ['design', 'pages', 'search']);
  assert.deepEqual(p.frontends, ['secops']);
  assert.deepEqual(p.deploy.apps, []);
  assert.equal(p.deploy.secops.web, true);
  assert.equal(p.deploy.shield.web, false);
  noBackends(p.deploy);
});
test('Shield page changes never rebuild backend Workers or Android', () => {
  const p = planChanges(['app/spyshield-protection.html']);
  assert.deepEqual(selected(p), ['design', 'pages', 'browser']);
  assert.equal(p.deploy.shield.web, true);
  assert.equal(p.deploy.secops.web, false);
  noBackends(p.deploy);
});
test('agent-only and extension-only changes select their own contracts', () => {
  const agent = planChanges(['agents/shield-desktop/src/main.rs']);
  assert.deepEqual(selected(agent), ['desktop']);
  noBackends(agent.deploy);
  const browser = planChanges(['extensions/shield-browser/content.js']);
  assert.deepEqual(selected(browser), ['browser']);
  noBackends(browser.deploy);
});
test('Rust SecOps changes do not deploy automations, Shield or desktop sensors', () => {
  const p = planChanges(['rust/secops-data/src/query.rs']);
  assert.deepEqual(selected(p), ['rust']);
  assert.equal(p.deploy.secops.backend, true);
  assert.equal(p.deploy.secops.web, false);
  assert.equal(p.deploy.rust, false);
  assert.equal(p.deploy.shield.endpoint, false);
  assert.deepEqual(p.deploy.apis, []);
});
test('shared Cargo and Rust libraries deploy all affected Rust Workers only', () => {
  for (const path of ['rust/Cargo.lock', 'rust/basyrix-auth/src/lib.rs', 'rust/basyrix-http/src/lib.rs']) {
    const p = planChanges([path]);
    assert.equal(p.deploy.rust, true, path);
    assert.equal(p.deploy.shield.endpoint, true, path);
    assert.equal(p.deploy.secops.backend, true, path);
    assert.equal(p.deploy.shield.api, false, path);
    assert.equal(p.deploy.shield.web, false, path);
    assert.equal(p.checks.desktop, false, path);
  }
});
test('shared auth includes every existing verifier before issuer deployment', () => {
  const p = planChanges(['services/shared/auth/permissions.ts']);
  assert.deepEqual(p.services, services);
  assert.equal(p.deploy.auth, true);
  assert.equal(p.deploy.portal, true);
  assert.equal(p.deploy.shield.api, true);
  assert.equal(p.deploy.shield.biz, true);
  assert.equal(p.deploy.shield.web, true);
  assert.equal(p.deploy.secops.web, true);
  assert.deepEqual([...p.deploy.apps].sort(), apps.filter(a => !['secops', 'spyshield'].includes(a)).sort());
  assert.equal(p.checks.rust, true); // TS/Rust compatibility contracts still run.
});
test('single active API change does not redeploy other APIs or the auth issuer', () => {
  const p = planChanges(['services/council-api/src/index.ts']);
  assert.deepEqual(p.services, ['council-api']);
  assert.deepEqual(p.deploy.apis, ['council-api']);
  assert.equal(p.deploy.auth, false);
  assert.equal(p.deploy.portal, false);
  assert.equal(p.deploy.shield.api, false);
});
test('parked service is verified without silently becoming a production Worker', () => {
  const p = planChanges(['services/dataops-api/src/index.ts']);
  assert.deepEqual(p.services, ['dataops-api']);
  noBackends(p.deploy);
});
test('business Worker follows the Shield source it imports', () => {
  const p = planChanges(['services/spyshield-api/src/business.ts']);
  assert.deepEqual(p.services, ['spyshield-api', 'spyshield-business-api']);
  assert.equal(p.deploy.shield.api, true);
  assert.equal(p.deploy.shield.biz, true);
  assert.equal(p.deploy.shield.endpoint, false);
  assert.equal(p.deploy.shield.web, false);
});
test('shared frontend code reaches every shell without backend redeployment', () => {
  const p = planChanges(['frontends/shared/frontend.js']);
  assert.equal(p.deploy.shield.web, true);
  assert.equal(p.deploy.secops.web, true);
  assert.equal(p.deploy.apps.length, 9);
  assert.equal(p.checks.labs, true);
  assert.equal(p.checks.godseye, true);
  noBackends(p.deploy);
});
test('Labs follows the CSPM source it bundles, but unrelated portal changes stay local', () => {
  const p = planChanges(['services/secops-portal/src/cspm/aws.ts']);
  assert.equal(p.checks.cspm, true);
  assert.equal(p.checks.labs, true);
  assert.deepEqual(p.deploy.apps, ['labs']);
  assert.equal(p.deploy.portal, true);
  const portal = planChanges(['services/secops-portal/src/routes/alerts.ts']);
  assert.equal(portal.checks.labs, false);
  assert.equal(portal.checks.cspm, false);
  assert.deepEqual(portal.deploy.apps, []);
});
test('Atlas source and design build inputs deploy Atlas, without Containers', () => {
  for (const path of ['soc-response-atlas/site/index.ts', 'design/tokens.css']) {
    const p = planChanges([path]);
    assert.deepEqual(p.deploy.apps, ['atlas']);
    assert.equal(p.checks.atlas, true);
    assert.equal(p.checks.godseye, false);
  }
});
test('browser test changes do not release static assets; unknown assets safely fan out', () => {
  const tests = planChanges(['app/test/spyshield.spec.ts', 'app/package-lock.json']);
  assert.equal(tests.checks.pages, true);
  assert.deepEqual(tests.deploy.apps, []);
  assert.equal(tests.deploy.shield.web, false);
  const asset = planChanges(['app/new-shared-widget.js']);
  assert.equal(asset.deploy.apps.length, 9);
  assert.equal(asset.deploy.secops.web, true);
  assert.equal(asset.deploy.shield.web, true);
  noBackends(asset.deploy);
});
test('manual and unknown-base fallback select all checks and existing deploy owners', () => {
  const p = planChanges([], { all: true });
  assert.equal(Object.values(p.checks).every(Boolean), true);
  assert.deepEqual(p.services, services);
  assert.equal(p.deploy.apps.length, 9);
  assert.equal(p.deploy.shield.api && p.deploy.shield.biz && p.deploy.shield.endpoint && p.deploy.shield.web, true);
  assert.equal(p.deploy.secops.backend && p.deploy.secops.web, true);
});
test('owned matching changes test build consumers without deploying every API', () => {
  const p = planChanges(['integrations/path-patterns/index.cjs']);
  assert.deepEqual(p.services, services);
  for (const check of ['marketing', 'labs', 'godseye', 'portal', 'cspm']) assert.equal(p.checks[check], true, check);
  for (const check of ['pages', 'android', 'rust', 'atlas']) assert.equal(p.checks[check], false, check);
  assert.deepEqual(p.deploy.apis, []);
  assert.equal(p.deploy.marketing, true);
});
test('CI workflow and planner edits run wiring and affected product checks', () => {
  const source = 'agents/shield-desktop/src/main.rs';
  const affected = planChanges([source]);

  for (const path of ['scripts/ci/plan.mjs', '.github/workflows/ci.yml', '.github/workflows/changes.yml']) {
    const wiringOnly = planChanges([path]);
    assert.deepEqual(selected(wiringOnly), ['workflows'], path);
    assert.deepEqual(wiringOnly.services, [], path);
    assert.deepEqual(wiringOnly.frontends, [], path);
    noBackends(wiringOnly.deploy);
    assert.deepEqual(planChanges([path, source]), {
      ...affected,
      checks: { ...affected.checks, workflows: true },
    }, path);
  }
});
test('whole-push diff includes earlier commits and deleted or renamed paths', () => {
  const dir = mkdtempSync(join(tmpdir(), 'basyrix-ci-plan-'));
  const previous = process.cwd();
  const git = args => execFileSync('git', args, { cwd: dir, encoding: 'utf8' }).trim();
  const commit = message => { git(['add', '.']); git(['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', message]); return git(['rev-parse', 'HEAD']); };
  try {
    git(['init', '--initial-branch=main']);
    writeFileSync(join(dir, 'old.txt'), 'base'); const base = commit('base');
    writeFileSync(join(dir, 'first.txt'), 'first'); commit('first');
    git(['mv', 'old.txt', 'renamed.txt']); const head = commit('second');
    process.chdir(dir);
    assert.deepEqual(changedPaths(base, head).sort(), ['first.txt', 'old.txt', 'renamed.txt']);
    assert.equal(changedPaths('0'.repeat(40), head), null);
    assert.equal(changedPaths('HEAD', head), null);
    // Another base-branch commit must not be mistaken for this PR's changes.
    git(['checkout', '-b', 'base-advanced', base]);
    writeFileSync(join(dir, 'unrelated.txt'), 'base advanced'); const advanced = commit('base advanced');
    assert.deepEqual(changedPaths(advanced, head, { pullRequest: true }).sort(), ['first.txt', 'old.txt', 'renamed.txt']);
  } finally { process.chdir(previous); rmSync(dir, { recursive: true, force: true }); }
});
test('failed, cancelled and skipped releases cannot advance the deployment checkpoint', () => {
  const shas = [1, 2, 3, 4, 5].map(n => n.toString(16).padStart(40, '0'));
  const runs = [
    { head_sha: shas[3], conclusion: 'cancelled' },
    { head_sha: shas[2], conclusion: 'failure' },
    { head_sha: shas[1], conclusion: 'success', head_commit: { message: '[skip deploy] docs' } },
    { head_sha: shas[0], conclusion: 'success' },
  ].map(run => ({ head_branch: 'main', event: 'push', ...run }));
  const result = releaseRange(shas[4], runs, (a, b) => a <= b);
  assert.deepEqual(result, { stale: false, base: shas[0] });
  assert.deepEqual(releaseRange(shas[0], runs, (a, b) => a <= b), { stale: true, base: shas[0] });
  assert.deepEqual(releaseRange(shas[4], [], () => false), { stale: false, base: null });
});
test('production and validation routing stays serializable as one output line', () => {
  const p = planChanges(['app/secops-search.html', 'services/council-api/src/index.ts']);
  assert.deepEqual(JSON.parse(JSON.stringify(p)), p);
  assert.equal(JSON.stringify(p).includes('\n'), false);
});
test('busy Actions histories are projected before capture and API failures stop selection', () => {
  const run = { conclusion: 'success', head_branch: 'main', event: 'push', head_sha: '1'.repeat(40), head_commit: { message: 'released' } };
  const runs = readReleaseRuns('example/private', (command, args) => {
    assert.equal(command, 'gh');
    assert.ok(args.includes('--jq'));
    assert.match(args[1], /status=success&per_page=100$/);
    // GitHub's full metadata response on this repository exceeds 1 MiB.
    // The API projection still retains the fields needed for safe recovery.
    assert.match(args.at(-1), /head_commit:\{message:/);
    return JSON.stringify({ workflow_runs: Array(100).fill(run) });
  });
  assert.equal(runs.length, 100);
  assert.deepEqual(runs[0], run);
  for (const output of ['{}', 'not json']) assert.throws(() => readReleaseRuns('example/private', () => output), /release selection stopped/);
  assert.throws(() => readReleaseRuns('example/private', () => { throw new Error('provider transport'); }), /release selection stopped/);
});

test('Hub assets stay on SecOps and catalog changes rebuild its actual consumers', () => {
 for (const path of ['app/marketplace.html','app/connectors.html','app/basyrix-hub.mjs']) {
  const p=planChanges([path]); assert.deepEqual(p.frontends,['secops']); assert.equal(p.deploy.secops.web,true); assert.deepEqual(p.deploy.apps,[]);
 }
 const p=planChanges(['integrations/catalog.json']); assert.equal(p.checks.rust,true);assert.equal(p.checks.marketing,true);assert.equal(p.deploy.secops.backend,true);assert.equal(p.deploy.shield.endpoint,false);
});

test('marketing has one release owner and waits for the selected SecOps backend',()=>{
 const marketing=planChanges(['marketing/app/community/page.tsx']);assert.equal(marketing.deploy.marketing,true);assert.equal(marketing.deploy.secops.backend,false);
 const catalog=planChanges(['integrations/catalog.json']);assert.equal(catalog.deploy.marketing,true);assert.equal(catalog.deploy.secops.backend,true);
 const docs=planChanges(['docs/community-atlas-rollout.md']);assert.equal(docs.deploy.marketing,false);
});

test('browser selection uses affected specs and isolates the PQ Mail matrix', () => {
  const council = planChanges(['app/council.html', 'services/shared/auth/setup-vault.ts']);
  assert.deepEqual(council.pageSpecs, ['app-menu.spec.ts', 'council.spec.ts']);
  assert.equal(council.checks.mailPqc, false);
  assert.deepEqual(council.menuPages, ['council.html']);
  assert.equal(planChanges(['app/test/app-menu.spec.ts']).menuPages, null);
  assert.deepEqual(planChanges(['frontends/shared/frontend.js']).pageSpecs, ['connector-settings.spec.ts', 'settings-delete.spec.ts']);
  assert.deepEqual(planChanges(['services/shared/auth/setup-vault.ts']).pageSpecs, []);
  assert.deepEqual(planChanges(['app/hub-evidence/connectors-1440.png']).pageSpecs, []);
  assert.deepEqual(planChanges(['app/test/walk.spec.ts']).pageSpecs, ['walk.spec.ts']);
  assert.equal(planChanges(['app/some-new-shared-file.js']).pageSpecs, null);
  const mail = planChanges(['app/test/mail-pqc.spec.ts']);
  assert.equal(mail.checks.pages, false);
  assert.equal(mail.checks.mailPqc, true);
});
test('Access page and Rust API deploy their own pieces', () => {
  const page = planChanges(['app/access.html']);
  assert.deepEqual(page.deploy.apps, ['access']);
  assert.equal(page.deploy.rust, false);
  const api = planChanges(['rust/access-api/src/app.rs']);
  assert.equal(api.deploy.rust, true);
  assert.equal(api.checks.rust, true);
});
