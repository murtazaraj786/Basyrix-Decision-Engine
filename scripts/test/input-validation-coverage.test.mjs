import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// The Workers that take free text from outside must install the shared input guard right after the
// rate limiter, and the routes that used to cast a request body without checking it must go through
// readJson. A new `await c.req.json()` in these services needs a schema or an explicit reason here.
const GUARDED = ['auth-api', 'mail-api', 'council-api', 'secops-portal', 'spyshield-api', 'spyshield-business-api'];
const read = (p) => readFileSync(p, 'utf8');

test('the input guard is installed, after the rate limiter, in every high-risk Worker', () => {
  for (const name of GUARDED) {
    const src = read(`services/${name}/src/index.ts`);
    assert.match(src, /from "\.\.\/\.\.\/shared\/validate"/, `${name} must import the shared validator`);
    const rl = src.indexOf('app.use("*", rateLimit());');
    const guard = src.indexOf('app.use("*", inputGuard(');
    assert.ok(rl >= 0 && guard > rl, `${name} must install inputGuard after rateLimit and before any route`);
    const firstRoute = src.search(/\bapp\.(get|post|put|patch|delete|all|route)\(/);
    assert.ok(guard < firstRoute, `${name} must install inputGuard before its first route`);
  }
});

test('the schema-covered handlers read their body through readJson, not an unchecked cast', () => {
  const forbidden = {
    'services/council-api/src/index.ts': /await c\.req\.json\(\)/,
    'services/secops-portal/src/index.ts': /await c\.req\.json\(\)\) as (DashboardEvent|Indicator|Partial<Indicator>|WorkflowResult)/,
  };
  for (const [file, pattern] of Object.entries(forbidden)) assert.doesNotMatch(read(file), pattern, `${file} reads a body without a schema`);
});

test('the schemas that back those handlers exist and are imported', () => {
  for (const [file, names] of Object.entries({
    'services/council-api/src/index.ts': ['DELIBERATE', 'CHAT', 'DECOMPOSE', 'TASK_PATCH'],
    'services/secops-portal/src/index.ts': ['DASHBOARD_EVENT', 'WORKFLOW_RESULT', 'INDICATOR_INGEST', 'INDICATOR_CUSTOM'],
  })) {
    const src = read(file);
    for (const n of names) assert.match(src, new RegExp(`\\breadJson(<[^()]*>)?\\(c, ${n}\\b`), `${file} must validate with ${n}`);
  }
});

test('the Shield Workers with Rust twins defer unparseable and oversized bodies to their handlers', () => {
  // services/contract-tests holds these to byte-identical responses with the Rust Workers, so the guard
  // must not answer for them until it is ported to Rust (docs/input-validation.md, Twin Workers).
  for (const name of ['spyshield-api', 'spyshield-business-api']) assert.match(read(`services/${name}/src/index.ts`), /inputGuard\([^\n]*deferToHandler: true/, `${name} must defer to its handlers`);
});
