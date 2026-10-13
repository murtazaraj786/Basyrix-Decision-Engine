import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import glob from 'fast-glob';

test('Vinext extension globs and Next root discovery preserve matching', async () => {
  const cwd = mkdtempSync(join(tmpdir(), 'basyrix-glob-'));
  try {
    for (const dir of ['apps/site', 'apps/admin', 'modules/foo']) mkdirSync(join(cwd, dir), { recursive: true });
    for (const file of ['modules/one.ts', 'modules/two.js', 'modules/foo/index.ts', 'modules/skip.txt', 'modules/.hidden.ts']) writeFileSync(join(cwd, file), '');
    const patterns = ['modules/*.{ts,js}', 'modules/*/index.{ts,js}'];
    const expected = ['modules/foo/index.ts', 'modules/one.ts', 'modules/two.js'];
    assert.deepEqual(glob.sync(patterns, { cwd }).sort(), expected);
    assert.deepEqual((await glob(patterns, { cwd })).sort(), expected);
    assert.deepEqual(glob.globSync('apps/*', { cwd, onlyDirectories: true }).sort(), ['apps/admin', 'apps/site']);
    assert.deepEqual(glob.globSync('modules', { cwd }), []);
    assert.deepEqual(glob.sync(['modules/*.ts', '!modules/one.ts'], { cwd }), []);
    assert.throws(() => glob.sync('*', { cwd, objectMode: true }), /Unsupported fast-glob option/);
  } finally { rmSync(cwd, { recursive: true, force: true }); }
});

test('deeply nested brace input cannot exhaust the matcher stack', { timeout: 5000 }, () => {
  const pattern = '{'.repeat(10000) + 'a,b' + '}'.repeat(10000);
  assert.throws(() => glob.sync(pattern, { cwd: tmpdir() }), /exceeds 4096/);
  assert.throws(() => glob.sync('{'.repeat(33) + 'a,b' + '}'.repeat(33)), /nesting exceeds 32/);
});
