import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { createRequire } from 'node:module';
import { globFiles } from 'vite-plugin-dynamic-import';
const require = createRequire(import.meta.url);
const { getRootDirs } = require(join(dirname(require.resolve('@next/eslint-plugin-next')), 'utils/get-root-dirs.js'));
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
    assert.deepEqual(getRootDirs({ cwd, settings: { next: { rootDir: join(cwd, 'apps/*') } } }).sort(), [join(cwd, 'apps/admin'), join(cwd, 'apps/site')]);
    const imports = await globFiles({
      importeeNode: { type: 'TemplateLiteral', quasis: [{ value: { raw: './modules/' } }, { value: { raw: '' } }], expressions: [{ type: 'Identifier', name: 'module' }] },
      importExpression: 'import(`./modules/${module}`)', importer: join(cwd, 'entry.ts'),
      resolve: { tryResolve: async () => undefined }, extensions: ['.ts', '.js'], loose: false,
    });
    assert.deepEqual(imports.files.sort(), expected.map(file => './' + file));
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

test('owned traversal handles hidden entries, symlink loops, exclusions and cancellation', async () => {
  const cwd = mkdtempSync(join(tmpdir(), 'basyrix-walk-'));
  try {
    mkdirSync(join(cwd, 'src/sub'), { recursive: true });
    for (const file of ['src/a.ts', 'src/.hidden.ts', 'src/sub/b.js']) writeFileSync(join(cwd, file), '');
    symlinkSync(join(cwd, 'src'), join(cwd, 'src/sub/loop'), 'dir');
    assert.deepEqual(glob.sync('src/**/*.{ts,js}', { cwd }), ['src/a.ts', 'src/sub/b.js']);
    assert.deepEqual(await glob('src/**/*.{ts,js}', { cwd, dot: true, ignore: ['**/b.js'] }), ['src/.hidden.ts', 'src/a.ts']);
    assert.deepEqual(glob.sync('src/**/*', { cwd, deep: 0 }), ['src/a.ts']);
    assert.deepEqual(glob.sync('src/**/*', { cwd, followSymbolicLinks: false }), ['src/a.ts', 'src/sub/b.js']);
    assert.deepEqual(glob.sync('src/*.ts', { cwd, absolute: true }), [join(cwd, 'src/a.ts')]);
    const controller = new AbortController(); controller.abort();
    assert.throws(() => glob.sync('src/**', { cwd, signal: controller.signal }), /abort/i);
  } finally { rmSync(cwd, { recursive: true, force: true }); }
});

