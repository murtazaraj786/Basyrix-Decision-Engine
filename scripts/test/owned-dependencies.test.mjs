import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { checkOwnedDependencies, matcherPath } from '../check-owned-dependencies.mjs';

test('provenance check blocks registry reintroduction and forged local identity', () => {
  const root = mkdtempSync(join(tmpdir(), 'basyrix-owned-'));
  const write = (path, data) => { mkdirSync(join(root, path, '..'), { recursive: true }); writeFileSync(join(root, path), JSON.stringify(data)); };
  try {
    const owned = { name: '@basyrix/path-patterns', version: '1.0.0', private: true };
    write(`${matcherPath}/package.json`, owned);
    write('package.json', { devDependencies: { picomatch: `file:${matcherPath}` }, overrides: { picomatch: '$picomatch' } });
    const lock = { packages: { [matcherPath]: owned, 'node_modules/picomatch': { link: true, resolved: matcherPath } } };
    write('package-lock.json', lock);
    assert.deepEqual(checkOwnedDependencies(root).problems, []);
    lock.packages['node_modules/picomatch'] = { version: '4.0.7', resolved: 'https://registry.npmjs.org/picomatch/-/picomatch-4.0.7.tgz' };
    write('package-lock.json', lock);
    assert(checkOwnedDependencies(root).problems.some(p => p.includes('registry copies are forbidden')));
    lock.packages['node_modules/picomatch'] = { link: true, resolved: matcherPath };
    lock.packages[matcherPath] = { name: 'picomatch', version: '4.0.7' };
    write('package-lock.json', lock);
    assert(checkOwnedDependencies(root).problems.some(p => p.includes('provenance')));
  } finally { rmSync(root, { recursive: true, force: true }); }
});
