import { readFileSync, readdirSync, realpathSync } from 'node:fs';
import { resolve, dirname, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';

export const matcherPath = 'integrations/gods-eye-view/vendor/path-patterns';
export function checkOwnedDependencies(root, { installed = false } = {}) {
  const problems = [], canonical = resolve(root, matcherPath);
  const owned = JSON.parse(readFileSync(resolve(canonical, 'package.json'), 'utf8'));
  if (owned.name !== '@basyrix/path-patterns' || owned.version !== '1.0.0' || !owned.private || Object.keys({ ...owned.dependencies, ...owned.optionalDependencies }).length) problems.push('Owned matcher identity or dependency-free contract changed');
  let consumers = 0;
  function walk(directory) {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      if (['.git', 'node_modules', '.upstream', '.sites-runtime', 'dist'].includes(entry.name)) continue;
      const path = resolve(directory, entry.name);
      if (entry.isDirectory()) { walk(path); continue; }
      if (!['package-lock.json', 'upstream-package-lock.json'].includes(entry.name)) continue;
      const upstream = entry.name.startsWith('upstream-');
      const label = relative(root, path), lock = JSON.parse(readFileSync(path, 'utf8'));
      const consumer = upstream ? resolve(directory, '.upstream') : directory;
      const expected = upstream ? resolve(consumer, '.basyrix/vendor/path-patterns') : canonical;
      const nodes = Object.entries(lock.packages ?? {}).filter(([name]) => name.endsWith('/picomatch'));
      if (!nodes.length) continue;
      consumers++;
      const manifest = JSON.parse(readFileSync(resolve(directory, upstream ? 'upstream-package.json' : 'package.json'), 'utf8'));
      if (manifest.overrides?.picomatch !== '$picomatch' || manifest.devDependencies?.picomatch !== `file:${relative(consumer, expected)}`) problems.push(`${label}: missing explicit owned override`);
      for (const [name, node] of nodes) {
        if (!node.link || !node.resolved || resolve(consumer, node.resolved) !== expected) problems.push(`${label}: ${name} must link to the owned matcher; registry copies are forbidden`);
        const source = lock.packages?.[node.resolved];
        if (source?.name !== owned.name || source?.version !== owned.version || Object.keys({ ...source?.dependencies, ...source?.optionalDependencies }).length) problems.push(`${label}: missing owned matcher provenance`);
      }
      if (installed) {
        try {
          const require = createRequire(resolve(consumer, 'package.json'));
          if (realpathSync(dirname(require.resolve('picomatch'))) !== realpathSync(expected)) problems.push(`${label}: installed matcher does not resolve to owned source`);
        } catch { problems.push(`${label}: installed matcher cannot be resolved`); }
      }
    }
  }
  walk(root);
  if (!consumers) problems.push('No owned matcher consumers found');
  return { consumers, problems };
}
if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const result = checkOwnedDependencies(process.cwd(), { installed: process.argv.includes('--installed') });
  for (const problem of result.problems) console.error(problem);
  console.log(`Owned matcher provenance checked in ${result.consumers} dependency roots`);
  process.exitCode = result.problems.length ? 1 : 0;
}
