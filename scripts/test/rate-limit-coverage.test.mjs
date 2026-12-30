import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, existsSync } from 'node:fs';

// Every deployed backend Worker must carry both rate-limit bindings and install the middleware, so a
// new service cannot ship unlimited by omission. The middleware treats a missing binding as "not
// configured" (unit tests run without one), which is exactly why this check has to exist.
const services = readdirSync('services', { withFileTypes: true })
  .filter(d => d.isDirectory() && existsSync(`services/${d.name}/wrangler.toml`))
  .map(d => d.name);

function bindings(toml) {
  const found = {};
  for (const block of toml.split(/^\[\[ratelimits\]\]\s*$/m).slice(1)) {
    const name = block.match(/^name\s*=\s*"([A-Z_]+)"/m)?.[1];
    const namespace = block.match(/^namespace_id\s*=\s*"(\d+)"/m)?.[1];
    const simple = block.match(/^simple\s*=\s*\{\s*limit\s*=\s*(\d+)\s*,\s*period\s*=\s*(10|60)\s*\}/m);
    if (name) found[name] = { namespace, limit: simple && Number(simple[1]), period: simple && Number(simple[2]) };
  }
  return found;
}
const entry = name => {
  const main = readFileSync(`services/${name}/wrangler.toml`, 'utf8').match(/^main\s*=\s*"([^"]+)"/m)?.[1];
  return main && existsSync(`services/${name}/${main}`) ? `services/${name}/${main}` : null;
};

test('every backend Worker declares RL_GENERAL and RL_STRICT with sane budgets', () => {
  assert.ok(services.length >= 16, 'service discovery found the backends');
  for (const name of services) {
    const found = bindings(readFileSync(`services/${name}/wrangler.toml`, 'utf8'));
    for (const binding of ['RL_GENERAL', 'RL_STRICT']) {
      assert.ok(found[binding], `${name} is missing ${binding}`);
      assert.ok(found[binding].limit > 0 && found[binding].period, `${name} ${binding} needs simple = { limit, period }`);
    }
    assert.ok(found.RL_STRICT.limit <= 30, `${name} RL_STRICT is too generous for credential endpoints`);
    assert.ok(found.RL_STRICT.limit < found.RL_GENERAL.limit, `${name} strict budget must be below the general one`);
  }
});

test('namespace ids are unique, so counters never mix between Workers', () => {
  const seen = new Map();
  for (const name of services) {
    for (const [binding, { namespace }] of Object.entries(bindings(readFileSync(`services/${name}/wrangler.toml`, 'utf8')))) {
      assert.ok(namespace, `${name} ${binding} has no namespace_id`);
      assert.ok(!seen.has(namespace), `${name} ${binding} reuses namespace ${namespace} of ${seen.get(namespace)}`);
      seen.set(namespace, `${name} ${binding}`);
    }
  }
});

test('every backend Worker installs the middleware before any route', () => {
  for (const name of services) {
    const file = entry(name);
    assert.ok(file, `${name} has no entry file`);
    // code-api's entry re-exports the app from index.ts
    const source = readFileSync(file.endsWith('worker.ts') ? file.replace('worker.ts', 'index.ts') : file, 'utf8');
    const use = source.indexOf('app.use("*", rateLimit());');
    assert.ok(use > 0, `${name} does not install rateLimit()`);
    const firstRoute = source.search(/\bapp\.(get|post|put|patch|delete|all|route)\(/);
    assert.ok(firstRoute === -1 || use < firstRoute, `${name} installs rateLimit() after a route`);
    assert.ok(/from "\.\.\/\.\.\/shared\/rate-limit"/.test(source), `${name} does not import the shared middleware`);
  }
});

test('every Worker Env declares the binding types', () => {
  for (const name of services) {
    const env = `services/${name}/src/env.ts`;
    if (!existsSync(env)) continue; // spyshield-business-api reuses spyshield-api's Env
    assert.ok(/RateLimitEnv/.test(readFileSync(env, 'utf8')), `${name} Env does not extend RateLimitEnv`);
  }
});
