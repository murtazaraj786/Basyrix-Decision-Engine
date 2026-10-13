import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
const script = resolve('scripts/audit-dependencies.mjs');

test('audit gate blocks every severity and scanner failures, without exceptions', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'basyrix-audit-'));
  try {
    mkdirSync(join(cwd, 'bin'));
    mkdirSync(join(cwd, 'integrations/gods-eye-view'), { recursive: true });
    for (const file of ['package.json', 'integrations/gods-eye-view/upstream-package.json', 'integrations/gods-eye-view/upstream-package-lock.json']) writeFileSync(join(cwd, file), '{}');
    execFileSync('git', ['init', '--quiet'], { cwd });
    execFileSync('git', ['add', '.'], { cwd });
    const npm = join(cwd, 'bin/npm');
    writeFileSync(npm, `#!${process.execPath}\nconsole.log(process.env.AUDIT_REPORT); process.exit(Number(process.env.AUDIT_EXIT));\n`, { mode: 0o755 });
    const run = (report, exit = 0) => spawnSync(process.execPath, [script], {
      cwd, encoding: 'utf8', env: { ...process.env, PATH: `${dirname(npm)}:${process.env.PATH}`, AUDIT_REPORT: JSON.stringify(report), AUDIT_EXIT: String(exit) },
    });
    assert.equal(run({ vulnerabilities: {}, metadata: { vulnerabilities: { total: 0 } } }).status, 0);
    for (const severity of ['low', 'moderate', 'high', 'critical']) {
      assert.equal(run({ vulnerabilities: { braces: { severity } }, metadata: { vulnerabilities: { total: 1 } } }, 1).status, 1, severity);
    }
    assert.equal(run({ error: { code: 'REGISTRY_UNAVAILABLE' } }, 1).status, 1);
    assert.equal(run({ vulnerabilities: {}, metadata: { vulnerabilities: { total: 0 } } }, 1).status, 1);
  } finally { rmSync(cwd, { recursive: true, force: true }); }
});
