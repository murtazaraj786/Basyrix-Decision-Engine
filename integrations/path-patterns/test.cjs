'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const pm = require('./index.cjs');

const cases = [
  ['**/*.js', 'main.js', true], ['**/*.js', 'src/main.js', true], ['**/*.js', 'src/main.ts', false],
  ['**/*.js', '.hidden/main.js', false], ['**/*.js', 'src/.main.js', false],
  ['.*.js', '.main.js', true], ['src/*', 'src/nested/file', false],
  ['a/**/b', 'a/b', true], ['a/**/b', 'a/one/two/b', true],
  ['**/node_modules/**', 'x/node_modules/a/b', true],
  ['*.{js,ts}', 'main.ts', true], ['{src,test}/**/*.{js,{ts,tsx}}', 'src/x.tsx', true],
  ['file-{01..03}.js', 'file-02.js', true], ['file-{3..1}.js', 'file-2.js', true],
  ['[a-c][!0-9]?.js', 'bzX.js', true], ['[a-c][!0-9]?.js', 'b1X.js', false],
  ['@(src|test)/*.js', 'src/main.js', true], ['?(c|m)js', 'mjs', true], ['?(c|m)js', 'js', true],
  ['+(ab|cd)', 'abcdab', true], ['+(ab|cd)', '', false], ['*(ab|cd)', '', true],
  ['!(foo).js', 'bar.js', true], ['!(foo).js', 'foo.js', false],
  ['+(*)b', 'aaaaaaaaaaaaaaaaaaaaaaaaac', false], ['+(*a)b', 'aaaaaaaaaaaaaaaaaaaaaaaaac', false],
  ['**/*.{test,spec}.?(c|m)[jt]s?(x)', 'tests/a.test.tsx', true],
  ['!**/*.js', 'src/x.ts', true], ['!**/*.js', 'src/x.js', false],
  ['a/\\*.js', 'a/*.js', true], ['a/\\*.js', 'a/x.js', false],
];
for (const [pattern, input, expected] of cases) test(`${pattern} matches ${JSON.stringify(input)}`, () => assert.equal(pm(pattern)(input), expected));
test('matching options, arrays and ignored matches', () => {
  assert(pm('**/*.js', { dot: true })('.dir/x.js'));
  assert(pm('**/*.JS', { nocase: true })('Src/x.js'));
  assert(pm('*.js', { basename: true })('src/x.js'));
  assert(pm('src/*.js', { windows: true })('src\\x.js'));
  assert(pm(['*.js', '*.ts'])('x.ts'));
  assert(!pm('**/*.js', { ignore: '**/skip.js' })('src/skip.js'));
  assert(pm('!literal', { nonegate: true })('!literal'));
  assert.equal(pm('*.js')('x.js', true).output, 'x.js');
});
test('scan returns static roots and dynamic suffixes', () => {
  assert.equal(pm.scan('./src/**/*.js').base, 'src');
  assert.equal(pm.scan('/app/src/*.js').base, '/app/src');
  assert.equal(pm.scan('!src/*.js').negated, true);
  assert.equal(pm.scan('src/x.js').isGlob, false);
});
test('makeRe returns real interoperable expressions for supported paths', () => {
  for (const pattern of ['**/*.js', 'src/*.{ts,js}', 'a/?/b', '*.js']) {
    const regex = pm.makeRe(pattern);
    assert(regex instanceof RegExp);
    const reconstructed = new RegExp(regex.source);
    for (const path of ['a.js', 'src/x.ts', '.x.js', '.dir/x.js', 'a/x/b', 'src/x.js']) assert.equal(reconstructed.test(path), pm(pattern)(path), `${pattern}: ${path}`);
  }
  assert.throws(() => pm.makeRe('+(*)b'), /bounded matcher/);
});
test('invalid and excessive patterns fail explicitly', () => {
  assert.throws(() => pm('*'.repeat(4097)), /exceeds 4096/);
  assert.throws(() => pm('{'.repeat(33) + 'a,b' + '}'.repeat(33)), /nesting exceeds 32/);
  assert.throws(() => pm('{0..10000}'), /256/);
  assert.throws(() => pm('a'.repeat(513)), /512 tokens/);
  assert.throws(() => pm('+('), /Unclosed/);
  assert.throws(() => pm('**')('a'.repeat(4097)), /exceeds 4096/);
});
test('repeated extglob denial-of-service cases finish within a bounded process', () => {
  const source = `const pm=require(${JSON.stringify(__dirname)}); for(const p of ['+(*)b','+(*a)b','+(@(*)|a)b']) { try { pm(p)('a'.repeat(3000)+'c'); } catch(e) { if(!/budget/.test(e.message)) throw e; } }`;
  const run = spawnSync(process.execPath, ['-e', source], { timeout: 5000, encoding: 'utf8' });
  assert.equal(run.status, 0, run.error?.message || run.stderr);
});
