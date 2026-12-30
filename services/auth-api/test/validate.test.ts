import { describe, expect, it } from 'vitest';
import { Hono } from 'hono';
import { ID, badString, inputGuard, inspectJson, list, logText, num, obj, oneOf, problem, readJson, rec, required, str, text, json } from '../../shared/validate';

const post = (body: BodyInit | null, headers: Record<string, string> = { 'content-type': 'application/json' }) => ({ method: 'POST', headers, body });
function guarded(options: Parameters<typeof inputGuard>[0] = {}) {
  const app = new Hono();
  app.use('*', inputGuard(options));
  app.all('*', (c) => c.json({ ok: true }));
  return (path: string, init: RequestInit = {}) => app.request(path, init);
}

describe('inspectJson', () => {
  it('rejects prototype-pollution keys at any depth, in objects and arrays', () => {
    for (const bad of ['{"__proto__":{"admin":true}}', '{"a":{"constructor":{"prototype":{}}}}', '[{"x":[{"prototype":1}]}]', '{"a":{"b":{"__proto__":1}}}'])
      expect(inspectJson(JSON.parse(bad)), bad).toMatch(/forbidden key/);
    expect(inspectJson({ constructors: 1, proto: 2, prototypes: 3 })).toBeNull();
  });
  it('rejects NUL, control characters, bidi overrides and lone surrogates, but not tabs, newlines, RTL text or emoji', () => {
    expect(inspectJson({ a: 'x\u0000y' })).toMatch(/NUL/);
    expect(inspectJson({ a: 'x\u001by' })).toMatch(/control/);
    expect(inspectJson({ a: 'photo\u202Egnp.exe' })).toMatch(/control/);
    expect(inspectJson({ a: 'bad\ud800' })).toMatch(/Unicode/);
    expect(inspectJson({ 'k\u0000': 1 })).toMatch(/NUL/);
    expect(inspectJson({ a: 'line1\nline2\ttab\r\n', b: 'שלום \u2067עולם\u2069', c: '👨‍👩‍👧 café' })).toBeNull();
  });
  it('lenient mode keeps log bytes as data but still refuses NUL and broken Unicode', () => {
    expect(inspectJson({ line: '\u001b[31mALERT\u001b[0m' }, true)).toBeNull();
    expect(inspectJson({ line: 'a\u0000b' }, true)).toMatch(/NUL/);
    expect(inspectJson({ line: '\udc00' }, true)).toMatch(/Unicode/);
  });
  it('bounds depth and size', () => {
    let deep: unknown = 1;
    for (let i = 0; i < 40; i++) deep = [deep];
    expect(inspectJson(deep)).toMatch(/too deeply/);
    expect(inspectJson(Array.from({ length: 25_000 }, () => 0))).toMatch(/too many values/);
  });
});

describe('problem (schema checks)', () => {
  it('checks types, bounds, enums and formats on present fields only', () => {
    const spec = obj({ name: str(5), n: num({ int: true, min: 1, max: 10 }), kind: oneOf('a', 'b'), tags: list(str(3), 2), id: str(20, { pattern: ID }) });
    expect(problem(spec, {}, '')).toBeNull(); // presence is the handler's call
    expect(problem(spec, { name: 'toolong' }, '')).toMatch(/^name must be a string of at most 5/);
    expect(problem(spec, { name: 12 }, '')).toMatch(/^name must be/);
    expect(problem(spec, { n: 1.5 }, '')).toMatch(/^n must be a whole number/);
    expect(problem(spec, { n: 11 }, '')).toMatch(/^n must be/);
    expect(problem(spec, { n: Infinity }, '')).toMatch(/^n must be/);
    expect(problem(spec, { n: '5' }, '')).toMatch(/^n must be/);
    expect(problem(spec, { kind: 'c' }, '')).toMatch(/^kind must be one of a, b/);
    expect(problem(spec, { tags: ['ok', 'toolong'] }, '')).toMatch(/^tags\[1\]/);
    expect(problem(spec, { tags: ['a', 'b', 'c'] }, '')).toMatch(/^tags must be a list of at most 2/);
    expect(problem(spec, { id: 'a b' }, '')).toMatch(/unsupported format/);
    expect(problem(spec, { id: '../etc' }, '')).toMatch(/unsupported format/);
    expect(problem(spec, { name: null, n: null }, '')).toBeNull(); // null is absent
    expect(problem(spec, { name: 'ok', n: 5, kind: 'a', tags: ['x'], id: 'a:b/c-1' }, '')).toBeNull();
  });
  it('rejects single-line fields that contain line breaks, and accepts them in text fields', () => {
    expect(problem(obj({ a: str(50) }), { a: 'x\ny' }, '')).toMatch(/single line/);
    expect(problem(obj({ a: text(50) }), { a: 'x\ny' }, '')).toBeNull();
    expect(problem(obj({ a: logText(50) }), { a: 'x\u001by' }, '')).toBeNull();
  });
  it('supports required, nested objects, records, strict mode and opaque JSON', () => {
    expect(problem(obj({ id: required(str(5)) }), {}, '')).toBe('id is required');
    expect(problem(obj({ m: obj({ x: str(3) }) }), { m: { x: 'toolong' } }, '')).toMatch(/^m\.x/);
    expect(problem(obj({ m: rec(str(3), 2, /^[a-z]+$/) }), { m: { a: 'ok', B: 'no' } }, '')).toMatch(/key with an unsupported format/);
    expect(problem(obj({ m: rec(str(3), 1) }), { m: { a: 'a', b: 'b' } }, '')).toMatch(/^m must be an object/);
    expect(problem(obj({ a: str(3) }, { strict: true }), { a: 'ok', extra: 1 }, '')).toMatch(/extra is not a supported field/);
    expect(problem(obj({ blob: json(20) }), { blob: { a: 'x'.repeat(50) } }, '')).toMatch(/too large/);
    expect(problem(obj({ blob: json(100) }), { blob: { a: [1, 2] } }, '')).toBeNull();
  });
  it('never echoes the offending value', () => {
    expect(problem(obj({ pw: str(3) }), { pw: 'hunter2-secret' }, '')).not.toContain('hunter2');
    expect(badString('sEcr3t\u0000', false)).not.toContain('sEcr3t');
  });
});

describe('readJson', () => {
  const run = async (body: string | undefined, spec = obj({ a: str(3) })) => {
    const app = new Hono();
    app.post('/', async (c) => { const r = await readJson(c, spec); return r.ok ? c.json({ value: r.value }) : r.response; });
    return app.request('/', { method: 'POST', headers: { 'content-type': 'application/json' }, body });
  };
  it('turns malformed, non-object and hostile bodies into 400s, never a thrown 500', async () => {
    for (const body of ['{bad', '[1,2]', 'null', '"text"', '42', '{"__proto__":{}}', '{"a":"\\u0000"}', '{"a":"toolong"}']) {
      const res = await run(body);
      expect(res.status, body).toBe(400);
      expect(typeof (await res.json()).detail).toBe('string');
    }
  });
  it('treats an empty body as {} so the handler can say what is missing, and passes unknown fields through', async () => {
    expect(await (await run('')).json()).toEqual({ value: {} });
    expect(await (await run('{"a":"ok","other":1}')).json()).toEqual({ value: { a: 'ok', other: 1 } });
  });
  it('names the field, not the value', async () => {
    const res = await run('{"a":"toolong"}');
    expect(await res.json()).toMatchObject({ field: 'a' });
  });
});

describe('inputGuard', () => {
  it('rejects hostile JSON before the handler runs', async () => {
    const call = guarded();
    for (const body of ['{bad', '{"__proto__":{"x":1}}', '{"a":"x\\u0000"}', '{"a":"\\u001b"}', '{"a":"\\ud800"}'])
      expect((await call('/x', post(body))).status, body).toBe(400);
    expect((await call('/x', post('{"a":1}'))).status).toBe(200);
    expect((await call('/x', post(''))).status).toBe(200);
    expect((await call('/x', post('   '))).status).toBe(200);
  });
  it('enforces the size cap on declared and undeclared (chunked) bodies, per path', async () => {
    const call = guarded({ maxBytes: 100, limits: [[/^\/big$/, 1000]] });
    expect((await call('/x', post(JSON.stringify({ a: 'x'.repeat(200) })))).status).toBe(413);
    expect((await call('/big', post(JSON.stringify({ a: 'x'.repeat(200) })))).status).toBe(200);
    expect((await call('/big', post(JSON.stringify({ a: 'x'.repeat(2000) })))).status).toBe(413);
    const chunked = new Request('http://x/x', { method: 'POST', headers: { 'content-type': 'application/json' }, duplex: 'half', body: new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('{"a":"')); c.enqueue(new Uint8Array(200).fill(120)); c.enqueue(new TextEncoder().encode('"}')); c.close(); } }) } as RequestInit);
    const app = new Hono(); app.use('*', inputGuard({ maxBytes: 100 })); app.all('*', (c) => c.json({ ok: true }));
    expect((await app.fetch(chunked)).status).toBe(413);
  });
  it('leaves the body readable for handlers, including ones that stream it themselves', async () => {
    const app = new Hono();
    app.use('*', inputGuard());
    app.post('/json', async (c) => c.json(await c.req.json()));
    app.post('/stream', async (c) => { const reader = c.req.raw.body!.getReader(); let n = 0; for (;;) { const r = await reader.read(); if (r.done) break; n += r.value.byteLength; } return c.json({ n }); });
    expect(await (await app.request('/json', post('{"a":1}'))).json()).toEqual({ a: 1 });
    expect(await (await app.request('/stream', post('{"a":123}'))).json()).toEqual({ n: 9 });
  });
  it('allows control bytes in lenient paths only, and never NUL', async () => {
    const call = guarded({ lenientPaths: [/^\/ingest\//] });
    const esc = '{"line":"\\u001b[31mALERT"}';
    expect((await call('/ingest/logs', post(esc))).status).toBe(200);
    expect((await call('/other', post(esc))).status).toBe(400);
    expect((await call('/ingest/logs', post('{"line":"a\\u0000b"}'))).status).toBe(400);
  });
  it('rejects NUL, control characters and traversal in the path and query, however encoded', async () => {
    const call = guarded();
    for (const path of ['/x%00', '/x?q=%00', '/x?q=a%0Ab', '/x?q=%1b', '/a/..%2fb', '/a/%2e%2e%2fb', '/a/..%5cb', '/a/%2E%2E%5C', '/x?q=../..', '/x?q=..%5c..%5cwin', '/x?q=%E0%A4%A', '/%c0%af']) {
      const res = await call(path);
      expect(res.status, path).toBe(400);
    }
    expect((await call('/x?q=' + 'a'.repeat(9000))).status).toBe(414);
    expect((await call('/search?q=caf%C3%A9+%E2%9C%93&n=5')).status).toBe(200);
    expect((await call('/files/report..final.pdf')).status).toBe(200);
    // already resolved by the URL parser: the app only ever sees /b, so there is nothing to traverse
    expect(new URL('http://x/a/../b').pathname).toBe('/b');
    expect(new URL('http://x/a/%2e%2e/b').pathname).toBe('/b');
  });
  it('defers unparseable and over-cap bodies to the handler for Workers held to a Rust twin, but still rejects hostile structure', async () => {
    const call = guarded({ maxBytes: 100, deferToHandler: true });
    expect((await call('/x', post('{bad'))).status).toBe(200);
    expect((await call('/x', post(JSON.stringify({ a: 'x'.repeat(200) })))).status).toBe(200);
    expect((await call('/x', post('{"__proto__":{"x":1}}'))).status).toBe(400);
    expect((await call('/x', post('{"a":"x\\u0000"}'))).status).toBe(400);
    expect((await call('/a/..%2fb')).status).toBe(400);
  });
  it('ignores non-JSON bodies (uploads) and safe methods', async () => {
    const call = guarded({ maxBytes: 10 });
    expect((await call('/upload', post('x'.repeat(5000), { 'content-type': 'application/octet-stream' }))).status).toBe(200);
    expect((await call('/x', { method: 'GET' })).status).toBe(200);
  });
});
