# Input validation

Every Worker that takes free text from outside runs `inputGuard()` from `services/shared/validate.ts`
right after the rate limiter, and its write routes read their body through `readJson(c, schema)`.
Queries were already parameterised everywhere (no string-built SQL), so this layer is about shape,
size and hostile structure, not about escaping.

## What the guard rejects, before any handler runs

| Input | Answer |
| --- | --- |
| JSON body over the cap (1 MiB default; 10 MiB mail, 8 MiB SecOps ingest, 4 MiB Shield scans) | 413, measured on the real bytes even when the client sends no length |
| Malformed JSON | 400 |
| `__proto__`, `constructor` or `prototype` as a key, at any depth | 400 |
| More than 16 levels of nesting or 20,000 values | 400 |
| NUL, C0/C1 control characters, DEL, bidi override characters (U+202D/E), lone surrogates in any string | 400 |
| NUL, control characters, line breaks or `..` in the decoded path or query | 400 |
| Query string over 8,192 characters | 414 |

Responses name the field and the rule, never the value, so a rejected secret is not echoed back.
Non-JSON bodies (uploads) and safe methods are not inspected.

## Lenient paths (feeds and scanned content)

Raw log lines, SecOps ingest and Shield scan payloads carry control bytes as data. Family Shield routes are lenient too: the handlers already clean names and labels, and the TypeScript and Rust Workers must answer identically (the contract suite pins this). Rejecting those
would silently drop a detection, so these paths use lenient mode: NUL and ill-formed Unicode are still
refused, structure and size limits still apply, and nothing else is stripped. The paths are listed in
each Worker's `inputGuard` call.

## Schemas

`readJson(c, schema)` checks only fields that are present (type, length, enum, format, count). Whether
a field is required stays with the handler, so existing messages and status codes are unchanged.
Unknown fields pass through unless the schema is `strict`. Schemas live next to each service
(`council-api/src/schemas.ts`, `secops-portal/src/schemas.ts`, `spyshield-api/src/schemas.ts`).

Builders: `str` (one line), `text` (multi-line), `logText` (multi-line, control bytes allowed),
`num`, `bool`, `oneOf`, `list`, `obj`, `rec`, `json` (opaque, size-capped), `required`.

## Coverage

- Guarded: auth-api, mail-api, council-api, secops-portal, spyshield-api, spyshield-business-api.
- Schemas applied: all council-api body routes and SecOps ingest and custom indicators. auth-api, mail-api
  and the Shield routes already validate their own fields.
- Not covered yet: aiops, dataops, govops, legacy-monolith, finops, operate, secops-api, threatops
  and the Rust Worker twins. `scripts/test/input-validation-coverage.test.mjs` fails CI if a guarded
  Worker loses its guard or a schema-covered route goes back to an unchecked cast.

## Twin Workers

spyshield-api and spyshield-business-api have Rust twins that `services/contract-tests` holds to identical responses (and identical rate-limit counters). The guard is TypeScript only, so on these two Workers it runs with `deferToHandler: true`: an unparseable or over-cap body, a non-object root and a wrongly typed field are passed to the handlers, which answer them the same way on both sides. The guard still rejects hostile structure the twin has no opinion on (forbidden keys, NUL, control characters outside the lenient paths, deep nesting, path and query tricks), so those inputs can be refused by TypeScript and accepted by Rust until the guard is ported. No schemas are applied to the Shield routes for the same reason. A JSON `null` body is answered 400 `the request body must be a JSON object` on both sides; it used to throw a 500 on both.
