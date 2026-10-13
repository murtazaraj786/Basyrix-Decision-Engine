# Dependency and repository security refresh

Scope: Basyrix-Decision-Engine at main commit `0ae6b1e00064f1ca984c13735fb14b98163c0b2a`, plus the isolated dependency refresh branch. BusinessOps remains on its independent feature branch.

## Changes

- Node is pinned to current stable `26.11.1` in CI, application engines, `.nvmrc` and Node container images. This is the Current release line, not the current LTS line. npm is pinned to `12.2.0` in package-manager declarations.
- Direct npm dependencies were resolved from the public registry's `latest` metadata on 13 October 2026, then exact-pinned and lockfiles regenerated without running dependency lifecycle scripts.
- Major migrations include React 19, MapLibre 6, Vite 8, Vitest 5, Astro 7, Tailwind 4, Vinext 1 and TypeScript 7 where supported. Atlas uses the Tailwind Vite plugin instead of the obsolete Astro/Tailwind integration.
- Marketing and Atlas retain TypeScript `6.0.3`: their latest lint/check tooling does not support the TypeScript 7 API. Marketing retains ESLint `9.39.5` because its current Next.js plugin dependencies do not support ESLint 10. These are explicit compatibility holds, not claims that every installed version equals the registry's latest tag.
- Patched transitive overrides address Babel, Browserslist, esbuild, fast-uri, fflate, http-cache-semantics, sharp and undici. Overrides are exact versions and need review on subsequent dependency updates.
- The pinned God's Eye source remains unchanged; a checked-in manifest overlay and refreshed lockfile update its dependency graph reproducibly. Its workers now use ES-module output for the current satellite.js build.
- Python backend direct dependencies are refreshed, with a full hash-locked requirements graph and a Python `3.15.0` container. Android migrates to AGP `9.4.1` with built-in Kotlin and Gradle `9.8.1`; the Gradle distribution and generated wrapper have verified published checksums. App target/minimum SDK behavior is unchanged.
- Official GitHub Actions and the Wrangler action are upgraded to current releases and pinned to immutable commit SHAs. Container images are pinned to registry manifest digests.
- Dependency scripts are disabled in installation paths used by CI and container builds. Local compilation replaces Wrangler deployment dry-runs in CI; tests should not require sending source bundles to Cloudflare.

## Findings and limits

The original npm lockfile scans produced 107 unique advisory records, with critical findings affecting Astro, MapLibre and proxy-addr. Counts across individual projects contain repeated dependency/advisory instances and must not be added as unique vulnerabilities.

The refreshed Worker, lab frontend, app, sandbox and dashboard dependency graphs audited clean in the initial post-upgrade scan. Atlas's remaining fast-uri/cache issues were addressed by overrides. Python's refreshed requirements returned no known vulnerabilities in the local pip-audit scan. Registry signature verification on the updated auth service checked 72 packages; all 72 had verified signatures and 41 had verified attestations. Hosted checks cover the other dependency graphs and exact locked payloads.

One upstream vulnerability remains: `braces <=3.0.3`, **GHSA-vfj7-8cjw-p6xm / CVE-2026-93687**, stack-exhaustion denial of service. No patched release was published at the time of the refresh. Marketing reaches it through glob tooling used during build/lint; the deployment uses compiled Worker artifacts, not a public Vite development server or a service accepting user-selected glob patterns. Its advisory remains visible in the audit output, including propagated parent-package findings. `scripts/audit-dependencies.mjs` permits only this exact advisory, only for marketing, until **13 November 2026**. Other high/critical advisories and scanner failures fail the security gate. Revisit this hold as soon as an upstream patch or compatible dependency replacement exists.

A Semgrep scan ran 162 security/secret heuristic rules over 2,279 tracked targets. It reported 11 findings before remediation: four containers running as root, three redundant disabled-certificate flags on legacy FOG HTTP calls, a documentation string describing service-account JSON, two synthetic lab access-key IDs, and an IOC-data match. The container wrappers now select an unprivileged runtime user and the disabled-certificate flags are removed. The credential-pattern matches were reviewed as documentation, lab fixtures and intelligence data rather than working credentials. Do not delete detection fixtures or intelligence simply to produce a zero-findings report.

The dashboard popup now builds text-only DOM nodes rather than interpolating event properties into HTML. This addresses an additional source-level injection risk.

These checks establish known-advisory coverage, source heuristics, integrity/provenance checks and antivirus-signature coverage for the scanned files. They do not establish that every dependency or repository file is free of malicious behavior. Semgrep skipped files by its documented size/ignore rules. The local checkout is a source snapshot, not the full Git history, so this review does not claim historical secret coverage, production compromise assessment or binary behavioral analysis.

## Verification

Local service/core logs recorded 1,179 passing tests. Worker typechecks, dashboard build, Atlas build/check, God's Eye browser build and design/icon checks passed after compatibility fixes. Marketing validation now runs the built artifact in workerd through Miniflare because current Vinext uses `cloudflare:` imports; direct Node imports are not a valid deployment-runtime test. Marketing's seven tests pass locally in workerd. Browser/container/Android checks and antivirus results are validated in hosted CI before merging.

`Repository security` runs dependency audits, a hash-locked Python audit, registry signatures, Semgrep review reports and ClamAV scanning of the repository plus integrity-verified, deduplicated npm tarballs. Source heuristics are review evidence rather than an automatic assertion that every match is malicious. Scanner failures must be reported, not converted to clean results.

Cloudflare deployment verification is a separate action. Automated approval review rejected a local Wrangler dry-run because it could transmit repository-derived bundles to Cloudflare without explicit destination/payload authorization. No blocked action should be retried indirectly.
