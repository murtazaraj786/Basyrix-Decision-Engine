# Basyrix Decision Engine

**AI can execute. Basyrix authorizes.**

Basyrix helps security and operations teams turn a signal into a decision they
can review. In the Decision Engine, a workflow proposes an action, the policy
gate decides whether to allow it, and the audit trail records the result.
Hyper-Automation and the SecOps engine are the main execution path. The broader
cross-engine Fabric design is tracked separately from what runs today.

[Website](https://basyrix.com/) · [Enterprise](https://basyrix.com/enterprise) ·
[Cloud Labs](https://labs.basyrix.com/) · [SOC Response Atlas](https://atlas.basyrix.com/) ·
[Architecture](spec/00-master-architecture.md)

## Start here

| Area | What it does | Source |
| --- | --- | --- |
| **Hyper-Automation** | Design workflows, compile them into the workflow DSL, and review saved runs and decisions. | [App](app/automation.html), [Automations Worker](rust/automations-api/) |
| **SecOps** | Search logs across sources, group related alerts into situations, and run policy-gated responses. | [Engine](services/secops-api/), [Portal](services/secops-portal/), [Rust data plane](rust/secops-data/) |
| **Shield** | Review mobile diagnostics and links, private on-demand Android file/app checks, Family safety and own-device maps; explore enterprise protection previews. | [Shield site](https://spyshield.basyrix.com/), [App](app/spyshield.html), [API](services/spyshield-api/) |
| **Cloud Labs** | Practise cloud security in guided labs, or test cloud API changes in isolated playgrounds. | [Open Labs](https://labs.basyrix.com/), [Docs](docs/cloud-labs.md), [Worker](frontends/labs/) |
| **Council** | Review deliberations and decisions in a shared workspace. | [App](app/council.html), [Worker](services/council-api/) |
| **Mail** | Use the Basyrix webmail portal. | [Portal](app/mail.html), [Mail docs](docs/mail-portal.md) |
| **SOC Response Atlas** | Browse a separate, static-first catalogue of response guidance mapped to MITRE ATT&CK and D3FEND. | [Atlas source and docs](soc-response-atlas/) |

The public home and enterprise pages live in [`marketing/`](marketing/). The
Cloudflare Pages directory lives in [`home/`](home/) and links to the main site.
App shells live in [`app/`](app/), their routing Workers live in
[`frontends/`](frontends/), and backend services live in
[`services/`](services/) and [`rust/`](rust/). The stand-alone
[`secops/sandbox/`](secops/sandbox/) workbench is not the production execution
service.

## Cloud Labs

Practise cloud security on **AWS, Azure, Google Cloud, and Oracle Cloud** in
isolated emulators that do not use your cloud credentials.

- **Guided labs:** inspect seeded settings, fix a misconfiguration, rerun the
  checks, and download the saved assessment.
- **Engineering playgrounds:** try editable cloud API plans against a fresh
  emulator and export the plan and its write history.
- **Cloud cost estimates:** compare supported compute and object-storage
  presets using published provider rates. Estimates exclude items such as
  network transfer, support, taxes, and discounts.

The playgrounds cover selected management APIs, not real workloads or a live
cloud account. See [Cloud Labs docs](docs/cloud-labs.md) for scope and setup.

<img src="marketing/public/product/labs-assessment.webp" alt="Basyrix Cloud Labs guided assessment showing individual cloud security checks" width="720">

*Cloud Labs assessment with sample data.*

## Investigate, respond, and reuse

- **SecOps and Bashir:** group signals in a situation, search across logs, and
  ask Bashir about the evidence on a case. Keep the underlying evidence and
  policy decision available for an analyst to review.
  [Explore SecOps](https://basyrix.com/secops).
- **Shield:** mobile spyware diagnostics and link checks, private on-demand
  Android checks, native Family safety and experimental enterprise protection.
  See [Shield capability and release boundaries](#shield-release-and-capability-guide).
- **Hyper-Automation and Atlas:** build and review policy-gated workflow runs,
  or use [Response Atlas](https://atlas.basyrix.com/) to map threat-report
  findings to ATT&CK and review detection guidance.
- **Marketplace and Community:** review integration recipes and their required
  permissions in the [Marketplace](https://basyrix.com/marketplace), or see how
  versioned hunts, parsers, and playbooks are shared in
  [Community](https://basyrix.com/community).

<img src="marketing/public/product/secops-monitor.jpg" alt="Basyrix SecOps workspace showing the operations dashboard" width="720">

*SecOps workspace with sample data.*

## Shield release and capability guide

[Shield downloads and scanner](https://spyshield.basyrix.com/) ·
[Shield AV](https://basyrix.com/shield#shield-av-preview) ·
[Enterprise EDR preview](https://basyrix.com/enterprise#enterprise-edr) ·
[Protection console](https://spyshield.basyrix.com/protection) (sign-in and
approval required) · [Wearables roadmap](https://basyrix.com/shield/wearables)

| Available experience | Scope and limitations |
| --- | --- |
| [Android signed app](https://spyshield.basyrix.com/downloads/spyshield.apk) | Version 1.0.7 is a verified release. Confirm the current version and hash against the [release manifest](https://spyshield.basyrix.com/downloads/spyshield-release.json) and [APK checksum](https://spyshield.basyrix.com/downloads/spyshield.apk.sha256). |
| Private on-demand Android AV checks | User-selected file or bounded visible non-system APK/base/split checks against a bundled SHA-256 indicator snapshot; no file upload or background scanning. A non-match is not proof of safety. |
| Mobile spyware review | Optional authenticated cloud inventory/diagnostic scan and public link checker; contextual access reviews distinguish sensitive permissions from known indicators. Serious known hits can display owner-directed guidance that opens system connectivity settings without changing them. |
| Family safety | Personal-account adult circles, invitations, visibility, pause/erase, location-free check-ins and SOS. No push or emergency reliability; remote member location sharing is not released. |
| Own-device location | Optional foreground Android map and [web own-device map](https://spyshield.basyrix.com/my-location). Maximum five minutes, local-only and stops on loss of focus/lock. Mauritius road/coastline detail; UK/Ireland and global generalized major-road/coastline overviews. No navigation or other-person tracking. |
| Personal history | Signed-in web users can select or erase their own scan history, including older personal scans. Account and enterprise records are separate. |
| Enterprise Android posture | Explicit user-driven local assessment of patch age, lock, USB debugging and management context. No data transfer or console connection; device-identity/incident validation is an isolated synthetic fixture, not deployed EDR. |
| Windows/browser | Gated unsigned endpoint and browser preview, not production EDR. Use the current [download page](https://spyshield.basyrix.com/protection#agents) and verify the manifest instead of assuming a source version is released. |
| Desktop AV and iOS | Separate ClamAV on-demand prototype for Windows/macOS (administrator-installed engine, validation required); iOS selected-file Swift package only, not a signed app or whole-device scan. |

**Not released:** continuous real-time AV or complete EDR; remote Android
isolation, session termination or GPS; guardian/dependent tracking; watch
integration; signed Windows/macOS/iOS production agents. Corporate inventory
readiness is tenant-scoped and does not authorize location collection.
The public street-map showcase contains synthetic data; it is not a live
family or fleet map. God's Eye is retired as a current product experience.

Further reading: [Android app](mobile/spyshield-android/README.md),
[Family safety](docs/family-shield.md),
[local web map](docs/shield-own-location-web.md),
[standalone AV](docs/shield-standalone-antivirus.md),
[endpoint preview](docs/shield-endpoint-preview.md),
[enterprise EDR design](docs/shield-edr.md),
and [detection backend](services/spyshield-api/README.md).

## How a decision runs

```text
signal → workflow → policy decision → permitted action → audit evidence
```

For workflows using the Decision Engine, an action must be preceded by a policy
gate. If the policy cannot resolve its conditions, the engine denies the action.
A posture control without fresh evidence is drift or unproven, not compliant.
See the [workflow DSL](spec/02-workflow-dsl.md),
[policy model](policy/policy-as-code.md), and
[compliance mappings](policy/compliance-as-code.md).

SecOps baseline facts are generated from the
[SecurityBaselines](https://github.com/murtazaraj786/SecurityBaselines) repository.
Basyrix records source provenance and keeps policy judgments separate from the
generated facts. Evidence supplied by a caller is attestation, not proof of
connector-observed state. See the
[baseline requirements](policy/security-baseline-requirements.md).

## Develop locally

Use the Node and Rust versions pinned in [CI](.github/workflows/ci.yml) and the
lockfile for the component you are changing. You don't need a production
account to run the unit tests.

```bash
# TypeScript SecOps Worker
cd services/secops-api
npm ci --ignore-scripts
npm test
```

From the repository root:

```bash
# Rust services (install the wasm32-unknown-unknown target for the second check)
cargo test --manifest-path rust/Cargo.toml --workspace --locked
cargo check --manifest-path rust/Cargo.toml --workspace --locked --target wasm32-unknown-unknown
```

Use the [marketing build instructions](marketing/README.md) for the public site
and the [CI guide](docs/ci-and-deployments.md) for browser and emulator checks.

## Release and dependency checks

Pull requests run tests selected for the components that changed. Repository
security checks audit npm lockfiles, and the Rust workspace is tested both
natively and against the WebAssembly target. The Rust Workers use
[`basyrix-worker-clock`](rust/basyrix-worker-clock/) for UTC millisecond
timestamps, with a narrow, [documented patch](rust/vendor/worker/BASYRIX.md) to
Cloudflare's Rust SDK. The adapter does not implement timezones or calendar
arithmetic.

Production releases run through the scoped
[Deploy platform workflow](.github/workflows/deploy-workers.yml) after merge.
It deploys the affected components, not every Worker on every change. Refer to
[CI and production deployments](docs/ci-and-deployments.md) for release ownership,
selection and verification.

Designs not yet in the execution path, including the parked Fabric canvas and
cross-engine policy work, are tracked in the
[architecture notes](spec/00-master-architecture.md). Treat those designs as
roadmap, not production features.
