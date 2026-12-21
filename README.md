# Basyrix Decision Engine

**AI can execute. Basyrix authorizes.**

Basyrix helps security and operations teams turn a signal into a decision they
can review. In the Decision Engine, a workflow proposes an action, the policy
gate decides whether to allow it, and the audit trail records the result.
Hyper-Automation and the SecOps engine are the main execution path. The broader
cross-engine Fabric design is tracked separately from what runs today.

[Website](https://basyrix.com/) · [Enterprise](https://basyrix.com/enterprise) ·
[SOC Response Atlas](https://atlas.basyrix.com/) ·
[Architecture](spec/00-master-architecture.md)

## Start here

| Area | What it does | Source |
| --- | --- | --- |
| **Hyper-Automation** | Design workflows, compile them into the workflow DSL, and review saved runs and decisions. | [App](app/automation.html), [Automations Worker](rust/automations-api/) |
| **SecOps** | Review security signals, posture and situations, and run gated response workflows. | [Engine](services/secops-api/), [Portal](services/secops-portal/), [Rust data plane](rust/secops-data/) |
| **Shield** | Review mobile security scan findings and link checks. It does not certify that a device is clean. | [Shield site](https://spyshield.basyrix.com/), [App](app/spyshield.html), [API](services/spyshield-api/) |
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
