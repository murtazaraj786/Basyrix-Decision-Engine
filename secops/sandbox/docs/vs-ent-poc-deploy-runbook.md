# VS Enterprise PoC Deploy Runbook

Use these dedicated files for the VS Enterprise PoC deployment:

- `.env.vs-ent-poc.example`
- `infra/main.vs-ent-poc.bicepparam`
- `docs/vs-ent-cape-deploy-checklist.md`

## Recommended file names in active use

1. Copy `.env.vs-ent-poc.example` to `.env.vs-ent-poc` for script-driven deployment.
2. Keep `infra/main.vs-ent-poc.bicepparam` as the named Bicep parameter profile for this scenario.
3. Use `docs/vs-ent-cape-deploy-checklist.md` as the deployment checklist.

For a fast single-worker test, you can use a marketplace URN in `CAPE_WORKER_IMAGE_ID` instead of building a custom image first.

## Commands

Validate:

- `./scripts/validate-vs-ent-poc.ps1`

Deploy CAPE only:

- `./scripts/deploy-vs-ent-poc.ps1`

Deploy CAPE plus SOC Monitor app:

- `./scripts/deploy-vs-ent-poc-full.ps1`

Sequence in the full deployment path:

1. Deploy Azure sandbox network and CAPE host resources.
2. CAPE host cloud-init installs the CAPE application during first boot.
3. Deploy SOC Monitor infrastructure.
4. Deploy SOC Monitor code.

Teardown:

- `./scripts/destroy-vs-ent-poc.ps1 -Force`
