# VS Enterprise CAPE Deploy Checklist

Use this checklist for a first PoC deployment in a Visual Studio Enterprise subscription.

## 1. Prerequisites

- Azure CLI installed and authenticated.
- Bicep available via Azure CLI.
- Contributor rights on target subscription.
- SSH public key ready for CAPE host access.

## 2. Environment Configuration

Copy `.env.vs-ent-poc.example` to `.env.vs-ent-poc` and set at minimum:

- `AZURE_SUBSCRIPTION_ID=<vs-ent-subscription-id>`
- `AZURE_TENANT_ID=<tenant-id>`
- `AZURE_RESOURCE_GROUP=rg-cape-poc-uksouth-001`
- `AZURE_LOCATION=uksouth`
- `SANDBOX_PREFIX=capepoc001`
- `DEPLOYMENT_MODE=poc`
- `DEPLOY_CAPE=true`
- `CAPE_HOST_SSH_PUBLIC_KEY=<your ssh public key>`
- `DEPLOY_BASTION=false`
- `DEPLOY_LOG_ANALYTICS=false`
- `DEPLOY_SENTINEL=false`

For lowest-cost first run, keep these empty:

- `CAPE_WORKER_IMAGE_ID=`
- `CAPE_WORKER_ADMIN_PASSWORD=`

This deploys only the Ubuntu CAPE host and network path.

For one Windows worker VM in the first test run, also set:

- `CAPE_WORKER_IMAGE_ID=<windows-image-resource-id-or-marketplace-urn>`
- `CAPE_WORKER_ADMIN_PASSWORD=<local-admin-password>`
- `CAPE_WORKER_DEPLOYMENT_MODEL=single`

Use Windows 10 Enterprise 22H2 for the CAPE worker. The known-good marketplace URN is `MicrosoftWindowsDesktop:Windows-10:win10-22h2-ent:latest`.

## 3. Validate

Run:

- `./scripts/validate-vs-ent-poc.ps1`

## 4. Deploy

Run:

- `./scripts/deploy-vs-ent-poc.ps1`

Optional deploy including SOC web app:

- `./scripts/deploy-vs-ent-poc-full.ps1`

## 5. Add Windows Workers Later

When ready:

- Set `CAPE_WORKER_IMAGE_ID` to your Windows guest image (SIG/custom image ID or marketplace URN).
- Set `CAPE_WORKER_ADMIN_PASSWORD`.
- Set `CAPE_WORKER_DEPLOYMENT_MODEL=vmss` if you want a scale set instead of one VM.
- Re-run deploy script.

## 6. Teardown

Run:

- `./scripts/destroy-vs-ent-poc.ps1 -Force`
