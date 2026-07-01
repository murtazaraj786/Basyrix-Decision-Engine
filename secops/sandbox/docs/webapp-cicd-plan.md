# SOC Web App CI/CD Plan

This is the intended GitHub Actions deployment shape for the SOC web app. It is documentation only for now; no active workflow is installed.

## Goal

Keep CAPE runtime images and SOC web app releases separate:

- CAPE host and worker VMs are recreated from Shared Image Gallery golden images.
- Azure App Service infrastructure is deployed from `infra/webapp/main.bicep`.
- Web app code is packaged from `src/webapp` and deployed to the existing App Service.

This keeps CAPE exclusions, signatures, and sandbox tooling in the CAPE image/tooling layer, while the web app remains a normal CI/CD application release.

## Proposed Pipeline

1. Trigger on manual dispatch first.
2. Log in to Azure with GitHub OIDC.
3. Create or confirm the target resource group.
4. Deploy `infra/webapp/main.bicep`.
5. Install and validate `src/webapp` dependencies.
6. Package only the runtime web app files.
7. Deploy the ZIP package to Azure App Service.
8. Smoke test `/api/health` or `/health`.

Do not use the web app pipeline to create or alter CAPE golden images.

## Required GitHub Secrets

```text
AZURE_CLIENT_ID
AZURE_TENANT_ID
AZURE_SUBSCRIPTION_ID
SOC_WEBHOOK_URL
SOC_WEBHOOK_TOKEN
```

`SOC_WEBHOOK_URL` and `SOC_WEBHOOK_TOKEN` can stay empty unless webhook export is enabled.

## Required GitHub Environment Variables

Use a GitHub environment such as `azure` and configure:

```text
AZURE_RESOURCE_GROUP=rg-cyber-sandbox-westeurope-001
AZURE_LOCATION=westeurope
WEBAPP_PREFIX=soc-westeurope-001
WEBAPP_APP_SERVICE_SKU=B1
WEBAPP_APP_SERVICE_TIER=Basic
WEBAPP_SUBMISSION_STORE=sqlite
WEBAPP_SUBMISSIONS_DB_PATH=/home/data/soc-triage/submissions.db
```

For another subscription, account, or tenant, keep the same pattern but change the Azure login secrets and target resource values.

## Bicep Responsibilities

`infra/webapp/main.bicep` should own:

- Linux App Service Plan.
- Linux Web App.
- HTTPS-only and TLS settings.
- Managed identity.
- Application Insights.
- Key Vault and optional webhook secrets.
- App settings such as `APP_ENV`, `SUBMISSION_STORE`, and `SUBMISSIONS_DB_PATH`.

If the web app needs to reach CAPE privately, the Bicep layer should also carry the App Service networking configuration, VNet integration, and the required route/DNS settings. The pipeline should only deploy what Bicep declares.

## Code Package Contents

Package these paths from `src/webapp`:

```text
server.js
package.json
package-lock.json
config/
engines/
public/
services/
```

Run before packaging:

```bash
npm ci
node --check server.js
node --check public/app.js
node --check engines/capeEngine.js
```

The current app has no `npm test` script, so CI should not call `npm test` until a real test script is added.

## Deployment Command Shape

```bash
az deployment group create \
  --resource-group "$AZURE_RESOURCE_GROUP" \
  --template-file ./infra/webapp/main.bicep \
  --parameters \
    prefix="$WEBAPP_PREFIX" \
    location="$AZURE_LOCATION" \
    appServiceSku="$WEBAPP_APP_SERVICE_SKU" \
    appServiceTier="$WEBAPP_APP_SERVICE_TIER" \
    submissionStore="$WEBAPP_SUBMISSION_STORE" \
    submissionsDbPath="$WEBAPP_SUBMISSIONS_DB_PATH"

az webapp deploy \
  --resource-group "$AZURE_RESOURCE_GROUP" \
  --name "${WEBAPP_PREFIX}-soc-web" \
  --src-path soc-webapp.zip \
  --type zip \
  --async false
```

## Future Workflow Guardrails

- Start with manual `workflow_dispatch`; add automatic deploys only after the resource naming and target environment are stable.
- Use GitHub OIDC instead of publish profiles or long-lived Azure secrets.
- Keep CAPE image creation in the image scripts, not the web app workflow.
- Keep browser baseline exclusions and URL signatures in CAPE tooling, not app-side filtering.
- Smoke test after deploy and fail the workflow if the app does not start.
