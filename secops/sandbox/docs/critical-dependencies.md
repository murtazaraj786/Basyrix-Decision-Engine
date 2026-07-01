# Critical Dependencies And Open-Source Tooling

This document is the approval inventory for the Azure Cyber Sandbox PoC. It focuses on the software, open-source tools, runtime dependencies, and external platforms that are required or optionally integrated by the repo.

Status: draft for security, legal, procurement, and platform approval.

Last reviewed: 2026-06-29.

## Scope

Included:

- Repo-wide build, deployment, validation, and teardown tooling.
- Azure infrastructure services declared in Bicep.
- `src/webapp` runtime dependencies and engine integrations.
- CAPE host, Windows worker, local VirtualBox lab, and golden-image tooling.
- Optional SOC, Lookyloo, Assemblyline, Sentinel, and Defender integrations referenced by the repo.

Not included:

- Malware samples, submitted files, screenshots, PCAPs, dropped files, or generated analysis evidence.
- Third-party environments that receive exported cases unless enabled by environment variables.
- Organization-managed Azure tenant controls, policies, and network appliances outside this repo.

## Approval Summary

| Area | Required for | Approval owner | Notes |
| --- | --- | --- | --- |
| Azure CLI and Bicep | Deploy, validate, destroy, evidence collection | Cloud platform | Required for Azure workflows. |
| PowerShell | Windows operator scripts | Endpoint / platform | PowerShell 7+ preferred; Windows PowerShell may work for most scripts. |
| Node.js and npm | SOC web app | AppSec / platform | App supports Node `>=20`; deployed runtime is Node 24. |
| npm packages | SOC web app | AppSec / open-source review | Direct dependencies are listed below; transitive dependencies are locked in `package-lock.json`. |
| Docker / Docker Compose | Local web app container workflow | Endpoint / platform | Local-only unless container build is adopted operationally. |
| CAPEv2 | Malware detonation and behavioral analysis | Security engineering / legal | Open-source sandbox stack used for defensive analysis. |
| Ubuntu Linux | CAPE host and container base OS | Platform | Azure host image and Node container base. |
| Windows 10 / Windows worker image | Detonation worker | Endpoint / licensing | Requires valid Microsoft licensing and isolation approval. |
| Oracle VirtualBox | Local lab only | Endpoint / legal | Required only for the local nested lab under `infra/cape`. |
| PuTTY/plink | Local lab helper scripts | Endpoint / open-source review | Used by selected Windows-side helper scripts. |
| Lookyloo | Optional URL engine | Security engineering | Client integration only; instance must be organization-controlled. |
| Assemblyline | Optional file/hash engine | Security engineering | Client integration only; instance must be organization-controlled. |
| Microsoft Sentinel / Defender | Optional monitoring/onboarding | SOC / cloud platform | Enabled only when corresponding scripts and Azure settings are used. |

## Repo-Wide Operator Tooling

| Tool | Usage in repo | Required version / source | Approval notes |
| --- | --- | --- | --- |
| Git | Source control, repo checkout, image/lab scripts | Organization-approved Git client | Required for normal repo use. |
| PowerShell | `.ps1` scripts in `scripts/`, `infra/`, and `infra/cape/scripts/` | PowerShell 7+ preferred | Scripts invoke Azure CLI, local files, SSH, and VirtualBox tooling depending on workflow. |
| Azure CLI | `az` deployments, validation, web app deploy, image creation, status checks | Current organization-approved Azure CLI | Required for Azure workflows. |
| Azure CLI Bicep support | `az bicep build` and group deployments | Bundled or installed by Azure CLI | Required for Bicep validation and deployment. |
| SSH client / `ssh-keygen` | CAPE host access and local-lab automation | OpenSSH client | Required for host access and some lab setup scripts. |
| Docker Engine | Local web app container | Organization-approved Docker Engine | Local workflow only. |
| Docker Compose v2 | `docker-compose.local.yml` | Compose v2 | Local workflow only. |

## Azure Platform Services

The Bicep templates use the following Azure resource providers and service families.

| Azure service / provider | Declared resources | Usage |
| --- | --- | --- |
| Microsoft.Network | Virtual networks, subnets, NSGs, NICs, route tables, public IPs, Firewall, Firewall Policy, Bastion, Private DNS | Segmentation between investigation, detonation, management, and optional greenfield services. |
| Microsoft.Compute | Virtual machines and VM scale sets | CAPE host and Windows worker deployments. |
| Microsoft.Insights | Application Insights and autoscale settings | Web app telemetry and optional worker autoscale. |
| Microsoft.Authorization | Role assignments | Optional CAPE Azure machinery service principal permissions. |
| Microsoft.OperationalInsights | Log Analytics workspaces | Optional logging workspace. |
| Microsoft.OperationsManagement | Sentinel solution | Optional Sentinel enablement when Log Analytics is deployed locally. |
| Microsoft.Storage | Storage accounts and blob containers | Evidence storage. |
| Microsoft.KeyVault | Key Vault and secrets | Secret storage for webhook values and sandbox secrets. |
| Microsoft.Web | App Service plans and Linux Web Apps | SOC operator web app hosting. |

Azure approval requirements:

- Subscription/resource-group rights sufficient for deployment, usually Contributor for the target resource group.
- Approval for private detonation subnet design and any egress controls used by the target environment.
- Approval for storing sandbox evidence in the configured storage account.
- Approval for Key Vault use and any secret values passed through environment files.
- Optional approval for Sentinel, Defender, Bastion, Azure Firewall, and Log Analytics depending on deployment mode.

## SOC Web App Runtime

Location: `src/webapp/`.

| Component | Current repo setting | Usage |
| --- | --- | --- |
| Node.js | `engines.node >=20`; App Service parameter defaults to `NODE|24-lts`; Dockerfile uses `node:24-bookworm-slim` | Web server runtime. |
| npm | `npm install`, `npm ci --omit=dev`, App Service build | Package installation and lockfile-based builds. |
| Express | `^5.2.1`, locked to `5.2.1` | HTTP API and static web UI. |
| Helmet | `^8.0.0`, locked to `8.2.0` | HTTP security headers. |
| Multer | `^2.2.0`, locked to `2.2.0` | Multipart upload handling. |
| Nano ID | `^5.1.15`, locked to `5.1.15` | Submission and local mock IDs. |
| Unzipper | `^0.12.5`, locked to `0.12.5` | ZIP upload inspection and child submission extraction. |
| Node built-ins | `fs`, `path`, `crypto`, `fetch` | Local persistence, filesystem paths, mock ID shim, and engine API calls. |

Open-source package approval notes:

- The direct npm dependencies above are the packages intentionally declared in `src/webapp/package.json`.
- Transitive dependencies are governed by `src/webapp/package-lock.json` and should be reviewed using the organization's SBOM/license scanner.
- Final approval should be based on the lockfile state that is deployed, not only the semver ranges in `package.json`.
- The web app has no declared development dependencies.

Known dependency gap:

- `src/webapp/services/mainPlatformClient.js` currently imports `axios`, but `axios` is not declared in `src/webapp/package.json` or locked in `src/webapp/package-lock.json`.
- Approval decision required: either add and approve a pinned `axios` dependency, or refactor that client to use Node's built-in `fetch`.
- Until resolved, any code path that executes `mainPlatformClient.js` may fail under a clean `npm ci` install.

## Web App Data And Network Behavior

| Behavior | Details | Approval consideration |
| --- | --- | --- |
| Local upload intake | Operators can submit files, ZIPs, URLs, hashes, and metadata through the web app. | Treat uploaded content as untrusted malware evidence. |
| Submission persistence | App Service settings use `SUBMISSION_STORE=sqlite` and `SUBMISSIONS_DB_PATH=/home/data/soc-triage/submissions.db`. | The repo references SQLite-style persistence, but no external SQLite npm package is declared. Validate the active persistence implementation before production approval. |
| CAPE API calls | Calls CAPE `/apiv2/tasks/*` endpoints for submission, status, reports, screenshots, PCAPs, dropped files, and deletes. | CAPE endpoint should remain private and reachable only through approved network paths. |
| Evidence proxying | Screenshots, PCAPs, dropped files, and report JSON can be proxied from CAPE to the operator UI. | Evidence can contain sensitive or malicious content. Apply retention and handling rules. |
| SOC export | Optional export via `SOC_WEBHOOK_URL` or `SOC_MONITOR_INGEST_URL`. | Disabled unless configured. Approve destination, auth type, and customer identifiers before enabling. |
| External engine integrations | Optional Lookyloo and Assemblyline clients. | Use only organization-controlled instances. |

## Container And OS Images

| Image / OS | Used by | Current repo reference | Approval notes |
| --- | --- | --- | --- |
| `node:24-bookworm-slim` | Local Docker build for `src/webapp` | `src/webapp/Dockerfile` | Docker Official Image based on Debian Bookworm slim. Approve base image source and patching process. |
| Ubuntu Server Jammy 22.04 LTS Gen2 | Default CAPE host image when no custom image is provided | Bicep image reference `Canonical/0001-com-ubuntu-server-jammy/22_04-lts-gen2/latest` | Marketplace image. Custom golden image may be used instead. |
| Windows 10 22H2 | CAPE worker image | Marketplace fallback `MicrosoftWindowsDesktop/Windows-10/win10-22h2-pro-g2/latest`; current golden image uses `cape-worker-win-v1/1.0.2` | Requires Microsoft licensing, patching, and malware-lab isolation approval. |
| CAPE host golden image | Azure CAPE PoC host | `CAPEGoldImages/cape-host/1.0.2` | Specialized image captured from cleaned live host with CAPE-side browser baseline tooling and custom browser-content signatures. |
| CAPE worker golden image | Azure CAPE PoC worker | `CAPEGoldImages/cape-worker-win-v1/1.0.2` | Specialized private worker image; worker has no public IP in current PoC posture and keeps browser baseline exclusion records under `C:\CAPE`. |

## CAPE And Malware Analysis Tooling

| Tool / package | Usage | Source / install path | Approval notes |
| --- | --- | --- | --- |
| CAPEv2 | Dynamic malware analysis engine | Installed from `https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/installer/cape2.sh` by `infra/cape/scripts/install-cape-host.sh` | Core open-source sandbox dependency. Pinning to a reviewed commit or release is recommended before production use. |
| CAPE agent | Windows worker guest agent | Copied from CAPE host to worker image | Runs inside detonation worker and listens on the configured agent port. |
| CAPE signatures | Behavioral detections | `/opt/CAPEv2/modules/signatures/` on CAPE host | Repo includes `scripts/cape-disable-baseline-sigs.sh` for reducing browser/OS baseline noise. |
| Python 3 / pip | CAPE host and worker support | Ubuntu packages and Windows worker setup | Required by CAPE and worker agent. |
| tcpdump | CAPE host packet capture | Ubuntu package | Captures network evidence; approve retention and handling. |
| VirtualBox | Local lab hypervisor and optional CAPE machinery | Ubuntu package / Oracle VirtualBox on Windows host | Required for local nested lab; Azure PoC worker path is separate. |
| VirtualBox Extension Pack | Optional local lab feature | Installed only when `INSTALL_VBOX_EXT_PACK=1` | Separate license approval may be required. |
| curl / wget / git | CAPE host bootstrap | Ubuntu packages | Used to download installer and supporting code. |

## Optional Analysis Engine Integrations

| Engine | Repo integration | Approval notes |
| --- | --- | --- |
| Local mock engine | Built into `src/webapp`; no external service | Development/dry-run only. |
| CAPE | `src/webapp/engines/capeEngine.js` | Primary dynamic analysis engine for URL/file detonation when configured. |
| Lookyloo | `src/webapp/engines/lookylooEngine.js` | Optional URL analysis engine. Use only approved, organization-controlled Lookyloo instances. |
| Assemblyline | `src/webapp/engines/assemblylineEngine.js` | Optional file/hash triage engine. Use only approved, organization-controlled Assemblyline instances. |

## Local CAPE / VirtualBox Lab

Required only for the local workflow under `infra/cape/`.

| Dependency | Used by | Notes |
| --- | --- | --- |
| Oracle VirtualBox and `VBoxManage` | Windows host VM creation and Ubuntu nested VM management | Required by `create-cape-host-vm.ps1`, `setup-hostonly.ps1`, and related scripts. |
| Ubuntu host VM | Local CAPE host | Hosts CAPE and the nested Windows analysis VM. |
| Windows 10 ISO / guest | Nested analysis worker | Must be licensed and approved for malware analysis. |
| PuTTY `plink.exe` | Windows-to-Ubuntu helper scripts | Used by copy/install/wait helper scripts when present. |
| OpenSSH | Host access and key generation | Used for SSH into Ubuntu host and CAPE host. |

The Azure CAPE PoC path and the local VirtualBox lab path are separate. Approval for local VirtualBox tooling is not required if only the Azure PoC path is used.

## External Services And Secrets

| Setting / service | Purpose | Approval notes |
| --- | --- | --- |
| `CAPE_BASE_URL`, `CAPE_API_KEY` | CAPE API integration | CAPE should be private; API key must be stored and rotated through approved secret handling. |
| `SOC_WEBHOOK_URL`, `SOC_WEBHOOK_TOKEN` | Generic SOC webhook export | Destination and token must be approved before enabling. |
| `SOC_MONITOR_*` | Main SOC monitor export | Destination, auth type, tenant/customer ID, and payload contents must be approved before enabling. |
| Azure Key Vault | Secret storage | Used by web app infrastructure when webhook secrets are supplied. |
| Application Insights | App telemetry | Validate telemetry retention and data classification. |
| Log Analytics / Sentinel | Optional monitoring | Enable only when approved for target subscription/workspace. |
| Microsoft Defender onboarding | Optional endpoint/security onboarding | Requires SOC/platform approval. |

## Evidence, Retention, And Safety Controls

- Treat all uploaded samples, extracted ZIP children, screenshots, PCAPs, reports, dropped files, and CAPE logs as potentially malicious evidence.
- Keep the CAPE worker private-only unless an approved access pattern requires otherwise.
- Do not submit third-party URLs or files without explicit authorization.
- Apply approved evidence retention, chain-of-custody, and purge rules to CAPE storage and web app queue records.
- Ensure detonation subnet egress and DNS behavior match the approved sandbox design.
- Review any live SOC export payload before enabling automatic export.

## Approval Checklist

- [ ] Approve repo-wide tools: Git, PowerShell, Azure CLI, Bicep, OpenSSH.
- [ ] Approve Azure providers/services required for the selected deployment mode.
- [ ] Approve Node.js runtime version and npm lockfile.
- [ ] Generate and review an SBOM from `src/webapp/package-lock.json`.
- [ ] Resolve the undeclared `axios` import before clean-build approval.
- [ ] Approve Docker Engine, Docker Compose, and `node:24-bookworm-slim` if using local container workflow.
- [ ] Approve CAPEv2 source, installation method, update cadence, and license obligations.
- [ ] Pin CAPEv2 installer/source to a reviewed commit or release before production use.
- [ ] Approve Ubuntu and Windows image sources, patching process, and golden-image refresh process.
- [ ] Approve Windows worker licensing and malware-analysis isolation.
- [ ] Approve VirtualBox and optional Extension Pack only if using the local lab.
- [ ] Approve Lookyloo and Assemblyline integrations only if configured.
- [ ] Approve SOC webhook/SOC monitor destinations before enabling export.
- [ ] Approve evidence retention and purge procedures.

## Validation Commands

Run from the repo root unless noted.

```powershell
# Validate web app dependency declaration and lockfile install behavior
cd src/webapp
npm ci --omit=dev
npm ls --omit=dev

# Validate JavaScript syntax
node --check server.js

# Validate Azure Bicep templates
cd ../..
az bicep build --file infra/main.bicep
az bicep build --file infra/webapp/main.bicep

# Validate selected deployment config
./scripts/validate.ps1 -EnvironmentFile ./.env
./scripts/validate-webapp.ps1 -EnvironmentFile ./.env
```

## Approval Artifacts To Attach

- This document: `docs/critical-dependencies.md`.
- `src/webapp/package.json`.
- `src/webapp/package-lock.json`.
- SBOM/license scan output for `src/webapp/package-lock.json`.
- `src/webapp/Dockerfile` if approving container workflow.
- `infra/main.bicep` and `infra/webapp/main.bicep`.
- `infra/cape/gold-images.json`.
- CAPE source/version approval record.
- Azure architecture and data-flow approval record.
