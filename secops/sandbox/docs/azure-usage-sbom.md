# Azure Usage SBOM

This Software Bill of Materials describes the Azure services, marketplace images, deployment tooling, and cloud-facing integrations used by this repo.

Status: draft for cloud platform and security approval.

Generated from repo state on 2026-06-29.

Sources:

- `infra/main.bicep`
- `infra/webapp/main.bicep`
- `infra/cape/gold-images.json`
- `docs/critical-dependencies.md`

Related machine-readable artifact:

- `docs/azure-usage-sbom.cdx.json`

## Scope

This SBOM is repo-derived. It records what the templates and scripts are capable of deploying or integrating with. It is not a live Azure inventory export and does not prove that every optional service is currently deployed.

Included:

- Azure resource providers and resource types declared in Bicep.
- Azure marketplace and custom image references used by the CAPE PoC.
- Azure-hosted web app runtime settings.
- Azure IAM roles created by the templates.
- Azure services touched by deployment and operations scripts.
- Data, secret, and evidence stores created by the templates.

Excluded:

- Submitted malware samples, PCAPs, screenshots, dropped files, reports, and live evidence contents.
- Tenant-wide Azure policies and shared services outside this repo.
- Secrets and environment variable values.
- npm dependency SBOM; use `src/webapp/package-lock.json` for that.

## Deployment Modes

| Mode | Azure usage |
| --- | --- |
| `poc` | Low-cost standalone path. Can deploy VNet, detonation/investigation subnets, CAPE host, optional CAPE worker, evidence storage, Key Vault, and private DNS. Does not require Azure Firewall routing. |
| `integration` | Reuses shared services such as existing firewall next hop and existing Log Analytics workspace. |
| `greenfield` | Adds local Azure Firewall, Bastion, Log Analytics, and Sentinel solution in the sandbox resource group. |

## Azure Resource Provider SBOM

| Provider | Resource types | Required when | Purpose |
| --- | --- | --- | --- |
| `Microsoft.Network` | `networkSecurityGroups`, `virtualNetworks`, `networkInterfaces`, `routeTables`, `virtualNetworks/subnets`, `publicIPAddresses`, `firewallPolicies`, `azureFirewalls`, `bastionHosts`, `privateDnsZones`, `privateDnsZones/virtualNetworkLinks` | Core deployment; Firewall/Bastion/Private DNS are conditional | Network segmentation, private CAPE access, egress routing, optional operator access, and storage private DNS. |
| `Microsoft.Compute` | `virtualMachines`, `virtualMachineScaleSets` | CAPE PoC when `deployCape=true`; worker only when `capeWorkerImageId` is provided | CAPE host and Windows detonation worker. |
| `Microsoft.Insights` | `autoscaleSettings`, `components` | Worker VMSS autoscale; web app telemetry | Optional worker autoscale and Application Insights. |
| `Microsoft.Authorization` | `roleAssignments` | CAPE Azure machinery service principal configured | Optional service-principal access for CAPE Azure machinery. |
| `Microsoft.OperationalInsights` | `workspaces` | `deployLogAnalytics=true` or `greenfield` | Log Analytics workspace. |
| `Microsoft.OperationsManagement` | `solutions` | `deploySentinel=true` with local Log Analytics or `greenfield` | Microsoft Sentinel solution deployment. |
| `Microsoft.Storage` | `storageAccounts`, `storageAccounts/blobServices/containers` | Core deployment | Evidence storage account and `evidence` container. |
| `Microsoft.KeyVault` | `vaults`, `vaults/secrets` | Core deployment; webhook secrets conditional | Secret storage and optional webhook secret references. |
| `Microsoft.Web` | `serverfarms`, `sites` | Web app deployment | Linux App Service Plan and SOC web app. |

## Azure Services And Configuration

| Service | Template source | Key settings | Data classification |
| --- | --- | --- | --- |
| Virtual Network | `infra/main.bicep` | Default `10.80.0.0/16`; `detonation-snet`; `investigation-snet`; optional `AzureFirewallSubnet`; optional `AzureBastionSubnet` | Network/security configuration. |
| Network Security Groups | `infra/main.bicep` | Deny Internet inbound; allow VNet inbound; allow Bastion SSH/RDP from VNet; allow CAPE API from VNet when CAPE is deployed | Network/security configuration. |
| CAPE host VM | `infra/main.bicep` | Default size `Standard_D2s_v3`; Ubuntu image or custom image; two NICs; IP forwarding on guest NIC | Malware-analysis infrastructure. |
| CAPE worker VM | `infra/main.bicep` | Single worker when `capeWorkerDeploymentModel=single`; default size `Standard_D2s_v3`; Windows image/custom SIG image | Malware-analysis infrastructure and potential evidence processing. |
| CAPE worker VMSS | `infra/main.bicep` | Conditional `capeWorkerDeploymentModel=vmss`; manual upgrade policy; optional autoscale | Malware-analysis infrastructure. |
| Route tables | `infra/main.bicep` | Detonation default route via CAPE host in PoC; default route via firewall in non-PoC modes | Network/security configuration. |
| Azure Firewall | `infra/main.bicep` | Conditional greenfield; Standard tier; threat intelligence alert mode | Network/security control. |
| Azure Bastion | `infra/main.bicep` | Conditional; Standard public IP; browser-based operator access path if deployed | Administrative access path. |
| Log Analytics | `infra/main.bicep` | Conditional; `PerGB2018`; default retention 90 days; resource-permission log access | Operational logs. |
| Microsoft Sentinel | `infra/main.bicep` | Conditional `SecurityInsights` solution | SOC/security monitoring. |
| Evidence Storage | `infra/main.bicep` | `StorageV2`; `Standard_LRS`; HTTPS only; TLS 1.2 minimum; public blob access disabled; `evidence` container private | Malware-analysis evidence. |
| Key Vault | `infra/main.bicep`, `infra/webapp/main.bicep` | Standard SKU; RBAC authorization; public network access enabled in template | Secrets. |
| Private DNS | `infra/main.bicep` | `privatelink.blob.<storage suffix>` linked to VNet | Network/storage name resolution. |
| App Service Plan | `infra/webapp/main.bicep` | Linux plan; default SKU `B1`/Basic | Web app hosting. |
| Linux Web App | `infra/webapp/main.bicep` | HTTPS only; FTPS disabled; TLS 1.2 minimum; managed identity; `NODE|24-lts`; port 8080 | SOC operator app and submission metadata. |
| Application Insights | `infra/webapp/main.bicep` | Web application telemetry | Application telemetry. |

## Azure Image SBOM

| Image | Source | Current reference | Usage | Approval notes |
| --- | --- | --- | --- | --- |
| CAPE host custom image | Azure Compute Gallery | `CAPEGoldImages/cape-host/1.0.2` | Current clean CAPE host image | Specialized Linux image captured from cleaned live CAPE host with CAPE-side browser baseline tooling and custom browser-content signatures. |
| CAPE worker custom image | Azure Compute Gallery | `CAPEGoldImages/cape-worker-win-v1/1.0.2` | Current clean worker image | Specialized Windows image; Hyper-V generation V1; worker has no public IP in current PoC posture and keeps browser baseline exclusion records under `C:\CAPE`. |
| Ubuntu marketplace image | Azure Marketplace | `Canonical:0001-com-ubuntu-server-jammy:22_04-lts-gen2:latest` | CAPE host fallback and host-image build source | Pin exact version for production approval. |
| Windows marketplace image | Azure Marketplace | `MicrosoftWindowsDesktop:Windows-10:win10-22h2-pro-g2:latest` | CAPE worker fallback when custom image not supplied | Requires Microsoft licensing and production pinning if used. |

## IAM And Access SBOM

| Access item | Source | Scope | Role / permission |
| --- | --- | --- | --- |
| Deployment identity | Scripts and Bicep deployment | Target resource group | Requires rights sufficient to create listed resources, typically Contributor. |
| CAPE machinery service principal | `infra/main.bicep` | Resource group | Optional Contributor role assignment, role definition `b24988ac-6180-42a0-ab88-20f7382dd24c`. |
| CAPE machinery VNet reader | `infra/main.bicep` | VNet | Optional Reader role assignment, role definition `acdd72a7-3385-48ef-bd42-f606fba81ae7`. |
| Web app managed identity | `infra/webapp/main.bicep` | Web App | System-assigned identity enabled. No downstream role assignment is declared in this template. |
| Key Vault secret references | `infra/webapp/main.bicep` | Web App app settings | Optional `SOC_WEBHOOK_URL` and `SOC_WEBHOOK_TOKEN` are referenced through Key Vault secret URIs when supplied. |

## Data Stores And Evidence SBOM

| Store | Source | Contents | Controls in template |
| --- | --- | --- | --- |
| Evidence storage account | `infra/main.bicep` | Analysis evidence, artifacts, and supporting storage | HTTPS only, TLS 1.2 minimum, public blob access disabled. |
| Evidence blob container | `infra/main.bicep` | Evidence blobs | Container public access set to `None`. |
| Key Vault | `infra/main.bicep`, `infra/webapp/main.bicep` | Secrets and optional webhook credentials | RBAC authorization enabled. |
| App Service filesystem | `infra/webapp/main.bicep` | SQLite submission DB path `/home/data/soc-triage/submissions.db` when configured | App Service storage enabled; retention and backup policy are not declared in this repo. |
| Log Analytics | `infra/main.bicep` | Azure logs and optional Sentinel data | Conditional; default retention 90 days. |
| Application Insights | `infra/webapp/main.bicep` | Application telemetry | Retention and sampling are not customized in this repo. |

## Scripted Azure Tooling SBOM

| Tool / command family | Used by | Purpose |
| --- | --- | --- |
| Azure CLI `az account`, `az group`, `az deployment`, `az bicep` | Deploy and validate scripts | Select subscription, create resource groups, build Bicep, run what-if/deploy. |
| Azure CLI `az webapp` | Web app deploy scripts | Deploy web app code and configure App Service. |
| Azure CLI `az sig`, `az image`, `az vm` | CAPE image scripts | Build and publish Azure Compute Gallery images. |
| Azure PowerShell `Get-Az*`, `Stop-AzVM` | Status/startup helper scripts | Inspect and operate live Azure resources. |
| Azure CLI `az monitor log-analytics query` | Evidence collection script | Query Log Analytics for investigation evidence. |
| Azure CLI `az security` | Defender placeholder script | Planned Defender plan enablement; not fully implemented. |

## Cost SBOM

Pricing basis:

- Currency: GBP.
- Region used for estimate: West Europe.
- Price source: Azure Retail Prices API queried on 2026-06-29.
- Monthly estimate uses 730 hours/month.
- Prices are public retail estimates only. Enterprise Agreement, MCA, reserved instances, Azure Hybrid Benefit, free grants, regional changes, taxes, and discounts are not included.
- The live bill can differ because storage, logs, bandwidth, snapshots, image versions, App Service build behavior, and VM disk sizes are usage-based.

### Cost Scenarios

| Scenario | Included always-on resources | Estimated monthly compute/platform cost | Notes |
| --- | --- | --- | --- |
| Minimal web app only | Linux App Service B1 | ~GBP 9.78/month | Does not include storage transactions, telemetry ingestion, or custom domain/cert costs. |
| CAPE PoC current sizing 24x7 | 1 Linux `Standard_D2s_v3` CAPE host, 1 Windows `Standard_D2s_v3` worker, Linux App Service B1 | ~GBP 190.38/month before disks/storage/logs | Matches the live VM size confirmed in Azure. |
| CAPE PoC stopped outside testing | App Service B1 plus storage/disks for deallocated VMs | ~GBP 9.78/month plus managed disks/storage | Deallocated VMs stop compute charges, but managed disks, storage, Key Vault operations, and telemetry can continue billing. |
| Greenfield with Azure Firewall | CAPE PoC running 24x7 plus Azure Firewall Standard deployment | ~GBP 864.98/month before disks/storage/logs/data processed | Firewall is the biggest optional fixed-cost item. Standard data processed and capacity unit charges can add more. |
| Greenfield with Bastion only | CAPE PoC running 24x7 plus Azure Bastion Basic gateway | ~GBP 288.35/month before disks/storage/logs/data transfer | Bastion is optional and only needed if approved browser-based SSH/RDP access is required. |
| Full greenfield estimate | CAPE PoC running 24x7 plus Azure Firewall Standard and Bastion Basic | ~GBP 968.35/month before disks/storage/logs/data processed | Use this as a rough approval ceiling for always-on optional platform services. |

### Unit Cost Drivers

| Resource | Repo default / condition | Retail unit cost observed | Monthly estimate | Cost control |
| --- | --- | --- | --- | --- |
| CAPE host VM compute | Linux `Standard_D2s_v3` | GBP 0.0894/hour | GBP 65.26/month if running 24x7 | Stop/deallocate when not testing. |
| CAPE worker VM compute | Windows `Standard_D2s_v3` | GBP 0.1580/hour | GBP 115.34/month if running 24x7 | Keep private and deallocate when idle. |
| SOC web app App Service Plan | Linux Basic B1 | GBP 0.0134/hour | GBP 9.78/month | Scale down or stop if not needed. |
| Azure Bastion | Optional; template does not set SKU explicitly | Basic gateway GBP 0.1416/hour | GBP 103.37/month | Deploy only if approved interactive access is required. |
| Azure Firewall | Optional greenfield; Standard tier in template | Standard deployment GBP 0.9315/hour | GBP 680.00/month before data/capacity charges | Prefer integration with existing firewall or PoC mode if acceptable. |
| Azure Firewall data processed | Optional greenfield | Standard data processed GBP 0.0119/GB | Usage based | Control sandbox egress volume. |
| Azure Firewall capacity unit | Optional greenfield | Standard capacity unit GBP 0.0522/hour | Usage based / configuration dependent | Confirm expected capacity units before approval. |
| Evidence blob storage | `StorageV2`, Standard LRS | Hot LRS data stored examples around GBP 0.0134-0.0146/GB-month | Usage based | Add lifecycle rules and purge old evidence. |
| Managed OS disks | Premium LRS for CAPE host/worker OS disks | P10 LRS example GBP 16.1556/month per disk, plus disk mount example GBP 0.8816/month | Depends on actual disk tier/size | Confirm actual disk SKU after deployment; delete stale disks/images. |
| Key Vault | Standard SKU | Standard advanced key operations GBP 0.1118/10K; other operation classes vary | Usually low for this PoC | Keep operation volume low; avoid unnecessary polling. |
| Log Analytics | Optional | Usage based ingestion/retention | Usage based | Keep disabled in PoC unless required; tune diagnostics. |
| Application Insights | Web app telemetry | Usage based ingestion/retention | Usage based | Set sampling/retention if enabled at volume. |
| Microsoft Sentinel | Optional on Log Analytics | Usage based, usually driven by ingestion | Usage based | Confirm with SOC pricing model before enabling. |
| Bandwidth / data transfer | CAPE downloads, evidence transfer, Bastion, web app egress | Usage based | Usage based | Keep evidence private and minimize outbound transfer. |
| Azure Compute Gallery image versions | CAPE host/worker golden images | Storage/replication usage based | Usage based | Retain only approved image versions. |

### Cost Approval Notes

- The current low-cost PoC should avoid Azure Firewall, Bastion, Log Analytics, and Sentinel unless they are explicitly required for the approval test.
- CAPE host and worker compute dominate the PoC cost when left running; deallocation is the main cost control.
- The Azure Firewall Standard fixed hourly charge can exceed the rest of the PoC combined.
- Evidence retention can become material if PCAPs, screenshots, dropped files, and full reports are kept indefinitely.
- For a formal budget, export this SBOM into Azure Pricing Calculator and replace the estimates with the organization's actual agreement pricing.

## External Integrations With Azure Boundary Impact

| Integration | Azure touchpoint | Approval note |
| --- | --- | --- |
| CAPE API | Web app to CAPE host private IP and API port | Keep private to VNet-approved paths. |
| SOC webhook / SOC monitor | Web App outbound HTTPS/API call | Disabled unless app settings are supplied; destination must be approved. |
| Microsoft Sentinel | Log Analytics workspace solution | Optional, only deployed when enabled. |
| Microsoft Defender | Placeholder script only | Requires separate implementation and approval. |
| Azure Bastion handoff | Optional VNet Bastion | UI placeholder exists; real browser/RDP session wiring is not implemented in the app. |

## Open Approval Items

- Pin marketplace images to reviewed versions before production use; current fallback references use `latest`.
- Decide whether `integration` and `greenfield` modes will reuse shared firewall/logging services or deploy local ones.
- Confirm Key Vault public network access posture is acceptable or replace with private endpoint/network restrictions.
- Confirm App Service storage retention/backup requirements for `/home/data/soc-triage/submissions.db`.
- Confirm evidence storage retention, lifecycle, purge, and chain-of-custody requirements.
- Confirm whether CAPE Azure machinery service principal role assignments are needed; remove if not required.
- Confirm whether Azure Firewall, Bastion, Sentinel, and Log Analytics are in scope for the approval package.
- Resolve the web app dependency gap documented in `docs/critical-dependencies.md` before clean-build approval.
