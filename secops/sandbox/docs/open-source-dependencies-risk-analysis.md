# Open-Source Dependencies And Risk Analysis

Status: draft for AppSec, open-source review, cloud platform, SOC, legal, and procurement approval.

Generated from repo state on 2026-06-29.

Related artifacts:

- `docs/critical-dependencies.md`
- `docs/azure-usage-sbom.md`
- `docs/azure-usage-sbom.cdx.json`
- `docs/azure-usage-sbom.docx`
- `src/webapp/package.json`
- `src/webapp/package-lock.json`
- `infra/cape/gold-images.json`

## Executive Summary

The Azure Cyber Sandbox PoC uses a small Node.js web application, Azure infrastructure-as-code, CAPEv2 malware analysis tooling, and optional analysis integrations for Lookyloo and Assemblyline. The highest-risk open-source dependency is not an npm library; it is the CAPE malware-analysis stack and the surrounding sandbox evidence workflow, because it intentionally handles untrusted files, URLs, screenshots, PCAPs, dropped files, and analysis reports.

Current direct npm dependency posture:

- Direct runtime npm dependencies: 5.
- Locked production dependency graph: 104 transitive package entries in `package-lock.json`.
- Declared dev dependencies: none.
- `npm audit --omit=dev` result on 2026-06-29: 0 info, 0 low, 0 moderate, 0 high, 0 critical vulnerabilities.
- All 5 direct npm dependencies reported MIT license metadata through `npm view` on 2026-06-29.

Main approval blockers / decisions:

- Resolve the undeclared `axios` import in `src/webapp/services/mainPlatformClient.js`.
- Pin CAPEv2 installer/source to an approved release or commit instead of pulling `master`.
- Confirm evidence retention, purge, and chain-of-custody controls.
- Approve Windows worker licensing and private malware-lab isolation.
- Decide whether optional local VirtualBox tooling, Lookyloo, Assemblyline, Sentinel, Defender, Bastion, and Azure Firewall are in scope.

## System Context

The repo supports three main operating paths:

| Path | Purpose | Open-source exposure |
| --- | --- | --- |
| SOC web app | Operator intake, queue, routing, evidence display, and SOC export | Node.js, npm packages, Node runtime, optional Docker base image. |
| Azure CAPE PoC | CAPE host, Windows worker, golden images, private detonation path | CAPEv2, Ubuntu packages, Python, tcpdump, OpenSSH, Windows worker software. |
| Local CAPE lab | Local VirtualBox-based test environment | Oracle VirtualBox, PuTTY/plink, Ubuntu, Windows 10 guest, CAPEv2. |

## Open-Source Inventory

### Direct npm Runtime Dependencies

Location: `src/webapp/package.json`.

| Package | Requested range | Locked version | License reported by npm | Usage | Risk rating |
| --- | --- | --- | --- | --- | --- |
| `express` | `^5.2.1` | `5.2.1` | MIT | HTTP API, routing, static UI serving. | Medium |
| `helmet` | `^8.0.0` | `8.2.0` | MIT | HTTP security headers. | Low |
| `multer` | `^2.2.0` | `2.2.0` | MIT | Multipart upload handling. | High |
| `nanoid` | `^5.1.15` | `5.1.15` | MIT | Submission IDs and local mock IDs. | Low |
| `unzipper` | `^0.12.5` | `0.12.5` | MIT | ZIP upload inspection and child submission extraction. | High |

Notes:

- License values above were checked with `npm view <package>@<version> license --json` on 2026-06-29.
- Final approval should still rely on the locked dependency graph and the organization's license/SBOM scanner.
- `package-lock.json` is the approval source of truth for transitive npm packages.

### npm Dependency Graph

| Item | Current value |
| --- | --- |
| Lockfile | `src/webapp/package-lock.json` |
| Direct runtime packages | 5 |
| Locked production dependency entries | 104 |
| Declared dev dependencies | 0 |
| Install command in Dockerfile | `npm ci --omit=dev` |
| Audit command run | `npm audit --omit=dev --json` |
| Audit result | 0 known vulnerabilities at time of check |

Risk notes:

- `npm audit` is point-in-time and registry-dependent.
- It does not prove package safety, maintainer trust, license compatibility, or absence of malicious code.
- The approval package should include an SBOM/license scan generated from `package-lock.json`.

### Runtime, Container, And OS Components

| Component | Source / repo reference | Usage | Risk rating | Notes |
| --- | --- | --- | --- | --- |
| Node.js | `engines.node >=20`, App Service `NODE|24-lts` | Web app runtime | Medium | Runtime patching and support lifecycle must be tracked. |
| npm | Local install, App Service build, Docker build | Package installation | Medium | Must use lockfile installs for reproducibility. |
| `node:24-bookworm-slim` | `src/webapp/Dockerfile` | Local container build | Medium | Base image needs vulnerability scanning and patch cadence. |
| Debian Bookworm slim | Docker base image layer | Container OS | Medium | Govern through container image scanning. |
| Ubuntu Jammy 22.04 LTS Gen2 | Azure marketplace fallback for CAPE host | CAPE host OS | Medium | Pin exact marketplace version for production. |
| Windows 10 22H2 | Azure marketplace fallback and custom worker image lineage | CAPE worker | High | Requires licensing, patching, EDR policy decision, and malware-lab isolation. |

### CAPE And Analysis Tooling

| Component | Source / repo reference | Usage | Risk rating | Approval notes |
| --- | --- | --- | --- | --- |
| CAPEv2 | `infra/cape/scripts/install-cape-host.sh`, cloud-init helper | Dynamic malware analysis engine | Critical | Pulls installer from GitHub `master` by default; must pin reviewed release/commit. |
| CAPE installer script | `https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/installer/cape2.sh` | CAPE bootstrap | Critical | Direct remote script execution risk. Mirror or pin before production. |
| CAPE agent | Copied from CAPE host to Windows worker | Guest analysis agent | High | Runs on detonation worker and accepts control traffic. |
| CAPE signatures | `/opt/CAPEv2/modules/signatures/` | Behavioral detection | Medium | Signature changes can alter verdicts and false positives. |
| Python 3 / pip | Ubuntu packages and Windows worker setup | CAPE support | Medium | Package provenance and pip dependencies must be reviewed on image refresh. |
| tcpdump | Ubuntu package | PCAP capture | Medium | Captures sensitive network evidence. |
| curl / wget / git | Ubuntu packages | Bootstrap and source retrieval | Medium | Restrict outbound downloads in approved builds. |
| Chrome | Windows worker image metadata | URL/browser analysis | High | Browser must be patched and treated as high-exposure software. |
| Pillow 12.2.0 | Windows worker image metadata | CAPE/agent image handling | Medium | Include in worker image SBOM during refresh. |

### Local Lab Tooling

| Component | Usage | Risk rating | Approval notes |
| --- | --- | --- | --- |
| Oracle VirtualBox | Local CAPE host and nested Windows guest lab | High | Local-only; separate license/security review needed. |
| VirtualBox Extension Pack | Optional local lab feature | High | Separate license approval may be required; not installed by default. |
| PuTTY/plink | Windows helper scripts for local lab automation | Medium | Approve binary source and version if local lab is used. |
| OpenSSH client/server | Host access and automation | Medium | Key management and allowed access paths must be approved. |
| Windows 10 ISO / guest | Local nested analysis worker | High | Requires licensing and malware-lab isolation approval. |

### Optional Engine Integrations

| Integration | Current repo state | Risk rating | Approval notes |
| --- | --- | --- | --- |
| Local mock engine | Built into repo, no external service | Low | Safe development fallback. |
| CAPE engine | Implemented and configured through `CAPE_ENABLED`, `CAPE_BASE_URL`, `CAPE_API_KEY` | Critical | Primary detonation path; must stay private. |
| Lookyloo | Adapter scaffold with TODOs for target API confirmation | High | Use only organization-controlled instances; do not expose analyst links directly. |
| Assemblyline | Adapter scaffold with TODOs for target API confirmation | High | Use only organization-controlled instances; approve service-side analyzers separately. |
| SOC webhook / SOC monitor | Optional outbound export | Medium | Approve destination, authentication, payload contents, and customer identifiers. |

## Dependency Risk Register

| ID | Risk | Components | Impact | Likelihood | Rating | Required mitigation |
| --- | --- | --- | --- | --- | --- | --- |
| OSS-001 | Remote CAPE installer is pulled from GitHub `master` | CAPEv2 installer | Supply-chain compromise or unexpected upstream change | Medium | Critical | Pin to reviewed commit/release, mirror internally, verify checksum before execution. |
| OSS-002 | Malware evidence is handled and rendered in operator UI | CAPE, web app, evidence proxy | Sensitive or malicious content exposure | High | Critical | Keep evidence private, apply retention, avoid inline execution, enforce safe content types, purge backend tasks. |
| OSS-003 | File upload and ZIP parsing attack surface | `multer`, `unzipper`, Express routes | DoS, zip bombs, parser bugs, memory pressure | Medium | High | Keep 50 MB limit, scan nested ZIP behavior, reject path traversal, cap extracted entries and total size. |
| OSS-004 | Windows worker runs untrusted samples/URLs | CAPE worker, Chrome, CAPE agent | Escape, credential theft, lateral movement | Medium | Critical | Private subnet, no public IP, least privilege, reset/golden image process, outbound controls, monitoring. |
| OSS-005 | npm transitive supply-chain risk | 104 locked package entries | Malicious or vulnerable package reaches app | Medium | High | Use `npm ci`, lockfile review, SBOM scan, audit in CI, dependency update process. |
| OSS-006 | Undeclared `axios` import | `mainPlatformClient.js` | Clean install failure on SOC export path | High | High | Add pinned/approved `axios` or refactor to built-in `fetch`. |
| OSS-007 | Container base image vulnerabilities | `node:24-bookworm-slim` | Known CVEs in runtime/container image | Medium | Medium | Scan image, rebuild regularly, pin digest for production. |
| OSS-008 | Optional local VirtualBox lab changes host security posture | VirtualBox, Hyper-V/VBS scripts | Weakens host controls or breaks protected workloads | Medium | High | Keep local lab optional; require endpoint approval before disabling Hyper-V/VBS. |
| OSS-009 | Lookyloo/Assemblyline API contracts are incomplete | Optional adapters | Misrouting, failed submissions, data leakage | Medium | Medium | Keep disabled until target instances and API versions are approved/tested. |
| OSS-010 | Secrets in app settings or env files | CAPE API key, SOC tokens, worker admin password | Credential leakage | Medium | High | Use Key Vault, avoid committing real secrets, rotate credentials, restrict access. |
| OSS-011 | Evidence and telemetry retention costs and privacy | Storage, App Service filesystem, Log Analytics, App Insights | Data retention breach or unexpected costs | Medium | Medium | Define lifecycle rules, retention, backup, purge, and access review. |

## Component-Level Risk Analysis

### Express

Risk rating: Medium.

Reasoning:

- Exposes the HTTP API and static UI.
- Handles submission, status, evidence proxy, cleanup, and SOC export routes.

Controls:

- Helmet is enabled.
- JSON body limit is set.
- Upload handling is separated through Multer.
- App Service config uses HTTPS only and TLS 1.2 minimum.

Required approval actions:

- Keep Express patched.
- Include route-level security tests for upload, delete, evidence proxy, and export paths.

### Helmet

Risk rating: Low.

Reasoning:

- Adds HTTP security headers and reduces browser-side exposure.

Controls:

- Used early in `server.js`.

Required approval actions:

- Review Content Security Policy and frame/connect allowances before production.

### Multer

Risk rating: High.

Reasoning:

- Handles untrusted multipart uploads.
- Uses memory storage.
- Current upload limit is 50 MB.

Controls:

- Upload size is capped.
- Samples are routed to analysis engines rather than executed by the web app.

Required approval actions:

- Confirm memory limits are acceptable for App Service SKU.
- Add file count and content-type handling tests if broadening upload support.

### Unzipper

Risk rating: High.

Reasoning:

- Parses attacker-controlled ZIP files.
- ZIPs can contain path traversal, nested archives, large entry counts, and compression bombs.

Controls:

- ZIP child extraction is handled in app logic and routed as child submissions.

Required approval actions:

- Enforce max extracted entries, max uncompressed size, path normalization, and nested archive policy.
- Add regression tests for malicious ZIP shapes.

### Nano ID

Risk rating: Low.

Reasoning:

- Used for identifiers only.

Controls:

- No security decision should depend solely on obscurity of IDs.

Required approval actions:

- Keep using server-side authorization/access checks if authentication is later added.

### CAPEv2

Risk rating: Critical.

Reasoning:

- CAPE is the core malware detonation platform.
- It consumes untrusted files and URLs by design.
- Current installer source is a GitHub `master` raw script unless overridden.

Controls:

- CAPE worker is private-only in the current PoC posture.
- Golden images record clean host and worker versions.
- The web app purges CAPE backend tasks before deleting queue records.
- CAPE browser baseline signatures are filtered to reduce false positives.

Required approval actions:

- Pin and checksum CAPE installer/source.
- Document CAPE update cadence and rollback path.
- Keep CAPE API private.
- Validate worker reset and image refresh process after test runs.

### Docker Base Image

Risk rating: Medium.

Reasoning:

- `node:24-bookworm-slim` is used for local container workflow.
- Container base images can accumulate OS CVEs.

Controls:

- `npm ci --omit=dev` is used in Dockerfile.

Required approval actions:

- Pin image digest before production container use.
- Run container scanning as part of approval.

### VirtualBox Local Lab

Risk rating: High.

Reasoning:

- Local lab can require nested virtualization and host security posture changes.
- Optional scripts can disable Hyper-V/VBS blockers for nested virtualization.

Controls:

- Local lab is separate from Azure PoC path.
- Extension Pack is not installed unless explicitly requested.

Required approval actions:

- Approve only if local lab is needed.
- Do not require VirtualBox approval for Azure-only PoC deployment.

## Data And Privacy Risk Analysis

| Data type | Where it appears | Risk | Controls required |
| --- | --- | --- | --- |
| Uploaded files | Web app memory, CAPE task storage | Malware, sensitive content, evidence exposure | Size limits, private storage, retention, purge. |
| URLs | Web app queue, CAPE browser package | Third-party interaction, privacy, malicious content | Authorization to test, browser isolation, logging controls. |
| Screenshots | CAPE evidence, web UI proxy | Sensitive page/content capture | Access control, retention, download controls. |
| PCAPs | CAPE evidence | Credentials/tokens/network metadata | Treat as sensitive evidence, restrict download. |
| Dropped files | CAPE evidence | Malware artifacts | Do not execute outside sandbox, controlled download. |
| Reports/signatures | CAPE report JSON | Security intelligence and false positives | Preserve full report for audit, label low-signal indicators. |
| Secrets | Env files, Key Vault, app settings | Credential leakage | Key Vault, rotation, no committed real secrets. |

## Security Controls Already Present

- CAPE worker has no public IP in the documented current PoC posture.
- Web app uses Helmet.
- App Service template enforces HTTPS only, FTPS disabled, and TLS 1.2 minimum.
- Evidence storage template disables public blob access and requires HTTPS/TLS 1.2.
- Upload size is capped at 50 MB.
- Engine routing falls back to local mock engine when external engines are not configured.
- CAPE API key is not exposed through engine status output.
- CAPE task cleanup is attempted before web app queue deletion.
- Smaller VM defaults are documented with a validation warning because performance may affect analysis fidelity.

## Required Additional Controls Before Production

- Add authentication and authorization to the SOC web app if it is exposed beyond a controlled operator network.
- Resolve undeclared `axios` dependency or remove it.
- Generate formal SBOMs for npm packages and container images.
- Pin Node container base image digest.
- Pin CAPEv2 installer/source and verify checksum.
- Define sample submission authorization policy.
- Define evidence retention, lifecycle, purge, and chain-of-custody.
- Define dependency patching SLA and owner.
- Define worker golden-image refresh cadence.
- Confirm Defender/EDR posture on worker images so it does not invalidate detonation results.

## Approval Matrix

| Area | Owner | Decision required |
| --- | --- | --- |
| npm dependencies | AppSec / open-source review | Approve direct and transitive lockfile packages. |
| CAPEv2 | Security engineering / legal | Approve source, license, install method, and update process. |
| Windows worker | Endpoint / licensing | Approve Windows licensing, patching, and isolation posture. |
| Azure services | Cloud platform | Approve deployed service families and cost model. |
| Evidence handling | SOC / legal / privacy | Approve retention, access, and purge controls. |
| Local VirtualBox lab | Endpoint / legal | Approve only if local lab is needed. |
| Optional engines | Security engineering | Approve Lookyloo and Assemblyline instances before enabling. |
| SOC export | SOC platform owner | Approve destination, payload, and auth mechanism. |

## Approval Checklist

- [ ] Review `src/webapp/package-lock.json` with an approved SBOM/license scanner.
- [ ] Attach `npm audit --omit=dev --json` output to the approval record.
- [ ] Resolve `axios` import gap.
- [ ] Approve or reject CAPEv2 use.
- [ ] Pin CAPEv2 installer/source to approved commit or release.
- [ ] Approve CAPE host and worker golden images.
- [ ] Approve Windows worker licensing and isolation.
- [ ] Approve evidence retention and purge process.
- [ ] Approve web app exposure model and authentication plan.
- [ ] Approve or exclude local VirtualBox lab tooling.
- [ ] Approve or exclude Lookyloo and Assemblyline integrations.
- [ ] Approve SOC export destinations and payloads.

## Validation Evidence

Commands run on 2026-06-29:

```powershell
cd src/webapp
npm view express@5.2.1 license --json
npm view helmet@8.2.0 license --json
npm view multer@2.2.0 license --json
npm view nanoid@5.1.15 license --json
npm view unzipper@0.12.5 license --json
npm audit --omit=dev --json
```

Observed results:

- Direct package license metadata returned `MIT` for `express`, `helmet`, `multer`, `nanoid`, and `unzipper`.
- `npm audit --omit=dev` reported zero known vulnerabilities.
- Lockfile reported 104 package entries under `node_modules/`.

## Residual Risk Statement

This PoC can be approved for controlled defensive testing if the required controls are implemented and the environment remains isolated. The residual risk remains higher than a normal web application because the system intentionally processes malware, suspicious URLs, network captures, and dropped files. The main residual risks are supply-chain drift in CAPEv2, untrusted archive parsing, and evidence exposure.
