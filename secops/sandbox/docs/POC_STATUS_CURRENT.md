# Azure CAPE PoC - Current Status

**Last updated:** 2026-06-29  
**Status:** Operational. CAPE host, private Windows worker, and SOC web app have been validated with end-to-end file and URL submissions.

## Live Resources

| Component | Current state |
| --- | --- |
| CAPE host | `capepoc001-cape-host`, running |
| CAPE host public IP | `20.16.112.196` for operator SSH/admin access |
| CAPE API path | `http://10.80.20.4:8000` from the private Azure network |
| CAPE guest path | `10.80.10.4:8000` from the CAPE host to the worker agent |
| Worker | `capepoc001-cape-worker-01`, running, private-only |
| Worker private IP | `10.80.10.4` |
| Worker public IP | Removed. Access is via CAPE host/private VNet only. |
| SOC web app | `soc-westeurope-001-soc-web` |
| SOC web URL | `https://soc-westeurope-001-soc-web.azurewebsites.net` |
| Web app store | `/home/data/soc-triage/submissions.json` derived from `SUBMISSIONS_DB_PATH` or `WEBAPP_SUBMISSIONS_DB_PATH` |

## Validated Behavior

- File submissions route to CAPE and produce CAPE task records, reports, and evidence references.
- URL submissions route to CAPE with the `chrome` package.
- HTML/HTM files are submitted to CAPE with the `chrome` package.
- ZIP uploads are extracted by the web app and each safe entry is submitted as a child queue item.
- Queue delete attempts backend cleanup before removing the queue item.
- ZIP parent delete cascades to child items and their backend CAPE tasks.
- CAPE worker resets after analysis and returns to agent status `init`.
- Worker public IP has been removed; direct public SSH/RDP is intentionally unavailable.
- CAPE task IDs are monotonic. Deleting tasks removes task rows/evidence, but does not reset `tasks_id_seq`.

## Latest End-to-End Test Results

### EICAR File Test

- Submission type: file upload, `eicar.com`
- CAPE task: `1`
- CAPE status: `reported`
- CAPE identified type: `EICAR virus test files`
- SHA256: `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`
- Result: CAPE completed analysis and produced PCAP/dropped-file evidence references. EICAR is safe test content and did not trigger behavioral CAPE signatures.

### AMTSO URL Test

- URL: `https://www.amtso.org/check-desktop-phishing-page/`
- Submission type: URL with CAPE `chrome` package
- CAPE task observed in the documented run: `4`
- CAPE status: `reported`
- Normalized verdict after tuning: `suspicious`
- Normalized confidence: `30`
- Malscore: `3`
- Summary: only low-signal browser/network behavior was observed after baseline filtering.
- Filtered signal: `network_icmp`
- Baseline signals filtered included Chrome process/network startup noise such as `stealth_network` and `creates_suspended_process`.
- Evidence: screenshots, screenshot zip, PCAP, and dropped-files zip.

Screenshots from the validated frontend run:

- [Dashboard with AMTSO result](assets/soc-web-dashboard-with-amtso.png)
- [AMTSO filtered-signal details](assets/soc-web-amtso-filtered-details.png)
- [Mobile layout](assets/soc-web-mobile.png)
- [New submission form](assets/soc-web-new-submission-advanced.png)

## Tuning Notes

The AMTSO run originally looked overly severe because `network_icmp` survived baseline filtering and CAPE produced a high raw score on one run. The web app now treats `network_icmp` as a low-signal browser/network indicator for Chrome URL analyses.

Current normalization rule:

- If real content-sourced signatures remain, CAPE can still return `malicious`.
- If the only surviving signal is low-signal browser/network behavior, verdict is capped at `suspicious`.
- Raw CAPE `malscore` remains visible for transparency.
- Low-signal and baseline signatures are shown under `Filtered Signals` instead of the primary `Signatures` section.

## Operator Checks

Health:

```powershell
Invoke-RestMethod https://soc-westeurope-001-soc-web.azurewebsites.net/api/health
```

Engine status:

```powershell
Invoke-RestMethod https://soc-westeurope-001-soc-web.azurewebsites.net/api/engines/status
```

CAPE task list from the CAPE host:

```bash
curl http://127.0.0.1:8000/apiv2/tasks/list/
```

Worker agent from the CAPE host:

```bash
curl http://10.80.10.4:8000/status
```

Expected idle worker response:

```json
{"message":"Analysis status","status":"init","description":""}
```

## Known Operational Notes

- Do not interpret CAPE task ID numbers as active task count. Use task list/count instead.
- If a queue record is removed after an App Service restart/deploy, check CAPE directly for orphaned tasks and purge them with `/apiv2/tasks/delete/<id>/<status>/`.
- If CAPE says a task is already absent, frontend cleanup should treat that as already cleaned.
- App Service deployments should keep dependencies available. If startup fails with `Cannot find module 'express'`, run `npm install --omit=dev` in `/home/site/wwwroot` through Kudu or deploy a package with dependencies included.
