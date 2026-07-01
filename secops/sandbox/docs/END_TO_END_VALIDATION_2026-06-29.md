# End-to-End Validation - 2026-06-29

This note records the validated CAPE/SOC web app behavior after the worker was made private-only and the CAPE URL verdict tuning was applied.

## Environment

- SOC web app: `https://soc-westeurope-001-soc-web.azurewebsites.net`
- CAPE host: `capepoc001-cape-host`
- Worker: `capepoc001-cape-worker-01`
- Worker network posture: private-only, no public IP
- Worker agent: `http://10.80.10.4:8000/status` from CAPE host

## File Test

Safe payload: EICAR anti-malware test string.

Observed result:

- CAPE accepted the file submission.
- CAPE identified the file as `EICAR virus test files`.
- CAPE completed the report and returned evidence references.
- Worker reset after the run and returned to agent state `init`.

The EICAR run validates upload, CAPE task creation, worker execution, report generation, evidence references, and worker reset. It is not expected to behave like live malware in CAPE behavioral scoring.

## URL Test

Safe URL: `https://www.amtso.org/check-desktop-phishing-page/`

Observed result after tuning:

- CAPE opened the URL with the `chrome` package.
- CAPE completed the report.
- Screenshots and PCAP evidence were available.
- The web app normalized the result as `suspicious`, not `malicious`, when only low-signal browser/network behavior survived filtering.
- `network_icmp` appeared under `Filtered Signals`.

## Frontend Screenshots

| Screenshot | Purpose |
| --- | --- |
| [Dashboard with AMTSO result](assets/soc-web-dashboard-with-amtso.png) | Shows operations posture, screenshots, full report, and the tuned AMTSO queue item. |
| [AMTSO filtered details](assets/soc-web-amtso-filtered-details.png) | Shows `network_icmp` under `Filtered Signals`, network contacts, processes, and evidence downloads. |
| [Mobile layout](assets/soc-web-mobile.png) | Shows the responsive operator layout. |
| [New submission advanced form](assets/soc-web-new-submission-advanced.png) | Shows the submission form and advanced controls. |

## Cleanup Semantics

Queue deletion is intended to purge CAPE backend task data first, then remove the web app queue record.

Important details:

- CAPE task IDs are sequence values and are not reset by normal delete.
- CAPE task count should be checked with `/apiv2/tasks/list/` or the `tasks` table count, not by the latest task ID.
- If CAPE task delete says the task failed to remove but task view says `Task not found in database`, the web app treats cleanup as already complete.
- Full CAPE database sequence reset is a separate maintenance operation and should not happen during normal operator queue deletion.

## Deployment Note

During documentation work, App Service startup failed with:

```text
Error: Cannot find module 'express'
```

That was an actual startup failure, not just an old portal error. The app recovered after installing production dependencies in `/home/site/wwwroot` and restarting. Future deploys should ensure dependencies are present or that Oryx build completes successfully before restart.
