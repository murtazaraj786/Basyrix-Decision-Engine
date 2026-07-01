# Cyber Sandbox Guardrails

## Authorization

- Use this environment only for approved security operations.
- Maintain written authorization for all test scenarios.
- Never target production or third-party assets without approval.

## Detonation Safety

- Keep detonation VMs disposable and non-persistent.
- Do not join detonation hosts to corporate identity domains.
- Restrict outbound network traffic via Azure Firewall allowlists.
- Use snapshots/images for deterministic resets.

## Evidence and Chain of Custody

- Store artifacts in dedicated evidence containers.
- Enable immutable blob policies before production use.
- Record incident ID, analyst, hash, and acquisition timestamp.
- Use RBAC with least privilege for evidence access.

## Logging and Monitoring

- Forward platform and host telemetry to Log Analytics.
- Enable Microsoft Sentinel for detections and triage.
- Define analytic rules for suspicious process, network, and persistence behavior.

## Legal and Compliance

- Follow local laws and company policy for malware handling.
- Apply data minimization and privacy controls to collected evidence.
- Retain data according to legal hold and retention policy.

## TODO Before Production

- TODO: Set immutable retention policy on evidence storage.
- TODO: Enable Defender plans required by your subscription.
- TODO: Integrate SIEM/SOAR playbooks and approval workflows.
