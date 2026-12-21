# Shield enterprise location: activation contract

**Disabled.** The test contract is synthetic. This change adds no route, location
field to enrollment or heartbeat, production binding, collector, or GPS command.
Existing Shield enrollment consent and Android inventory disclosure are not
authorization to collect location. Do not infer position from telemetry or IP.

## Entry points and hard boundaries

The proposed integration perimeter is the Rust Shield Business endpoint surface.
Use the existing verified enrolled-device identity for submissions and an independently
authorized enterprise session for map reads. Do not add this to Family, the generic
fleet event queue, marketing or general SecOps ingestion. Enrollment must be active,
enterprise-only and tenant-matched; the authenticated identities supply tenant and
device, never a caller-provided claim. A dedicated enterprise permission and
target-device grant are both required. Tenant admin alone is insufficient.

A future native client must provide a visible location disclosure, platform permission,
and independent opt-in with a persistent visible indication while enabled and accessible
pause/revoke controls. It must stop collection locally on pause, permission loss or
expiration, and retry revocation without uploading coordinates. The server must validate
a short-lived native grant tied to the exact device and tenant, with replay protection
and a server-controlled expiry. An enrollment JSON flag or self-asserted boolean is not
a verified native grant. No administrator may silently create a client grant or remotely
start GPS.

## Future storage and map requirements

- Store only the latest authorized fix per tenant/device, along with accuracy and
  observation time. Clamp retention to a documented short TTL, and suppress stale
  fixes even if physical cleanup is delayed. No history, background trails or bulk export.
- Authorize every read and submission against active enrollment, explicit tenant policy,
  current grant and device scope. Read/revoke and write/revoke races must be handled
  atomically; reject delayed samples after a grant changes. Purge on revoke or offboarding.
- Audit successful and denied reads, grant changes, and enrollment revocation without
  coordinates. Do not put coordinates in URLs, logs, analytics, caches or traces. Use
  authenticated no-store responses and do not share markers with a third-party map API.
- Use a dedicated storage binding and restrictive access; persist the audit record before
  releasing coordinates, failing closed when current authorization cannot be checked.

Before enabling any production route, add end-to-end tests for a real supported native
grant, cross-tenant and per-device isolation, concurrent revoke/read/submit, TTL and audit
failure, with only synthetic data. Document who can see a fix, how to pause, and how
customers can prove deletion.
