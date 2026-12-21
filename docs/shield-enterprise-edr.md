# Shield Enterprise EDR triage pilot

This API slice is off by default. It requires a signed-in fleet administrator and a
server-managed grant for that tenant. A grant must be provisioned out of band by an
authorized operator; there is no self-service endpoint or billing integration.
Use only nominated test tenants until production review and validation are complete.

- `GET /spyshield/security/edr/findings` lists the latest 100 existing detection events
  from managed Windows devices in the signed-in tenant. Endpoint detections are hints,
  not proof of compromise. Personal-device evidence is excluded. Revoking a device follows the existing deletion behavior and removes its findings and triage data.
- `PUT /spyshield/security/edr/findings/:id` accepts `status` and the current numeric
  `revision`. States: open, investigating, resolved, dismissed. A stale revision
  returns 409. The server appends the actor and timestamp to the audit history.
- No new endpoint privileges or response commands, agent changes, or raw content
  collection. This slice uses the preview agent's existing validated evidence.

Remaining before wider rollout: analyst UI and access model, paging, retention and
deletion policy, endpoint hardening/signing, and isolated Windows field validation.
