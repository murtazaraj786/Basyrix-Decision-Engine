# Basyrix Access (IAM blueprint, governance, audit and SecOps identity posture)

Crate `rust/access-api`, Worker `access-api-rs`, mounted at `/access/v1`. Written in Rust from the start
(no new TypeScript backends). Auth is the shared `basyrix-auth` on the `operate` surface; tenant is always
the caller's own. Tables are additive (`acc_*`) in the Business Operations D1 (`OPERATE_DB`).

Reference: the open MSP Access Blueprint (MIT, `rust/access-api/data/LICENSE.msp-access-blueprint`). Its
`accessblueprint.dev/v1` JSON imports unchanged and its role catalogue is bundled. What Basyrix adds:

| Area | Reference app | Basyrix Access |
| --- | --- | --- |
| Storage | Browser only | Tenant-scoped, versioned, server-side |
| Publishing | None | Draft, submit, approve. Approver must not have edited or submitted it |
| Audit | None | Hash-chained per tenant, `GET /audit/verify` proves nothing was edited or removed |
| Recertification | None | Access reviews: one item per group and mapping, independent reviewer, revoke/modify need a reason |
| Staff access | None | Requests checked against the customer staff policy (country, assurances), approver is not the requester, hours-limited, auto-expiry |
| Joiner/mover/leaver | None | Proposals from the approved blueprint, per customer, policy-checked. Applies nothing |
| Validation | Structure, PIM, GDAP, Lighthouse | Same, plus privileged roles without PIM or MFA, separation-of-duties pairs, unused groups |
| SecOps | None | Identity posture from a snapshot (IAM-001..032), score, and events in the SecOps generic-ingest shape |

## Routes

`GET connectors|starter|catalog/roles`, `POST validate`, `blueprints` (create, list, get, `PUT :id/draft`,
`submit`, `approve`, `reject`, `diff`, `review`, `export/lighthouse`, `export/report`), `reviews`
(`POST`, `GET`, `:id/decide`, `:id/close`), `requests` (`POST`, `GET`, `:id/decide`, `:id/revoke`),
`iam/platform-roles`, `iam/jml`, `posture/snapshots`, `posture/latest`, `posture/events`,
`audit`, `audit/verify`, `audit/export`.

Permissions: read = GET and `validate`/`iam/jml`; write = create, edit, submit, request, snapshot;
approve (`operate:approve`) = approve/reject a blueprint, decide review items, decide requests.

## What this is not (yet)

- No live connection to Entra, Graph, Partner Center, CIPP or Lighthouse. Posture takes a pushed snapshot.
  CIPP and Lighthouse are export-only plans. Nothing is provisioned, and every JML/review output says so.
- Posture events are returned for delivery to `POST /siem/v1/ingest/generic`; this Worker does not call
  `secops-data` itself (no service binding yet).
- No page yet (`app/access.html`) and no `deploy-rust.yml` entry. Needs the design-system pass in CLAUDE.md.
- Country codes are validated as two capital letters, not against the ISO list.
- PIM/GDAP limits and Lighthouse role support come from the bundled catalogue. Refresh it by replacing
  `data/role-catalogue.json` (`npm run refresh:roles` in the reference repo builds it).
- The Rust host tests run against SQLite; D1 behaviour and CPU on workerd are unmeasured. The WASM is
  about 0.6 MB gzipped.
