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
| SecOps | None | Live or pushed identity posture (IAM-001..041), score, and alerts delivered to SecOps |
| Connectors | None | Read-only Microsoft Graph, Azure Lighthouse, CIPP and Okta collectors |

## Page

`app/access.html`, served at `access.basyrix.com` by `frontends/access` (surface `operate`, API binding
`ACCESS_API`). Views: Identity posture, Connections, Blueprints, Access reviews, Staff access, Joiners and
leavers, Audit trail. The page asks `GET /me` what the caller may do and disables the rest; the API still
enforces it. It is in the shared app menu under Operate.

## Routes

`GET me|connectors|starter|catalog/roles`, `POST validate`, `blueprints` (create, list, get, `PUT :id/draft`,
`submit`, `approve`, `reject`, `diff`, `review`, `export/lighthouse`, `export/report`), `reviews`
(`POST`, `GET`, `:id/decide`, `:id/close`), `requests` (`POST`, `GET`, `:id/decide`, `:id/revoke`),
`iam/platform-roles`, `iam/jml`, `connections` (`POST`, `GET`, `DELETE :id`, `POST :id/test`),
`posture/collect`, `posture/snapshots`, `posture/latest`, `posture/events`, `posture/deliver`,
`audit`, `audit/verify`, `audit/export`.

Permissions: read = GET and `validate`/`iam/jml`; write = create, edit, submit, request, snapshot, connections,
collect, deliver; approve (`operate:approve`) = approve/reject a blueprint, decide review items, decide requests.

## Live connectors

A connection stores a name, non-secret ids and the **name** of a Worker secret (`ACCESS_SECRET_<NAME>`,
set with `wrangler secret put`). The secret value is never stored in D1 or returned; any other secret name
(for example `JWT_SIGNING_SECRET`) is refused. Collectors only issue GET requests plus the OAuth token POST.

| Kind | Reads | Notes |
| --- | --- | --- |
| `microsoft-graph` | users and sign-in activity, MFA registration, directory roles (permanent and PIM eligible), Conditional Access, GDAP relationships, app registrations | Client credentials, read-only permissions listed in the connector setup steps. A denied endpoint becomes a warning, not a failure |
| `azure-lighthouse` | registration assignments for up to 20 subscriptions | Compared with the Azure roles the approved blueprint allows (IAM-040, IAM-041) |
| `cipp` | tenant list | Tenants with no blueprint customer are reported (IAM-026) |
| `okta` | users and admin role assignments | MFA is not collected, so it is never reported as missing |

SSRF controls: Microsoft hosts are fixed; CIPP and Okta base URLs must be https on a public DNS name (no IPs,
ports, paths or internal names); `nextLink` is only followed on the expected host; errors report status codes,
never response bodies.

`POST /posture/deliver` sends the latest findings to `secops-data` through the `SECOPS_DATA` service binding
using the **caller's own** credentials, so SecOps decides tenant and write permission.

## What this is not (yet)

- No connector has been run against a live tenant. The Graph and ARM shapes are covered by recorded-shape
  tests; the CIPP and Okta request shapes come from their documentation and are unverified.
- Collection runs when someone presses Collect now (or calls the API). There is no schedule yet.
- One connection reads one tenant or consented app. Per-customer GDAP delegated-token collection is not implemented.
- Nothing is provisioned. CIPP and Lighthouse output is a plan to apply. Every JML, review and request outcome says so.
- Audit events are not forwarded to SecOps by the page; `GET /audit/export` returns them in the ingest shape.
- Secrets, DNS (`access.basyrix.com`), the `access-api-rs` deploy and the D1 binding are provisioned outside this repo.
- PIM/GDAP limits and Lighthouse role support come from the bundled catalogue. Refresh it by replacing
  `data/role-catalogue.json` (`npm run refresh:roles` in the reference repo builds it).
- The Rust host tests run against SQLite; D1 behaviour and CPU on workerd are unmeasured. The WASM is
  about 0.65 MB gzipped.
