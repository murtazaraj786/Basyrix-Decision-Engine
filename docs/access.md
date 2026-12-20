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
`connections/customers` (bulk, one per customer), `posture/collect`, `posture/snapshots`, `posture/latest`, `posture/events`,
`posture/customers`, `posture/history`, `posture/deliver`, `schedule` (`GET`, `PUT`), `schedule/run`,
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

## Per customer

A Microsoft Graph connection can be tied to one blueprint customer (`customerId`). Use one multi-tenant app
registration that each customer has admin-consented to: `POST /connections/customers` creates one connection per
customer (up to 50 per call, 100 per tenant) sharing the same client id and Worker secret, each pointing at that
customer's tenant id. Collection then keeps one snapshot per customer group, plus the partner-wide view
(connections with no customer: your own tenant, Lighthouse, CIPP, Okta). Each is scored on its own, shown in
`GET /posture/customers`, trended in `GET /posture/history?customer=` and delivered to SecOps with a `Customer`
field. GDAP relationships live in the partner tenant, so they are read only on the partner-wide connection.

That model needs an app registration consented in every customer tenant. The alternative below needs none.

## GDAP delegated sign-in

A `gdap-partner` connection reads every customer through the GDAP roles your own account already holds, with no
per-customer consent. It follows Microsoft's partner "secure application model":

1. Register one multi-tenant app in the partner tenant with the delegated read permissions listed in the connector
   setup and the redirect URI `https://access.basyrix.com/access/v1/gdap/callback`. The signing-in account must be in
   a security group that holds the GDAP roles for each customer.
2. Set two Worker secrets: `ACCESS_SECRET_<NAME>` (the app secret) and `ACCESS_TOKEN_KEY` (32 random bytes, base64).
3. Add the partner connection and press **Sign in**. Basyrix starts an authorisation-code flow with PKCE; the state is
   single use, expires in 10 minutes and only the person who started it can finish it.
4. **Add customers** with the GDAP option creates one `microsoft-graph-gdap` connection per customer
   (`POST /connections/gdap-customers`, up to 50 per call, 100 per tenant). Each collection redeems the refresh token
   against that customer's tenant and reads Graph with the resulting token.

The refresh token is the one deliberate exception to "no secret values in D1": it is stored in `acc_delegated`
**sealed with AES-256-GCM** under `ACCESS_TOKEN_KEY`, with the tenant and connection as authenticated data, so a
copied row cannot be opened under another connection. It is never returned by any endpoint. Microsoft rotates it on
every redemption and the new value is stored, so the nightly run keeps it alive. If it expires or the account loses
its roles the partner connection shows **failed** and asks for a new sign-in (the Microsoft error text is not
repeated). **Sign out** deletes it. Rotating it is covered in [key-rotation.md](key-rotation.md): keep the old key as `ACCESS_TOKEN_KEY_PREVIOUS`, then **Re-encrypt sign-ins**.

GDAP relationship reads still happen only on your own tenant's connection.

## Key rotation

`GET /keys` lists every key the service uses by name (never a value) with its state: current, rotation not
recorded, due after 90 days, missing, or overlap. `POST /keys/reseal` re-encrypts the stored sign-ins under the
current `ACCESS_TOKEN_KEY` (the old one is read from `ACCESS_TOKEN_KEY_PREVIOUS`). `POST /keys/repoint {from,to}`
switches every connection and the nightly delivery from one `ACCESS_SECRET_` name to another. `POST /keys/rotated
{name}` records a rotation. All writes need the `operate` role and are audited. The full runbooks, including the
Basyrix session key overlap, are in [key-rotation.md](key-rotation.md). The first run on a real tenant is planned in
[plans/access-real-tenant-test-plan.md](plans/access-real-tenant-test-plan.md).

## Nightly run

`[triggers] crons = ["17 2 * * *"]` runs `App::run_scheduled`: every tenant that switched the schedule on and has
not run in 20 hours, oldest first, 25 per firing. Per tenant it collects all connections, scores each customer,
stores the snapshot, and delivers **only findings that are new since that customer's previous snapshot** (on a
customer's first snapshot only critical and high) plus one alert when the score falls by 10 or more. History past
180 days is pruned, keeping the latest snapshot of every group. Each run is an audit event by `system:schedule`.

There is no caller to borrow credentials from at night, so delivery uses a SecOps key the tenant stores as a Worker
secret (`deliverSecretRef`, `ACCESS_SECRET_*`, sent as `x-api-key` to `secops-data`). Without it the run still scores
and records history, and says it delivered nothing. `POST /schedule/run` runs the same code on demand.

`minSeverity` on `PUT /schedule` (`critical`, `high`, `medium` or `low`, default `low`) is the lowest severity the
nightly run sends. It filters new findings only; the 10-point score-drop alert is always sent.

`POST /posture/deliver` sends the latest findings to `secops-data` through the `SECOPS_DATA` service binding
using the **caller's own** credentials, so SecOps decides tenant and write permission.

## What this is not (yet)

- No connector has been run against a live tenant. The Graph and ARM shapes are covered by recorded-shape
  tests; the CIPP and Okta request shapes come from their documentation and are unverified.
- The nightly run and per-customer collection are covered by host tests with faked network and time, not by a real cron firing or a customer tenant.
- Per-customer collection uses a consented application in each customer tenant or the GDAP delegated sign-in. Neither has run against a real customer tenant. The delegated flow is tested with a recorded token endpoint; AES-GCM sealing is tested on the host crate and runs on WebCrypto in the Worker, which workerd has not exercised. A tenant with more than about 100 connections may need the run split.
- The tables `acc_delegated`, `acc_oauth_state` and `acc_key_events`, the `min_severity` column and the Posture `customer_id` column have no migration. It was never deployed before, so there is no migration; an already-created dev table needs the column added.
- Nothing is provisioned. CIPP and Lighthouse output is a plan to apply. Every JML, review and request outcome says so.
- Audit events are not forwarded to SecOps by the page; `GET /audit/export` returns them in the ingest shape.
- Secrets, DNS (`access.basyrix.com`), the `access-api-rs` deploy and the D1 binding are provisioned outside this repo.
- PIM/GDAP limits and Lighthouse role support come from the bundled catalogue. Refresh it by replacing
  `data/role-catalogue.json` (`npm run refresh:roles` in the reference repo builds it).
- The Rust host tests run against SQLite; D1 behaviour and CPU on workerd are unmeasured. The WASM is
  about 0.65 MB gzipped.
