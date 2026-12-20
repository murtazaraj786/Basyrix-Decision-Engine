# Access: real tenant test plan

Nothing in `rust/access-api` has yet run against a real Microsoft 365, Azure, CIPP or Okta tenant, a real
cron, workerd or D1. The host tests prove the logic against recorded responses. This plan is how to find
out what they could not. Do it in order, in non-production tenants, and record the evidence listed for each
step. A step passes only when the result is explained, not just green.

## 0. Before you start

- **Tenants.** One *partner* tenant you can break. At least two *customer* tenants you control, named so no
  real customer can be confused with them. For section D the partner tenant needs a real GDAP relationship
  with at least one of them (Partner Center). If you are not a Microsoft partner, sections D and E cannot be
  tested and the consented-application model (C) is the only per-customer path.
- **Accounts.** A partner account in a security group holding the GDAP roles. A customer admin for consent.
- **Do not** use a production Basyrix tenant, real customer data or a production SecOps key. Use a separate
  Basyrix tenant and a SecOps ingest key that points at a test view.
- **Recording.** For each step write down the time, who did it, what you saw, and a screenshot or response
  with secrets cut out. Copy request IDs (`x-ms-request-id`, `request-id`) for any failure.
- **Stop rule.** If any response, log line or page shows a client secret, refresh token, access token or key,
  stop, rotate everything used so far, and raise it as a defect before going on.

## A. Deploy and wiring

| # | Step | Expected | Evidence |
| --- | --- | --- | --- |
| A1 | Deploy `access-api-rs` and `access.basyrix.com` to a test environment. | `GET /access/v1/health` answers; the page loads signed in as an `operate` user. | Response, screenshot |
| A2 | Check the D1 binding and that the tables exist (`acc_connections`, `acc_delegated`, `acc_key_events`, ...). | Created on first request. | `wrangler d1 execute` listing |
| A3 | Sign in as `operate_approver` and as a user with neither role. | Approver: reads, approves, cannot write. Neither: refused. | 403s |
| A4 | Confirm the service binding to `secops-data` and that a delivery arrives. | Posture events appear in the test SecOps view. | Event IDs |
| A5 | Confirm the cron registered (`17 2 * * *`). | Listed in the Worker's triggers. | Dashboard capture |

## B. Microsoft Graph, one tenant (application permissions)

1. Register an app in a test tenant with the permissions in the connector's setup steps, grant admin consent,
   create a secret, `wrangler secret put ACCESS_SECRET_B1`.
2. Add the connection and press **Test**, then **Collect now**.

| # | Check | Expected |
| --- | --- | --- |
| B1 | Each source reads (users, roles, PIM eligible, MFA registration, Conditional Access, apps). | No "Not collected" warning, or one warning per missing permission naming it. |
| B2 | Compare counts with the portal: users, privileged role members, CA policies, apps. | Equal. Record any difference and why. |
| B3 | Create known bad states and collect again: a Global Administrator with no MFA, legacy authentication allowed, an app secret expiring in a day, an expired one. | The matching IAM findings appear, each once. |
| B4 | Fix each state and collect again. | The finding disappears from the new snapshot. |
| B5 | A tenant with more than about 1,000 users. | Collection finishes inside the Worker limits, or the warning says what was cut. |
| B6 | Remove one permission from the app. | A warning names the source and the permission; the rest still scores. |
| B7 | Let the secret expire. | The connection shows failed with a message that does not include the secret or Microsoft's raw error. |

## C. Consented application per customer

1. Consent the multi-tenant app in two customer tenants. 2. **Add customers** with the consented option.

| # | Check | Expected |
| --- | --- | --- |
| C1 | One connection per customer, each with its own score. | Two connections, two scores, one partner-wide view. |
| C2 | Add a risky state in customer 1 only. | Only customer 1's score and findings change. |
| C3 | Revoke consent in customer 2, then collect. | Customer 2 fails with a readable message; customer 1 is unaffected. |
| C4 | Use one customer's tenant ID against the other's connection. | Each connection reads only its own tenant. |

## D. GDAP delegated sign-in

Needs the partner relationship (see section 0). The shapes here are the least verified part of the build.

| # | Check | Expected |
| --- | --- | --- |
| D1 | Register the multi-tenant app with the delegated permissions and the redirect URI. Set `ACCESS_TOKEN_KEY` and `ACCESS_SECRET_D1`. | **Sign in** opens Microsoft and returns to the Connections tab with a "Signed in" message. |
| D2 | Inspect D1: `acc_delegated.sealed` for that connection. | Opaque text; the refresh token is not in it. |
| D3 | **Add customers** with the GDAP option for both customers. Collect. | Each customer is read inside its own tenant. Record whether Microsoft returned a token holding the roles you expect. |
| D4 | Collect again after an hour, then the next day. | Still works; the stored token changed (rotation) and the old one is gone. |
| D5 | Remove the signing-in account from the GDAP security group. | Collection fails and the partner connection shows failed and asks for a new sign-in. |
| D6 | Let the GDAP relationship expire or end it. | The same, naming the customer. |
| D7 | Ask the account to sign in with MFA and Conditional Access requiring a compliant device. | Record what happens: the flow must either succeed or fail clearly. |
| D8 | **Sign out**, then collect. | "Has not signed in yet"; the stored row is gone. |
| D9 | Open the callback URL by hand with a copied `state`, from a second user, and reuse it after success. | Refused each time. |
| D10 | Run `GET /gdap` reads in a customer tenant. | None are made: GDAP relationships are only read in the partner tenant. |

## E. Azure Lighthouse, CIPP, Okta

- **Lighthouse (if available).** Delegate one subscription, add the connection, collect. Compare registration
  assignments with the Azure portal. Expect the `IAM` Lighthouse rules to fire for an Owner delegation.
- **CIPP.** The request shape was written from its documentation. Treat the first call as a discovery: record
  the URL, status and response keys. Fix the collector from what you see, then repeat.
- **Okta.** Same. Use a developer org with a read-only API token. Compare user and admin-role counts.

Anything that differs from the documentation is a defect to fix before more tenants are added.

## F. Nightly run and delivery

| # | Check | Expected |
| --- | --- | --- |
| F1 | Turn the schedule on with a SecOps key secret and `Critical only`. Press **Run now**. | New critical findings reach SecOps, nothing else. |
| F2 | Set `Everything new`; make one new low finding; run again. | Exactly one new event, not a repeat of old ones. |
| F3 | Make a change that drops the score by 10 or more. | One score-drop alert, whatever the threshold. |
| F4 | Leave the cron to fire (after 02:17 UTC). | One run per tenant; an audit event by `system:schedule`; history grows by one per customer. |
| F5 | Break the SecOps key. | The run still scores and records, and says it delivered nothing. |
| F6 | Run with 25 or more scheduled tenants if you can. | 25 per firing, oldest first, none starved. |

## G. Key rotation drills

Run each in the test environment and confirm the result on the Keys panel and in the audit trail.

1. **ACCESS_TOKEN_KEY.** Follow the runbook in [key-rotation.md](../key-rotation.md). Before the previous key is
   deleted, collection must keep working throughout. After **Re-encrypt sign-ins** and removing the previous key,
   collection must still work with no new sign-in.
2. **Collection secret.** Create a second Entra client secret, **Switch secret**, **Test**, delete the old
   secret at Entra. Collection must never fail.
3. **Session key overlap** (non-production Basyrix only). Follow the session runbook with the ML-DSA key and
   confirm: existing sessions survive, new ones are signed by the new key, and a deliberately broken `*_NEXT`
   changes nothing. This is the first time the overlap code runs on a deployed Worker.
4. **Wrong order.** Replace `ACCESS_TOKEN_KEY` without keeping the old one. The failure must be readable and a
   new **Sign in** must recover it.

## H. Security checks

| # | Check | Expected |
| --- | --- | --- |
| H1 | Search the Worker logs, the SecOps events, every API response and the page for the secret, token and key values. | None found. |
| H2 | An `operate_approver` tries every write route. | All refused. |
| H3 | Two tenants in Basyrix, same connection IDs guessed. | No cross-tenant read or write. |
| H4 | `GET /audit/verify` after every section. | The chain verifies; the actions above are present with the right actor. |
| H5 | Send malformed JSON, oversized bodies and a connection name with markup. | Clean 400s; the page shows the text, not markup. |
| H6 | Put a lookalike host in a CIPP or Okta base URL. | Refused by the host check. |

## I. Failure injection

Throttle (HTTP 429 from Graph), a 5xx from Graph, a timeout, a token endpoint outage, an empty tenant, a tenant
with a deleted user still in a role. For each: the run finishes, the warning says what and where, the score is
not computed from missing data without saying so, and nothing is retried in a loop.

## J. Exit and clean-up

- Revoke the test app consents and delete the apps, secrets and `ACCESS_SECRET_*` names.
- Run **Sign out**, remove the connections, delete the test SecOps key.
- Delete the test GDAP relationship if you created one.
- File every difference found as a defect with the request ID and the fix.

**Go decision.** Production use needs B, C and F to pass, D to pass (or GDAP delegated left off), E for the
sources actually used, G1 and G2 to pass, and H with no findings. Until then keep the Access page labelled
"not verified against a live tenant".
