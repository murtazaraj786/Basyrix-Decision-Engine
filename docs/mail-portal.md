# The Basyrix mail portal

**mail.basyrix.com** — a full webmail surface with a multimedia WYSIWYG composer and four
encryption modes, built so that connecting Microsoft 365 is a credentials change rather than a
rewrite.

- Portal: `app/mail.html`
- Recipient decryption page: `app/secure.html`
- Backend: `services/mail-api/`
- Frontend Worker: `frontends/mail/`
- Inbound mail pipeline (unchanged, still owned by auth-api): `services/auth-api/src/inbox.ts`

---

## 1. What it does today

Without Microsoft 365, running on Cloudflare Email Routing and Email Service:

| Capability | Status |
|---|---|
| Read inbound mail to `@basyrix.com`, with attachments | Working |
| Rich WYSIWYG composer — formatting, tables, links, emoji | Working |
| Inline images, video and audio (drop, paste, or pick) | Working, as hosted links |
| File attachments up to 25 MB | Working |
| Drafts, reply, forward | Working |
| **Portal encryption (end-to-end)** | Working |
| Sensitivity labels | Recorded and sent as headers — **not enforced** |
| S/MIME | Needs 365 |
| PGP/MIME | Needs 365 |

Two of those rows deserve the emphasis they are given in the UI:

- **Portal encryption is genuinely end-to-end.** The content key is generated in the composer's
  browser, the body and attachment manifest are sealed with AES-256-GCM, and only ciphertext plus
  per-recipient *wrapped* keys reach the Worker. There is no code path on the server that can
  unwrap one. This is the same shape as Purview Message Encryption (OME) — the recipient gets a
  link, not the content — which is why it keeps working unchanged after the cutover.
- **Sensitivity labels are classification, not enforcement, until Purview exists.** The label
  travels as a real `msip_labels` header that Exchange transport rules and Purview DLP already
  understand, so the classification is not stranded. But nothing enforces it. The composer says so
  in as many words rather than showing a lock icon that means nothing.

## 2. Encryption modes

| Mode | Recipient needs | Who can read it | Available now |
|---|---|---|---|
| `none` | Nothing | Anyone with the mailbox | Yes |
| `portal` | A browser | Recipient only | **Yes** |
| `smime` | An S/MIME certificate | Recipient only | With 365 |
| `pgp` | An OpenPGP key | Recipient only | With 365 |
| `label` | To be inside the tenant | Tenant + MIP policy holders | Classification only |

### How `portal` works

1. The composer generates a 256-bit content encryption key (CEK) with `crypto.subtle`.
2. It seals `{subject, body_html, media[]}` with AES-256-GCM.
3. Per recipient, it wraps the CEK either:
   - to a **public key** held in the key ring (`RSA-OAEP-256`), or
   - to a **passcode** via PBKDF2-SHA256 at 310,000 iterations — the path for any external
     recipient we hold no key for.
4. The server stores the envelope, mints one secure link *per recipient*, and sends each a
   notification containing the link and no content.
5. The recipient opens `secure.html`, enters the passcode, and the message is decrypted in their
   browser.

The passcode is shown to the sender exactly once, at send time. It is not stored — not in D1, not
in the envelope, not recoverable. The sender delivers it over a second channel, which is the point.

Each recipient gets their own link addressing only their own key slot, so one recipient cannot
grind another's passcode against their wrapped key, and revoking one recipient's access does not
revoke everyone's.

Links carry an expiry (default 14 days, max 90) and an open count (default 10). Both are enforced
in SQL, in the `UPDATE`'s `WHERE` clause, so two requests racing the final permitted open cannot
both succeed.

### Why S/MIME and PGP need 365

Both are defined entirely by their MIME structure. Cloudflare Email Service's `send()` takes
`{subject, text, html}` — there is no way to hand it an `application/pkcs7-mime` part or an RFC
3156 `multipart/encrypted` tree. Graph accepts a raw base64-encoded RFC 5322 message, so the
structure arrives intact. The composer builds the encrypted payload; `src/mime.ts` wraps it.

The same limit is why inline media is currently sent as hosted links rather than `cid:` parts, and
why it switches automatically once Graph is live.

## 3. Bringing Microsoft 365 online

Nothing in the portal, the composer, the encryption or the routes changes. Everything above
`MailProvider` (`services/mail-api/src/providers/types.ts`) is written against that interface and
knows nothing about either transport.

### 3.1 Entra app registration

1. Entra admin centre → **App registrations** → **New registration**. Single tenant. No redirect
   URI — this is a daemon app using client credentials.
2. **Certificates & secrets** → new client secret. Copy it now; it is shown once.
3. **API permissions** → **Microsoft Graph** → **Application permissions**:
   - `Mail.Send`
   - `Mail.ReadWrite` (or `Mail.Read` if drafts stay on our side, which they currently do)
4. **Grant admin consent.** Application permissions do nothing until consented.

### 3.2 Scope the app to the portal's mailboxes

Every portal mailbox is its own Exchange mailbox (reads go to `/users/{address}`), so the scope group
below must contain **every address the portal serves**, not only `soc@`. Add each mailbox to the group
when you create it; a mailbox missing from the group fails closed with a 403 from Graph.

This step is not optional. Graph application permissions are **tenant-wide by default** — the app
registration above can read and send as *every mailbox in the tenant*. An application access policy
restricts it:

```powershell
# Exchange Online PowerShell
New-DistributionGroup -Name "Basyrix Mail API Scope" -Type Security `
  -Members soc@basyrix.com -PrimarySmtpAddress basyrix-mailapi-scope@basyrix.com

New-ApplicationAccessPolicy `
  -AppId <MS_CLIENT_ID> `
  -PolicyScopeGroupId basyrix-mailapi-scope@basyrix.com `
  -AccessRight RestrictAccess `
  -Description "Basyrix mail-api — restricted to the SOC shared mailbox"

# Verify before trusting it
Test-ApplicationAccessPolicy -Identity soc@basyrix.com   -AppId <MS_CLIENT_ID>  # AccessCheckResult: Granted
Test-ApplicationAccessPolicy -Identity ceo@basyrix.com   -AppId <MS_CLIENT_ID>  # AccessCheckResult: Denied
```

Policy changes take up to 30 minutes to propagate. Test both directions — a policy that grants is
only half the check.

### 3.3 Configure the Worker

`MS_TENANT_ID`, `MS_CLIENT_ID` and `MS_MAILBOX` are not secrets; put them in `[vars]` in
`services/mail-api/wrangler.toml`. The secret goes in separately:

```bash
cd services/mail-api
npx wrangler secret put MS_CLIENT_SECRET
npx wrangler deploy
```

That is the whole cutover. `resolveProvider()` detects all four values and switches. S/MIME, PGP,
enforced labels and `cid:` inline media all light up; the composer's mode selector re-enables them
because it reads `GET /mail/capabilities` rather than hard-coding anything.

### 3.4 Rehearsing and rolling back

`MAIL_PROVIDER` forces a transport regardless of what is configured:

- `MAIL_PROVIDER=graph` — rehearse against a real tenant before removing the Cloudflare path.
- `MAIL_PROVIDER=cloudflare` — immediate rollback without unsetting credentials.

Setting `MAIL_PROVIDER=graph` without all four credentials is a **hard error**, deliberately. A
deployment that believes it is on 365 while quietly sending unprotected mail through Cloudflare —
with Purview enforcing nothing — is the failure worth being loud about.

### 3.5 Map the Purview label GUIDs

The GUIDs in `src/labels.ts` are stable placeholders. Real MIP label GUIDs are tenant-specific and
only exist once the tenant's labels are published. After publishing, replace each `label_id` with
the tenant's actual GUID (`Get-Label | Format-List Name,Guid` in Security & Compliance PowerShell).
Until then the header is well-formed but points at labels that do not exist in the tenant.

## 4. Security properties

**The reading pane has two independent layers, and both matter.**

1. `src/sanitize.ts` sanitises with `HTMLRewriter` — a real streaming HTML parser, not regular
   expressions. Element and attribute allowlists (so every `on*` handler is excluded by not being
   listed, rather than by a blocklist that could miss one), CSS property allowlist, URL scheme
   allowlist with entity decoding and control-character stripping before the scheme is read.
   `data:image/svg+xml` is rejected; it is script-bearing.
2. The body renders inside an iframe with `sandbox=""` — no `allow-scripts`, no
   `allow-same-origin`. A sanitiser bypass lands in an origin with no script execution and no
   access to the portal's DOM or cookies.

**Remote images are blocked by default.** They are read receipts. The reader is told how many were
blocked and can load them per message.

**Tenant isolation** follows the Phase 3 pattern: every store function takes `tenantFilter(auth)`
directly rather than re-deriving the rule per call site.

**Secure link tokens are stored as SHA-256 hashes**, never in the clear — so a D1 backup or a
support engineer reading the table cannot mint a working link. Same reasoning as API keys and
password-reset tokens in `services/shared/auth`.

**Secure-link failures are indistinguishable.** No such link, expired, over its open count, and
revoked all return one message. Distinguishing them tells someone probing tokens which guess named
a real message.

**A failed send is preserved, not discarded.** The draft moves to `failed` with its body and media
intact. For an encrypted message the plaintext cannot be reconstructed, so losing it there would
lose it permanently.

## 5. Access control

`mail` is a surface in `services/shared/auth/permissions.ts`, and **only `admin` holds it** —
inbound `@basyrix.com` mail is platform-operator territory, not a per-tenant surface. Every route
authenticates and passes the surface guard.

The two exceptions are `GET /mail/secure/:token` and its media sibling, which serve a
portal-encrypted message to an external recipient who has no Basyrix account. They are safe to
leave open because what they return is ciphertext the server cannot read either — the link's
entropy and the passcode are what protect it. `app/secure.html` is likewise served without the
guard, as an ordinary static asset.

## 6. API

All routes are under `/mail`, proxied by `frontends/mail`.

| Method | Route | Purpose |
|---|---|---|
| GET | `/capabilities` | Provider, available encryption modes, labels, limits |
| GET | `/folders` | Provider folders plus local Drafts/Sent/Failed |
| GET | `/messages?folder=&limit=` | Message list |
| GET | `/messages/:id?remote=1` | Full message; `remote=1` opts into remote images |
| GET | `/messages/:id/attachments/:attachmentId` | Stream an attachment |
| POST | `/drafts` | Create or update a draft (insert-or-replace on id) |
| DELETE | `/drafts/:id` | Delete a draft |
| POST | `/drafts/:id/media` | Upload composer media (raw body, `x-filename`, `x-disposition`) |
| GET/DELETE | `/media/:id` | Stream or remove composer media |
| GET/POST | `/keys` | Recipient key ring |
| DELETE | `/keys/:id` | Revoke a key |
| POST | `/keys/lookup` | Per-recipient key availability, for the composer |
| POST | `/send` | Send a saved draft |
| GET | `/messages/:id/secure-links` | Who can still open a sent secure message |
| DELETE | `/secure-links/:id` | Revoke a secure link |
| POST | `/passcode` | Mint a passcode |
| GET | `/secure/:token` | **Unauthenticated.** Redeem a secure link |
| GET | `/secure/:token/media/:mediaId` | **Unauthenticated.** Secure-message media |

## 7. Storage

Everything lives in the existing `auth` D1 database, prefixed `mail_`. There is no separate mail
database because the account is at Cloudflare's 10-database limit, and the inbound tables this
service reads already live there.

- `mail_message` — drafts, outbox, sent, failed. Encrypted messages store ciphertext only.
- `mail_media` — composer media; binaries in R2 under `outbound/`.
- `mail_key` — recipient public keys. Rotation revokes rather than deletes, so already-sent
  messages remain explicable.
- `mail_secure_link` — hashed tokens, expiry, open counts.

## 8. Running it

```bash
cd services/mail-api
npm ci
npm run typecheck
npm test
npm run dev
```

The portal degrades gracefully: with no backend reachable, `app/mail.html` drops into a demo mode
against in-memory fixtures so the whole surface stays explorable. The provider chip says
"Demo data", and a send attempt reports that nothing was delivered rather than pretending it was.

---

## 9. Access: who gets Mail

Mail is **off by default for every account** and is not in any app's navigation. That is deliberate
on both counts.

`mail` is a role in `services/shared/auth/permissions.ts` carrying the mail surface and nothing
else. Roles are a list and `grantsForRoles()` unions across them, so approving someone means adding
`mail` to the roles they already have — `["customer", "mail"]` is a customer who has also been
approved for mail. A user holding only `["mail"]` reaches the mail surface and nothing else, which
is the right shape for a mailbox operator who is not a product user.

It is **not self-service**: `mail` is absent from `ASSIGNABLE_ROLES`, so nobody can sign up into it.
It is only grantable by an admin through `PATCH /auth/users/:id`, from either the Users tab in
settings or the mail administration page.

### Where it appears in the UI

Only in **Settings → Mail**, and only for an account that holds the surface. There is no header
link on any app.

The reason is the grant model: a static nav link like Council or SecOps is shown to everyone
regardless of role, which is fine for surfaces most people can reach. Mail is granted per person,
so a header link would send almost everyone to `access-denied.html`. The settings page is where an
account's own access is already described, which makes it the honest place for it.

`admin` sees an extra **Mail administration** link there; everyone else sees just **Open Mail**.

## 10. Mail administration

`mail.basyrix.com/mail-admin.html` — creating mailboxes and approving people. Requires `admin`,
enforced by `/mail/admin/*` independently of what the page renders. Being approved for mail lets
you read and send; it does not let you mint addresses on the domain.

It reuses `/auth/users` for role changes rather than reimplementing user management — that code is
already tenant-scoped and already has the self-demotion guard, and a second copy would be a second
thing to get wrong.

### What each backend can actually automate

| Operation | Cloudflare | Microsoft 365 |
|---|---|---|
| Create a receiving address | Yes (routing rule) | Yes (user + licence) |
| Create a **shared** mailbox | n/a | **No — Exchange PowerShell only** |
| Grant FullAccess / SendAs | n/a | **No — Exchange PowerShell only** |
| Delete | Yes | Yes (user), PowerShell (shared) |

The two "no" rows are hard boundaries of the Graph API, not unimplemented work. A shared mailbox is
`New-Mailbox -Shared`; mailbox permissions are `Add-MailboxPermission`. Neither is exposed by Graph
at all. Those operations therefore return a `pending_manual` mailbox carrying the exact PowerShell
to run, and the portal shows it inline with a "Mark active" button once it has been run. A portal
that silently failed, or claimed success and left no mailbox, would be worse than one that hands
over the command.

Creating a 365 user **without a licence** is likewise reported as `pending_manual`, not active: an
unlicensed account has no mailbox, and calling that "created" is the usual way a mailbox silently
never appears.

One-time passwords for new 365 accounts are shown once and never stored, same contract as the
secure-link passcodes. Accounts are created with `forceChangePasswordNextSignIn`.

### Rules created outside the portal

The portal's own table only knows mailboxes made through it, so on Cloudflare the page also lists
the zone's live Email Routing rules (`GET /email/routing/rules`, plus the catch-all) and shows any
that no portal mailbox points at under **Routing rules outside the portal** — for example
`support@basyrix.com` from `setup-email-routing.yml`, or anything added in the dashboard. Each shows
whether it is enabled, where it delivers (a `forward:` off-platform is highlighted), and whether its
mail actually reaches the portal.

- **Adopt** records a single-address rule as a portal mailbox. Nothing changes upstream; from then on
  **Delete** removes the rule. The server re-reads the rule rather than trusting the page, and refuses
  catch-alls, other domains, reserved names, an address that already has a mailbox, and a rule that
  is already managed — routing rules and addresses are zone-wide, so both checks span every tenant
  (create's duplicate check does too). A disabled rule is adopted as `pending_manual` with the step to enable it.
- **Release** is the inverse: it forgets the mailbox and leaves the rule untouched.
- **Create** now refuses an address already routed by an outside rule (409, "adopt it instead")
  rather than adding a second, competing rule. If the rules cannot be listed it **fails closed**
  (503, nothing created) — creating blind is how the competing rule appears.
- **Duplicates are prevented in the schema, not just checked.** Unique indexes on
  `(backend, address)` and `(backend, provider_id)` make an address and an upstream rule unique
  across every tenant, so two concurrent creates or adopts cannot both succeed; the loser gets 409.
  Create reserves the address (status `provisioning`) *before* calling the backend, so losing the
  race never leaves an orphaned rule. A failed backend call does not prove nothing was created, so
  the reservation is only released once the listing confirms nothing exists; if a rule turns up it is
  recorded, and if the listing cannot be read the row becomes `failed` with what to check. A
  reservation can't be deleted while its call may still be in flight (5 minutes); completion only
  lands on a row still `provisioning`, and rolls back what it created if the row is gone. Deleting
  a failed routing entry removes any rule for its address first. On Microsoft 365 a licence failure
  after the account exists is recorded as `pending_manual` with the account id and one-time
  password kept, not thrown away. If a deployment
  already holds duplicates the indexes cannot be built; that is logged and the service keeps
  running.
- A portal mailbox whose rule was deleted upstream is flagged **rule missing upstream**; deleting
  it treats Cloudflare's 404 as done.

A failure to list upstream (a token problem, say) is shown as a warning beside the mailboxes rather
than failing the page. If the catch-all specifically cannot be read, the other rules are still
shown, with a warning that the list may be incomplete — the catch-all is the rule most worth
seeing, so skipping it is never presented as a clean listing. Only a 404 (no catch-all) is silent. The scoped `MAIL_CF_API_TOKEN` (Email Routing Rules / Edit) already covers
reading rules; no new permission is needed.

| Method | Route | Purpose |
|---|---|---|
| GET | `/admin/mailboxes` | Portal mailboxes, plus `upstream.external` and `upstream_missing` flags |
| POST | `/admin/mailboxes/adopt` | `{provider_id, display_name?}` — adopt an outside rule |
| POST | `/admin/mailboxes/:id/release` | Stop managing; leave the rule in place |

### Configuration

Mailbox creation needs credentials plain delivery does not. Without them, reading and sending still
work and only creation is unavailable — the admin page says so rather than offering a dead button.

- **Cloudflare**: `CF_ZONE_ID`, `MAIL_DOMAIN` and `MAIL_INBOUND_WORKER` are committed in
  `services/mail-api/wrangler.toml` — none is a secret, and the zone id is deliberately the same
  value `setup-email-routing.yml` uses so the workflow and the portal cannot drift onto different
  zones. `CF_API_TOKEN` is a secret and is written by the **Set mail-api Cloudflare token**
  workflow (`workflow_dispatch`, re-runnable, rotates nothing).

  That workflow writes `MAIL_CF_API_TOKEN` and **fails closed if it is missing** — it does not
  quietly fall back. The deploy token can publish Workers, edit DNS and purge cache, and mail-api
  is the Worker that parses untrusted inbound mail, so giving it an account-wide credential for one
  Email Routing call is a poor trade. An earlier revision only warned and fell back, which is not a
  control: a repository where nobody got round to adding the secret would land in exactly the state
  the warning described. The fallback is still reachable via the `allow_deploy_token` input, so it
  is a deliberate, recorded choice rather than the result of an unfinished setup. Create the scoped
  token:

  > Cloudflare → My Profile → API Tokens → Create Token → Custom token
  > **Permissions:** Zone / Email Routing Rules / Edit
  > **Zone Resources:** Include / Specific zone / basyrix.com

  Add it as `MAIL_CF_API_TOKEN` and re-run the workflow. That permission covers
  `/email/routing/rules`, which is all mail-api calls; it does **not** cover the top-level
  `/email/routing` enable endpoint, which mail-api never calls — the same distinction recorded in
  `docs/cloudflare-email-setup.md`.
- **Microsoft 365**: the four `MS_*` values, plus `User.ReadWrite.All` (create users) and
  `Organization.Read.All` (list licence SKUs) on top of the mail permissions in §3.1 — all
  admin-consented. Scope the app with the application access policy in §3.2.
- `MAIL_DOMAIN` restricts which domain mailboxes may be created on. `no-reply`, `postmaster`,
  `abuse` and `mailer-daemon` are reserved and cannot be reassigned.

## 11. Per-user mailboxes

Mail is no longer one shared stream. Each mailbox has **members**, and a person sees only the
mailboxes they are a member of.

| Concept | How it works |
|---|---|
| Personal mailbox | A mailbox with one member. Set an **Owner** when creating it, or add a member later. |
| Shared mailbox | The same thing with several members — there is no separate type, because the only difference is who is on the list. |
| Read vs send | Each membership is *read + send* or *read only*. Sending, editing drafts and revoking secure links need the send right. |
| Unassigned mail | Mail delivered to an address no mailbox claims (e.g. `support@` before it is adopted). Visible to platform admins only. |

**What decides which mailbox a message is in.** Inbound mail is filed by its *envelope* recipient —
the address Email Routing actually delivered to (`inbound_email.to_address`) — not the `To:` header,
so a forged header cannot place a message in someone else's mailbox. Drafts, Sent and Failed belong
to the mailbox they are *from*.

**Enforcement is in the reads, not the UI.** Every provider read takes a `MailboxScope`
(`src/providers/types.ts`), so listing, opening a message, downloading an attachment, and fetching
composer media are all filtered to the caller's mailboxes in the query itself. Asking for a message
or mailbox outside them is a 404, the same answer as one that does not exist.
`test/mailboxes.test.ts` runs these queries against real SQLite and was checked to fail when the
scope is removed.

**One address, one mailbox.** Because mail is filed by address, an address is unique across every
mailbox row — every tenant and every backend (`mail_mailbox_address_global`). Membership of a row
whose address another row also claims grants nothing, so authorisation stays correct even on a
deployment where pre-existing duplicates stopped that index being built.

**Indexed.** Mailbox reads use `lower(to_address)` on `inbound_email` (index owned by auth-api,
`inbound_email_to_lower`) and `(lower(from_address), folder)` on `mail_message`; tests assert the query
plans use them, so a mailbox load costs that mailbox's mail, not every message ever received.

**The portal never shows demo data for an answer it got.** Demo fixtures are for a backend that
cannot be reached at all. Any HTTP response — a 403 for a mailbox you can't open, a Graph
access-policy refusal — is shown as the error it is.

**From is enforced.** Before this, the composer's From address was taken from the request unchecked —
anyone with Mail access could send as any address on the domain. A draft's From must now be a
mailbox the sender may send as, re-checked again at send time so a revoked membership takes effect
immediately.

**Admins.** Platform admins manage mailboxes and membership and read unassigned mail. They do **not**
read other people's mailboxes by default. `MAIL_ADMIN_OVERSIGHT=true` (in `wrangler.toml` `[vars]`)
turns on oversight: admins can then open every mailbox, **read-only**, flagged in the UI, and every
read is logged as a `mail.oversight_access` line — a reasonable thing to alert on. An admin who needs
to *send* as a mailbox adds themselves as a member, which is visible on the admin page.

**Membership needs Mail access.** Only active accounts already approved for Mail (the `mail` role, or
admin) can be added to a mailbox. Membership chooses *which* mailboxes; the role still decides whether
someone may use Mail at all, so adding someone to a mailbox can never quietly stand in for approving
them.

### API

| Method | Route | Purpose |
|---|---|---|
| GET | `/mailboxes` | The mailboxes the caller can open, with `can_send` and `access` (`member`/`oversight`) |
| GET | `/folders?mailbox=` · `/messages?mailbox=&folder=` · `/messages/:id?mailbox=` | Scoped reads; `mailbox` defaults to the caller's first |
| PUT | `/admin/mailboxes/:id/members/:userId` | Add a member or change `can_send` |
| DELETE | `/admin/mailboxes/:id/members/:userId` | Remove a member — effective on their next request |
| POST | `/admin/mailboxes` | Now also takes optional `owner_user_id` |

### Microsoft 365

The same model carries over unchanged: Graph reads use the mailbox's address as `/users/{address}`
and sends go out as the From mailbox, so each portal mailbox maps to a real Exchange mailbox. Add
every mailbox to the application access policy's scope group (§3.2).

