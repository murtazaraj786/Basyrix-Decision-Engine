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

### 3.2 Scope the app to one mailbox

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
