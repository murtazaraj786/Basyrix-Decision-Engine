# mail-api

Backend for the Basyrix mail portal at **mail.basyrix.com**. Serves `app/mail.html` (the webmail
surface and multimedia WYSIWYG composer) and `app/secure.html` (the external-recipient decryption
page) through `frontends/mail`.

Full documentation, including the Microsoft 365 cutover: **[`docs/mail-portal.md`](../../docs/mail-portal.md)**.

## The shape of it

```
src/
  index.ts              Hono routes, mounted at /mail. Every route but /health and the
                        secure-link pair is behind the `mail` surface guard.
  providers/
    types.ts            MailProvider — the seam that makes the 365 cutover a config change
    cloudflare.ts       Today: Email Routing inbound, Email Service outbound
    graph.ts            Microsoft 365 via Graph. Raw MIME, so S/MIME + PGP + MIP labels work
    index.ts            resolveProvider() — auto-detects, MAIL_PROVIDER overrides
  encryption.ts         Envelope validation, secure links, passcodes, fingerprints
  mime.ts               RFC 5322 assembly: multipart/mixed > related > alternative, S/MIME, PGP
  sanitize.ts           HTMLRewriter-based sanitisation, both directions
  labels.ts             Purview-compatible sensitivity labels and msip_labels headers
  store.ts              D1 persistence (mail_* tables in the shared auth database)
```

## What this service does not own

Inbound mail. Cloudflare Email Routing delivers to **auth-api's** `email()` handler, which parses
the MIME and writes `inbound_email` / `inbound_email_attachments`
(`services/auth-api/src/inbox.ts`). This service only reads those tables. Duplicating the parsing
here would give one table two writers and two places for the logic to drift.

## Encryption, briefly

`portal` mode is genuinely end-to-end: the content key is generated in the composer's browser, and
only ciphertext plus per-recipient wrapped keys reach this Worker. Nothing here can unwrap one —
this service stores envelopes, mints and redeems the links that address them, and enforces expiry
and open counts. See the header comment in `src/encryption.ts`.

`test/envelope-roundtrip.test.ts` proves the scheme works by reimplementing both browser halves and
showing the payload survives, a wrong passcode fails closed, and the stored envelope leaks no
plaintext.

## Commands

```bash
npm ci
npm run typecheck
npm test
npm run dev
npm run deploy
```

## Configuration

`wrangler.toml` documents every binding and variable. The four that matter for Microsoft 365 are
`MS_TENANT_ID`, `MS_CLIENT_ID`, `MS_MAILBOX` (vars) and `MS_CLIENT_SECRET` (a secret). Setting all
four switches the provider automatically.

`JWT_SIGNING_SECRET` must match auth-api's exactly, or sessions issued there will not verify here.
`.github/workflows/set-jwt-secret.yml` distributes it to every Worker binding `AUTH_DB`, this one
included.
