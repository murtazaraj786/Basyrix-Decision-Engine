# Key rotation

Every secret the platform holds, how it rotates, and what is automatic. Values are never printed, logged
or returned by any API. A key counts as **due** after 90 days; Access (`access.basyrix.com`, Keys panel on
Connections) records rotations and shows the state for the keys it reads.

## Inventory

| Key | Held by | Rotation | Automated |
| --- | --- | --- | --- |
| `JWT_SIGNING_SECRET` (HS256 session) or `MLDSA_*` (ML-DSA-87 session) | Issuer: `auth-api`. Verifier: every Worker | Overlap with `*_NEXT`, below | No. Runbook only |
| `TORQ_INGEST_API_KEY` and its three senders | `secops-portal`, `secops-api`, both Shield APIs | `scripts/rotate-secops-ingest-key.sh`, see [secops-ingest-key.md](secops-ingest-key.md) | Yes, no gap on a clean run |
| `ACCESS_TOKEN_KEY` | `access-api-rs` | `ACCESS_TOKEN_KEY_PREVIOUS` plus Re-encrypt | Re-encrypt is one click; the Worker secrets are yours |
| `ACCESS_SECRET_<NAME>` (app secrets, SecOps delivery key) | `access-api-rs` | Add a new secret, **Switch secret**, test, delete the old one | Switch is one click |
| The source credential behind an `ACCESS_SECRET_` (Entra app secret, Okta token, CIPP client) | The source system | Create the new one there first, then Switch | No |
| Basyrix API keys (minted per person, scoped) | `auth-api` D1 (hash only) | Mint a new key, move the caller, revoke the old one | No |
| `MS_CLIENT_SECRET`, `CF_API_TOKEN`, `MISP_INGEST_API_KEY` | Their Workers and CI | Replace at the provider, then `wrangler secret put` | No. Outside this change |

Not covered here: deploy credentials for GitHub Actions, and any key held by a person (passwords, passkeys).

## Basyrix session key (HS256 or ML-DSA-87)

The verifier side now accepts a second key for the length of a rotation. Set it with the `_NEXT` names:
`JWT_SIGNING_SECRET_NEXT`, or `MLDSA_PUBLIC_KEY_NEXT` with `MLDSA_KEY_ID_NEXT`. It is verification only,
ignored when incomplete, too short, undecodable or identical to the primary, and never lets the ML-DSA
profile fall back to HS256. Rust verifiers (`basyrix-auth`) and the TypeScript ones
(`services/shared/auth`) behave the same. The MFA challenge and enrollment tokens still use only the
primary key and live 5 and 15 minutes, so a sign-in in progress at the moment of the switch has to restart.

Order matters. Verifiers first, issuer last:

1. Generate the new key offline: `node scripts/generate-mldsa-keys.mjs --out-dir <new empty dir>`
   (HS256: `openssl rand -base64 32`). It refuses an existing directory and prints no key values.
2. On **every** verifying Worker (the Workers with `AUTH_TOKEN_PROFILE` in `wrangler.toml`), set the new
   public key and key id as `MLDSA_PUBLIC_KEY_NEXT` and `MLDSA_KEY_ID_NEXT` (HS256: `JWT_SIGNING_SECRET_NEXT`).
   Sessions are unchanged. Check one Worker before the rest.
3. On `auth-api`: make the new key the primary and keep the old public key as `*_NEXT`, so it can still
   verify sessions it issued earlier. Put the new private key in `MLDSA_PRIVATE_KEY`. New sessions are now
   signed by the new key and every verifier already accepts it.
4. Wait until every session signed by the old key has expired, or revoke them all.
5. On every verifier: make the new key the primary and delete `*_NEXT`. On `auth-api`: delete `*_NEXT`.
6. Record it under **Mark rotated**, and securely destroy the old private key.

If step 3 goes wrong, set the old key back as primary: step 2 changed nothing for existing sessions.
Rotating without the overlap invalidates every session, which is why this order exists.

## ACCESS_TOKEN_KEY (the stored GDAP sign-in)

1. Make a new key: `openssl rand -base64 32`.
2. `wrangler secret put ACCESS_TOKEN_KEY_PREVIOUS` with the **old** value, then `wrangler secret put
   ACCESS_TOKEN_KEY` with the new one. Reads try the new key, then the previous one. Every sign-in read
   that needs the previous key is sealed again under the new one on the spot.
3. In Access, press **Re-encrypt sign-ins**. It reports moved, already current, and any it could not read.
4. The previous key is shared by every tenant on the Worker. Delete `ACCESS_TOKEN_KEY_PREVIOUS` only after
   each tenant has re-encrypted with no failures. Then press **Mark rotated**.

If the key is replaced without keeping the old one, the stored sign-ins cannot be read. The connection
reports it, and **Sign in** on the partner connection replaces them. Nothing else is lost.

## Collection secrets (`ACCESS_SECRET_<NAME>`)

1. Create the new credential at the source (a second client secret on the Entra app, for example). Both work
   at the same time, so there is no gap.
2. `wrangler secret put ACCESS_SECRET_<NAME>_2`.
3. In Access, **Switch secret** on the old name. Every connection, and the nightly SecOps delivery, that used
   it now uses the new one. Press **Test** on each.
4. Delete the old secret at the source, then `wrangler secret delete ACCESS_SECRET_<NAME>`.

The Keys panel lists a name only while something uses it, so a switched-away secret drops off the list.

## What is not built

- No scheduled reminder outside the Keys panel, and no alert when a key is due.
- Rotation records are kept per tenant in Access. Keys held by other services are not tracked there.
- The session key runbook is manual, and the new overlap code has run only in host tests, not on a deployed Worker.
- Rotation of `MLDSA_PRIVATE_KEY` cannot be done from the page, by design: the issuer key never reaches Access.
