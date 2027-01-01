# ML-DSA session key rotation

Session and MFA tokens are signed with ML-DSA-87 by `auth-api` and verified by every auth consumer.
Rotation replaces that key pair without signing anyone out until the old key is deliberately retired.

## How it works

Each Worker can hold two key slots. Slot A uses the original names (`MLDSA_PUBLIC_KEY`,
`MLDSA_PRIVATE_KEY`, `MLDSA_KEY_ID`). Slot B uses `MLDSA_B_*`. Every configured slot verifies, and
`MLDSA_ACTIVE_SLOT` (default `A`) picks the one `auth-api` signs with. A token names its key by `kid`, and
a Worker only ever picks among keys it was configured with. A half-configured slot fails closed.

Cloudflare secrets are write-only, so no step reads a value back. State is the set of binding names.

## Phases (workflow "Rotate ML-DSA session keys")

| Phase | What it does | Safe to repeat | Effect on users |
| --- | --- | --- | --- |
| `preflight` | Read-only. Reports whether the Cloudflare token is active and when it expires, the permission groups it holds (where Cloudflare lets it read them), whether all nine auth Workers are readable, and whether `stage` would run. | Yes | None |
| `stage` | New key pair into the empty slot: private on `auth-api` only, public + key ID on every consumer. Signing unchanged. | Refuses if a rotation is in progress | None |
| `activate <slot>` | Sets `MLDSA_ACTIVE_SLOT` on every consumer, `auth-api` last. New sessions are signed with the new key. | Yes | None; sessions under the old key keep verifying |
| `retire <slot>` | Deletes the old slot's secrets everywhere. | **No** | Sessions signed under the old key end |

Order that matters: `stage` must finish on all nine Workers before `activate`, because a consumer that has not
received the new public key rejects tokens signed with it. The script refuses `activate` unless both slots are
installed everywhere, and signs with the issuer last.

## Schedule

1. `stage` runs automatically on the 1st of January, April, July and October. A red run means a rotation was
   already in progress, or a Worker is missing keys. Nothing is changed in that case.
2. After `stage`, run `activate` with the slot named in the checkpoint artifact (`slot`). Confirm in the
   production check that sign-in still works.
3. Wait at least **7 days** (the session lifetime, `SESSION_TTL_SECONDS` in `auth-api`). Then run `retire`
   with the **old** slot. Retiring earlier signs out anyone whose session predates activation.
4. The next `stage` fills the slot that retire emptied.

`retire` cannot tell which slot is signing, so it trusts the slot you give it. Retiring the active slot removes
the issuer key and breaks sign-in until you stage and activate a new one. Always retire the slot you moved
**away from**.

## Rolling back

Before `retire`, run `activate` with the previous slot. After `retire` the old private key is gone: stage a new
key and activate it.

## Not covered

`JWT_SIGNING_SECRET` is only used by the pre-cutover HS256 profile. Production runs the strict ML-DSA-87
profile, so it plays no part in sessions. `COUNCIL_API_KEY`, API keys and the SecOps ingest key
(`docs/secops-ingest-key.md`) rotate by their own procedures.

## Before the first scheduled run

Run `preflight` from the Actions tab, before the quarterly `stage` (1 Jan, 1 Apr, 1 Jul, 1 Oct, 04:17 UTC).
It fails the run, with the HTTP status and no response body, if the `CLOUDFLARE_API_TOKEN` repo secret is
missing, expired or cannot read the Workers. Its checkpoint (`mldsa-rotation-preflight.json`) lists each
check and holds no key material.

Reads cannot prove write access. `stage` writes to `auth-api` first, so a token that cannot write fails
there before any key has changed. To prove it ahead of time, tick `probe_write`: the run writes and
removes a throwaway secret named `ROTATION_PREFLIGHT` on `council-api`. That is a real secret change, so
`council-api` is redeployed twice with unchanged code. The token needs "Workers Scripts: Edit" on the
account.
