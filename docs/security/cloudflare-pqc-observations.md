# Cloudflare post-quantum observations

Observed 2026-10-18 around 19:37 UTC from a GitHub-hosted runner using Node 26.11.1
and OpenSSL 3.5.9. Evidence:
[read-only audit run](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/39159560332),
[`cloudflare-pqc-evidence.json`](cloudflare-pqc-evidence.json).

## Verified visitor-to-edge behavior

All 14 discovered A/AAAA/CNAME hostnames negotiated **TLS 1.3 X25519MLKEM768** with
certificate and hostname verification enabled. The probe offered only that hybrid
group, had a 15-second timeout, and made no classical retry. Observed hostnames:

`basyrix.com`, `www`, `atlas`, `auth`, `auto`, `council`, `deceng`, `godseye`, `labs`,
`mail`, `operate`, `sandbox`, `secops`, and `spyshield` (subdomains under basyrix.com).

Every presented leaf certificate had an **EC public key** and an
**ECDSA-with-SHA256 certificate signature** (OID `1.2.840.10045.4.3.2`). No ML-DSA
public edge certificate was observed. These connections therefore demonstrate
hybrid post-quantum **key exchange**, not FIPS 204 post-quantum authentication.
The observations cover this runner, time and handshake profile, not every client,
POP, alternative certificate chain or accepted classical negotiation.

## Verified configuration and remaining gaps

The zone API returned:

| Setting | Observed value |
|---|---|
| TLS 1.3 | on |
| Minimum TLS version | 1.3 |
| Always use HTTPS | on |
| Automatic HTTPS rewrites | on |
| Origin SSL mode | full (not strict) |

DNS enumeration completed in one page. Workers routes and Workers custom domains
were returned, consistent with Workers hosting. This does not prove every route
handler or Worker subrequest avoids external origins.

The updated SSL permission was verified in a fresh audit:

| Origin authentication check | Result |
|---|---|
| Zone AOP setting | Read succeeded; `enabled=false` |
| Zone AOP certificates | Read succeeded; empty inventory |
| Per-hostname AOP settings | Read succeeded; empty inventory |
| Per-hostname AOP certificates | Read succeeded; empty inventory |
| Custom Origin Trust Store | HTTP 401 / code 1450; response references Advanced Certificate Manager, access unresolved |

There are no ML-DSA keys configured in the inspected AOP inventories, and AOP is
not active. Custom Origin Trust Store remains inaccessible. Its response references Advanced
Certificate Manager, but does not establish whether feature entitlement or a further
access restriction is responsible. Its certificates remain unverified. Cloudflare
documentation separately states that COTS requires Advanced Certificate Manager. Provider error messages are classified into fixed
reason codes without retaining arbitrary response text.

The previous 17:34 audit returned HTTP 403 on all origin certificate endpoints;
that is superseded by this audit. No further SSL-read permission change is needed
for the successful AOP reads. Do not enable Advanced Certificate Manager solely
to change Workers' public edge certificates: COTS is an origin-authentication
feature, and enabling it does not perform that replacement.

Cloudflare's current ML-DSA documentation describes **origin** AOP/COTS. Those
controls are not an edge public certificate replacement. Customer-managed origin
certificates are not applicable to the customer-to-Worker hosting hop. For any
separate customer-operated origin, inspect existing public certificates first;
if classical, prepare ML-DSA origin server/client trust, seed-only private key
encoding, Full (strict), hybrid negotiation, and a canary that rejects classical
authentication before rollout. COTS replaces default public CA trust and cannot
be enabled safely without a complete compatible-origin inventory.

The legacy Origin Post-Quantum Encryption API is documented as a **no-op**. No
configuration changes, private key uploads, key rotations or deployments were
performed. The existing public hybrid key exchange needed no enabling change.

The feature branch configures the Repository security workflow to repeat the API
audit and authenticated hybrid edge probes on its daily schedule after merge, as
well as manual audit dispatch. Manual dispatch was verified on this branch. It
fails the edge gate on zero hostnames, timeout, missing hybrid evidence or failed
certificate verification; it never retries classically. Certificate-algorithm
observations remain a separate result and do not assert FIPS module certification.

## Remaining implementation prerequisites

No compatible self-managed origin was identified from the returned Workers routes
and custom domains. Confirm any separately operated TLS origin or load balancer
before a production ML-DSA change. AOP cannot be enabled safely until that origin
trusts and requires the new client CA; COTS requires the provider feature and a
complete compatible-origin trust plan. The current `full` mode is not proof of
authenticated origin TLS and must become `strict` as part of any applicable
reviewed origin rollout. These changes are pending origin identification and
canary evidence, not pending the resolved AOP certificate-read permission.
