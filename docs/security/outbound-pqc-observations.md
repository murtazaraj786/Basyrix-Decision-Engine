# Outbound PQ compatibility

Read-only checks on 2026-10-18 from a GitHub-hosted runner, Node 26.11.1,
with certificate and hostname verification enabled. No production settings changed.
[Successful run](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/39168557600).
Raw endpoint results: [outbound-pqc-verification.json](outbound-pqc-verification.json).

| Destinations | Observed transport |
| --- | --- |
| Google Map Tiles, Maps JavaScript, Places, Maps static assets | TLS 1.3, X25519MLKEM768 |
| IPsum, Tor Project, Spamhaus DROP, GeoIP (including redirect), Cloudflare DNS | TLS 1.3, X25519MLKEM768 |
| URLhaus, ThreatFox, Feodo Tracker, MalwareBazaar | TLS 1.3 rejected; ordinary verified requests succeeded over TLS 1.2, X25519 |
| Emerging Threats | Forced TLS 1.3 reset; ordinary verified request succeeded over TLS 1.2, P-256 |
| OpenPhish | Initial host accepted classical TLS 1.3/P-384 but rejected hybrid-only; redirects to GitHub raw, which accepted hybrid TLS |

None of the initial endpoints accepted a separate TLS 1.3 offer restricted to
SecP256r1MLKEM768 and SecP384r1MLKEM1024. This is not a determination of FIPS
module validation or Cloudflare's precise allowed-group policy.

The nine configured scheduled feeds are in `secops/soc-monitor/worker/src/index.ts`
and `feeds.ts`; these are real outbound dependencies without paid app accounts.
Google 3D imagery is an explicit exception to the self-hosted basemap default:
`integrations/gods-eye-view/README.md` and `frontends/godseye/src/gateway.ts` describe
runtime Google configuration. Browser imagery requests go directly to Google;
the zone origin policy does not control their TLS. Godseye's Container has its
own outbound runtime; these checks do not establish which zone settings apply
to that runtime.

Keep automatic key exchange on. These observations do not justify enabling
both PQ and FIPS restrictions across all origin paths. Cloudflare documents the
origin compliance filters as applying to TLS 1.3; they are not proof that legacy
TLS 1.2 paths are eliminated. Verify the actual Cloudflare-origin behavior before
enforcing restrictions. Full (strict) remains the appropriate certificate
validation mode for applicable origins with valid certificates.

OpenPhish's redirect target offers a possible way to avoid its classical first
hop, subject to reviewing provider support and changing the configured source.
Other classical-only feed sources need replacement, a provider upgrade, or an
explicitly documented exception before claiming all outbound traffic uses PQ.
Putting a proxy in front would leave its upstream hop classical.

These are point-in-time independent-client checks, not captured Worker/Container
handshakes, API key/billing validation, or an audit of optional user-configured
integrations. Google root URLs can return HTTP 404 without affecting successful
TLS verification. Public TLS certificates remain classical.
