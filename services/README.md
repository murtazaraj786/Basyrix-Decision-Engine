# services/

Five independent DSL-engine services, plus one deliberation/orchestration
service (`council-api`) and one plain persistence service (`automations-api`),
one repo. The five DSL engines are each their own Cloudflare Worker
with its own DSL compiler, policy gate, D1 audit trail, and deploy target --
no shared runtime or shared audit database between them:

| Service | Engine | D1 database | Seeded content |
|---|---|---|---|
| `secops-api/` | SecOps | `basyrix-secops` | 11 policies / 11 workflows: `wf-001` OIDC token reuse → isolate, `wf-002` brute-force → lock account, `wf-003` phishing → quarantine, `wf-004` ransomware → isolate endpoint (added 2026-07-23), `wf-005`–`wf-009` DLP/lateral movement/privilege escalation/C2/MFA fatigue, `wf-010`–`wf-011` baseline drift → remediate (added 2026-08-12). Also the security baselines layer: 183 baseline files extracted from the `SecurityBaselines` repo + 24 fail-closed posture policies, served at `/baselines*` |
| `dataops-api/` | DataOps | `basyrix-dataops` | `governance.data.residency_enforce_v1` policy, `wf-002` |
| `govops-api/` | GovernanceOps | `basyrix-govops` | `governance.policy_change_approval` policy, `wf-003` |
| `aiops-api/` | AI Ops | `basyrix-aiops` | empty scaffold -- no content defined yet |
| `finops-api/` | FinOps | `basyrix-finops` | empty scaffold -- no content defined yet |
| `council-api/` | Basyrix Council (multi-model deliberation + shared workspace, added 2026-07-22) | `basyrix-council` | `governance.council.auto_publish_v1` policy — see `llmcouncil.md` at repo root |
| `code-api/` | Basyrix Code: per-tenant GitHub connector, GitHub Actions scanning, and an approval-gated code and app builder on Council models (added 2026-12-25) | created on first deploy | no seeded content, see its README |
| `automations-api/` | Saved-workflow persistence for `app/automation.html` (added 2026-07-22) | `basyrix-automations` | no seeded content — a pure CRUD store, see its own README |
| `threatops-api/` | ThreatOps (dark-web/breach threat intel → gated response, added 2026-07-24) | `basyrix-threatops` | 4 policies / 4 workflows, plus a customer asset inventory + findings/risk-scoring store not present on the other engines — see its own README and `spec/03-threatops-engine.md` |
| `spyshield-api/` | Shield diagnostics and indicator checks, consumer history/deletion, contextual capability review, Family safety, shared fleet scan logic | `spyshield` | Bundled dated indicator snapshot and daily published-feed refresh; see its [README](spyshield-api/README.md) |
| `spyshield-business-api/` | Tenant-scoped enrolled-device scans, fleet enrollment, SecOps forwarding and signed webhooks | `spyshield` (shared) | See [Shield service split](../docs/shield-split.md); Rust endpoint preview serves separate device/security routes |

Database names dropped the `-audit` suffix on 2026-07-22 (all were still
empty at the time, 0 tables each — a plain rename via delete-and-recreate,
no data migration needed). `secops-api` also stopped sharing a database with
`legacy-monolith-api` in the same pass — see its own README for why.

`council-api/` and `automations-api/` do not duplicate `engine.ts` -- their
execution models (deliberation fan-out/rank/synthesize; plain CRUD) are
different shapes from the Fabric DSL the other five compile and run, so
neither force-fits it. See `llmcouncil.md` for `council-api`'s reasoning and
`services/automations-api/README.md` for the other.

Each service's `src/engine.ts` (DSL compiler, fail-closed policy evaluator,
topological workflow executor, D1 audit read/write, multi-provider LLM
reasoning) is a **verbatim duplicate** across all five -- this is deliberate.
"Fully independent" means no engine imports another engine's compiler or
writes to another engine's audit trail. If the compiler logic needs to
change, it changes in five places on purpose.

`src/data.ts` differs per service -- it's the only file that's actually
different business content (which policies, controls, workflows, and
reasoner configs that engine owns).

## Recovery context

All five services originate from a single Cloudflare Worker
(`basyrix-decision-engine`) that was live in production with a real D1
database and Workers AI binding, but had **no source in any of the four
Basyrix repos** -- it existed only as a deployed bundle. The engine/gate/audit
logic was reconstructed from that bundle (see each service's README for the
recovery note) and then split into these five independent services.

The original combined Worker is still running in Cloudflare, serving both
the API and `app/`'s static assets from one deployment. It has **not** been
touched or redeployed. Cutting production traffic over from that monolith to
these five split services -- and retiring it -- is a separate decision for
later, not made as part of this split.

That original Worker's source is now captured in git for the first time at
`services/legacy-monolith-api/`, verified line-by-line against a fresh pull
of the live deployed bundle -- see that directory's README for the
verification details and for which `wrangler.toml` fields remain
unconfirmed inferences.

## Testing

`threatops-api/` breaks the "`src/data.ts` is the only different file" rule
in one place: it also has `src/threat-intel.ts` (asset inventory, findings
ingestion, correlation, risk scoring) with no equivalent in the other six
services, because ThreatOps findings need to exist and be scored *before*
they become a workflow's `trigger_event` — the other five engines' triggers
all originate from an external system (Sentinel, Defender, a residency scan)
that already has its own store.

Every service has `vitest` wired up, run per-service:

```bash
cd services/<name>-api
npm install
npm run test          # one-shot
npm run test:watch    # TDD loop
```

`test/fake-d1.ts` is a hand-rolled in-memory stand-in for the D1 binding --
it matches the exact query shapes `engine.ts` issues against the `audit`
table (nothing more), which keeps tests fast and dependency-free instead of
pulling in `@cloudflare/vitest-pool-workers` + a real `workerd`/miniflare
process. If a service's SQL surface grows past what the fake understands,
extend `fake-d1.ts` rather than reaching for the heavier pool-workers setup
unless the extra fidelity is actually needed.

`test/engine.test.ts` is currently identical across all five services --
expected, since `engine.ts` is a verbatim duplicate everywhere (see above).
It covers the invariants `compileWorkflow` enforces at compile time (gate
required on every action, gate must be in the action's dependency chain, no
cycles, audit required as terminal node, `rationale_required` and
`credential_mode` not author-configurable), `evaluatePolicy`'s fail-closed
behavior (unresolved field, unresolvable comparison, unknown `policy_ref`
all deny), `controlStatus`'s compliant/drift/gap classification, and
`executeRun`'s gate-allow/gate-deny paths end to end against the fake D1.

**Going forward, new engine behavior is written test-first**: add or extend
a `test/*.test.ts` case that encodes the requirement and watch it fail,
then implement against it. This applies to real content going into
`aiops-api` and `finops-api` (both empty scaffolds today) and to any new
policies, workflows, or compiler rules added to `secops-api`,
`dataops-api`, or `govops-api`. Code that predates this convention
(`data.ts` seed content, the Hono routes in `index.ts`, everything outside
`services/`) is not being retrofitted wholesale -- it gets tests when it's
next touched, not as a separate cleanup pass.

## Not yet done

- `spec/00-master-architecture.md` and `spec/01-fabric-backbone.md` now carry
  a "Parked" banner (2026-07-23) rather than a rewrite -- the cross-engine
  Fabric positioning is on hold while the focus is Hyper-Automation + the
  SecOps engine, not being maintained as current. `policy/policy-as-code.md`
  still describes the schema each engine's gate actually uses and is
  unaffected.
- CI/deploy automation for the seven Workers now exists:
  `.github/workflows/deploy-workers.yml` runs `wrangler deploy` per service
  on every push touching `services/*-api/**`.
- `dataops-api`, `govops-api` still have their original single seed
  workflow/policy each; `aiops-api` and `finops-api` remain empty scaffolds.
  `secops-api` is the one being actively built out (11 policies / 11 workflows
  plus the security baselines catalog and posture layer as of 2026-08-12) since
  it's the current priority alongside Hyper-Automation.
- `threatops-api` (added 2026-07-24) has no dark-web/Telegram/Discord
  crawlers, no live AI classifier wired ahead of ingest, no SOC Monitor
  bridge, and no multi-tenant RBAC/SSO — see its own README's "Not yet done"
  and `spec/03-threatops-engine.md` for the full gap list and the design for
  closing it.
