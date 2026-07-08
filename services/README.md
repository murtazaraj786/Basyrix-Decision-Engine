# services/

Five independent engines, one repo. Each is its own Cloudflare Worker with its
own DSL compiler, policy gate, D1 audit trail, and deploy target -- no shared
runtime or shared audit database between them:

| Service | Engine | D1 database | Seeded content |
|---|---|---|---|
| `secops-api/` | SecOps | `basyrix-audit` (existing prod DB) | `governance.identity.auto_isolate_v2` policy, `wf-001` |
| `dataops-api/` | DataOps | `basyrix-dataops-audit` | `governance.data.residency_enforce_v1` policy, `wf-002` |
| `govops-api/` | GovernanceOps | `basyrix-govops-audit` | `governance.policy_change_approval` policy, `wf-003` |
| `aiops-api/` | AI Ops | `basyrix-aiops-audit` | empty scaffold -- no content defined yet |
| `finops-api/` | FinOps | `basyrix-finops-audit` | empty scaffold -- no content defined yet |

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

## Not yet done

- `spec/00-master-architecture.md`, `spec/01-fabric-backbone.md`, and
  `policy/policy-as-code.md` still describe "one DSL, one gate, one audit
  trail, shared across all five engines." That positioning is now stale --
  it describes the pre-split monolith, not this layout. They need a rewrite
  pass to match the fully-independent model before external readers hit the
  contradiction.
- CI/deploy automation for these five Workers -- none exists yet. Each has a
  `package.json` with a `deploy` script (`wrangler deploy`) runnable locally,
  but nothing in `.github/workflows/` runs it yet.
