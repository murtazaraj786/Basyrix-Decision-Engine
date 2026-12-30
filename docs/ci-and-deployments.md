# CI and production deployments

Start work on a feature branch and open a pull request before merging into `main`.
`CI` runs on pull requests and selects checks with `scripts/ci/plan.mjs`.
Documentation-only changes finish with the selection job and `CI result`.
`CI result` fails if selection or any selected job fails or is cancelled.
After merge, production deployment and repository security follow their own triggers.

The former Shield CI duplicated API tests, frontend compilation, design rules, Playwright
and Android builds. Those checks now run once in CI. Endpoint and SecOps search browser
workflows are reusable CI jobs. Rust formatting, host/WASM checks and runtime contracts
live in the main Rust job. CI never formats files before testing them.

| Change | Checks and production release |
| --- | --- |
| SecOps search page | Design, page/browser/route checks and SecOps shell; no backend or desktop build |
| Shield protection page | Design, page/browser/route checks and Shield shell; no backend or Android build |
| Desktop agent | Linux/Windows checks. Run `CI` manually to build the unsigned Windows preview artifact. |
| Browser extension | Policy, credential and management-page contracts; unpacked extension artifact |
| One TypeScript API | Its tests/typecheck and its deploy, if it is already an active Worker |
| Shield API source | Both TypeScript Shield Workers, because business imports the main API source; Rust compatibility contracts |
| Rust SecOps source | Rust workspace/contracts and the SecOps data Worker; no automations or Shield deployment |
| Shared Rust library or lockfile | All affected Rust Workers; no TypeScript Workers or frontend release |
| Shared auth | All TypeScript verifiers, portal and frontend consumers; issuer waits for them to succeed |
| Shared frontend module/chrome | Every frontend consumer; no backend release |
| CSPM scanner | Portal and Labs checks/deployments, including emulator contracts |
| Atlas source/design build inputs | Atlas checks and shell release |
| Marketing/catalog | Marketing validation and a selected platform release; catalog also builds the SecOps data Worker |
| Documentation | Selection, final gate and existing security checks; no platform release |

Page tests still exercise the full app regression suite when app files change. The slower
three-browser PQ mail matrix runs for mail and shared browser dependencies. Browser downloads
are cached by OS, dependency lock and matrix selection; every run still installs/verifies
the selected engines and OS libraries, including after a partial cache restore. New/unmapped
app assets conservatively release all frontend consumers; test/config files do not deploy.
Changes to `ci.yml`, `changes.yml`, or the selector run planner tests and CI wiring checks
alongside the suites selected for the other changed files. Run `CI` manually on the feature
branch for full-suite verification.
Register new services and shared dependencies in the selector, with a regression scenario.
Parked TypeScript services remain tested and are not automatically deployed.

## One production owner per Worker

`Deploy platform` (`deploy-workers.yml`) is the only automatic platform deployment entry
point. Its API matrix contains only changed active APIs. Apps, Shield, SecOps and the Rust
automations pilot are reusable workflows selected by the same plan. Shield and SecOps
each select frontend/backend independently. A UI-only release does not rebuild a Rust
Worker, re-provision its secrets or request ingest-key rotation.

The platform workflow serializes releases with `cancel-in-progress: false`. Within a
release, portal/API deployment precedes Shield provisioning; Shield business and endpoint
provisioning precede SecOps provisioning. Only one job in this release can wait on the
shared ingest-key lock at a time. This prevents the previous pending-job collision between
independent workflows. Issuer deployment waits for all selected verifier releases, accepts
intentionally skipped jobs and refuses to proceed after a failure or cancellation.

GitHub can replace a pending concurrency run. Deployment selection therefore compares
against the last successful **push** run of this platform workflow, rather than only the
latest push's `before` SHA. A failed, cancelled or `[skip deploy]` run cannot advance that
checkpoint. Later releases include outstanding changes, even after an intervening pending
run was cancelled. A stale run whose SHA is already covered by a newer successful release
does nothing. An absent/unavailable Git base conservatively selects everything; an Actions
API read failure stops selection rather than guessing. The first release after this
workflow transition performs a full platform release.

Manual `Deploy platform` from main is an explicit full platform release. Feature-branch
production dispatches are skipped. `[skip deploy]` postpones platform deployment until a
later release; it does not erase the changes from the checkpoint range. Main deployment
selection does not use GitHub's truncated changed-file list.

Marketing is a reusable release owned by Deploy platform and waits for the selected SecOps backend, as does Atlas frontend deployment. Home keeps its narrowly scoped workflow. Atlas branch preview is manual,
so a PR does not also repeat Atlas checks/deployment on every branch push. The obsolete
Atlas Pages/duplicate Home deployment workflow was removed. Domain setup, security audits,
key maintenance, Android release and live Labs verification remain available.

## Validate routing changes

Run `node --test scripts/test/ci-plan.test.mjs` and actionlint 1.7.12 against all workflow
files. CI downloads the versioned actionlint binary and verifies its pinned SHA-256 before
execution. The routing tests include multi-commit pushes, renames/deletions, PR merge-base
comparison, shared dependencies, parked services and deployment checkpoint recovery.
Inspect the selection job's step summary to see exactly why a workflow selected work.
Actual production release behavior must be observed on main after merge; PR CI does not
deploy production Workers.

## EU-only data

`scripts/ci/eu-only.mjs` runs in the `changes` job, which every CI and deploy job depends on. A Worker that points at a database or bucket
outside the EU, leaves out a `database_id` (Wrangler would then create one), adds an unreviewed kind of store or drops its Frankfurt
placement fails the pull request. Before a release it also asks Cloudflare that every database and the mail bucket is locked to the EU.

To add a database, create it with `--jurisdiction eu`, since the lock cannot be added later, and list it in that script. The six parked
services still name old databases and cannot be released until they have EU ones.
