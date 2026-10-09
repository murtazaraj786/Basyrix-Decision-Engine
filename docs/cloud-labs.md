# Basyrix cloud and security engineering labs

`labs.basyrix.com` serves the training catalogue, private cloud exercises, saved practice history,
and downloadable assessments. Learners use the existing Basyrix login. A session gets a distinct
Durable Object and Floci Container; it never uses a customer's cloud credentials or connection.

## Curriculum

| Exercise | Cloud | Controls assessed |
| --- | --- | --- |
| Protect an AWS workload | AWS | Public bucket policy, versioning, secure transport, public SSH |
| Reduce GCP exposure | GCP | Public bucket IAM, uniform access, public SSH firewall |
| Harden Azure services | Azure | Public NSG SSH and SQL, PostgreSQL, MySQL firewall ranges |
| Limit OCI access | OCI | Public Object Storage bucket and broad tenancy IAM policy |

Each objective has an inspection request, guidance, a live CSPM check, and a guided repair. A scan
returns pass, fail, or error for every objective. Missing resources and API errors remain errors.
Completion requires all objectives to pass. Reports include the assessment time, learner ID,
resource IDs, check IDs, details, remediation, and CIS references. The saved assessment remains
available after the session ends.

The catalogue lives in `frontends/labs/src/catalog.ts`. The training engine imports the checks
from `secops/soc-monitor/worker/src/cspm/`; it executes the checks selected by the exercise through
`fetchImpl` into the session's Container. Production CSPM scans still execute their full check set.

## Session lifecycle

- Sign-in uses `AUTH_API /auth/me` and the shared SecOps read permission. API keys and guests cannot
  start labs. Session lookups require both the authenticated tenant and learner ID.
- Each learner may start four labs per UTC day and have one open session per exercise. Atomic SQL
  counters and a unique partial index enforce the limits even when requests race.
- Starting a session reserves it in D1. The first scan prepares and assesses the emulator. The UI
  displays immediate progress while the Container starts.
- A five-minute D1 operation lease serializes scans, inspections, repairs, and session termination.
  An interrupted request leaves a lease that expires; other users cannot claim that session.
- Creation writes an emulator readiness marker last. Seeding can resume after a partial failure.
  Repair actions are stored in D1 and safely replayed before subsequent operations, including after
  an idle Container restart. Repairs work in any order and preserve previously repaired controls.
- Containers sleep after 15 minutes of inactivity and have outbound Internet disabled. Ending a
  session destroys its Container while retaining its progress and assessment in D1.

## API

All routes are under `/api/labs`, authenticated, and return `Cache-Control: no-store`.

| Method | Route | Behavior |
| --- | --- | --- |
| GET | `/api/labs` | Catalogue and the learner's latest 50 sessions |
| POST | `/api/labs` | Reserve a session with `{ "exercise_id": "aws-foundations" }` |
| GET | `/api/labs/:id` | Saved session and exercise |
| POST | `/api/labs/:id/scan` | Prepare, recover, and assess the live emulator |
| POST | `/api/labs/:id/fix` | Apply `{ "objective_id": "bucket-policy" }` |
| POST | `/api/labs/:id/inspect` | Read the curriculum's selected `{ "path": "..." }` |
| POST | `/api/labs/:id/end` | End the session and destroy its Container |
| GET | `/api/labs/:id/report` | Download the saved assessment as JSON |

Inspection accepts only targets explicitly listed in the exercise. AWS EC2 inspection uses the
read-only `DescribeSecurityGroups` query action; other inspections use GET. The browser cannot
choose a host, cloud credential, Container ID, or arbitrary write operation. Cross-origin writes
are rejected. A busy session returns 409; the daily start limit returns 429.

## Emulator boundaries

The four images are Floci AWS, GCP, Azure, and OCI from `docker.io/floci/`. Production
references are pinned by digest in `wrangler.toml`: Cloudflare rejects `latest` tags. Update
those digests after verifying fresh emulator contracts. CI continues testing `latest`. The Worker uses ports
4566, 4588, 4577, and 4599 respectively. Every session has its own Container name.

Exercises use in-process management APIs. Docker-backed RDS, ECS, VM instances, AKS, GKE, and data
planes are outside the curriculum. PostgreSQL and MySQL run with Floci Azure's control-plane mock
options. Equivalent mock options disable backing containers in AWS, GCP, and OCI. AWS EC2 mock mode,
disabled VPC network backing, disabled startup reconciliation, and disabled port and volume
publishing keep security group operations in the management plane without Docker discovery delays.

Current Floci Azure does not retain ARM blob container public access or reliably repair Key Vault
recovery and storage HTTPS settings, so those production CSPM checks are excluded from learner
objectives. OCI stores IAM statements and the scanner assesses that configuration; the emulator
itself does not enforce the OCI policy language. The seeded Developers group and Training
compartment make the guided narrow policy refer to existing resources.

## Verification and deployment

Install dependencies in both `secops/soc-monitor/worker` and `frontends/labs`; the latter bundles
the same scanner modules used by SecOps. Run `npm run typecheck`, `npm test`, and
`npm run dry-run` in `frontends/labs`. The dry run verifies all four Container and Durable Object
bindings without deploying them. Run `npm run test:floci` to create fresh disposable local emulators
on random ports, run the live contract, and remove those test containers afterward.

CI's **Cloud labs Worker and four Floci emulators** job starts fresh service containers and runs
`FLOCI_LABS=1 npx vitest run test/engine.integration.test.ts`. It checks interrupted seeding,
initial failures, repairs in reverse order, repeated repairs, final passes, and live inspection.
Route tests use the real SQL `sqlite-d1` adapter for ownership, concurrent starts, operation
leases, rate limits, restart recovery, termination, and saved reports. Browser tests cover the
catalogue and learner flow at 1440px and 390px.

`frontends/labs/wrangler.toml` defines the route, Auth service binding, four Container classes,
and a LAB_DB binding to the existing `secops-portal` D1 database. The training tables have their
own names and are created through `ensureSchema`. The Deploy Apps workflow installs both scanner
and labs dependencies before publishing the Worker. A merge to main triggers production deployment;
merge or manual production deployment requires the user's explicit approval.
