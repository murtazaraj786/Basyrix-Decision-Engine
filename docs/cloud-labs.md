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

## Cloud engineering playgrounds and live pricing

Engineering playgrounds start private AWS, GCP, Azure, and OCI accounts with a readiness
marker only. The workbench executes editable native HTTP API deployment plans. A plan
contains a name and 1 to 12 requests, each with a method, relative path, optional text
body, content type, AWS service/JSON target, expected HTTP status, and expected response
text. The starter recipes deploy S3 with an object round-trip, a GCP custom VPC, an Azure
NSG, and a private OCI bucket. A failed expectation stops the plan; earlier writes remain.

All calls use the session's Container binding. Users cannot select another host or another
learner's Container. Authentication, ownership, origin checks, the daily start limit and
operation lease apply to guided labs and playgrounds alike. There is a 100-operation
journal limit per session. Successful writes are retained and replayed after idle restart;
plans should use stable resource names and repeatable operations. Provider-generated
resource IDs may change after restart. Exports are native API plans with a write journal,
not Terraform state. Review API compatibility before adapting a plan to a real cloud.

Hosted operations cover in-process storage, identity, and network configuration APIs.
VM execution, nested Docker, Kubernetes clusters and database runtimes are not provided.
A configuration API response does not prove an application's runtime behavior in a real cloud.

`GET /api/labs/pricing` lists supported regions and presets. `POST /api/labs/pricing`
accepts provider, region, service (`compute` or `storage`), hours (default 730), instances
(default 1), and average monthly storage_gb (decimal GB, default 100). Pricing is fetched
by the Worker, not by the internet-disabled emulator. Current coverage is EC2 t3.micro
Linux, Azure Standard_B1s Linux, GCP N2 Standard 2 vCPU/8 GiB, OCI E4 Flex 1 OCPU/8 GB, and
standard object storage capacity. These compute sizes are not equivalent benchmarks.
Request charges, disks, transfer, support, tax, discounts and free allowances are excluded.
Storage uses graduated tiers where present; GCP storage quantities convert decimal GB to GiB.

Prices come from the AWS public EC2/S3 catalogs, Azure Retail Prices API, Oracle's public
price-list API, and Google Cloud Billing Catalog API. Quotes show source URLs, provider
and retrieval dates, USD unit rates, explicit quantities, and totals. Catalogs are cached
for up to 15 minutes. Missing, ambiguous, incomplete or failed prices return unavailable
with a null total, never a fabricated zero estimate. Emulator activity does not incur
these estimated real-cloud charges.

### Google pricing setup

1. Enable the Cloud Billing API in a Google Cloud project.
2. Create an API key restricted to the Cloud Billing API.
3. Set the `GCP_PRICING_API_KEY` Worker secret in `frontends/labs` using Wrangler or the
   Cloudflare dashboard. Never add the value to source control.

Google pricing remains explicitly unavailable until configured. The key is sent only in
an `X-Goog-Api-Key` header and is never included in source links or API responses.

### Production verification

The owner-authorized temporary learner test verified real Cloudflare Container startup,
inspection, repairs, 100% rescans, reports, and termination for all four clouds on 2026-10-09.
The temporary identity, MFA recovery codes, and training data were removed. Cloudflare
challenged browser automation from the GitHub runner, so signed-in production screenshots
were not verified there. Local Playwright covers desktop 1440px and mobile 390px.

Pricing date provenance: each line includes `provider_date` and `date_kind`. AWS EC2
uses catalog publication time and Oracle uses catalog update time. S3, Azure and GCP use
the rate effective date supplied by their catalogs. Publication dates do not claim a
price began taking effect on that date.

## Embedded official Floci console

Every active lab and engineering playground offers **Open cloud console**, an embedded
browser plus a separate-tab option. The official `floci/floci-ui` image runs on port 4500
beside each emulator. Images are pinned by digest in `frontends/labs/container/`; the
launcher runs both processes and stops the Container if either exits. This requires no
nested Docker socket. Browser access uses `sandbox.basyrix.com`, routed to the Labs Worker.
Create its proxied DNS record with the additive Add app hostname workflow (`worker=labs`).

The gateway requires shared Basyrix authentication and session ownership on every request,
including assets. The `lab` query parameter identifies the private session; it is not an
access token. API calls and navigation retain that parameter, so separate learner tabs
cannot change each other's active emulator. Portal cookies and authorization headers are
never forwarded into the Container. The console uses a separate origin and can be framed
only by `labs.basyrix.com`; the Basyrix frame is sandboxed. Provider API routes are limited
to that session's cloud. Guests, other learners, other tenants and ended sessions are denied.

Console writes use the same operation lease and durable journal as the workbench. Request
bodies are preserved as base64, including binary uploads, with a 64 KB request limit and
100 successful writes per session. Successful changes clear the saved score; learners scan
again to assess the current state. Writes replay in order when an idle Container restarts.
Closing the lab view removes its iframe; an ended session rejects further console access.

This is the upstream Floci interface requested by the owner, with its own visual styling
inside the Basyrix design-system wrapper. It exposes Floci UI's available service views,
not a replica of the production AWS/Azure/GCP/OCI consoles and not every emulator API.
For example, Azure's networking view lists VNets rather than NSGs, and OCI's storage list
covers tenancy buckets rather than all child compartments. The guided inspector and native
API workbench cover those resources. Docker-backed runtime services remain unavailable,
even where their configuration APIs appear in the official UI.

`bash frontends/labs/test/run-console.sh` builds the production wrappers, tests SDK-backed
resource creation/listing/deletion for all four clouds, and runs native console browser
contracts at 1440px and 390px. The production verification workflow also checks authenticated
console HTML, provider isolation, resource mutations, journals and denial after termination.
