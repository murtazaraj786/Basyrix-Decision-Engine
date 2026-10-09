# Cloud posture connections

The SecOps Cloud posture view scans configuration with read-only API calls. A user with insufficient
read permissions receives an `error: missing permission` result for the affected check; that
control does not pass. Each connection selects up to eight regions or locations.

| Provider | Connection setup | Default location | Identity stored on connection |
| --- | --- | --- | --- |
| AWS | Dedicated IAM user with the AWS-managed `SecurityAudit` policy and access key | `us-east-1` | STS account ID |
| Google Cloud | Service-account JSON with Security Reviewer (`roles/iam.securityReviewer`) | `us-central1` | Project ID from key JSON |
| Azure | Service principal with Reader on the subscription; add Storage Blob Data Reader for container inventory | `eastus` | Subscription ID |
| OCI | API signing key for a user with inspect/read policies on compartments, Object Storage and IAM policies | `us-ashburn-1` | Tenancy OCID |

AWS IAM is global. Google OAuth uses a signed service-account JWT with a read-only scope; Azure
uses client credentials for ARM; OCI signs each GET request with the user's RSA key. In a Floci lab,
the corresponding emulator endpoint accepts synthetic credentials and returns the same API shapes.

The `secops-portal` Worker needs `JWT_SIGNING_SECRET`, already required for authentication. Set
`CSPM_ENCRYPTION_KEY` as a separate secret for stronger key separation. Without it, the Worker
derives a CSPM-only AES-GCM key from `JWT_SIGNING_SECRET` through HKDF. Credentials are encrypted
in D1 with a fresh nonce per connection and are never returned by the API. Rotating the encryption
secret requires re-entering connections unless the existing key is retained for migration.

`/cspm/connections` provides list/create; `/:id` provides get/update/delete; `/:id/scan` scans;
`/cspm/results` and `/cspm/summary` show tenant-scoped latest state. High and critical new failures
enter the normal dashboard event and situation correlation path. Event IDs are stable per tenant,
connection, check, and resource. A custom endpoint is accepted only when
`CSPM_ALLOW_FLOCI_ENDPOINT=1` for local Floci development. Do not set that flag on the public
Worker. The future lab site will route emulator calls through a Container binding rather than
letting a browser choose a URL. The scan checks live APIs; it does not use cloud-provider findings
feeds or cached data.

The Azure Blob container check uses ARM container inventory. Floci AZ currently returns a
blob-service object instead of an ARM `value` list for that route, and it does not persist
container public-access settings. The check reports an error for that emulator response, never a
pass. Azure labs use the supported storage-account HTTPS control while production Azure tenants
still receive container checks. Floci AZ runs PostgreSQL and MySQL in management-plane mock mode
inside Cloudflare Containers, so firewall exercises work without a Docker socket.

Local integration test:

```sh
docker run -d --name basyrix-floci-cspm -p 4566:4566 floci/floci:latest
cd secops/soc-monitor/worker
FLOCI_URL=http://localhost:4566 bash test/seed-floci.sh
FLOCI_URL=http://localhost:4566 npx vitest run test/cspm-floci.integration.test.ts
```

The same seed and test run in the `AWS CSPM against Floci` CI job. Floci's default credentials
accept any nonempty values, so permission errors are covered by mocked AWS responses instead.
GCP, Azure and OCI have their own Floci service-container CI jobs using
`test/seed-floci-multicloud.sh` and `test/cspm-multicloud.integration.test.ts`.
