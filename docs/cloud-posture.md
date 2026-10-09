# Cloud posture connections

The SecOps Cloud posture view scans AWS configuration with read-only API calls. Connect an IAM user
with the AWS-managed `SecurityAudit` policy. Use a dedicated access key, and select the AWS regions
to evaluate (default `us-east-1`). IAM is global. The caller's account ID comes from STS, not the
form. A user with insufficient read permissions receives an `error: missing permission` result for
the affected check; that control does not pass. Review the exact API calls in
`secops/soc-monitor/worker/src/cspm/checks-aws.ts` when adding a tighter custom policy.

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
letting a browser choose a URL.

Local integration test:

```sh
docker run -d --name basyrix-floci-cspm -p 4566:4566 floci/floci:latest
cd secops/soc-monitor/worker
FLOCI_URL=http://localhost:4566 bash test/seed-floci.sh
FLOCI_URL=http://localhost:4566 npx vitest run test/cspm-floci.integration.test.ts
```

The same seed and test run in the `AWS CSPM against Floci` CI job. Floci's default credentials
accept any nonempty values, so permission errors are covered by mocked AWS responses instead.
