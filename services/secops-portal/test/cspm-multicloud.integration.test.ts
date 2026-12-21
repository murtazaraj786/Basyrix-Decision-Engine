import { expect, it } from "vitest";
import { GcpApi } from "../src/cspm/gcp";
import { runGcpChecks } from "../src/cspm/checks-gcp";
import { AzureApi } from "../src/cspm/azure";
import { runAzureChecks } from "../src/cspm/checks-azure";
import { OciApi } from "../src/cspm/oci";
import { runOciChecks } from "../src/cspm/checks-oci";

it.skipIf(!process.env.FLOCI_GCP_URL)("scans seeded GCP controls", async () => {
  const api = new GcpApi({ project_id: "floci-local", client_email: "lab@floci-local.iam.gserviceaccount.com", private_key: "lab" }, process.env.FLOCI_GCP_URL);
  const results = await runGcpChecks({ api, project: "floci-local", regions: ["us-central1"] });
  for (const id of ["gcp-bucket-public-iam", "gcp-bucket-uniform-access", "gcp-firewall-admin", "gcp-kms-rotation", "gcp-project-basic-user"]) expect(results.some((r) => r.check.id === id && r.status === "fail"), id).toBe(true);
  expect(results.find((r) => r.check.id === "gcp-bucket-uniform-access" && r.resource === "basyrix-gcp-clean")?.status).toBe("pass");
  expect(results.find((r) => r.check.id === "gcp-bucket-public-iam" && r.resource === "basyrix-gcp-clean")?.status).toBe("pass");
}, 60_000);

it.skipIf(!process.env.FLOCI_AZ_URL)("scans seeded Azure controls", async () => {
  const api = new AzureApi({ tenant_id: "floci", client_id: "lab", client_secret: "lab", subscription_id: "00000000-0000-0000-0000-000000000001" }, process.env.FLOCI_AZ_URL);
  const results = await runAzureChecks({ api, subscription: "00000000-0000-0000-0000-000000000001", regions: ["eastus"] });
  for (const id of ["azure-nsg-admin", "azure-sql-firewall", "azure-postgres-firewall", "azure-mysql-firewall", "azure-vault-recovery", "azure-storage-https"]) expect(results.some((r) => r.check.id === id && r.status === "fail"), id).toBe(true);
  expect(results.find((r) => r.check.id === "azure-nsg-admin" && r.resource.includes("basyrix-clean"))?.status).toBe("pass");
  expect(results.find((r) => r.check.id === "azure-blob-public" && r.resource.endsWith("/basyrix-blob-public"))?.status).toBe("fail");
  expect(results.find((r) => r.check.id === "azure-blob-public" && r.resource.endsWith("/basyrix-blob-private"))?.status).toBe("pass");
}, 60_000);

it.skipIf(!process.env.FLOCI_OCI_URL)("scans seeded OCI controls", async () => {
  const tenancy = "ocid1.tenancy.oc1..flocilocaltenancy0000000000000000000000000000000000000000";
  const api = new OciApi({ tenancy_ocid: tenancy, user_ocid: "ocid1.user.oc1..lab", fingerprint: "lab", private_key: "lab", region: "us-ashburn-1" }, process.env.FLOCI_OCI_URL);
  const results = await runOciChecks({ api, tenancy, regions: ["us-ashburn-1"] });
  for (const id of ["oci-public-bucket", "oci-broad-policy"]) expect(results.some((r) => r.check.id === id && r.status === "fail"), id).toBe(true);
  expect(results.find((r) => r.check.id === "oci-public-bucket" && r.resource.includes("basyrix-private"))?.status).toBe("pass");
}, 60_000);
