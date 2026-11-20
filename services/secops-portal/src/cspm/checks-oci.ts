/** OCI controls available in Floci's in-process Identity and Object Storage services. */
import type { OciApi } from "./oci";
import { isolated, runChecks, verdict, type CloudCheck } from "./rest";

export interface OciContext { api: OciApi; tenancy: string; regions: string[] }
const check = (id: string, title: string, severity: CloudCheck<OciContext>["severity"], service: string, cis: string, remediation: string, run: CloudCheck<OciContext>["run"]): CloudCheck<OciContext> => ({ id, title, severity, service, cis, remediation, run });
export const OCI_CHECKS: CloudCheck<OciContext>[] = [
  check("oci-public-bucket", "Public Object Storage bucket", "critical", "Object Storage", "OCI CIS 3.1", "Set the bucket public access type to NoPublicAccess.", async ({ api }) => {
    const namespace = await api.namespace(), out = [];
    for (const compartment of await api.compartments()) {
      try {
        for (const summary of await api.buckets(namespace, compartment.id)) out.push(await isolated(summary.name, async () => {
          const bucket = await api.bucket(namespace, summary.name);
          return verdict(`${compartment.id}/${summary.name}`, bucket.publicAccessType !== "NoPublicAccess", `Public access ${bucket.publicAccessType ?? "unknown"}`);
        }));
      } catch (e) { out.push({ resource: compartment.id, status: "error" as const, detail: e instanceof Error ? e.message : String(e) }); }
    }
    return out;
  }),
  check("oci-broad-policy", "Broad tenancy IAM policy", "high", "Identity", "OCI CIS 1.1", "Replace manage all-resources in tenancy with narrow resource types and compartments.", async ({ api }) => {
    const out = [];
    for (const compartment of await api.compartments()) {
      try {
        for (const policy of await api.policies(compartment.id)) out.push(verdict(policy.id ?? policy.name, (policy.statements ?? []).some((s: string) => /\ballow\s+.+\s+to\s+manage\s+all-resources\s+in\s+tenancy\b/i.test(s)), "IAM policy grants manage all-resources in tenancy"));
      } catch (e) { out.push({ resource: compartment.id, status: "error" as const, detail: e instanceof Error ? e.message : String(e) }); }
    }
    return out;
  }),
];
export const runOciChecks = (ctx: OciContext) => runChecks(OCI_CHECKS, ctx);
