/** Google Cloud posture checks. Each API error stays visible as an error result. */
import type { GcpApi } from "./gcp";
import { isolated, runChecks, verdict, type CloudCheck } from "./rest";

export interface GcpContext { api: GcpApi; project: string; regions: string[]; now?: Date }
const check = (id: string, title: string, severity: CloudCheck<GcpContext>["severity"], service: string, cis: string, remediation: string, run: CloudCheck<GcpContext>["run"]): CloudCheck<GcpContext> => ({ id, title, severity, service, cis, remediation, run });
const publicMembers = (members: unknown): boolean => Array.isArray(members) && members.some((m) => m === "allUsers" || m === "allAuthenticatedUsers");
function openPort(rule: any): boolean {
  if (rule.direction && rule.direction !== "INGRESS") return false;
  if (!rule.sourceRanges?.includes("0.0.0.0/0")) return false;
  return (rule.allowed ?? []).some((a: any) => a.IPProtocol === "all" || !a.ports?.length || a.ports.some((p: string) => {
    const [start, end] = p.split("-").map(Number);
    return [22, 3389].some((n) => start <= n && (end ?? start) >= n);
  }));
}
export const GCP_CHECKS: CloudCheck<GcpContext>[] = [
  check("gcp-bucket-public-iam", "Public bucket IAM", "critical", "Cloud Storage", "5.1", "Remove allUsers and allAuthenticatedUsers from bucket IAM bindings.", async ({ api }) => {
    const out = [];
    for (const bucket of await api.buckets()) out.push(await isolated(bucket.name, async () => {
      const p = await api.bucketIam(bucket.name);
      return verdict(bucket.name, (p.bindings ?? []).some((b: any) => publicMembers(b.members)), "Public IAM member on bucket");
    }));
    return out;
  }),
  check("gcp-bucket-uniform-access", "Uniform bucket-level access", "high", "Cloud Storage", "5.2", "Enable uniform bucket-level access.", async ({ api }) => (await api.buckets()).map((b) => verdict(b.name, !b.iamConfiguration?.uniformBucketLevelAccess?.enabled, "Uniform bucket-level access " + (b.iamConfiguration?.uniformBucketLevelAccess?.enabled ? "enabled" : "off")))),
  check("gcp-firewall-admin", "Public administrative firewall ports", "critical", "Compute Engine", "3.6", "Restrict ingress on SSH and RDP to approved source ranges.", async ({ api }) => (await api.firewalls()).map((r) => verdict(r.name, openPort(r), "Ingress from 0.0.0.0/0 on SSH, RDP, or all ports"))),
  check("gcp-old-service-keys", "Old user-managed service account keys", "high", "IAM", "1.6", "Rotate or delete user-managed service account keys older than 90 days.", async ({ api, now }) => {
    const out = [];
    for (const account of await api.accounts()) {
      try {
        for (const key of await api.accountKeys(account.email)) {
          if (key.keyType !== "USER_MANAGED") continue;
          const age = Math.floor(((now ?? new Date()).getTime() - Date.parse(key.validAfterTime ?? key.createTime)) / 86400000);
          out.push(verdict(key.name, !Number.isFinite(age) || age > 90, `User-managed key age ${Number.isFinite(age) ? age : "unknown"} days`));
        }
      } catch (e) { out.push({ resource: account.email, status: "error" as const, detail: e instanceof Error ? e.message : String(e) }); }
    }
    return out;
  }),
  check("gcp-kms-rotation", "KMS key rotation period", "high", "Cloud KMS", "1.10", "Set a rotation period on eligible Cloud KMS keys.", async ({ api, regions }) => {
    const out = [];
    for (const region of regions) {
      for (const ring of await api.keyRings(region)) {
        try { for (const key of await api.cryptoKeys(ring.name)) out.push(verdict(key.name, !key.rotationPeriod, key.rotationPeriod ? `Rotation ${key.rotationPeriod}` : "No rotation period")); }
        catch (e) { out.push({ resource: ring.name, status: "error" as const, detail: e instanceof Error ? e.message : String(e) }); }
      }
    }
    return out;
  }),
  check("gcp-project-basic-user", "Basic project roles on users", "high", "IAM", "1.1", "Replace Owner and Editor user bindings with narrower predefined or custom roles.", async ({ api, project }) => {
    const p = await api.projectIam();
    const out = [];
    for (const b of p.bindings ?? []) if (["roles/owner", "roles/editor"].includes(b.role)) for (const member of b.members ?? []) if (String(member).startsWith("user:")) out.push(verdict(`${project}/${member}`, true, `${b.role} granted directly to ${member}`));
    if (!out.length) out.push(verdict(project, false, "No basic project role on a user"));
    return out;
  }),
];
export const runGcpChecks = (ctx: GcpContext) => runChecks(GCP_CHECKS, ctx);
