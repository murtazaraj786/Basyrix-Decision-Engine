/** Curriculum and score targets. Every objective maps to a live CSPM check. */
export type Provider = "aws" | "gcp" | "azure" | "oci";
export interface Objective {
  id: string; title: string; check: string; resource: string; guidance: string; inspect: string;
}
export interface Exercise {
  id: string; provider: Provider; title: string; track: string; level: string; minutes: number;
  brief: string; objectives: Objective[];
}
export const EXERCISES: Exercise[] = [
  {
    id: "aws-foundations", provider: "aws", title: "Protect an AWS workload", track: "Cloud security foundations", level: "Beginner", minutes: 25,
    brief: "A new workload has a public bucket, weak storage controls, and an open management port. Inspect each control, apply a repair, then scan the live account again.",
    objectives: [
      { id: "bucket-policy", title: "Remove public bucket access", check: "aws-s3-public-policy", resource: "basyrix-lab-bucket", guidance: "Remove the unconditional public Allow from the bucket policy.", inspect: "/basyrix-lab-bucket?policy" },
      { id: "bucket-versioning", title: "Preserve object history", check: "aws-s3-versioning", resource: "basyrix-lab-bucket", guidance: "Enable S3 versioning so a change or deletion can be recovered.", inspect: "/basyrix-lab-bucket?versioning" },
      { id: "bucket-tls", title: "Require encrypted transport", check: "aws-s3-tls", resource: "basyrix-lab-bucket", guidance: "Add a bucket policy Deny when aws:SecureTransport is false.", inspect: "/basyrix-lab-bucket?policy" },
      { id: "network", title: "Close public SSH", check: "aws-ec2-open-admin", resource: "basyrix-lab-ssh", guidance: "Remove SSH ingress from 0.0.0.0/0 in the security group.", inspect: "ec2:DescribeSecurityGroups" },
    ],
  },
  {
    id: "gcp-exposure", provider: "gcp", title: "Reduce GCP exposure", track: "Network and identity", level: "Intermediate", minutes: 25,
    brief: "A project contains a bucket open to everyone and a firewall rule that allows SSH from anywhere. Repair the access model and verify it with a scan.",
    objectives: [
      { id: "bucket-iam", title: "Remove public bucket IAM", check: "gcp-bucket-public-iam", resource: "basyrix-lab-bucket", guidance: "Remove allUsers and allAuthenticatedUsers from the bucket IAM policy.", inspect: "/storage/v1/b/basyrix-lab-bucket/iam" },
      { id: "uniform-access", title: "Use uniform bucket access", check: "gcp-bucket-uniform-access", resource: "basyrix-lab-bucket", guidance: "Enable uniform bucket-level access.", inspect: "/storage/v1/b/basyrix-lab-bucket" },
      { id: "firewall", title: "Close public SSH", check: "gcp-firewall-admin", resource: "basyrix-lab-ssh", guidance: "Delete or narrow the firewall rule that allows SSH from 0.0.0.0/0.", inspect: "/compute/v1/projects/floci-local/global/firewalls/basyrix-lab-ssh" },
    ],
  },
  {
    id: "azure-guardrails", provider: "azure", title: "Harden Azure services", track: "Network and recovery", level: "Intermediate", minutes: 30,
    brief: "A subscription has an open management port and three databases with firewall rules that permit every IPv4 address. Close each path, then verify the subscription.",
    objectives: [
      { id: "nsg", title: "Close public SSH", check: "azure-nsg-admin", resource: "basyrix-lab-nsg", guidance: "Remove the inbound Allow rule from Internet to port 22.", inspect: "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/basyrix-lab/providers/Microsoft.Network/networkSecurityGroups/basyrix-lab-nsg?api-version=2023-09-01" },
      { id: "sql", title: "Restrict SQL access", check: "azure-sql-firewall", resource: "basyrix-lab-sql", guidance: "Remove the firewall rule that spans the entire IPv4 address space.", inspect: "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/basyrix-lab/providers/Microsoft.Sql/servers/basyrix-lab-sql/firewallRules?api-version=2021-11-01" },
      { id: "postgres", title: "Restrict PostgreSQL access", check: "azure-postgres-firewall", resource: "basyrix-lab-pg", guidance: "Remove the public PostgreSQL firewall rule.", inspect: "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/basyrix-lab/providers/Microsoft.DBforPostgreSQL/flexibleServers/basyrix-lab-pg/firewallRules?api-version=2025-08-01" },
      { id: "mysql", title: "Restrict MySQL access", check: "azure-mysql-firewall", resource: "basyrix-lab-mysql", guidance: "Remove the public MySQL firewall rule.", inspect: "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/basyrix-lab/providers/Microsoft.DBforMySQL/flexibleServers/basyrix-lab-mysql/firewallRules?api-version=2023-06-30" },
    ],
  },
  {
    id: "oci-guardrails", provider: "oci", title: "Limit OCI access", track: "Identity and data", level: "Intermediate", minutes: 20,
    brief: "An Object Storage bucket is public and an IAM policy grants broad tenancy management. Bring both back to least privilege.",
    objectives: [
      { id: "bucket", title: "Make the bucket private", check: "oci-public-bucket", resource: "basyrix-lab-bucket", guidance: "Set publicAccessType to NoPublicAccess.", inspect: "/n/floci-local/b/basyrix-lab-bucket" },
      { id: "policy", title: "Narrow tenancy permissions", check: "oci-broad-policy", resource: "basyrix-lab-policy", guidance: "Replace manage all-resources in tenancy with a narrower compartment policy.", inspect: "/20160918/policies?compartmentId=ocid1.tenancy.oc1..flocilocaltenancy0000000000000000000000000000000000000000" },
    ],
  },
];
/** Empty engineering accounts share isolation and quotas with guided exercises. */
export const PLAYGROUNDS: Exercise[] = (["aws", "gcp", "azure", "oci"] as Provider[]).map((provider) => ({
  id: `${provider}-playground`, provider, title: `${provider.toUpperCase()} engineering sandbox`,
  track: "Cloud engineering", level: "Open practice", minutes: 30,
  brief: "Create resources, inspect native API responses, run deployment checks, and export your plan for further testing.", objectives: [],
}));
export function exercise(id: string): Exercise | undefined { return [...EXERCISES, ...PLAYGROUNDS].find((x) => x.id === id); }
