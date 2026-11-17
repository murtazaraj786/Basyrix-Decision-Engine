/** Seed, repair, and assess disposable Floci accounts with the production CSPM checks. */
import { AwsApi, list } from "../../../secops/soc-monitor/worker/src/cspm/aws";
import { runAwsChecks } from "../../../secops/soc-monitor/worker/src/cspm/checks-aws";
import { GcpApi } from "../../../secops/soc-monitor/worker/src/cspm/gcp";
import { GCP_CHECKS } from "../../../secops/soc-monitor/worker/src/cspm/checks-gcp";
import { AzureApi } from "../../../secops/soc-monitor/worker/src/cspm/azure";
import { AZURE_CHECKS } from "../../../secops/soc-monitor/worker/src/cspm/checks-azure";
import { OciApi } from "../../../secops/soc-monitor/worker/src/cspm/oci";
import { OCI_CHECKS } from "../../../secops/soc-monitor/worker/src/cspm/checks-oci";
import { runChecks } from "../../../secops/soc-monitor/worker/src/cspm/rest";
import type { Exercise, Provider } from "./catalog";

export type LabFetch = (request: Request) => Promise<Response>;
export const PORTS: Record<Provider, number> = { aws: 4566, gcp: 4588, azure: 4577, oci: 4599 };
const project = "floci-local";
const subscription = "00000000-0000-0000-0000-000000000001";
const tenancy = "ocid1.tenancy.oc1..flocilocaltenancy0000000000000000000000000000000000000000";
const root = `/subscriptions/${subscription}/resourceGroups/basyrix-lab`;
const bucket = "basyrix-lab-bucket";
const sentinel = "basyrix-lab-ready";
const arn = `arn:aws:s3:::${bucket}`;
const publicPolicy = { Version: "2012-10-17", Statement: [{ Sid: "PublicRead", Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: `${arn}/*` }] };
const tlsStatement = { Sid: "RequireTLS", Effect: "Deny", Principal: "*", Action: "s3:*", Resource: [arn, `${arn}/*`], Condition: { Bool: { "aws:SecureTransport": "false" } } };
const ports = { Version: "2016-11-15", "IpPermissions.1.IpProtocol": "tcp", "IpPermissions.1.FromPort": "22", "IpPermissions.1.ToPort": "22", "IpPermissions.1.IpRanges.1.CidrIp": "0.0.0.0/0" };
const endpoint = (provider: Provider) => `http://floci.internal:${PORTS[provider]}`;

async function call(fetcher: LabFetch, provider: Provider, method: string, tail: string, body?: object | string, allowedStatuses: number[] = []): Promise<any> {
  const payload = body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body);
  const contentType = provider === "aws" && tail === "/" ? "application/x-www-form-urlencoded" : provider === "aws" && (tail.includes("versioning") || tail.includes("publicAccessBlock")) ? "application/xml" : "application/json";
  // Floci Azure reads the input stream immediately. Preserve the known payload length
  // across Request forwarding so transports do not switch these small bodies to chunked encoding.
  const response = await fetcher(new Request(endpoint(provider) + tail, { method, headers: payload === undefined ? {} : { "content-type": contentType, "content-length": String(new TextEncoder().encode(payload).byteLength) }, body: payload }));
  const raw = await response.text();
  if (allowedStatuses.includes(response.status)) return null;
  if (!response.ok) throw new Error(`${provider} ${method} ${tail}: ${response.status} ${raw.slice(0, 180)}`);
  try { return JSON.parse(raw); } catch { return raw; }
}
const awsApi = (fetcher: LabFetch) => new AwsApi({ credentials: { accessKeyId: "lab", secretAccessKey: "lab" }, endpoint: endpoint("aws"), fetchImpl: fetcher });
const arm = (provider: string, type: string, name: string, version: string) => `${root}/providers/${provider}/${type}/${name}?api-version=${version}`;
const sql = arm("Microsoft.Sql", "servers", "basyrix-lab-sql", "2021-11-01");
const pg = arm("Microsoft.DBforPostgreSQL", "flexibleServers", "basyrix-lab-pg", "2025-08-01");
const mysql = arm("Microsoft.DBforMySQL", "flexibleServers", "basyrix-lab-mysql", "2023-06-30");
const firewall = (base: string) => base.replace("?", "/firewallRules/open?");
const publicRange = { properties: { startIpAddress: "0.0.0.0", endIpAddress: "255.255.255.255" } };
const nsg = arm("Microsoft.Network", "networkSecurityGroups", "basyrix-lab-nsg", "2023-09-01");
const nsgBody = (open: boolean) => ({ location: "eastus", properties: { securityRules: open ? [{ name: "ssh-open", properties: { priority: 100, direction: "Inbound", access: "Allow", protocol: "Tcp", sourcePortRange: "*", destinationPortRange: "22", sourceAddressPrefix: "Internet", destinationAddressPrefix: "*" } }] : [] } });
const marker = (provider: Provider) => ({ aws: `/${bucket}/_basyrix_ready`, gcp: `/storage/v1/b/${sentinel}`, azure: arm("Microsoft.Network", "networkSecurityGroups", sentinel, "2023-09-01"), oci: `/n/floci-local/b/${sentinel}` })[provider];

/** The marker is written last, so a failed seed cannot look like a ready lab. */
export async function labExists(provider: Provider, fetcher: LabFetch): Promise<boolean> {
  return await call(fetcher, provider, "GET", marker(provider), undefined, [404]) !== null;
}
async function awsGroup(fetcher: LabFetch): Promise<any | undefined> {
  const groups = await awsApi(fetcher).query("ec2", "us-east-1", "DescribeSecurityGroups");
  return list(groups.securityGroupInfo, "item").find((g) => g.groupName === "basyrix-lab-ssh");
}
const publicSsh = (group: any) => list(group?.ipPermissions, "item").some((p) => p.ipProtocol === "tcp" && Number(p.fromPort) === 22 && Number(p.toPort) === 22 && list(p.ipRanges, "item").some((r) => r.cidrIp === "0.0.0.0/0"));
const ociPolicies = (fetcher: LabFetch) => call(fetcher, "oci", "GET", `/20160918/policies?compartmentId=${tenancy}`) as Promise<any[]>;

/** Creation is repeatable after a partial startup. Only in-process control planes are seeded. */
export async function seedLab(provider: Provider, fetcher: LabFetch): Promise<void> {
  if (provider === "aws") {
    await call(fetcher, provider, "PUT", `/${bucket}`);
    // New Floci/AWS buckets block public policies by default. This intentionally vulnerable
    // disposable training bucket must opt out before the public-policy exercise is seeded.
    await call(fetcher, provider, "PUT", `/${bucket}?publicAccessBlock`, '<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlockConfiguration>');
    await call(fetcher, provider, "PUT", `/${bucket}?policy`, publicPolicy);
    await call(fetcher, provider, "PUT", `/${bucket}?versioning`, '<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>');
    let group = await awsGroup(fetcher);
    if (!group) {
      const created = String(await call(fetcher, provider, "POST", "/", new URLSearchParams({ Action: "CreateSecurityGroup", Version: "2016-11-15", GroupName: "basyrix-lab-ssh", GroupDescription: "Cloud security training" }).toString()));
      const id = created.match(/<groupId>([^<]+)<\/groupId>/)?.[1];
      if (!id) throw new Error("EC2 did not return a security group ID");
      group = { groupId: id };
    }
    if (!publicSsh(group)) await call(fetcher, provider, "POST", "/", new URLSearchParams({ ...ports, Action: "AuthorizeSecurityGroupIngress", GroupId: group.groupId }).toString());
    await call(fetcher, provider, "PUT", marker(provider), "ready");
  } else if (provider === "gcp") {
    if (await call(fetcher, provider, "GET", `/storage/v1/b/${bucket}`, undefined, [404]) === null) await call(fetcher, provider, "POST", `/storage/v1/b?project=${project}`, { name: bucket });
    await call(fetcher, provider, "PATCH", `/storage/v1/b/${bucket}`, { iamConfiguration: { uniformBucketLevelAccess: { enabled: false } } });
    await call(fetcher, provider, "PUT", `/storage/v1/b/${bucket}/iam`, { bindings: [{ role: "roles/storage.objectViewer", members: ["allUsers"] }] });
    if (await call(fetcher, provider, "GET", `/compute/v1/projects/${project}/global/networks/basyrix-lab-network`, undefined, [404]) === null) await call(fetcher, provider, "POST", `/compute/v1/projects/${project}/global/networks`, { name: "basyrix-lab-network", autoCreateSubnetworks: false });
    const rule = { name: "basyrix-lab-ssh", network: "global/networks/basyrix-lab-network", direction: "INGRESS", sourceRanges: ["0.0.0.0/0"], allowed: [{ IPProtocol: "tcp", ports: ["22"] }] };
    const firewallPath = `/compute/v1/projects/${project}/global/firewalls`;
    if (await call(fetcher, provider, "GET", `${firewallPath}/basyrix-lab-ssh`, undefined, [404]) === null) await call(fetcher, provider, "POST", firewallPath, rule);
    else await call(fetcher, provider, "PATCH", `${firewallPath}/basyrix-lab-ssh`, rule);
    if (await call(fetcher, provider, "GET", marker(provider), undefined, [404]) === null) await call(fetcher, provider, "POST", `/storage/v1/b?project=${project}`, { name: sentinel, iamConfiguration: { uniformBucketLevelAccess: { enabled: true } } });
  } else if (provider === "azure") {
    await call(fetcher, provider, "PUT", `/subscriptions/${subscription}/resourcegroups/basyrix-lab?api-version=2021-04-01`, { location: "eastus" });
    await call(fetcher, provider, "PUT", nsg, nsgBody(true));
    await call(fetcher, provider, "PUT", sql, { location: "eastus", properties: { administratorLogin: "labadmin", administratorLoginPassword: "LabTraining123!" } });
    await call(fetcher, provider, "PUT", pg, { location: "eastus", sku: { name: "Standard_B1ms", tier: "Burstable" }, properties: { administratorLogin: "labadmin", administratorLoginPassword: "LabTraining123!", version: "16", storage: { storageSizeGB: 32 } } });
    await call(fetcher, provider, "PUT", mysql, { location: "eastus", sku: { name: "Standard_B1ms", tier: "Burstable" }, properties: { administratorLogin: "labadmin", administratorLoginPassword: "LabTraining123!", version: "8.0" } });
    for (const server of [sql, pg, mysql]) await call(fetcher, provider, "PUT", firewall(server), publicRange);
    await call(fetcher, provider, "PUT", marker(provider), nsgBody(false));
  } else {
    const compartments = await call(fetcher, provider, "GET", `/20160918/compartments?compartmentId=${tenancy}`) as any[];
    const training = compartments.find((c) => c.name === "Training") ?? await call(fetcher, provider, "POST", "/20160918/compartments", { compartmentId: tenancy, name: "Training", description: "Cloud security training" });
    const groups = await call(fetcher, provider, "GET", `/20160918/groups?compartmentId=${tenancy}`) as any[];
    if (!groups.some((g) => g.name === "Developers")) await call(fetcher, provider, "POST", "/20160918/groups", { compartmentId: tenancy, name: "Developers", description: "Training developers" });
    if (await call(fetcher, provider, "GET", `/n/floci-local/b/${bucket}`, undefined, [404]) === null) await call(fetcher, provider, "POST", "/n/floci-local/b", { compartmentId: training.id, name: bucket, publicAccessType: "ObjectRead" });
    else await call(fetcher, provider, "POST", `/n/floci-local/b/${bucket}`, { publicAccessType: "ObjectRead" });
    const existing = (await ociPolicies(fetcher)).find((p) => p.name === "basyrix-lab-policy");
    const policy = { compartmentId: tenancy, name: "basyrix-lab-policy", description: "Training policy", statements: ["Allow group Developers to manage all-resources in tenancy"] };
    await call(fetcher, provider, existing ? "PUT" : "POST", existing ? `/20160918/policies/${existing.id}` : "/20160918/policies", policy);
    if (await call(fetcher, provider, "GET", marker(provider), undefined, [404]) === null) await call(fetcher, provider, "POST", "/n/floci-local/b", { compartmentId: tenancy, name: sentinel, publicAccessType: "NoPublicAccess" });
  }
}

/** Repairs preserve other controls and can be replayed after an idle container restart. */
export async function repairLab(provider: Provider, action: string, fetcher: LabFetch): Promise<void> {
  if (provider === "aws") {
    if (action === "bucket-policy" || action === "bucket-tls") {
      const existing = await call(fetcher, provider, "GET", `/${bucket}?policy`, undefined, [404]);
      const policy = existing ?? { Version: "2012-10-17", Statement: [] };
      const statements = Array.isArray(policy.Statement) ? policy.Statement : [policy.Statement];
      if (action === "bucket-policy") policy.Statement = statements.filter((s: any) => !(s.Effect === "Allow" && (s.Principal === "*" || s.Principal?.AWS === "*") && !s.Condition));
      else policy.Statement = [...statements.filter((s: any) => s.Sid !== "RequireTLS"), tlsStatement];
      if (policy.Statement.length) await call(fetcher, provider, "PUT", `/${bucket}?policy`, policy);
      else await call(fetcher, provider, "DELETE", `/${bucket}?policy`, undefined, [404]);
    } else if (action === "bucket-versioning") await call(fetcher, provider, "PUT", `/${bucket}?versioning`, '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>');
    else if (action === "network") {
      const group = await awsGroup(fetcher);
      if (!group) throw new Error("Training security group is missing");
      if (publicSsh(group)) await call(fetcher, provider, "POST", "/", new URLSearchParams({ ...ports, Action: "RevokeSecurityGroupIngress", GroupId: group.groupId }).toString());
    } else throw new Error("Unknown action");
  } else if (provider === "gcp") {
    if (action === "bucket-iam") await call(fetcher, provider, "PUT", `/storage/v1/b/${bucket}/iam`, { bindings: [] });
    else if (action === "uniform-access") await call(fetcher, provider, "PATCH", `/storage/v1/b/${bucket}`, { iamConfiguration: { uniformBucketLevelAccess: { enabled: true } } });
    else if (action === "firewall") await call(fetcher, provider, "PATCH", `/compute/v1/projects/${project}/global/firewalls/basyrix-lab-ssh`, { sourceRanges: ["10.0.0.0/8"] });
    else throw new Error("Unknown action");
  } else if (provider === "azure") {
    if (action === "nsg") await call(fetcher, provider, "PUT", nsg, nsgBody(false));
    else if (["sql", "postgres", "mysql"].includes(action)) await call(fetcher, provider, "DELETE", firewall({ sql, postgres: pg, mysql }[action as "sql" | "postgres" | "mysql"]), undefined, [404]);
    else throw new Error("Unknown action");
  } else {
    if (action === "bucket") await call(fetcher, provider, "POST", `/n/floci-local/b/${bucket}`, { publicAccessType: "NoPublicAccess" });
    else if (action === "policy") {
      const policy = (await ociPolicies(fetcher)).find((p) => p.name === "basyrix-lab-policy");
      if (!policy) throw new Error("Training policy is missing");
      await call(fetcher, provider, "PUT", `/20160918/policies/${policy.id}`, { statements: ["Allow group Developers to read buckets in compartment Training"] });
    } else throw new Error("Unknown action");
  }
}

/** The API accepts only inspection targets listed in the curriculum, never arbitrary hosts. */
export async function inspectLab(provider: Provider, target: string, fetcher: LabFetch) {
  if (provider === "aws" && target === "ec2:DescribeSecurityGroups") {
    const body = await awsApi(fetcher).query("ec2", "us-east-1", "DescribeSecurityGroups");
    return { status: 200, body: JSON.stringify(body, null, 2) };
  }
  // Floci Azure reads the input stream immediately. Preserve the known payload length
  // across Request forwarding so transports do not switch these small bodies to chunked encoding.
  const response = await fetcher(new Request(endpoint(provider) + target));
  const raw = await response.text();
  let formatted = raw;
  try { formatted = JSON.stringify(JSON.parse(raw), null, 2); } catch { /* AWS REST reads XML. */ }
  return { status: response.status, body: formatted.slice(0, 16000) };
}

export async function assessLab(exercise: Exercise, fetcher: LabFetch) {
  const { provider } = exercise;
  const checkIds = exercise.objectives.map((o) => o.check);
  const selected = <C>(checks: Array<{ id: string } & C>) => checks.filter((check) => checkIds.includes(check.id));
  const rows = provider === "aws"
    ? await runAwsChecks({ api: awsApi(fetcher), accountId: "000000000000", regions: ["us-east-1"] }, checkIds)
    : provider === "gcp"
      ? await runChecks(selected(GCP_CHECKS), { api: new GcpApi({ project_id: project, client_email: "lab@example.test", private_key: "lab" }, endpoint(provider), fetcher), project, regions: ["us-central1"] })
      : provider === "azure"
        ? await runChecks(selected(AZURE_CHECKS), { api: new AzureApi({ tenant_id: subscription, client_id: "lab", client_secret: "lab", subscription_id: subscription }, endpoint(provider), fetcher), subscription, regions: ["eastus"] })
        : await runChecks(selected(OCI_CHECKS), { api: new OciApi({ tenancy_ocid: tenancy, user_ocid: "lab", fingerprint: "lab", private_key: "lab", region: "us-ashburn-1" }, endpoint(provider), fetcher), tenancy, regions: ["us-ashburn-1"] });
  // Keep production resource IDs stable; resolve the seeded names to their live IDs for scoring.
  const group = provider === "aws" ? await awsGroup(fetcher).catch(() => null) : null;
  const policy = provider === "oci" ? (await ociPolicies(fetcher).catch(() => [])).find((p) => p.name === "basyrix-lab-policy") : null;
  const objectives = exercise.objectives.map((goal) => {
    const expected = provider === "aws" && goal.id === "network" ? group?.groupId ?? goal.resource : provider === "oci" && goal.id === "policy" ? policy?.id ?? goal.resource : goal.resource;
    const result = rows.find((r) => r.check.id === goal.check && r.resource.includes(expected)) ?? rows.find((r) => r.check.id === goal.check && r.status === "error");
    return { ...goal, resource: result?.resource ?? goal.resource, status: result?.status ?? "error", detail: result?.detail ?? "Control was not returned by the cloud API", severity: result?.check.severity ?? "high", remediation: result?.check.remediation ?? goal.guidance, cis: result?.check.cis ?? "" };
  });
  const passed = objectives.filter((o) => o.status === "pass").length;
  return { objectives, passed, total: objectives.length, score: Math.round(100 * passed / objectives.length), complete: passed === objectives.length };
}
