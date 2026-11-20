/**
 * AWS Foundations posture checks. Every API failure is an error result, never evidence that a
 * control passed. Resource checks retain individual results so a partial scan stays useful.
 * CIS references are to AWS Foundations Benchmark v3.0; some checks combine related controls.
 */
import { AwsApi, AwsError, list } from "./aws";

export type CheckStatus = "pass" | "fail" | "error";
export type Severity = "low" | "medium" | "high" | "critical";
export interface CheckResult { resource: string; status: CheckStatus; detail: string }
export interface AwsCheckContext { api: AwsApi; accountId: string; regions: string[]; now?: Date }
export interface AwsCheck {
  id: string; title: string; severity: Severity; service: string; cis: string; remediation: string;
  run(ctx: AwsCheckContext): Promise<CheckResult[]>;
}

const result = (resource: string, failed: boolean, detail: string): CheckResult => ({ resource, status: failed ? "fail" : "pass", detail });
const array = (v: any): any[] => v == null || v === "" ? [] : Array.isArray(v) ? v : [v];
const yes = (v: any) => String(v).toLowerCase() === "true";
const error = (resource: string, e: unknown): CheckResult => ({ resource, status: "error", detail: e instanceof AwsError && /AccessDenied|Unauthorized|UnrecognizedClient|InvalidClientToken/i.test(e.code) ? "missing permission" : e instanceof Error ? e.message : String(e) });
async function safe(resource: string, run: () => Promise<CheckResult>): Promise<CheckResult> { try { return await run(); } catch (e) { return error(resource, e); } }
const missing = (e: unknown, ...codes: string[]) => e instanceof AwsError && codes.some((code) => e.code.includes(code));
function policy(raw: any): any { return typeof raw === "string" ? JSON.parse(decodeURIComponent(raw)) : raw; }
function statements(raw: any): any[] { return array(policy(raw)?.Statement); }
function allActions(s: any): boolean { return array(s.Action).includes("*") && array(s.Resource).includes("*"); }
function allPublic(s: any): boolean { return s.Principal === "*" || s.Principal?.AWS === "*" || array(s.Principal?.AWS).includes("*"); }
const check = (id: string, title: string, severity: Severity, service: string, cis: string, remediation: string, run: AwsCheck["run"]): AwsCheck => ({ id, title, severity, service, cis, remediation, run });

/** Runs checks independently. A regional outage or missing permission cannot hide other results. */
export async function runAwsChecks(ctx: AwsCheckContext, checkIds?: string[]): Promise<Array<CheckResult & { check: AwsCheck }>> {
  const out: Array<CheckResult & { check: AwsCheck }> = [];
  for (const check of AWS_CHECKS.filter((check) => !checkIds || checkIds.includes(check.id))) {
    try { for (const r of await check.run(ctx)) out.push({ ...r, check }); }
    catch (e) { out.push({ ...error(ctx.accountId, e), check }); }
  }
  return out;
}

async function users(ctx: AwsCheckContext): Promise<any[]> {
  return ctx.api.queryAll("iam", "us-east-1", "ListUsers", {}, (r) => list(r.Users));
}
async function buckets(ctx: AwsCheckContext): Promise<string[]> {
  const r = await ctx.api.s3("us-east-1", null);
  return list(r.ListAllMyBucketsResult?.Buckets, "Bucket").map((b: any) => String(b.Name));
}

export const AWS_CHECKS: AwsCheck[] = [
  check("aws-iam-root-keys", "Root access keys", "critical", "IAM", "1.4", "Delete root access keys and use an IAM identity for daily work.", async ({ api, accountId }) => {
    const r = await api.query("iam", "us-east-1", "GetAccountSummary");
    return [result(accountId, Number(r.SummaryMap?.entry?.find?.((x: any) => x.key === "AccountAccessKeysPresent")?.value ?? r.SummaryMap?.AccountAccessKeysPresent ?? 0) > 0, "Root access key presence from account summary")];
  }),
  check("aws-iam-root-mfa", "Root MFA", "critical", "IAM", "1.5", "Enable MFA for the root user, preferably with a hardware device.", async ({ api, accountId }) => {
    const r = await api.query("iam", "us-east-1", "GetAccountSummary");
    const entry = array(r.SummaryMap?.entry).find((x: any) => x.key === "AccountMFAEnabled");
    return [result(accountId, Number(entry?.value ?? r.SummaryMap?.AccountMFAEnabled ?? 0) !== 1, "Root MFA from account summary")];
  }),
  check("aws-iam-password-policy", "Password policy", "high", "IAM", "1.8, 1.9", "Require at least 14 characters and prevent reuse of the last 24 passwords.", async ({ api, accountId }) => {
    try {
      const r = await api.query("iam", "us-east-1", "GetAccountPasswordPolicy");
      const p = r.PasswordPolicy ?? r;
      const len = Number(p.MinimumPasswordLength ?? 0), reuse = Number(p.PasswordReusePrevention ?? 0);
      return [result(accountId, len < 14 || reuse < 24, `Minimum length ${len}; reuse prevention ${reuse}`)];
    } catch (e) { if (missing(e, "NoSuchEntity")) return [result(accountId, true, "No account password policy")]; throw e; }
  }),
  check("aws-iam-console-mfa", "Console users without MFA", "high", "IAM", "1.10", "Require MFA for every IAM user with a console password.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const u of await users(ctx)) {
      const name = String(u.UserName);
      out.push(await safe(name, async () => {
        try { await ctx.api.query("iam", "us-east-1", "GetLoginProfile", { UserName: name }); }
        catch (e) { if (missing(e, "NoSuchEntity")) return result(name, false, "No console password"); throw e; }
        const m = await ctx.api.query("iam", "us-east-1", "ListMFADevices", { UserName: name });
        return result(name, list(m.MFADevices).length === 0, list(m.MFADevices).length ? "MFA device present" : "Console password without MFA");
      }));
    }
    return out;
  }),
  check("aws-iam-old-keys", "Access keys older than 90 days", "high", "IAM", "1.14", "Rotate or delete active access keys older than 90 days.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const u of await users(ctx)) {
      const name = String(u.UserName);
      try {
        const keys = await ctx.api.queryAll("iam", "us-east-1", "ListAccessKeys", { UserName: name }, (r) => list(r.AccessKeyMetadata));
        for (const k of keys) {
          const age = Math.floor(((ctx.now ?? new Date()).getTime() - Date.parse(k.CreateDate)) / 86400000);
          out.push(result(String(k.AccessKeyId), k.Status === "Active" && age > 90, `${name}: ${k.Status} key, ${age} days old`));
        }
      } catch (e) { out.push(error(name, e)); }
    }
    return out;
  }),
  check("aws-iam-direct-admin", "AdministratorAccess on user", "high", "IAM", "1.16", "Remove direct AdministratorAccess attachments; grant least privilege through roles or groups.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const u of await users(ctx)) {
      const name = String(u.UserName);
      out.push(await safe(name, async () => {
        const p = await ctx.api.queryAll("iam", "us-east-1", "ListAttachedUserPolicies", { UserName: name }, (r) => list(r.AttachedPolicies));
        return result(name, p.some((x) => x.PolicyArn === "arn:aws:iam::aws:policy/AdministratorAccess" || x.PolicyName === "AdministratorAccess"), "Direct AdministratorAccess attachment " + (p.some((x) => x.PolicyName === "AdministratorAccess") ? "present" : "absent"));
      }));
    }
    return out;
  }),
  check("aws-iam-wildcard-policy", "Attached customer policies with full access", "critical", "IAM", "1.16", "Replace Action and Resource wildcards with the permissions and resources the identity needs.", async (ctx) => {
    const out: CheckResult[] = [];
    const seen = new Set<string>();
    for (const u of await users(ctx)) {
      const name = String(u.UserName);
      try {
        const attached = await ctx.api.queryAll("iam", "us-east-1", "ListAttachedUserPolicies", { UserName: name }, (r) => list(r.AttachedPolicies));
        for (const p of attached) {
          const arn = String(p.PolicyArn);
          if (!arn.includes(`:${ctx.accountId}:`) || seen.has(arn)) continue;
          seen.add(arn);
          out.push(await safe(arn, async () => {
            const meta = await ctx.api.query("iam", "us-east-1", "GetPolicy", { PolicyArn: arn });
            const ver = await ctx.api.query("iam", "us-east-1", "GetPolicyVersion", { PolicyArn: arn, VersionId: String(meta.Policy?.DefaultVersionId) });
            return result(arn, statements(ver.PolicyVersion?.Document).some((s) => s.Effect === "Allow" && allActions(s)), `Attached to ${name}; wildcard Action and Resource`);
          }));
        }
      } catch (e) { out.push(error(name, e)); }
    }
    return out;
  }),
  check("aws-s3-public-policy", "Public bucket policy", "critical", "S3", "2.1.5", "Remove unconditional public Allow statements from the bucket policy.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const bucket of await buckets(ctx)) out.push(await safe(bucket, async () => {
      let raw: string;
      try { raw = await ctx.api.s3("us-east-1", bucket, "policy"); }
      catch (e) { if (missing(e, "NoSuchBucketPolicy")) return result(bucket, false, "No bucket policy"); throw e; }
      return result(bucket, statements(raw).some((s) => s.Effect === "Allow" && allPublic(s) && !s.Condition), "Unconditioned public Allow in bucket policy");
    }));
    return out;
  }),
  check("aws-s3-public-acl", "Public bucket ACL", "critical", "S3", "2.1.5", "Remove grants to AllUsers and AuthenticatedUsers.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const bucket of await buckets(ctx)) out.push(await safe(bucket, async () => {
      const r = await ctx.api.s3("us-east-1", bucket, "acl");
      const grants = list(r.AccessControlPolicy?.AccessControlList, "Grant");
      return result(bucket, grants.some((g) => /\/(AllUsers|AuthenticatedUsers)$/.test(String(g.Grantee?.URI ?? ""))), "Public group grant in bucket ACL");
    }));
    return out;
  }),
  check("aws-s3-account-public-block", "Account public access block", "high", "S3", "2.1.4", "Enable all four account-level S3 public access block settings.", async (ctx) => [await safe(ctx.accountId, async () => {
    let r: any;
    try { r = await ctx.api.s3control("us-east-1", ctx.accountId); }
    catch (e) { if (missing(e, "NoSuchPublicAccessBlockConfiguration")) return result(ctx.accountId, true, "No account public access block"); throw e; }
    const p = r.PublicAccessBlockConfiguration ?? r;
    return result(ctx.accountId, ![p.BlockPublicAcls, p.IgnorePublicAcls, p.BlockPublicPolicy, p.RestrictPublicBuckets].every(yes), "Four account-level public access block settings");
  })]),
  check("aws-s3-bucket-public-block", "Bucket public access block", "high", "S3", "2.1.4", "Enable all four bucket public access block settings.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const bucket of await buckets(ctx)) out.push(await safe(bucket, async () => {
      let r: any;
      try { r = await ctx.api.s3("us-east-1", bucket, "publicAccessBlock"); }
      catch (e) { if (missing(e, "NoSuchPublicAccessBlockConfiguration")) return result(bucket, true, "No bucket public access block"); throw e; }
      const p = r.PublicAccessBlockConfiguration ?? r;
      return result(bucket, ![p.BlockPublicAcls, p.IgnorePublicAcls, p.BlockPublicPolicy, p.RestrictPublicBuckets].every(yes), "Four bucket public access block settings");
    }));
    return out;
  }),
  check("aws-s3-tls", "Bucket requires TLS", "high", "S3", "2.1.1", "Deny s3:* when aws:SecureTransport is false.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const bucket of await buckets(ctx)) out.push(await safe(bucket, async () => {
      let raw: string;
      try { raw = await ctx.api.s3("us-east-1", bucket, "policy"); }
      catch (e) { if (missing(e, "NoSuchBucketPolicy")) return result(bucket, true, "No bucket policy enforcing TLS"); throw e; }
      return result(bucket, !statements(raw).some((s) => s.Effect === "Deny" && (s.Condition?.Bool?.["aws:SecureTransport"] === "false" || s.Condition?.Bool?.["aws:SecureTransport"] === false)), "Deny for insecure transport");
    }));
    return out;
  }),
  check("aws-s3-encryption", "Default bucket encryption", "high", "S3", "2.1.2", "Enable default SSE-S3 or SSE-KMS encryption.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const bucket of await buckets(ctx)) out.push(await safe(bucket, async () => {
      try { const r = await ctx.api.s3("us-east-1", bucket, "encryption"); return result(bucket, !r.ServerSideEncryptionConfiguration?.Rule, "Default encryption rule"); }
      catch (e) { if (missing(e, "ServerSideEncryptionConfigurationNotFoundError")) return result(bucket, true, "No default encryption"); throw e; }
    }));
    return out;
  }),
  check("aws-s3-versioning", "Bucket versioning", "medium", "S3", "2.1.3", "Enable bucket versioning.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const bucket of await buckets(ctx)) out.push(await safe(bucket, async () => {
      const r = await ctx.api.s3("us-east-1", bucket, "versioning");
      return result(bucket, r.VersioningConfiguration?.Status !== "Enabled", `Versioning ${r.VersioningConfiguration?.Status ?? "off"}`);
    }));
    return out;
  }),
  check("aws-cloudtrail-multiregion", "Multi-region logging trail", "critical", "CloudTrail", "3.1", "Create a multi-region trail and start logging.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const region of ctx.regions) {
      const r = await ctx.api.json("cloudtrail", region, "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails", { includeShadowTrails: false });
      const trails = array(r.trailList).filter((t) => yes(t.IsMultiRegionTrail));
      if (!trails.length) { out.push(result(region, true, "No multi-region trail")); continue; }
      for (const t of trails) out.push(await safe(String(t.Name), async () => {
        const s = await ctx.api.json("cloudtrail", region, "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.GetTrailStatus", { Name: t.TrailARN ?? t.Name });
        return result(String(t.Name), !yes(s.IsLogging), `Multi-region trail logging ${s.IsLogging}`);
      }));
    }
    return out;
  }),
  check("aws-cloudtrail-validation", "CloudTrail log validation", "high", "CloudTrail", "3.2", "Enable log file validation on each trail.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const region of ctx.regions) {
      const r = await ctx.api.json("cloudtrail", region, "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails", { includeShadowTrails: false });
      for (const t of array(r.trailList)) out.push(result(String(t.Name), !yes(t.LogFileValidationEnabled), "Log file validation " + (t.LogFileValidationEnabled ? "enabled" : "off")));
    }
    return out;
  }),
  check("aws-cloudtrail-kms", "CloudTrail KMS encryption", "high", "CloudTrail", "3.5", "Configure a KMS key for CloudTrail log encryption.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const region of ctx.regions) {
      const r = await ctx.api.json("cloudtrail", region, "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails", { includeShadowTrails: false });
      for (const t of array(r.trailList)) out.push(result(String(t.Name), !t.KmsKeyId, t.KmsKeyId ? "KMS key configured" : "No KMS key"));
    }
    return out;
  }),
  check("aws-ec2-open-admin", "Public administrative ports", "critical", "EC2", "5.2, 5.3", "Remove public ingress to SSH, RDP, and all ports; restrict to approved addresses.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const region of ctx.regions) {
      const groups = await ctx.api.query("ec2", region, "DescribeSecurityGroups");
      for (const g of list(groups.securityGroupInfo, "item")) {
        const rules = list(g.ipPermissions, "item");
        const open = rules.some((p) => {
          const from = Number(p.fromPort), to = Number(p.toPort);
          const port = p.ipProtocol === "-1" || [22, 3389].some((n) => from <= n && to >= n);
          return port && (list(p.ipRanges, "item").some((x) => x.cidrIp === "0.0.0.0/0") || list(p.ipv6Ranges, "item").some((x) => x.cidrIpv6 === "::/0"));
        });
        out.push(result(`${region}/${g.groupId}`, open, open ? "Public ingress on SSH, RDP, or all ports" : "No public administrative ingress"));
      }
    }
    return out;
  }),
  check("aws-ec2-default-group", "Default security group rules", "high", "EC2", "5.4", "Remove inbound and outbound rules from the default security group.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const region of ctx.regions) {
      const groups = await ctx.api.query("ec2", region, "DescribeSecurityGroups");
      for (const g of list(groups.securityGroupInfo, "item").filter((x) => x.groupName === "default")) out.push(result(`${region}/${g.groupId}`, list(g.ipPermissions, "item").length > 0 || list(g.ipPermissionsEgress, "item").length > 0, "Default security group has rules"));
    }
    return out;
  }),
  check("aws-ec2-ebs-encryption", "EBS default encryption", "high", "EC2", "2.2.1", "Enable EBS encryption by default in every selected region.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const region of ctx.regions) out.push(await safe(region, async () => {
      const r = await ctx.api.query("ec2", region, "GetEbsEncryptionByDefault");
      return result(region, !yes(r.ebsEncryptionByDefault ?? r.EbsEncryptionByDefault), "EBS default encryption " + (r.ebsEncryptionByDefault ?? r.EbsEncryptionByDefault ?? "off"));
    }));
    return out;
  }),
  check("aws-kms-rotation", "KMS key rotation", "high", "KMS", "3.7", "Enable automatic rotation for eligible customer-managed symmetric keys.", async (ctx) => {
    const out: CheckResult[] = [];
    for (const region of ctx.regions) {
      let marker: string | undefined;
      for (let page = 0; page < 20; page++) {
        const r = await ctx.api.json("kms", region, "TrentService.ListKeys", marker ? { Marker: marker } : {});
        for (const k of array(r.Keys)) out.push(await safe(String(k.KeyId), async () => {
          const meta = (await ctx.api.json("kms", region, "TrentService.DescribeKey", { KeyId: k.KeyId })).KeyMetadata;
          if (meta?.KeyManager !== "CUSTOMER" || meta?.KeyState !== "Enabled" || meta?.KeySpec !== "SYMMETRIC_DEFAULT") return result(String(k.KeyId), false, "Key is not an enabled customer symmetric key");
          const rot = await ctx.api.json("kms", region, "TrentService.GetKeyRotationStatus", { KeyId: k.KeyId });
          return result(String(k.KeyId), !yes(rot.KeyRotationEnabled), "Automatic rotation " + (rot.KeyRotationEnabled ? "on" : "off"));
        }));
        if (!yes(r.Truncated)) break;
        if (!r.NextMarker || page === 19) throw new Error("KMS pagination incomplete");
        marker = String(r.NextMarker);
      }
    }
    return out;
  }),
];
