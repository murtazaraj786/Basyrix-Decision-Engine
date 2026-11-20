import { describe, expect, it } from "vitest";
import { AwsApi, AwsError } from "../src/cspm/aws";
import { AWS_CHECKS, runAwsChecks } from "../src/cspm/checks-aws";

const credentials = { accessKeyId: "test", secretAccessKey: "test" };
const xml = (text: string, status = 200) => new Response(text, { status, headers: { "content-type": "application/xml" } });
const wrap = (action: string, body: string) => xml(`<${action}Response><${action}Result>${body}</${action}Result></${action}Response>`);

describe("AWS protocol client", () => {
  it("parses AWS-shaped query XML and follows IAM Marker pagination", async () => {
    const seen: string[] = [];
    const api = new AwsApi({ credentials, endpoint: "http://floci.test:4566", fetchImpl: async (req) => {
      const body = new URLSearchParams(await req.text());
      seen.push(body.get("Marker") ?? "first");
      return body.has("Marker")
        ? wrap("ListUsers", '<Users><member><UserName>bob</UserName></member></Users><IsTruncated>false</IsTruncated>')
        : wrap("ListUsers", '<Users><member><UserName>alice</UserName></member></Users><IsTruncated>true</IsTruncated><Marker>next</Marker>');
    } });
    const users = await api.queryAll("iam", "us-east-1", "ListUsers", {}, (r) => r.Users.member);
    expect(users.map((u) => u.UserName)).toEqual(["alice", "bob"]);
    expect(seen).toEqual(["first", "next"]);
  });

  it("keeps NoSuchEntity distinct from AccessDenied and enforces the API budget", async () => {
    const api = new AwsApi({ credentials, endpoint: "http://floci.test:4566", fetchImpl: async (req) => {
      const action = new URLSearchParams(await req.text()).get("Action");
      return xml(`<ErrorResponse><Error><Code>${action === "GetLoginProfile" ? "NoSuchEntity" : "AccessDenied"}</Code><Message>denied</Message></Error></ErrorResponse>`, 403);
    } }, 2);
    await expect(api.query("iam", "us-east-1", "GetLoginProfile")).rejects.toMatchObject({ code: "NoSuchEntity" });
    await expect(api.query("iam", "us-east-1", "ListUsers")).rejects.toMatchObject({ code: "AccessDenied" });
    await expect(api.query("iam", "us-east-1", "ListUsers")).rejects.toMatchObject({ code: "ScanBudgetExceeded" });
  });

  it("parses AWS-shaped JSON 1.1 and S3 REST responses", async () => {
    const api = new AwsApi({ credentials, endpoint: "http://floci.test:4566", fetchImpl: async (req) => {
      if (req.headers.get("x-amz-target")) return Response.json({ trailList: [{ Name: "trail" }] });
      if (req.url.includes("?policy")) return new Response('{"Statement":[]}');
      return xml('<ListAllMyBucketsResult><Buckets><Bucket><Name>private</Name></Bucket></Buckets></ListAllMyBucketsResult>');
    } });
    expect((await api.json("cloudtrail", "us-east-1", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails")).trailList[0].Name).toBe("trail");
    expect((await api.s3("us-east-1", null)).ListAllMyBucketsResult.Buckets.Bucket[0].Name).toBe("private");
    expect(await api.s3("us-east-1", "private", "policy")).toContain("Statement");
  });
});

function brokenApi() {
  return {
    calls: 0,
    async queryAll(_service: string, _region: string, action: string, params: any) {
      if (action === "ListUsers") return [{ UserName: "alice" }];
      if (action === "ListAccessKeys") return [{ AccessKeyId: "AKIAOLD", Status: "Active", CreateDate: "2025-01-01T00:00:00Z" }];
      if (action === "ListAttachedUserPolicies") return [{ PolicyArn: "arn:aws:iam::123456789012:policy/full", PolicyName: "full" }, { PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess", PolicyName: "AdministratorAccess" }];
      throw new Error(action);
    },
    async query(_service: string, _region: string, action: string) {
      if (action === "GetAccountSummary") return { SummaryMap: { entry: [{ key: "AccountAccessKeysPresent", value: "1" }, { key: "AccountMFAEnabled", value: "0" }] } };
      if (action === "GetAccountPasswordPolicy") return { PasswordPolicy: { MinimumPasswordLength: "8", PasswordReusePrevention: "0" } };
      if (action === "GetLoginProfile") return { LoginProfile: {} };
      if (action === "ListMFADevices") return { MFADevices: {} };
      if (action === "GetPolicy") return { Policy: { DefaultVersionId: "v1" } };
      if (action === "GetPolicyVersion") return { PolicyVersion: { Document: encodeURIComponent(JSON.stringify({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] })) } };
      if (action === "DescribeSecurityGroups") return { securityGroupInfo: { item: [{ groupId: "sg-1", groupName: "default", ipPermissions: { item: [{ ipProtocol: "tcp", fromPort: "22", toPort: "22", ipRanges: { item: [{ cidrIp: "0.0.0.0/0" }] } }] }, ipPermissionsEgress: { item: [] } }] } };
      if (action === "GetEbsEncryptionByDefault") return { ebsEncryptionByDefault: "false" };
      throw new Error(action);
    },
    async s3(_region: string, bucket: string | null, sub?: string): Promise<any> {
      if (!bucket) return { ListAllMyBucketsResult: { Buckets: { Bucket: [{ Name: "public" }] } } };
      if (sub === "policy") return JSON.stringify({ Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "*" }] });
      if (sub === "acl") return { AccessControlPolicy: { AccessControlList: { Grant: [{ Grantee: { URI: "http://acs.amazonaws.com/groups/global/AllUsers" } }] } } };
      if (sub === "publicAccessBlock") throw new AwsError("NoSuchPublicAccessBlockConfiguration", 404, "missing");
      if (sub === "encryption") throw new AwsError("ServerSideEncryptionConfigurationNotFoundError", 404, "missing");
      if (sub === "versioning") return { VersioningConfiguration: {} };
      throw new Error(sub);
    },
    async s3control() { throw new AwsError("NoSuchPublicAccessBlockConfiguration", 404, "missing"); },
    async json(service: string, _region: string, target: string): Promise<any> {
      if (service === "cloudtrail") {
        if (target.endsWith("DescribeTrails")) return { trailList: [{ Name: "trail", TrailARN: "trail", IsMultiRegionTrail: true, LogFileValidationEnabled: false }] };
        return { IsLogging: false };
      }
      if (target.endsWith("ListKeys")) return { Keys: [{ KeyId: "key-1" }], Truncated: false };
      if (target.endsWith("DescribeKey")) return { KeyMetadata: { KeyManager: "CUSTOMER", KeyState: "Enabled", KeySpec: "SYMMETRIC_DEFAULT" } };
      if (target.endsWith("GetKeyRotationStatus")) return { KeyRotationEnabled: false };
      throw new Error(target);
    },
  };
}

describe("AWS Foundations checks", () => {
  it("reports a resource-level failure for every configured check", async () => {
    const outcomes = await runAwsChecks({ api: brokenApi() as any, accountId: "123456789012", regions: ["us-east-1"], now: new Date("2026-10-09") });
    expect(AWS_CHECKS).toHaveLength(21);
    expect(new Set(outcomes.filter((r) => r.status === "fail").map((r) => r.check.id))).toEqual(new Set(AWS_CHECKS.map((c) => c.id)));
    expect(outcomes.every((r) => r.resource && r.detail)).toBe(true);
  });

  it("treats NoSuchEntity for a console profile as no console access, but AccessDenied as an error", async () => {
    const api = brokenApi();
    api.query = async (_service: string, _region: string, action: string): Promise<any> => {
      if (action === "GetLoginProfile") throw new AwsError("NoSuchEntity", 404, "none");
      return {};
    };
    const check = AWS_CHECKS.find((c) => c.id === "aws-iam-console-mfa")!;
    expect((await check.run({ api: api as any, accountId: "123456789012", regions: ["us-east-1"] }))[0].status).toBe("pass");
    api.query = async () => { throw new AwsError("AccessDenied", 403, "denied"); };
    expect(await check.run({ api: api as any, accountId: "123456789012", regions: ["us-east-1"] })).toMatchObject([{ status: "error", detail: "missing permission" }]);
  });
});
