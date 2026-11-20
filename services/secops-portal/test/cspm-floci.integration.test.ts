import { expect, it } from "vitest";
import { AwsApi } from "../src/cspm/aws";
import { runAwsChecks } from "../src/cspm/checks-aws";

it.skipIf(!process.env.FLOCI_URL)("scans seeded Floci misconfigurations and clean controls", async () => {
  const api = new AwsApi({ endpoint: process.env.FLOCI_URL, credentials: { accessKeyId: "test", secretAccessKey: "test" } });
  const caller = await api.query("sts", "us-east-1", "GetCallerIdentity");
  const results = await runAwsChecks({ api, accountId: String(caller.Account), regions: ["us-east-1"] });
  const status = (check: string, resource: string) => results.find((r) => r.check.id === check && r.resource.includes(resource))?.status;
  expect(status("aws-s3-public-policy", "basyrix-public-cspm")).toBe("fail");
  expect(status("aws-iam-console-mfa", "basyrix-console-no-mfa")).toBe("fail");
  expect(results.filter((r) => r.check.id === "aws-ec2-open-admin" && r.status === "fail")).not.toHaveLength(0);
  expect(status("aws-cloudtrail-multiregion", "basyrix-stopped-trail")).toBe("fail");
  expect(results.filter((r) => r.check.id === "aws-kms-rotation" && r.status === "fail")).not.toHaveLength(0);
  expect(status("aws-s3-public-policy", "basyrix-clean-cspm")).toBe("pass");
  expect(status("aws-s3-tls", "basyrix-clean-cspm")).toBe("pass");
  expect(status("aws-s3-encryption", "basyrix-clean-cspm")).toBe("pass");
  expect(status("aws-s3-versioning", "basyrix-clean-cspm")).toBe("pass");
  expect(status("aws-s3-bucket-public-block", "basyrix-clean-cspm")).toBe("pass");
}, 120_000);
