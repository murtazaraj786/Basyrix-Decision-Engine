import { describe, expect, it } from "vitest";
import { BULK_GET_THRESHOLD, detectCloudTrail, recordsFrom, type CloudTrailRecord } from "../src/cloudtrail";

const rec = (eventName: string, extra: Partial<CloudTrailRecord> = {}): CloudTrailRecord => ({
  eventID: `id-${eventName}-${Math.random().toString(36).slice(2, 8)}`,
  eventTime: "2026-10-09T12:00:00Z",
  eventSource: "iam.amazonaws.com",
  eventName,
  awsRegion: "us-east-1",
  sourceIPAddress: "203.0.113.77",
  recipientAccountId: "000000000000",
  userIdentity: { type: "IAMUser", userName: "ci-deploy", accountId: "000000000000", accessKeyId: "AKIA1" },
  ...extra,
});

describe("CloudTrail detections", () => {
  it("raises the high-signal events with their ATT&CK technique", () => {
    const out = detectCloudTrail([
      rec("StopLogging", { eventSource: "cloudtrail.amazonaws.com", requestParameters: { name: "main" } }),
      rec("CreateAccessKey", { requestParameters: { userName: "backup-svc" } }),
      rec("AttachUserPolicy", { requestParameters: { userName: "backup-svc", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" } }),
      rec("PutBucketPolicy", { eventSource: "s3.amazonaws.com", requestParameters: { bucketName: "b", bucketPolicy: { Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject" }] } } }),
      rec("ListUsers", { errorCode: "AccessDenied" }),
    ]);
    expect(out.map((d) => [d.rule, d.technique.id]).sort()).toEqual([
      ["api.access_denied", "T1087.004"],
      ["cloudtrail.logging_stopped", "T1562.008"],
      ["iam.access_key_for_other_user", "T1098.001"],
      ["iam.admin_policy_attached", "T1098.003"],
      ["s3.bucket_public", "T1530"],
    ]);
    expect(out.every((d) => d.records.user === "ci-deploy" && d.records.ip === "203.0.113.77")).toBe(true);
  });

  it("stays quiet on ordinary activity", () => {
    expect(
      detectCloudTrail([
        rec("GetCallerIdentity", { eventSource: "sts.amazonaws.com" }),
        rec("ListBuckets", { eventSource: "s3.amazonaws.com" }),
        rec("CreateAccessKey", { requestParameters: { userName: "ci-deploy" } }), // own key rotation
        rec("AttachUserPolicy", { requestParameters: { userName: "x", policyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" } }),
        rec("PutBucketPolicy", { eventSource: "s3.amazonaws.com", requestParameters: { bucketName: "b", bucketPolicy: { Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::1:root" } }] } } }),
        rec("ConsoleLogin", { responseElements: { ConsoleLogin: "Success" }, additionalEventData: { MFAUsed: "Yes" } }),
      ])
    ).toEqual([]);
  });

  it("flags inline policies that allow every action", () => {
    const out = detectCloudTrail([rec("PutUserPolicy", { requestParameters: { userName: "x", policyDocument: JSON.stringify({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }) } })]);
    expect(out[0]?.rule).toBe("iam.admin_policy_attached");
  });

  it("counts object reads across the batch and alerts only in bulk", () => {
    const reads = (n: number, user: string) =>
      Array.from({ length: n }, (_, i) => rec("GetObject", { eventSource: "s3.amazonaws.com", eventTime: `2026-10-09T12:00:${String(i).padStart(2, "0")}Z`, userIdentity: { type: "IAMUser", userName: user }, requestParameters: { bucketName: "fin", key: `k${i}` } }));
    expect(detectCloudTrail(reads(BULK_GET_THRESHOLD - 1, "a"))).toEqual([]);
    const out = detectCloudTrail([...reads(BULK_GET_THRESHOLD, "a"), ...reads(5, "b")]);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ rule: "s3.bulk_download", records: { user: "a", bucket: "fin", objects: BULK_GET_THRESHOLD } });
  });

  it("doesn't treat a service hostname as an IP", () => {
    const out = detectCloudTrail([rec("StopLogging", { sourceIPAddress: "cloudformation.amazonaws.com" })]);
    expect(out[0].records.ip).toBeUndefined();
  });

  it("names the role behind an assumed-role session", () => {
    const out = detectCloudTrail([rec("StopLogging", { userIdentity: { type: "AssumedRole", arn: "arn:aws:sts::1:assumed-role/deployer/session", sessionContext: { sessionIssuer: { userName: "deployer" } } } })]);
    expect(out[0].records.user).toBe("deployer");
  });

  it("accepts a log file, an array or a single record", () => {
    const r = rec("StopLogging");
    expect(recordsFrom({ Records: [r] })).toHaveLength(1);
    expect(recordsFrom([r, r])).toHaveLength(2);
    expect(recordsFrom(r)).toHaveLength(1);
    expect(recordsFrom({ nope: true })).toEqual([]);
    expect(recordsFrom("x")).toEqual([]);
  });
});
