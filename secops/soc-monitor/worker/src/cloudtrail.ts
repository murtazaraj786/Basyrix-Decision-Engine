/**
 * Detections over AWS CloudTrail records.
 *
 * Pure: takes the `Records` array of a CloudTrail log file (real AWS, or a Floci lab that writes
 * the same gzipped files to its own S3) and returns the alerts worth an analyst's time, each with
 * the ATT&CK technique it maps to. index.ts turns them into dashboard events, so they group into
 * situations like any other alert.
 *
 * Rules are deliberately few and high-signal. A single ListBuckets or GetObject is normal account
 * activity and raising it would bury the queue, so discovery only alerts on denied calls and object
 * reads only alert in bulk. The lab scenarios lean on that on purpose: some attacker steps are
 * invisible to these rules, and the lab scorecard shows those as coverage gaps.
 */

export interface CloudTrailRecord {
  eventID?: string;
  eventTime?: string;
  eventSource?: string;
  eventName?: string;
  awsRegion?: string;
  sourceIPAddress?: string;
  userAgent?: string;
  errorCode?: string;
  errorMessage?: string;
  recipientAccountId?: string;
  userIdentity?: {
    type?: string;
    userName?: string;
    arn?: string;
    accountId?: string;
    accessKeyId?: string;
    sessionContext?: { sessionIssuer?: { userName?: string; arn?: string } };
  };
  requestParameters?: Record<string, unknown> | null;
  responseElements?: Record<string, unknown> | null;
  additionalEventData?: Record<string, unknown> | null;
}

export interface Technique {
  id: string;
  name: string;
}

export interface CloudDetection {
  rule: string;
  technique: Technique;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  confidence: number;
  summary: string;
  /** When the activity happened: the (last) record's eventTime. */
  at: string;
  /** Becomes the alert's linked_records, so `user` and `ip` group related activity. */
  records: Record<string, unknown>;
  /** CloudTrail eventIDs the detection is based on. */
  event_ids: string[];
}

/** Records in one batch that read at least this many objects from one bucket, as one principal,
 * raise a bulk-download alert. */
export const BULK_GET_THRESHOLD = 20;

const ADMIN_POLICY = /AdministratorAccess|IAMFullAccess|PowerUserAccess/i;

/** The principal behind a record: the IAM user, or the role an assumed session came from. */
export function actorOf(r: CloudTrailRecord): string {
  const id = r.userIdentity ?? {};
  if (id.userName) return id.userName;
  const issuer = id.sessionContext?.sessionIssuer;
  if (issuer?.userName) return issuer.userName;
  const arn = id.arn ?? issuer?.arn ?? "";
  return arn.split("/").pop() || id.type || "unknown";
}

/** Service-originated calls carry a hostname ("s3.amazonaws.com") or "AWS Internal" instead of an
 * IP. Those aren't an entity worth grouping on. */
function sourceIp(r: CloudTrailRecord): string | null {
  const ip = r.sourceIPAddress ?? "";
  return /^[0-9a-f.:]+$/i.test(ip) && /[.:]/.test(ip) ? ip : null;
}

function param(r: CloudTrailRecord, key: string): string | null {
  const v = r.requestParameters?.[key];
  return typeof v === "string" && v ? v : null;
}

function base(r: CloudTrailRecord, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const out: Record<string, unknown> = { user: actorOf(r) };
  const ip = sourceIp(r);
  if (ip) out.ip = ip;
  if (r.recipientAccountId ?? r.userIdentity?.accountId) out.aws_account = r.recipientAccountId ?? r.userIdentity?.accountId;
  if (r.awsRegion) out.aws_region = r.awsRegion;
  if (r.userIdentity?.accessKeyId) out.access_key_id = r.userIdentity.accessKeyId;
  if (r.eventName) out.event_name = r.eventName;
  return { ...out, ...extra };
}

function policyAllowsEverything(doc: unknown): boolean {
  let parsed: unknown = doc;
  if (typeof doc === "string") {
    try {
      parsed = JSON.parse(decodeURIComponent(doc));
    } catch {
      try {
        parsed = JSON.parse(doc);
      } catch {
        return false;
      }
    }
  }
  const statements = (parsed as { Statement?: unknown })?.Statement;
  const list = Array.isArray(statements) ? statements : statements ? [statements] : [];
  return list.some((s: any) => {
    const actions = Array.isArray(s?.Action) ? s.Action : [s?.Action];
    return s?.Effect === "Allow" && actions.includes("*");
  });
}

function publicPrincipal(doc: unknown): boolean {
  let parsed: unknown = doc;
  if (typeof doc === "string") {
    try {
      parsed = JSON.parse(doc);
    } catch {
      return false;
    }
  }
  const statements = (parsed as { Statement?: unknown })?.Statement;
  const list = Array.isArray(statements) ? statements : statements ? [statements] : [];
  return list.some((s: any) => s?.Effect === "Allow" && (s?.Principal === "*" || s?.Principal?.AWS === "*"));
}

type Rule = (r: CloudTrailRecord) => Omit<CloudDetection, "at" | "event_ids"> | null;

const RULES: Rule[] = [
  (r) =>
    r.eventName === "StopLogging" || r.eventName === "DeleteTrail"
      ? {
          rule: "cloudtrail.logging_stopped",
          technique: { id: "T1562.008", name: "Impair Defenses: Disable or Modify Cloud Logs" },
          title: r.eventName === "StopLogging" ? "CloudTrail logging stopped" : "CloudTrail trail deleted",
          severity: "critical",
          confidence: 0.95,
          summary: `${actorOf(r)} called ${r.eventName} on ${param(r, "name") ?? "a trail"}. Activity after this point may not be recorded.`,
          records: base(r, { trail: param(r, "name") }),
        }
      : null,
  (r) => {
    if (r.eventName !== "CreateAccessKey") return null;
    const target = param(r, "userName");
    if (!target || target === actorOf(r)) return null;
    return {
      rule: "iam.access_key_for_other_user",
      technique: { id: "T1098.001", name: "Account Manipulation: Additional Cloud Credentials" },
      title: "Access key created for another IAM user",
      severity: "high",
      confidence: 0.85,
      summary: `${actorOf(r)} created an access key for ${target}. A second key on someone else's account is a common way to keep access.`,
      records: base(r, { target_user: target }),
    };
  },
  (r) => {
    if (!/^(Attach(User|Role|Group)Policy|Put(User|Role|Group)Policy)$/.test(r.eventName ?? "")) return null;
    const arn = param(r, "policyArn");
    const admin = (arn && ADMIN_POLICY.test(arn)) || policyAllowsEverything(r.requestParameters?.policyDocument);
    if (!admin) return null;
    const target = param(r, "userName") ?? param(r, "roleName") ?? param(r, "groupName");
    return {
      rule: "iam.admin_policy_attached",
      technique: { id: "T1098.003", name: "Account Manipulation: Additional Cloud Roles" },
      title: "Administrator policy attached",
      severity: "critical",
      confidence: 0.9,
      summary: `${actorOf(r)} gave ${target ?? "a principal"} ${arn ? arn.split("/").pop() : "a policy allowing every action"}.`,
      records: base(r, { target_user: target, policy: arn ?? "inline *" }),
    };
  },
  (r) =>
    r.eventName === "CreateUser" && !r.errorCode
      ? {
          rule: "iam.user_created",
          technique: { id: "T1136.003", name: "Create Account: Cloud Account" },
          title: "IAM user created",
          severity: "low",
          confidence: 0.5,
          summary: `${actorOf(r)} created the IAM user ${param(r, "userName") ?? "(unnamed)"}.`,
          records: base(r, { target_user: param(r, "userName") }),
        }
      : null,
  (r) => {
    if (r.eventName !== "CreateLoginProfile" && r.eventName !== "UpdateLoginProfile") return null;
    const target = param(r, "userName");
    if (!target || target === actorOf(r)) return null;
    return {
      rule: "iam.console_password_for_other_user",
      technique: { id: "T1098", name: "Account Manipulation" },
      title: "Console password set for another IAM user",
      severity: "high",
      confidence: 0.8,
      summary: `${actorOf(r)} set a console password on ${target}.`,
      records: base(r, { target_user: target }),
    };
  },
  (r) => {
    if (r.eventName !== "ConsoleLogin") return null;
    const ok = (r.responseElements as { ConsoleLogin?: string } | null)?.ConsoleLogin === "Success";
    const mfa = (r.additionalEventData as { MFAUsed?: string } | null)?.MFAUsed;
    if (!ok || mfa !== "No" || r.userIdentity?.type === "AssumedRole") return null;
    return {
      rule: "signin.console_without_mfa",
      technique: { id: "T1078.004", name: "Valid Accounts: Cloud Accounts" },
      title: "AWS console sign-in without MFA",
      severity: "medium",
      confidence: 0.6,
      summary: `${actorOf(r)} signed in to the console without MFA.`,
      records: base(r),
    };
  },
  (r) => {
    const bucket = param(r, "bucketName");
    if (r.eventName === "PutBucketPolicy" && publicPrincipal(r.requestParameters?.bucketPolicy ?? r.requestParameters?.policy)) {
      return {
        rule: "s3.bucket_public",
        technique: { id: "T1530", name: "Data from Cloud Storage" },
        title: "S3 bucket policy opened to everyone",
        severity: "high",
        confidence: 0.85,
        summary: `${actorOf(r)} set a policy on ${bucket ?? "a bucket"} that allows any principal.`,
        records: base(r, { bucket }),
      };
    }
    if (r.eventName === "DeletePublicAccessBlock" || r.eventName === "DeleteBucketPublicAccessBlock") {
      return {
        rule: "s3.public_access_block_removed",
        technique: { id: "T1530", name: "Data from Cloud Storage" },
        title: "S3 public access block removed",
        severity: "medium",
        confidence: 0.7,
        summary: `${actorOf(r)} removed the public access block on ${bucket ?? "a bucket"}.`,
        records: base(r, { bucket }),
      };
    }
    return null;
  },
  (r) =>
    r.eventName === "ScheduleKeyDeletion" || r.eventName === "DisableKey"
      ? {
          rule: "kms.key_disabled",
          technique: { id: "T1485", name: "Data Destruction" },
          title: r.eventName === "ScheduleKeyDeletion" ? "KMS key scheduled for deletion" : "KMS key disabled",
          severity: "high",
          confidence: 0.75,
          summary: `${actorOf(r)} called ${r.eventName}. Data encrypted with this key becomes unreadable.`,
          records: base(r, { kms_key: param(r, "keyId") }),
        }
      : null,
  (r) =>
    r.eventName === "GetSecretValue" && r.userIdentity?.type === "IAMUser"
      ? {
          rule: "secrets.read_with_user_key",
          technique: { id: "T1555.006", name: "Credentials from Password Stores: Cloud Secrets Management Stores" },
          title: "Secret read with a long-lived user key",
          severity: "medium",
          confidence: 0.55,
          summary: `${actorOf(r)} read ${param(r, "secretId") ?? "a secret"} using an IAM user key rather than a role.`,
          records: base(r, { secret: param(r, "secretId") }),
        }
      : null,
  (r) =>
    r.errorCode === "AccessDenied" || r.errorCode === "UnauthorizedOperation" || r.errorCode === "Client.UnauthorizedOperation"
      ? {
          rule: "api.access_denied",
          technique: { id: "T1087.004", name: "Account Discovery: Cloud Account" },
          title: `Access denied on ${r.eventName ?? "an AWS call"}`,
          severity: "low",
          confidence: 0.45,
          summary: `${actorOf(r)} was denied ${r.eventName ?? "a call"} on ${r.eventSource ?? "AWS"}. Denied calls from one principal often mean someone is testing what a key can do.`,
          records: base(r),
        }
      : null,
];

/**
 * Detections for a batch of records, in time order. Each record raises at most one alert (the
 * first rule that matches); bulk object reads are counted across the batch.
 */
export function detectCloudTrail(records: CloudTrailRecord[]): CloudDetection[] {
  const sorted = [...records].filter((r) => r && typeof r === "object").sort((a, b) => String(a.eventTime ?? "").localeCompare(String(b.eventTime ?? "")));
  const out: CloudDetection[] = [];
  const reads = new Map<string, CloudTrailRecord[]>();
  for (const r of sorted) {
    if (r.eventName === "GetObject" && !r.errorCode) {
      const key = `${actorOf(r)}|${param(r, "bucketName") ?? ""}`;
      reads.set(key, [...(reads.get(key) ?? []), r]);
      continue;
    }
    for (const rule of RULES) {
      const hit = rule(r);
      if (hit) {
        out.push({ ...hit, at: r.eventTime ?? new Date().toISOString(), event_ids: r.eventID ? [r.eventID] : [] });
        break;
      }
    }
  }
  for (const group of reads.values()) {
    if (group.length < BULK_GET_THRESHOLD) continue;
    const last = group[group.length - 1];
    const bucket = param(last, "bucketName");
    out.push({
      rule: "s3.bulk_download",
      technique: { id: "T1530", name: "Data from Cloud Storage" },
      title: "Bulk download from an S3 bucket",
      severity: "high",
      confidence: 0.8,
      summary: `${actorOf(last)} read ${group.length} objects from ${bucket ?? "a bucket"} in one log batch.`,
      at: last.eventTime ?? new Date().toISOString(),
      records: base(last, { bucket, objects: group.length }),
      event_ids: group.map((g) => g.eventID).filter((x): x is string => !!x).slice(0, 50),
    });
  }
  return out.sort((a, b) => a.at.localeCompare(b.at));
}

/** Pulls records out of whatever was posted: a CloudTrail log file ({Records: [...]}), a bare
 * array, or one record. Postel: accept the loose shapes, emit one. */
export function recordsFrom(body: unknown): CloudTrailRecord[] {
  if (Array.isArray(body)) return body as CloudTrailRecord[];
  if (body && typeof body === "object") {
    const recs = (body as { Records?: unknown }).Records;
    if (Array.isArray(recs)) return recs as CloudTrailRecord[];
    if ((body as CloudTrailRecord).eventName) return [body as CloudTrailRecord];
  }
  return [];
}
