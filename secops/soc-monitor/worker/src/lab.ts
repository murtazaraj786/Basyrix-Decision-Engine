/**
 * The SecOps lab: a simulated company with simulated agents, and attack scenarios that play out
 * over time through the real ingest and correlation path. Built for training and teaching: run a
 * scenario, work the queue as it fills, and the scorecard shows what the detections caught, how
 * the alerts grouped and what the analyst decided.
 *
 * Pure. A run is fully described by (scenario, start time, speed, noise, intel), so its timeline
 * is recomputed on every tick instead of stored; the database holds only how far it has got.
 * index.ts claims timeline items, ingests their alerts and records progress.
 *
 * Cloud stages are written as CloudTrail records and go through the same detector a Floci lab or
 * a real AWS account feeds (cloudtrail.ts), so a cloud step the rules can't see shows up here as
 * a gap, exactly as it would in production. Endpoint, identity, email and network stages are
 * written as the alerts those agents would raise.
 *
 * Everything is fictional and marked: the company uses the reserved `.example` domain, addresses
 * come from documentation ranges or the live feeds, every event id starts with "lab-" and every
 * alert carries LAB_SOURCE.
 */
import { detectCloudTrail, type CloudTrailRecord, type Technique } from "./cloudtrail";
import type { DashboardEvent } from "./store";

export const LAB_SOURCE = "basyrix-lab";
export const LAB_CUSTOMER = "lab";
export const LAB_DOMAIN = "northwind.example";
/** Floci's default account id, so lab records and a Floci lab look the same. */
export const LAB_AWS_ACCOUNT = "000000000000";
export const LAB_SPEEDS = [1, 5, 20] as const;
export const MAX_ACTIVE_RUNS = 3;

export type AgentKind = "endpoint" | "identity" | "cloud" | "email" | "network";

export interface LabAgent {
  id: string;
  kind: AgentKind;
  name: string;
  platform: string;
  /** What the agent watches, in the words an analyst would use. */
  watches: string;
}

export const LAB_AGENTS: LabAgent[] = [
  { id: "edr-fin-ws-114", kind: "endpoint", name: "fin-ws-114", platform: "Windows 11, EDR sensor", watches: "Processes, memory access, files" },
  { id: "edr-eng-mbp-022", kind: "endpoint", name: "eng-mbp-022", platform: "macOS 15, EDR sensor", watches: "Processes, persistence, files" },
  { id: "edr-srv-file-01", kind: "endpoint", name: "srv-file-01", platform: "Windows Server 2022, EDR sensor", watches: "Services, shares, shadow copies" },
  { id: "edr-web-01", kind: "endpoint", name: "web-01", platform: "Ubuntu 24.04 on EC2, EDR sensor", watches: "Processes, outbound connections" },
  { id: "idp", kind: "identity", name: "Identity provider", platform: "SSO and MFA sign-in logs", watches: "Sign-ins, MFA, app consents" },
  { id: "aws", kind: "cloud", name: `AWS account ${LAB_AWS_ACCOUNT}`, platform: "CloudTrail, us-east-1", watches: "IAM, S3, KMS, CloudTrail API calls" },
  { id: "mail", kind: "email", name: "Mail gateway", platform: "Inbound and mailbox audit", watches: "Attachments, links, inbox rules" },
  { id: "fw", kind: "network", name: "Egress firewall", platform: "Firewall and DNS logs", watches: "Outbound connections, DNS" },
];

export interface LabIntel {
  c2Ip: string | null;
  c2Domain: string | null;
  phishUrl: string | null;
}

interface AlertSpec {
  category: string;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  confidence: number;
  summary: string;
  records: Record<string, unknown>;
}

export interface LabStage {
  /** Seconds after the run starts, at speed 1. */
  at: number;
  agent: string;
  /** What the attacker does, for the scenario brief and the scorecard. */
  step: string;
  technique: Technique;
  /** One alert from an agent, CloudTrail records for the detector, or nothing at all (a step no
   * agent in the lab can see, which the scorecard calls out). */
  emit: { alert: AlertSpec } | { cloudtrail: CloudTrailRecord[] } | { none: string };
}

export interface LabScenario {
  id: string;
  name: string;
  brief: string;
  /** What a learner should be able to do after working it. */
  objectives: string[];
  /** The verdict the scenario's situations deserve. */
  expected_verdict: "true_positive";
  stages: (intel: LabIntel, start: Date) => LabStage[];
}

const USER = (local: string) => `${local}@${LAB_DOMAIN}`;
const ATTACKER_IP = "203.0.113.77";
const TOR_EXIT = "185.220.101.42";
const VPN_EGRESS = "198.51.100.24";

/** One CloudTrail record, in the shape AWS (and Floci) write. */
function trail(start: Date, atSeconds: number, seq: number, fields: Partial<CloudTrailRecord> & { eventName: string; eventSource: string }, actor: { user: string; key: string }): CloudTrailRecord {
  return {
    eventVersion: "1.09",
    eventID: `lab-ct-${seq}-${fields.eventName.toLowerCase()}`,
    eventTime: new Date(start.getTime() + atSeconds * 1000).toISOString(),
    awsRegion: "us-east-1",
    sourceIPAddress: ATTACKER_IP,
    userAgent: "aws-cli/2.17.0 Python/3.12 Linux/6.8 exe/x86_64",
    recipientAccountId: LAB_AWS_ACCOUNT,
    userIdentity: { type: "IAMUser", userName: actor.user, arn: `arn:aws:iam::${LAB_AWS_ACCOUNT}:user/${actor.user}`, accountId: LAB_AWS_ACCOUNT, accessKeyId: actor.key },
    requestParameters: null,
    responseElements: null,
    ...fields,
  } as CloudTrailRecord;
}

export const LAB_SCENARIOS: LabScenario[] = [
  {
    id: "cloud-key-leak",
    name: "Leaked CI key to S3 data theft",
    brief: "An access key for the ci-deploy user leaked from a public repository. The attacker checks what it can do, creates a backdoor user with admin rights, takes data from the finance bucket, opens the bucket to everyone and stops CloudTrail.",
    objectives: [
      "Link the alerts by the attacker's IP even though two different IAM users made the calls",
      "Spot the steps the detections did not see (key validation, bucket listing)",
      "Close the situation as a true positive and name the key to revoke",
    ],
    expected_verdict: "true_positive",
    stages: (_intel, start) => {
      const ci = { user: "ci-deploy", key: "AKIALABCIDEPLOY00001" };
      const bk = { user: "backup-svc", key: "AKIALABBACKUPSVC0002" };
      const bucket = "northwind-lab-finance";
      return [
        { at: 0, agent: "aws", step: "Validate the leaked key with GetCallerIdentity", technique: { id: "T1078.004", name: "Valid Accounts: Cloud Accounts" }, emit: { cloudtrail: [trail(start, 0, 1, { eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com" }, ci)] } },
        { at: 25, agent: "aws", step: "List buckets", technique: { id: "T1619", name: "Cloud Storage Object Discovery" }, emit: { cloudtrail: [trail(start, 25, 2, { eventName: "ListBuckets", eventSource: "s3.amazonaws.com" }, ci)] } },
        { at: 40, agent: "aws", step: "Try to list IAM users (denied)", technique: { id: "T1087.004", name: "Account Discovery: Cloud Account" }, emit: { cloudtrail: [trail(start, 40, 3, { eventName: "ListUsers", eventSource: "iam.amazonaws.com", errorCode: "AccessDenied", errorMessage: "User: ci-deploy is not authorized to perform: iam:ListUsers" }, ci)] } },
        { at: 70, agent: "aws", step: "Create a backdoor IAM user", technique: { id: "T1136.003", name: "Create Account: Cloud Account" }, emit: { cloudtrail: [trail(start, 70, 4, { eventName: "CreateUser", eventSource: "iam.amazonaws.com", requestParameters: { userName: bk.user } }, ci)] } },
        { at: 95, agent: "aws", step: "Create an access key for it", technique: { id: "T1098.001", name: "Account Manipulation: Additional Cloud Credentials" }, emit: { cloudtrail: [trail(start, 95, 5, { eventName: "CreateAccessKey", eventSource: "iam.amazonaws.com", requestParameters: { userName: bk.user } }, ci)] } },
        { at: 120, agent: "aws", step: "Attach AdministratorAccess to it", technique: { id: "T1098.003", name: "Account Manipulation: Additional Cloud Roles" }, emit: { cloudtrail: [trail(start, 120, 6, { eventName: "AttachUserPolicy", eventSource: "iam.amazonaws.com", requestParameters: { userName: bk.user, policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" } }, ci)] } },
        {
          at: 205,
          agent: "aws",
          step: "Download the finance bucket with the new key",
          technique: { id: "T1530", name: "Data from Cloud Storage" },
          emit: { cloudtrail: Array.from({ length: 32 }, (_, i) => trail(start, 170 + i, 100 + i, { eventName: "GetObject", eventSource: "s3.amazonaws.com", requestParameters: { bucketName: bucket, key: `ledger/2026/${String(i + 1).padStart(2, "0")}.csv` } }, bk)) },
        },
        { at: 215, agent: "aws", step: "Open the bucket to everyone", technique: { id: "T1530", name: "Data from Cloud Storage" }, emit: { cloudtrail: [trail(start, 215, 7, { eventName: "PutBucketPolicy", eventSource: "s3.amazonaws.com", requestParameters: { bucketName: bucket, bucketPolicy: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: `arn:aws:s3:::${bucket}/*` }] } } }, bk)] } },
        { at: 250, agent: "aws", step: "Stop CloudTrail to cover tracks", technique: { id: "T1562.008", name: "Impair Defenses: Disable or Modify Cloud Logs" }, emit: { cloudtrail: [trail(start, 250, 8, { eventName: "StopLogging", eventSource: "cloudtrail.amazonaws.com", requestParameters: { name: "northwind-lab-trail" } }, bk)] } },
      ];
    },
  },
  {
    id: "ransomware-precursor",
    name: "Phishing to ransomware on the file server",
    brief: "A finance user opens a macro attachment. PowerShell starts a beacon to known C2, credentials are taken from memory, the attacker moves to the file server, deletes shadow copies and starts encrypting.",
    objectives: [
      "Follow one intrusion across email, endpoint and network agents in a single situation",
      "Notice the share enumeration that no agent alerted on",
      "Use the C2 intel match to justify a block before encryption starts",
    ],
    expected_verdict: "true_positive",
    stages: (intel) => {
      const user = USER("k.ito");
      const c2Ip = intel.c2Ip ?? "203.0.113.66";
      const c2Domain = intel.c2Domain ?? "update-cdn.example";
      const doc = "2f1d0c6a0b4e8a91c3a7f5e2b9d84c60e1a3b5c7d9f0a2b4c6d8e0f1a3b5c7d9";
      return [
        { at: 0, agent: "mail", step: "Deliver a macro-enabled invoice", technique: { id: "T1566.001", name: "Phishing: Spearphishing Attachment" }, emit: { alert: { category: "email", title: "Macro-enabled attachment delivered", severity: "medium", confidence: 0.66, summary: "Invoice_0931.docm from a first-time sender reached a finance mailbox.", records: { user, hash: doc, sender: "billing@invoices-portal.example" } } } },
        { at: 45, agent: "edr-fin-ws-114", step: "Word starts encoded PowerShell", technique: { id: "T1059.001", name: "Command and Scripting Interpreter: PowerShell" }, emit: { alert: { category: "threat", title: "Word spawned encoded PowerShell", severity: "high", confidence: 0.86, summary: "WINWORD.EXE started powershell.exe -enc with a download cradle.", records: { user, host: "fin-ws-114", hash: doc } } } },
        { at: 80, agent: "fw", step: "Beacon to C2", technique: { id: "T1071.001", name: "Application Layer Protocol: Web Protocols" }, emit: { alert: { category: "threat", title: "Beaconing to known C2 infrastructure", severity: "high", confidence: 0.88, summary: "60-second HTTPS beacon from fin-ws-114 to a destination the C2 feeds list.", records: { host: "fin-ws-114", ip: c2Ip, domain: c2Domain } } } },
        { at: 130, agent: "edr-fin-ws-114", step: "Read LSASS memory", technique: { id: "T1003.001", name: "OS Credential Dumping: LSASS Memory" }, emit: { alert: { category: "threat", title: "LSASS memory read by an unsigned process", severity: "critical", confidence: 0.92, summary: "An unsigned binary in %TEMP% opened lsass.exe with read access.", records: { user, host: "fin-ws-114" } } } },
        { at: 160, agent: "edr-fin-ws-114", step: "Enumerate network shares", technique: { id: "T1135", name: "Network Share Discovery" }, emit: { none: "net view and SMB share listing look like normal admin activity to every agent in the lab" } },
        { at: 195, agent: "edr-srv-file-01", step: "Create a remote service on the file server", technique: { id: "T1021.002", name: "Remote Services: SMB/Windows Admin Shares" }, emit: { alert: { category: "threat", title: "Remote service created from a workstation", severity: "high", confidence: 0.84, summary: "A service was installed on srv-file-01 over ADMIN$ from fin-ws-114.", records: { user, host: ["srv-file-01", "fin-ws-114"] } } } },
        { at: 240, agent: "edr-srv-file-01", step: "Delete volume shadow copies", technique: { id: "T1490", name: "Inhibit System Recovery" }, emit: { alert: { category: "threat", title: "Volume shadow copies deleted", severity: "critical", confidence: 0.95, summary: "vssadmin delete shadows /all /quiet on srv-file-01.", records: { host: "srv-file-01" } } } },
        { at: 270, agent: "edr-srv-file-01", step: "Encrypt the finance share", technique: { id: "T1486", name: "Data Encrypted for Impact" }, emit: { alert: { category: "threat", title: "Mass file rename with a new extension", severity: "critical", confidence: 0.97, summary: "4,812 files on D:\\Finance renamed to .nwlock in 90 seconds.", records: { host: "srv-file-01" } } } },
      ];
    },
  },
  {
    id: "mfa-fatigue-bec",
    name: "MFA fatigue to invoice fraud",
    brief: "An attacker with an accounts-payable lead's password floods them with MFA prompts from a Tor exit until one is approved, grants a mail app access, hides supplier replies and sends an invoice with changed bank details.",
    objectives: [
      "Recognise MFA fatigue before the approval, from the denied-prompt pattern",
      "See the Tor exit match from the intel lists",
      "Name the response: revoke sessions, remove the app consent and the inbox rule, warn the supplier",
    ],
    expected_verdict: "true_positive",
    stages: () => {
      const user = USER("ap-lead");
      return [
        { at: 0, agent: "idp", step: "Flood the user with MFA prompts", technique: { id: "T1621", name: "Multi-Factor Authentication Request Generation" }, emit: { alert: { category: "identity", title: "MFA prompts denied 6 times in 4 minutes", severity: "medium", confidence: 0.7, summary: "Six push prompts for one account, all denied, from a new IP.", records: { user, ip: TOR_EXIT } } } },
        { at: 40, agent: "idp", step: "Sign in after the user approves one", technique: { id: "T1078.004", name: "Valid Accounts: Cloud Accounts" }, emit: { alert: { category: "identity", title: "Sign-in approved after repeated MFA denials", severity: "high", confidence: 0.87, summary: "The seventh prompt was approved; the session came from a Tor exit.", records: { user, ip: TOR_EXIT } } } },
        { at: 90, agent: "idp", step: "Grant a mail app read-write access", technique: { id: "T1528", name: "Steal Application Access Token" }, emit: { alert: { category: "identity", title: "OAuth app granted Mail.ReadWrite", severity: "high", confidence: 0.8, summary: "User consent to an unverified app named 'Mail Sync Pro'.", records: { user, ip: TOR_EXIT } } } },
        { at: 120, agent: "mail", step: "Read the supplier thread", technique: { id: "T1114.002", name: "Email Collection: Remote Email Collection" }, emit: { none: "mailbox reads through an app the user consented to are normal Graph traffic" } },
        { at: 140, agent: "mail", step: "Hide replies from the supplier", technique: { id: "T1564.008", name: "Hide Artifacts: Email Hiding Rules" }, emit: { alert: { category: "email", title: "Inbox rule moves supplier replies to RSS Feeds", severity: "high", confidence: 0.82, summary: "New rule: from *@harbor-supply.example, move to RSS Feeds, mark as read.", records: { user } } } },
        { at: 200, agent: "mail", step: "Send an invoice with new bank details", technique: { id: "T1534", name: "Internal Spearphishing" }, emit: { alert: { category: "email", title: "Invoice with changed bank details sent to a supplier", severity: "critical", confidence: 0.78, summary: "Reply in an existing thread changes the IBAN on invoice INV-2291.", records: { user, domain: "harbor-supply.example" } } } },
      ];
    },
  },
];

/** Background activity real agents report all day. Most of it is benign or a known false positive,
 * which is the point: the learner has to find the attack in it. */
const NOISE: Array<{ agent: string; alert: (pick: (xs: string[]) => string) => AlertSpec }> = [
  { agent: "idp", alert: (p) => ({ category: "identity", title: "Impossible travel after VPN reconnect", severity: "medium", confidence: 0.62, summary: "Sign-in from the corporate VPN egress minutes after a home sign-in.", records: { user: USER(p(["a.chen", "r.patel", "l.martin", "s.novak", "d.osei"])), ip: VPN_EGRESS } }) },
  { agent: "edr-web-01", alert: () => ({ category: "vulnerability", title: "Scheduled vulnerability scan touched web-01", severity: "low", confidence: 0.35, summary: "Internal scanner 10.20.0.15 probed 1,024 ports on web-01.", records: { host: "web-01", ip: "10.20.0.15" } }) },
  { agent: "edr-srv-file-01", alert: () => ({ category: "threat", title: "Backup agent read many files", severity: "low", confidence: 0.3, summary: "The nightly backup service account read 12,400 files on srv-file-01.", records: { user: "svc-backup" } }) },
  { agent: "idp", alert: (p) => ({ category: "identity", title: "Failed sign-ins below the lockout threshold", severity: "low", confidence: 0.4, summary: "Four failed passwords, then a success from the same office IP.", records: { user: USER(p(["m.rossi", "j.okafor", "t.nguyen"])), ip: "192.0.2.10" } }) },
  { agent: "edr-eng-mbp-022", alert: () => ({ category: "threat", title: "Developer tool added a launch agent", severity: "low", confidence: 0.38, summary: "A signed package manager installed a LaunchAgent for its updater.", records: { host: "eng-mbp-022" } }) },
];

/** Seconds between background alerts at speed 1. */
export const NOISE_INTERVAL = 45;
/** Background noise continues this long after the last scenario stage. */
const NOISE_TAIL = 60;

export interface LabRun {
  id: string;
  tenant_id: string;
  scenario: string;
  speed: number;
  noise: boolean;
  started_at: string;
  emitted: number;
  total: number;
  status: "running" | "completed" | "stopped";
  intel: LabIntel;
}

export interface TimelineItem {
  seq: number;
  at: Date;
  agent: string;
  /** Index into the scenario's stages, or null for background noise. */
  stage: number | null;
  events: DashboardEvent[];
}

function seededRandom(seed: string): () => number {
  let h = 1779033703 ^ seed.length;
  for (let i = 0; i < seed.length; i++) h = Math.imul(h ^ seed.charCodeAt(i), 3432918353), (h = (h << 13) | (h >>> 19));
  return () => {
    h = Math.imul(h ^ (h >>> 16), 2246822507);
    h = Math.imul(h ^ (h >>> 13), 3266489909);
    return ((h ^= h >>> 16) >>> 0) / 4294967296;
  };
}

export function findScenario(id: string): LabScenario | undefined {
  return LAB_SCENARIOS.find((s) => s.id === id);
}

function labEvent(run: Pick<LabRun, "id" | "tenant_id">, n: number, at: Date, agent: string, spec: AlertSpec, technique: Technique | null): DashboardEvent {
  return {
    event_id: `lab-${run.tenant_id}-${run.id}-${n}`,
    tenant_id: run.tenant_id,
    timestamp: at.toISOString(),
    customer_id: LAB_CUSTOMER,
    category: spec.category,
    title: spec.title,
    severity: spec.severity,
    confidence: spec.confidence,
    source_systems: [agent, LAB_SOURCE],
    status: "active",
    summary: `Lab: ${spec.summary}`,
    linked_records: { ...spec.records, ...(technique ? { technique: `${technique.id} ${technique.name}` } : {}), lab_run: run.id },
  };
}

/**
 * Every item of a run in time order: the scenario's stages (each with the alerts it raises, which
 * may be none) and, when noise is on, background alerts every NOISE_INTERVAL. Timestamps are real
 * time: start + offset / speed.
 */
export function buildTimeline(run: Pick<LabRun, "id" | "tenant_id" | "scenario" | "speed" | "noise" | "started_at" | "intel">): TimelineItem[] {
  const scenario = findScenario(run.scenario);
  if (!scenario) return [];
  const start = new Date(run.started_at);
  const speed = run.speed > 0 ? run.speed : 1;
  const at = (seconds: number) => new Date(start.getTime() + (seconds * 1000) / speed);
  const stages = scenario.stages(run.intel, start);
  const items: Array<Omit<TimelineItem, "seq" | "events"> & { build: (n: () => number) => DashboardEvent[] }> = [];

  stages.forEach((stage, i) => {
    items.push({
      at: at(stage.at),
      agent: stage.agent,
      stage: i,
      build: (next) => {
        if ("alert" in stage.emit) return [labEvent(run, next(), at(stage.at), stage.agent, stage.emit.alert, stage.technique)];
        if ("cloudtrail" in stage.emit) {
          // Re-time the records to the run's speed, then run the production detector over them.
          const records = stage.emit.cloudtrail.map((r) => ({ ...r, eventTime: at((new Date(r.eventTime!).getTime() - start.getTime()) / 1000).toISOString() }));
          return detectCloudTrail(records).map((d) =>
            labEvent(run, next(), new Date(d.at), stage.agent, { category: "cloud", title: d.title, severity: d.severity, confidence: d.confidence, summary: d.summary, records: { ...d.records, cloudtrail_event_ids: d.event_ids.slice(0, 5) } }, d.technique)
          );
        }
        return [];
      },
    });
  });

  if (run.noise) {
    const rand = seededRandom(run.id);
    const pick = (xs: string[]) => xs[Math.floor(rand() * xs.length)];
    const end = (stages.length ? stages[stages.length - 1].at : 0) + NOISE_TAIL;
    for (let s = NOISE_INTERVAL / 2; s <= end; s += NOISE_INTERVAL) {
      const template = NOISE[Math.floor(rand() * NOISE.length)];
      const spec = template.alert(pick);
      const when = at(s);
      items.push({ at: when, agent: template.agent, stage: null, build: (next) => [labEvent(run, next(), when, template.agent, spec, null)] });
    }
  }

  items.sort((a, b) => a.at.getTime() - b.at.getTime() || (a.stage ?? 99) - (b.stage ?? 99));
  let n = 0;
  const next = () => ++n;
  return items.map((it, seq) => ({ seq, at: it.at, agent: it.agent, stage: it.stage, events: it.build(next) }));
}

/** The timeline items that are due by `now` and not yet emitted. */
export function dueItems(run: LabRun, now: Date, timeline = buildTimeline(run)): TimelineItem[] {
  return timeline.slice(run.emitted).filter((it) => it.at.getTime() <= now.getTime());
}

export interface StageReport {
  index: number;
  at: string;
  agent: string;
  step: string;
  technique: Technique;
  /** "pending" until it has happened. "missed" means it happened and nothing alerted. */
  state: "pending" | "detected" | "missed";
  /** Why nothing alerted, for steps no agent can see. */
  gap: string | null;
  alert_ids: string[];
  situation_ids: string[];
}

export interface Scorecard {
  stages_total: number;
  stages_happened: number;
  detected: number;
  missed: number;
  /** Distinct situations the scenario's alerts landed in. One is ideal. */
  situations: number;
  noise_alerts: number;
  verdicts: { situation_id: string; verdict: string; correct: boolean; decided_at: string }[];
  /** Seconds from the first alert to the first verdict on one of the scenario's situations. */
  time_to_verdict_seconds: number | null;
}

export function reportRun(
  run: LabRun,
  now: Date,
  situationForAlert: Map<string, string>,
  verdicts: Map<string, { verdict: string; decided_at: string }>
): { stages: StageReport[]; score: Scorecard } {
  const scenario = findScenario(run.scenario);
  const timeline = buildTimeline(run);
  if (!scenario) return { stages: [], score: { stages_total: 0, stages_happened: 0, detected: 0, missed: 0, situations: 0, noise_alerts: 0, verdicts: [], time_to_verdict_seconds: null } };
  const defs = scenario.stages(run.intel, new Date(run.started_at));
  const stages: StageReport[] = defs.map((d, i) => {
    const item = timeline.find((t) => t.stage === i)!;
    const happened = item.seq < run.emitted;
    const alertIds = happened ? item.events.map((e) => e.event_id) : [];
    const sits = [...new Set(alertIds.map((id) => situationForAlert.get(id)).filter((x): x is string => !!x))];
    return {
      index: i,
      at: item.at.toISOString(),
      agent: d.agent,
      step: d.step,
      technique: d.technique,
      state: !happened ? "pending" : alertIds.length ? "detected" : "missed",
      gap: "none" in d.emit ? d.emit.none : alertIds.length || !happened ? null : "the detection rules did not match this activity",
      alert_ids: alertIds,
      situation_ids: sits,
    };
  });
  const scenarioSits = [...new Set(stages.flatMap((s) => s.situation_ids))];
  const firstAlert = stages.find((s) => s.state === "detected");
  const vs = scenarioSits
    .map((id) => ({ id, v: verdicts.get(id) }))
    .filter((x): x is { id: string; v: { verdict: string; decided_at: string } } => !!x.v)
    .map((x) => ({ situation_id: x.id, verdict: x.v.verdict, correct: x.v.verdict === scenario.expected_verdict, decided_at: x.v.decided_at }));
  const firstVerdict = vs.map((v) => v.decided_at).sort()[0];
  return {
    stages,
    score: {
      stages_total: stages.length,
      stages_happened: stages.filter((s) => s.state !== "pending").length,
      detected: stages.filter((s) => s.state === "detected").length,
      missed: stages.filter((s) => s.state === "missed").length,
      situations: scenarioSits.length,
      noise_alerts: timeline.filter((t) => t.stage === null && t.seq < run.emitted).length,
      verdicts: vs,
      time_to_verdict_seconds: firstAlert && firstVerdict ? Math.max(0, Math.round((new Date(firstVerdict).getTime() - new Date(firstAlert.at).getTime()) / 1000)) : null,
    },
  };
}

/** The roster as an analyst would see it in an agent console: each simulated agent and how many
 * alerts it has raised in this tenant's lab runs. */
export function agentRoster(runs: LabRun[], now: Date): Array<LabAgent & { alerts: number; last_alert_at: string | null; active: boolean }> {
  const counts = new Map<string, { n: number; last: Date | null }>();
  for (const run of runs) {
    for (const it of buildTimeline(run).slice(0, run.emitted)) {
      if (!it.events.length) continue;
      const c = counts.get(it.agent) ?? { n: 0, last: null };
      c.n += it.events.length;
      if (!c.last || it.at > c.last) c.last = it.at;
      counts.set(it.agent, c);
    }
  }
  const running = runs.some((r) => r.status === "running");
  return LAB_AGENTS.map((a) => {
    const c = counts.get(a.id);
    return { ...a, alerts: c?.n ?? 0, last_alert_at: c?.last ? c.last.toISOString() : null, active: running && (!c?.last || now.getTime() - c.last.getTime() < 15 * 60_000) };
  });
}
