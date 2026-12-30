/**
 * Static checks for GitHub Actions and Dockerfiles, mapped to the OWASP CI/CD Top 10.
 *
 * Deterministic: the same file always gives the same findings, no model is involved and nothing is
 * executed. It reads lines and indentation rather than a full YAML tree, which keeps exact line
 * numbers and lets a fix change one line without reformatting the rest of the customer's file.
 */
import { SECRET_RULES } from "./guard";

export type Severity = "critical" | "high" | "medium" | "low";
export type FixKind = "pin-action" | "add-permissions";
export interface Finding {
  id: string;
  rule: string;
  severity: Severity;
  owasp: string;
  title: string;
  detail: string;
  remedy: string;
  path: string;
  line: number;
  fix?: FixKind;
}
export interface SourceFile {
  path: string;
  text: string;
}

const OWASP = {
  flow: "CICD-SEC-1 Insufficient flow control",
  deps: "CICD-SEC-3 Dependency chain abuse",
  ppe: "CICD-SEC-4 Poisoned pipeline execution",
  pbac: "CICD-SEC-5 Insufficient pipeline access controls",
  creds: "CICD-SEC-6 Insufficient credential hygiene",
  config: "CICD-SEC-7 Insecure system configuration",
  artifact: "CICD-SEC-9 Improper artifact integrity validation",
};
/** Values an outside contributor controls. Used inside a script they become part of the command. */
const UNTRUSTED = /\$\{\{[^}]*\b(?:github\.head_ref|github\.event\.(?:issue|pull_request|discussion|comment|review|review_comment|head_commit|commits|pages|workflow_run)\b[^}]*\.(?:title|body|ref|label|message|name|email|head_branch|page_name))\b[^}]*\}\}/;
const USES = /^(\s*(?:-\s*)?uses:\s*)(["']?)([^\s"'#]+)\2(\s*(?:#.*)?)$/;
const STATIC_CREDS = /\bsecrets\.(AWS_SECRET_ACCESS_KEY|AZURE_CREDENTIALS|AZURE_CLIENT_SECRET|GCP_SA_KEY|GCP_CREDENTIALS|GOOGLE_CREDENTIALS|GOOGLE_APPLICATION_CREDENTIALS)\b/;
const SCANNERS = /codeql-action|semgrep|trivy|snyk|gitleaks|trufflehog|osv-scanner|checkov|dependency-review-action|sonar/i;

export const isWorkflow = (path: string) => /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(path);
export const isDockerfile = (path: string) => /(^|\/)(?:Dockerfile(?:\.[\w.-]+)?|[\w.-]+\.Dockerfile)$/i.test(path);
export const isDependencyBot = (path: string) => /^\.github\/dependabot\.ya?ml$|(^|\/)renovate\.json5?$|^\.renovaterc/i.test(path);

const indent = (line: string) => line.length - line.trimStart().length;
const isComment = (line: string) => /^\s*#/.test(line);

/** Line numbers (0-based) that sit inside a `run:` or github-script `script:` body. */
function scriptLines(lines: string[]): Set<number> {
  const out = new Set<number>();
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*(?:-\s+)?)(run|script):\s*(.*)$/.exec(lines[i]);
    if (!m) continue;
    out.add(i);
    if (!/^[|>]/.test(m[3])) continue;
    const at = m[1].length;
    while (i + 1 < lines.length && (!lines[i + 1].trim() || indent(lines[i + 1]) > at)) out.add(++i);
  }
  return out;
}

/** Trigger names from the top-level `on:` key, whichever of the three YAML forms it uses. */
export function triggers(lines: string[]): Set<string> {
  const out = new Set<string>();
  const at = lines.findIndex((l) => /^["']?on["']?:/.test(l));
  if (at < 0) return out;
  const inline = lines[at].replace(/^["']?on["']?:/, "").replace(/#.*$/, "");
  for (const w of inline.match(/[a-z_]+/g) ?? []) out.add(w);
  let level = -1;
  for (let i = at + 1; i < lines.length; i++) {
    if (!lines[i].trim() || isComment(lines[i])) continue;
    const dash = /^\s*-\s*([a-z_]+)\s*(?:#.*)?$/.exec(lines[i]);
    if (indent(lines[i]) === 0 && !dash) break;
    if (level < 0) level = indent(lines[i]);
    if (indent(lines[i]) !== level) continue;
    const name = dash?.[1] ?? /^\s*([a-z_]+):/.exec(lines[i])?.[1];
    if (name) out.add(name);
  }
  return out;
}

function parseUses(value: string): { repo: string; ref: string } | null {
  const m = /^([\w.-]+\/[\w.-]+)(?:\/[^@]*)?@(.+)$/.exec(value);
  return m ? { repo: m[1], ref: m[2] } : null;
}

export function scanWorkflow(file: SourceFile, isPublic: boolean): Finding[] {
  const lines = file.text.split(/\r?\n/);
  const found: Finding[] = [];
  const add = (line: number, f: Omit<Finding, "id" | "path" | "line">) => found.push({ ...f, id: `${f.rule}:${file.path}:${line + 1}`, path: file.path, line: line + 1 });
  const on = triggers(lines);
  const privileged = on.has("pull_request_target") || on.has("workflow_run");
  const scripts = scriptLines(lines);
  const jobsAt = lines.findIndex((l) => /^jobs:/.test(l));

  lines.forEach((line, i) => {
    if (isComment(line)) return;
    const uses = scripts.has(i) ? null : USES.exec(line);
    if (uses) {
      const value = uses[3];
      if (value.startsWith("docker://") && !/@sha256:[0-9a-f]{64}$/.test(value))
        add(i, { rule: "unpinned-image", severity: "medium", owasp: OWASP.deps, title: "Container step is not pinned to a digest", detail: `${value} can change without a change in this repository.`, remedy: "Pin the image with @sha256 and its digest." });
      const action = parseUses(value);
      if (action && !/^[0-9a-f]{40}$/.test(action.ref)) {
        const first = /^(actions|github)\//.test(action.repo);
        add(i, { rule: "unpinned-action", severity: first ? "medium" : "high", owasp: OWASP.deps, title: `${action.repo} is not pinned to a commit`, detail: `It runs whatever ${action.ref} points to today. If that tag is moved, new code runs with this job's secrets.`, remedy: "Pin to a full commit SHA and keep the version in a comment.", fix: "pin-action" });
      }
    }
    if (scripts.has(i) && UNTRUSTED.test(line))
      add(i, { rule: "script-injection", severity: privileged || on.has("issues") || on.has("issue_comment") ? "critical" : "high", owasp: OWASP.ppe, title: "Outside input is placed straight into a script", detail: "A title, branch name or comment can contain shell commands, and this step would run them.", remedy: "Pass the value through env: and use it as a quoted variable in the script." });
    if (scripts.has(i) && /\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/.test(line))
      add(i, { rule: "curl-pipe-shell", severity: "medium", owasp: OWASP.artifact, title: "A downloaded script runs without being checked", detail: "The remote server decides what runs in this job.", remedy: "Download a fixed version, verify its checksum, then run it." });
    if (/^\s*permissions:\s*write-all\b/.test(line))
      add(i, { rule: "write-all", severity: "high", owasp: OWASP.pbac, title: "The job token can write to everything", detail: "Any compromised step can push code, publish packages or change releases.", remedy: "List only the permissions this workflow needs." });
    if (/toJSON\(\s*secrets\s*\)/i.test(line))
      add(i, { rule: "all-secrets", severity: "high", owasp: OWASP.creds, title: "Every secret is exposed to one step", detail: "toJSON(secrets) hands the step all repository and organisation secrets.", remedy: "Pass only the named secrets the step uses." });
    if (/^\s*secrets:\s*inherit\b/.test(line))
      add(i, { rule: "secrets-inherit", severity: "low", owasp: OWASP.creds, title: "A reusable workflow receives every secret", detail: "secrets: inherit passes more than the called workflow needs.", remedy: "Pass the named secrets it uses." });
    const cred = STATIC_CREDS.exec(line);
    if (cred)
      add(i, { rule: "static-cloud-credential", severity: "medium", owasp: OWASP.creds, title: "A long-lived cloud credential is used", detail: `${cred[1]} stays valid until someone rotates it.`, remedy: "Use OpenID Connect so the cloud issues a short-lived credential to this repository only." });
    if (/ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*["']?true/i.test(line))
      add(i, { rule: "unsecure-commands", severity: "high", owasp: OWASP.config, title: "Deprecated unsafe workflow commands are switched on", detail: "Log output can set environment variables for later steps.", remedy: "Remove the setting and write to $GITHUB_ENV instead." });
    if (/^\s*runs-on:.*\bself-hosted\b/.test(line) && (on.has("pull_request") || on.has("pull_request_target")))
      add(i, { rule: "self-hosted-pr", severity: isPublic ? "critical" : "medium", owasp: OWASP.ppe, title: "Pull requests run on your own machine", detail: isPublic ? "This repository is public, so anyone can open a pull request that runs code on the runner." : "Code from any pull request runs on a machine inside your network.", remedy: "Use hosted runners for pull requests, or require approval and throwaway runners." });
    for (const [kind, re] of SECRET_RULES) {
      re.lastIndex = 0;
      if (re.test(line)) add(i, { rule: "hardcoded-secret", severity: "critical", owasp: OWASP.creds, title: `${kind} is written in the file`, detail: "Anyone who can read the repository or its history has it.", remedy: "Revoke it now, then store the replacement as an encrypted secret." });
      re.lastIndex = 0;
    }
  });

  if (privileged) {
    const checkout = lines.findIndex((l) => !isComment(l) && /^\s*(?:-\s*)?uses:\s*["']?actions\/checkout@/.test(l));
    const head = lines.findIndex((l) => !isComment(l) && /^\s*(?:ref|repository):.*(?:head\.(?:sha|ref|repo)|github\.head_ref|head_sha|head_branch|refs\/pull\/)/.test(l));
    if (checkout >= 0 && head >= 0)
      add(head, { rule: "untrusted-checkout", severity: "critical", owasp: OWASP.ppe, title: "Untrusted code is checked out with access to secrets", detail: `${on.has("pull_request_target") ? "pull_request_target" : "workflow_run"} runs with this repository's secrets, and this step brings in the contributor's code.`, remedy: "Build untrusted code in a pull_request workflow without secrets, and pass results on as artifacts." });
  }

  if (jobsAt >= 0 && !lines.some((l) => /^permissions:/.test(l))) {
    const jobs = lines.slice(jobsAt + 1).filter((l) => /^ {2}[\w-]+:\s*(?:#.*)?$/.test(l)).length;
    const scoped = lines.filter((l) => /^ {4}permissions:/.test(l)).length;
    if (!jobs || scoped < jobs)
      add(jobsAt, { rule: "missing-permissions", severity: "medium", owasp: OWASP.pbac, title: "Token permissions are not limited", detail: "Jobs fall back to the repository default, which may allow writing.", remedy: "Set permissions: contents: read at the top and add more per job where needed.", fix: "add-permissions" });
  }
  return found;
}

export function scanDockerfile(file: SourceFile): Finding[] {
  const lines = file.text.split(/\r?\n/);
  const found: Finding[] = [];
  const stages = new Set<string>();
  let last = -1;
  let user = false;
  lines.forEach((line, i) => {
    const from = /^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i.exec(line);
    if (from) {
      last = i;
      user = false;
      const image = from[1];
      if (!stages.has(image.toLowerCase()) && image !== "scratch" && !image.includes("$") && !/@sha256:/.test(image))
        found.push({ id: `base-image:${file.path}:${i + 1}`, rule: "base-image", severity: "low", owasp: OWASP.deps, title: "Base image is not pinned to a digest", detail: `${image} can change between builds.`, remedy: "Pin it with @sha256 and let your update bot move it.", path: file.path, line: i + 1 });
      if (from[2]) stages.add(from[2].toLowerCase());
    }
    if (/^\s*USER\s+(?!root\b|0\b)\S+/i.test(line)) user = true;
  });
  if (last >= 0 && !user) found.push({ id: `root-container:${file.path}:${last + 1}`, rule: "root-container", severity: "low", owasp: OWASP.config, title: "The container runs as root", detail: "No USER is set in the final stage. Some base images already switch user, so check this one.", remedy: "Add a USER line with an unprivileged account.", path: file.path, line: last + 1 });
  return found;
}

export interface RepoFacts {
  paths: string[];
  branch: string;
  /** Work branches are normally unprotected, so only the default branch is judged on that. */
  is_default: boolean;
  branch_protected: boolean;
  public: boolean;
}
export interface ScanResult {
  status: "pass" | "warn" | "fail" | "none";
  score: number;
  counts: Record<Severity, number>;
  findings: Finding[];
  workflows: number;
}

const WEIGHT: Record<Severity, number> = { critical: 30, high: 12, medium: 4, low: 1 };
const ORDER: Severity[] = ["critical", "high", "medium", "low"];

export function scanRepo(files: SourceFile[], facts: RepoFacts): ScanResult {
  const workflows = files.filter((f) => isWorkflow(f.path));
  const findings = [...workflows.flatMap((f) => scanWorkflow(f, facts.public)), ...files.filter((f) => isDockerfile(f.path)).flatMap(scanDockerfile)];
  const repo = (f: Omit<Finding, "id" | "path" | "line">) => findings.push({ ...f, id: `${f.rule}:repo`, path: "", line: 0 });
  if (facts.is_default && !facts.branch_protected)
    repo({ rule: "unprotected-branch", severity: "high", owasp: OWASP.flow, title: `${facts.branch} has no branch protection`, detail: "One person, or one stolen token, can push straight to it and trigger a release.", remedy: "Require a pull request, a review and passing checks in the repository settings." });
  if (workflows.length && !workflows.some((f) => SCANNERS.test(f.text)))
    repo({ rule: "no-security-scan", severity: "low", owasp: OWASP.flow, title: "No security scanner found in the pipeline", detail: "No code, dependency or secret scanning step was recognised in these workflows.", remedy: "Add dependency review and code scanning on pull requests. GitHub's built-in scanning set up outside a workflow is not visible here." });
  if (!facts.paths.some(isDependencyBot))
    repo({ rule: "no-update-bot", severity: "low", owasp: OWASP.deps, title: "No dependency update configuration", detail: "Pinned versions need something to move them when a fix is released.", remedy: "Add Dependabot or Renovate, including the github-actions ecosystem." });

  findings.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.path.localeCompare(b.path) || a.line - b.line);
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  // Repeats of one rule count for less each time, so twenty unpinned actions do not hide everything else.
  const seen = new Map<string, number>();
  let loss = 0;
  for (const f of findings) {
    const n = seen.get(f.rule) ?? 0;
    seen.set(f.rule, n + 1);
    loss += WEIGHT[f.severity] / (n + 1);
  }
  const status = !workflows.length ? "none" : counts.critical || counts.high ? "fail" : counts.medium ? "warn" : "pass";
  return { status, score: Math.max(0, Math.round(100 - loss)), counts, findings, workflows: workflows.length };
}

/** Applies the two mechanical fixes. `resolve` turns owner/repo@ref into a commit SHA; unresolved refs are left alone. */
export async function applyFixes(file: SourceFile, resolve: (repo: string, ref: string) => Promise<string | null>): Promise<{ text: string; pinned: number; permissions: boolean; unresolved: string[] }> {
  const eol = file.text.includes("\r\n") ? "\r\n" : "\n";
  const lines = file.text.split(/\r?\n/);
  const scripts = scriptLines(lines);
  const unresolved: string[] = [];
  let pinned = 0;
  for (let i = 0; i < lines.length; i++) {
    if (isComment(lines[i]) || scripts.has(i)) continue;
    const m = USES.exec(lines[i]);
    const action = m && parseUses(m[3]);
    if (!m || !action || /^[0-9a-f]{40}$/.test(action.ref)) continue;
    const sha = await resolve(action.repo, action.ref);
    if (!sha) {
      unresolved.push(m[3]);
      continue;
    }
    const note = m[4].trim();
    lines[i] = `${m[1]}${m[2]}${m[3].slice(0, m[3].lastIndexOf("@"))}@${sha}${m[2]} # ${action.ref}${note ? " " + note.replace(/^#\s*/, "") : ""}`;
    pinned++;
  }
  let permissions = false;
  const text = lines.join("\n");
  if (scanWorkflow({ path: file.path, text }, false).some((f) => f.rule === "missing-permissions")) {
    const at = lines.findIndex((l) => /^jobs:/.test(l));
    lines.splice(at, 0, "permissions:", "  contents: read", "");
    permissions = true;
  }
  return { text: lines.join(eol), pinned, permissions, unresolved };
}
