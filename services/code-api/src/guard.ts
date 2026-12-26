/** What the builder may touch, and what must never leave in a commit or reach a model. */

export const MAX_FILE = 400_000;

const SENSITIVE = [/(^|\/)\.env(\.(?!example$|sample$|template$)[^/]*)?$/i, /\.(pem|key|p12|pfx|jks|keystore|ppk)$/i, /(^|\/)(id_rsa|id_ed25519|\.npmrc|\.netrc|\.pypirc|credentials)$/i, /(^|\/)\.dev\.vars$/i];
/** Files that decide how code is built, reviewed or released. The model may read them, not change them. */
const PROTECTED = [/^\.github\//i, /(^|\/)CODEOWNERS$/i, /^\.gitlab-ci\.yml$/i, /^azure-pipelines[^/]*\.ya?ml$/i, /(^|\/)\.gitmodules$/i];

export function pathProblem(path: string): string | null {
  if (typeof path !== "string" || !path || path.length > 300) return "The path is empty or too long.";
  if (/[\u0000-\u001f\\]/.test(path) || path.startsWith("/") || path.endsWith("/")) return "The path is not a valid repository path.";
  if (path.split("/").some((p) => !p || p === "." || p === ".." || p.toLowerCase() === ".git")) return "The path is not a valid repository path.";
  return null;
}
export const isSensitive = (path: string) => SENSITIVE.some((re) => re.test(path));

export function writeProblem(path: string, opts: { root?: string | null; pipelines?: boolean } = {}): string | null {
  const bad = pathProblem(path);
  if (bad) return bad;
  if (isSensitive(path)) return "Files that hold credentials cannot be written here.";
  // These have to live at fixed places, so someone who may change them is not held to the app folder.
  if (PROTECTED.some((re) => re.test(path))) return opts.pipelines ? null : "Pipeline and code-owner files are protected. Change them from Pipelines, where the fix is reviewed as a security change.";
  if (opts.root && !path.startsWith(opts.root + "/")) return `This app lives in ${opts.root}/, so its files have to stay there.`;
  return null;
}

export const SECRET_RULES: Array<[string, RegExp]> = [
  ["GitHub token", /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})/g],
  ["AWS access key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["Private key", /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/g],
  ["Slack token", /\bxox[abprs]-[A-Za-z0-9-]{20,}/g],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["Model provider key", /\bsk-(?:ant-|proj-|or-)?[A-Za-z0-9_-]{32,}/g],
  ["npm token", /\bnpm_[A-Za-z0-9]{36}\b/g],
  ["Azure storage key", /AccountKey=[A-Za-z0-9+/]{60,}={0,2}/g],
];

/** Hides anything shaped like a secret. GitHub masks its own; this catches what a build printed itself. */
export const redact = (text: string) => SECRET_RULES.reduce((t, [kind, re]) => t.replace(re, `[${kind} removed]`), text);

/** Secrets present in `next` that were not already in `before`. Reports kind and line, never the value. */
export function newSecrets(next: string, before = ""): Array<{ kind: string; line: number }> {
  const out: Array<{ kind: string; line: number }> = [];
  for (const [kind, re] of SECRET_RULES)
    for (const m of next.matchAll(re)) if (!before.includes(m[0])) out.push({ kind, line: next.slice(0, m.index).split("\n").length });
  return out;
}
