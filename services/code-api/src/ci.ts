/** Branch names, and what a workflow file says about being started by hand. */
import { triggers } from "./pipeline";

/** Null when the name is fine. Stricter than git, so a name is always safe in a URL and a shell. */
export function branchProblem(name: string): string | null {
  if (!/^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$/.test(name) || /\.\.|\/\/|\/\.|\.\/|[./]$|\.lock(\/|$)/.test(name)) return "Use letters, numbers, dots, dashes and slashes for the branch name, such as feature/risk-register.";
  return null;
}

export interface WorkflowInput {
  name: string;
  description: string;
  required: boolean;
  type: "string" | "boolean" | "choice" | "number" | "environment";
  default: string;
  options: string[];
}
const TYPES = ["string", "boolean", "choice", "number", "environment"] as const;
const bare = (v: string) => {
  const t = v.trim();
  const q = /^(["'])(.*)\1\s*(?:#.*)?$/.exec(t);
  return q ? q[2] : t.replace(/\s+#.*$/, "");
};
const depth = (l: string) => l.length - l.trimStart().length;

export function workflowName(text: string, path: string): string {
  const m = /^name:\s*(.+)$/m.exec(text);
  return m ? bare(m[1]).slice(0, 100) : path.split("/").pop()!;
}

/** Null when the workflow cannot be started by hand, else its inputs. Reads indentation, like pipeline.ts. */
export function dispatchInputs(text: string): WorkflowInput[] | null {
  const lines = text.split(/\r?\n/);
  if (!triggers(lines).has("workflow_dispatch")) return null;
  const at = lines.findIndex((l) => /^\s+workflow_dispatch:/.test(l));
  if (at < 0) return [];
  const out: WorkflowInput[] = [];
  let inputs = -1;
  let level = -1;
  let list = false;
  for (let i = at + 1; i < lines.length; i++) {
    const l = lines[i];
    if (!l.trim() || /^\s*#/.test(l)) continue;
    if (depth(l) <= depth(lines[at])) break;
    if (inputs < 0) {
      if (/^\s*inputs:\s*(#.*)?$/.test(l)) inputs = depth(l);
      continue;
    }
    if (depth(l) <= inputs) break;
    if (level < 0) level = depth(l);
    const key = /^\s*([\w-]+):\s*(.*)$/.exec(l);
    if (depth(l) === level && key) {
      out.push({ name: key[1], description: "", required: false, type: "string", default: "", options: [] });
      list = false;
      continue;
    }
    const cur = out[out.length - 1];
    const item = /^\s*-\s+(.+)$/.exec(l);
    if (item && list) cur?.options.push(bare(item[1]));
    else if (key && cur) {
      const v = bare(key[2]);
      list = key[1] === "options";
      if (list && /^\[.*\]$/.test(v)) cur.options = v.slice(1, -1).split(",").map(bare).filter(Boolean);
      else if (key[1] === "description") cur.description = v.slice(0, 300);
      else if (key[1] === "required") cur.required = v === "true";
      else if (key[1] === "default") cur.default = v;
      else if (key[1] === "type") cur.type = TYPES.find((t) => t === v) ?? "string";
    }
  }
  return out;
}

/** Only inputs the workflow declares, checked against their type. Throws a message for the person. */
export function checkInputs(declared: WorkflowInput[], given: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const d of declared) {
    const v = given[d.name] === undefined || given[d.name] === null ? d.default : String(given[d.name]).slice(0, 2000);
    if (!v) {
      if (d.required) throw new Error(`${d.name} is required.`);
      continue;
    }
    if (d.type === "choice" && !d.options.includes(v)) throw new Error(`${d.name} has to be one of: ${d.options.join(", ")}.`);
    if (d.type === "boolean" && !["true", "false"].includes(v)) throw new Error(`${d.name} has to be true or false.`);
    out[d.name] = v;
  }
  return out;
}

/** The part of a job log worth reading: what led up to each error, then the end. Timestamps and colours go. */
export function condenseLog(raw: string, max = 14_000): string {
  const lines = raw.split(/\r?\n/).map((l) => l.replace(/^\uFEFF?\d{4}-\d\d-\d\dT[\d:.]+Z ?/, "").replace(/\u001b\[[0-9;]*[A-Za-z]/g, "").slice(0, 600));
  const keep = new Set<number>();
  const errors = lines.flatMap((l, i) => (/^##\[error\]/.test(l) ? [i] : [])).slice(0, 5);
  for (const e of errors) for (let i = Math.max(0, e - 90); i <= Math.min(lines.length - 1, e + 5); i++) keep.add(i);
  for (let i = Math.max(0, lines.length - (errors.length ? 15 : 150)); i < lines.length; i++) keep.add(i);
  const out: string[] = [];
  let last = -1;
  for (const i of [...keep].sort((a, b) => a - b)) {
    if (i > last + 1) out.push("...");
    out.push(lines[i]);
    last = i;
  }
  const text = out.join("\n").trim();
  return text.length > max ? `...\n${text.slice(-max)}` : text;
}
