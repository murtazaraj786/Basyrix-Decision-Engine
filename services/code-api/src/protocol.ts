/**
 * How the model asks for things: plain tagged blocks rather than JSON, because whole source files
 * inside JSON strings are where models make escaping mistakes. Opening and closing tags sit on their
 * own line. An unterminated block (a reply cut off by the token limit) is reported, never applied.
 */
export type Action =
  | { kind: "read"; path: string; from: number }
  | { kind: "find"; query: string }
  | { kind: "write"; path: string; content: string }
  | { kind: "edit"; path: string; hunks: Array<{ find: string; replace: string }> }
  | { kind: "delete"; path: string }
  | { kind: "run"; command: string }
  | { kind: "code"; source: string }
  | { kind: "ci" }
  | { kind: "ci-log"; run: number }
  | { kind: "ci-cancel"; run: number }
  | { kind: "ci-wait"; run: number }
  | { kind: "ci-rerun"; run: number; failed: boolean }
  | { kind: "ci-run"; workflow: string; inputs: Record<string, string> }
  | { kind: "ask"; question: string; choices: string[] }
  | { kind: "done"; summary: string };

const MAX_CODE = 20_000;
export const MAX_QUESTION = 1500;
export const MAX_CHOICES = 6;
export const MAX_CHOICE = 120;

const attr = (tag: string, name: string) => new RegExp(`\\b${name}="([^"]*)"`).exec(tag)?.[1] ?? "";

/** Another model family's tool-call markup: DeepSeek's DSML, chat-template special tokens, and common XML call wrappers. */
const FOREIGN_MARKUP = /<[｜|](?:DSML|tool|im_|begin|end)[^>\n]*>|<\/?(?:function_calls|tool_calls?|invoke|antml:[a-z_]+)[\s>]|<｜[^>\n]{1,40}｜>/i;
export const FOREIGN_MARKUP_PROBLEM = "Your reply used a tool-call format that is not ours, so nothing in it was run. Use only the tags listed in the instructions (<read>, <find>, <write>, <edit>, <run>, <code>, <ask>, <done>), each on its own line.";

export function parseReply(text: string): { actions: Action[]; problems: string[]; prose: string } {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const actions: Action[] = [];
  const problems: string[] = [];
  const prose: string[] = [];
  const until = (from: number, tag: string) => {
    for (let i = from; i < lines.length; i++) if (lines[i].trim() === `</${tag}>`) return i;
    return -1;
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    let m: RegExpExecArray | null;
    if ((m = /^<(read|find|delete)\b[^>]*>$/.exec(line))) {
      const path = attr(line, "path");
      if (m[1] === "read") actions.push({ kind: "read", path, from: Math.max(1, Number(attr(line, "from")) || 1) });
      else if (m[1] === "find") actions.push({ kind: "find", query: attr(line, "query") });
      else actions.push({ kind: "delete", path });
    } else if ((m = /^<(ci(?:-log|-rerun|-cancel|-wait)?)(?=[\s/>])[^>]*>$/.exec(line))) {
      const run = Number(attr(line, "run"));
      if (m[1] === "ci") actions.push({ kind: "ci" });
      else if (!Number.isSafeInteger(run) || run < 1) problems.push(`${m[1]} needs the number of a run.`);
      else if (m[1] === "ci-rerun") actions.push({ kind: "ci-rerun", run, failed: attr(line, "failed") !== "false" });
      else if (m[1] === "ci-log") actions.push({ kind: "ci-log", run });
      else if (m[1] === "ci-cancel") actions.push({ kind: "ci-cancel", run });
      else actions.push({ kind: "ci-wait", run });
    } else if (/^<ci-run\s[^>]*>$/.test(line)) {
      const end = line.endsWith("/>") ? i : until(i + 1, "ci-run");
      if (end < 0) {
        problems.push("The ci-run block was not closed, so it was ignored.");
        break;
      }
      const pairs = lines.slice(i + 1, end).flatMap((l) => (l.includes("=") ? [[l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1).trim()]] : []));
      actions.push({ kind: "ci-run", workflow: attr(line, "workflow"), inputs: Object.fromEntries(pairs) });
      i = end;
    } else if (line === "<run>") {
      const end = until(i + 1, "run");
      if (end < 0) {
        problems.push("The run block was not closed, so it was ignored.");
        break;
      }
      const command = lines.slice(i + 1, end).join("\n").trim();
      if (command) actions.push({ kind: "run", command: command.slice(0, 4000) });
      i = end;
    } else if (line === "<code>") {
      const end = until(i + 1, "code");
      if (end < 0) {
        problems.push("The code block was not closed, so it was ignored.");
        break;
      }
      const source = lines.slice(i + 1, end).join("\n").trim();
      // Half a script could do half the work, so a long one is refused rather than cut.
      if (source.length > MAX_CODE) problems.push(`The code block is longer than ${MAX_CODE} characters, so it was ignored.`);
      else if (source) actions.push({ kind: "code", source });
      i = end;
    } else if ((m = /^<(write|edit)\s[^>]*path="[^"]*"[^>]*>$/.exec(line))) {
      const path = attr(line, "path");
      const end = until(i + 1, m[1]);
      if (end < 0) {
        problems.push(`The ${m[1]} block for ${path} was not closed, so it was ignored. Send it again, in smaller edits if it is long.`);
        break;
      }
      if (m[1] === "write") actions.push({ kind: "write", path, content: lines.slice(i + 1, end).join("\n") + "\n" });
      else {
        const hunks: Array<{ find: string; replace: string }> = [];
        for (let j = i + 1; j < end; j++) {
          if (lines[j].trim() !== "<find>") continue;
          const f = until(j + 1, "find");
          const r = f < 0 ? -1 : lines.findIndex((l, k) => k > f && l.trim() === "<replace>");
          const e = r < 0 ? -1 : until(r + 1, "replace");
          if (e < 0 || e > end) break;
          hunks.push({ find: lines.slice(j + 1, f).join("\n"), replace: lines.slice(r + 1, e).join("\n") });
          j = e;
        }
        if (hunks.length) actions.push({ kind: "edit", path, hunks });
        else problems.push(`The edit for ${path} had no complete find and replace pair.`);
      }
      i = end;
    } else if (line === "<ask>") {
      const end = until(i + 1, "ask");
      if (end < 0) {
        problems.push("The ask block was not closed, so it was ignored.");
        break;
      }
      // Lines that start with "- " are the offered answers; everything else is the question.
      const body = lines.slice(i + 1, end);
      const choices = body.flatMap((l) => (/^\s*-\s+\S/.test(l) ? [l.replace(/^\s*-\s+/, "").trim().slice(0, MAX_CHOICE)] : []));
      const question = body.filter((l) => !/^\s*-\s+\S/.test(l)).join("\n").trim().slice(0, MAX_QUESTION);
      if (!question) problems.push("The ask block had no question, so it was ignored.");
      else actions.push({ kind: "ask", question, choices: [...new Set(choices)].slice(0, MAX_CHOICES) });
      i = end;
    } else if ((m = /^<done>(.*)$/.exec(line))) {
      const rest = [lines[i].trim().slice(6), ...lines.slice(i + 1)].join("\n");
      actions.push({ kind: "done", summary: rest.split("</done>")[0].trim() });
      break;
    } else if (!/^```/.test(line)) prose.push(lines[i]);
  }
  const text2 = prose.join("\n").trim();
  // Some models slip into their own tool-call format. Nothing in it is ours, so it would otherwise end the turn as plain text.
  if (FOREIGN_MARKUP.test(text2)) problems.push(FOREIGN_MARKUP_PROBLEM);
  return { actions, problems, prose: text2 };
}

/** Each find must match exactly once; positions are used, so `$&` in a replacement stays literal. */
export function applyEdit(content: string, hunks: Array<{ find: string; replace: string }>): { content: string } | { problem: string } {
  const crlf = content.includes("\r\n");
  let next = content;
  for (const h of hunks) {
    const find = crlf ? h.find.replace(/\n/g, "\r\n") : h.find;
    const replace = crlf ? h.replace.replace(/\n/g, "\r\n") : h.replace;
    if (!find) return { problem: "an empty find cannot be applied" };
    const at = next.indexOf(find);
    if (at < 0) return { problem: "the find text is not in the file; read the file again and copy it exactly" };
    if (next.indexOf(find, at + 1) >= 0) return { problem: "the find text appears more than once; include more surrounding lines" };
    next = next.slice(0, at) + replace + next.slice(at + find.length);
  }
  return { content: next };
}
