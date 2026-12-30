// Runs inside the container. It holds no secret and makes no decision that matters: whatever it
// reports is checked again by code-api before it can reach a draft, because the commands it runs
// come from a model and from the repository itself.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { lstat, mkdir, readFile, readdir, rm, unlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { pipeline } from "node:stream/promises";

const WORK = process.env.SANDBOX_WORK || "/work";
const GIT_DIR = join(process.env.SANDBOX_BASE || "/srv/base", "git");
/** What carries over between commands: the folder, exported variables and functions. Outside the workspace. */
const SHELL = join(process.env.SANDBOX_BASE || "/srv/base", "shell");
const MAX_FILE = 400_000;
const MAX_TOTAL = 4_000_000;
const MAX_OUTPUT = 30_000;
let loaded = null;

const run = (cmd, args, opts = {}) =>
  new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { cwd: WORK, stdio: ["ignore", "pipe", "pipe"], ...opts });
    const out = [];
    let err = "";
    p.stdout.on("data", (d) => out.push(d));
    p.stderr.on("data", (d) => (err = (err + d).slice(-2000)));
    p.on("error", reject);
    p.on("close", (code) => (code === 0 ? resolve(Buffer.concat(out)) : reject(new Error(`${cmd}: ${err.trim() || code}`))));
  });
// The baseline lives outside the workspace, so a command cannot leave hooks or config for it to run.
const git = (...args) => run("git", ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.autocrlf=false", "-c", "core.quotePath=false", "-c", "user.name=runner", "-c", "user.email=runner@localhost", `--git-dir=${GIT_DIR}`, `--work-tree=${WORK}`, ...args]);

function safe(path) {
  if (typeof path !== "string" || !path || path.startsWith("/") || path.split("/").some((p) => !p || p === "." || p === ".." || p.toLowerCase() === ".git")) throw new Error("bad path");
  return join(WORK, path);
}
/** Refuses to go through a symlink, which could point anywhere. */
async function plainParents(path) {
  let at = WORK;
  for (const part of path.split("/").slice(0, -1)) {
    at = join(at, part);
    const s = await lstat(at).catch(() => null);
    if (!s) return;
    if (!s.isDirectory()) throw new Error("bad path");
  }
}

async function load(req, sha) {
  loaded = null;
  for (const f of await readdir(WORK)) await rm(join(WORK, f), { recursive: true, force: true });
  await rm(GIT_DIR, { recursive: true, force: true });
  await rm(SHELL, { recursive: true, force: true });
  await mkdir(SHELL);
  const tar = spawn("tar", ["-xz", "--strip-components=1", "--no-same-owner", "--no-same-permissions", "-C", WORK], { stdio: ["pipe", "ignore", "pipe"] });
  const done = new Promise((resolve, reject) => tar.on("close", (c) => (c === 0 ? resolve() : reject(new Error("the archive could not be unpacked")))));
  await Promise.all([pipeline(req, tar.stdin), done]);
  await git("init", "-q");
  await git("add", "-A", "-f");
  await git("commit", "-q", "--allow-empty", "-m", "base");
  loaded = sha;
}

/** Puts the workspace back to the base commit plus the draft. Ignored files such as node_modules stay. */
async function sync(files) {
  await git("reset", "-q", "--hard", "HEAD");
  await git("clean", "-fdq");
  for (const f of files) {
    const at = safe(f.path);
    await plainParents(f.path);
    if (f.content === null) await unlink(at).catch(() => {});
    else {
      const s = await lstat(at).catch(() => null);
      if (s && !s.isFile()) throw new Error("bad path");
      await mkdir(dirname(at), { recursive: true });
      await writeFile(at, f.content);
    }
  }
}

/** Everything that differs from the base commit, plus the draft's own files even when git ignores them. */
async function changed(draft) {
  const raw = (await git("status", "--porcelain=v1", "-z", "-uall", "--no-renames")).toString("utf8").split("\0").filter(Boolean);
  const files = [];
  const skipped = [];
  let total = 0;
  for (const path of new Set([...draft, ...raw.map((entry) => entry.slice(3))])) {
    const s = await lstat(join(WORK, path)).catch(() => null);
    if (!s) files.push({ path, content: null });
    else if (!s.isFile() || s.size > MAX_FILE || total + s.size > MAX_TOTAL || files.length >= 200) skipped.push(path);
    else {
      const bytes = await readFile(join(WORK, path));
      let content;
      try {
        if (bytes.includes(0)) throw new Error("binary");
        content = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
      } catch {
        skipped.push(path);
        continue;
      }
      total += s.size;
      files.push({ path, content });
    }
  }
  return { files, skipped: skipped.slice(0, 50) };
}

// The command comes in as $1, so nothing in it can end the wrapper early. The trap also catches `exit 3`.
const WRAPPER = `
export PATH="$HOME/bin:$HOME/.local/bin:$PATH"
[ -f "$__SHELL/env" ] && . "$__SHELL/env" 2>/dev/null
cd "$(cat "$__SHELL/cwd" 2>/dev/null)" 2>/dev/null || cd "$__WORK"
trap '__code=$?; { export -p; declare -f; } > "$__SHELL/env" 2>/dev/null; pwd > "$__SHELL/cwd"; exit $__code' EXIT
eval "$1"
`;
function exec(command, seconds, repo) {
  return new Promise((resolve) => {
    // Its own process group, so a timeout also ends anything the command left running.
    const p = spawn("bash", ["-lc", WRAPPER, "bash", command], { env: { ...process.env, __SHELL: SHELL, __WORK: WORK, ...(repo ? { GH_REPO: repo } : {}) }, cwd: WORK, detached: true, stdio: ["ignore", "pipe", "pipe"] });
    let head = "";
    let tail = "";
    let timedOut = false;
    const take = (d) => {
      const t = d.toString("utf8");
      if (head.length < 6000) head += t;
      else tail = (tail + t).slice(-(MAX_OUTPUT - 6000));
    };
    p.stdout.on("data", take);
    p.stderr.on("data", take);
    const stop = () => { try { process.kill(-p.pid, "SIGKILL"); } catch { /* already gone */ } };
    const timer = setTimeout(() => { timedOut = true; stop(); }, seconds * 1000);
    const finish = (code) => {
      clearTimeout(timer);
      stop();
      resolve({ code, timed_out: timedOut, output: tail ? `${head}\n...\n${tail}` : head });
    };
    p.on("error", () => finish(127));
    // "exit" rather than "close": a background process holding the pipe must not hold the reply.
    p.on("exit", (code) => setTimeout(() => finish(code ?? 137), 50));
  });
}

async function json(req) {
  const parts = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 90_000_000) throw new Error("request too large");
    parts.push(c);
  }
  return JSON.parse(Buffer.concat(parts).toString("utf8"));
}

let busy = false;
createServer(async (req, res) => {
  const reply = (status, body) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
  const url = new URL(req.url, "http://sandbox");
  if (req.method === "GET") return reply(200, { loaded });
  if (busy) return reply(409, { error: "busy" });
  busy = true;
  try {
    if (url.pathname === "/load") {
      await load(req, url.searchParams.get("sha"));
      reply(200, { loaded });
    } else if (url.pathname === "/run") {
      if (!loaded) return reply(409, { error: "not loaded" });
      const b = await json(req);
      await sync(b.files);
      const result = await exec(String(b.command), Math.min(Math.max(Number(b.seconds) || 60, 1), 180), typeof b.repo === "string" ? b.repo : "");
      reply(200, { ...result, ...(await changed(b.files.map((f) => f.path))) });
    } else reply(404, { error: "not found" });
  } catch (e) {
    reply(500, { error: String(e?.message ?? e).slice(0, 500) });
  } finally {
    busy = false;
  }
}).listen(Number(process.env.PORT) || 8080, process.env.SANDBOX_HOST || "0.0.0.0");
