/**
 * Basyrix Shield on-device extraction. Runs in the browser (and in Node for tests): turns an iPhone
 * sysdiagnose (.tar.gz) or an Android bug report (.zip) into the minimized artifacts spyshield-api
 * scans. The archive itself never leaves the device -- only process names/paths, package ids,
 * certificate hashes, hostnames and similar indicator-relevant fields are sent.
 *
 * No dependencies: gzip/deflate via the platform's DecompressionStream, tar and zip parsed by hand.
 */

const MAX_ENTRY_BYTES = 32 * 1024 * 1024;
const MAX_UNIQUE = 5000;

// ---------------------------------------------------------------------------------------------
// iOS sysdiagnose
// ---------------------------------------------------------------------------------------------

/** Which tar entries we keep, by path. Everything else streams past without being buffered. */
function wantIosEntry(path) {
  return (
    path.endsWith("/shutdown.log") ||
    path.endsWith("/ps.txt") ||
    path.endsWith("SystemVersion.plist") ||
    (/crashes_and_spins\/.+\.ips$/.test(path) && !path.includes("/Retired/"))
  );
}

/**
 * Streaming tar reader over a byte stream. Handles ustar prefixes, GNU long names ('L') and PAX
 * path records ('x'). Calls onEntry(path, bytes) only for wanted entries.
 */
export async function readTar(stream, want, onEntry, onProgress) {
  const reader = stream.getReader();
  let buf = new Uint8Array(0);
  let total = 0;
  const pull = async (n) => {
    while (buf.length < n) {
      const { value, done } = await reader.read();
      if (done) return false;
      total += value.length;
      onProgress?.(total);
      const next = new Uint8Array(buf.length + value.length);
      next.set(buf);
      next.set(value, buf.length);
      buf = next;
    }
    return true;
  };
  const take = (n) => {
    const out = buf.subarray(0, n);
    buf = buf.subarray(n);
    return out;
  };
  /** Skip without buffering the whole entry -- sysdiagnoses are hundreds of MB. */
  const skip = async (n) => {
    while (n > 0) {
      if (buf.length === 0 && !(await pull(1))) return;
      const k = Math.min(n, buf.length);
      buf = buf.subarray(k);
      n -= k;
    }
  };
  const text = (b) => new TextDecoder().decode(b).replace(/\0.*$/s, "");
  let longName = null;

  while (await pull(512)) {
    const header = take(512);
    if (header.every((b) => b === 0)) break;
    let name = text(header.subarray(0, 100));
    const prefix = text(header.subarray(345, 500));
    if (prefix && text(header.subarray(257, 262)) === "ustar") name = `${prefix}/${name}`;
    const size = parseInt(text(header.subarray(124, 136)).trim() || "0", 8) || 0;
    const type = String.fromCharCode(header[156] || 48);
    const padded = Math.ceil(size / 512) * 512;

    if (type === "L" || type === "x") {
      if (!(await pull(padded))) break;
      const body = take(padded).subarray(0, size);
      if (type === "L") longName = text(body);
      else {
        const m = new TextDecoder().decode(body).match(/\d+ path=([^\n]+)\n/);
        if (m) longName = m[1];
      }
      continue;
    }
    if (longName) (name = longName), (longName = null);

    if ((type === "0" || type === "\0") && want(name) && size <= MAX_ENTRY_BYTES) {
      if (!(await pull(padded))) break;
      onEntry(name, take(padded).subarray(0, size).slice());
    } else {
      await skip(padded);
    }
  }
  reader.releaseLock?.();
}

export function parseShutdownLog(text) {
  const counts = new Map();
  const re = /remaining client pid:\s*(\d+)\s*\((.+?)\)\s*$/gm;
  let m;
  while ((m = re.exec(text))) {
    const path = m[2].trim();
    const prev = counts.get(path);
    counts.set(path, { path, pid: Number(m[1]), count: (prev?.count ?? 0) + 1 });
  }
  return [...counts.values()];
}

export function parsePsTxt(text) {
  const lines = text.split(/\r?\n/);
  const headerIdx = lines.findIndex((l) => /\bCOMMAND\b/.test(l) && /\bPID\b/.test(l));
  if (headerIdx < 0) return [];
  const col = lines[headerIdx].indexOf("COMMAND");
  const seen = new Map();
  for (const line of lines.slice(headerIdx + 1)) {
    const cmd = line.slice(col).trim();
    if (!cmd) continue;
    const path = cmd.startsWith("/") ? cmd.split(/\s+/)[0] : undefined;
    const name = (path ?? cmd.split(/\s+/)[0]).split("/").pop();
    if (name && !seen.has(`${name}|${path}`)) seen.set(`${name}|${path}`, path ? { name, path } : { name });
  }
  return [...seen.values()].slice(0, MAX_UNIQUE);
}

/** .ips crash reports: a JSON header line, then a JSON body. Only the process and exception. */
export function parseIps(text) {
  const nl = text.indexOf("\n");
  let head = {};
  let body = {};
  try {
    head = JSON.parse(nl > 0 ? text.slice(0, nl) : text);
  } catch {}
  try {
    body = JSON.parse(text.slice(nl + 1));
  } catch {}
  const process = body.procName || head.app_name || head.name;
  if (!process) return null;
  const ex = body.exception ? [body.exception.type, body.exception.signal && `(${body.exception.signal})`].filter(Boolean).join(" ") : undefined;
  return { process: String(process), ...(ex ? { exception: ex } : {}), ...(head.timestamp ? { ts: String(head.timestamp) } : {}) };
}

export function parseSystemVersion(plist) {
  const m = plist.match(/<key>ProductVersion<\/key>\s*<string>([^<]+)<\/string>/);
  const b = plist.match(/<key>ProductBuildVersion<\/key>\s*<string>([^<]+)<\/string>/);
  return { os_version: m?.[1], build: b?.[1] };
}

/** sysdiagnose_2024.05.01_10-00-00+0100_iPhone-OS_iPhone_21E236 -> build + model hints. */
export function parseSysdiagnoseName(path) {
  const root = path.split("/")[0];
  const m = root.match(/^sysdiagnose_[^_]+_[^_]+_(.+?)_(\w+)$/);
  return m ? { build: m[2], model: m[1].replace(/^iPhone-OS_/, "") } : {};
}

export async function extractSysdiagnose(file, onProgress) {
  const stream = file.stream().pipeThrough(new DecompressionStream("gzip"));
  const artifacts = { shutdown_delays: [], processes: [], crashes: [] };
  const device = {};
  let entries = 0;
  const dec = new TextDecoder();
  await readTar(
    stream,
    wantIosEntry,
    (path, bytes) => {
      entries++;
      Object.assign(device, { ...parseSysdiagnoseName(path), ...device });
      const text = dec.decode(bytes);
      if (path.endsWith("/shutdown.log")) artifacts.shutdown_delays.push(...parseShutdownLog(text));
      else if (path.endsWith("/ps.txt")) artifacts.processes.push(...parsePsTxt(text));
      else if (path.endsWith("SystemVersion.plist")) Object.assign(device, Object.fromEntries(Object.entries(parseSystemVersion(text)).filter(([, v]) => v)));
      else {
        const c = parseIps(text);
        if (c) artifacts.crashes.push(c);
      }
    },
    onProgress
  );
  artifacts.crashes = artifacts.crashes.slice(0, 2000);
  return { platform: "ios", source: "sysdiagnose", device, artifacts, stats: { entries } };
}

// ---------------------------------------------------------------------------------------------
// Android bug report
// ---------------------------------------------------------------------------------------------

const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u64 = (b, o) => u32(b, o) + u32(b, o + 4) * 2 ** 32;

async function sliceBytes(blob, start, end) {
  return new Uint8Array(await blob.slice(start, end).arrayBuffer());
}

/** Zip central directory via random access (File.slice), so a 100 MB report isn't read twice. */
export async function listZip(blob) {
  const tailLen = Math.min(blob.size, 66_000);
  const tail = await sliceBytes(blob, blob.size - tailLen, blob.size);
  let eocd = -1;
  for (let i = tail.length - 22; i >= 0; i--) if (u32(tail, i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error("not a zip file");
  let cdSize = u32(tail, eocd + 12);
  let cdOffset = u32(tail, eocd + 16);
  if (cdOffset === 0xffffffff || cdSize === 0xffffffff) {
    const loc = eocd - 20;
    if (loc >= 0 && u32(tail, loc) === 0x07064b50) {
      const z64 = await sliceBytes(blob, u64(tail, loc + 8), u64(tail, loc + 8) + 56);
      cdSize = u64(z64, 40);
      cdOffset = u64(z64, 48);
    }
  }
  const cd = await sliceBytes(blob, cdOffset, cdOffset + cdSize);
  const entries = [];
  for (let p = 0; p + 46 <= cd.length && u32(cd, p) === 0x02014b50; ) {
    const method = u16(cd, p + 10);
    let csize = u32(cd, p + 20);
    let usize = u32(cd, p + 24);
    const nlen = u16(cd, p + 28);
    const xlen = u16(cd, p + 30);
    const clen = u16(cd, p + 32);
    let offset = u32(cd, p + 42);
    const name = new TextDecoder().decode(cd.subarray(p + 46, p + 46 + nlen));
    // zip64 extra field
    for (let x = p + 46 + nlen; x < p + 46 + nlen + xlen; ) {
      const id = u16(cd, x);
      const len = u16(cd, x + 2);
      if (id === 1) {
        let q = x + 4;
        if (usize === 0xffffffff) (usize = u64(cd, q)), (q += 8);
        if (csize === 0xffffffff) (csize = u64(cd, q)), (q += 8);
        if (offset === 0xffffffff) offset = u64(cd, q);
      }
      x += 4 + len;
    }
    entries.push({ name, method, csize, usize, offset });
    p += 46 + nlen + xlen + clen;
  }
  return entries;
}

export async function zipEntryStream(blob, entry) {
  const lh = await sliceBytes(blob, entry.offset, entry.offset + 30);
  if (u32(lh, 0) !== 0x04034b50) throw new Error("bad zip local header");
  const start = entry.offset + 30 + u16(lh, 26) + u16(lh, 28);
  const raw = blob.slice(start, start + entry.csize).stream();
  if (entry.method === 0) return raw;
  if (entry.method === 8) return raw.pipeThrough(new DecompressionStream("deflate-raw"));
  throw new Error(`unsupported zip compression method ${entry.method}`);
}

/**
 * Line-oriented state machine over the bug report text. Sections are delimited by
 * "DUMP OF SERVICE <name>:" and "------ <TITLE> (...) ------" markers.
 */
export function createBugreportParser() {
  const props = new Map();
  const packages = new Map();
  const processes = new Map();
  const hosts = new Set();
  const tmpPaths = new Set();
  const accessibility = new Set();
  const admins = new Set();
  const listeners = new Set();
  const settings = {};
  let service = "";
  let section = "";
  let pkg = null;
  let inPackages = false;
  let inAdmins = false;
  let psNameCol = -1;

  const COMPONENT = /([a-zA-Z][\w.]*)\/([\w.$]+)/g;

  function line(raw) {
    const l = raw.replace(/\r$/, "");
    let m;
    if ((m = l.match(/^DUMP OF SERVICE (?:CRITICAL |HIGH )?([\w.\-/]+):/))) {
      service = m[1];
      inPackages = false;
      inAdmins = false;
      pkg = null;
      return;
    }
    if ((m = l.match(/^------ (.+?) ------/))) {
      section = m[1];
      psNameCol = -1;
      return;
    }

    // Properties anywhere ([name]: [value]).
    if ((m = l.match(/^\[([\w.\-]+)\]: \[(.*)\]$/))) {
      props.set(m[1], m[2]);
      return;
    }

    // Process table (ps -A ...).
    if (/^PROCESS|PROCESSES/.test(section)) {
      if (/\bPID\b/.test(l) && /\b(NAME|CMD|COMMAND)\b/.test(l)) {
        const cols = l.trim().split(/\s+/);
        psNameCol = cols.length - 1;
        return;
      }
      if (psNameCol >= 0) {
        const cols = l.trim().split(/\s+/);
        if (cols.length > psNameCol) {
          const last = cols.slice(psNameCol).join(" ");
          const path = last.startsWith("/") ? last.split(/\s+/)[0] : undefined;
          const name = (path ?? last.split(/\s+/)[0]).split("/").pop();
          if (name && processes.size < MAX_UNIQUE) processes.set(`${name}|${path}`, path ? { name, path } : { name });
        }
      }
    }

    if (service === "package") {
      if (/^Packages:/.test(l)) inPackages = true;
      else if (/^\S/.test(l) && !/^Packages:/.test(l) && inPackages && !/^\s/.test(l)) inPackages = false;
      if (inPackages) {
        if ((m = l.match(/^  Package \[([^\]]+)\]/))) {
          pkg = packages.get(m[1]) ?? { id: m[1], system: false, permissions: [] };
          packages.set(m[1], pkg);
        } else if (pkg) {
          if ((m = l.match(/installerPackageName=(\S*)/))) pkg.installer = m[1] && m[1] !== "null" ? m[1] : null;
          else if ((m = l.match(/^\s+pkgFlags=\[(.*)\]/))) pkg.system = /\bSYSTEM\b/.test(m[1]);
          else if ((m = l.match(/^\s+(android\.permission\.[A-Z_]+): granted=true/))) {
            if (!pkg.permissions.includes(m[1])) pkg.permissions.push(m[1]);
          }
        }
      }
    } else if (service === "accessibility") {
      if (/enabled services/i.test(l)) for (const c of l.matchAll(COMPONENT)) accessibility.add(`${c[1]}/${c[2]}`);
    } else if (service === "device_policy") {
      if (/Enabled Device Admins/i.test(l)) inAdmins = true;
      else if (inAdmins && (m = l.match(/^\s+([a-zA-Z][\w.]*)\/([\w.$]+):?\s*$/))) admins.add(`${m[1]}/${m[2]}`);
      else if (inAdmins && /^\S/.test(l)) inAdmins = false;
    } else if (service === "notification") {
      if (/listener/i.test(l)) for (const c of l.matchAll(/ComponentInfo\{([^/}]+)\/([^}]+)\}/g)) listeners.add(`${c[1]}/${c[2]}`);
    } else if (service === "settings") {
      if ((m = l.match(/name:(adb_enabled|package_verifier_enable|development_settings_enabled|install_non_market_apps)\b.*value:(\S+)/))) settings[m[1]] = m[2];
    }

    // Hostnames in any log line (logcat etc.) -- matched against spyware infrastructure.
    if (hosts.size < MAX_UNIQUE && l.includes("://")) {
      for (const h of l.matchAll(/\bhttps?:\/\/([a-z0-9.-]+\.[a-z]{2,24})\b/gi)) hosts.add(h[1].toLowerCase());
    }
    if (tmpPaths.size < 500 && l.includes("/data/local/tmp/")) {
      for (const p of l.matchAll(/\/data\/local\/tmp\/[^\s'",;:)]+/g)) tmpPaths.add(p[0]);
    }
  }

  function result() {
    const patch = props.get("ro.build.version.security_patch");
    const vbs = props.get("ro.boot.verifiedbootstate");
    return {
      platform: "android",
      source: "bugreport",
      device: Object.fromEntries(
        Object.entries({
          model: props.get("ro.product.model"),
          manufacturer: props.get("ro.product.manufacturer"),
          os_version: props.get("ro.build.version.release"),
          build: props.get("ro.build.fingerprint"),
          security_patch: patch,
        }).filter(([, v]) => v)
      ),
      artifacts: {
        processes: [...processes.values()],
        packages: [...packages.values()].slice(0, 3000),
        accessibility_services: [...accessibility],
        device_admins: [...admins],
        notification_listeners: [...listeners],
        android_properties: [...props.keys()].slice(0, 2000),
        domains: [...hosts],
        file_paths: [...tmpPaths],
        posture: {
          bootloader_unlocked: vbs ? vbs !== "green" : props.get("ro.boot.flash.locked") === "0" ? true : undefined,
          selinux: props.get("ro.boot.selinux") || undefined,
          adb_enabled: settings.adb_enabled !== undefined ? settings.adb_enabled === "1" : undefined,
          developer_options: settings.development_settings_enabled !== undefined ? settings.development_settings_enabled === "1" : undefined,
          play_protect: settings.package_verifier_enable !== undefined ? settings.package_verifier_enable !== "0" : undefined,
          rooted: props.get("ro.debuggable") === "1" && props.get("ro.build.type") !== "user" ? true : undefined,
        },
      },
    };
  }
  return { line, result };
}

export async function extractBugreport(file, onProgress) {
  const entries = await listZip(file);
  const main = entries
    .filter((e) => /(^|\/)bugreport[^/]*\.txt$/i.test(e.name) || /(^|\/)dumpstate[^/]*\.txt$/i.test(e.name))
    .sort((a, b) => b.usize - a.usize)[0];
  if (!main) throw new Error("This zip doesn't contain an Android bug report (bugreport-*.txt).");
  const parser = createBugreportParser();
  const reader = (await zipEntryStream(file, main)).pipeThrough(new TextDecoderStream()).getReader();
  let carry = "";
  let read = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    read += value.length;
    onProgress?.(read, main.usize);
    const chunk = carry + value;
    const lines = chunk.split("\n");
    carry = lines.pop() ?? "";
    for (const l of lines) parser.line(l);
  }
  if (carry) parser.line(carry);
  return parser.result();
}

// ---------------------------------------------------------------------------------------------

export function detectKind(file) {
  const n = file.name.toLowerCase();
  if (n.endsWith(".tar.gz") || n.endsWith(".tgz") || n.startsWith("sysdiagnose")) return "sysdiagnose";
  if (n.endsWith(".zip")) return "bugreport";
  return null;
}
