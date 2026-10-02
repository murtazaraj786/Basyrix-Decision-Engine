"""Local file tools: read, list, and static triage. Paths are confined to policy workspace roots.

Nothing here executes, imports, or unpacks the file being inspected.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import struct
from collections import Counter
from datetime import datetime, timezone

from ..policy import Policy
from . import Tool, clip, obj
from .iocs import extract

MAGIC = [
    (b"MZ", "PE/DOS executable"),
    (b"\x7fELF", "ELF executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit"),
    (b"\xca\xfe\xba\xbe", "Mach-O fat / Java class"),
    (b"PK\x03\x04", "ZIP container (zip/docx/xlsx/jar/apk)"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 compound file (legacy Office/MSI)"),
    (b"%PDF", "PDF document"),
    (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b", "gzip"),
    (b"CD001", "ISO 9660 (at offset 0x8001)"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut (LNK)"),
    (b"#!", "script with shebang"),
    (b"{\\rtf", "RTF document"),
]

SUSPICIOUS = [
    (r"VirtualAlloc(Ex)?|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC", "process injection APIs"),
    (r"IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess", "anti-debugging"),
    (r"(?i)vmware|virtualbox|vbox|qemu|sandboxie|wine_get_unix_file_name", "VM/sandbox awareness"),
    (r"(?i)powershell(\.exe)?\s+.*-(e|enc|encodedcommand)\b", "encoded PowerShell"),
    (r"(?i)IEX\s*\(|Invoke-Expression|DownloadString|DownloadFile|Net\.WebClient", "PowerShell download cradle"),
    (r"(?i)certutil.*-urlcache|bitsadmin\s+/transfer|mshta\s+http|regsvr32\s+/s\s+/n\s+/u\s+/i:http|rundll32.*javascript", "LOLBin download/execution"),
    (r"(?i)vssadmin.*delete\s+shadows|wbadmin\s+delete|bcdedit.*recoveryenabled\s+no", "recovery inhibition (ransomware)"),
    (r"(?i)your files (have been|are) encrypted|\.onion\b|bitcoin|decrypt(or|ion) key", "ransom note language"),
    (r"(?i)mimikatz|sekurlsa|lsadump|kerberos::|procdump.*lsass|comsvcs\.dll.*MiniDump", "credential theft tooling"),
    (r"(?i)Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Run-key persistence"),
    (r"(?i)schtasks\s+/create|New-ScheduledTask", "scheduled-task persistence"),
    (r"(?i)Add-MpPreference\s+-Exclusion|Set-MpPreference\s+-Disable", "Defender tampering"),
    (r"(?i)AmsiScanBuffer|amsiInitFailed|AmsiUtils", "AMSI bypass"),
    (r"(?i)/dev/tcp/|nc\s+-e\s|bash\s+-i\s+>&|socat\s+exec", "reverse shell"),
    (r"(?i)Document_Open|AutoOpen|Workbook_Open|Shell\(|WScript\.Shell|CreateObject", "Office macro auto-exec / shell"),
]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def strings(data: bytes, min_len: int = 5) -> list[str]:
    ascii_ = [m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)]
    wide = [m.decode("utf-16-le") for m in re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data)]
    return ascii_ + wide


def detect_magic(data: bytes) -> str:
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return "ISO 9660 disk image"
    for sig, name in MAGIC:
        if data.startswith(sig):
            return name
    return "unknown/data" if entropy(data[:65536]) > 6 else "text or unknown"


def pe_info(data: bytes) -> dict | None:
    if not data.startswith(b"MZ") or len(data) < 0x40:
        return None
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return {"note": "MZ header without PE signature"}
        machine, nsections, timestamp = struct.unpack_from("<HHI", data, e_lfanew + 4)
        opt_size, characteristics = struct.unpack_from("<HH", data, e_lfanew + 20)
        opt = e_lfanew + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        sections = []
        sec_off = opt + opt_size
        for i in range(min(nsections, 40)):
            off = sec_off + i * 40
            name = data[off:off + 8].rstrip(b"\x00").decode("latin-1")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
            chars = struct.unpack_from("<I", data, off + 36)[0]
            body = data[rptr:rptr + rsize]
            flags = []
            if chars & 0x20000000:
                flags.append("X")
            if chars & 0x80000000:
                flags.append("W")
            sections.append({
                "name": name, "raw_size": rsize, "virtual_size": vsize,
                "entropy": round(entropy(body), 2), "flags": "".join(flags) or "-",
            })
        warnings = []
        for s in sections:
            if s["entropy"] > 7.2:
                warnings.append(f"section {s['name']!r} entropy {s['entropy']} (packed/encrypted?)")
            if "W" in s["flags"] and "X" in s["flags"]:
                warnings.append(f"section {s['name']!r} is writable+executable")
            if s["raw_size"] == 0 and s["virtual_size"] > 0x10000:
                warnings.append(f"section {s['name']!r} empty on disk but large in memory (unpacking stub?)")
        if any(s["name"].upper().startswith("UPX") for s in sections):
            warnings.append("UPX-packed")
        ts = datetime.fromtimestamp(timestamp, timezone.utc).isoformat() if timestamp else None
        return {
            "machine": {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64"}.get(machine, hex(machine)),
            "format": {0x10B: "PE32", 0x20B: "PE32+"}.get(magic, hex(magic)),
            "is_dll": bool(characteristics & 0x2000),
            "compile_timestamp": ts,
            "sections": sections,
            "warnings": warnings,
        }
    except struct.error:
        return {"note": "truncated or malformed PE header"}


def _read(policy: Policy, path: str) -> tuple[str, bytes]:
    p = policy.resolve_path(path)
    if not p.is_file():
        raise FileNotFoundError(f"{p} is not a file")
    size = p.stat().st_size
    if size > policy.max_file_bytes:
        raise ValueError(f"{p} is {size} bytes, over the policy limit of {policy.max_file_bytes}")
    return str(p), p.read_bytes()


def read_file(policy: Policy, path: str, start_line: int = 1, max_lines: int = 400) -> str:
    name, data = _read(policy, path)
    if b"\x00" in data[:8192]:
        return f"{name} looks binary ({len(data)} bytes). Use triage_file instead."
    lines = data.decode("utf-8", "replace").splitlines()
    start = max(start_line, 1) - 1
    chunk = lines[start:start + max_lines]
    numbered = "\n".join(f"{i + start + 1:>6}  {line}" for i, line in enumerate(chunk))
    footer = f"\n[lines {start + 1}-{start + len(chunk)} of {len(lines)}]"
    return clip(f"{name}\n{numbered}{footer}")


def list_dir(policy: Policy, path: str = ".", max_entries: int = 300) -> str:
    p = policy.resolve_path(path)
    if not p.is_dir():
        return f"{p} is not a directory"
    entries = []
    for child in sorted(p.iterdir())[:max_entries]:
        kind = "dir" if child.is_dir() else f"{child.stat().st_size}B" if child.is_file() else "other"
        entries.append(f"{kind:>12}  {child.name}")
    return clip(f"{p}\n" + "\n".join(entries))


def triage_file(policy: Policy, path: str) -> str:
    name, data = _read(policy, path)
    strs = strings(data)
    joined = "\n".join(strs)
    hits = []
    for pattern, label in SUSPICIOUS:
        m = re.search(pattern, joined)
        if m:
            hits.append({"indicator": label, "sample": m.group(0)[:160]})
    iocs = extract(joined)
    report = {
        "path": name,
        "size": len(data),
        "type": detect_magic(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": round(entropy(data), 3),
        "pe": pe_info(data),
        "suspicious_strings": hits,
        "embedded_iocs": {k: v[:25] for k, v in iocs.items()},
        "string_count": len(strs),
        "interesting_strings": [s for s in strs if len(s) < 200 and re.search(r"(?i)http|\\\\|\.dll|\.exe|cmd|powershell|password|token|key", s)][:40],
    }
    return clip(json.dumps(report, indent=2, ensure_ascii=False))


def _path_desc(args: dict) -> str:
    return f"read {args.get('path', '.')}"


TOOLS = [
    Tool(
        name="read_file",
        description="Read a local text file (configs, scripts, logs, code) with line numbers. Confined to the policy workspace.",
        schema=obj(
            {
                "path": {"type": "string", "maxLength": 4096},
                "start_line": {"type": "integer", "minimum": 1},
                "max_lines": {"type": "integer", "minimum": 1, "maximum": 2000},
            },
            ["path"],
        ),
        tier="local_read",
        func=read_file,
        describe=_path_desc,
    ),
    Tool(
        name="list_dir",
        description="List a local directory (name and size). Confined to the policy workspace.",
        schema=obj({"path": {"type": "string", "maxLength": 4096}, "max_entries": {"type": "integer", "minimum": 1, "maximum": 2000}}, []),
        tier="local_read",
        func=list_dir,
        describe=_path_desc,
    ),
    Tool(
        name="triage_file",
        description=(
            "Static triage of a suspicious local file without executing it: MD5/SHA1/SHA256, size, magic type, "
            "Shannon entropy, PE header (arch, compile time, section entropy, W+X sections, UPX), suspicious "
            "string indicators (injection APIs, LOLBins, AMSI bypass, ransom notes, reverse shells, macros), "
            "and embedded IOCs. Use the hashes for reputation lookups."
        ),
        schema=obj({"path": {"type": "string", "maxLength": 4096}}, ["path"]),
        tier="local_read",
        func=triage_file,
        describe=_path_desc,
    ),
]
