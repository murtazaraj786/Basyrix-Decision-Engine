"""Secret scanning for repos and directories. Matches are redacted in output."""

from __future__ import annotations

import json
import math
import os
import re
from collections import Counter

from ..policy import Policy, PolicyError
from . import Tool, clip, obj

RULES = [
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), "critical"),
    ("AWS secret access key", re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"=:\s]([A-Za-z0-9/+=]{40})\b"), "critical"),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"), "critical"),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"), "critical"),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "high"),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"), "high"),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"), "critical"),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b"), "critical"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b"), "critical"),
    ("Azure storage connection string", re.compile(r"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}"), "critical"),
    ("Azure SAS token", re.compile(r"[?&]sig=[A-Za-z0-9%+/=]{30,}(?:&|$)"), "high"),
    ("Azure AD client secret", re.compile(r"(?i)client.?secret['\"\s:=]+([A-Za-z0-9~_.\-]{34,40})"), "high"),
    ("Cloudflare API token", re.compile(r"(?i)(?:cf|cloudflare).{0,20}(?:token|key)['\"\s:=]+([A-Za-z0-9_\-]{40})\b"), "high"),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"), "critical"),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "medium"),
    ("Password in URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s:@]{3,})@[^\s/]+"), "high"),
    ("Generic secret assignment", re.compile(r"(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token)\b\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"), "medium"),
]

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".wrangler", ".next", "coverage", ".pytest_cache"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".7z", ".woff", ".woff2", ".ttf", ".mp4", ".mp3", ".apk", ".aab", ".jar", ".so", ".dll", ".exe", ".bin"}
PLACEHOLDER = re.compile(r"(?i)example|changeme|placeholder|your[_-]?|xxxx|dummy|redacted|<[^>]+>|\$\{|\{\{|test|fake|sample")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def redact(s: str) -> str:
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}{'*' * min(len(s) - 6, 24)}{s[-2:]}"


def scan_text(text: str, filename: str = "<text>") -> list[dict]:
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 5000:
            line = line[:5000]
        for name, rx, sev in RULES:
            for m in rx.finditer(line):
                secret = m.group(1) if m.groups() else m.group(0)
                if PLACEHOLDER.search(secret):
                    continue
                if name == "Generic secret assignment" and shannon(secret) < 3.0:
                    continue
                out.append({
                    "file": filename, "line": lineno, "rule": name, "severity": sev,
                    "match": redact(secret), "entropy": round(shannon(secret), 2),
                })
    return out


def scan_secrets(policy: Policy, path: str = ".", max_files: int = 5000) -> str:
    root = policy.resolve_path(path)
    findings: list[dict] = []
    scanned = 0
    targets = [root] if root.is_file() else []
    if root.is_dir():
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                targets.append(os.path.join(dirpath, fn))
                if len(targets) >= max_files:
                    break
            if len(targets) >= max_files:
                break
    for t in targets:
        t = str(t)
        if os.path.splitext(t)[1].lower() in SKIP_EXT:
            continue
        try:
            policy.resolve_path(t)  # a symlink inside the workspace must not reach outside it
        except PolicyError:
            continue
        try:
            if os.path.getsize(t) > 2_000_000:
                continue
            with open(t, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if b"\x00" in data[:4096]:
            continue
        scanned += 1
        findings.extend(scan_text(data.decode("utf-8", "replace"), os.path.relpath(t, root if root.is_dir() else root.parent)))
    sev_rank = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda f: (sev_rank[f["severity"]], f["file"], f["line"]))
    summary = Counter(f["severity"] for f in findings)
    return clip(json.dumps({
        "root": str(root), "files_scanned": scanned, "summary": dict(summary), "findings": findings[:300],
        "note": "Matches are redacted. Rotate any real secret first, then purge it from git history.",
    }, indent=2))


TOOLS = [
    Tool(
        name="scan_secrets",
        description=(
            "Scan a local file or directory tree for leaked credentials: cloud keys (AWS, Azure connection "
            "strings/SAS, GCP), GitHub/GitLab/Slack/Stripe/Anthropic/OpenAI tokens, private keys, JWTs, "
            "passwords in URLs, and high-entropy secret assignments. Skips .git, node_modules and binaries. "
            "Output is redacted."
        ),
        schema=obj({"path": {"type": "string", "maxLength": 4096}, "max_files": {"type": "integer", "minimum": 1, "maximum": 50000}}, []),
        tier="local_read",
        func=scan_secrets,
        describe=lambda a: f"scan {a.get('path', '.')} for secrets",
    )
]
