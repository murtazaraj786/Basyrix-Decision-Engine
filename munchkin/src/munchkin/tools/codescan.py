"""Static code analysis: risky sinks, weak crypto, injection patterns, and obfuscation.

A fast, rule-based first pass that tells Munchkin *where* to look. Munchkin then
reads the flagged lines (read_file) and reasons about reachability and real impact.
Nothing is executed.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter

from ..policy import Policy, PolicyError
from . import Tool, clip, obj
from .secrets import SKIP_DIRS, scan_text

LANG_BY_EXT = {
    ".py": "python", ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js",
    ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell", ".sh": "shell", ".bash": "shell",
    ".go": "go", ".java": "java", ".kt": "java", ".cs": "csharp", ".php": "php", ".rb": "ruby",
    ".c": "c", ".h": "c", ".cpp": "c", ".cc": "c", ".vbs": "vb", ".vba": "vb", ".bas": "vb", ".hta": "js",
    ".html": "js", ".htm": "js", ".sql": "sql", ".yml": "yaml", ".yaml": "yaml", ".tf": "terraform", ".bicep": "terraform",
}

# (lang or "*", rule id, regex, severity, CWE, message)
RULES: list[tuple[str, str, str, str, str, str]] = [
    # Python
    ("python", "py-eval", r"\b(eval|exec)\s*\(", "high", "CWE-95", "eval/exec on possibly untrusted input"),
    ("python", "py-shell", r"subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\(|os\.popen\(", "high", "CWE-78", "shell command execution; check for user-controlled input"),
    ("python", "py-pickle", r"\b(pickle|cPickle|dill|shelve)\.loads?\(|joblib\.load\(", "high", "CWE-502", "unsafe deserialization"),
    ("python", "py-yaml", r"yaml\.load\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)", "medium", "CWE-502", "yaml.load without SafeLoader"),
    ("python", "py-sqli", r"\.execute\(\s*(f[\"']|[\"'][^\"']*[\"']\s*%|[\"'][^\"']*[\"']\s*\+|.*\.format\()", "high", "CWE-89", "SQL built with string formatting"),
    ("python", "py-tls-off", r"verify\s*=\s*False|ssl\._create_unverified_context|CERT_NONE", "medium", "CWE-295", "TLS certificate verification disabled"),
    ("python", "py-debug", r"app\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True", "medium", "CWE-489", "debug mode enabled"),
    ("python", "py-tempfile", r"tempfile\.mktemp\(", "low", "CWE-377", "insecure temp file"),
    ("python", "py-xml", r"xml\.etree|xml\.dom\.minidom|lxml\.etree\.(parse|fromstring)", "low", "CWE-611", "XML parser; check for XXE (prefer defusedxml)"),
    ("python", "py-assert", r"^\s*assert\s+.*(auth|admin|permission|is_)", "low", "CWE-617", "assert used for security check (stripped with -O)"),
    # JavaScript / TypeScript
    ("js", "js-eval", r"\beval\s*\(|new\s+Function\s*\(|setTimeout\(\s*[\"'`]", "high", "CWE-95", "dynamic code evaluation"),
    ("js", "js-exec", r"child_process|\bexecSync?\s*\(|\bspawn\s*\([^)]*shell\s*:\s*true", "high", "CWE-78", "OS command execution"),
    ("js", "js-xss", r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write\(|dangerouslySetInnerHTML|insertAdjacentHTML\(|v-html=", "medium", "CWE-79", "HTML sink; check for unsanitized input"),
    ("js", "js-sqli", r"\.(query|raw|execute)\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)", "high", "CWE-89", "SQL built with interpolation/concatenation"),
    ("js", "js-proto", r"__proto__|constructor\s*\[\s*[\"']prototype|Object\.assign\(\s*\{\}\s*,\s*req\.", "medium", "CWE-1321", "prototype pollution risk"),
    ("js", "js-tls-off", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", "medium", "CWE-295", "TLS verification disabled"),
    ("js", "js-redirect", r"res\.redirect\(\s*req\.(query|body|params)", "medium", "CWE-601", "open redirect"),
    ("js", "js-path", r"(readFile|createReadStream|sendFile)\w*\(\s*[^)]*req\.(query|body|params)", "high", "CWE-22", "path traversal: request data in file path"),
    ("js", "js-ssrf", r"(fetch|axios\.\w+|got|request)\(\s*req\.(query|body|params)", "high", "CWE-918", "SSRF: request data used as URL"),
    ("js", "js-jwt-none", r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]|jwt\.decode\(", "medium", "CWE-347", "JWT decoded without verification / alg none"),
    ("js", "js-cors", r"origin\s*:\s*(true|['\"]\*['\"])[^}]*credentials\s*:\s*true", "medium", "CWE-942", "permissive CORS with credentials"),
    # PowerShell
    ("powershell", "ps-iex", r"(?i)\b(IEX|Invoke-Expression)\b", "high", "CWE-95", "Invoke-Expression"),
    ("powershell", "ps-download", r"(?i)DownloadString|DownloadFile|Invoke-WebRequest|iwr\s|Start-BitsTransfer|Net\.WebClient", "medium", "CWE-494", "downloads content; check what runs it"),
    ("powershell", "ps-bypass", r"(?i)-ExecutionPolicy\s+Bypass|-ep\s+bypass|-nop\b|-w(indowstyle)?\s+hidden", "medium", "CWE-693", "execution-policy bypass / hidden window"),
    ("powershell", "ps-amsi", r"(?i)AmsiUtils|amsiInitFailed|AmsiScanBuffer", "critical", "CWE-693", "AMSI bypass"),
    ("powershell", "ps-reflect", r"(?i)\[System\.Reflection\.Assembly\]::Load|Reflection\.Emit|VirtualAlloc", "high", "CWE-94", "in-memory assembly loading / shellcode"),
    ("powershell", "ps-cred", r"(?i)ConvertTo-SecureString\s+.*-AsPlainText", "medium", "CWE-798", "plaintext credential in script"),
    # Shell
    ("shell", "sh-pipe", r"(curl|wget)[^|\n]*\|\s*(sudo\s+)?(ba)?sh", "high", "CWE-494", "pipe-to-shell install"),
    ("shell", "sh-revshell", r"/dev/tcp/|nc\s+-e|bash\s+-i\s*>&|mkfifo\s+/tmp/", "critical", "CWE-506", "reverse shell pattern"),
    ("shell", "sh-chmod", r"chmod\s+(-R\s+)?777", "medium", "CWE-732", "world-writable permissions"),
    ("shell", "sh-eval", r"\beval\s+[\"']?\$", "high", "CWE-95", "eval of variable"),
    # Go / Java / C# / PHP / Ruby / C
    ("go", "go-exec", r"exec\.Command\(\s*\"(sh|bash|cmd)\"", "high", "CWE-78", "shell via exec.Command"),
    ("go", "go-tls-off", r"InsecureSkipVerify\s*:\s*true", "medium", "CWE-295", "TLS verification disabled"),
    ("go", "go-sqli", r"(Query|Exec)(Row)?(Context)?\(\s*[^,]*fmt\.Sprintf", "high", "CWE-89", "SQL built with Sprintf"),
    ("java", "java-exec", r"Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder", "high", "CWE-78", "OS command execution"),
    ("java", "java-deser", r"new\s+ObjectInputStream|readObject\(\)|XMLDecoder|enableDefaultTyping", "high", "CWE-502", "unsafe deserialization"),
    ("java", "java-sqli", r"(createStatement|executeQuery|executeUpdate)\([^)]*\+", "high", "CWE-89", "SQL concatenation"),
    ("csharp", "cs-deser", r"BinaryFormatter|NetDataContractSerializer|LosFormatter|TypeNameHandling\.(All|Auto|Objects)", "high", "CWE-502", "unsafe deserialization"),
    ("csharp", "cs-exec", r"Process\.Start\(", "medium", "CWE-78", "process execution"),
    ("csharp", "cs-sqli", r"new\s+SqlCommand\([^)]*\+|CommandText\s*=\s*[^;]*\+", "high", "CWE-89", "SQL concatenation"),
    ("csharp", "cs-tls-off", r"ServerCertificateValidationCallback\s*=.*true|ServerCertificateCustomValidationCallback\s*=.*true", "medium", "CWE-295", "TLS validation bypass"),
    ("php", "php-exec", r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(|`\$_", "high", "CWE-78", "OS command execution"),
    ("php", "php-eval", r"\b(eval|assert|create_function)\s*\(|preg_replace\(\s*['\"].*/e['\"]", "high", "CWE-95", "code evaluation"),
    ("php", "php-include", r"(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)", "critical", "CWE-98", "file inclusion from request"),
    ("php", "php-unser", r"unserialize\(\s*\$_", "high", "CWE-502", "unserialize of request data"),
    ("php", "php-sqli", r"(mysql_query|mysqli_query|->query)\([^)]*\$_(GET|POST|REQUEST)", "critical", "CWE-89", "SQL with request data"),
    ("ruby", "rb-exec", r"\b(system|exec|spawn)\(|%x\{|`[^`]*#\{", "high", "CWE-78", "OS command execution"),
    ("ruby", "rb-deser", r"Marshal\.load|YAML\.load\(", "high", "CWE-502", "unsafe deserialization"),
    ("c", "c-unsafe", r"\b(strcpy|strcat|sprintf|gets|scanf)\s*\(", "medium", "CWE-120", "unbounded copy / format"),
    ("c", "c-fmt", r"printf\(\s*[a-zA-Z_]\w*\s*\)", "high", "CWE-134", "format string from variable"),
    ("c", "c-system", r"\bsystem\s*\(", "medium", "CWE-78", "system()"),
    ("vb", "vb-shell", r"(?i)WScript\.Shell|Shell\(|CreateObject\([\"'](MSXML2|WinHttp|ADODB\.Stream)", "high", "CWE-506", "macro/script shell or downloader object"),
    ("vb", "vb-auto", r"(?i)\b(AutoOpen|Document_Open|Workbook_Open|Auto_Open)\b", "medium", "CWE-506", "auto-executing macro"),
    # IaC
    ("terraform", "iac-open", r"0\.0\.0\.0/0|\"\*\"\s*$|sourceAddressPrefix\s*:\s*'\*'", "medium", "CWE-284", "open to the internet / wildcard"),
    ("terraform", "iac-public", r"(?i)publicNetworkAccess\s*[:=]\s*['\"]?Enabled|allowBlobPublicAccess\s*[:=]\s*true|acl\s*=\s*\"public-read", "medium", "CWE-284", "public access enabled"),
    ("yaml", "gha-inject", r"\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit)\.(title|body|message)", "high", "CWE-78", "GitHub Actions script injection"),
    ("yaml", "gha-prt", r"pull_request_target", "medium", "CWE-829", "pull_request_target: check it never checks out PR code with secrets"),
    ("yaml", "k8s-priv", r"privileged:\s*true|hostNetwork:\s*true|hostPID:\s*true|allowPrivilegeEscalation:\s*true", "medium", "CWE-250", "privileged container setting"),
    # Any language: weak crypto
    ("*", "weak-hash", r"(?i)\b(md5|sha1)\s*\(|hashlib\.(md5|sha1)\(|createHash\(\s*['\"](md5|sha1)['\"]|MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"", "low", "CWE-328", "weak hash (fine for checksums, not for passwords/signatures)"),
    ("*", "weak-cipher", r"(?i)\b(DES|3DES|RC4|Blowfish)\b|AES/ECB|MODE_ECB|createCipher\(", "medium", "CWE-327", "weak cipher or ECB mode"),
    ("*", "weak-random", r"\bMath\.random\(\)|\brandom\.(random|randint|choice)\(|new\s+Random\(\)", "low", "CWE-338", "non-cryptographic RNG; flag only if used for tokens/keys"),
]

OBFUSCATION = [
    (r"(?:\\x[0-9a-fA-F]{2}){12,}", "long \\x escape run"),
    (r"(?:\\u[0-9a-fA-F]{4}){10,}", "long \\u escape run"),
    (r"String\.fromCharCode\((?:\s*\d+\s*,){8,}", "String.fromCharCode array"),
    (r"(?i)atob\(|Buffer\.from\([^)]*['\"]base64['\"]\)|base64\.b64decode\(|FromBase64String", "base64 decode at runtime"),
    (r"(?i)\[char\]\s*\d+\s*\+\s*\[char\]|-join\s*\(\s*\[char\[\]\]|-bxor\b", "PowerShell char-code / XOR building"),
    (r"`[a-zA-Z]`[a-zA-Z]`", "PowerShell backtick obfuscation"),
    (r"_0x[0-9a-f]{4,}", "javascript-obfuscator identifiers"),
    (r"[A-Za-z0-9+/]{400,}={0,2}", "large embedded base64 blob"),
    (r"(?i)eval\s*\(\s*(function\s*\(p,a,c,k,e|unescape|atob|gzinflate|base64_decode|str_rot13)", "packed/encoded eval"),
]

_COMPILED = [(lang, rid, re.compile(rx, re.M), sev, cwe, msg) for lang, rid, rx, sev, cwe, msg in RULES]
_OBF = [(re.compile(rx), label) for rx, label in OBFUSCATION]


def scan_source(text: str, lang: str, filename: str) -> dict:
    findings = []
    lines = text.splitlines()
    for lineno, line in enumerate(lines, 1):
        if len(line) > 4000:
            line = line[:4000]
        for rlang, rid, rx, sev, cwe, msg in _COMPILED:
            if rlang not in (lang, "*"):
                continue
            if rx.search(line):
                findings.append({"file": filename, "line": lineno, "rule": rid, "severity": sev, "cwe": cwe,
                                 "message": msg, "code": line.strip()[:200]})
    obf = Counter()
    for rx, label in _OBF:
        n = len(rx.findall(text))
        if n:
            obf[label] = n
    long_lines = sum(1 for line in lines if len(line) > 1000)
    if long_lines and len(lines) < 50:
        obf["minified/very long lines"] = long_lines
    for s in scan_text(text, filename):
        findings.append({"file": filename, "line": s["line"], "rule": "hardcoded-secret", "severity": "high",
                         "cwe": "CWE-798", "message": f"possible {s['rule']}", "code": s["match"]})
    return {"findings": findings, "obfuscation": dict(obf)}


def analyze_code(policy: Policy, path: str | None = None, code: str | None = None, language: str | None = None, max_files: int = 2000) -> str:
    if not path and not code:
        return "Provide either path or code."
    findings: list[dict] = []
    obf_by_file: dict[str, dict] = {}
    langs: Counter = Counter()
    files = 0
    if code is not None:
        lang = (language or "js").lower()
        r = scan_source(code, lang, "<snippet>")
        findings, files = r["findings"], 1
        if r["obfuscation"]:
            obf_by_file["<snippet>"] = r["obfuscation"]
        langs[lang] += 1
    else:
        root = policy.resolve_path(path)
        targets = []
        if root.is_file():
            targets = [str(root)]
        else:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                targets.extend(os.path.join(dirpath, f) for f in filenames if os.path.splitext(f)[1].lower() in LANG_BY_EXT)
                if len(targets) >= max_files:
                    break
        for t in targets[:max_files]:
            lang = language or LANG_BY_EXT.get(os.path.splitext(t)[1].lower())
            if not lang:
                continue
            try:
                policy.resolve_path(t)  # a symlink inside the workspace must not reach outside it
            except PolicyError:
                continue
            try:
                if os.path.getsize(t) > 3_000_000:
                    continue
                with open(t, "r", encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            rel = os.path.relpath(t, root if root.is_dir() else root.parent)
            r = scan_source(text, lang, rel)
            findings.extend(r["findings"])
            if r["obfuscation"]:
                obf_by_file[rel] = r["obfuscation"]
            langs[lang] += 1
            files += 1
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (rank[f["severity"]], f["file"], f["line"]))
    return clip(json.dumps({
        "files_scanned": files, "languages": dict(langs),
        "summary": dict(Counter(f["severity"] for f in findings)),
        "by_cwe": dict(Counter(f["cwe"] for f in findings).most_common(15)),
        "findings": findings[:250],
        "obfuscation": obf_by_file,
        "note": "Pattern matches are leads, not verdicts. Read the flagged lines and trace whether untrusted input reaches the sink before reporting.",
    }, indent=2))


TOOLS = [
    Tool(
        name="analyze_code",
        description=(
            "Static security analysis of source code or scripts (Python, JS/TS, PowerShell, shell, Go, Java, "
            "C#, PHP, Ruby, C, VBA, Bicep/Terraform, GitHub Actions/K8s YAML). Flags injection sinks (SQLi, "
            "command, code eval), unsafe deserialization, XSS sinks, SSRF/path traversal, TLS-verify bypass, "
            "weak crypto, hardcoded secrets, CI script injection, and obfuscation (packed eval, char-code "
            "building, \\x runs, base64 blobs). Give a local file/dir path, or paste a snippet with its language. "
            "Results are leads: follow up with read_file on the flagged lines."
        ),
        schema=obj(
            {
                "path": {"type": "string", "maxLength": 4096},
                "code": {"type": "string", "maxLength": 3_000_000},
                "language": {"type": "string", "enum": sorted(set(LANG_BY_EXT.values()))},
                "max_files": {"type": "integer", "minimum": 1, "maximum": 20000},
            },
            [],
        ),
        tier="local_read",
        func=analyze_code,
        describe=lambda a: f"static analysis of {a.get('path') or 'pasted code'}",
    )
]
