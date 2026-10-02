"""Vulnerability intel: CVE lookup (NVD + CISA KEV + EPSS) and dependency audit (OSV.dev).

Only identifiers leave the machine (CVE ids, package names and versions).
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from ..policy import Policy
from . import Tool, clip, obj

UA = "basyrix-munchkin/0.1 (+security triage agent)"
_KEV_CACHE: dict | None = None


def http_json(url: str, body: dict | None = None, timeout: float = 20.0) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, "Content-Type": "application/json", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https endpoints only
        return json.loads(resp.read().decode("utf-8"))


def _kev() -> dict:
    global _KEV_CACHE
    if _KEV_CACHE is None:
        try:
            data = http_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
            _KEV_CACHE = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
        except (urllib.error.URLError, TimeoutError, ValueError):
            _KEV_CACHE = {}
    return _KEV_CACHE


def lookup_cve(policy: Policy, cve_id: str) -> str:
    cve_id = cve_id.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve_id):
        return f"'{cve_id}' is not a valid CVE id"
    out: dict = {"cve": cve_id}
    try:
        nvd = http_json(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}")
        vulns = nvd.get("vulnerabilities", [])
        if vulns:
            c = vulns[0]["cve"]
            out["published"] = c.get("published")
            out["status"] = c.get("vulnStatus")
            out["description"] = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), None)
            metrics = c.get("metrics", {})
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    d = metrics[key][0]["cvssData"]
                    out["cvss"] = {"version": d.get("version"), "score": d.get("baseScore"), "severity": d.get("baseSeverity") or metrics[key][0].get("baseSeverity"), "vector": d.get("vectorString")}
                    break
            out["cwe"] = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])})
            out["references"] = [r["url"] for r in c.get("references", [])][:10]
        else:
            out["nvd"] = "not found"
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        out["nvd_error"] = str(e)
    try:
        epss = http_json(f"https://api.first.org/data/v1/epss?cve={cve_id}")
        if epss.get("data"):
            out["epss"] = {"probability": float(epss["data"][0]["epss"]), "percentile": float(epss["data"][0]["percentile"])}
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        out["epss_error"] = str(e)
    kev = _kev().get(cve_id)
    out["cisa_kev"] = bool(kev)
    if kev:
        out["kev"] = {k: kev.get(k) for k in ("vendorProject", "product", "dateAdded", "dueDate", "requiredAction", "knownRansomwareCampaignUse")}
    return clip(json.dumps(out, indent=2))


# -- dependency manifests ----------------------------------------------------------

def parse_manifest(path: Path) -> list[tuple[str, str, str]]:
    """Return (ecosystem, name, version) for pinned dependencies we can read."""
    name = path.name
    text = path.read_text("utf-8", "replace")
    deps: list[tuple[str, str, str]] = []
    if name == "package-lock.json":
        data = json.loads(text)
        for key, meta in (data.get("packages") or {}).items():
            if key and "node_modules/" in key and meta.get("version"):
                deps.append(("npm", key.split("node_modules/")[-1], meta["version"]))
        if not deps:
            for pkg, meta in (data.get("dependencies") or {}).items():
                if meta.get("version"):
                    deps.append(("npm", pkg, meta["version"]))
    elif name == "package.json":
        data = json.loads(text)
        for section in ("dependencies", "devDependencies"):
            for pkg, ver in (data.get(section) or {}).items():
                v = re.sub(r"^[\^~>=<\s]+", "", str(ver))
                if re.match(r"^\d+\.\d+", v):
                    deps.append(("npm", pkg, v))
    elif name.endswith(".txt") and "requirements" in name:
        for line in text.splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*==\s*([A-Za-z0-9_.\-+]+)", line)
            if m:
                deps.append(("PyPI", re.sub(r"\[.*\]", "", m.group(1)), m.group(2)))
    elif name == "poetry.lock" or name == "uv.lock":
        data = tomllib.loads(text)
        for p in data.get("package", []):
            deps.append(("PyPI", p["name"], p["version"]))
    elif name == "go.sum" or name == "go.mod":
        for m in re.finditer(r"^\s*([\w./\-]+)\s+v([\w.\-+]+?)(?:/go\.mod)?\s", text, re.M):
            deps.append(("Go", m.group(1), m.group(2)))
    elif name == "Cargo.lock":
        data = tomllib.loads(text)
        for p in data.get("package", []):
            deps.append(("crates.io", p["name"], p["version"]))
    else:
        raise ValueError(f"unsupported manifest '{name}' (supported: package-lock.json, package.json, requirements*.txt, poetry.lock, uv.lock, go.mod/go.sum, Cargo.lock)")
    return sorted(set(deps))


def audit_dependencies(policy: Policy, path: str, max_packages: int = 1000) -> str:
    p = policy.resolve_path(path)
    deps = parse_manifest(p)[:max_packages]
    if not deps:
        return json.dumps({"manifest": str(p), "packages": 0, "note": "no pinned dependencies found"})
    results = []
    for i in range(0, len(deps), 500):
        batch = deps[i:i + 500]
        q = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in batch]}
        resp = http_json("https://api.osv.dev/v1/querybatch", q, timeout=60)
        for (eco, name, ver), r in zip(batch, resp.get("results", [])):
            ids = [v["id"] for v in r.get("vulns", [])]
            if ids:
                results.append({"ecosystem": eco, "package": name, "version": ver, "advisories": ids})
    detail_budget = 40
    for item in results:
        details = []
        for vid in item["advisories"][:5]:
            if detail_budget <= 0:
                break
            detail_budget -= 1
            try:
                v = http_json(f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vid)}")
            except (urllib.error.URLError, TimeoutError, ValueError):
                continue
            fixed = sorted({ev["fixed"] for a in v.get("affected", []) if a.get("package", {}).get("name") == item["package"]
                            for rg in a.get("ranges", []) for ev in rg.get("events", []) if "fixed" in ev})
            sev = (v.get("database_specific") or {}).get("severity")
            details.append({"id": vid, "aliases": v.get("aliases", [])[:3], "summary": (v.get("summary") or "")[:200], "severity": sev, "fixed_in": fixed})
        item["details"] = details
    return clip(json.dumps({"manifest": str(p), "packages_checked": len(deps), "vulnerable_packages": len(results), "results": results}, indent=2))


TOOLS = [
    Tool(
        name="lookup_cve",
        description=(
            "Look up a CVE: NVD description, CVSS score/vector, CWE, references, FIRST EPSS exploit "
            "probability, and whether it is on the CISA Known Exploited Vulnerabilities list (with due date "
            "and ransomware use). Use this to prioritise patching."
        ),
        schema=obj({"cve_id": {"type": "string", "maxLength": 32}}, ["cve_id"]),
        tier="intel",
        func=lookup_cve,
        describe=lambda a: f"query NVD/EPSS/KEV for {a.get('cve_id')}",
    ),
    Tool(
        name="audit_dependencies",
        description=(
            "Audit a local dependency manifest/lockfile against OSV.dev (GitHub advisories, PyPA, Go, RustSec...). "
            "Supports package-lock.json, package.json, requirements*.txt, poetry.lock, uv.lock, go.mod/go.sum, "
            "Cargo.lock. Returns vulnerable packages, advisory ids/aliases, severity and fixed versions. Only "
            "package names and versions are sent to OSV."
        ),
        schema=obj({"path": {"type": "string", "maxLength": 4096}, "max_packages": {"type": "integer", "minimum": 1, "maximum": 10000}}, ["path"]),
        tier="intel",
        func=audit_dependencies,
        describe=lambda a: f"send package list from {a.get('path')} to OSV.dev",
    ),
]
