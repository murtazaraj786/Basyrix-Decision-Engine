"""Network intel and scoped recon.

dns_lookup is an `intel` tool (asks a resolver, never touches the target).
http_security_headers, tls_inspect and tcp_probe are `recon` tools: the target must be
in the policy scope allowlist, and by default a human approves each call.
"""

from __future__ import annotations

import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from ..policy import DENY, Decision, Policy
from . import Tool, clip, obj
from .vulns import UA

TIMEOUT = 6.0


def dns_lookup(policy: Policy, name: str) -> str:
    name = name.strip().rstrip(".")
    out: dict = {"name": name}
    try:
        infos = socket.getaddrinfo(name, None)
        out["addresses"] = sorted({i[4][0] for i in infos})
    except socket.gaierror as e:
        out["error"] = str(e)
    try:
        out["reverse"] = socket.gethostbyaddr(name)[0] if out.get("addresses") and name == out["addresses"][0] else None
    except (socket.herror, socket.gaierror):
        out["reverse"] = None
    return json.dumps(out, indent=2)


# -- recon gates ---------------------------------------------------------------------

def _host_of(target: str) -> str:
    if "://" in target:
        return urllib.parse.urlsplit(target).hostname or ""
    return target.split("/")[0].rsplit(":", 1)[0] if target.count(":") == 1 else target


def _gate_url(policy: Policy, args: dict) -> Decision:
    url = args.get("url", "")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return Decision(DENY, "url must be http(s)://host/...")
    return policy.gate_recon(parts.hostname)


def _gate_host(policy: Policy, args: dict) -> Decision:
    return policy.gate_recon(_host_of(args.get("host", "")))


def _gate_probe(policy: Policy, args: dict) -> Decision:
    return policy.gate_recon(_host_of(args.get("host", "")), list(args.get("ports", [])))


# -- recon tools ---------------------------------------------------------------------

HEADER_CHECKS = {
    "strict-transport-security": ("HSTS", "max-age>=15552000; includeSubDomains"),
    "content-security-policy": ("CSP", "restrictive default-src/script-src, no 'unsafe-inline'"),
    "x-content-type-options": ("nosniff", "nosniff"),
    "x-frame-options": ("clickjacking", "DENY or SAMEORIGIN (or CSP frame-ancestors)"),
    "referrer-policy": ("referrer", "strict-origin-when-cross-origin or stricter"),
    "permissions-policy": ("permissions", "disable unused powerful features"),
    "cross-origin-opener-policy": ("COOP", "same-origin"),
}
LEAKY = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http_security_headers(policy: Policy, url: str) -> str:
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": UA})
    try:
        resp = opener.open(req, timeout=TIMEOUT)
        status, headers = resp.status, resp.headers
    except urllib.error.HTTPError as e:
        status, headers = e.code, e.headers
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return json.dumps({"url": url, "error": str(e)})
    h = {k.lower(): v for k, v in headers.items()}
    missing, present, issues = [], {}, []
    for key, (label, rec) in HEADER_CHECKS.items():
        if key in h:
            present[key] = h[key]
        else:
            missing.append({"header": key, "why": label, "recommend": rec})
    if "content-security-policy" in h and "unsafe-inline" in h["content-security-policy"]:
        issues.append("CSP allows 'unsafe-inline'")
    hsts = h.get("strict-transport-security", "")
    if hsts and "max-age=" in hsts:
        try:
            if int(hsts.split("max-age=")[1].split(";")[0].strip()) < 15552000:
                issues.append("HSTS max-age under 180 days")
        except ValueError:
            pass
    for c in headers.get_all("Set-Cookie") or []:
        flags = c.lower()
        name = c.split("=", 1)[0]
        missing_flags = [f for f in ("secure", "httponly", "samesite") if f not in flags]
        if missing_flags:
            issues.append(f"cookie {name!r} missing {', '.join(missing_flags)}")
    if h.get("access-control-allow-origin") == "*" and h.get("access-control-allow-credentials", "").lower() == "true":
        issues.append("CORS wildcard origin with credentials")
    disclosure = {k: h[k] for k in LEAKY if k in h}
    score = max(0, 100 - 12 * len(missing) - 8 * len(issues) - 4 * len(disclosure))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return json.dumps({"url": url, "status": status, "grade": grade, "score": score, "missing": missing,
                       "issues": issues, "version_disclosure": disclosure, "present": present,
                       "redirect_location": h.get("location")}, indent=2)


def tls_inspect(policy: Policy, host: str, port: int = 443) -> str:
    host = _host_of(host)
    out: dict = {"host": host, "port": port}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                out["protocol"] = tls.version()
                out["cipher"] = tls.cipher()[0]
                out["trusted"] = True
    except ssl.SSLCertVerificationError as e:
        out["trusted"] = False
        out["verify_error"] = e.verify_message
        cert = None
    except (OSError, ssl.SSLError) as e:
        return json.dumps({**out, "error": str(e)})
    if cert:
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (not_after - datetime.now(timezone.utc)).days
        out["subject"] = dict(x[0] for x in cert.get("subject", ()))
        out["issuer"] = dict(x[0] for x in cert.get("issuer", ()))
        out["not_after"] = not_after.isoformat()
        out["days_left"] = days
        out["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:30]
        warn = []
        if days < 0:
            warn.append("certificate expired")
        elif days < 21:
            warn.append(f"certificate expires in {days} days")
        if out.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
            warn.append(f"legacy protocol negotiated: {out['protocol']}")
        out["warnings"] = warn
    # Does the server still accept TLS 1.0/1.1?
    legacy = {}
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        try:
            c.minimum_version = ver
            c.maximum_version = ver
            c.set_ciphers("ALL:@SECLEVEL=0")
            with socket.create_connection((host, port), timeout=TIMEOUT) as s, c.wrap_socket(s, server_hostname=host):
                legacy[name] = "accepted"
        except (ssl.SSLError, OSError, ValueError):
            legacy[name] = "refused or unsupported by local OpenSSL"
    out["legacy_protocols"] = legacy
    return json.dumps(out, indent=2)


def tcp_probe(policy: Policy, host: str, ports: list[int]) -> str:
    host = _host_of(host)

    def check(p: int) -> tuple[int, str]:
        try:
            with socket.create_connection((host, p), timeout=2.5):
                return p, "open"
        except (ConnectionRefusedError,):
            return p, "closed"
        except OSError:
            return p, "filtered/timeout"

    with ThreadPoolExecutor(max_workers=8) as pool:
        res = dict(pool.map(check, ports))
    return clip(json.dumps({"host": host, "results": res, "open": [p for p, s in res.items() if s == "open"]}, indent=2))


TOOLS = [
    Tool(
        name="dns_lookup",
        description="Resolve a hostname to its IP addresses via the local resolver (does not contact the host itself).",
        schema=obj({"name": {"type": "string", "maxLength": 253}}, ["name"]),
        tier="intel",
        func=dns_lookup,
        describe=lambda a: f"resolve {a.get('name')}",
    ),
    Tool(
        name="http_security_headers",
        description=(
            "Single GET to an in-scope URL (no redirects followed) and grade its security headers: HSTS, CSP, "
            "nosniff, frame options, referrer/permissions policy, COOP, cookie flags, CORS-with-credentials, "
            "version disclosure. Recon tier: target must be in policy scope and may need human approval."
        ),
        schema=obj({"url": {"type": "string", "maxLength": 2048}}, ["url"]),
        tier="recon",
        func=http_security_headers,
        gate=_gate_url,
        describe=lambda a: f"HTTP GET {a.get('url')}",
    ),
    Tool(
        name="tls_inspect",
        description=(
            "TLS handshake with an in-scope host: negotiated protocol/cipher, certificate trust, subject/issuer, "
            "SANs, days to expiry, and whether TLS 1.0/1.1 are still accepted. Recon tier."
        ),
        schema=obj({"host": {"type": "string", "maxLength": 253}, "port": {"type": "integer", "minimum": 1, "maximum": 65535}}, ["host"]),
        tier="recon",
        func=tls_inspect,
        gate=_gate_host,
        describe=lambda a: f"TLS handshake with {a.get('host')}:{a.get('port', 443)}",
    ),
    Tool(
        name="tcp_probe",
        description=(
            "TCP connect check of a short list of ports on an in-scope host (open/closed/filtered). A "
            "reachability check for exposure validation, not a scanner: ports must be in the policy allowlist "
            "and capped per call. Recon tier."
        ),
        schema=obj(
            {
                "host": {"type": "string", "maxLength": 253},
                "ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535}, "maxItems": 64},
            },
            ["host", "ports"],
        ),
        tier="recon",
        func=tcp_probe,
        gate=_gate_probe,
        describe=lambda a: f"TCP connect to {a.get('host')} ports {a.get('ports')}",
    ),
]
