"""Tiny LAN server between the phone and the brain. Standard library only.

Security model:
- Pairing: a random token is printed (and shown as a QR code). The phone opens
  `https://<lan-ip>:<port>/#t=<token>`; the token lives in the URL fragment, so it never
  appears in a request line. The page POSTs it once to /api/pair and receives an HttpOnly,
  SameSite=Strict session cookie.
- Every /api/* route except /api/pair needs that cookie. POSTs also need the
  `X-Munchkin: 1` header, which a cross-site form or fetch cannot send without a CORS
  preflight that this server never answers (CSRF).
- No request logging (tokens, screens and speech stay out of logs).
- HTTPS is on by default (self-signed cert, needed for the phone's microphone).
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import queue
import secrets
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from urllib.parse import urlsplit

from .brain import Brain

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
                               "script-src 'self' 'unsafe-inline'; connect-src 'self'; media-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=(self)",
}
MAX_SESSIONS = 4


def lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))  # no packets sent; just picks the outbound interface
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def ensure_cert(directory: Path, hosts: list[str]) -> tuple[Path, Path, str]:
    """Create (once) a self-signed cert for the companion. Returns (cert, key, sha256 fingerprint)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    directory.mkdir(parents=True, exist_ok=True)
    cert_p, key_p = directory / "companion-cert.pem", directory / "companion-key.pem"
    if cert_p.exists() and key_p.exists():
        cert = x509.load_pem_x509_certificate(cert_p.read_bytes())
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        have = {str(v) for v in sans.get_values_for_type(x509.IPAddress)} | set(sans.get_values_for_type(x509.DNSName))
        if set(hosts) <= have and cert.not_valid_after_utc > datetime.now(timezone.utc) + timedelta(days=7):
            return cert_p, key_p, cert.fingerprint(hashes.SHA256()).hex(":")
    key = ec.generate_private_key(ec.SECP256R1())
    alt = []
    for h in hosts:
        try:
            alt.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            alt.append(x509.DNSName(h))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Munchkin companion")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=397)).add_extension(x509.SubjectAlternativeName(alt), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    fd = os.open(key_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_p, key_p, cert.fingerprint(hashes.SHA256()).hex(":")


class CompanionServer:
    def __init__(self, brain: Brain, host: str = "0.0.0.0", port: int = 8765, tls: tuple[Path, Path] | None = None,
                 token: str | None = None):
        self.brain = brain
        self.token = token or secrets.token_urlsafe(18)
        self.sessions: dict[str, float] = {}
        self.tls = tls
        self._lock = threading.Lock()
        handler = self._handler_class()
        self.httpd = ThreadingHTTPServer((host, port), handler)
        self.httpd.daemon_threads = True
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(str(tls[0]), str(tls[1]))
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)

    @property
    def port(self) -> int:
        return self.httpd.server_address[1]

    def pair_url(self, host: str) -> str:
        scheme = "https" if self.tls else "http"
        return f"{scheme}://{host}:{self.port}/#t={self.token}"

    def serve_forever(self) -> None:
        self.httpd.serve_forever(poll_interval=0.5)

    def shutdown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    # -- auth -----------------------------------------------------------------------------
    def new_session(self) -> str:
        sid = secrets.token_urlsafe(32)
        with self._lock:
            if len(self.sessions) >= MAX_SESSIONS:
                oldest = min(self.sessions, key=self.sessions.get)
                del self.sessions[oldest]
            self.sessions[sid] = time.time()
        return sid

    def valid_session(self, sid: str | None) -> bool:
        if not sid:
            return False
        with self._lock:
            return any(hmac.compare_digest(sid, s) for s in self.sessions)

    def _handler_class(self):
        server = self
        brain = self.brain
        secure = bool(self.tls)

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "munchkin"
            sys_version = ""

            def log_message(self, *args):  # never log requests
                pass

            # -- helpers ------------------------------------------------------------
            def _headers(self, status: int, ctype: str, length: int | None = None, extra: dict | None = None):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                if length is not None:
                    self.send_header("Content-Length", str(length))
                for k, v in SECURITY_HEADERS.items():
                    self.send_header(k, v)
                if secure:
                    self.send_header("Strict-Transport-Security", "max-age=31536000")
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()

            def _json(self, status: int, obj: dict, extra: dict | None = None):
                body = json.dumps(obj).encode()
                self._headers(status, "application/json", len(body), extra)
                self.wfile.write(body)

            def _cookie(self) -> str | None:
                for part in (self.headers.get("Cookie") or "").split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "munchkin_session":
                        return v
                return None

            def _authed(self) -> bool:
                return server.valid_session(self._cookie())

            def _body(self) -> dict:
                n = int(self.headers.get("Content-Length") or 0)
                if n > 64_000:
                    raise ValueError("body too large")
                raw = self.rfile.read(n) if n else b"{}"
                data = json.loads(raw or b"{}")
                if not isinstance(data, dict):
                    raise ValueError("expected JSON object")
                return data

            # -- GET ----------------------------------------------------------------
            def do_GET(self):
                path = urlsplit(self.path).path
                if path in STATIC:
                    name, ctype = STATIC[path]
                    body = resources.files("munchkin.companion").joinpath("web", name).read_bytes()
                    self._headers(200, ctype, len(body))
                    self.wfile.write(body)
                    return
                if not self._authed():
                    self._json(401, {"error": "not paired"})
                    return
                if path == "/api/events":
                    self._events()
                elif path == "/api/screen.jpg":
                    shot = brain.screen.last
                    if shot is None:
                        self._json(404, {"error": "no screenshot yet"})
                        return
                    self._headers(200, "image/jpeg", len(shot.jpeg))
                    self.wfile.write(shot.jpeg)
                elif path == "/api/state":
                    self._json(200, brain.state())
                else:
                    self._json(404, {"error": "not found"})

            def _events(self):
                q = brain.bus.subscribe()
                try:
                    self._headers(200, "text/event-stream", None, {"Connection": "close", "X-Accel-Buffering": "no"})
                    self._send_event(brain.state())
                    while True:
                        try:
                            ev = q.get(timeout=15)
                            self._send_event(ev)
                        except queue.Empty:
                            self.wfile.write(b": ping\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                    pass
                finally:
                    brain.bus.unsubscribe(q)
                    self.close_connection = True

            def _send_event(self, ev: dict):
                self.wfile.write(f"data: {json.dumps(ev)}\n\n".encode())
                self.wfile.flush()

            # -- POST ---------------------------------------------------------------
            def do_POST(self):
                path = urlsplit(self.path).path
                if self.headers.get("X-Munchkin") != "1":
                    self._json(403, {"error": "missing X-Munchkin header"})
                    return
                try:
                    data = self._body()
                except (ValueError, json.JSONDecodeError) as e:
                    self._json(400, {"error": str(e)})
                    return
                if path == "/api/pair":
                    tok = str(data.get("token", ""))
                    if not hmac.compare_digest(tok, server.token):
                        brain.audit.record("pair_failed", peer=self.client_address[0])
                        time.sleep(1.0)  # slow down guessing
                        self._json(403, {"error": "bad pairing token"})
                        return
                    sid = server.new_session()
                    brain.audit.record("paired", peer=self.client_address[0])
                    flags = "HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000" + ("; Secure" if secure else "")
                    self._json(200, {"ok": True}, {"Set-Cookie": f"munchkin_session={sid}; {flags}"})
                    return
                if not self._authed():
                    self._json(401, {"error": "not paired"})
                    return
                if path == "/api/say":
                    brain.submit(str(data.get("text", "")))
                    self._json(200, {"ok": True})
                elif path == "/api/approve":
                    ok = brain.resolve_approval(str(data.get("id", "")), bool(data.get("allow")))
                    self._json(200 if ok else 404, {"ok": ok})
                elif path == "/api/guard":
                    self._json(200, {"guard": brain.set_guard(bool(data.get("on")))})
                elif path == "/api/stop":
                    brain.stop()
                    self._json(200, {"ok": True})
                elif path == "/api/reset":
                    brain.reset()
                    self._json(200, {"ok": True})
                else:
                    self._json(404, {"error": "not found"})

        return Handler


def print_pairing(url: str, fingerprint: str | None) -> None:
    print("\n  Pair your phone: open this on it (same Wi-Fi), then Share -> Add to Home Screen\n")
    try:
        import qrcode

        qr = qrcode.QRCode(border=1)
        qr.add_data(url)
        qr.make(fit=True)
        qr.print_ascii(invert=True)
    except ImportError:
        pass
    print(f"  {url}\n")
    if fingerprint:
        print("  The phone will warn about the self-signed certificate; that's expected.")
        print(f"  Cert SHA-256: {fingerprint}\n")
