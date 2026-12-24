"""Offline X.509 and public revocation preflight. NOT an Android extension verifier.

Do not mount or expose this helper. Even a passing path authenticates no user and
grants no location. Only Google roots pinned below are supported by the public gate.
"""
import json
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOTS = frozenset({
    "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc",
    "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0",
    "186b2e7eeb8d5b6a644fb6cf26d03ffed25c803da1fb7791d798dac390c4ae28",
})
PQC_ROOT = "186b2e7eeb8d5b6a644fb6cf26d03ffed25c803da1fb7791d798dac390c4ae28"
STATUS_URL = "https://android.googleapis.com/attestation/status"
MAX_LIST = 1024 * 1024
MAX_CERT = 8192

def _strict_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON field")
        out[key] = value
    return out

@dataclass(frozen=True)
class OfflineStatus:
    denied_serials: frozenset
    expires_s: int
    observed_s: int

def parse_status_snapshot(raw, *, date_header, age_header, cache_control, observed_s):
    """Parse trusted transport metadata, not a request body. A snapshot alone
    does not establish its origin. The future server adapter must fetch over TLS
    from STATUS_URL with no alternate URL, and maintain its own trusted clock."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_LIST:
        raise ValueError("status size")
    if type(observed_s) is not int or observed_s < 0:
        raise ValueError("trusted observation required")
    if not isinstance(age_header, str) or not re.fullmatch(r"[0-9]{1,10}", age_header):
        raise ValueError("Age required for offline snapshot")
    # Deliberately support only Google's presently observed simple cache policy.
    if not isinstance(cache_control, str) or not (match := re.fullmatch(r"public, max-age=([0-9]{1,6})", cache_control)):
        raise ValueError("cache policy unsupported")
    date = parsedate_to_datetime(date_header)
    if date.tzinfo is None:
        raise ValueError("undated status")
    date_s = int(date.timestamp())
    if date_s > observed_s:
        raise ValueError("future Date")
    age = max(observed_s - date_s, int(age_header))
    ttl = min(86400, int(match[1])) - age
    if ttl <= 0:
        raise ValueError("stale")
    doc = json.loads(raw, object_pairs_hook=_strict_pairs)
    if not isinstance(doc, dict) or set(doc) != {"entries"} or not isinstance(doc["entries"], dict):
        raise ValueError("status schema")
    # A genuinely empty list would require a separate operator review.
    if not doc["entries"]:
        raise ValueError("unexpected empty revocation list")
    for serial, detail in doc["entries"].items():
        if not re.fullmatch(r"[1-9a-f][0-9a-f]{0,39}", serial) or not isinstance(detail, dict):
            raise ValueError("invalid serial")
        if set(detail) - {"status", "expires", "reason", "comment"} or detail.get("status") not in {"REVOKED", "SUSPENDED"}:
            raise ValueError("unknown status")
        if "expires" in detail:
            if not isinstance(detail["expires"], str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", detail["expires"]):
                raise ValueError("invalid expiration")
            datetime.fromisoformat(detail["expires"])
        if "reason" in detail and detail["reason"] not in {"UNSPECIFIED","KEY_COMPROMISE","CA_COMPROMISE","SUPERSEDED","SOFTWARE_FLAW"}:
            raise ValueError("unknown reason")
        if "comment" in detail and (not isinstance(detail["comment"], str) or len(detail["comment"]) > 140):
            raise ValueError("invalid comment")
    # Deny every serial present, even where optional expiry has passed.
    return OfflineStatus(frozenset(doc["entries"]), observed_s + ttl, observed_s)

def _pinned_roots():
    raw = Path(__file__).with_name("google-attestation-roots.json").read_bytes()
    if len(raw) > MAX_LIST:
        raise ValueError("invalid pinned roots")
    certs = [x509.load_pem_x509_certificate(p.encode("ascii")) for p in json.loads(raw)]
    if len(certs) != len(ROOTS) or {c.fingerprint(hashes.SHA256()).hex() for c in certs} != ROOTS:
        raise ValueError("reviewed pin mismatch")
    return {c.fingerprint(hashes.SHA256()).hex(): c for c in certs}

def _inspection(chain, snapshot, now_s, roots):
    # Private test seam only. No caller-supplied roots in public entry point.
    if not isinstance(chain, (list, tuple)) or not 2 <= len(chain) <= 8:
        raise ValueError("path required")
    if any(type(c) is not bytes or not 1 <= len(c) <= MAX_CERT for c in chain) or sum(map(len, chain)) > 32768:
        raise ValueError("path too large")
    if len(set(chain)) != len(chain):
        raise ValueError("duplicate cert")
    certs = [x509.load_der_x509_certificate(c) for c in chain]
    if any(c.public_bytes(serialization.Encoding.DER) != d for c, d in zip(certs, chain)):
        raise ValueError("noncanonical DER")
    if type(now_s) is not int or not isinstance(snapshot, OfflineStatus) or not snapshot.observed_s <= now_s < snapshot.expires_s or not 0 < snapshot.expires_s - snapshot.observed_s <= 86400:
        raise ValueError("missing or stale status")
    root_hash = certs[-1].fingerprint(hashes.SHA256()).hex()
    if root_hash not in roots or root_hash == PQC_ROOT:
        raise ValueError("outside pinned classical profile")
    if any(format(c.serial_number, "x") in snapshot.denied_serials for c in certs):
        raise ValueError("certificate not clear")
    key = certs[0].public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("P-256 leaf required")
    now = datetime.fromtimestamp(now_s, timezone.utc)
    if any(not c.not_valid_before_utc <= now < c.not_valid_after_utc for c in certs):
        raise ValueError("certificate time")
    # First prove supplied ordering and direct issuer signatures using cryptography.
    for child, issuer in zip(certs, certs[1:]):
        child.verify_directly_issued_by(issuer)
    certs[-1].verify_directly_issued_by(certs[-1])
    # Then use existing OpenSSL PKIX path validation, with one explicitly pinned
    # anchor, no system CA fallback, no external URL resolution. A deliberately
    # narrower strict profile may reject legitimate old Android factory paths.
    # Only ephemeral *synthetic* chains should be passed to this offline module.
    with tempfile.TemporaryDirectory(prefix="shield-pkix-offline-") as tmp:
        folder = Path(tmp)
        leaf = folder / "leaf.pem"
        leaf.write_bytes(certs[0].public_bytes(serialization.Encoding.PEM))
        anchor = folder / "root.pem"
        anchor.write_bytes(roots[root_hash].public_bytes(serialization.Encoding.PEM))
        args = ["openssl", "verify", "-no-CAfile", "-no-CApath", "-no-CAstore", "-trusted", str(anchor),
                "-x509_strict", "-check_ss_sig", "-purpose", "any", "-attime", str(now_s)]
        if len(certs) > 2:
            intermediates = folder / "intermediate.pem"
            intermediates.write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs[1:-1]))
            args += ["-untrusted", str(intermediates)]
        result = subprocess.run(args + [str(leaf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        if result.returncode != 0:
            raise ValueError("strict PKIX denied")

def inspect_pinned_path(chain, snapshot, *, now_s):
    """No claim about authoritative Android extensions, identity, or auth."""
    try:
        _inspection(chain, snapshot, now_s, _pinned_roots())
        return {"offlinePathOnly": "checked", "hardwareVerified": False, "grantsLocation": False}
    except Exception:
        return {"offlinePathOnly": "denied", "hardwareVerified": False, "grantsLocation": False}
