"""Ephemeral, software-generated X.509 fixtures. No actual Android data."""
import json
import unittest
from datetime import datetime, timezone, timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from google_path_preflight import (
    parse_status_snapshot, _pinned_roots, inspect_pinned_path, _inspection, ROOTS, OfflineStatus
)

DATE = "Wed, 23 Dec 2026 12:39:47 GMT"
OBS = int(datetime(2026,12,24,7,21,38,tzinfo=timezone.utc).timestamp())
def status(raw=b'{"entries":{"ab":{"status":"REVOKED"},"cd":{"status":"SUSPENDED"}}}', **kwargs):
    return parse_status_snapshot(raw, **({"date_header": DATE, "age_header":"67311",
        "cache_control":"public, max-age=86400","observed_s":OBS} | kwargs))

def fixture():
    def sign(name, issuer, issuer_key):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.now(timezone.utc)
        is_ca = issuer is None
        builder = x509.CertificateBuilder().subject_name(name).issuer_name(issuer.subject if issuer else name)            .public_key(key.public_key()).serial_number(x509.random_serial_number())            .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1))            .add_extension(x509.BasicConstraints(ca=is_ca,path_length=None), True)            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key((issuer_key or key).public_key()), False)            .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,
                data_encipherment=False,key_agreement=False,key_cert_sign=is_ca,crl_sign=is_ca,
                encipher_only=False,decipher_only=False),True)
        return key, builder.sign(issuer_key or key,hashes.SHA256())
    rk, root = sign("Synthetic root", None, None)
    _, leaf = sign("Synthetic leaf", root, rk)
    chain = [leaf.public_bytes(serialization.Encoding.DER), root.public_bytes(serialization.Encoding.DER)]
    return chain, {root.fingerprint(hashes.SHA256()).hex():root}, [leaf.serial_number, root.serial_number]

class TestPreflight(unittest.TestCase):
    def test_pins(self):
        self.assertEqual(set(_pinned_roots()), ROOTS)
        self.assertEqual(len(ROOTS),3)
    def test_status_age_consumes_freshness(self):
        s=status()
        self.assertEqual(s.denied_serials,frozenset({"ab","cd"}))
        self.assertEqual(s.expires_s, OBS+(86400-max(67311,OBS-int(datetime(2026,12,23,12,39,47,tzinfo=timezone.utc).timestamp()))))
    def test_status_invalid(self):
        for raw in [b'{}',b'{"entries":{}}',b'{"entries":{"AB":{"status":"REVOKED"}}}',
                    b'{"entries":{"01":{"status":"REVOKED"}}}',b'{"entries":{"ab":{"status":"GOOD"}}}',
                    b'{"entries":{"ab":{"status":"REVOKED"},"ab":{"status":"SUSPENDED"}}}',
                    b'{"entries":{"ab":{"status":"REVOKED","bogus":1}}}',
                    b'{"entries":{"ab":{"status":"REVOKED","expires":"2026-99-99"}}}', b'a'*(1024*1024+1)]:
            with self.subTest(raw=raw[:10]), self.assertRaises(Exception):status(raw)
    def test_stale_unknown_policy(self):
        for args in [{"age_header":"86400"},{"age_header":None},{"date_header":"Thu, 24 Dec 2026 12:39:47 GMT"},
                     {"cache_control":"no-store"},{"cache_control":"public, max-age=1"},{"observed_s":OBS+86400}]:
            with self.subTest(args=args), self.assertRaises(Exception):status(**args)
    def test_real_pkix_fixture_and_real_gate_denial(self):
        chain, roots, serials = fixture()
        now=int(datetime.now(timezone.utc).timestamp())
        clear=OfflineStatus(frozenset({"ab","cd"}),now+60,now-1)
        _inspection(chain,clear,now,roots)
        r=inspect_pinned_path(chain,clear,now_s=now)
        self.assertEqual(r, {"offlinePathOnly":"denied","hardwareVerified":False,"grantsLocation":False})
        for serial in serials:
            with self.assertRaises(Exception):
                _inspection(chain,OfflineStatus(frozenset({format(serial,"x")}),now+60,now),now,roots)
        for candidate in [chain[::-1], [chain[0],chain[0]], [chain[0]+b"\0",chain[-1]],chain[:-1]]:
            with self.assertRaises(Exception):_inspection(candidate,clear,now,roots)
        with self.assertRaises(Exception):_inspection(chain,clear,now+60,roots)
        with self.assertRaises(Exception):_inspection(chain,clear,now-2,roots)
        with self.assertRaises(Exception):_inspection(chain,OfflineStatus(frozenset({"ab"}),now+200000,now),now,roots)

if __name__=="__main__": unittest.main()
