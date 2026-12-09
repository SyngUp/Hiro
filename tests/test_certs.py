"""Tests for bundled Apple trust anchors (hiro/certs.py)."""

import ssl
import unittest

from hiro.certs import APPLE_ROOT_CA_PEM, load_extra_trust_anchors


class BundledAnchorTests(unittest.TestCase):
    def test_pem_is_self_signed_root(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        cert = x509.load_pem_x509_certificate(APPLE_ROOT_CA_PEM.encode())
        self.assertEqual(cert.subject, cert.issuer)
        self.assertEqual(
            cert.fingerprint(hashes.SHA256()).hex(),
            'b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024',
        )

    def test_load_into_context_additive(self):
        ctx = ssl.create_default_context()
        before = len(ctx.get_ca_certs())
        load_extra_trust_anchors(ctx)
        after = len(ctx.get_ca_certs())
        self.assertGreaterEqual(after, before + 1)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_build_ssl_context_trusts_anchor(self):
        from hiro.net import _build_ssl_context
        ctx, _ = _build_ssl_context(None, False)
        subjects = [str(c.get("subject", "")) for c in ctx.get_ca_certs()]
        self.assertTrue(any('Apple Root CA' in s for s in subjects))


if __name__ == "__main__":
    unittest.main()