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
        from hiro.net import _new_raw_ssl_context
        ctx = _new_raw_ssl_context(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
        before = len(ctx.get_ca_certs())
        load_extra_trust_anchors(ctx)
        after = len(ctx.get_ca_certs())
        self.assertGreaterEqual(after, before + 1)

    def test_gsa_handshake_verifies_with_bundled_anchor(self):
        import socket
        from hiro.net import _new_raw_ssl_context, _set_raw_verify_mode
        ctx = _new_raw_ssl_context(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = True
        _set_raw_verify_mode(ctx, ssl.CERT_REQUIRED)
        load_extra_trust_anchors(ctx)
        try:
            with socket.create_connection(('gsa.apple.com', 443), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname='gsa.apple.com') as tls:
                    self.assertIsNotNone(tls.getpeercert())
        except (OSError, socket.timeout) as exc:
            self.skipTest(f'network unavailable: {exc}')


if __name__ == "__main__":
    unittest.main()