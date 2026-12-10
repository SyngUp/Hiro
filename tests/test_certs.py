"""Tests for bundled Apple trust anchors and GSA TLS scoping (hiro/certs.py, hiro/net.py)."""

import ssl
import unittest

import httpx

from hiro.certs import (
    APPLE_ROOT_CA_G3_PEM,
    APPLE_ROOT_CA_PEM,
    is_apple_gsa_host,
    load_extra_trust_anchors,
)
from hiro.errors import NetError
from hiro.net import HttpClient, _build_ssl_context, _guard_gsa_redirect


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
        g3 = x509.load_pem_x509_certificate(APPLE_ROOT_CA_G3_PEM.encode())
        self.assertEqual(g3.subject, g3.issuer)
        self.assertEqual(
            g3.fingerprint(hashes.SHA256()).hex(),
            '63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179',
        )

    def test_load_into_context_additive(self):
        from hiro.net import _new_raw_ssl_context
        ctx = _new_raw_ssl_context(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
        before = len(ctx.get_ca_certs())
        load_extra_trust_anchors(ctx)
        after = len(ctx.get_ca_certs())
        self.assertGreaterEqual(after, before + 2)

    def test_is_apple_gsa_host(self):
        self.assertTrue(is_apple_gsa_host('gsa.apple.com'))
        self.assertTrue(is_apple_gsa_host('GSA.APPLE.COM.'))
        self.assertTrue(is_apple_gsa_host('gsas.apple.com'))
        self.assertTrue(is_apple_gsa_host('sub.gsa.apple.com'))
        self.assertTrue(is_apple_gsa_host('gsd.apple.com'))
        self.assertTrue(is_apple_gsa_host('sub.gsd.apple.com'))
        self.assertFalse(is_apple_gsa_host('notgsa.apple.com'))
        self.assertFalse(is_apple_gsa_host('notgsd.apple.com'))
        self.assertFalse(is_apple_gsa_host('gsa.apple.com.evil.com'))
        self.assertFalse(is_apple_gsa_host('gsd.apple.com.evil.com'))
        self.assertFalse(is_apple_gsa_host('init.itunes.apple.com'))

    def test_apple_roots_scoped_out_of_default_context(self):
        default_ctx, _ = _build_ssl_context(None, False, include_apple_roots=False)
        gsa_ctx, gsa_ts = _build_ssl_context(None, False, include_apple_roots=True)
        self.assertFalse(gsa_ts)
        self.assertIsNot(default_ctx, gsa_ctx)

        with HttpClient() as client:
            self.assertIsNone(client._gsa_client)
            self.assertIs(client._client_for_url('https://init.itunes.apple.com/bag.xml'), client._client)
            self.assertIsNone(client._gsa_client)
            gsa_client = client._client_for_url('https://gsa.apple.com/grandslam/GsService2/lookup')
            self.assertIsNot(gsa_client, client._client)
            self.assertIs(client._client_for_url('https://gsas.apple.com/x'), gsa_client)
            self.assertIs(client._client_for_url('https://gsd.apple.com/grandslam/MidService/startMachineProvisioning'), gsa_client)
        self.assertIsNone(client._gsa_client)

    def test_gsa_redirect_guard(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == '/ok-redirect':
                return httpx.Response(302, headers={'Location': 'https://gsas.apple.com/final'})
            if request.url.path == '/final':
                return httpx.Response(200, content=b'ok')
            if request.url.path == '/bad-host':
                return httpx.Response(302, headers={'Location': 'https://evil.example.com/steal'})
            if request.url.path == '/bad-scheme':
                return httpx.Response(302, headers={'Location': 'http://gsa.apple.com/downgrade'})
            return httpx.Response(404)

        with httpx.Client(
            transport=httpx.MockTransport(handler),
            event_hooks={'response': [_guard_gsa_redirect]},
        ) as gsa_client:
            ok = gsa_client.get('https://gsa.apple.com/ok-redirect', follow_redirects=True)
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(ok.content, b'ok')

            with self.assertRaises(NetError) as ctx_host:
                gsa_client.get('https://gsa.apple.com/bad-host', follow_redirects=True)
            self.assertIn('refusing GSA redirect', str(ctx_host.exception))

            with self.assertRaises(NetError) as ctx_scheme:
                gsa_client.get('https://gsa.apple.com/bad-scheme', follow_redirects=True)
            self.assertIn('refusing GSA redirect', str(ctx_scheme.exception))

    def test_gsa_handshake_verifies_with_bundled_anchor(self):
        import socket
        from hiro.net import _new_raw_ssl_context, _set_raw_verify_mode
        ctx = _new_raw_ssl_context(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = True
        _set_raw_verify_mode(ctx, ssl.CERT_REQUIRED)
        load_extra_trust_anchors(ctx)
        try:
            for host in ('gsa.apple.com', 'gsd.apple.com'):
                with socket.create_connection((host, 443), timeout=10) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as tls:
                        self.assertIsNotNone(tls.getpeercert())
        except (OSError, socket.timeout) as exc:
            self.skipTest(f'network unavailable: {exc}')


if __name__ == "__main__":
    unittest.main()