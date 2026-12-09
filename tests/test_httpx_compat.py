from __future__ import annotations

import datetime
import gzip
import http.server
import ipaddress
import json
import ssl
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path
from unittest import mock

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from hiro import net as net_mod
from hiro.auth.store import CookieJar
from hiro.errors import NetError
from hiro.net import Clock, HttpClient, Response


def _make_client_with_handler(handler, **kwargs) -> HttpClient:
    client = HttpClient(**kwargs)
    client._client.close()
    client._client = httpx.Client(transport=httpx.MockTransport(handler))
    return client


def _generate_self_signed_tls(tmpdir: Path) -> tuple[Path, Path, Path]:
    """Generate a CA cert and localhost server cert/key in tmpdir for local TLS tests."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Hiro Test Root CA')])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, '127.0.0.1')])
    san = x509.SubjectAlternativeName([
        x509.IPAddress(ipaddress.IPv4Address('127.0.0.1')),
        x509.DNSName('localhost'),
    ])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmpdir / 'ca.pem'
    cert_path = tmpdir / 'server.pem'
    key_path = tmpdir / 'server.key'
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return ca_path, cert_path, key_path


class HttpxCompatMockTests(unittest.TestCase):
    def test_multi_set_cookie_preserved_in_raw_headers(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers=[
                    ('Set-Cookie', 'a=1; Path=/'),
                    ('Set-Cookie', 'b=2; Path=/; HttpOnly'),
                    ('Set-Cookie', 'c=3; Domain=example.com; Path=/'),
                    ('Content-Type', 'text/plain'),
                ],
                content=b'ok',
            )

        with _make_client_with_handler(handler) as client:
            resp = client.get('https://example.com/login')

        self.assertIsInstance(resp, Response)
        set_cookies = [v for k, v in resp.raw_headers if k.lower() == 'set-cookie']
        self.assertEqual(len(set_cookies), 3)
        jar = CookieJar()
        jar.update_from_headers('https://example.com/login', resp.raw_headers)
        cookie_hdr = jar.header_for('https://example.com/next')
        self.assertIn('a=1', cookie_hdr)
        self.assertIn('b=2', cookie_hdr)
        self.assertIn('c=3', cookie_hdr)

    def test_gzip_and_deflate_decompressed_once(self):
        payload = json.dumps({'ok': True, 'items': [1, 2, 3]}).encode('utf-8')
        gz_body = gzip.compress(payload)
        df_body = zlib.compress(payload)

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == '/gz':
                return httpx.Response(200, headers={'Content-Encoding': 'gzip'}, content=gz_body)
            return httpx.Response(200, headers={'Content-Encoding': 'deflate'}, content=df_body)

        with _make_client_with_handler(handler) as client:
            r_gz = client.get('https://example.com/gz')
            r_df = client.get('https://example.com/df')

        self.assertEqual(r_gz.body, payload)
        self.assertEqual(r_gz.json(), {'ok': True, 'items': [1, 2, 3]})
        self.assertEqual(r_df.body, payload)
        self.assertEqual(r_df.json(), {'ok': True, 'items': [1, 2, 3]})

    def test_non_2xx_returns_response_and_updates_clock(self):
        future_date = 'Wed, 21 Oct 2037 07:28:00 GMT'

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                403,
                headers={'Date': future_date, 'X-Reason': 'denied'},
                content=b'forbidden',
            )

        clock = Clock()
        with _make_client_with_handler(handler, clock=clock) as client:
            resp = client.get('https://example.com/secret')

        self.assertEqual(resp.status, 403)
        self.assertEqual(resp.body, b'forbidden')
        self.assertEqual(resp.url, 'https://example.com/secret')
        self.assertNotEqual(clock.offset, 0.0)

    def test_get_follows_redirect_but_post_returns_302_and_307(self):
        seen: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append((request.method, str(request.url)))
            if request.url.path == '/redir':
                return httpx.Response(
                    302,
                    headers={'Location': 'https://example.com/final', 'Set-Cookie': 'pod=2; Path=/'},
                )
            if request.url.path == '/redir307':
                return httpx.Response(307, headers={'Location': 'https://example.com/final'})
            return httpx.Response(200, content=b'landed')

        with _make_client_with_handler(handler) as client:
            get_resp = client.get('https://example.com/redir')
            post_302 = client.post('https://example.com/redir', b'payload')
            post_307 = client.post('https://example.com/redir307', b'payload')

        self.assertEqual(get_resp.status, 200)
        self.assertEqual(get_resp.body, b'landed')
        self.assertEqual(post_302.status, 302)
        self.assertEqual(post_307.status, 307)
        self.assertEqual(seen, [
            ('GET', 'https://example.com/redir'),
            ('GET', 'https://example.com/final'),
            ('POST', 'https://example.com/redir'),
            ('POST', 'https://example.com/redir307'),
        ])

    def test_header_merge_case_insensitive_no_duplicates(self):
        captured: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured.extend(request.headers.multi_items())
            return httpx.Response(200, content=b'ok')

        with _make_client_with_handler(handler) as client:
            client.get('https://example.com/h', headers={'user-agent': 'CustomUA/2.0', 'accept': 'application/json'})

        ua_vals = [v for k, v in captured if k.lower() == 'user-agent']
        acc_vals = [v for k, v in captured if k.lower() == 'accept']
        self.assertEqual(ua_vals, ['CustomUA/2.0'])
        self.assertEqual(acc_vals, ['application/json'])

    def test_timeout_mapped_to_net_error(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout('timed out waiting for server', request=request)

        with _make_client_with_handler(handler, timeout=1.5, retries=0) as client:
            with self.assertRaises(NetError) as ctx:
                client.get('https://example.com/slow')

        err = ctx.exception
        self.assertEqual(err.stage, 'net')
        self.assertEqual(err.detail.get('url'), 'https://example.com/slow')
        self.assertTrue(str(err.detail.get('reason', '')).startswith('timeout:'))

    def test_ssl_error_includes_recovery_guidance(self):
        def handler(request: httpx.Request) -> httpx.Response:
            cause = ssl.SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] unable to get local issuer certificate')
            raise httpx.ConnectError(str(cause), request=request) from cause

        with _make_client_with_handler(handler) as client:
            client.truststore_active = False
            with self.assertRaises(NetError) as ctx_no_ts:
                client.get('https://example.com/tls')
            client.truststore_active = True
            with self.assertRaises(NetError) as ctx_ts:
                client.get('https://example.com/tls')

        msg_no_ts = str(ctx_no_ts.exception)
        self.assertIn('[net]', msg_no_ts)
        self.assertIn('--cacert', msg_no_ts)
        self.assertIn('--insecure', msg_no_ts)
        self.assertIn('truststore', msg_no_ts)

        msg_ts = str(ctx_ts.exception)
        self.assertIn('truststore is active', msg_ts)
        self.assertIn('--cacert', msg_ts)
        self.assertIn('--insecure', msg_ts)

    def test_truststore_fallback_and_proxy_and_http2_detection(self):
        with HttpClient() as default_client:
            self.assertTrue(default_client.truststore_active)
            self.assertTrue(default_client.http2)
        self.assertTrue(default_client._client.is_closed)

        with mock.patch.object(net_mod, '_try_inject_truststore', return_value=False), \
             mock.patch.object(net_mod, '_http2_available', return_value=False):
            with HttpClient(proxy='127.0.0.1:8888') as fallback_client:
                self.assertFalse(fallback_client.truststore_active)
                self.assertFalse(fallback_client.http2)
                self.assertEqual(fallback_client.proxy, '127.0.0.1:8888')

        self.assertEqual(net_mod._normalize_proxy('127.0.0.1:8888'), 'http://127.0.0.1:8888')
        self.assertEqual(net_mod._normalize_proxy('https://proxy.local:8443'), 'https://proxy.local:8443')
        self.assertIsNone(net_mod._normalize_proxy('   '))


class HttpxLocalServerTests(unittest.TestCase):
    def test_keep_alive_connection_reuse_and_real_timeout(self):
        peer_ports: list[int] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path == '/slow':
                    time.sleep(0.5)
                peer_ports.append(self.client_address[1])
                body = b'pong'
                try:
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(body)))
                    self.send_header('Connection', 'keep-alive')
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

        class _QuietServer(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                return

        server = _QuietServer(('127.0.0.1', 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with HttpClient(timeout=2.0) as client:
                r1 = client.get(f'http://127.0.0.1:{port}/ping')
                r2 = client.get(f'http://127.0.0.1:{port}/ping')
                self.assertEqual(r1.status, 200)
                self.assertEqual(r2.status, 200)
                self.assertEqual(len(peer_ports), 2)
                self.assertEqual(peer_ports[0], peer_ports[1])

            with HttpClient(timeout=0.1, retries=0) as short_client:
                with self.assertRaises(NetError) as ctx:
                    short_client.get(f'http://127.0.0.1:{port}/slow')
                self.assertIn('timeout:', str(ctx.exception))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_tls_default_vs_cacert_vs_insecure_after_truststore_injection(self):
        with tempfile.TemporaryDirectory() as tmp:
            ca_path, cert_path, key_path = _generate_self_signed_tls(Path(tmp))

            class Handler(http.server.BaseHTTPRequestHandler):
                protocol_version = 'HTTP/1.1'

                def log_message(self, fmt, *args):
                    return

                def do_GET(self):
                    body = b'tls-ok'
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            class _QuietTlsServer(http.server.ThreadingHTTPServer):
                daemon_threads = True

                def handle_error(self, request, client_address):
                    return

            server = _QuietTlsServer(('127.0.0.1', 0), Handler)
            server_ctx = net_mod._new_raw_ssl_context(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            server.socket = server_ctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            url = f'https://127.0.0.1:{port}/tls'
            try:
                # 1. Default client (with truststore active) rejects untrusted self-signed cert with guidance.
                with HttpClient(timeout=3.0) as default_client:
                    self.assertTrue(default_client.truststore_active)
                    with self.assertRaises(NetError) as ctx:
                        default_client.get(url)
                    self.assertIn('--cacert', str(ctx.exception))
                    self.assertIn('--insecure', str(ctx.exception))

                # 2. Explicit --cacert validates cleanly even after truststore.inject_into_ssl().
                with HttpClient(timeout=3.0, cafile=str(ca_path)) as ca_client:
                    self.assertFalse(ca_client.truststore_active)
                    resp_ca = ca_client.get(url)
                    self.assertEqual(resp_ca.status, 200)
                    self.assertEqual(resp_ca.body, b'tls-ok')

                # 3. --insecure bypasses verification cleanly even after truststore.inject_into_ssl().
                with HttpClient(timeout=3.0, insecure=True) as insecure_client:
                    self.assertFalse(insecure_client.truststore_active)
                    resp_insec = insecure_client.get(url)
                    self.assertEqual(resp_insec.status, 200)
                    self.assertEqual(resp_insec.body, b'tls-ok')
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)




class HttpRetryBackoffTests(unittest.TestCase):
    def test_get_retries_on_connect_error_connect_timeout_and_read_timeout_then_succeeds(self):
        exc_types = [
            httpx.ConnectError,
            httpx.ConnectTimeout,
            httpx.ReadTimeout,
        ]
        for exc_cls in exc_types:
            with self.subTest(exc=exc_cls.__name__):
                attempts = 0

                def handler(request: httpx.Request) -> httpx.Response:
                    nonlocal attempts
                    attempts += 1
                    if attempts <= 2:
                        raise exc_cls('transient failure', request=request)
                    return httpx.Response(
                        200,
                        headers=[
                            ('Date', 'Wed, 21 Oct 2015 07:28:00 GMT'),
                            ('Set-Cookie', 'a=1; Path=/'),
                            ('Set-Cookie', 'b=2; Path=/; HttpOnly'),
                        ],
                        content=b'recovered',
                    )

                sleeps: list[float] = []
                with mock.patch.object(net_mod.time, 'sleep', side_effect=sleeps.append):
                    with _make_client_with_handler(handler) as client:
                        resp = client.get('https://example.com/retry-ok')

                self.assertEqual(attempts, 3)
                self.assertEqual(sleeps, [0.5, 1.0])
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.body, b'recovered')
                cookies = [v for k, v in resp.raw_headers if k.lower() == 'set-cookie']
                self.assertEqual(cookies, ['a=1; Path=/', 'b=2; Path=/; HttpOnly'])

    def test_head_retries_with_exponential_backoff(self):
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ConnectTimeout('connect timeout', request=request)
            return httpx.Response(200, headers={'Content-Length': '123'})

        sleeps: list[float] = []
        with mock.patch.object(net_mod.time, 'sleep', side_effect=sleeps.append):
            with _make_client_with_handler(handler) as client:
                resp = client.request('HEAD', 'https://example.com/resource')

        self.assertEqual(attempts, 2)
        self.assertEqual(sleeps, [0.5])
        self.assertEqual(resp.status, 200)

    def test_get_exhausts_retries_and_maps_to_net_error(self):
        for exc_cls, expect_timeout_prefix in (
            (httpx.ReadTimeout, True),
            (httpx.ConnectError, False),
        ):
            with self.subTest(exc=exc_cls.__name__):
                attempts = 0

                def handler(request: httpx.Request) -> httpx.Response:
                    nonlocal attempts
                    attempts += 1
                    raise exc_cls('still failing', request=request)

                sleeps: list[float] = []
                with mock.patch.object(net_mod.time, 'sleep', side_effect=sleeps.append):
                    with _make_client_with_handler(handler, retries=2) as client:
                        with self.assertRaises(NetError) as ctx:
                            client.get('https://example.com/always-fail')

                self.assertEqual(attempts, 3)
                self.assertEqual(sleeps, [0.5, 1.0])
                reason = str(ctx.exception.detail.get('reason', ''))
                if expect_timeout_prefix:
                    self.assertTrue(reason.startswith('timeout:'))
                else:
                    self.assertIn('still failing', reason)

    def test_non_idempotent_methods_never_auto_retry(self):
        for method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            for exc_cls in (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout):
                with self.subTest(method=method, exc=exc_cls.__name__):
                    attempts = 0

                    def handler(request: httpx.Request) -> httpx.Response:
                        nonlocal attempts
                        attempts += 1
                        raise exc_cls('side-effect call failed', request=request)

                    sleeps: list[float] = []
                    with mock.patch.object(net_mod.time, 'sleep', side_effect=sleeps.append):
                        with _make_client_with_handler(handler) as client:
                            with self.assertRaises(NetError):
                                client.request(method, 'https://example.com/dispatch', body=b'payload')

                    self.assertEqual(attempts, 1)
                    self.assertEqual(sleeps, [])

    def test_non_retryable_errors_and_ssl_cert_error_never_retry(self):
        def make_ssl_connect_error(request: httpx.Request) -> Exception:
            cause = ssl.SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] bad cert')
            err = httpx.ConnectError(str(cause), request=request)
            err.__cause__ = cause
            return err

        cases = [
            ('WriteTimeout', lambda req: httpx.WriteTimeout('write timed out', request=req)),
            ('PoolTimeout', lambda req: httpx.PoolTimeout('pool exhausted', request=req)),
            ('RemoteProtocolError', lambda req: httpx.RemoteProtocolError('bad framing', request=req)),
            ('SSLConnectError', make_ssl_connect_error),
        ]
        for name, factory in cases:
            with self.subTest(case=name):
                attempts = 0

                def handler(request: httpx.Request) -> httpx.Response:
                    nonlocal attempts
                    attempts += 1
                    raise factory(request)

                sleeps: list[float] = []
                with mock.patch.object(net_mod.time, 'sleep', side_effect=sleeps.append):
                    with _make_client_with_handler(handler) as client:
                        with self.assertRaises(NetError) as ctx:
                            client.get('https://example.com/non-retryable')

                self.assertEqual(attempts, 1)
                self.assertEqual(sleeps, [])
                if name == 'SSLConnectError':
                    self.assertIn('--cacert', str(ctx.exception))

    def test_http_5xx_and_4xx_responses_are_not_retried(self):
        for status in (429, 500, 502, 503):
            with self.subTest(status=status):
                attempts = 0

                def handler(request: httpx.Request) -> httpx.Response:
                    nonlocal attempts
                    attempts += 1
                    return httpx.Response(status, content=b'err')

                sleeps: list[float] = []
                with mock.patch.object(net_mod.time, 'sleep', side_effect=sleeps.append):
                    with _make_client_with_handler(handler) as client:
                        resp = client.get('https://example.com/status')

                self.assertEqual(attempts, 1)
                self.assertEqual(sleeps, [])
                self.assertEqual(resp.status, status)

    def test_custom_retries_backoff_override_and_validation(self):
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            raise httpx.ConnectError('down', request=request)

        sleeps: list[float] = []
        with mock.patch.object(net_mod.time, 'sleep', side_effect=sleeps.append):
            with _make_client_with_handler(handler, retries=3, backoff_base=0.25) as client:
                with self.assertRaises(NetError):
                    client.get('https://example.com/down')
        self.assertEqual(attempts, 4)
        self.assertEqual(sleeps, [0.25, 0.5, 1.0])

        attempts = 0
        sleeps.clear()
        with mock.patch.object(net_mod.time, 'sleep', side_effect=sleeps.append):
            with _make_client_with_handler(handler, retries=2, backoff_base=0.5) as client:
                with self.assertRaises(NetError):
                    client.request('GET', 'https://example.com/down', retries=1)
        self.assertEqual(attempts, 2)
        self.assertEqual(sleeps, [0.5])

        attempts = 0
        sleeps.clear()
        with mock.patch.object(net_mod.time, 'sleep', side_effect=sleeps.append):
            with _make_client_with_handler(handler, retries=0) as client:
                with self.assertRaises(NetError):
                    client.get('https://example.com/down')
        self.assertEqual(attempts, 1)
        self.assertEqual(sleeps, [])

        with self.assertRaises(ValueError):
            HttpClient(retries=-1)
        with self.assertRaises(ValueError):
            HttpClient(backoff_base=-0.1)

    def test_cdn_clock_isolation_preserved_across_retries(self):
        main_clock = Clock(offset=0.0)
        cdn_clock = Clock(offset=0.0)
        cdn_attempts = 0

        def cdn_handler(request: httpx.Request) -> httpx.Response:
            nonlocal cdn_attempts
            cdn_attempts += 1
            if cdn_attempts == 1:
                raise httpx.ConnectError('cdn hiccup', request=request)
            return httpx.Response(
                200,
                headers={'Date': 'Thu, 01 Jan 2026 00:00:00 GMT'},
                content=b'cert',
            )

        with mock.patch.object(net_mod.time, 'sleep'):
            with _make_client_with_handler(cdn_handler, clock=cdn_clock) as cdn_client:
                resp = cdn_client.get('https://cdn.example.com/cert.der')

        self.assertEqual(resp.status, 200)
        self.assertEqual(cdn_attempts, 2)
        self.assertEqual(main_clock.offset, 0.0)
        self.assertNotEqual(cdn_clock.offset, 0.0)


if __name__ == '__main__':
    unittest.main()
