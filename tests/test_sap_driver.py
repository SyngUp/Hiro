from __future__ import annotations

import plistlib
import unittest
from dataclasses import dataclass
from unittest import mock

from hiro.auth.sap_driver import SAP_CONTENT_TYPES, open_sap_session


@dataclass
class FakeResponse:
    status: int
    body: bytes = b''


class FakeSapSession:
    def __init__(self, certificate: bytes, entropy=None, device_type: int = 66) -> None:
        self.certificate = certificate
        self.entropy = entropy
        self.device_type = device_type
        self.request = b'sap-init-packet'
        self.reply: bytes | None = None

    def finish(self, reply: bytes) -> None:
        self.reply = reply

    def ready(self) -> bool:
        return self.reply is not None


class SapDriverTests(unittest.TestCase):
    def _make_http(self, seen: list):
        def http(url: str, body: bytes, headers: dict, method: str) -> FakeResponse:
            seen.append((method, url, dict(headers), body))
            if method == 'GET':
                return FakeResponse(200, plistlib.dumps({'sign-sap-setup-cert': b'cert-bytes'}))
            if method == 'POST':
                return FakeResponse(200, plistlib.dumps({'sign-sap-setup-buffer': b'reply-bytes'}))
            raise AssertionError(f'unexpected method: {method}')
        return http

    def test_open_sap_session_android_content_type_default_and_explicit(self) -> None:
        bag = {
            'sign-sap-setup-cert': 'https://sap.example/cert',
            'sign-sap-setup': 'https://sap.example/setup',
        }
        for label, kwargs in (('default', {}), ('explicit', {'platform': 'android'})):
            with self.subTest(case=label):
                seen = []
                with mock.patch('hiro.auth.sap_driver.SapSession', FakeSapSession):
                    session = open_sap_session(
                        self._make_http(seen),
                        bag,
                        {'User-Agent': 'ua', 'Content-Type': 'application/x-plist'},
                        **kwargs,
                    )
                self.assertTrue(session.ready())
                # Android sends an empty xp/register probe before the SAP cert fetch.
                self.assertEqual(len(seen), 3)
                get_method, get_url, _, _ = seen[0]
                self.assertEqual(get_method, 'GET')
                self.assertEqual(get_url, 'https://xp.mzstatic.com/register')
                post_method, post_url, post_headers, _ = seen[2]
                self.assertEqual(post_method, 'POST')
                self.assertEqual(post_url, bag['sign-sap-setup'])
                self.assertEqual(post_headers['Content-Type'], SAP_CONTENT_TYPES['android'])
                self.assertEqual(post_headers['Content-Type'], 'application/x-apple-plist')

    def test_open_sap_session_macos_content_type(self) -> None:
        bag = {
            'sign-sap-setup-cert': 'https://sap.example/cert',
            'sign-sap-setup': 'https://sap.example/setup',
        }
        seen = []
        with mock.patch('hiro.auth.sap_driver.SapSession', FakeSapSession):
            session = open_sap_session(
                self._make_http(seen),
                bag,
                {'User-Agent': 'ua', 'Content-Type': 'application/x-apple-plist'},
                platform='macos',
            )
        self.assertTrue(session.ready())
        self.assertEqual(len(seen), 2)
        _, _, post_headers, _ = seen[1]
        self.assertEqual(post_headers['Content-Type'], SAP_CONTENT_TYPES['macos'])
        self.assertEqual(post_headers['Content-Type'], 'application/x-plist')

    def test_open_sap_session_rejects_unknown_platform(self) -> None:
        bag = {
            'sign-sap-setup-cert': 'https://sap.example/cert',
            'sign-sap-setup': 'https://sap.example/setup',
        }
        seen = []
        with self.assertRaises(ValueError):
            open_sap_session(self._make_http(seen), bag, {'User-Agent': 'ua'}, platform='ios')
        self.assertEqual(seen, [])


if __name__ == '__main__':
    unittest.main()
