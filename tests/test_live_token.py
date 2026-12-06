from __future__ import annotations

import json
import plistlib
import unittest
import unittest.mock
from types import SimpleNamespace

from hiro import live
from hiro.errors import FpsError


class FakeClient:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def request(self, session, url, body=b'', method='GET', headers=None):
        self.calls.append((url, body, method, dict(headers or {})))
        return self.response


def reply(body, status=200, document=None):
    return SimpleNamespace(status=status, body=body,
                           json=lambda: document if document is not None else json.loads(body))


class MediaTokenTests(unittest.TestCase):
    def test_plain_token(self):
        self.assertEqual(live.media_token({'token': 'abc'}), 'abc')

    def test_suffixed_token_field(self):
        self.assertEqual(live.media_token({'apple_token': 'xyz'}), 'xyz')

    def test_missing_token(self):
        with self.assertRaises(FpsError):
            live.media_token({'customerMessage': 'AMD-Action:createAmpToken:SM'})


class DecodeReplyTests(unittest.TestCase):
    def test_json_reply(self):
        self.assertEqual(live.decode_amp_reply(reply(b'{"a":1}')), {'a': 1})

    def test_plist_reply(self):
        body = plistlib.dumps({'customerMessage': 'AMD-Action:createAmpToken:SM'})
        self.assertEqual(live.decode_amp_reply(reply(body))['customerMessage'],
                         'AMD-Action:createAmpToken:SM')

    def test_garbage_reply(self):
        with self.assertRaises(FpsError):
            live.decode_amp_reply(reply(b'not-a-document'))


class RequestTests(unittest.TestCase):
    def test_media_user_token_reads_suffixed_field(self):
        client = FakeClient(reply(b'{"apple_token":"tok"}'))
        session = SimpleNamespace(guid='GUID')
        self.assertEqual(live.request_media_user_token(client, session, 'dev', 1000.0), 'tok')
        url, body, method, headers = client.calls[0]
        self.assertEqual(url, live.AMP_TOKEN_URL)
        self.assertEqual(method, 'POST')
        self.assertEqual(json.loads(body)['assertion'], 'dev')
        self.assertEqual(headers['X-Apple-Requesting-Bundle-Id'], live.BUNDLE_ID)

    def test_api_token_url_and_value(self):
        client = FakeClient(reply(b'{"token":"dev-token","clientId":"appleAndroid"}'))
        session = SimpleNamespace(guid='GUID')
        self.assertEqual(live.request_api_token(client, session), 'dev-token')
        url, body, method, _ = client.calls[0]
        self.assertEqual(method, 'GET')
        self.assertEqual(body, b'')
        self.assertIn('clientId=' + live.CLIENT_ID, url)
        self.assertIn('version=1', url)

    def test_api_token_rejects_an_empty_body(self):
        client = FakeClient(reply(b'{}', document={}))
        with self.assertRaises(FpsError):
            live.request_api_token(client, SimpleNamespace(guid='G'))


class DeveloperTokenTests(unittest.TestCase):
    def test_prefers_the_api_token(self):
        client = FakeClient(reply(b'{"token":"dev"}'))
        session = SimpleNamespace(guid='G')
        with unittest.mock.patch('hiro.live.scrape_developer_token') as scrape:
            value = live.request_developer_token(client, session, object())
        self.assertEqual(value, 'dev')
        scrape.assert_not_called()

    def test_falls_back_to_the_player_bundle(self):
        client = FakeClient(reply(b'{}', document={}))
        session = SimpleNamespace(guid='G')
        with unittest.mock.patch('hiro.live.scrape_developer_token', return_value='scraped') as scrape:
            value = live.request_developer_token(client, session, 'http')
        self.assertEqual(value, 'scraped')
        scrape.assert_called_once_with('http')


if __name__ == '__main__':
    unittest.main()
