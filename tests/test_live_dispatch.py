import base64
import json
import plistlib
import unittest

from hiro import live
from hiro.errors import PlaylistError


class FakeResponse:
    def __init__(self, status=200, body=b''):
        self.status = status
        self.body = body


class FakeStore:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def request(self, session, url, body=b'', method='GET', headers=None):
        self.calls.append({'url': url, 'body': body, 'method': method, 'headers': dict(headers or {})})
        return self.response


class FakeSession:
    guid = 'lead-guid'


def reply(song_list):
    return FakeResponse(200, plistlib.dumps({'status': 0, 'songList': song_list}))


class DispatchBodyTests(unittest.TestCase):
    def test_body_carries_the_capture_fields(self):
        body = live.build_dispatch_body('lead-guid', '6806126921')
        document = plistlib.loads(body)
        self.assertEqual(document['guid'], 'lead-guid')
        self.assertEqual(document['salableAdamId'], '6806126921')
        self.assertEqual(document['productType'], 'S')
        self.assertEqual(document['pricingParameters'], 'SUBS')
        self.assertEqual(document['price'], '0')
        self.assertNotIn('kbsync', document)
        self.assertNotIn('sbsync', document)

    def test_body_carries_the_sync_blobs_when_given(self):
        document = plistlib.loads(live.build_dispatch_body('g', '1', kbsync=b'\x01\x02', sbsync='blob'))
        self.assertEqual(document['kbsync'], b'\x01\x02')
        self.assertEqual(document['sbsync'], 'blob')


class DispatchRequestTests(unittest.TestCase):
    def test_request_posts_a_signed_plist_and_returns_the_document(self):
        store = FakeStore(reply([{'salableAdamId': '6806126921', 'mp-hls-playlist-url': 'https://x/y.m3u8'}]))
        document = live.request_sub_playback_dispatch(store, FakeSession(), '6806126921')
        call = store.calls[0]
        self.assertEqual(call['url'], live.DISPATCH_URL)
        self.assertEqual(call['method'], 'POST')
        self.assertEqual(call['headers']['Content-Type'], 'application/x-apple-plist')
        self.assertEqual(plistlib.loads(call['body'])['guid'], 'lead-guid')
        self.assertEqual(live.dispatch_playlist_url(document), 'https://x/y.m3u8')

    def test_request_rejects_a_non_200(self):
        store = FakeStore(FakeResponse(403, b''))
        with self.assertRaises(PlaylistError):
            live.request_sub_playback_dispatch(store, FakeSession(), '1')

    def test_request_rejects_an_unreadable_body(self):
        store = FakeStore(FakeResponse(200, b'not a plist'))
        with self.assertRaises(PlaylistError):
            live.request_sub_playback_dispatch(store, FakeSession(), '1')

    def test_request_rejects_an_empty_song_list(self):
        store = FakeStore(reply([]))
        with self.assertRaises(PlaylistError):
            live.request_sub_playback_dispatch(store, FakeSession(), '1')


class DispatchExtractionTests(unittest.TestCase):
    def test_playlist_url_falls_back_to_the_hls_key(self):
        document = {'songList': [{'hls-playlist-url': 'https://h/p.m3u8'}]}
        self.assertEqual(live.dispatch_playlist_url(document), 'https://h/p.m3u8')

    def test_playlist_url_falls_back_to_an_asset(self):
        document = {'songList': [{'assets': [{'URL': 'https://a/x.m4a'}]}]}
        self.assertEqual(live.dispatch_playlist_url(document), 'https://a/x.m4a')

    def test_playlist_url_raises_when_absent(self):
        with self.assertRaises(PlaylistError):
            live.dispatch_playlist_url({'songList': [{}]})

    def test_ckc_is_decoded_when_present(self):
        document = {'songList': [{'ckc': base64.b64encode(b'blob').decode()}]}
        self.assertEqual(live.dispatch_ckc(document), b'blob')

    def test_ckc_absent_returns_none(self):
        self.assertIsNone(live.dispatch_ckc({'songList': [{}]}))


if __name__ == '__main__':
    unittest.main()