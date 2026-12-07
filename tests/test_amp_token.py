"""Unit tests for W11: apiToken (signed-actions) -> createMusicToken -> session cache -> TTML ©lyr."""

from __future__ import annotations

import base64
import json
import plistlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from hiro import cli
from hiro import spc as spc_mod
from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.identity import build_identity
from hiro.auth.amp_token import (
    AMP_TOKEN_URL,
    BUNDLE_ID,
    BUNDLE_VERSION,
    CLIENT_ID,
    SF_API_TOKEN_BASE_URL,
    acquire_amp_tokens,
    build_signed_actions_payload,
    exchange_api_token,
    exchange_media_user_token,
    is_api_token_fresh,
    parse_jwt_exp,
)
from hiro.auth.store import CookieJar, StoreClient, StoreSession
from tests._fixtures_ckc import build_ckc_for_test, with_fixed_spc
from hiro.errors import FpsError
from tests._fixtures_mp4 import read_mp4_metadata
from tests._fixtures_mp4 import build_init, build_segment
from hiro.net import Clock, Response
from hiro.runtime import Runtime
from hiro.session import (
    build_run_session,
    read_session_amp_tokens,
    summarize_session_file,
    update_session_amp_tokens,
)
from tests.test_metadata_mux import (
    CONTENT_IV,
    CONTENT_KEY,
    FAKE_JPEG,
    SEED,
    SPCK,
    TEST_CERT,
    _FakeHttp,
    _FakeResp,
)


def _make_jwt(payload: dict) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({'alg': 'ES256', 'kid': 'TESTKID'}).encode()).rstrip(b'=').decode()
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b'=').decode()
    sig = base64.urlsafe_b64encode(b'fake-signature-bytes').rstrip(b'=').decode()
    return f'{hdr}.{body}.{sig}'


class _StubSap:
    def __init__(self) -> None:
        self.signed_inputs: list[bytes] = []

    def ready(self) -> bool:
        return True

    def sign(self, data: bytes) -> bytes:
        self.signed_inputs.append(bytes(data))
        return b'SAPSIG:' + bytes(data)


class SignedActionsPayloadTests(unittest.TestCase):
    def test_matches_bag_spec_headers_trimmed_and_query_fields_without_separator(self):
        bag = {
            'signed-actions': {
                'apiToken': {
                    'apiToken': {
                        'headers': [
                            'x-apple-store-front',
                            'x-apple-client-application',
                            'x-request-timestamp',
                            'x-apple-amd-m',
                            'x-dsid',
                        ],
                        'fields': ['clientId'],
                    }
                }
            }
        }
        url = SF_API_TOKEN_BASE_URL + f'?clientId={CLIENT_ID}&version=1'
        headers = {
            'X-Apple-Store-Front': ' 143462-1,31 ',
            'X-Apple-AMD-M': 'AMDM_TOKEN_DATA',
            'X-Dsid': '12345678901',
            'Accept': '*/*',
        }
        payload = build_signed_actions_payload(bag, url, headers)
        self.assertEqual(payload, ('143462-1,31AMDM_TOKEN_DATA12345678901' + CLIENT_ID).encode('utf-8'))

    def test_defaults_when_bag_missing_signed_actions(self):
        url = SF_API_TOKEN_BASE_URL + f'?clientId={CLIENT_ID}&version=1'
        headers = {
            'X-Apple-Store-Front': '143441-1,29',
            'X-Apple-AMD-M': 'MID80',
            'X-Dsid': '999',
        }
        self.assertEqual(
            build_signed_actions_payload({}, url, headers),
            ('143441-1,29MID80999' + CLIENT_ID).encode('utf-8'),
        )

    def test_jwt_exp_parsing_and_freshness(self):
        tok = _make_jwt({'iss': 'UDK28SN10P', 'iat': 1700000000, 'exp': 1702592000})
        self.assertEqual(parse_jwt_exp(tok), 1702592000.0)
        self.assertTrue(is_api_token_fresh(tok, now=1700000100.0))
        self.assertFalse(is_api_token_fresh(tok, now=1702591900.0, skew=300.0))
        self.assertIsNone(parse_jwt_exp('not-a-jwt'))
        self.assertFalse(is_api_token_fresh('', now=1700000000.0))


class StoreClientTokenChainTests(unittest.TestCase):
    def _make_session(self) -> StoreSession:
        return StoreSession(
            guid='a' * 36 + '.00000000000000.00000000000000.11111111111111.00000000000000.00000000000000',
            user_agent=BUNDLE_VERSION,
            machine_id='AMDM_VAL',
            storefront='143462-1,31',
            cookies=CookieJar(),
            account={'dsPersonId': '10002000300', 'passwordToken': 'PT_SECRET'},
        )

    def test_full_step6_step7_exchange_headers_and_signatures(self):
        api_jwt = _make_jwt({'iss': 'UDK28SN10P', 'iat': 1700000000, 'exp': 1702592000, 'dsid': '10002000300'})
        calls: list[tuple[str, bytes, dict, str]] = []
        bag_doc = {
            'sf-api-token-service-url': SF_API_TOKEN_BASE_URL,
            'createMusicToken': AMP_TOKEN_URL,
            'signed-actions': {
                'apiToken': {
                    'apiToken': {
                        'headers': ['x-apple-store-front', 'x-apple-amd-m', 'x-dsid'],
                        'fields': ['clientId'],
                    }
                }
            },
        }

        def fake_http(url, body, headers, method):
            calls.append((url, body, dict(headers), method))
            if 'bag.xml' in url:
                return _FakeResp(200, plistlib.dumps(bag_doc), {})
            if '/apiToken' in url:
                return _FakeResp(200, json.dumps({'token': api_jwt, 'clientId': CLIENT_ID}).encode(), {})
            if url == AMP_TOKEN_URL:
                return _FakeResp(200, json.dumps({'music_token': 'MUT_LIVE_244'}).encode(), {})
            return _FakeResp(404, b'', {})

        sap = _StubSap()
        client = StoreClient(
            fake_http,
            guid='STOREGUID123',
            machine_id_header='AMDM_VAL',
            otp_header=lambda: 'AMD_OTP',
            sap=None,
        )
        session = self._make_session()
        tokens = acquire_amp_tokens(
            client,
            session,
            seconds=1700000000.0,
            open_sap=lambda _c: sap,
        )
        self.assertEqual(tokens.api_token, api_jwt)
        self.assertEqual(tokens.media_user_token, 'MUT_LIVE_244')
        self.assertEqual(tokens.api_token_expires_at, 1702592000.0)
        # Step 6: signed-actions payload passed to SAP, GET without Content-Type
        self.assertEqual(len(sap.signed_inputs), 1)
        self.assertEqual(sap.signed_inputs[0], ('143462-1,31AMDM_VAL10002000300' + CLIENT_ID).encode('utf-8'))
        api_call = [c for c in calls if '/apiToken' in c[0]][0]
        self.assertEqual(api_call[3], 'GET')
        self.assertNotIn('Content-Type', api_call[2])
        self.assertIn('X-Apple-ActionSignature', api_call[2])
        # Step 7: createAmpToken omits ActionSignature and sends assertion + bundle headers
        amp_call = [c for c in calls if c[0] == AMP_TOKEN_URL][0]
        self.assertEqual(amp_call[3], 'POST')
        self.assertNotIn('X-Apple-ActionSignature', amp_call[2])
        self.assertEqual(amp_call[2]['X-Apple-Requesting-Bundle-Id'], BUNDLE_ID)
        self.assertEqual(amp_call[2]['X-Apple-Requesting-Bundle-Version'], BUNDLE_VERSION)
        amp_body = json.loads(amp_call[1].decode('utf-8'))
        self.assertEqual(amp_body['assertion'], api_jwt)
        self.assertEqual(amp_body['guid'], session.guid)
        self.assertEqual(amp_body['tcc-acceptance-date'], '1700000000000')

    def test_create_amp_token_plist_refusal_raises_clear_error(self):
        def fake_http(url, body, headers, method):
            if url == AMP_TOKEN_URL:
                return _FakeResp(200, plistlib.dumps({'customerMessage': 'AMD-Action:createAmpToken:SM', 'failureType': '5002'}), {})
            return _FakeResp(404, b'', {})

        client = StoreClient(fake_http, guid='G', machine_id_header='M', otp_header=lambda: 'O', sap=_StubSap())
        client.bag = {'createMusicToken': AMP_TOKEN_URL}
        with self.assertRaises(FpsError) as ctx:
            exchange_media_user_token(client, self._make_session(), 'jwt', 1700000000.0)
        self.assertIn('AMD-Action:createAmpToken:SM', str(ctx.exception))

    def test_api_token_401_raises_fps_error(self):
        def fake_http(url, body, headers, method):
            return _FakeResp(401, b'{"status":"verificationFailure"}', {})

        client = StoreClient(fake_http, guid='G', machine_id_header='M', otp_header=lambda: 'O', sap=_StubSap())
        client.bag = {'sf-api-token-service-url': SF_API_TOKEN_BASE_URL}
        with self.assertRaises(FpsError) as ctx:
            exchange_api_token(client, self._make_session())
        self.assertIn('401', str(ctx.exception))


class SessionAmpTokenCacheTests(unittest.TestCase):
    def test_update_read_and_redacted_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            sess_path = Path(tmp) / 'session.json'
            base = {
                'dsid': '10002000300',
                'passwordToken': 'PT_SECRET_VALUE',
                'storefront': '143462-1,31',
                'cookies': [{'name': 'amp', 'value': 'AMP_COOKIE_SECRET', 'domain': '.apple.com', 'path': '/'}],
                'userAgent': BUNDLE_VERSION,
                'guid': 'a' * 36 + '.00000000000000.00000000000000.11111111111111.00000000000000.00000000000000',
                'subscriptionStatus': {'status': 'Enabled'},
            }
            sess_path.write_text(json.dumps(base), encoding='utf-8')
            mut_secret = 'SUPER_SECRET_MEDIA_USER_TOKEN_XYZ'
            api_secret = _make_jwt({'iss': 'UDK28SN10P', 'exp': 1702592000})
            update_session_amp_tokens(
                sess_path,
                media_user_token=mut_secret,
                api_token=api_secret,
                api_token_expires_at=1702592000.0,
                acquired_at=1700000000.0,
            )
            loaded = read_session_amp_tokens(sess_path)
            self.assertEqual(loaded['media_user_token'], mut_secret)
            self.assertEqual(loaded['api_token'], api_secret)
            self.assertEqual(loaded['api_token_expires_at'], 1702592000.0)
            self.assertEqual(loaded['acquired_at'], 1700000000.0)
            raw_after = json.loads(sess_path.read_text(encoding='utf-8'))
            self.assertEqual(raw_after['subscriptionStatus'], {'status': 'Enabled'})
            rebuilt = build_run_session(raw_after)
            self.assertEqual(rebuilt['mediaUserToken'], mut_secret)
            self.assertEqual(rebuilt['apiToken'], api_secret)
            summary = summarize_session_file(sess_path, now=1700000000.0)
            self.assertEqual(summary['amp_tokens']['has_media_user_token'], True)
            self.assertEqual(summary['amp_tokens']['has_api_token'], True)
            self.assertEqual(summary['amp_tokens']['api_token_expires_at'], 1702592000.0)
            dumped = json.dumps(summary)
            self.assertNotIn(mut_secret, dumped)
            self.assertNotIn(api_secret, dumped)
            self.assertNotIn('PT_SECRET_VALUE', dumped)


class RuntimeLyricsTokenChainTests(unittest.TestCase):
    def _make_runtime(self, root: Path, handler, *, sap=None) -> tuple[Runtime, Path]:
        state_dir = root / 'state'
        state_dir.mkdir(parents=True, exist_ok=True)
        session_path = state_dir / 'session.json'
        session_doc = {
            'dsid': '10002000300',
            'passwordToken': 'PT_MOCK',
            'storefront': '143462-1,31',
            'cookies': [{'name': 'amp', 'value': 'AMP_C', 'domain': '.apple.com', 'path': '/'}],
            'userAgent': BUNDLE_VERSION,
            'guid': 'a' * 36 + '.00000000000000.00000000000000.11111111111111.00000000000000.00000000000000',
            'subscriptionStatus': {'status': 'Enabled'},
        }
        session_path.write_text(json.dumps(session_doc), encoding='utf-8')
        cert_path = state_dir / 'fps_cert.der'
        cert_path.write_bytes(TEST_CERT)
        ident = build_identity('4b83c5e60a33f2d6')
        fake_profile = DeviceProfile(
            android_id=ident.android_id,
            guid=session_doc['guid'],
            state=StateBody(
                profile=PROFILE_STORE,
                profile_data=bytes(60),
                secondary=bytes(272),
                encrypted_seed=bytes(32),
                extra_data=bytes(8),
            ),
        )
        rt = Runtime(state_dir, _FakeHttp(handler), Clock(offset=0.0), BUNDLE_VERSION)
        rt._require_store_profile = lambda *_a, **_k: fake_profile
        rt.open_sap = lambda client, platform='android': (sap or _StubSap())
        return rt, session_path

    def _base_media_handler(self, *, api_jwt: str, mut_seq: list[str], lyrics_mode: str = 'ok'):
        init_bytes = build_init()
        segment = build_segment([bytes((i * 3) & 0xFF for i in range(48))], CONTENT_KEY)
        master = (
            '#EXTM3U\n'
            '#EXT-X-STREAM-INF:BANDWIDTH=1200000,CODECS="alac",AUDIO="audio-alac-stereo-44100-16"\n'
            'v.m3u8\n'
        )
        media = (
            '#EXTM3U\n'
            '#EXT-X-MAP:URI="init.mp4"\n'
            '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://amp.example/k1"\n'
            '#EXTINF:3.0,\n'
            'seg1.m4s\n'
            '#EXT-X-ENDLIST\n'
        )
        bag_doc = {
            'sf-api-token-service-url': SF_API_TOKEN_BASE_URL,
            'createMusicToken': AMP_TOKEN_URL,
            'signed-actions': {
                'apiToken': {
                    'apiToken': {
                        'headers': ['x-apple-store-front', 'x-apple-amd-m', 'x-dsid'],
                        'fields': ['clientId'],
                    }
                }
            },
        }
        counts = {'apiToken': 0, 'createAmpToken': 0, 'lyrics': 0}
        mut_idx = {'i': 0}

        def handler(url, body, headers, method):
            if 'bag.xml' in url:
                return _FakeResp(200, plistlib.dumps(bag_doc))
            if '/apiToken' in url:
                counts['apiToken'] += 1
                return _FakeResp(200, json.dumps({'token': api_jwt, 'clientId': CLIENT_ID}).encode())
            if url == AMP_TOKEN_URL:
                counts['createAmpToken'] += 1
                val = mut_seq[min(mut_idx['i'], len(mut_seq) - 1)]
                mut_idx['i'] += 1
                return _FakeResp(200, json.dumps({'music_token': val}).encode())
            if url.endswith('/songs/7001'):
                doc = {'data': [{'id': '7001', 'attributes': {'name': 'Demo Song', 'artistName': 'Artist', 'albumName': 'Album', 'hasLyrics': lyrics_mode != '404', 'artwork': {'url': 'https://cdn.example/{w}x{h}bb.jpg', 'width': 600, 'height': 600}}}]}
                return _FakeResp(200, json.dumps(doc).encode())
            if 'cdn.example/600x600bb.jpg' in url:
                return _FakeResp(200, FAKE_JPEG, {'content-type': 'image/jpeg'})
            if url.endswith('/songs/7001/lyrics'):
                counts['lyrics'] += 1
                if lyrics_mode == '404':
                    return _FakeResp(404, b'{"errors":[{"code":"40403"}]}')
                if lyrics_mode == 'refresh_once' and headers.get('Media-User-Token') == 'STALE_MUT':
                    return _FakeResp(401, b'{"errors":[{"status":"401"}]}')
                ttml = '<tt xmlns="http://www.w3.org/ns/ttml"><body><div><p>Line One</p><p>Line Two</p></div></body></tt>'
                return _FakeResp(200, json.dumps({'data': [{'attributes': {'ttml': ttml}}]}).encode())
            if 'subPlaybackDispatch' in url:
                return _FakeResp(200, plistlib.dumps({'status': 0, 'songList': [{'songId': 7001, 'mp-hls-playlist-url': 'https://cdn.example/7001/master.m3u8'}]}))
            if url.endswith('master.m3u8'):
                return _FakeResp(200, master.encode())
            if url.endswith('v.m3u8'):
                return _FakeResp(200, media.encode())
            if url.endswith('init.mp4'):
                return _FakeResp(200, init_bytes)
            if url.endswith('seg1.m4s'):
                return _FakeResp(200, segment)
            if url.endswith('/fps'):
                req = json.loads(body.decode())
                mats = spc_mod._parse_with_materials(base64.b64decode(req['spc']), SPCK)
                blob = build_ckc_for_test(r1=mats.r1, anti_replay_seed=mats.anti_replay_seed, sk=mats.sk, content_key=CONTENT_KEY, content_iv=CONTENT_IV)
                return _FakeResp(200, json.dumps({'status': 0, 'ckc': base64.b64encode(blob).decode()}).encode())
            return _FakeResp(404, b'')

        return handler, counts

    @with_fixed_spc(SPCK, SEED)
    def test_auto_token_chain_embeds_lyrics_caches_and_reuses_on_second_run(self):
        api_jwt = _make_jwt({'iss': 'UDK28SN10P', 'iat': 1700000000, 'exp': 2500000000})
        handler, counts = self._base_media_handler(api_jwt=api_jwt, mut_seq=['LIVE_MUT_1'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rt, sess_path = self._make_runtime(root, handler)
            out1 = root / 'track1.m4a'
            with mock.patch('hiro.runtime.scrape_developer_token', return_value='SCRAPED_DEV'):
                res1 = rt.run(
                    'https://music.apple.com/jp/song/demo/7001',
                    'alac', str(out1), session_path=sess_path, fetch_lyrics=True,
                )
            self.assertEqual(res1['lyrics_status'], 'embedded')
            self.assertEqual(read_mp4_metadata(out1)['lyrics'], 'Line One\nLine Two')
            self.assertEqual(counts['apiToken'], 1)
            self.assertEqual(counts['createAmpToken'], 1)
            cached = read_session_amp_tokens(sess_path)
            self.assertEqual(cached['media_user_token'], 'LIVE_MUT_1')
            self.assertEqual(cached['api_token'], api_jwt)
            out2 = root / 'track2.m4a'
            with mock.patch('hiro.runtime.scrape_developer_token', return_value='SCRAPED_DEV'):
                res2 = rt.run(
                    'https://music.apple.com/jp/song/demo/7001',
                    'alac', str(out2), session_path=sess_path, fetch_lyrics=True,
                )
            self.assertEqual(res2['lyrics_status'], 'embedded')
            self.assertEqual(read_mp4_metadata(out2)['lyrics'], 'Line One\nLine Two')
            self.assertEqual(counts['apiToken'], 1)
            self.assertEqual(counts['createAmpToken'], 1)

    @with_fixed_spc(SPCK, SEED)
    def test_stale_cached_mut_auto_refreshes_once_on_401(self):
        api_jwt = _make_jwt({'iss': 'UDK28SN10P', 'iat': 1700000000, 'exp': 2500000000})
        handler, counts = self._base_media_handler(
            api_jwt=api_jwt, mut_seq=['FRESH_MUT_2'], lyrics_mode='refresh_once'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rt, sess_path = self._make_runtime(root, handler)
            update_session_amp_tokens(sess_path, media_user_token='STALE_MUT', api_token=api_jwt, api_token_expires_at=2500000000.0)
            out = root / 'refreshed.m4a'
            res = rt.run(
                'https://music.apple.com/jp/song/demo/7001',
                'alac', str(out), session_path=sess_path, fetch_lyrics=True,
            )
            self.assertEqual(res['lyrics_status'], 'embedded')
            self.assertEqual(read_mp4_metadata(out)['lyrics'], 'Line One\nLine Two')
            self.assertEqual(counts['apiToken'], 1)
            self.assertEqual(counts['createAmpToken'], 1)
            self.assertEqual(counts['lyrics'], 2)
            self.assertEqual(read_session_amp_tokens(sess_path)['media_user_token'], 'FRESH_MUT_2')

    @with_fixed_spc(SPCK, SEED)
    def test_unavailable_lyrics_404_marks_unavailable_and_no_lyrics_skips_chain(self):
        api_jwt = _make_jwt({'iss': 'UDK28SN10P', 'iat': 1700000000, 'exp': 2500000000})
        handler, counts = self._base_media_handler(api_jwt=api_jwt, mut_seq=['LIVE_MUT'], lyrics_mode='404')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rt, sess_path = self._make_runtime(root, handler)
            out_no = root / 'disabled.m4a'
            with mock.patch('hiro.runtime.scrape_developer_token', return_value='SCRAPED_DEV'):
                res_no = rt.run(
                    'https://music.apple.com/jp/song/demo/7001',
                    'alac', str(out_no), session_path=sess_path, fetch_lyrics=False,
                )
            self.assertEqual(res_no['lyrics_status'], 'disabled')
            self.assertEqual(counts['apiToken'], 0)
            self.assertEqual(counts['lyrics'], 0)
            out_404 = root / 'nolyr.m4a'
            with mock.patch('hiro.runtime.scrape_developer_token', return_value='SCRAPED_DEV'):
                res_404 = rt.run(
                    'https://music.apple.com/jp/song/demo/7001',
                    'alac', str(out_404), session_path=sess_path, fetch_lyrics=True,
                )
            self.assertEqual(res_404['lyrics_status'], 'unavailable')
            self.assertFalse(read_mp4_metadata(out_404).get('lyrics'))


class CliLyricsFlagTests(unittest.TestCase):
    def test_cli_lyrics_and_no_lyrics_flags(self):
        parser = cli.build_parser()
        args_default = parser.parse_args(['run', 'https://music.apple.com/jp/song/demo/7001'])
        self.assertTrue(args_default.fetch_lyrics)
        args_on = parser.parse_args(['run', 'https://music.apple.com/jp/song/demo/7001', '--lyrics'])
        self.assertTrue(args_on.fetch_lyrics)
        args_off = parser.parse_args(['run', 'https://music.apple.com/jp/song/demo/7001', '--no-lyrics'])
        self.assertFalse(args_off.fetch_lyrics)


if __name__ == '__main__':
    unittest.main()
