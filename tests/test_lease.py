"""Unit tests for subscription lease lifecycle (lease_start/renew/stop) and Runtime integration."""

from __future__ import annotations

import base64
import json
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import datetime

from hiro import live
from hiro import sbsync as sbsync_mod
from hiro import spc as spc_mod
from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from tests._fixtures_ckc import build_ckc_for_test, with_fixed_spc
from tests._fixtures_misc import lease_is_expired
from hiro.errors import PlaylistError
from hiro.identity import build_identity
from tests._fixtures_mp4 import build_init, build_segment
from tests._fixtures_sbsync import DEFAULT_TLV10
from hiro.runtime import Runtime
from hiro.subplayback import (
    LEASE_ACTION_RENEW,
    LEASE_ACTION_START,
    SYNC_TYPE_LEASE,
    LeaseState,
    key_bag,
    lease_renew,
    lease_start,
    lease_stop,
)

SPCK = bytes(range(1, 17))
SEED = 11
CONTENT_KEY = bytes(range(16, 32))
CONTENT_IV = bytes(range(32, 48))
TEST_DSID = 12345678901
TEST_GUID = (
    '11223344556677889900aabbccddeeff1122'
    '.11223344556677.00000000000000.aabbccddeeff00.00000000000000.00000000000000'
)
TEST_IN60 = bytes((i * 7 + 3) & 0xFF for i in range(60))


class FakeResponse:
    def __init__(self, status: int = 200, body: bytes = b'', headers=None):
        self.status = status
        self.body = body
        self.headers = headers or []

    def text(self) -> str:
        return self.body.decode('utf-8', errors='replace')


class FakeProfile:
    def __init__(self, guid: str = TEST_GUID, in60: bytes = TEST_IN60):
        self.guid = guid
        self.store_id = 'AABBCCDDEEFF'
        self.state = type('State', (), {'profile_data': in60})()


class FakeSession:
    def __init__(self, dsid: int = TEST_DSID, guid: str = TEST_GUID):
        self.dsid = str(dsid)
        self.guid = guid
        self.storefront = '143462-1,31'
        self.user_agent = 'TestAgent/1.0'
        self.cookies = type('Jar', (), {'cookies': ()})()


class FakeStoreClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls: list[dict] = []

    def request(self, session, url, body=b'', method='GET', headers=None):
        self.calls.append({
            'url': url,
            'body': body,
            'method': method,
            'headers': dict(headers or {}),
        })
        if not self.responses:
            raise AssertionError('unexpected store request')
        return self.responses.pop(0)


def _plist_resp(doc: dict, status: int = 200) -> FakeResponse:
    return FakeResponse(status, plistlib.dumps(doc))


def _build_test_cert_der() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'hiro-lease-test')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


class FakeClock:
    def __init__(self, start: float = 1796570000.0):
        self._now = float(start)

    def now(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += float(seconds)


class LeaseTransportTests(unittest.TestCase):
    def test_build_lease_body_shapes_and_validation(self) -> None:
        raw = live.build_lease_body(TEST_GUID, 'lease-start', sbsync='AAAA')
        doc = json.loads(raw.decode('utf-8'))
        self.assertEqual(doc, {'guid': TEST_GUID, 'action': 'lease-start', 'sbsync': 'AAAA'})

        raw_renew = live.build_lease_body(TEST_GUID, 'lease-renew', sbsync='BBBB', adam_id='6833400794')
        doc_renew = json.loads(raw_renew.decode('utf-8'))
        self.assertEqual(doc_renew['salableAdamId'], 6833400794)
        self.assertIsInstance(doc_renew['salableAdamId'], int)

        with self.assertRaises(ValueError):
            live.build_lease_body(TEST_GUID, '   ')

    def test_request_lease_dispatch_parses_plist_and_json_and_errors(self) -> None:
        store_plist = FakeStoreClient([_plist_resp({'leaseDurationInSeconds': 900})])
        doc = live.request_lease_dispatch(store_plist, FakeSession(), 'lease-start', sbsync='XYZ')
        self.assertEqual(doc['leaseDurationInSeconds'], 900)
        self.assertEqual(store_plist.calls[0]['headers']['Content-Type'], 'application/json')
        self.assertEqual(store_plist.calls[0]['url'], live.DISPATCH_URL)

        store_json = FakeStoreClient([FakeResponse(200, b'{"leaseDurationInSeconds":600}')])
        doc_j = live.request_lease_dispatch(store_json, FakeSession(), 'lease-renew')
        self.assertEqual(doc_j['leaseDurationInSeconds'], 600)

        store_401 = FakeStoreClient([FakeResponse(401, b'denied')])
        with self.assertRaises(PlaylistError) as ctx:
            live.request_lease_dispatch(store_401, FakeSession(), 'lease-start')
        self.assertIn('401', str(ctx.exception))

        store_bad = FakeStoreClient([FakeResponse(200, b'not-valid-plist-or-json')])
        with self.assertRaises(PlaylistError):
            live.request_lease_dispatch(store_bad, FakeSession(), 'lease-start')

    def test_key_bag_supports_bytes_and_base64_str(self) -> None:
        raw_bag = b'\x00\x08keybag-payload'
        b64_bag = base64.b64encode(raw_bag).decode('ascii')
        self.assertEqual(key_bag({'subKeyBag': raw_bag}), raw_bag)
        self.assertEqual(key_bag({'subKeyBag': b64_bag}), raw_bag)
        self.assertIsNone(key_bag({'subKeyBag': '!!!not-b64!!!'}))


class LeaseLifecycleApiTests(unittest.TestCase):
    def test_lease_start_renew_stop_end_to_end_and_sbsync_308_verification(self) -> None:
        bag1 = b'\x01' * 64
        bag2 = b'\x02' * 80
        store = FakeStoreClient([
            _plist_resp({
                'leaseDurationInSeconds': 900,
                'subKeyBag': base64.b64encode(bag1).decode('ascii'),
                'ckc': '',
                'offlineSlotAvailable': True,
            }),
            _plist_resp({
                'leaseDurationInSeconds': 895,
                'subKeyBag': base64.b64encode(bag2).decode('ascii'),
                'ckc': '',
                'offlineSlotAvailable': True,
            }),
            _plist_resp({
                'leaseDurationInSeconds': 890,
                'subKeyBag': base64.b64encode(bag2).decode('ascii'),
                'ckc': '',
                'status': 0,
                'songList': [{'songId': 6833400794}],
            }),
        ])
        profile = FakeProfile()
        session = FakeSession()

        # 1) lease_start
        state = lease_start(store, session, profile, now=1000.0)
        self.assertIsInstance(state, LeaseState)
        self.assertTrue(state.active)
        self.assertEqual(state.duration_seconds, 900)
        self.assertEqual(state.expires_at, 1900.0)
        self.assertTrue(state.offline_slot_available)
        self.assertEqual(state.sub_key_bag, bag1)
        self.assertEqual(state.sub_key_bag_bytes, 64)
        self.assertEqual(state.renew_count, 0)
        self.assertFalse(state.needs_renew(now=1500.0))
        self.assertTrue(state.needs_renew(now=1840.0))

        # Verify sent sbsync packet decrypts with sync_type=308 and dynamic mid18/in60/random tlv10
        req1 = json.loads(store.calls[0]['body'].decode('utf-8'))
        self.assertEqual(req1['action'], LEASE_ACTION_START)
        self.assertNotIn('salableAdamId', req1)
        pkt1 = base64.b64decode(req1['sbsync'])
        self.assertEqual(len(pkt1), 708)
        dec1 = sbsync_mod.decrypt_sbsync(
            pkt1,
            dsid=TEST_DSID,
            machine_id18=sbsync_mod.machine_id18_from_guid(TEST_GUID),
        )
        self.assertTrue(dec1['mac_ok'])
        self.assertEqual(int.from_bytes(dec1['tlvs'][0]['val'], 'big'), SYNC_TYPE_LEASE)
        self.assertEqual(dec1['tlvs'][6]['val'], TEST_IN60)
        self.assertNotEqual(dec1['tlvs'][10]['val'], DEFAULT_TLV10)

        # 2) lease_renew without adam_id
        renewed = lease_renew(store, session, profile, state, now=1850.0)
        self.assertIs(renewed, state)
        self.assertEqual(state.renew_count, 1)
        self.assertEqual(state.duration_seconds, 895)
        self.assertEqual(state.expires_at, 1850.0 + 895)
        self.assertEqual(state.sub_key_bag, bag2)
        req2 = json.loads(store.calls[1]['body'].decode('utf-8'))
        self.assertEqual(req2['action'], LEASE_ACTION_RENEW)
        self.assertNotIn('salableAdamId', req2)

        # 3) lease_renew with adam_id
        lease_renew(store, session, profile, state, adam_id='6833400794', now=2690.0)
        self.assertEqual(state.renew_count, 2)
        req3 = json.loads(store.calls[2]['body'].decode('utf-8'))
        self.assertEqual(req3['salableAdamId'], 6833400794)
        self.assertEqual(state.last_document['songList'][0]['songId'], 6833400794)

        # 4) lease_stop is local, zero-network, and idempotent
        calls_before_stop = len(store.calls)
        stopped = lease_stop(state, now=2700.0)
        self.assertIs(stopped, state)
        self.assertEqual(len(store.calls), calls_before_stop)
        self.assertFalse(state.active)
        self.assertEqual(state.stop_mode, 'local')
        self.assertEqual(state.stopped_at, 2700.0)
        self.assertIsNone(state.sub_key_bag)
        self.assertIsNone(state.last_document)
        self.assertFalse(state.needs_renew(now=2700.0))
        self.assertTrue(lease_is_expired(state, now=2700.0))

        # Repeat stop preserves original stopped_at
        lease_stop(state, now=2800.0)
        self.assertEqual(state.stopped_at, 2700.0)

        # Summary must never leak raw keybag or guid
        summary = state.to_summary()
        self.assertEqual(summary['stop_mode'], 'local')
        self.assertEqual(summary['renew_count'], 2)
        self.assertTrue(summary['has_sub_key_bag'])
        self.assertNotIn('sub_key_bag', summary)
        self.assertNotIn('guid', summary)

    def test_lease_stop_handles_none_and_standalone_renew(self) -> None:
        none_stopped = lease_stop(None, now=500.0)
        self.assertFalse(none_stopped.active)
        self.assertEqual(none_stopped.stop_mode, 'local')
        self.assertEqual(none_stopped.stopped_at, 500.0)

        store = FakeStoreClient([_plist_resp({'leaseDurationInSeconds': 120})])
        standalone = lease_renew(store, FakeSession(), FakeProfile(), now=100.0)
        self.assertEqual(standalone.renew_count, 1)
        self.assertEqual(standalone.duration_seconds, 120)
        # Short lease: buffer clamps to duration/2 = 60s
        self.assertFalse(standalone.needs_renew(now=159.0, buffer_seconds=90.0))
        self.assertTrue(standalone.needs_renew(now=160.0, buffer_seconds=90.0))

    def test_lease_rejections_raise_playlist_error_with_context(self) -> None:
        store_3084 = FakeStoreClient([
            _plist_resp({
                'failureType': '3084',
                'customerMessage': 'More than one device is trying to play music.',
                'm-allowed': False,
            })
        ])
        with self.assertRaises(PlaylistError) as ctx:
            lease_start(store_3084, FakeSession(), FakeProfile())
        self.assertEqual(ctx.exception.detail.get('failure_type'), '3084')
        self.assertIn('3084', str(ctx.exception))

        store_no_dur = FakeStoreClient([_plist_resp({'ckc': ''})])
        with self.assertRaises(PlaylistError):
            lease_start(store_no_dur, FakeSession(), FakeProfile())


class RuntimeLeaseIntegrationTests(unittest.TestCase):
    def _make_runtime_env(self, tmp: Path, *, clock: FakeClock, track_actions: list[tuple[str, str]], fail_tracks: set[str] | None = None, crash_on_track: str | None = None):
        store_dir = tmp / 'store'
        store_dir.mkdir(parents=True, exist_ok=True)
        state_dir = tmp / 'state'
        state_dir.mkdir(parents=True, exist_ok=True)
        cert_path = tmp / 'fps.der'
        cert_path.write_bytes(_build_test_cert_der())

        ident = build_identity('0123456789abcdef')
        profile = DeviceProfile(
            android_id=ident.android_id,
            guid=TEST_GUID,
            state=StateBody(
                profile=PROFILE_STORE,
                profile_data=TEST_IN60,
                secondary=bytes(272),
                encrypted_seed=bytes(32),
                extra_data=bytes(8),
            ),
        )
        (store_dir / 'device.json').write_text(json.dumps(profile.to_dict()), encoding='utf-8')

        sess_path = state_dir / 'session.json'
        sess_path.write_text(json.dumps({
            'guid': TEST_GUID,
            'user_agent': 'TestAgent/1.0',
            'machine_id': 'MID',
            'storefront': '143462-1,31',
            'cookies': [],
            'account': {'dsPersonId': str(TEST_DSID), 'passwordToken': 'tok'},
        }), encoding='utf-8')

        init_bytes = build_init()
        seg_bytes = build_segment([bytes((i * 7) & 0xFF for i in range(48))], CONTENT_KEY)
        fail_set = set(fail_tracks or ())


        def fake_http(url, body=b'', headers=None, method='GET'):
            u = str(url)
            hdrs = {k.lower(): v for k, v in (headers or {}).items()}
            if 'itunes.apple.com/lookup' in u:
                payload = {
                    'resultCount': 3,
                    'results': [
                        {'wrapperType': 'collection', 'collectionId': 9000, 'collectionName': 'Lease Album'},
                        {'wrapperType': 'track', 'kind': 'song', 'trackId': 1001, 'trackNumber': 1, 'discNumber': 1, 'trackName': 'One'},
                        {'wrapperType': 'track', 'kind': 'song', 'trackId': 1002, 'trackNumber': 2, 'discNumber': 1, 'trackName': 'Two'},
                    ],
                }
                return FakeResponse(200, json.dumps(payload).encode('utf-8'))
            if 'subPlaybackDispatch' in u:
                ct = hdrs.get('content-type', '')
                if 'json' in ct:
                    payload = json.loads(body.decode('utf-8'))
                    act = payload['action']
                    track_actions.append(('lease', act))
                    return _plist_resp({
                        'leaseDurationInSeconds': 900,
                        'subKeyBag': base64.b64encode(b'\xaa' * 48).decode('ascii'),
                        'ckc': '',
                        'offlineSlotAvailable': True,
                    })
                pl = plistlib.loads(body)
                aid = str(pl['salableAdamId'])
                track_actions.append(('track', aid))
                if crash_on_track == aid:
                    raise KeyboardInterrupt('simulated user abort')
                if aid in fail_set:
                    return _plist_resp({'failureType': '5113', 'customerMessage': 'track denied'})
                return _plist_resp({
                    'status': 0,
                    'songList': [{
                        'songId': int(aid),
                        'metadata': {'itemName': f'Track {aid}', 'artistName': 'Artist'},
                        'hls-playlist-url': f'https://cdn.example/{aid}/master.m3u8',
                    }],
                })
            if u.endswith('/master.m3u8'):
                m3u = (
                    '#EXTM3U\n'
                    '#EXT-X-STREAM-INF:BANDWIDTH=1200000,AUDIO="audio-alac-stereo-44100-16",CODECS="alac"\n'
                    'media.m3u8\n'
                )
                return FakeResponse(200, m3u.encode('utf-8'))
            if u.endswith('/media.m3u8'):
                m3u = (
                    '#EXTM3U\n'
                    '#EXT-X-MAP:URI="init.mp4"\n'
                    '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://amp-api.example/p1/c1"\n'
                    'seg1.m4s\n'
                )
                return FakeResponse(200, m3u.encode('utf-8'))
            if u.endswith('/init.mp4'):
                return FakeResponse(200, init_bytes)
            if u.endswith('/seg1.m4s'):
                return FakeResponse(200, seg_bytes)
            if '/fps' in u:
                req_j = json.loads(body.decode('utf-8'))
                spc_blob = base64.b64decode(req_j['spc'])
                materials = spc_mod._parse_with_materials(spc_blob, SPCK)
                ckc_blob = build_ckc_for_test(
                    r1=materials.r1,
                    anti_replay_seed=materials.anti_replay_seed,
                    sk=materials.sk,
                    content_key=CONTENT_KEY,
                    content_iv=CONTENT_IV,
                )
                return FakeResponse(200, json.dumps({'status': 0, 'ckc': base64.b64encode(ckc_blob).decode('ascii')}).encode('utf-8'))
            return FakeResponse(404, b'not found')

        class FakeHttpObj:
            def request(self, method, url, *, headers=None, body=None):
                return fake_http(url, body or b'', headers, method)

            def get(self, url, **kwargs):
                return self.request('GET', url, **kwargs)

            def post(self, url, body, **kwargs):
                return self.request('POST', url, body=body, **kwargs)

        rt = Runtime.create(
            state_dir,
            http=FakeHttpObj(),
            clock=clock,
            store_state=store_dir,
        )
        return rt, store_dir, sess_path, cert_path

    @with_fixed_spc(SPCK, SEED)
    def test_run_batch_with_lease_start_renew_and_stop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            clock = FakeClock(1796570000.0)
            events: list[tuple[str, str]] = []
            rt, store_dir, sess_path, cert_path = self._make_runtime_env(
                tmp, clock=clock, track_actions=events
            )
            orig_exec = rt._execute_single_track

            def advancing_exec(*args, **kwargs):
                res = orig_exec(*args, **kwargs)
                # Advance clock by 860s after track 1 so track 2 triggers lease-renew (900 - 60 = 840s)
                clock.advance(860.0)
                return res

            with patch.object(rt, '_execute_single_track', side_effect=advancing_exec):
                summary = rt.run_batch(
                    [
                        'https://music.apple.com/jp/song/first/1001',
                        'https://music.apple.com/jp/song/second/1002',
                    ],
                    'alac',
                    str(tmp / 'out'),
                    store_state=store_dir,
                    session_path=sess_path,
                    cert_path=cert_path,
                    embed_metadata=False,
                    embed_artwork=False,
                    fetch_lyrics=False,
                    skip_precheck=True,
                    lease=True,
                )

            self.assertEqual(summary['succeeded_count'], 2)
            self.assertEqual(summary['failed_count'], 0)
            self.assertEqual(events, [
                ('lease', 'lease-start'),
                ('track', '1001'),
                ('lease', 'lease-renew'),
                ('track', '1002'),
            ])
            lease_info = summary['lease']
            self.assertIsNotNone(lease_info)
            self.assertFalse(lease_info['active'])
            self.assertEqual(lease_info['stop_mode'], 'local')
            self.assertEqual(lease_info['renew_count'], 1)
            self.assertTrue(lease_info['has_sub_key_bag'])

    @with_fixed_spc(SPCK, SEED)
    def test_run_batch_default_lease_false_sends_no_lease_requests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            clock = FakeClock()
            events: list[tuple[str, str]] = []
            rt, store_dir, sess_path, cert_path = self._make_runtime_env(
                tmp, clock=clock, track_actions=events
            )
            summary = rt.run_batch(
                ['https://music.apple.com/jp/song/first/1001'],
                'alac',
                str(tmp / 'out'),
                store_state=store_dir,
                session_path=sess_path,
                cert_path=cert_path,
                embed_metadata=False,
                embed_artwork=False,
                fetch_lyrics=False,
                skip_precheck=True,
            )
            self.assertEqual(events, [('track', '1001')])
            self.assertIsNone(summary['lease'])

    @with_fixed_spc(SPCK, SEED)
    def test_run_batch_finally_stops_lease_on_fatal_exception(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            clock = FakeClock()
            events: list[tuple[str, str]] = []
            rt, store_dir, sess_path, cert_path = self._make_runtime_env(
                tmp, clock=clock, track_actions=events, crash_on_track='1001'
            )
            stopped_states: list[LeaseState] = []
            orig_stop = rt._stop_lease

            def spy_stop(ctx):
                state = ctx.get('lease_state')
                res = orig_stop(ctx)
                if state is not None:
                    stopped_states.append(state)
                return res

            with patch.object(rt, '_stop_lease', side_effect=spy_stop):
                with self.assertRaises(KeyboardInterrupt):
                    rt.run_batch(
                        ['https://music.apple.com/jp/song/first/1001'],
                        'alac',
                        str(tmp / 'out'),
                        store_state=store_dir,
                        session_path=sess_path,
                        cert_path=cert_path,
                        embed_metadata=False,
                        embed_artwork=False,
                        fetch_lyrics=False,
                        skip_precheck=True,
                        lease=True,
                    )

            self.assertEqual(events, [('lease', 'lease-start'), ('track', '1001')])
            self.assertEqual(len(stopped_states), 1)
            self.assertFalse(stopped_states[0].active)
            self.assertEqual(stopped_states[0].stop_mode, 'local')
            self.assertIsNone(stopped_states[0].sub_key_bag)

    @with_fixed_spc(SPCK, SEED)
    def test_single_run_with_lease_and_partial_batch_failure_still_stops(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            clock = FakeClock()
            events: list[tuple[str, str]] = []
            rt, store_dir, sess_path, cert_path = self._make_runtime_env(
                tmp, clock=clock, track_actions=events, fail_tracks={'1002'}
            )
            single = rt.run(
                'https://music.apple.com/jp/song/solo/1001',
                'alac',
                str(tmp / 'solo.m4a'),
                store_state=store_dir,
                session_path=sess_path,
                cert_path=cert_path,
                embed_metadata=False,
                embed_artwork=False,
                fetch_lyrics=False,
                skip_precheck=True,
                lease=True,
            )
            self.assertEqual(events, [('lease', 'lease-start'), ('track', '1001')])
            self.assertFalse(single['lease']['active'])
            self.assertEqual(single['lease']['stop_mode'], 'local')

            events.clear()
            batch = rt.run_batch(
                [
                    'https://music.apple.com/jp/song/ok/1001',
                    'https://music.apple.com/jp/song/bad/1002',
                ],
                'alac',
                str(tmp / 'out_partial'),
                store_state=store_dir,
                session_path=sess_path,
                cert_path=cert_path,
                embed_metadata=False,
                embed_artwork=False,
                fetch_lyrics=False,
                skip_precheck=True,
                lease=True,
            )
            self.assertEqual(batch['succeeded_count'], 1)
            self.assertEqual(batch['failed_count'], 1)
            self.assertFalse(batch['lease']['active'])
            self.assertEqual(batch['lease']['stop_mode'], 'local')

    def test_lease_skipped_gracefully_for_non_subplayback_source(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            clock = FakeClock()
            events: list[tuple[str, str]] = []
            rt, store_dir, sess_path, cert_path = self._make_runtime_env(
                tmp, clock=clock, track_actions=events
            )
            ctx = {
                'lease_enabled': True,
                'normalized_source': 'enhanced-hls',
                'lease_state': None,
                'lease_summary': None,
            }
            self.assertIsNone(rt._start_lease(ctx))
            summary = rt._stop_lease(ctx)
            self.assertTrue(summary['skipped'])
            self.assertFalse(summary['active'])
            self.assertEqual(events, [])

    @with_fixed_spc(SPCK, SEED)
    def test_run_collection_album_with_lease_start_renew_stop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            clock = FakeClock(1796570000.0)
            events: list[tuple[str, str]] = []
            rt, store_dir, sess_path, cert_path = self._make_runtime_env(
                tmp, clock=clock, track_actions=events
            )
            orig_exec = rt._execute_single_track

            def advancing_exec(*args, **kwargs):
                res = orig_exec(*args, **kwargs)
                clock.advance(860.0)
                return res

            with patch.object(rt, '_execute_single_track', side_effect=advancing_exec):
                summary = rt.run(
                    'https://music.apple.com/jp/album/lease-album/9000',
                    'alac',
                    str(tmp / 'album_out'),
                    store_state=store_dir,
                    session_path=sess_path,
                    cert_path=cert_path,
                    embed_metadata=False,
                    embed_artwork=False,
                    fetch_lyrics=False,
                    skip_precheck=True,
                    lease=True,
                )

            self.assertEqual(summary['mode'], 'batch')
            self.assertEqual(summary['succeeded_count'], 2)
            self.assertEqual(events, [
                ('lease', 'lease-start'),
                ('track', '1001'),
                ('lease', 'lease-renew'),
                ('track', '1002'),
            ])
            self.assertFalse(summary['lease']['active'])
            self.assertEqual(summary['lease']['stop_mode'], 'local')
            self.assertEqual(summary['lease']['renew_count'], 1)


if __name__ == '__main__':
    unittest.main()
