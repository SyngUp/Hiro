import unittest
import base64
import json
import plistlib
import tempfile
from pathlib import Path

from hiro import spc as spc_mod
from tests._fixtures_ckc import build_ckc_for_test, fixed_spc_rng, with_fixed_spc
from tests._fixtures_misc import is_skd_key
from hiro.auth.store import CookieJar, StoreClient, StoreSession
from hiro.live import (
    download_and_decrypt,
    fetch_media_playlist,
    request_ckc,
    request_master_playlist,
    request_media_user_token,
    select_variant,
)
from hiro.media import strip_protection
from tests._fixtures_mp4 import build_init, build_segment

SPCK = bytes(range(1, 17))
SEED = 7
CONTENT_KEY = bytes(range(16, 32))
CONTENT_IV = bytes(range(32, 48))


class FakeSap:
    def sign(self, body: bytes) -> bytes:
        return b'SIG' + body[:4]


class FakeResponse:
    def __init__(self, status, body=b'', headers=None):
        self.status = status
        self.body = body
        self.headers = headers or []
        self.text = lambda: body.decode('utf-8', 'replace')


class FakeWorld:
    def __init__(self, cert_der: bytes):
        self.init = build_init()
        self.samples = [bytes((i * 7) & 0xFF for i in range(64)),
                        bytes((i * 13) & 0xFF for i in range(32))]
        self.segment = build_segment(self.samples, CONTENT_KEY)
        self.master = '\n'.join([
            '#EXTM3U',
            '#EXT-X-STREAM-INF:BANDWIDTH=9000000,CODECS="alac",AUDIO="audio-alac-stereo-192000-24"',
            'hires.m3u8',
            '#EXT-X-STREAM-INF:BANDWIDTH=256000,CODECS="mp4a.40.2",AUDIO="audio-stereo-256"',
            'aac.m3u8',
        ])
        self.media = '\n'.join([
            '#EXTM3U',
            '#EXT-X-MAP:URI="init.mp4"',
            '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://amp-api.example/p1/c1"',
            'seg1.m4s',
        ])
        self.cert_der = cert_der
        self.materials = spc_mod._parse_with_materials(
            spc_mod.build_spc(cert_der, 'skd://amp-api.example/p1/c1', 1234, spck=SPCK, seed=SEED).data,
            SPCK,
        )
        self.requests = []

    def __call__(self, url, body, headers, method):
        self.requests.append((url, body, headers, method))
        if url.endswith('hires.m3u8') or url.endswith('aac.m3u8'):
            return FakeResponse(200, self.media.encode())
        if url.endswith('master.m3u8'):
            return FakeResponse(200, self.master.encode())
        if url.endswith('seg1.m4s'):
            return FakeResponse(200, self.segment)
        if url.endswith('init.mp4'):
            return FakeResponse(200, self.init)
        if 'create' in url and 'Token' in url:
            return FakeResponse(200, json.dumps({'token': 'media-token'}).encode())
        if url.endswith('/webPlayback'):
            return FakeResponse(200, json.dumps({
                'data': [{'attributes': {'hls': 'https://cdn.example/master.m3u8'}}],
            }).encode())
        if url.endswith('/fps'):
            blob = build_ckc_for_test(
                r1=self.materials.r1,
                anti_replay_seed=self.materials.anti_replay_seed,
                sk=self.materials.sk,
                content_key=CONTENT_KEY,
                content_iv=CONTENT_IV,
            )
            return FakeResponse(200, json.dumps({
                'version': 1,
                'ckc': base64.b64encode(blob).decode('ascii'),
                'status': 0,
            }).encode())
        return FakeResponse(404)


class EndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        from hiro.auth.sap import make_profile_certificate
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import datetime
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'fps')])
        now = datetime.datetime(2024, 1, 1)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                       .public_key(key.public_key()).serial_number(1)
                       .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
                       .sign(key, hashes.SHA256()))
        self.cert_der = certificate.public_bytes(serialization.Encoding.DER)
        self.world = FakeWorld(self.cert_der)

    def _session(self) -> StoreSession:
        client = StoreClient(self.world, guid='guid-1', machine_id_header='mid',
                             otp_header=lambda: 'otp', sap=FakeSap(), clock=lambda: 1700000000.0)
        session = StoreSession(guid='guid-1', user_agent='agent', machine_id='mid',
                               storefront='143462-1,31', cookies=CookieJar(),
                               account={'dsPersonId': '1', 'passwordToken': 'pt'})
        return client, session

    def test_full_chain_offline(self) -> None:
        client, session = self._session()
        token = request_media_user_token(client, session, 'dev-token', 1700000000.0)
        self.assertEqual(token, 'media-token')
        master_url = request_master_playlist(self.world, 'dev-token', token, '1234', 'agent')
        self.assertTrue(master_url.endswith('master.m3u8'))
        variant, variant_url = select_variant(self.world, master_url, 'alac')
        self.assertTrue(variant_url.endswith('hires.m3u8'))
        media = fetch_media_playlist(self.world, variant_url)
        self.assertIsNotNone(media.key)
        self.assertTrue(is_skd_key(media.key))
        with fixed_spc_rng(SPCK, SEED):
            material = request_ckc(client, session, media.key.uri, '1234', self.cert_der, 'guid-1')
        self.assertEqual(material.key, CONTENT_KEY)
        self.assertEqual(material.iv, CONTENT_IV)
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'out.mp4'
            path = download_and_decrypt(self.world, media, material.key, material.iv,
                                        variant_url, out)
            data = path.read_bytes()
            self.assertTrue(data.startswith(strip_protection(self.world.init)))
            self.assertTrue(data.endswith(b''.join(self.world.samples)))

    def test_fps_request_is_signed_and_uses_json(self) -> None:
        client, session = self._session()
        with fixed_spc_rng(SPCK, SEED):
            request_ckc(client, session, 'skd://amp-api.example/p1/c1', '1234', self.cert_der, 'guid-1')
        url, body, headers, method = self.world.requests[-1]
        self.assertTrue(url.endswith('/fps'))
        self.assertEqual(method, 'POST')
        self.assertEqual(headers['Content-Type'], 'application/json')
        self.assertIn('X-Apple-ActionSignature', headers)
        payload = json.loads(body)
        self.assertEqual(payload['adamId'], '1234')
        self.assertEqual(payload['guid'], 'guid-1')
        self.assertTrue(payload['spc'])

    def test_request_ckc_external_bypass_skips_fps_with_materials(self) -> None:
        from hiro.spc import build_spc
        client, session = self._session()
        materials = build_spc(self.cert_der, 'skd://amp-api.example/p1/c1', 1234, spck=SPCK, seed=SEED).materials
        blob = build_ckc_for_test(
            r1=materials.r1,
            anti_replay_seed=materials.anti_replay_seed,
            sk=materials.sk,
            content_key=CONTENT_KEY,
            content_iv=CONTENT_IV,
        )
        before = len(self.world.requests)
        with fixed_spc_rng(SPCK, SEED):
            km = request_ckc(
                client, session, 'skd://amp-api.example/p1/c1', '1234', self.cert_der, 'guid-1',
                ckc=blob,
            )
        self.assertEqual(len(self.world.requests), before)
        self.assertEqual(km.key, CONTENT_KEY)
        self.assertEqual(km.iv, CONTENT_IV)
        self.assertEqual(km.ckc_bytes, blob)

    def test_request_ckc_external_bypass_accepts_base64_and_seed(self) -> None:
        from hiro.spc import build_spc
        client, session = self._session()
        materials = build_spc(self.cert_der, 'skd://amp-api.example/p1/c1', 1234, spck=SPCK, seed=SEED).materials
        blob = build_ckc_for_test(
            r1=materials.r1,
            anti_replay_seed=materials.anti_replay_seed,
            sk=materials.sk,
            content_key=CONTENT_KEY,
            content_iv=CONTENT_IV,
        )
        before = len(self.world.requests)
        with fixed_spc_rng(SPCK, SEED):
            km = request_ckc(
                client, session, 'skd://amp-api.example/p1/c1', '1234', self.cert_der, 'guid-1',
                ckc=base64.b64encode(blob).decode('ascii'),
            )
        self.assertEqual(len(self.world.requests), before)
        self.assertEqual(km.key, CONTENT_KEY)
        self.assertEqual(km.iv, CONTENT_IV)

    def test_download_and_decrypt_byterange_and_multi_key(self) -> None:
        from hiro.m3u8 import parse_media
        from tests._fixtures_mp4 import build_segment
        key_a = bytes(range(16))
        key_b = bytes(range(16, 32))
        iv_a = bytes([1]) * 16
        iv_b = bytes([2]) * 16
        samples_a = [bytes((i * 3) & 0xFF for i in range(48))]
        samples_b = [bytes((i * 5) & 0xFF for i in range(64))]
        seg_a = build_segment(samples_a, key_a, iv_a)
        seg_b = build_segment(samples_b, key_b, iv_b)
        combined = self.world.init + seg_a + seg_b
        m3u8_text = '\n'.join([
            '#EXTM3U',
            '#EXT-X-VERSION:7',
            '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://k/1"',
            f'#EXT-X-MAP:URI="track.mp4",BYTERANGE="{len(self.world.init)}@0"',
            '#EXTINF:15.0,',
            f'#EXT-X-BYTERANGE:{len(seg_a)}@{len(self.world.init)}',
            'track.mp4',
            '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://k/2"',
            '#EXTINF:15.0,',
            f'#EXT-X-BYTERANGE:{len(seg_b)}@{len(self.world.init) + len(seg_a)}',
            'track.mp4',
        ])
        media = parse_media(m3u8_text)
        seen_ranges = []
        def range_http(url, body, headers, method='GET'):
            rng = headers.get('Range', '')
            seen_ranges.append(rng)
            spec = rng.split('=', 1)[1]
            s_str, e_str = spec.split('-')
            return FakeResponse(206, combined[int(s_str):int(e_str) + 1])
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'multi.m4a'
            path = download_and_decrypt(
                range_http, media, key_b, iv_b, 'https://cdn.example/pl.m3u8', out,
                keys_by_uri={'skd://k/1': (key_a, iv_a), 'skd://k/2': (key_b, iv_b)},
            )
            data = path.read_bytes()
            self.assertEqual(len(seen_ranges), 3)
            self.assertTrue(data.startswith(strip_protection(self.world.init)))
            self.assertIn(samples_a[0], data)
            self.assertIn(samples_b[0], data)