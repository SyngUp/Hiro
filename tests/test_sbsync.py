from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import io
import json
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hiro import chain, cli, sbsync
from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.auth.store import CookieJar, StoreSession
from hiro.backends.port import load_store_session
from hiro.ckc import build_ckc_for_test
from hiro.errors import ConfigError
from hiro.identity import build_identity
from hiro.media import strip_protection
from hiro.media_pipeline import build_init, build_segment
from hiro.runtime import Runtime
from hiro import spc as spc_mod
from hiro.subplayback import SYNC_TYPE_TRACK, build_sbsync


class SbsyncGenerationTests(unittest.TestCase):
    def test_generate_sbsync_length_header_mac_and_14_tlv_roundtrip(self) -> None:
        dsid = 0x123456789ABCDEF0
        sync_type = SYNC_TYPE_TRACK
        in60 = bytes((i * 7 + 3) & 0xFF for i in range(60))
        machine_id18 = bytes((i * 11 + 5) & 0xFF for i in range(18))
        context = bytes(range(1, 13))
        timestamp = 1796534400
        nonce4 = bytes.fromhex('a1b2c3d4')
        tlv8 = bytes((i * 3 + 1) & 0xFF for i in range(48))

        pkt = sbsync.generate_sbsync(
            dsid=dsid,
            sync_type=sync_type,
            in60=in60,
            machine_id18=machine_id18,
            context=context,
            tlv8=tlv8,
            timestamp=timestamp,
            nonce4=nonce4,
        )

        # 1. Fixed packet length 708B
        self.assertEqual(len(pkt), 708)

        # 2. Fixed 4-byte header 04020001
        self.assertEqual(pkt[:4], bytes.fromhex('04020001'))
        self.assertEqual(pkt[4:16], context)

        # 3. 20-byte HMAC-SHA1 MAC over first 688 bytes
        mac20 = pkt[688:708]
        self.assertEqual(len(mac20), 20)
        _, mac_key, _ = sbsync.derive_keys(context, dsid=dsid, machine_id18=machine_id18)
        expected_mac = hmac.new(mac_key, pkt[:688], hashlib.sha1).digest()
        self.assertEqual(mac20, expected_mac)

        # 4. Same inputs decrypt back to all 14 TLVs with exact values
        dec = sbsync.decrypt_sbsync(pkt, dsid=dsid, machine_id18=machine_id18)
        self.assertTrue(dec['header_ok'])
        self.assertTrue(dec['mac_ok'])
        self.assertEqual(dec['context'], context)
        self.assertEqual(len(dec['plain672']), 672)
        tlvs = dec['tlvs']
        self.assertEqual(len(tlvs), 14)
        for item in tlvs:
            self.assertTrue(item['tag_ok'], msg=f'tag mismatch on {item["name"]}')
            self.assertTrue(item['plen_ok'], msg=f'plen mismatch on {item["name"]}')
            self.assertTrue(item['vlen_default_ok'], msg=f'vlen mismatch on {item["name"]}')

        by_name = {item['name']: item['val'] for item in tlvs}
        self.assertEqual(by_name['sync_type'], struct.pack('>I', sync_type))
        self.assertEqual(by_name['dsid'], struct.pack('>Q', dsid))
        self.assertEqual(by_name['const_42'], sbsync.DEFAULT_TLV2_CONST42)
        self.assertEqual(by_name['const_0'], sbsync.DEFAULT_TLV3_CONST0)
        self.assertEqual(by_name['version_0149'], sbsync.DEFAULT_TLV4_VERSION)
        self.assertEqual(by_name['unix_ts'], struct.pack('>Q', timestamp))
        self.assertEqual(by_name['in_payload_60'], in60)
        self.assertEqual(by_name['nonce_4b'], nonce4)
        self.assertEqual(by_name['token_48b'], tlv8)
        self.assertEqual(by_name['field_16b'], sbsync.DEFAULT_TLV9)
        self.assertEqual(by_name['prov_blob_103'], sbsync.DEFAULT_TLV10)
        self.assertEqual(by_name['fsi_expiry'], sbsync.DEFAULT_TLV11)
        self.assertEqual(by_name['const_16b'], sbsync.DEFAULT_TLV12)
        self.assertEqual(by_name['const_12b'], sbsync.DEFAULT_TLV13)

    def test_tampered_mac_or_body_fails_verification(self) -> None:
        in60 = bytes(range(60))
        pkt = sbsync.generate_sbsync(dsid=42, sync_type=302, in60=in60, context=bytes(12))
        tampered_mac = bytearray(pkt)
        tampered_mac[-1] ^= 0xFF
        self.assertFalse(sbsync.decrypt_sbsync(bytes(tampered_mac), dsid=42)['mac_ok'])

        tampered_body = bytearray(pkt)
        tampered_body[680] ^= 0x01
        self.assertFalse(sbsync.decrypt_sbsync(bytes(tampered_body), dsid=42)['mac_ok'])

    def test_build_sbsync_from_device_profile(self) -> None:
        in60 = bytes((i * 13) & 0xFF for i in range(60))
        profile = DeviceProfile(
            android_id='4b83c5e60a33f2d6',
            guid='A' * 36 + '.' + '.'.join(['B' * 14] * 5),
            state=StateBody(
                profile=PROFILE_STORE,
                profile_data=in60,
                secondary=bytes(272),
                encrypted_seed=bytes(32),
                extra_data=bytes(8),
            ),
        )
        pkt = build_sbsync(profile, dsid='987654321', context=bytes(range(12)))
        self.assertEqual(len(pkt), 708)
        self.assertEqual(pkt[:4], sbsync.HEADER_4B)
        dec = sbsync.decrypt_sbsync(pkt, dsid=987654321)
        self.assertTrue(dec['header_ok'] and dec['mac_ok'])
        self.assertEqual(len(dec['tlvs']), 14)
        self.assertEqual(dec['tlvs'][6]['val'], in60)


class SubplaybackProductizeTests(unittest.TestCase):
    def test_chain_subplayback_source_available(self) -> None:
        self.assertTrue(chain.SUBPLAYBACK.available)
        self.assertEqual(chain.SUBPLAYBACK.missing, ())
        chain.SUBPLAYBACK.require()
        plan = chain.plan_chain(
            'https://music.apple.com/jp/song/6833400794',
            source='subplayback-dispatch',
        )
        self.assertEqual(plan['source'], 'subplayback-dispatch')

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(['doctor'])
        self.assertEqual(code, 0)
        matrix = json.loads(buf.getvalue())
        self.assertTrue(matrix['playback_sources']['subplayback-dispatch']['available'])
        self.assertEqual(matrix['playback_sources']['subplayback-dispatch']['missing'], [])

    def test_load_store_session_accepts_flat_live_session_format(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'lite-live-session.json'
            path.write_text(
                json.dumps({
                    'dsid': '1234567890',
                    'passwordToken': 'tok-abc',
                    'storefront': '143462-1,31',
                    'userAgent': 'TestAgent/1.0',
                    'cookies': [{'name': 'mz_at0', 'value': 'v1', 'domain': '.apple.com', 'path': '/'}],
                }),
                encoding='utf-8',
            )
            sess = load_store_session(path)
        self.assertEqual(sess.dsid, '1234567890')
        self.assertEqual(sess.password_token, 'tok-abc')
        self.assertEqual(sess.storefront, '143462-1,31')
        self.assertEqual(sess.user_agent, 'TestAgent/1.0')
        self.assertEqual(len(sess.cookies.cookies), 1)

    def test_runtime_run_rejects_unknown_source(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            rt = Runtime.create(Path(folder), http=object(), clock=lambda: 0.0)
            with self.assertRaises(ConfigError):
                rt.run('https://music.apple.com/us/song/x/1234', source='bogus')

    def test_runtime_run_subplayback_multi_key_and_no_webplayback(self) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import datetime

        key_obj = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'fps')])
        now = datetime.datetime(2024, 1, 1)
        cert_der = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key_obj.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .sign(key_obj, hashes.SHA256())
            .public_bytes(serialization.Encoding.DER)
        )
        spck = bytes(range(1, 17))
        seed = 9
        k1, iv1 = bytes(range(16, 32)), bytes(range(32, 48))
        k2, iv2 = bytes(range(48, 64)), bytes(range(64, 80))
        uri1 = 'skd://amp-api.example/p0/s1/e1'
        uri2 = 'skd://amp-api.example/p1/c6'
        mat1 = spc_mod._parse_with_materials(spc_mod.build_spc(cert_der, uri1, 6833400794, spck=spck, seed=seed).data, spck)
        mat2 = spc_mod._parse_with_materials(spc_mod.build_spc(cert_der, uri2, 6833400794, spck=spck, seed=seed).data, spck)
        init_bytes = build_init()
        s1 = [bytes((i * 3) & 0xFF for i in range(48))]
        s2 = [bytes((i * 7) & 0xFF for i in range(48))]
        seg1 = build_segment(s1, k1)
        seg2 = build_segment(s2, k2)
        media_m3u8 = '\n'.join([
            '#EXTM3U',
            '#EXT-X-MAP:URI="init.mp4"',
            f'#EXT-X-KEY:METHOD=SAMPLE-AES,URI="{uri1}"',
            'seg1.m4s',
            f'#EXT-X-KEY:METHOD=SAMPLE-AES,URI="{uri2}"',
            'seg2.m4s',
        ])
        master_m3u8 = '\n'.join([
            '#EXTM3U',
            '#EXT-X-STREAM-INF:BANDWIDTH=100,CODECS="alac",AUDIO="audio-alac-stereo-44100-16"',
            'v.m3u8',
        ])

        seen_urls: list[str] = []
        dispatch_bodies: list[dict] = []

        class _Resp:
            def __init__(self, status, body=b'', headers=None):
                self.status = status
                self.body = body
                self.headers = headers or []
                self.text = lambda: body.decode('utf-8', 'replace')

        class _Http:
            def request(self, method, url, headers=None, body=None):
                seen_urls.append(url)
                if url.endswith('/subPlaybackDispatch'):
                    dispatch_bodies.append(plistlib.loads(body))
                    doc = {'status': 0, 'songList': [{'songId': 6833400794, 'mp-hls-playlist-url': 'https://cdn.example/master.m3u8'}]}
                    return _Resp(200, plistlib.dumps(doc))
                if url.endswith('master.m3u8'):
                    return _Resp(200, master_m3u8.encode())
                if url.endswith('v.m3u8'):
                    return _Resp(200, media_m3u8.encode())
                if url.endswith('init.mp4'):
                    return _Resp(200, init_bytes)
                if url.endswith('seg1.m4s'):
                    return _Resp(200, seg1)
                if url.endswith('seg2.m4s'):
                    return _Resp(200, seg2)
                if url.endswith('/fps'):
                    req = json.loads(body.decode())
                    if req['keyUri'] == uri1:
                        blob = build_ckc_for_test(r1=mat1.r1, anti_replay_seed=mat1.anti_replay_seed, sk=mat1.sk, content_key=k1, content_iv=iv1)
                    else:
                        blob = build_ckc_for_test(r1=mat2.r1, anti_replay_seed=mat2.anti_replay_seed, sk=mat2.sk, content_key=k2, content_iv=iv2)
                    return _Resp(200, json.dumps({'version': 1, 'status': 0, 'ckc': base64.b64encode(blob).decode()}).encode())
                return _Resp(404)

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            state = root / 'state'
            state.mkdir()
            cert_path = root / 'fps.der'
            cert_path.write_bytes(cert_der)
            sess_path = root / 'sess.json'
            sess_path.write_text(json.dumps({
                'dsid': '12345',
                'passwordToken': 'pt',
                'storefront': '143462-1,31',
                'userAgent': 'UA/1.0',
                'cookies': [],
            }), encoding='utf-8')
            ident = build_identity('4b83c5e60a33f2d6')
            full_guid = 'A' * 36 + '.' + '.'.join(['B' * 14] * 5)
            profile = DeviceProfile(
                android_id=ident.android_id, guid=full_guid,
                state=StateBody(profile=PROFILE_STORE, profile_data=bytes(60),
                                secondary=bytes(272), encrypted_seed=bytes(32), extra_data=bytes(8)),
            )
            (state / 'device.json').write_text(json.dumps(profile.to_dict()), encoding='utf-8')
            out_path = root / 'nested' / 'track.m4a'
            rt = Runtime.create(state, http=_Http(), clock=lambda: 1700000000.0, store_state=state)
            with mock.patch.object(rt, 'open_sap', side_effect=AssertionError('must not open SAP')):
                summary = rt.run(
                    'https://music.apple.com/jp/song/6833400794',
                    'alac', str(out_path), spck=spck, seed=seed,
                    session_path=sess_path, cert_path=cert_path,
                )
            self.assertEqual(summary['source'], 'subplayback')
            self.assertEqual(summary['key_uris'], [uri1, uri2])
            self.assertTrue(out_path.exists())
            data = out_path.read_bytes()
            self.assertTrue(data.startswith(strip_protection(init_bytes)))
            self.assertIn(s1[0], data)
            self.assertTrue(data.endswith(s2[0]))
            self.assertFalse(any('webPlayback' in u for u in seen_urls))
            self.assertEqual(len(dispatch_bodies), 1)
            self.assertEqual(dispatch_bodies[0]['guid'], full_guid)
            self.assertNotIn('kbsync', dispatch_bodies[0])
            self.assertEqual(len(base64.b64decode(dispatch_bodies[0]['sbsync'])), 708)


if __name__ == '__main__':
    unittest.main()
