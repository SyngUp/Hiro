"""Unit tests for Android-native live-radio discovery, FPS/CKC unwrap, and CMAF recording."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hiro import cli, config as config_mod, m3u8, radio, spc as spc_mod, urls
from hiro.crypto import cbc_encrypt
from hiro.errors import ConfigError, FpsError, LinkError
from hiro.media import find_path, iter_boxes, parse_tenc_entries
from hiro.net import Response


def _resp(status: int, headers: dict, body: bytes) -> Response:
    return Response(status, headers, body, "https://test.example")
from hiro.runtime import Runtime
from tests._fixtures_ckc import build_ckc_for_test


def _make_test_cert() -> tuple[bytes, object]:
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hiro-radio-test")])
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
    return cert.public_bytes(serialization.Encoding.DER), key


def _box(box_type: str, payload: bytes) -> bytes:
    return struct.pack(">I4s", 8 + len(payload), box_type.encode("ascii")) + payload


def _fullbox(box_type: str, version: int, flags: int, payload: bytes) -> bytes:
    header = bytes([version]) + flags.to_bytes(3, "big")
    return _box(box_type, header + payload)


def _build_cmaf_init(kid: bytes, constant_iv: bytes) -> bytes:
    ftyp = _box("ftyp", b"cmfc" + (0).to_bytes(4, "big") + b"iso6cmfc")
    frma = _box("frma", b"mp4a")
    schm = _fullbox("schm", 0, 0, b"cbcs" + (0x00010000).to_bytes(4, "big"))
    tenc_body = bytes([0, 0, 1, 0]) + kid + bytes([len(constant_iv)]) + constant_iv
    tenc = _fullbox("tenc", 1, 0, tenc_body)
    schi = _box("schi", tenc)
    sinf = _box("sinf", frma + schm + schi)
    entry_hdr = (
        bytes(6) + (1).to_bytes(2, "big") + bytes(8)
        + (2).to_bytes(2, "big") + (16).to_bytes(2, "big")
        + bytes(4) + (48000 << 16).to_bytes(4, "big")
    )
    enca = _box("enca", entry_hdr + sinf)
    stsd = _fullbox("stsd", 0, 0, (1).to_bytes(4, "big") + enca)
    stbl = _box("stbl", stsd)
    minf = _box("minf", stbl)
    mdhd = _fullbox("mdhd", 0, 0, (0).to_bytes(4, "big") + (0).to_bytes(4, "big") + (48000).to_bytes(4, "big") + (0).to_bytes(4, "big") + bytes(4))
    mdia = _box("mdia", mdhd + minf)
    trak = _box("trak", mdia)
    mvhd = _fullbox("mvhd", 0, 0, bytes(8) + (48000).to_bytes(4, "big") + (0).to_bytes(4, "big") + bytes(80))
    moov = _box("moov", mvhd + trak)
    return ftyp + moov


def _build_encrypted_cmaf_segment(samples: list[bytes], key: bytes, iv: bytes, decode_time: int) -> bytes:
    enc_samples = []
    for sample in samples:
        nblk = (len(sample) // 16) * 16
        enc_samples.append((cbc_encrypt(key, iv, sample[:nblk]) if nblk else b"") + sample[nblk:])
    mdat_payload = b"".join(enc_samples)
    tfhd = _fullbox("tfhd", 0, 0, (1).to_bytes(4, "big"))
    tfdt = _fullbox("tfdt", 1, 0, decode_time.to_bytes(8, "big"))
    mfhd = _fullbox("mfhd", 0, 0, (1).to_bytes(4, "big"))

    def _make_moof(data_offset: int) -> bytes:
        trun_items = bytearray()
        for s in enc_samples:
            trun_items += (1024).to_bytes(4, "big") + len(s).to_bytes(4, "big")
        trun = _fullbox("trun", 0, 0x000301, len(enc_samples).to_bytes(4, "big") + data_offset.to_bytes(4, "big", signed=True) + bytes(trun_items))
        traf = _box("traf", tfhd + tfdt + trun)
        return _box("moof", mfhd + traf)

    dummy_moof = _make_moof(0)
    moof = _make_moof(len(dummy_moof) + 8)
    assert len(moof) == len(dummy_moof)
    sidx = _fullbox("sidx", 1, 0, (1).to_bytes(4, "big") + (48000).to_bytes(4, "big") + decode_time.to_bytes(8, "big") + (0).to_bytes(8, "big") + (0).to_bytes(4, "big"))
    mdat = _box("mdat", mdat_payload)
    return sidx + moof + mdat


class RadioProtocolTests(unittest.TestCase):
    def test_parse_station_link_and_normalize_id(self) -> None:
        url = "https://music.apple.com/jp/station/apple-music-1/ra.978194965"
        link = urls.parse_link(url)
        self.assertEqual(link.kind, "station")
        self.assertEqual(link.resource_id, "ra.978194965")
        self.assertEqual(link.storefront, "jp")

        num_link = urls.parse_link("https://music.apple.com/us/station/978194965")
        self.assertEqual(num_link.resource_id, "ra.978194965")

        self.assertEqual(radio.normalize_station_id("ra.978194965"), ("ra.978194965", None))
        self.assertEqual(radio.normalize_station_id("978194965"), ("ra.978194965", None))
        self.assertEqual(radio.normalize_station_id(url), ("ra.978194965", "jp"))

        with self.assertRaises(LinkError):
            radio.normalize_station_id("bad-station-id")
        with self.assertRaises(ConfigError):
            radio.validate_radio_duration(0)
        with self.assertRaises(ConfigError):
            radio.validate_radio_duration(-5)

    def test_android_headers_exclude_browser_origin(self) -> None:
        hdrs = radio.build_android_amp_headers("dev_tok_123", "mut_tok_456")
        self.assertEqual(hdrs["Authorization"], "Bearer dev_tok_123")
        self.assertEqual(hdrs["Media-User-Token"], "mut_tok_456")
        self.assertIn("Android", hdrs["User-Agent"])
        lowered = {k.lower() for k in hdrs}
        self.assertNotIn("origin", lowered)
        self.assertNotIn("referer", lowered)

    def test_station_three_hop_discovery_and_key_server_whitelist(self) -> None:
        calls: list[tuple[str, dict[str, str]]] = []
        cert_der, _ = _make_test_cert()

        def fake_http(url, body, headers, method="GET"):
            calls.append((url, dict(headers)))
            if "/v1/catalog/jp/stations/ra.978194965" in url:
                doc = {
                    "data": [{
                        "id": "ra.978194965",
                        "attributes": {
                            "name": "Live Radio 1",
                            "isLive": True,
                            "kind": "streaming",
                            "stationProviderName": "Radio Net",
                            "supportedDrms": ["fairplay"],
                            "playParams": {
                                "format": "stream",
                                "hasDrm": True,
                                "id": "ra.978194965",
                                "kind": "radioStation",
                                "mediaType": 0,
                                "stationHash": "HASH123",
                            },
                        },
                    }]
                }
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if "/v1/play/assets?" in url:
                self.assertIn("hasDrm=true", url)
                self.assertIn("keyFormat=web", url)
                doc = {
                    "results": {
                        "assets": [{
                            "url": "https://itsliveradio.apple.com/gl/978194965/index-cmaf.m3u8",
                            "keyServerUrl": radio.RADIO_FPS_URL,
                            "fairPlayKeyCertificateUrl": "https://s.mzstatic.com/skdtool_2021_certbundle.bin",
                        }]
                    }
                }
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if url.endswith("certbundle.bin"):
                return _resp(200, {}, cert_der)
            return _resp(404, {}, b"")

        info = radio.fetch_station_info(fake_http, "ra.978194965", "143462-1,31", "api_tok", "mut_tok")
        self.assertEqual(info.name, "Live Radio 1")
        self.assertTrue(info.is_live)
        self.assertEqual(info.storefront, "jp")

        asset = radio.fetch_radio_play_asset(fake_http, info.play_params, "api_tok", "mut_tok")
        self.assertEqual(asset.key_server_url, radio.RADIO_FPS_URL)
        self.assertTrue(asset.hls_url.endswith("index-cmaf.m3u8"))

        fetched_cert = radio.fetch_radio_certificate(fake_http, asset.cert_url)
        self.assertEqual(fetched_cert, cert_der)
        for _, hdrs in calls[:2]:
            self.assertNotIn("Origin", hdrs)
            self.assertIn("Android", hdrs["User-Agent"])

        def evil_http(url, body, headers, method="GET"):
            doc = {
                "results": {
                    "assets": [{
                        "url": "https://itsliveradio.apple.com/gl/978194965/index-cmaf.m3u8",
                        "keyServerUrl": "https://evil.example/v1/radio/streaming-key-delivery",
                        "fairPlayKeyCertificateUrl": "https://s.mzstatic.com/skdtool_2021_certbundle.bin",
                    }]
                }
            }
            return _resp(200, {}, json.dumps(doc).encode("utf-8"))

        with self.assertRaises(FpsError):
            radio.fetch_radio_play_asset(evil_http, info.play_params, "api_tok", "mut_tok")

    def test_request_radio_ckc_android_native_and_dialect(self) -> None:
        cert_der, _ = _make_test_cert()
        key_uri = "skd://linear/414B2E5FF38737D1BD9D87E18DCA2F35?mt=UNKNOWN&vendorId=awsBeats1&e=radioEvent&v=v1"
        expected_key = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected_iv = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        seed = 424242
        preview = spc_mod.build_spc(cert_der, key_uri, 0, seed=seed)
        ckc_blob = build_ckc_for_test(
            r1=preview.materials.r1,
            anti_replay_seed=preview.materials.anti_replay_seed,
            sk=preview.materials.sk,
            content_key=expected_key,
            content_iv=expected_iv,
        )
        seen: dict[str, object] = {}

        class FakeStoreClient:
            def request(self, session, url, body=b"", method="GET", headers=None, *, sign_data=None, sign=True):
                seen["url"] = url
                seen["method"] = method
                seen["headers"] = dict(headers or {})
                seen["sign"] = sign
                seen["payload"] = json.loads(body.decode("utf-8"))
                reply = {"status": 0, "errorCode": 0, "license": base64.b64encode(ckc_blob).decode("ascii")}
                return _resp(200, {}, json.dumps(reply).encode("utf-8"))

        mat = radio.request_radio_ckc(
            FakeStoreClient(),
            object(),
            key_uri,
            cert_der,
            spc_seed=seed,
        )
        self.assertEqual(mat.key, expected_key)
        self.assertEqual(mat.iv, expected_iv)
        self.assertEqual(seen["url"], radio.RADIO_FPS_URL)
        self.assertEqual(seen["sign"], False)
        payload = seen["payload"]
        assert isinstance(payload, dict)
        self.assertEqual(payload["uri"], key_uri)
        self.assertEqual(payload["key-system"], "com.apple.fps")
        self.assertEqual(payload["event"], "beats1")
        self.assertIn("challenge", payload)
        self.assertNotIn("guid", payload)
        self.assertNotIn("adamId", payload)

        with self.assertRaises(FpsError):
            radio.request_radio_ckc(FakeStoreClient(), object(), "skd://itunes.apple.com/123", cert_der)

        class BoolStatusClient:
            def request(self, session, url, body=b"", method="GET", headers=None, *, sign_data=None, sign=True):
                return _resp(200, {}, json.dumps({"status": True, "license": "AAAA"}).encode("utf-8"))

        with self.assertRaises(FpsError):
            radio.request_radio_ckc(BoolStatusClient(), object(), key_uri, cert_der, spc_seed=seed)

    def test_multi_drm_m3u8_prefers_fps_key_and_supports_rotation(self) -> None:
        playlist_text = "\n".join([
            "#EXTM3U",
            "#EXT-X-VERSION:6",
            "#EXT-X-TARGETDURATION:16",
            "#EXT-X-MEDIA-SEQUENCE:100",
            '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://linear/KEY1?e=radioEvent",IV=0x11111111111111111111111111111111,KEYFORMAT="com.apple.streamingkeydelivery"',
            '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="data:text/plain;base64,AAAA",KEYFORMAT="com.microsoft.playready"',
            '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="data:text/plain;base64,BBBB",KEYFORMAT="urn:uuid:1077efec-c0b2-4d02-ace3-3c1e52e2fb4b"',
            '#EXT-X-MAP:URI="init_1.mp4"',
            "#EXTINF:16.0,",
            "seg_100.mp4",
            '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="data:text/plain;base64,CCCC",KEYFORMAT="com.microsoft.playready"',
            '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://linear/KEY2?e=radioEvent",IV=0x22222222222222222222222222222222,KEYFORMAT="com.apple.streamingkeydelivery"',
            "#EXTINF:16.0,",
            "seg_101.mp4",
            "#EXT-X-ENDLIST",
        ])
        parsed_radio = radio.parse_radio_media_playlist(playlist_text, "https://cdn.example/cmaf/index.m3u8")
        self.assertEqual(len(parsed_radio.segments), 2)
        self.assertTrue(parsed_radio.endlist)
        assert parsed_radio.segments[0].key is not None
        assert parsed_radio.segments[1].key is not None
        self.assertEqual(parsed_radio.segments[0].key.uri, "skd://linear/KEY1?e=radioEvent")
        self.assertEqual(parsed_radio.segments[1].key.uri, "skd://linear/KEY2?e=radioEvent")
        self.assertEqual(parsed_radio.segments[0].map_uri, "https://cdn.example/cmaf/init_1.mp4")

        parsed_core = m3u8.parse_media(playlist_text)
        self.assertEqual(parsed_core.parts[0].key.uri, "skd://linear/KEY1?e=radioEvent")
        self.assertEqual(parsed_core.parts[1].key.uri, "skd://linear/KEY2?e=radioEvent")

    def test_rebase_fragment_timestamps_zeros_first_segment(self) -> None:
        key = bytes.fromhex("0123456789abcdef0123456789abcdef")
        iv = bytes.fromhex("abcdef0123456789abcdef0123456789")
        t0 = 48975811 * 48000
        delta = 16 * 48000
        seg1 = _build_encrypted_cmaf_segment([b"A" * 32], key, iv, t0)
        seg2 = _build_encrypted_cmaf_segment([b"B" * 32], key, iv, t0 + delta)
        r1, base = radio.rebase_fragment_timestamps(seg1, None)
        r2, base2 = radio.rebase_fragment_timestamps(seg2, base)
        self.assertEqual(base, t0)
        self.assertEqual(base2, t0)

        def _read_tfdt(seg: bytes) -> int:
            for top in iter_boxes(seg):
                if top.type == "moof":
                    ms = seg[top.start:top.end]
                    for s, _e in find_path(ms, ["moof", "traf", "tfdt"]):
                        return int.from_bytes(ms[s + 4:s + 12], "big")
            raise AssertionError("tfdt missing")

        self.assertEqual(_read_tfdt(r1), 0)
        self.assertEqual(_read_tfdt(r2), delta)

    def test_record_radio_stream_with_key_rotation_and_decryption(self) -> None:
        cert_der, _ = _make_test_cert()
        kid1 = bytes.fromhex("11111111111111111111111111111111")
        kid2 = bytes.fromhex("22222222222222222222222222222222")
        key1 = bytes.fromhex("00112233445566778899aabbccddeeff")
        iv1 = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
        key2 = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        iv2 = bytes.fromhex("202122232425262728292a2b2c2d2e2f")
        plain1 = b"RADIO_AUDIO_BLOCK_ONE_0123456789"
        plain2 = b"RADIO_AUDIO_BLOCK_TWO_9876543210"

        init1 = _build_cmaf_init(kid1, iv1)
        init2 = _build_cmaf_init(kid2, iv2)
        t0 = 10000000
        seg1 = _build_encrypted_cmaf_segment([plain1], key1, iv1, t0)
        seg2 = _build_encrypted_cmaf_segment([plain2], key2, iv2, t0 + 48000 * 12)

        key_uri1 = "skd://linear/11111111111111111111111111111111?e=radioEvent"
        key_uri2 = "skd://linear/22222222222222222222222222222222?e=radioEvent"
        key_line1 = '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="' + key_uri1 + '",IV=0x' + iv1.hex() + ',KEYFORMAT="com.apple.streamingkeydelivery"'
        key_line2 = '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="' + key_uri2 + '",IV=0x' + iv2.hex() + ',KEYFORMAT="com.apple.streamingkeydelivery"'

        m3u8_poll1 = "\n".join([
            "#EXTM3U",
            "#EXT-X-VERSION:6",
            "#EXT-X-TARGETDURATION:12",
            "#EXT-X-MEDIA-SEQUENCE:10",
            key_line1,
            '#EXT-X-MAP:URI="init1.mp4"',
            "#EXTINF:12.0,",
            "seg10.mp4",
        ])
        m3u8_poll2 = "\n".join([
            "#EXTM3U",
            "#EXT-X-VERSION:6",
            "#EXT-X-TARGETDURATION:12",
            "#EXT-X-MEDIA-SEQUENCE:10",
            key_line1,
            '#EXT-X-MAP:URI="init1.mp4"',
            "#EXTINF:12.0,",
            "seg10.mp4",
            key_line2,
            '#EXT-X-MAP:URI="init2.mp4"',
            "#EXTINF:12.0,",
            "seg11.mp4",
        ])

        poll_num = 0

        def fake_http(url, body, headers, method="GET"):
            nonlocal poll_num
            if url.endswith("index.m3u8"):
                poll_num += 1
                txt = m3u8_poll1 if poll_num == 1 else m3u8_poll2
                return _resp(200, {}, txt.encode("utf-8"))
            if url.endswith("init1.mp4"):
                return _resp(200, {}, init1)
            if url.endswith("init2.mp4"):
                return _resp(200, {}, init2)
            if url.endswith("seg10.mp4"):
                return _resp(200, {}, seg1)
            if url.endswith("seg11.mp4"):
                return _resp(200, {}, seg2)
            return _resp(404, {}, b"")

        real_build_spc = spc_mod.build_spc
        last_materials: dict[str, spc_mod.SpcMaterials] = {}

        def tracked_build_spc(cd, ku, aid, **kw):
            art = real_build_spc(cd, ku, aid, **kw)
            last_materials[ku] = art.materials
            return art

        class RotatingStoreClient:
            def request(self, session, url, body=b"", method="GET", headers=None, *, sign_data=None, sign=True):
                req = json.loads(body.decode("utf-8"))
                ku = req["uri"]
                mats = last_materials[ku]
                k, v = (key1, iv1) if ku == key_uri1 else (key2, iv2)
                blob = build_ckc_for_test(
                    r1=mats.r1,
                    anti_replay_seed=mats.anti_replay_seed,
                    sk=mats.sk,
                    content_key=k,
                    content_iv=v,
                )
                return _resp(200, {}, json.dumps({"status": 0, "license": base64.b64encode(blob).decode("ascii")}).encode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "live.m4a"
            with patch.object(spc_mod, "build_spc", side_effect=tracked_build_spc):
                res = radio.record_radio_stream(
                    fake_http,
                    RotatingStoreClient(),
                    object(),
                    "https://cdn.example/cmaf/index.m3u8",
                    cert_der,
                    out_file,
                    duration=20.0,
                    faststart=False,
                    sleep_fn=lambda _s: None,
                )
            self.assertEqual(res["segments_recorded"], 2)
            self.assertEqual(res["key_rotations"], 1)
            self.assertEqual(res["key_uris"], [key_uri1, key_uri2])
            raw_out = out_file.read_bytes()
            self.assertIn(plain1, raw_out)
            self.assertIn(plain2, raw_out)
            self.assertEqual(parse_tenc_entries(raw_out), {})

    def test_cli_radio_parser_and_summary_formatting(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["radio", "ra.978194965", "--duration", "25", "--list-variants"])
        self.assertEqual(args.command, "radio")
        self.assertEqual(args.station, "ra.978194965")
        self.assertEqual(args.duration, 25.0)
        self.assertTrue(args.list_variants)

        run_args = parser.parse_args([
            "run",
            "https://music.apple.com/jp/station/ra.978194965",
            "--duration", "22",
        ])
        self.assertEqual(run_args.duration, 22.0)

        line = cli._format_run_summary({
            "mode": "radio",
            "output": "live.m4a",
            "bytes": 102400,
            "station_name": "Radio One",
            "station_id": "ra.978194965",
            "duration_recorded": 32.0,
            "segments_recorded": 2,
            "key_uris": ["skd://linear/AAA"],
            "variant": "audio_0 | 281600",
        })
        self.assertIn("radio: live.m4a", line)
        self.assertIn("Radio One (ra.978194965)", line)
        self.assertIn("recorded=32.0s (2 segs, 1 key(s))", line)

    def test_runtime_run_dispatches_station_url_to_run_radio(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(tmp)
            station_url = "https://music.apple.com/jp/station/ra.978194965"
            with patch.object(rt, "run_radio", return_value={"mode": "radio", "station_id": "ra.978194965"}) as mock_radio:
                res = rt.run(station_url, quality="aac", out="out.m4a", duration=20.0)
            self.assertEqual(res["mode"], "radio")
            mock_radio.assert_called_once()
            call_kwargs = mock_radio.call_args.kwargs
            self.assertEqual(call_kwargs["duration"], 20.0)
            self.assertEqual(call_kwargs["storefront"], "jp")

    def test_runtime_run_radio_list_variants_and_android_path(self) -> None:
        master_m3u8 = "\n".join([
            "#EXTM3U",
            "#EXT-X-VERSION:6",
            '#EXT-X-STREAM-INF:CODECS="mp4a.40.2",BANDWIDTH=281600,AUDIO="audio_0"',
            "https://cdn.example/cmaf/index_1.m3u8",
            '#EXT-X-STREAM-INF:CODECS="mp4a.40.5",BANDWIDTH=70400,AUDIO="audio_1"',
            "https://cdn.example/cmaf/index_2.m3u8",
        ])

        def fake_http(url, body, headers, method="GET"):
            if "/v1/catalog/jp/stations/ra.978194965" in url:
                doc = {"data": [{"id": "ra.978194965", "attributes": {"name": "Radio One", "isLive": True, "kind": "streaming", "playParams": {"id": "ra.978194965", "kind": "radioStation", "hasDrm": True}}}]}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if "/v1/play/assets?" in url:
                doc = {"results": {"assets": [{"url": "https://cdn.example/index-cmaf.m3u8", "keyServerUrl": radio.RADIO_FPS_URL, "fairPlayKeyCertificateUrl": "https://s.mzstatic.com/skdtool_2021_certbundle.bin"}]}}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if url.endswith("index-cmaf.m3u8"):
                return _resp(200, {}, master_m3u8.encode("utf-8"))
            return _resp(404, {}, b"")

        class FakeSession:
            storefront = "143462-1,31"
            user_agent = "Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)"

        fake_ctx = {
            "traced_http": fake_http,
            "client": object(),
            "session": FakeSession(),
            "api_token": "dev_tok",
            "media_user_token": "mut_tok",
            "precheck": {"status": "ok"},
            "control_requests": 0,
            "stats": {"media_request_count": 0},
        }
        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(tmp)
            with patch.object(rt, "_prepare_run_context", return_value=fake_ctx), \
                 patch.object(rt, "_run_subscription_precheck", return_value={"status": "ok"}):
                res = rt.run_radio("ra.978194965", quality="alac", list_variants=True)
            self.assertEqual(res["mode"], "list-variants")
            self.assertEqual(res["auth_path"], "android_native")
            self.assertEqual(len(res["variants"]), 2)
            self.assertEqual(res["selected_variant"]["bandwidth"], 281600)

    def test_classify_station_all_kinds_and_video(self) -> None:
        cases = [
            (
                radio.StationInfo("ra.985484943", "Chill", "cn", False, "editorial", {"format": "tracks", "hasDrm": False}),
                ("tracks", False),
            ),
            (
                radio.StationInfo("ra.159260351", "Artist", "cn", False, "artistSeeded", {"format": "tracks"}),
                ("tracks", False),
            ),
            (
                radio.StationInfo("ra.q-MLzEBw", "Mood", "cn", False, "query", {"format": "tracks"}),
                ("tracks", False),
            ),
            (
                radio.StationInfo("ra.u-abc", "Personal", "cn", False, "user", {"format": "tracks"}),
                ("tracks", False),
            ),
            (
                radio.StationInfo(
                    "ra.6822043553", "Matchbox", "cn", False, "streaming",
                    {"format": "stream", "hasDrm": True, "mediaType": 0},
                    streaming_radio_subtype="Episode", media_kind="audio",
                ),
                ("episode", False),
            ),
            (
                radio.StationInfo(
                    "ra.700001", "Video Interview", "us", False, "streaming",
                    {"format": "stream", "hasDrm": True, "mediaType": 1},
                    streaming_radio_subtype="Episode", media_kind="video",
                ),
                ("episode", True),
            ),
            (
                radio.StationInfo(
                    "ra.978194965", "Apple Music 1", "us", True, "streaming",
                    {"format": "stream", "hasDrm": True},
                    media_kind="audio",
                ),
                ("live", False),
            ),
            (
                radio.StationInfo(
                    "ra.1655246731", "BBC", "us", True, "streaming",
                    {"format": "stream", "hasDrm": False, "streamingKind": 2},
                    streaming_radio_subtype="Shoutcast", media_kind="audio",
                ),
                ("live", False),
            ),
            (
                radio.StationInfo(
                    "ra.700002", "Live Concert", "us", True, "streaming",
                    {"format": "stream", "hasDrm": True, "mediaType": 1},
                    media_kind="video",
                ),
                ("live", True),
            ),
        ]
        for info, expected in cases:
            self.assertEqual(radio.classify_station(info), expected, msg=info.station_id)
            self.assertEqual(info.station_type, expected[0])
            self.assertEqual(info.is_video, expected[1])

    def test_fetch_station_info_parses_episode_and_radio_show_metadata(self) -> None:
        seen_urls: list[str] = []

        def fake_http(url, body, headers, method="GET"):
            seen_urls.append(url)
            doc = {
                "data": [{
                    "id": "ra.6822043553",
                    "type": "stations",
                    "attributes": {
                        "name": "Matchbox",
                        "isLive": False,
                        "kind": "streaming",
                        "mediaKind": "audio",
                        "streamingRadioSubType": "Episode",
                        "durationInMillis": 505000,
                        "airTime": {"start": "2026-10-15T12:00:00Z", "end": "2026-10-15T14:00:00Z"},
                        "playParams": {"format": "stream", "hasDrm": True, "id": "ra.6822043553", "mediaType": 0},
                    },
                    "relationships": {
                        "radio-show": {
                            "data": [{
                                "id": "1481636844",
                                "type": "apple-curators",
                                "attributes": {
                                    "name": "The Rebecca Judd Show",
                                    "showHostName": "Rebecca Judd",
                                },
                            }]
                        }
                    },
                }]
            }
            return _resp(200, {}, json.dumps(doc).encode("utf-8"))

        info = radio.fetch_station_info(fake_http, "ra.6822043553", "cn", "api_tok", "mut_tok")
        self.assertTrue(any("include=radio-show" in u for u in seen_urls))
        self.assertEqual(info.station_type, "episode")
        self.assertFalse(info.is_video)
        self.assertEqual(info.duration_ms, 505000)
        self.assertEqual(info.show_name, "The Rebecca Judd Show")
        self.assertEqual(info.show_host, "Rebecca Judd")
        meta = info.to_track_metadata()
        self.assertEqual(meta.title, "Matchbox")
        self.assertEqual(meta.artist, "The Rebecca Judd Show")
        self.assertEqual(meta.album, "The Rebecca Judd Show")
        self.assertEqual(meta.genre, "Radio Episode")
        self.assertEqual(meta.release_date, "2026-10-15")
        self.assertEqual(meta.year, "2026")

    def test_allowed_key_servers_multi_dialect_licenses_and_clear_stream(self) -> None:
        self.assertTrue(radio.is_allowed_radio_key_server("https://linear.tv.apple.com/v1/radio/streaming-key-delivery"))
        self.assertTrue(radio.is_allowed_radio_key_server("https://play.music.apple.com/v1/hls/streaming-key-delivery"))
        self.assertTrue(radio.is_allowed_radio_key_server("https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/fpsRequest"))
        self.assertTrue(radio.is_allowed_radio_key_server("https://play.itunes.apple.com/WebObjects/MZPlay.woa/podcast/hls/license/streaming/start"))
        self.assertFalse(radio.is_allowed_radio_key_server("http://linear.tv.apple.com/v1/radio/streaming-key-delivery"))
        self.assertFalse(radio.is_allowed_radio_key_server("https://apple.com.evil.example/v1/radio/streaming-key-delivery"))
        self.assertFalse(radio.is_allowed_radio_key_server("https://linear.tv.apple.com/unknown/endpoint"))

        # Clear stream (hasDrm=False, no keyServerUrl) is accepted with has_drm=False.
        def clear_http(url, body, headers, method="GET"):
            return _resp(200, {}, json.dumps({
                "results": {"assets": [{"url": "https://cdn.example/shoutcast/index.m3u8"}]}
            }).encode("utf-8"))

        clear_asset = radio.fetch_radio_play_asset(
            clear_http,
            {"id": "ra.1655246731", "format": "stream", "hasDrm": False},
            "api_tok",
            "mut_tok",
        )
        self.assertFalse(clear_asset.has_drm)
        self.assertEqual(clear_asset.key_server_url, "")
        self.assertEqual(clear_asset.cert_url, "")

        # Streaming dialect (/v1/hls/streaming-key-delivery) + podcast dialect
        cert_der, _ = _make_test_cert()
        key_uri = "skd://itunes.apple.com/P000000000/s1/e1"
        expected_key = bytes.fromhex("11223344556677889900aabbccddeeff")
        expected_iv = bytes.fromhex("aabbccddeeff00112233445566778899")
        seed = 99991
        preview = spc_mod.build_spc(cert_der, key_uri, 0, seed=seed)
        ckc_blob = build_ckc_for_test(
            r1=preview.materials.r1,
            anti_replay_seed=preview.materials.anti_replay_seed,
            sk=preview.materials.sk,
            content_key=expected_key,
            content_iv=expected_iv,
        )
        ckc_b64 = base64.b64encode(ckc_blob).decode("ascii")
        seen_bodies: list[dict] = []

        class StreamingDialectClient:
            def request(self, session, url, body=b"", method="GET", headers=None, *, sign_data=None, sign=True):
                req = json.loads(body.decode("utf-8"))
                seen_bodies.append(req)
                if "streaming-request" in req:
                    reply = {"streaming-response": {"streaming-keys": [{"status": 0, "ckc": ckc_b64}]}}
                else:
                    reply = {"license-responses": [{"status": 0, "license": ckc_b64}]}
                return _resp(200, {}, json.dumps(reply).encode("utf-8"))

        mat_stream = radio.request_radio_ckc(
            StreamingDialectClient(),
            object(),
            key_uri,
            cert_der,
            key_server_url="https://play.music.apple.com/v1/hls/streaming-key-delivery",
            spc_seed=seed,
            key_server_query_parameters={"extra-param": "abc"},
        )
        self.assertEqual(mat_stream.key, expected_key)
        self.assertEqual(seen_bodies[0]["streaming-request"]["streaming-keys"][0]["extra-param"], "abc")

        mat_pod = radio.request_radio_ckc(
            StreamingDialectClient(),
            object(),
            key_uri,
            cert_der,
            key_server_url="https://play.itunes.apple.com/WebObjects/MZPlay.woa/podcast/hls/license/streaming/start",
            spc_seed=seed,
            station_id="ra.777",
        )
        self.assertEqual(mat_pod.key, expected_key)
        self.assertEqual(seen_bodies[1]["license-requests"][0]["adam-id"], "ra.777")

    def test_resolve_radio_playlist_direct_media_and_video_dual_track(self) -> None:
        direct_m3u8 = "\n".join([
            "#EXTM3U",
            "#EXT-X-TARGETDURATION:10",
            "#EXT-X-PLAYLIST-TYPE:VOD",
            '#EXT-X-MAP:URI="init.mp4"',
            "#EXTINF:10.0,",
            "seg1.m4s",
            "#EXT-X-ENDLIST",
        ])
        dual_master = "\n".join([
            "#EXTM3U",
            '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aud-aac",NAME="English",DEFAULT=YES,URI="audio/index.m3u8"',
            '#EXT-X-STREAM-INF:BANDWIDTH=5000000,RESOLUTION=1920x1080,CODECS="avc1.640028,mp4a.40.2",AUDIO="aud-aac"',
            "video/1080p.m3u8",
            '#EXT-X-STREAM-INF:BANDWIDTH=2000000,RESOLUTION=1280x720,CODECS="avc1.64001f,mp4a.40.2",AUDIO="aud-aac"',
            "video/720p.m3u8",
        ])
        muxed_master = "\n".join([
            "#EXTM3U",
            '#EXT-X-STREAM-INF:BANDWIDTH=3000000,RESOLUTION=1280x720,CODECS="avc1.64001f,mp4a.40.2"',
            "muxed/720p.m3u8",
        ])

        def fake_http(url, body, headers, method="GET"):
            if "direct" in url:
                return _resp(200, {}, direct_m3u8.encode("utf-8"))
            if "dual" in url:
                return _resp(200, {}, dual_master.encode("utf-8"))
            return _resp(200, {}, muxed_master.encode("utf-8"))

        res_direct = radio.resolve_radio_playlist(fake_http, "https://cdn.example/direct/prog.m3u8")
        self.assertTrue(res_direct.is_direct_media)
        self.assertIsNotNone(res_direct.direct_playlist)
        assert res_direct.direct_playlist is not None
        self.assertEqual(res_direct.direct_playlist.playlist_type, "VOD")
        self.assertTrue(res_direct.direct_playlist.endlist)

        res_dual = radio.resolve_radio_playlist(fake_http, "https://cdn.example/dual/master.m3u8", video_quality="720p")
        self.assertTrue(res_dual.is_video)
        self.assertTrue(res_dual.is_dual_track)
        self.assertEqual(res_dual.media_url, "https://cdn.example/dual/video/720p.m3u8")
        self.assertEqual(res_dual.audio_url, "https://cdn.example/dual/audio/index.m3u8")

        res_muxed = radio.resolve_radio_playlist(fake_http, "https://cdn.example/muxed/master.m3u8")
        self.assertTrue(res_muxed.is_video)
        self.assertFalse(res_muxed.is_dual_track)
        self.assertEqual(res_muxed.media_url, "https://cdn.example/muxed/muxed/720p.m3u8")

    def test_record_radio_stream_vod_full_episode_by_default_and_explicit_cap(self) -> None:
        cert_der, _ = _make_test_cert()
        kid = bytes.fromhex("33333333333333333333333333333333")
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        iv = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
        init_bytes = _build_cmaf_init(kid, iv)
        plains = [f"EPISODE_BLOCK_{i:02d}_0123456789ABCDEF".encode("ascii") for i in range(4)]
        segs = {
            f"seg{i + 1}.m4s": _build_encrypted_cmaf_segment([plains[i]], key, iv, i * 16 * 48000)
            for i in range(4)
        }
        key_uri = "skd://linear/33333333333333333333333333333333?e=radioEvent"
        vod_m3u8 = "\n".join([
            "#EXTM3U",
            "#EXT-X-VERSION:7",
            "#EXT-X-TARGETDURATION:16",
            "#EXT-X-MEDIA-SEQUENCE:0",
            "#EXT-X-PLAYLIST-TYPE:VOD",
            f'#EXT-X-KEY:METHOD=SAMPLE-AES,URI="{key_uri}",IV=0x{iv.hex()},KEYFORMAT="com.apple.streamingkeydelivery"',
            '#EXT-X-MAP:URI="init.mp4"',
            "#EXTINF:16.0,", "seg1.m4s",
            "#EXTINF:16.0,", "seg2.m4s",
            "#EXTINF:16.0,", "seg3.m4s",
            "#EXTINF:16.0,", "seg4.m4s",
            "#EXT-X-ENDLIST",
        ])

        def fake_http(url, body, headers, method="GET"):
            if url.endswith("prog_index.m3u8"):
                return _resp(200, {}, vod_m3u8.encode("utf-8"))
            if url.endswith("init.mp4"):
                return _resp(200, {}, init_bytes)
            for name, payload in segs.items():
                if url.endswith(name):
                    return _resp(200, {}, payload)
            return _resp(404, {}, b"")

        real_build_spc = spc_mod.build_spc
        mats_holder: dict[str, spc_mod.SpcMaterials] = {}

        def tracked_build_spc(cd, ku, aid, **kw):
            art = real_build_spc(cd, ku, aid, **kw)
            mats_holder[ku] = art.materials
            return art

        class VodClient:
            def request(self, session, url, body=b"", method="GET", headers=None, *, sign_data=None, sign=True):
                req = json.loads(body.decode("utf-8"))
                m = mats_holder[req["uri"]]
                blob = build_ckc_for_test(
                    r1=m.r1, anti_replay_seed=m.anti_replay_seed, sk=m.sk,
                    content_key=key, content_iv=iv,
                )
                return _resp(200, {}, json.dumps({"status": 0, "license": base64.b64encode(blob).decode("ascii")}).encode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            full_out = Path(tmp) / "full.m4a"
            cap_out = Path(tmp) / "capped.m4a"
            with patch.object(spc_mod, "build_spc", side_effect=tracked_build_spc):
                full_res = radio.record_radio_stream(
                    fake_http, VodClient(), object(),
                    "https://cdn.example/aod/prog_index.m3u8", cert_der, full_out,
                    duration=None, faststart=False, concurrency=2,
                )
                cap_res = radio.record_radio_stream(
                    fake_http, VodClient(), object(),
                    "https://cdn.example/aod/prog_index.m3u8", cert_der, cap_out,
                    duration=30.0, faststart=False, concurrency=2,
                )
            self.assertTrue(full_res["is_vod"])
            self.assertIsNone(full_res["duration_requested"])
            self.assertEqual(full_res["segments_recorded"], 4)
            self.assertEqual(full_res["duration_recorded"], 64.0)
            full_bytes = full_out.read_bytes()
            for p in plains:
                self.assertIn(p, full_bytes)

            self.assertTrue(cap_res["is_vod"])
            self.assertEqual(cap_res["duration_requested"], 30.0)
            self.assertEqual(cap_res["segments_recorded"], 2)
            self.assertEqual(cap_res["duration_recorded"], 32.0)

    def test_record_radio_stream_live_defaults_to_30s_from_live_edge_clear(self) -> None:
        # Unencrypted live stream sliding window without EXT-X-ENDLIST: duration=None defaults to 30s.
        ftyp = _box("ftyp", b"cmfc" + (0).to_bytes(4, "big") + b"iso6cmfc")
        entry_hdr = (
            bytes(6) + (1).to_bytes(2, "big") + bytes(8)
            + (2).to_bytes(2, "big") + (16).to_bytes(2, "big")
            + bytes(4) + (48000 << 16).to_bytes(4, "big")
        )
        mp4a = _box("mp4a", entry_hdr)
        stsd = _fullbox("stsd", 0, 0, (1).to_bytes(4, "big") + mp4a)
        mdhd = _fullbox("mdhd", 0, 0, (0).to_bytes(4, "big") + (0).to_bytes(4, "big") + (48000).to_bytes(4, "big") + (0).to_bytes(4, "big") + bytes(4))
        trak = _box("trak", _box("mdia", mdhd + _box("minf", _box("stbl", stsd))))
        mvhd = _fullbox("mvhd", 0, 0, bytes(8) + (48000).to_bytes(4, "big") + (0).to_bytes(4, "big") + bytes(80))
        clear_init = ftyp + _box("moov", mvhd + trak)
        key_unused = bytes(16)
        iv_unused = bytes(16)
        seg_payloads = {
            f"live{i}.m4s": _build_encrypted_cmaf_segment([f"LIVE_SEG_{i:02d}_CLEAR_0123456789".encode("ascii")], key_unused, iv_unused, i * 16 * 48000)
            for i in range(1, 7)
        }
        poll = 0

        def fake_http(url, body, headers, method="GET"):
            nonlocal poll
            if url.endswith("live.m3u8"):
                poll += 1
                start = poll
                lines = [
                    "#EXTM3U",
                    "#EXT-X-VERSION:7",
                    "#EXT-X-TARGETDURATION:16",
                    f"#EXT-X-MEDIA-SEQUENCE:{start}",
                    '#EXT-X-MAP:URI="init.mp4"',
                ]
                for i in range(start, start + 3):
                    lines.extend(["#EXTINF:16.0,", f"live{i}.m4s"])
                return _resp(200, {}, "\n".join(lines).encode("utf-8"))
            if url.endswith("init.mp4"):
                return _resp(200, {}, clear_init)
            for name, payload in seg_payloads.items():
                if url.endswith(name):
                    return _resp(200, {}, payload)
            return _resp(404, {}, b"")

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "clear_live.m4a"
            res = radio.record_radio_stream(
                fake_http, object(), object(),
                "https://cdn.example/live.m3u8", None, out_file,
                duration=None, key_server_url="", faststart=False, sleep_fn=lambda _s: None,
            )
            self.assertFalse(res["is_vod"])
            self.assertEqual(res["duration_requested"], radio.DEFAULT_RADIO_DURATION)
            self.assertEqual(res["segments_recorded"], 2)
            self.assertEqual(res["duration_recorded"], 32.0)
            self.assertEqual(res["key_uris"], [])

    def test_fetch_station_next_tracks_deduplicates_and_runtime_handles_tracks_station(self) -> None:
        calls = 0

        def next_tracks_http(url, body, headers, method="GET"):
            nonlocal calls
            if "/v1/catalog/cn/stations/ra.985484943" in url:
                doc = {"data": [{
                    "id": "ra.985484943",
                    "type": "stations",
                    "attributes": {
                        "name": "Chill Station",
                        "isLive": False,
                        "kind": "editorial",
                        "playParams": {"format": "tracks", "hasDrm": False, "id": "ra.985484943", "kind": "radioStation"},
                    },
                }]}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if "/v1/me/stations/next-tracks/ra.985484943" in url:
                self.assertEqual(method, "POST")
                calls += 1
                batch = [
                    {"id": "1001", "type": "songs", "attributes": {"name": "Song A", "artistName": "Artist A"}},
                    {"id": "1002", "type": "songs", "attributes": {"name": "Song B", "artistName": "Artist B"}},
                ] if calls == 1 else [
                    {"id": "1002", "type": "songs", "attributes": {"name": "Song B", "artistName": "Artist B"}},
                    {"id": "1003", "type": "songs", "attributes": {"name": "Song C", "artistName": "Artist C"}},
                ]
                return _resp(200, {}, json.dumps({"data": batch}).encode("utf-8"))
            return _resp(404, {}, b"")

        tracks = radio.fetch_station_next_tracks(next_tracks_http, "ra.985484943", "api_tok", "mut_tok", limit=3)
        self.assertEqual([t.adam_id for t in tracks], ["1001", "1002", "1003"])

        calls = 0

        class FakeSession:
            storefront = "143465-1,31"
            user_agent = "Music/6.0 Android/14"

        fake_ctx = {
            "traced_http": next_tracks_http,
            "client": object(),
            "session": FakeSession(),
            "api_token": "dev_tok",
            "media_user_token": "mut_tok",
            "precheck": {"status": "ok"},
            "control_requests": 0,
            "stats": {"media_request_count": 0},
        }
        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(tmp)
            with patch.object(rt, "_prepare_run_context", return_value=fake_ctx), \
                 patch.object(rt, "_run_subscription_precheck", return_value={"status": "ok"}):
                dry = rt.run_radio("ra.985484943", dry_run=True, track_limit=3)
            self.assertEqual(dry["mode"], "dry-run")
            self.assertEqual(dry["station_type"], "tracks")
            self.assertEqual(dry["total"], 3)
            self.assertEqual([t["adam_id"] for t in dry["tracks"]], ["1001", "1002", "1003"])

            calls = 0
            out_dir = Path(tmp) / "station_dl"
            with patch.object(rt, "_prepare_run_context", return_value=fake_ctx), \
                 patch.object(rt, "_run_subscription_precheck", return_value={"status": "ok"}), \
                 patch.object(rt, "_ensure_run_certificate", return_value=(b"\x30\x00", {"source": "cache"})), \
                 patch.object(rt, "_start_lease", return_value=None), \
                 patch.object(rt, "_renew_lease_if_needed", return_value=None), \
                 patch.object(rt, "_stop_lease", return_value=None), \
                 patch.object(rt, "_execute_single_track", side_effect=lambda _ctx, **kw: {
                     "output": str(kw["target"]),
                     "bytes": 1234,
                     "variant": "alac",
                     "key_uri": "skd://x",
                     "metadata_applied": True,
                     "artwork_embedded": False,
                     "lyrics_status": "skipped",
                     "faststart": True,
                 }) as mock_exec:
                res = rt.run_radio("ra.985484943", out=str(out_dir), track_limit=2)
            self.assertEqual(res["mode"], "radio")
            self.assertEqual(res["station_type"], "tracks")
            self.assertEqual(res["succeeded_count"], 2)
            self.assertEqual(res["failed_count"], 0)
            self.assertEqual(mock_exec.call_count, 2)

            summary_line = cli._format_run_summary(res)
            self.assertIn("Chill Station (ra.985484943)", summary_line)
            self.assertIn("2/2 tracks", summary_line)

    def test_cli_radio_defaults_and_new_options(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["radio", "ra.6822043553"])
        self.assertIsNone(args.duration)
        self.assertEqual(args.limit, radio.DEFAULT_RADIO_TRACK_LIMIT)
        self.assertEqual(args.video_quality, "best")

        args2 = parser.parse_args(["radio", "ra.985484943", "--limit", "5", "--concurrency", "2", "--no-lyrics"])
        self.assertEqual(args2.limit, 5)
        self.assertEqual(args2.concurrency, 2)
        self.assertFalse(args2.fetch_lyrics)

    def test_runtime_run_radio_video_episode_dual_track_and_direct_media(self) -> None:
        dual_master = "\n".join([
            "#EXTM3U",
            '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aud-256",NAME="English",DEFAULT=YES,URI="audio/prog.m3u8"',
            '#EXT-X-STREAM-INF:BANDWIDTH=4000000,RESOLUTION=1920x1080,CODECS="avc1.640028,mp4a.40.2",AUDIO="aud-256"',
            "video/1080p.m3u8",
        ])

        def fake_http(url, body, headers, method="GET"):
            if "/v1/catalog/us/stations/ra.700001" in url:
                doc = {"data": [{
                    "id": "ra.700001",
                    "type": "stations",
                    "attributes": {
                        "name": "Video Show",
                        "isLive": False,
                        "kind": "streaming",
                        "mediaKind": "video",
                        "streamingRadioSubType": "Episode",
                        "playParams": {"format": "stream", "hasDrm": True, "id": "ra.700001", "mediaType": 1},
                    },
                }]}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if "/v1/play/assets?" in url:
                doc = {"results": {"assets": [{
                    "url": "https://cdn.example/vid/master.m3u8",
                    "keyServerUrl": "https://play.music.apple.com/v1/hls/streaming-key-delivery",
                    "fairPlayKeyCertificateUrl": "https://s.mzstatic.com/skdtool_2021_certbundle.bin",
                }]}}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if url.endswith("master.m3u8"):
                return _resp(200, {}, dual_master.encode("utf-8"))
            return _resp(404, {}, b"")

        class FakeSession:
            storefront = "143441-1,31"
            user_agent = "Music/6.0 Android/14"

        fake_ctx = {
            "traced_http": fake_http,
            "client": object(),
            "session": FakeSession(),
            "api_token": "dev_tok",
            "media_user_token": "mut_tok",
            "precheck": {"status": "ok"},
            "control_requests": 0,
            "stats": {"media_request_count": 0},
        }
        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(tmp)
            with patch.object(rt, "_prepare_run_context", return_value=fake_ctx), \
                 patch.object(rt, "_run_subscription_precheck", return_value={"status": "ok"}):
                dry = rt.run_radio("https://music.apple.com/us/station/video-show/ra.700001", dry_run=True)
            self.assertEqual(dry["station_type"], "episode")
            self.assertTrue(dry["is_video"])
            self.assertTrue(dry["is_dual_track"])
            self.assertIsNone(dry["duration_requested"])
            self.assertTrue(dry["planned_output"].endswith("Video Show.mp4"))
            self.assertEqual(dry["selected_audio_rendition"]["uri"], "https://cdn.example/vid/audio/prog.m3u8")

    def test_free_station_skips_subscription_precheck_and_legacy_ts_reports_clear_error(self) -> None:
        master_m3u8 = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=281600,CODECS=\"mp4a.40.2\"\nindex_1.m3u8\n"

        def free_http(url, body, headers, method="GET"):
            if "/v1/catalog/jp/stations/ra.978194965" in url:
                doc = {"data": [{
                    "id": "ra.978194965",
                    "type": "stations",
                    "attributes": {
                        "name": "Apple Music 1",
                        "isLive": True,
                        "kind": "streaming",
                        "requiresSubscription": False,
                        "playParams": {"format": "stream", "hasDrm": True, "id": "ra.978194965"},
                    },
                }]}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if "/v1/play/assets?" in url:
                doc = {"results": {"assets": [{
                    "url": "https://cdn.example/master.m3u8",
                    "keyServerUrl": radio.RADIO_FPS_URL,
                    "fairPlayKeyCertificateUrl": "https://s.mzstatic.com/skdtool_2021_certbundle.bin",
                }]}}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            return _resp(200, {}, master_m3u8.encode("utf-8"))

        class FakeSession:
            storefront = "143462-1,31"
            user_agent = "Music/6.0 Android/14"

        fake_ctx = {
            "traced_http": free_http,
            "client": object(),
            "session": FakeSession(),
            "api_token": "dev_tok",
            "media_user_token": "mut_tok",
            "control_requests": 0,
            "stats": {"media_request_count": 0},
        }
        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(tmp)
            with patch.object(rt, "_prepare_run_context", return_value=fake_ctx), \
                 patch.object(rt, "_run_subscription_precheck", side_effect=AssertionError("should not precheck free station")):
                dry = rt.run_radio("ra.978194965", dry_run=True)
            self.assertEqual(dry["precheck"]["state"], "not_required")
            self.assertFalse(dry["station"]["requires_subscription"])

            # Legacy MPEG-TS playlist without EXT-X-MAP gives an explicit error.
            ts_m3u8 = "#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:6.0,\nseg0.ts\n#EXT-X-ENDLIST\n"
            out_file = Path(tmp) / "legacy.mp4"
            with self.assertRaises(radio.MediaError) as ctx_err:
                radio.record_radio_stream(
                    lambda u, b, h, m="GET": _resp(200, {}, ts_m3u8.encode("utf-8")),
                    object(), object(),
                    "https://cdn.example/legacy.m3u8", None, out_file,
                    key_server_url="", faststart=False,
                )
            self.assertIn("MPEG-TS", str(ctx_err.exception))

    def test_geoblocked_nogeo_detection(self) -> None:
        self.assertTrue(
            radio.is_geoblocked_radio_url(
                "https://events.applemusic.com/fps/eu7/vod/ame/20261013/9_396295677/cmaf/nogeo/v1/2000_avc/vod_index.m3u8"
            )
        )
        self.assertFalse(
            radio.is_geoblocked_radio_url(
                "https://events.applemusic.com/fps/eu7/vod/ame/20261013/9_396295677/cmaf/vod/v5/8500_avc/vod_index.m3u8"
            )
        )
        self.assertFalse(radio.is_geoblocked_radio_url("https://itsliveradio.apple.com/bb/aod/nogeo/index.m3u8"))

    def test_cli_run_free_station_dry_run_and_list_variants_skip_precheck(self) -> None:
        master_m3u8 = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=281600,CODECS=\"mp4a.40.2\"\nindex_1.m3u8\n"
        live_pl = "#EXTM3U\n#EXT-X-TARGETDURATION:16\n#EXTINF:16.0,\nseg1.m4s\n#EXTINF:16.0,\nseg2.m4s\n"

        def free_http(url, body, headers, method="GET"):
            if "/v1/catalog/jp/stations/ra.978194965" in url:
                doc = {"data": [{
                    "id": "ra.978194965",
                    "type": "stations",
                    "attributes": {
                        "name": "Apple Music 1",
                        "isLive": True,
                        "kind": "streaming",
                        "requiresSubscription": False,
                        "playParams": {"format": "stream", "hasDrm": True, "id": "ra.978194965"},
                    },
                }]}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if "/v1/play/assets?" in url:
                doc = {"results": {"assets": [{
                    "url": "https://cdn.example/master.m3u8",
                    "keyServerUrl": radio.RADIO_FPS_URL,
                    "fairPlayKeyCertificateUrl": "https://s.mzstatic.com/skdtool_2021_certbundle.bin",
                }]}}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if url.endswith("master.m3u8"):
                return _resp(200, {}, master_m3u8.encode("utf-8"))
            return _resp(200, {}, live_pl.encode("utf-8"))

        class FakeSession:
            storefront = "143462-1,31"
            user_agent = "Music/6.0 Android/14"

        def make_fake_ctx(*_args, **_kwargs):
            return {
                "traced_http": free_http,
                "client": object(),
                "session": FakeSession(),
                "api_token": "dev_tok",
                "media_user_token": "mut_tok",
                "control_requests": 0,
                "stats": {"media_request_count": 0},
            }

        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(tmp)
            for flag, expected_mode in (("--dry-run", "dry-run"), ("--list-variants", "list-variants")):
                out_buf = io.StringIO()
                with patch.object(Runtime, "create", return_value=rt), \
                     patch.object(rt, "_prepare_run_context", side_effect=make_fake_ctx), \
                     patch.object(rt, "_run_subscription_precheck", side_effect=AssertionError("should not precheck free station")), \
                     contextlib.redirect_stdout(out_buf), \
                     contextlib.redirect_stderr(io.StringIO()):
                    rc = cli.main([
                        "run",
                        "https://music.apple.com/jp/station/apple-music-1/ra.978194965",
                        flag,
                        "--state", tmp,
                    ])
                self.assertEqual(rc, 0)
                payload = json.loads(out_buf.getvalue())
                self.assertEqual(payload["mode"], expected_mode)
                self.assertEqual(payload["precheck"]["state"], "not_required")
                self.assertFalse(payload["is_vod"])
                self.assertEqual(payload["duration_requested"], radio.DEFAULT_RADIO_DURATION)

    def test_dual_vod_alignment_with_explicit_duration_and_shared_ckc_cache(self) -> None:
        # Video segments ~5.984s vs audio segments ~6.005s with --duration 12:
        # naive selection takes 3 video segs (17.95s) and 2 audio segs (12.01s), leaving ~6s silence.
        v_segs = tuple(
            radio.RadioMediaSegment(uri=f"https://cdn.example/v/seg{i}.m4s", duration=5.984, key=None, media_sequence=i)
            for i in range(5)
        )
        a_segs = tuple(
            radio.RadioMediaSegment(uri=f"https://cdn.example/a/seg{i}.m4s", duration=6.005, key=None, media_sequence=i)
            for i in range(5)
        )
        v_pl = radio.RadioMediaPlaylist(segments=v_segs, target_duration=6.0, media_sequence=0, endlist=True, playlist_type="VOD")
        a_pl = radio.RadioMediaPlaylist(segments=a_segs, target_duration=6.0, media_sequence=0, endlist=True, playlist_type="VOD")
        v_aligned, a_aligned = radio._align_dual_vod_playlists(v_pl, a_pl, 12.0)
        self.assertEqual(len(v_aligned.segments), 3)
        self.assertEqual(len(a_aligned.segments), 3)

        # Reverse skew (audio slightly shorter than video) also aligns both to 3 segments.
        v_rev, a_rev = radio._align_dual_vod_playlists(a_pl, v_pl, 12.0)
        self.assertEqual(len(v_rev.segments), 3)
        self.assertEqual(len(a_rev.segments), 3)

        # End-to-end record_radio_dual_stream with shared skd:// URI verifies alignment + single CKC POST.
        cert_der, _ = _make_test_cert()
        kid = bytes.fromhex("44444444444444444444444444444444")
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        iv = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
        init_bytes = _build_cmaf_init(kid, iv)
        key_uri = "skd://linear/44444444444444444444444444444444?e=radioEvent"
        v_m3u8 = "\n".join([
            "#EXTM3U", "#EXT-X-VERSION:7", "#EXT-X-TARGETDURATION:6", "#EXT-X-PLAYLIST-TYPE:VOD",
            f'#EXT-X-KEY:METHOD=SAMPLE-AES,URI="{key_uri}",IV=0x{iv.hex()},KEYFORMAT="com.apple.streamingkeydelivery"',
            '#EXT-X-MAP:URI="init.mp4"',
            *(line for i in range(4) for line in ("#EXTINF:5.984,", f"v{i}.m4s")),
            "#EXT-X-ENDLIST",
        ])
        a_m3u8 = "\n".join([
            "#EXTM3U", "#EXT-X-VERSION:7", "#EXT-X-TARGETDURATION:6", "#EXT-X-PLAYLIST-TYPE:VOD",
            f'#EXT-X-KEY:METHOD=SAMPLE-AES,URI="{key_uri}",IV=0x{iv.hex()},KEYFORMAT="com.apple.streamingkeydelivery"',
            '#EXT-X-MAP:URI="init.mp4"',
            *(line for i in range(4) for line in ("#EXTINF:6.005,", f"a{i}.m4s")),
            "#EXT-X-ENDLIST",
        ])
        seg_payloads = {
            f"v{i}.m4s": _build_encrypted_cmaf_segment([f"VID_SEG_{i:02d}_0123456789ABCDEF".encode("ascii")], key, iv, i * 6 * 48000)
            for i in range(4)
        }
        seg_payloads.update({
            f"a{i}.m4s": _build_encrypted_cmaf_segment([f"AUD_SEG_{i:02d}_0123456789ABCDEF".encode("ascii")], key, iv, i * 6 * 48000)
            for i in range(4)
        })

        def dual_http(url, body, headers, method="GET"):
            if url.endswith("video.m3u8"):
                return _resp(200, {}, v_m3u8.encode("utf-8"))
            if url.endswith("audio.m3u8"):
                return _resp(200, {}, a_m3u8.encode("utf-8"))
            if url.endswith("init.mp4"):
                return _resp(200, {}, init_bytes)
            for name, payload in seg_payloads.items():
                if url.endswith(name):
                    return _resp(200, {}, payload)
            return _resp(404, {}, b"")

        real_build_spc = spc_mod.build_spc
        mats_holder: dict[str, spc_mod.SpcMaterials] = {}

        def tracked_build_spc(cd, ku, aid, **kw):
            art = real_build_spc(cd, ku, aid, **kw)
            mats_holder[ku] = art.materials
            return art

        ckc_calls = 0

        class CountingClient:
            def request(self, session, url, body=b"", method="GET", headers=None, *, sign_data=None, sign=True):
                nonlocal ckc_calls
                ckc_calls += 1
                req = json.loads(body.decode("utf-8"))
                m = mats_holder[req["uri"]]
                blob = build_ckc_for_test(
                    r1=m.r1, anti_replay_seed=m.anti_replay_seed, sk=m.sk,
                    content_key=key, content_iv=iv,
                )
                return _resp(200, {}, json.dumps({"status": 0, "license": base64.b64encode(blob).decode("ascii")}).encode("utf-8"))

        def fake_mux(v_path, a_path, out_path, **_kw):
            Path(out_path).write_bytes(Path(v_path).read_bytes() + Path(a_path).read_bytes())

        with tempfile.TemporaryDirectory() as tmp:
            out_mp4 = Path(tmp) / "aligned.mp4"
            with patch.object(spc_mod, "build_spc", side_effect=tracked_build_spc), \
                 patch.object(radio, "mux_av_tracks", side_effect=fake_mux):
                rec = radio.record_radio_dual_stream(
                    dual_http, CountingClient(), object(),
                    "https://cdn.example/v/video.m3u8",
                    "https://cdn.example/a/audio.m3u8",
                    cert_der, out_mp4,
                    duration=12.0, faststart=False, concurrency=2,
                )
            self.assertEqual(rec["video_segments"], 3)
            self.assertEqual(rec["audio_segments"], 3)
            self.assertEqual(rec["duration_requested"], 12.0)
            self.assertEqual(ckc_calls, 1)

    def test_dry_run_is_live_vod_playlist_reports_null_duration_and_segments(self) -> None:
        dual_master = "\n".join([
            "#EXTM3U",
            '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aud-256",NAME="Audio",DEFAULT=YES,URI="audio/vod_index.m3u8"',
            '#EXT-X-STREAM-INF:BANDWIDTH=8500000,RESOLUTION=1920x1080,CODECS="avc1.640028,mp4a.40.2",AUDIO="aud-256"',
            "video/vod_index.m3u8",
        ])
        vod_pl = "\n".join([
            "#EXTM3U",
            "#EXT-X-VERSION:7",
            "#EXT-X-TARGETDURATION:6",
            "#EXT-X-PLAYLIST-TYPE:VOD",
            '#EXT-X-MAP:URI="init.mp4"',
            "#EXTINF:6.0,", "seg0.m4s",
            "#EXTINF:6.0,", "seg1.m4s",
            "#EXTINF:6.0,", "seg2.m4s",
            "#EXT-X-ENDLIST",
        ])

        def vod_live_http(url, body, headers, method="GET"):
            if "/v1/catalog/jp/stations/ra.6828534512" in url:
                doc = {"data": [{
                    "id": "ra.6828534512",
                    "type": "stations",
                    "attributes": {
                        "name": "Apple Music Live Replay",
                        "isLive": True,
                        "kind": "streaming",
                        "mediaKind": "video",
                        "playParams": {"format": "stream", "hasDrm": True, "id": "ra.6828534512", "mediaType": 1},
                    },
                }]}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if "/v1/play/assets?" in url:
                doc = {"results": {"assets": [{
                    "url": "https://events.applemusic.com/vod/master.m3u8",
                    "keyServerUrl": "https://play.music.apple.com/v1/hls/streaming-key-delivery",
                    "fairPlayKeyCertificateUrl": "https://s.mzstatic.com/skdtool_2021_certbundle.bin",
                }]}}
                return _resp(200, {}, json.dumps(doc).encode("utf-8"))
            if url.endswith("master.m3u8"):
                return _resp(200, {}, dual_master.encode("utf-8"))
            if url.endswith("vod_index.m3u8"):
                return _resp(200, {}, vod_pl.encode("utf-8"))
            return _resp(404, {}, b"")

        class FakeSession:
            storefront = "143462-1,31"
            user_agent = "Music/6.0 Android/14"

        fake_ctx = {
            "traced_http": vod_live_http,
            "client": object(),
            "session": FakeSession(),
            "api_token": "dev_tok",
            "media_user_token": "mut_tok",
            "precheck": {"status": "ok"},
            "control_requests": 0,
            "stats": {"media_request_count": 0},
        }
        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(tmp)
            with patch.object(rt, "_prepare_run_context", return_value=fake_ctx), \
                 patch.object(rt, "_run_subscription_precheck", return_value={"status": "ok"}):
                dry_full = rt.run_radio("https://music.apple.com/jp/station/ra.6828534512", dry_run=True)
                dry_cap = rt.run_radio("https://music.apple.com/jp/station/ra.6828534512", duration=12.0, dry_run=True)
            self.assertTrue(dry_full["is_vod"])
            self.assertIsNone(dry_full["duration_requested"])
            self.assertEqual(dry_full["playlist_segments"], 3)
            self.assertEqual(dry_full["playlist_duration_sec"], 18.0)

            self.assertTrue(dry_cap["is_vod"])
            self.assertEqual(dry_cap["duration_requested"], 12.0)

    def test_cli_run_limit_and_run_batch_accepts_duration_and_stations(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args([
            "run",
            "https://music.apple.com/jp/station/ra.978194965",
            "https://music.apple.com/jp/station/ra.985484943",
            "--duration", "10",
            "--limit", "4",
        ])
        self.assertEqual(args.duration, 10.0)
        self.assertEqual(args.limit, 4)

        fake_ctx = {
            "normalized_source": "subplayback",
            "precheck": None,
            "control_requests": [],
            "stats": {"media_request_count": 0},
        }
        seen_calls: list[dict] = []

        def fake_run_radio(url, **kw):
            seen_calls.append({"url": url, **kw})
            return {
                "mode": "radio",
                "station_type": "live",
                "station_id": "ra.978194965",
                "station_name": "Apple Music 1",
                "output": str(Path(kw["out"]) / "Apple Music 1.m4a"),
                "bytes": 1000,
                "variant": "256k",
                "key_uris": ["skd://k1"],
                "metadata_applied": True,
                "artwork_embedded": False,
                "faststart": True,
                "control_requests": [{"method": "GET", "host": "amp-api.music.apple.com", "path": "/v1/catalog/jp/stations/ra.978194965", "status": 200}],
                "media_request_count": 3,
                "fps_cert": {"source": "cache"},
            }

        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(tmp)
            out_dir = Path(tmp) / "batch_out"
            with patch.object(rt, "_prepare_run_context", return_value=fake_ctx), \
                 patch.object(rt, "_run_subscription_precheck", side_effect=AssertionError("all-station batch skips batch precheck")), \
                 patch.object(rt, "_ensure_run_certificate", side_effect=AssertionError("all-station batch skips batch cert")), \
                 patch.object(rt, "_stop_lease", return_value=None), \
                 patch.object(rt, "run_radio", side_effect=fake_run_radio):
                summary = rt.run_batch(
                    [
                        "https://music.apple.com/jp/station/ra.978194965",
                        "https://music.apple.com/jp/station/ra.6822043553",
                    ],
                    out=str(out_dir),
                    duration=10.0,
                    track_limit=4,
                )
            self.assertEqual(summary["mode"], "batch")
            self.assertEqual(summary["total"], 2)
            self.assertEqual(summary["succeeded_count"], 2)
            self.assertEqual(summary["failed_count"], 0)
            self.assertEqual(len(seen_calls), 2)
            self.assertEqual(seen_calls[0]["duration"], 10.0)
            self.assertEqual(seen_calls[0]["track_limit"], 4)

    def test_cli_radio_lyrics_flag_overrides_config_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "hiro.toml"
            cfg_path.write_text("[radio]\nlyrics = false\n", encoding="utf-8")
            cfg = config_mod.load_config(cfg_path)
            parser = cli.build_parser(config=cfg)

            args_default = parser.parse_args(["radio", "ra.985484943"])
            self.assertFalse(args_default.fetch_lyrics)

            args_override = parser.parse_args(["radio", "ra.985484943", "--lyrics"])
            self.assertTrue(args_override.fetch_lyrics)

            args_explicit_no = parser.parse_args(["radio", "ra.985484943", "--no-lyrics"])
            self.assertFalse(args_explicit_no.fetch_lyrics)

            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx_err:
                    parser.parse_args(["radio", "ra.985484943", "--lyrics", "--no-lyrics"])
            self.assertEqual(ctx_err.exception.code, 2)


if __name__ == "__main__":
    unittest.main()