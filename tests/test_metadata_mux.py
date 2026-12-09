from __future__ import annotations

import base64
import datetime
import json
import plistlib
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from hiro import spc as spc_mod
from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from tests._fixtures_ckc import build_ckc_for_test, with_fixed_spc
from hiro.errors import ConfigError, FpsError
from hiro.identity import build_identity
from hiro.live import (
    CatalogTrack,
    extract_dispatch_metadata,
    fetch_amp_catalog_tracks,
    fetch_amp_lyrics,
    fetch_amp_song_metadata,
    fetch_artwork,
    format_artwork_url,
    parse_ttml_lyrics,
    resolve_song_metadata,
    select_variant,
)
from hiro.media import (
    IMAGE_TYPE_JPEG,
    IMAGE_TYPE_PNG,
    TrackMetadata,
    _pack_box,
    detect_image_type,
    list_top_level_boxes,
)
from hiro.media_pipeline import finalize_m4a_file
from tests._fixtures_mp4 import build_box, build_init, build_segment, is_faststart, read_mp4_metadata, remux_mp4_bytes
from hiro.runtime import Runtime
from hiro.urls import (
    DEFAULT_NAME_TEMPLATE,
    SUPPORTED_QUALITIES,
    format_track_filename,
    sanitize_filename,
    validate_name_template,
    validate_quality,
)

SPCK = bytes(range(1, 17))
SEED = 19
CONTENT_KEY = bytes(range(16, 32))
CONTENT_IV = bytes(range(32, 48))
FAKE_JPEG = b'\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9'
FAKE_PNG = b'\x89PNG\r\n\x1a\n' + b'\x00\x00\x00\rIHDR' + b'\x00' * 17


def _make_cert() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'w5-test')])
    now = datetime.datetime(2024, 1, 1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(2)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


TEST_CERT = _make_cert()


class _FakeResp:
    def __init__(self, status: int, body: bytes = b'', headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}

    def text(self) -> str:
        return self.body.decode('utf-8', 'replace')

    def json(self):
        return json.loads(self.text())


class _FakeHttp:
    def __init__(self, handler):
        self.handler = handler

    def request(self, method: str, url: str, headers=None, body=None):
        return self.handler(url, body or b'', headers or {}, method)

    def get(self, url: str, **kwargs):
        return self.request('GET', url, **kwargs)


class QualityValidationTests(unittest.TestCase):
    def test_valid_qualities_and_normalization(self) -> None:
        for q in SUPPORTED_QUALITIES:
            self.assertEqual(validate_quality(q), q)
        self.assertEqual(validate_quality(' ALAC '), 'alac')
        self.assertEqual(validate_quality('Hi-Res'), 'hi-res')

    def test_invalid_quality_raises_clear_config_error(self) -> None:
        for bad in ('flac', 'mp3', '320k', '', '   ', None):
            with self.assertRaises(ConfigError) as ctx:
                validate_quality(bad)  # type: ignore[arg-type]
            msg = str(ctx.exception)
            self.assertIn('alac', msg)
            self.assertIn('hi-res', msg)

    def test_select_variant_rejects_invalid_quality_before_http(self) -> None:
        called = []
        def fake_http(*args):
            called.append(args)
            return _FakeResp(200, b'')
        with self.assertRaises(ConfigError):
            select_variant(fake_http, 'https://cdn.example/master.m3u8', 'ogg')
        self.assertEqual(called, [])

    def test_runtime_run_and_batch_reject_invalid_quality_before_state_or_network(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            called = []
            rt = Runtime.create(Path(tmp) / 'empty_state', http=_FakeHttp(lambda *a: called.append(a)))
            with self.assertRaises(ConfigError):
                rt.run('https://music.apple.com/jp/song/123', quality='flac')
            with self.assertRaises(ConfigError):
                rt.run_batch(['https://music.apple.com/jp/song/123'], quality='wav')
            self.assertEqual(called, [])


class NameTemplateTests(unittest.TestCase):
    def test_default_template_and_fallbacks(self) -> None:
        self.assertEqual(DEFAULT_NAME_TEMPLATE, '{disc}-{track:02d} {title}')
        zero_filled = CatalogTrack(adam_id='101', title='Song A', artist='Artist X', track_number=3, disc_number=1)
        self.assertEqual(format_track_filename(zero_filled), '1-03 Song A.m4a')
        default_disc = CatalogTrack(adam_id='105', title='Song B', track_number=7)
        self.assertEqual(format_track_filename(default_disc), '1-07 Song B.m4a')
        title_only = CatalogTrack(adam_id='102', title='Only Title')
        self.assertEqual(format_track_filename(title_only), 'Only Title.m4a')
        artist_only = CatalogTrack(adam_id='103', artist='Solo Artist')
        self.assertEqual(format_track_filename(artist_only), '103.m4a')
        empty = CatalogTrack(adam_id='104')
        self.assertEqual(format_track_filename(empty), '104.m4a')

    def test_legacy_artist_title_template_still_supported(self) -> None:
        full = CatalogTrack(adam_id='101', title='Song A', artist='Artist X')
        self.assertEqual(
            format_track_filename(full, template='{artist} - {title}'),
            'Artist X - Song A.m4a',
        )

    def test_custom_template_with_format_spec_and_sanitization(self) -> None:
        track = CatalogTrack(
            adam_id='201',
            title='A/B: C*D? "Live"',
            artist='Band <1>',
            album='Best Album',
            track_number=3,
            disc_number=1,
            release_date='2026-11-28',
        )
        name = format_track_filename(track, template='{track:02d} - {artist} - {title} ({year})')
        self.assertEqual(name, '03 - Band _1_ - A_B_ C_D_ _Live_ (2026).m4a')
        missing_num = CatalogTrack(adam_id='202', title='Bonus', artist='Band')
        self.assertEqual(
            format_track_filename(missing_num, template='{track:02d} - {title}'),
            '00 - Bonus.m4a',
        )

    def test_windows_reserved_and_invalid_templates(self) -> None:
        self.assertEqual(sanitize_filename('CON'), 'CON_')
        self.assertEqual(sanitize_filename('nul... '), 'nul_')
        with self.assertRaises(ConfigError):
            validate_name_template('../{title}')
        with self.assertRaises(ConfigError):
            validate_name_template('{artist}/{title}')
        with self.assertRaises(ConfigError):
            validate_name_template('{unknown_field}')
        with self.assertRaises(ConfigError):
            validate_name_template('')


class ArtworkAndLyricsHelperTests(unittest.TestCase):
    def test_format_artwork_url_templates(self) -> None:
        tmpl = 'https://is1-ssl.mzstatic.com/image/thumb/x/{w}x{h}bb.{f}'
        self.assertEqual(
            format_artwork_url(tmpl, size=600, max_width=3000, max_height=3000),
            'https://is1-ssl.mzstatic.com/image/thumb/x/600x600bb.jpg',
        )
        self.assertEqual(
            format_artwork_url(tmpl, size=1200, max_width=500, max_height=500),
            'https://is1-ssl.mzstatic.com/image/thumb/x/500x500bb.jpg',
        )
        lookup_url = 'https://is1-ssl.mzstatic.com/image/thumb/x/100x100bb.jpg'
        self.assertEqual(
            format_artwork_url(lookup_url, size=600),
            'https://is1-ssl.mzstatic.com/image/thumb/x/600x600bb.jpg',
        )

    def test_fetch_artwork_detects_jpeg_and_png(self) -> None:
        self.assertEqual(detect_image_type(FAKE_JPEG), IMAGE_TYPE_JPEG)
        self.assertEqual(detect_image_type(FAKE_PNG), IMAGE_TYPE_PNG)
        got = fetch_artwork(lambda u, b, h, m: _FakeResp(200, FAKE_JPEG, {'Content-Type': 'image/jpeg'}), 'https://img/{w}x{h}.jpg')
        self.assertEqual(got, (FAKE_JPEG, 'image/jpeg'))
        got_png = fetch_artwork(lambda u, b, h, m: _FakeResp(200, FAKE_PNG), 'https://img/{w}x{h}.png')
        self.assertEqual(got_png, (FAKE_PNG, 'image/png'))
        self.assertIsNone(fetch_artwork(lambda u, b, h, m: _FakeResp(404, b'no'), 'https://img/{w}x{h}.jpg'))

    def test_parse_ttml_lyrics_and_fetch_amp_lyrics(self) -> None:
        ttml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<tt xmlns="http://www.w3.org/ns/ttml"><body>'
            '<div><p begin="00:01.000" end="00:03.000">Line 1<br/>Line 1b</p>'
            '<p begin="00:04.000" end="00:06.000"><span>Line 2</span></p></div>'
            '<div><p begin="00:07.000" end="00:09.000">Chorus</p></div>'
            '</body></tt>'
        )
        self.assertEqual(parse_ttml_lyrics(ttml), 'Line 1\nLine 1b\nLine 2\n\nChorus')
        payload = json.dumps({'data': [{'id': '1', 'type': 'lyrics', 'attributes': {'ttml': ttml}}]}).encode()
        seen_headers = {}
        def fake_http(url, body, headers, method):
            seen_headers.update(headers)
            return _FakeResp(200, payload)
        res = fetch_amp_lyrics(fake_http, '6833400794', 'jp', 'dev-jwt', 'mut-token')
        self.assertIsNotNone(res)
        self.assertEqual(res['plain'], 'Line 1\nLine 1b\nLine 2\n\nChorus')
        self.assertEqual(seen_headers['Media-User-Token'], 'mut-token')
        with self.assertRaises(FpsError):
            fetch_amp_lyrics(lambda *a: _FakeResp(401, b'denied'), '1', 'jp', 'dev', 'mut')
        self.assertIsNone(fetch_amp_lyrics(lambda *a: _FakeResp(404, b'{}'), '1', 'jp', 'dev', 'mut'))

    def test_extract_dispatch_and_song_catalog_metadata(self) -> None:
        doc = {'songList': [{'songId': 77, 'metadata': {'itemName': 'Title D', 'artistName': 'Artist D', 'playlistName': 'Album D', 'trackNumber': 2, 'trackCount': 10, 'year': 2025}}]}
        dm = extract_dispatch_metadata(doc, '77')
        self.assertIsNotNone(dm)
        self.assertEqual(dm.title, 'Title D')
        self.assertEqual(dm.artist, 'Artist D')
        self.assertEqual(dm.year, '2025')
        amp_song = {'data': [{'id': '77', 'type': 'songs', 'attributes': {'name': 'Amp Song', 'artistName': 'Amp Artist', 'albumName': 'Amp Album', 'albumArtistName': 'Amp AA', 'trackNumber': 1, 'discNumber': 1, 'releaseDate': '2026-11-28', 'genreNames': ['Anime'], 'composerName': 'Comp', 'hasLyrics': True, 'artwork': {'url': 'https://img/{w}x{h}bb.jpg', 'width': 3000, 'height': 3000}}}]}
        track = fetch_amp_song_metadata(lambda *a: _FakeResp(200, json.dumps(amp_song).encode()), '77', 'jp', 'dev')
        self.assertEqual(track.artist, 'Amp Artist')
        self.assertEqual(track.album, 'Amp Album')
        self.assertEqual(track.year, '2026')
        self.assertTrue(track.has_lyrics)


class Mp4TaggingAndFaststartTests(unittest.TestCase):
    def _build_non_faststart_mp4(self, sample_payload: bytes, *, use_co64: bool = False) -> bytes:
        ftyp = _pack_box(b'ftyp', b'M4A ' + (0).to_bytes(4, 'big') + b'M4A mp42isom')
        mdat = _pack_box(b'mdat', sample_payload)
        chunk_offset = len(ftyp) + 8
        if use_co64:
            table = _pack_box(b'co64', b'\x00\x00\x00\x00' + (1).to_bytes(4, 'big') + chunk_offset.to_bytes(8, 'big'))
        else:
            table = _pack_box(b'stco', b'\x00\x00\x00\x00' + (1).to_bytes(4, 'big') + chunk_offset.to_bytes(4, 'big'))
        stbl = _pack_box(b'stbl', table)
        moov = _pack_box(b'moov', _pack_box(b'trak', _pack_box(b'mdia', _pack_box(b'minf', stbl))))
        return ftyp + mdat + moov

    def test_faststart_moves_moov_before_mdat_and_updates_stco_and_co64(self) -> None:
        payload = b'SAMPLE-AUDIO-BYTES-0123456789'
        for use_co64 in (False, True):
            raw = self._build_non_faststart_mp4(payload, use_co64=use_co64)
            self.assertFalse(is_faststart(raw))
            meta = TrackMetadata(
                title='アンバランス', artist='初星学園', album='アンバランス - Single',
                album_artist='初星学園', track_number=1, track_total=2,
                disc_number=1, disc_total=1, release_date='2026-11-28',
                genre='アニメ', composer='MONJOE', lyrics='Line A\nLine B',
                artwork=FAKE_JPEG, artwork_mime='image/jpeg',
            )
            remuxed = remux_mp4_bytes(raw, metadata=meta, faststart=True)
            self.assertTrue(is_faststart(remuxed))
            boxes = [b[0] for b in list_top_level_boxes(remuxed)]
            self.assertEqual(boxes, ['ftyp', 'moov', 'mdat'])
            tags = read_mp4_metadata(remuxed)
            self.assertEqual(tags['title'], 'アンバランス')
            self.assertEqual(tags['artist'], '初星学園')
            self.assertEqual(tags['album'], 'アンバランス - Single')
            self.assertEqual(tags['year'], '2026-11-28')
            self.assertEqual(tags['track_number'], 1)
            self.assertEqual(tags['track_total'], 2)
            self.assertEqual(tags['disc_number'], 1)
            self.assertEqual(tags['lyrics'], 'Line A\nLine B')
            self.assertEqual(tags['artwork_bytes'], len(FAKE_JPEG))
            self.assertEqual(tags['artwork_type'], 'jpeg')
            # Verify patched stco/co64 points exactly to payload inside moved mdat
            box_name = b'co64' if use_co64 else b'stco'
            idx = remuxed.index(box_name)
            off_bytes = remuxed[idx + 12:idx + (20 if use_co64 else 16)]
            patched_offset = int.from_bytes(off_bytes, 'big')
            self.assertEqual(remuxed[patched_offset:patched_offset + len(payload)], payload)

    def test_streaming_finalize_m4a_file_patches_tfhd_and_mfra(self) -> None:
        ftyp = _pack_box(b'ftyp', b'iso6' + (0).to_bytes(4, 'big') + b'iso6mp41')
        moov = _pack_box(b'moov', _pack_box(b'mvhd', bytes(100)))
        moof_start_orig = len(ftyp) + len(moov)
        tfhd_payload = bytes([0, 0x00, 0x00, 0x01]) + (1).to_bytes(4, 'big') + moof_start_orig.to_bytes(8, 'big')
        moof = _pack_box(b'moof', _pack_box(b'traf', _pack_box(b'tfhd', tfhd_payload)))
        mdat = _pack_box(b'mdat', b'DECRYPTED-FRAME')
        tfra_payload = (
            bytes([0, 0, 0, 0])
            + (1).to_bytes(4, 'big')
            + (0).to_bytes(4, 'big')
            + (1).to_bytes(4, 'big')
            + (0).to_bytes(4, 'big')
            + moof_start_orig.to_bytes(4, 'big')
            + bytes([1, 1, 1])
        )
        mfra = _pack_box(b'mfra', _pack_box(b'tfra', tfra_payload))
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'frag.m4a'
            target.write_bytes(ftyp + moov + moof + mdat + mfra)
            meta = TrackMetadata(title='Frag Song', artist='Frag Artist', artwork=FAKE_PNG)
            finalize_m4a_file(target, metadata=meta, faststart=True)
            data = target.read_bytes()
            self.assertTrue(is_faststart(target))
            top = list_top_level_boxes(target)
            moof_entry = [b for b in top if b[0] == 'moof'][0]
            new_moof_start = moof_entry[1]
            self.assertGreater(new_moof_start, moof_start_orig)
            tfhd_idx = data.index(b'tfhd')
            tfhd_base = int.from_bytes(data[tfhd_idx + 12:tfhd_idx + 20], 'big')
            self.assertEqual(tfhd_base, new_moof_start)
            tfra_idx = data.index(b'tfra')
            tfra_moof_off = int.from_bytes(data[tfra_idx + 24:tfra_idx + 28], 'big')
            self.assertEqual(tfra_moof_off, new_moof_start)
            tags = read_mp4_metadata(target)
            self.assertEqual(tags['title'], 'Frag Song')
            self.assertEqual(tags['artwork_type'], 'png')

    def test_ffprobe_reads_tags_cover_and_faststart_on_real_aac_m4a(self) -> None:
        ffmpeg = shutil.which('ffmpeg')
        ffprobe = shutil.which('ffprobe')
        if not ffmpeg or not ffprobe:
            self.skipTest('ffmpeg/ffprobe not available')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Create a tiny valid JPEG cover via ffmpeg and two real AAC M4A files (non-faststart + fragmented)
            cover_path = root / 'cover.jpg'
            subprocess.run(
                [ffmpeg, '-y', '-f', 'lavfi', '-i', 'color=c=blue:s=64x64', '-frames:v', '1', str(cover_path)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            cover_bytes = cover_path.read_bytes()
            meta = TrackMetadata(
                title='Test Title 测试', artist='Test Artist 艺人', album='Test Album 专辑',
                album_artist='Test Album Artist', track_number=2, track_total=8,
                disc_number=1, disc_total=2, release_date='2026-11-28',
                genre='Electronic', composer='Composer X', lyrics='First line\nSecond line',
                artwork=cover_bytes, artwork_mime='image/jpeg',
            )
            plain_m4a = root / 'plain.m4a'
            subprocess.run(
                [ffmpeg, '-y', '-f', 'lavfi', '-i', 'anullsrc=r=44100:cl=stereo', '-t', '0.5', '-c:a', 'aac', str(plain_m4a)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            self.assertFalse(is_faststart(plain_m4a))
            finalize_m4a_file(plain_m4a, metadata=meta, faststart=True)
            self.assertTrue(is_faststart(plain_m4a))
            proc = subprocess.run(
                [ffprobe, '-v', 'error', '-show_format', '-show_streams', '-of', 'json', str(plain_m4a)],
                capture_output=True, text=True, encoding='utf-8', check=True,
            )
            info = json.loads(proc.stdout)
            tags = info['format']['tags']
            self.assertEqual(tags['title'], 'Test Title 测试')
            self.assertEqual(tags['artist'], 'Test Artist 艺人')
            self.assertEqual(tags['album'], 'Test Album 专辑')
            self.assertEqual(tags['date'], '2026-11-28')
            self.assertEqual(tags['track'], '2/8')
            self.assertEqual(tags['disc'], '1/2')
            self.assertEqual(tags['lyrics'], 'First line\nSecond line')
            video_streams = [s for s in info['streams'] if s.get('codec_type') == 'video']
            self.assertEqual(len(video_streams), 1)
            self.assertEqual(video_streams[0]['codec_name'], 'mjpeg')

            # Also validate fragmented fMP4 (moov + moof/mdat) tagging and faststart
            frag_m4a = root / 'frag_real.m4a'
            subprocess.run(
                [ffmpeg, '-y', '-f', 'lavfi', '-i', 'anullsrc=r=44100:cl=stereo', '-t', '0.5', '-c:a', 'aac',
                 '-movflags', 'frag_keyframe+empty_moov', str(frag_m4a)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            finalize_m4a_file(frag_m4a, metadata=meta, faststart=True)
            self.assertTrue(is_faststart(frag_m4a))
            proc2 = subprocess.run(
                [ffprobe, '-v', 'error', '-show_format', '-show_streams', '-of', 'json', str(frag_m4a)],
                capture_output=True, text=True, encoding='utf-8', check=True,
            )
            info2 = json.loads(proc2.stdout)
            self.assertEqual(info2['format']['tags']['title'], 'Test Title 测试')
            self.assertEqual(info2['format']['tags']['artist'], 'Test Artist 艺人')
            self.assertTrue(any(s.get('codec_type') == 'video' for s in info2['streams']))


class _FakeSap:
    def sign(self, body: bytes) -> bytes:
        return b'SIG'


class _TestRuntime(Runtime):
    def open_sap(self, client, platform: str = 'android'):
        return _FakeSap()


class RuntimeMetadataMuxIntegrationTests(unittest.TestCase):
    def _make_runtime(self, root: Path, handler) -> Runtime:
        state = root / 'state'
        state.mkdir(parents=True, exist_ok=True)
        ident = build_identity('4b83c5e60a33f2d6')
        profile = DeviceProfile(
            android_id=ident.android_id, guid=ident.guid,
            state=StateBody(
                profile=PROFILE_STORE, profile_data=bytes(60),
                secondary=bytes(272), encrypted_seed=bytes(32), extra_data=bytes(8),
            ),
        )
        (state / 'device.json').write_text(json.dumps(profile.to_dict()), encoding='utf-8')
        (state / 'store.json').write_text(json.dumps({
            'guid': profile.guid, 'user_agent': 'HiroTest/1.0', 'machine_id': 'MID',
            'storefront': '143462-1,31', 'cookies': [],
            'account': {'dsPersonId': '998877', 'passwordToken': 'tok'},
        }), encoding='utf-8')
        (state / 'fps_cert.der').write_bytes(TEST_CERT)
        return _TestRuntime.create(state, http=_FakeHttp(handler), clock=lambda: 1700000000.0, user_agent='HiroTest/1.0', store_state=state)

    @with_fixed_spc(SPCK, SEED)
    def test_album_downloads_embed_tags_cached_artwork_name_template_and_lyrics_fallback(self) -> None:
        init_bytes = build_init()
        samples = [bytes((i * 3) & 0xFF for i in range(48))]
        segment = build_segment(samples, CONTENT_KEY)
        master = '#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1200000,CODECS="alac",AUDIO="audio-alac-stereo-44100-16"\nv.m3u8\n'
        media = '#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://amp.example/k1"\nseg1.m4s\n'
        artwork_fetches = 0

        def handler(url, body, headers, method):
            nonlocal artwork_fetches
            if method == 'GET' and url.rstrip('/').endswith('music.apple.com'):
                return _FakeResp(200, b'<script src="/assets/index~x.js"></script>')
            if 'index~x.js' in url:
                return _FakeResp(200, b'var t="eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJhbXAifQ.c2ln";')
            if '/v1/catalog/jp/albums/9001' in url:
                payload = {'data': [{'id': '9001', 'type': 'albums', 'attributes': {'name': 'Demo Single', 'artistName': 'Hatsuboshi', 'releaseDate': '2026-11-28', 'trackCount': 2, 'artwork': {'url': 'https://img.example/cover/{w}x{h}bb.jpg', 'width': 3000, 'height': 3000}}, 'relationships': {'tracks': {'data': [{'id': '7001', 'type': 'songs', 'attributes': {'name': 'Unbalance', 'artistName': 'Hatsuboshi', 'trackNumber': 1, 'discNumber': 1, 'hasLyrics': True}}, {'id': '7002', 'type': 'songs', 'attributes': {'name': 'Unbalance', 'artistName': 'Hatsuboshi', 'trackNumber': 2, 'discNumber': 1, 'hasLyrics': False}}]}}}]}
                return _FakeResp(200, json.dumps(payload).encode())
            if url == 'https://img.example/cover/3000x3000bb.jpg':
                artwork_fetches += 1
                return _FakeResp(200, FAKE_JPEG, {'Content-Type': 'image/jpeg'})
            if '/lyrics' in url:
                ttml = '<tt xmlns="http://www.w3.org/ns/ttml"><body><div><p>Hello Lyrics</p></div></body></tt>'
                return _FakeResp(200, json.dumps({'data': [{'attributes': {'ttml': ttml}}]}).encode())
            if url.endswith('/subPlaybackDispatch'):
                req = plistlib.loads(body)
                aid = str(req['salableAdamId'])
                return _FakeResp(200, plistlib.dumps({'status': 0, 'songList': [{'songId': int(aid), 'mp-hls-playlist-url': f'https://cdn.example/{aid}/master.m3u8'}]}))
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
            return _FakeResp(404)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rt = self._make_runtime(root, handler)
            out_dir = root / 'album'
            summary = rt.run(
                'https://music.apple.com/jp/album/demo/9001',
                'alac', str(out_dir),
                name_template='{artist} - {title}',
            )
            self.assertEqual(summary['succeeded_count'], 2)
            # Artwork cached once across both tracks in the album
            self.assertEqual(artwork_fetches, 1)
            # Duplicate title deduped with ({adam_id})
            f1 = out_dir / 'Hatsuboshi - Unbalance.m4a'
            f2 = out_dir / 'Hatsuboshi - Unbalance (7002).m4a'
            self.assertTrue(f1.is_file())
            self.assertTrue(f2.is_file())
            self.assertTrue(is_faststart(f1))
            tags1 = read_mp4_metadata(f1)
            self.assertEqual(tags1['title'], 'Unbalance')
            self.assertEqual(tags1['artist'], 'Hatsuboshi')
            self.assertEqual(tags1['album'], 'Demo Single')
            self.assertEqual(tags1['track_number'], 1)
            self.assertEqual(tags1['track_total'], 2)
            self.assertEqual(tags1['year'], '2026-11-28')
            self.assertEqual(tags1['artwork_bytes'], len(FAKE_JPEG))
            self.assertIn('skipped: requires Media-User-Token', summary['succeeded'][0]['lyrics_status'])

            # With explicit media_user_token + custom template, lyrics embed cleanly
            out_dir2 = root / 'album_lyrics'
            summary2 = rt.run(
                'https://music.apple.com/jp/album/demo/9001',
                'alac', str(out_dir2), tracks='1',
                name_template='{track:02d} - {artist} - {title}',
                media_user_token='valid-mut',
            )
            f_lyr = out_dir2 / '01 - Hatsuboshi - Unbalance.m4a'
            self.assertTrue(f_lyr.is_file())
            self.assertEqual(summary2['succeeded'][0]['lyrics_status'], 'embedded')
            self.assertEqual(read_mp4_metadata(f_lyr)['lyrics'], 'Hello Lyrics')


if __name__ == '__main__':
    unittest.main()