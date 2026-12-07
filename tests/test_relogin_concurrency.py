from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from hiro import cli
from hiro.errors import ConfigError, FpsError, NetError, PlaylistError
from hiro.identity import build_identity
from hiro.m3u8 import KeyInfo, MediaPart, MediaPlaylist
from tests._fixtures_mp4 import build_init, build_segment
from hiro.media_pipeline import (
    DEFAULT_CONCURRENCY,
    download_and_decrypt_segments,
    part_path_for,
    validate_concurrency,
)
from hiro.net import Clock, Response
from hiro.runtime import Runtime
from hiro.session import (
    classify_session_failure,
    format_session_expired_guidance,
    inspect_relogin_readiness,
    write_run_session,
)

from tests.test_device_admin import _create_hiro_device_dir


class _DummyKeyMaterial:
    def __init__(self, key: bytes, iv: bytes, key_uri: str = 'skd://k1') -> None:
        self.key = key
        self.iv = iv
        self.key_uri = key_uri


class _FakeStoreClient:
    def __init__(self, http_fn) -> None:
        self.http = http_fn
        self.sap = None

    def request(self, session, url, body=b'', method='POST', headers=None):
        return self.http(url, body, headers or {}, method)


def _make_store_session_dict(*, password_token: str = 'PT-EXPIRED-SAMPLE') -> dict:
    return {
        'dsid': '9876543210',
        'passwordToken': password_token,
        'storefront': '143441-1,31',
        'userAgent': 'TestAgent/1.0',
        'guid': build_identity('0123456789abcdef').guid,
        'machine_id': 'SAMPLE-MID',
        'cookies': [
            {
                'name': 'mz_at0-9876543210',
                'value': 'COOKIE-SAMPLE',
                'domain': '.example.com',
                'path': '/',
                'expires': 4102444800.0,
            }
        ],
    }


def _make_synthetic_ranged_media(num_parts: int = 12, *, rotate_keys: bool = True):
    key1 = bytes(range(16))
    iv1 = bytes(range(16, 32))
    key2 = bytes(range(32, 48))
    iv2 = bytes(range(48, 64))
    init = build_init()
    blob = bytearray(init)
    parts: list[MediaPart] = []
    k1 = KeyInfo(method='SAMPLE-AES', uri='skd://key-1', keyformat='com.example.skd')
    k2 = KeyInfo(method='SAMPLE-AES', uri='skd://key-2', keyformat='com.example.skd')
    for idx in range(num_parts):
        use_second = rotate_keys and (idx % 2 == 1)
        seg_key, seg_iv = (key2, iv2) if use_second else (key1, iv1)
        samples = [
            bytes([(idx * 17 + j) % 251 for j in range(32)]),
            bytes([(idx * 31 + j + 7) % 251 for j in range(24)]),
        ]
        seg_bytes = build_segment(samples, seg_key, seg_iv)
        offset = len(blob)
        blob += seg_bytes
        parts.append(
            MediaPart(
                uri='track.mp4',
                offset=offset,
                length=len(seg_bytes),
                key=k2 if use_second else k1,
            )
        )
    media = MediaPlaylist(
        key=k1,
        map_uri='track.mp4',
        map_range=f'{len(init)}@0',
        segments=tuple(p.uri for p in parts),
        parts=tuple(parts),
    )
    keys_by_uri = {
        'skd://key-1': _DummyKeyMaterial(key1, iv1, 'skd://key-1'),
        'skd://key-2': _DummyKeyMaterial(key2, iv2, 'skd://key-2'),
    }
    return bytes(blob), media, key1, iv1, keys_by_uri


def _parse_range_header(headers: dict) -> tuple[int, int] | None:
    for k, v in (headers or {}).items():
        if k.lower() == 'range' and str(v).startswith('bytes='):
            span = str(v)[6:]
            start_s, end_s = span.split('-', 1)
            return int(start_s), int(end_s)
    return None


class ConcurrencyValidationAndDownloadTests(unittest.TestCase):
    def test_validate_concurrency_bounds(self) -> None:
        self.assertEqual(DEFAULT_CONCURRENCY, 4)
        for valid in (1, 2, 4, 8):
            self.assertEqual(validate_concurrency(valid), valid)
        for bad in (0, -1, 9, 16, True, False, '4'):
            with self.assertRaises(ConfigError):
                validate_concurrency(bad)

    def test_concurrent_download_matches_serial_sha256_with_key_rotation(self) -> None:
        blob, media, key1, iv1, keys_by_uri = _make_synthetic_ranged_media(12, rotate_keys=True)

        def http_fn(url, body, headers, method='GET'):
            rng = _parse_range_header(headers)
            if rng is None:
                return Response(200, {}, blob, url)
            s, e = rng
            return Response(206, {}, blob[s:e + 1], url)

        with tempfile.TemporaryDirectory() as tmp:
            serial_out = Path(tmp) / 'serial.m4a'
            conc4_out = Path(tmp) / 'conc4.m4a'
            conc8_out = Path(tmp) / 'conc8.m4a'

            download_and_decrypt_segments(
                http_fn, media, key1, iv1, 'https://cdn.example/base/', serial_out,
                keys_by_uri=keys_by_uri, concurrency=1, segment_backoff=0.0,
            )
            download_and_decrypt_segments(
                http_fn, media, key1, iv1, 'https://cdn.example/base/', conc4_out,
                keys_by_uri=keys_by_uri, concurrency=4, segment_backoff=0.0,
            )
            download_and_decrypt_segments(
                http_fn, media, key1, iv1, 'https://cdn.example/base/', conc8_out,
                keys_by_uri=keys_by_uri, concurrency=8, segment_backoff=0.0,
            )

            h_serial = hashlib.sha256(serial_out.read_bytes()).hexdigest()
            h_c4 = hashlib.sha256(conc4_out.read_bytes()).hexdigest()
            h_c8 = hashlib.sha256(conc8_out.read_bytes()).hexdigest()
            self.assertEqual(h_c4, h_serial)
            self.assertEqual(h_c8, h_serial)
            self.assertFalse(part_path_for(conc4_out).exists())
            self.assertFalse(part_path_for(conc8_out).exists())

    def test_out_of_order_arrival_reassembles_strictly_by_index_and_runs_in_parallel(self) -> None:
        blob, media, key1, iv1, keys_by_uri = _make_synthetic_ranged_media(10, rotate_keys=True)
        range_to_idx = {(p.offset, p.offset + p.length - 1): i for i, p in enumerate(media.parts)}
        active = 0
        max_active = 0
        arrival_order: list[int] = []
        lock = threading.Lock()

        def http_fn(url, body, headers, method='GET'):
            nonlocal active, max_active
            rng = _parse_range_header(headers)
            assert rng is not None
            s, e = rng
            idx = range_to_idx.get((s, e))
            if idx is not None:
                with lock:
                    active += 1
                    if active > max_active:
                        max_active = active
                try:
                    delay = max(0.0, (len(media.parts) - 1 - idx) * 0.015)
                    if delay:
                        time.sleep(delay)
                    with lock:
                        arrival_order.append(idx)
                finally:
                    with lock:
                        active -= 1
            return Response(206, {}, blob[s:e + 1], url)

        with tempfile.TemporaryDirectory() as tmp:
            serial_out = Path(tmp) / 'serial.m4a'
            conc_out = Path(tmp) / 'conc.m4a'
            fast_http = lambda u, b, h, m='GET': (
                lambda r: Response(206, {}, blob[r[0]:r[1] + 1], u)
            )(_parse_range_header(h))
            download_and_decrypt_segments(
                fast_http, media, key1, iv1, 'https://cdn.example/base/', serial_out,
                keys_by_uri=keys_by_uri, concurrency=1, segment_backoff=0.0,
            )
            download_and_decrypt_segments(
                http_fn, media, key1, iv1, 'https://cdn.example/base/', conc_out,
                keys_by_uri=keys_by_uri, concurrency=4, segment_backoff=0.0,
            )
            self.assertGreater(max_active, 1)
            self.assertNotEqual(arrival_order, list(range(len(media.parts))))
            self.assertEqual(conc_out.read_bytes(), serial_out.read_bytes())

    def test_failed_segment_retries_idempotently_and_succeeds(self) -> None:
        blob, media, key1, iv1, keys_by_uri = _make_synthetic_ranged_media(8, rotate_keys=False)
        range_to_idx = {(p.offset, p.offset + p.length - 1): i for i, p in enumerate(media.parts)}
        attempts: dict[int, int] = {}
        lock = threading.Lock()
        sleeps: list[float] = []

        def http_fn(url, body, headers, method='GET'):
            rng = _parse_range_header(headers)
            assert rng is not None
            s, e = rng
            idx = range_to_idx.get((s, e))
            if idx == 3:
                with lock:
                    attempts[idx] = attempts.get(idx, 0) + 1
                    n = attempts[idx]
                if n == 1:
                    return Response(503, {}, b'unavailable', url)
                if n == 2:
                    raise NetError('transport failure', url=url, reason='timeout: read')
            return Response(206, {}, blob[s:e + 1], url)

        with tempfile.TemporaryDirectory() as tmp:
            serial_out = Path(tmp) / 'serial.m4a'
            conc_out = Path(tmp) / 'retry.m4a'
            fast_http = lambda u, b, h, m='GET': (
                lambda r: Response(206, {}, blob[r[0]:r[1] + 1], u)
            )(_parse_range_header(h))
            download_and_decrypt_segments(
                fast_http, media, key1, iv1, 'https://cdn.example/base/', serial_out,
                keys_by_uri=keys_by_uri, concurrency=1, segment_backoff=0.0,
            )
            download_and_decrypt_segments(
                http_fn, media, key1, iv1, 'https://cdn.example/base/', conc_out,
                keys_by_uri=keys_by_uri, concurrency=4, segment_retries=2,
                segment_backoff=0.01, sleep_fn=sleeps.append,
            )
            self.assertEqual(attempts.get(3), 3)
            self.assertEqual(len(sleeps), 2)
            self.assertEqual(conc_out.read_bytes(), serial_out.read_bytes())

    def test_non_retryable_or_exhausted_segment_cleans_part(self) -> None:
        blob, media, key1, iv1, keys_by_uri = _make_synthetic_ranged_media(6, rotate_keys=False)
        range_to_idx = {(p.offset, p.offset + p.length - 1): i for i, p in enumerate(media.parts)}
        calls_404 = 0
        calls_500 = 0
        lock = threading.Lock()

        def http_404(url, body, headers, method='GET'):
            nonlocal calls_404
            rng = _parse_range_header(headers)
            assert rng is not None
            s, e = rng
            if range_to_idx.get((s, e)) == 2:
                with lock:
                    calls_404 += 1
                return Response(404, {}, b'not found', url)
            return Response(206, {}, blob[s:e + 1], url)

        def http_500(url, body, headers, method='GET'):
            nonlocal calls_500
            rng = _parse_range_header(headers)
            assert rng is not None
            s, e = rng
            if range_to_idx.get((s, e)) == 1:
                with lock:
                    calls_500 += 1
                return Response(500, {}, b'err', url)
            return Response(206, {}, blob[s:e + 1], url)

        with tempfile.TemporaryDirectory() as tmp:
            target_404 = Path(tmp) / 'fail404.m4a'
            with self.assertRaises(PlaylistError):
                download_and_decrypt_segments(
                    http_404, media, key1, iv1, 'https://cdn.example/base/', target_404,
                    keys_by_uri=keys_by_uri, concurrency=4, segment_retries=2,
                    segment_backoff=0.0,
                )
            self.assertEqual(calls_404, 1)
            self.assertFalse(target_404.exists())
            self.assertFalse(part_path_for(target_404).exists())

            target_500 = Path(tmp) / 'fail500.m4a'
            with self.assertRaises(PlaylistError):
                download_and_decrypt_segments(
                    http_500, media, key1, iv1, 'https://cdn.example/base/', target_500,
                    keys_by_uri=keys_by_uri, concurrency=4, segment_retries=2,
                    segment_backoff=0.0,
                )
            self.assertEqual(calls_500, 3)
            self.assertFalse(target_500.exists())
            self.assertFalse(part_path_for(target_500).exists())

    def test_clock_thread_safety_under_concurrent_updates(self) -> None:
        clock = Clock()
        errors: list[Exception] = []

        def worker():
            try:
                for _ in range(50):
                    clock.update_from_headers({'Date': 'Sun, 06 Dec 2026 14:00:00 GMT'})
                    _ = clock.now()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])


class SessionFailureClassificationAndReadinessTests(unittest.TestCase):
    def test_classify_http_401_and_403_and_exclude_fps_cert(self) -> None:
        info = classify_session_failure(error=PlaylistError('subPlaybackDispatch HTTP 401'))
        self.assertIsNotNone(info)
        self.assertTrue(info['expired'])
        self.assertEqual(info['http_status'], 401)

        info_fps = classify_session_failure(error=FpsError('fps HTTP 401'))
        self.assertIsNotNone(info_fps)
        self.assertEqual(info_fps['http_status'], 401)

        self.assertIsNone(classify_session_failure(error=FpsError('fps certificate HTTP 403')))

    def test_classify_failure_type_and_exclude_non_expired_service_codes(self) -> None:
        info = classify_session_failure(doc={'failureType': '2034', 'customerMessage': 'Sign in required'})
        self.assertIsNotNone(info)
        self.assertTrue(info['expired'])
        self.assertEqual(info['failure_type'], '2034')

        for code in ('3058', '-29004', '-22947'):
            self.assertIsNone(classify_session_failure(doc={'failureType': code}))
            self.assertIsNone(classify_session_failure(doc={'errorCode': code}))

    def test_readiness_and_guidance_branches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'state'
            state.mkdir()
            r_no_prof = inspect_relogin_readiness(state=state, store_state=state)
            self.assertFalse(r_no_prof['has_store_profile'])
            self.assertFalse(r_no_prof['can_auto_relogin'])
            g_no_prof = format_session_expired_guidance({'reason': 'HTTP 401'}, r_no_prof)
            self.assertIn('device', g_no_prof)
            self.assertIn('hiro login', g_no_prof)

            store_dir = Path(tmp) / 'store'
            _create_hiro_device_dir(store_dir)
            pw_file = Path(tmp) / 'pw.txt'
            pw_file.write_text('secret-not-logged\n', encoding='utf-8')

            r_manual = inspect_relogin_readiness(state=state, store_state=store_dir)
            self.assertTrue(r_manual['has_store_profile'])
            self.assertFalse(r_manual['can_auto_relogin'])
            g_manual = format_session_expired_guidance({'reason': 'HTTP 401'}, r_manual, relogin_requested=False)
            self.assertIn('hiro login', g_manual)
            self.assertIn('--relogin', g_manual)

            r_missing_cred = inspect_relogin_readiness(state=state, store_state=store_dir, email='a@b.test')
            self.assertFalse(r_missing_cred['can_auto_relogin'])
            self.assertIn('password', r_missing_cred['missing'])
            g_missing = format_session_expired_guidance({'reason': 'HTTP 401'}, r_missing_cred, relogin_requested=True)
            self.assertIn('--password-file', g_missing)

            r_ready = inspect_relogin_readiness(
                state=state, store_state=store_dir, email='a@b.test', password_file=pw_file,
            )
            self.assertTrue(r_ready['can_auto_relogin'])
            self.assertEqual(r_ready['missing'], [])
            self.assertNotIn('a@b.test', r_ready['command'])
            self.assertNotIn('secret-not-logged', r_ready['command'])


class RuntimeReloginBranchTests(unittest.TestCase):
    def _setup_runtime_env(self, tmp: Path):
        state = tmp / 'state'
        _create_hiro_device_dir(state)
        session_file = state / 'session.json'
        write_run_session(session_file, _make_store_session_dict())
        cert_file = tmp / 'fps.der'
        cert_file.write_bytes(b'\x30\x82\x01\x00' + b'\x00' * 256)
        return state, session_file, cert_file

    def test_expired_401_without_relogin_raises_clear_guidance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            state, session_file, cert_file = self._setup_runtime_env(tmp)
            rt = Runtime.create(state, http=lambda *a, **kw: Response(200, {}, b'', ''))
            with (
                patch.object(rt, 'store_client', lambda prof, sap=None: _FakeStoreClient(rt._http_callable())),
                patch('hiro.runtime.dispatch_document', side_effect=PlaylistError('subPlaybackDispatch HTTP 401')),
                patch.object(rt, 'login') as mock_login,
            ):
                with self.assertRaises(PlaylistError) as ctx:
                    rt.run(
                        'https://music.apple.com/us/song/x/1234',
                        'alac',
                        str(tmp / 'out.m4a'),
                        store_state=state,
                        session_path=session_file,
                        cert_path=cert_file,
                        embed_metadata=False,
                        embed_artwork=False,
                    )
                self.assertTrue(ctx.exception.detail.get('session_expired'))
                self.assertIn('hiro login', str(ctx.exception))
                self.assertIn('--relogin', str(ctx.exception))
                mock_login.assert_not_called()

    def test_expired_failure_type_2034_vs_3058_device_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            state, session_file, cert_file = self._setup_runtime_env(tmp)
            rt = Runtime.create(state, http=lambda *a, **kw: Response(200, {}, b'', ''))
            with (
                patch.object(rt, 'store_client', lambda prof, sap=None: _FakeStoreClient(rt._http_callable())),
                patch('hiro.runtime.dispatch_document', return_value={'failureType': '2034'}),
            ):
                with self.assertRaises(PlaylistError) as ctx_2034:
                    rt.run(
                        'https://music.apple.com/us/song/x/1234', 'alac', str(tmp / 'a.m4a'),
                        store_state=state, session_path=session_file, cert_path=cert_file,
                        embed_metadata=False, embed_artwork=False,
                    )
                self.assertTrue(ctx_2034.exception.detail.get('session_expired'))
                self.assertIn('hiro login', str(ctx_2034.exception))

            with (
                patch.object(rt, 'store_client', lambda prof, sap=None: _FakeStoreClient(rt._http_callable())),
                patch('hiro.runtime.dispatch_document', return_value={'failureType': '3058'}),
            ):
                with self.assertRaises(PlaylistError) as ctx_3058:
                    rt.run(
                        'https://music.apple.com/us/song/x/1234', 'alac', str(tmp / 'b.m4a'),
                        store_state=state, session_path=session_file, cert_path=cert_file,
                        embed_metadata=False, embed_artwork=False,
                    )
                self.assertFalse(ctx_3058.exception.detail.get('session_expired'))
                self.assertIn('[3058]', str(ctx_3058.exception))

    def test_auto_relogin_on_401_refreshes_session_and_succeeds_without_caching_password(self) -> None:
        blob, media, key1, iv1, keys_by_uri = _make_synthetic_ranged_media(6, rotate_keys=False)
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            state, session_file, cert_file = self._setup_runtime_env(tmp)
            pw_calls = 0

            def pw_provider() -> str:
                nonlocal pw_calls
                pw_calls += 1
                return 'ephemeral-pass-999'

            def fake_http(url, body=b'', headers=None, method='GET'):
                rng = _parse_range_header(headers or {})
                if rng is not None:
                    return Response(206, {}, blob[rng[0]:rng[1] + 1], url)
                return Response(200, {}, b'', url)

            class _FakeHttpObj:
                def __init__(self):
                    self.clock = Clock()
                def request(self, method, url, *, headers=None, body=None):
                    return fake_http(url, body or b'', headers or {}, method)
                def get(self, url, **kw):
                    return self.request('GET', url, **kw)
                def post(self, url, body, **kw):
                    return self.request('POST', url, body=body, **kw)

            rt = Runtime.create(state, http=_FakeHttpObj())
            dispatch_calls = 0

            def fake_dispatch(client, session, profile, adam_id):
                nonlocal dispatch_calls
                dispatch_calls += 1
                if dispatch_calls == 1:
                    raise PlaylistError('subPlaybackDispatch HTTP 401')
                return {'songList': [{'hls-playlist-url': 'https://cdn.example/master.m3u8'}]}

            login_seen: list[tuple[str, str]] = []

            def fake_login(email, password, *args, session_out=None, **kwargs):
                login_seen.append((email, password))
                refreshed = _make_store_session_dict(password_token='NEW_TOKEN_AFTER_RELOGIN')
                write_run_session(session_out or session_file, refreshed)
                return {'ok': True}

            fake_variant = type('V', (), {'uri': 'v.m3u8', 'audio': 'alac', 'codecs': 'alac', 'bandwidth': 1000000})()
            out_path = tmp / 'relogged.m4a'

            with (
                patch.object(rt, 'store_client', lambda prof, sap=None: _FakeStoreClient(rt._http_callable())),
                patch.object(rt, 'login', side_effect=fake_login),
                patch('hiro.runtime.dispatch_document', side_effect=fake_dispatch),
                patch('hiro.runtime.select_variant', return_value=(fake_variant, 'https://cdn.example/v.m3u8')),
                patch('hiro.runtime.fetch_media_playlist', return_value=media),
                patch('hiro.runtime.request_ckc', return_value=keys_by_uri['skd://key-1']),
            ):
                summary = rt.run(
                    'https://music.apple.com/us/song/x/1234',
                    'alac',
                    str(out_path),
                    store_state=state,
                    session_path=session_file,
                    cert_path=cert_file,
                    embed_metadata=False,
                    embed_artwork=False,
                    faststart=False,
                    concurrency=4,
                    relogin=True,
                    email='user@example.test',
                    password_provider=pw_provider,
                )

            self.assertEqual(dispatch_calls, 2)
            self.assertEqual(pw_calls, 1)
            self.assertEqual(login_seen, [('user@example.test', 'ephemeral-pass-999')])
            self.assertTrue(summary['relogged_in'])
            self.assertEqual(summary['concurrency'], 4)
            self.assertEqual(summary['media_request_count'], 7)  # 1 init + 6 ranged segments
            self.assertTrue(out_path.is_file())
            self.assertNotIn('ephemeral-pass-999', repr(rt.__dict__))
            for fp in state.rglob('*'):
                if fp.is_file():
                    self.assertNotIn('ephemeral-pass-999', fp.read_text(encoding='utf-8', errors='ignore'))

    def test_auto_relogin_missing_credentials_and_single_retry_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            state, session_file, cert_file = self._setup_runtime_env(tmp)
            rt = Runtime.create(state, http=lambda *a, **kw: Response(200, {}, b'', ''))

            with (
                patch.object(rt, 'store_client', lambda prof, sap=None: _FakeStoreClient(rt._http_callable())),
                patch('hiro.runtime.dispatch_document', side_effect=PlaylistError('subPlaybackDispatch HTTP 401')),
                patch.object(rt, 'login') as mock_login,
            ):
                with self.assertRaises(ConfigError) as ctx_miss:
                    rt.run(
                        'https://music.apple.com/us/song/x/1234', 'alac', str(tmp / 'm.m4a'),
                        store_state=state, session_path=session_file, cert_path=cert_file,
                        embed_metadata=False, embed_artwork=False,
                        relogin=True, email='user@example.test',
                    )
                self.assertIn('password', ctx_miss.exception.detail.get('missing', []))
                mock_login.assert_not_called()

            login_count = 0
            def fake_login(email, password, *args, session_out=None, **kwargs):
                nonlocal login_count
                login_count += 1
                write_run_session(session_out or session_file, _make_store_session_dict())
                return {'ok': True}

            with (
                patch.object(rt, 'store_client', lambda prof, sap=None: _FakeStoreClient(rt._http_callable())),
                patch('hiro.runtime.dispatch_document', side_effect=PlaylistError('subPlaybackDispatch HTTP 401')),
                patch.object(rt, 'login', side_effect=fake_login),
            ):
                with self.assertRaises(PlaylistError) as ctx_exh:
                    rt.run(
                        'https://music.apple.com/us/song/x/1234', 'alac', str(tmp / 'e.m4a'),
                        store_state=state, session_path=session_file, cert_path=cert_file,
                        embed_metadata=False, embed_artwork=False,
                        relogin=True, email='user@example.test', password_provider=lambda: 'pw',
                    )
                self.assertEqual(login_count, 1)
                self.assertTrue(ctx_exh.exception.detail.get('relogin_exhausted'))


class CliReloginAndConcurrencyTests(unittest.TestCase):
    def test_cli_run_parses_concurrency_and_relogin_flags(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args([
            'run', 'https://music.apple.com/us/song/x/1234',
            '--concurrency', '6', '--relogin',
            '--email', 'u@example.test', '--password-file', 'pw.txt',
        ])
        self.assertEqual(args.concurrency, 6)
        self.assertTrue(args.relogin)
        self.assertEqual(args.email, 'u@example.test')
        self.assertEqual(args.password_file, 'pw.txt')

    def test_cli_run_rejects_invalid_concurrency(self) -> None:
        for bad in ('0', '9'):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(['run', 'https://music.apple.com/us/song/x/1234', '--concurrency', bad])
            self.assertEqual(rc, 2)
            self.assertIn('concurrency', err.getvalue())

    def test_cli_run_forwards_concurrency_and_lazy_password_provider(self) -> None:
        seen: dict = {}
        with tempfile.TemporaryDirectory() as tmp:
            pw_file = Path(tmp) / 'pw.txt'
            pw_file.write_text('lazy-secret\n', encoding='utf-8')

            def fake_run(self, url, quality='alac', out=None, **kwargs):
                seen.update(kwargs)
                return {'output': 'x.m4a', 'bytes': 1}

            with patch.object(Runtime, 'run', fake_run), contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main([
                    'run', 'https://music.apple.com/us/song/x/1234',
                    '--concurrency', '6', '--relogin',
                    '--email', 'u@example.test', '--password-file', str(pw_file),
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(seen['concurrency'], 6)
            self.assertTrue(seen['relogin'])
            self.assertEqual(seen['email'], 'u@example.test')
            self.assertTrue(callable(seen['password_provider']))
            self.assertEqual(seen['password_provider'](), 'lazy-secret')


if __name__ == '__main__':
    unittest.main()