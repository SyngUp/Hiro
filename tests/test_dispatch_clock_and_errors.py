"""Unit tests for CDN clock isolation, AMD-Action single retry, and dispatch error diagnostics."""
from __future__ import annotations

import json
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.auth.store import CookieJar, StoreSession
from hiro.cli import _resolve_master_for_track
from hiro.errors import PlaylistError, service_error_hint
from hiro.identity import build_identity
from hiro.net import Clock
from hiro.runtime import Runtime, _is_clock_authoritative_response
from hiro.subplayback import (
    diagnose_dispatch_document,
    format_dispatch_failure,
    is_amd_clock_retryable,
)
from hiro.urls import StoreLink


class _FakeResp:
    def __init__(self, status: int, body: bytes = b'', headers: dict | None = None):
        self.status = status
        self.body = body
        self.headers = dict(headers or {})
        self.raw_headers = tuple(self.headers.items())

    def text(self) -> str:
        return self.body.decode('utf-8', 'replace')


class _ClockUpdatingHttp:
    """Simulates HttpClient updating shared clock on every response's Date header."""

    def __init__(self, handler, clock: Clock):
        self.handler = handler
        self.clock = clock

    def request(self, method: str, url: str, headers=None, body=None):
        resp = self.handler(url, body or b'', headers or {}, method)
        if isinstance(resp.headers, dict):
            self.clock.update_from_headers(resp.headers)
        return resp

    def get(self, url: str, **kwargs):
        return self.request('GET', url, **kwargs)


class _TestRuntime(Runtime):
    def _load_run_session(self, ctx, *, force_reload=False):
        return ctx['session']


def _build_store_state(tmp_path: Path) -> tuple[Path, Path]:
    state = tmp_path / 'state'
    store_state = tmp_path / 'store_state'
    state.mkdir(parents=True, exist_ok=True)
    store_state.mkdir(parents=True, exist_ok=True)
    ident = build_identity('4b83c5e60a33f2d6')
    profile = DeviceProfile(
        android_id=ident.android_id,
        guid=ident.guid,
        state=StateBody(
            profile=PROFILE_STORE,
            profile_data=bytes(60),
            secondary=bytes(272),
            encrypted_seed=bytes(32),
            extra_data=bytes(8),
        ),
    )
    (store_state / 'device.json').write_text(json.dumps(profile.to_dict()), encoding='utf-8')
    session = StoreSession(
        guid=profile.guid,
        user_agent='TestAgent/1.0',
        machine_id='mid-test',
        storefront='143462-1,31',
        cookies=CookieJar(),
        account={'dsPersonId': '123456789', 'passwordToken': 'tok', 'subscriptionStatus': 'Enabled'},
    )
    (state / 'store.json').write_text(json.dumps(session.to_dict()), encoding='utf-8')
    return state, store_state


class DispatchDiagnosisTests(unittest.TestCase):
    def test_is_amd_clock_retryable_matches_only_transient_amd_refusal(self) -> None:
        amd_doc = {
            'pings': [],
            'failureType': '',
            'customerMessage': 'AMD-Action:subPlaybackDispatch:SM',
            'm-allowed': False,
            'headers': {},
            'cookies': {},
        }
        self.assertTrue(is_amd_clock_retryable(amd_doc))
        self.assertFalse(is_amd_clock_retryable({**amd_doc, 'failureType': '5002'}))
        self.assertFalse(is_amd_clock_retryable({**amd_doc, 'm-allowed': True}))
        self.assertFalse(is_amd_clock_retryable({**amd_doc, 'songList': [{}]}))
        self.assertFalse(is_amd_clock_retryable({**amd_doc, 'customerMessage': 'Other error'}))
        self.assertFalse(is_amd_clock_retryable(None))

    def test_diagnose_and_format_amd_refusal_includes_hint(self) -> None:
        doc = {
            'failureType': '',
            'customerMessage': 'AMD-Action:subPlaybackDispatch:SM',
            'm-allowed': False,
        }
        diag = diagnose_dispatch_document(doc)
        assert diag is not None
        self.assertIs(diag['m_allowed'], False)
        self.assertEqual(diag['customer_message'], 'AMD-Action:subPlaybackDispatch:SM')
        self.assertIn('AMD-Action:subPlaybackDispatch:SM', str(diag['hint']))

        msg, detail = format_dispatch_failure(doc)
        self.assertIn('subPlaybackDispatch rejected', msg)
        self.assertIn('m-allowed=false', msg)
        self.assertIn('AMD-Action:subPlaybackDispatch:SM', msg)
        self.assertIn('Next:', msg)
        self.assertEqual(detail.get('m_allowed'), False)
        self.assertEqual(detail.get('customer_message'), 'AMD-Action:subPlaybackDispatch:SM')

    def test_format_dispatch_failure_surfaces_failure_type_dialog_and_hint(self) -> None:
        doc = {
            'failureType': '5113',
            'customerMessage': 'Subscription required',
            'dialog': {'message': 'Not entitled', 'explanation': 'Region mismatch'},
            'songList': [{}],
        }
        msg, detail = format_dispatch_failure(doc)
        self.assertIn('failureType=5113', msg)
        self.assertIn('Subscription required', msg)
        self.assertIn('Not entitled — Region mismatch', msg)
        self.assertIn('[5113]', msg)
        self.assertEqual(detail.get('failure_type'), '5113')

    def test_format_dispatch_failure_preserves_default_when_no_error_fields(self) -> None:
        msg, detail = format_dispatch_failure({'status': 0, 'songList': [{}]})
        self.assertEqual(msg, 'subPlaybackDispatch returned no playlist URL')
        self.assertEqual(detail, {})

    def test_service_error_hint_covers_new_playback_codes(self) -> None:
        for code in ('AMD-Action:subPlaybackDispatch:SM', '5113', '3077', '3046', '3006'):
            hint = service_error_hint(code)
            self.assertIn(f'[{code}]', hint)
            self.assertIn('Next:', hint)


class ClockAuthoritativeFilterTests(unittest.TestCase):
    def test_authoritative_store_hosts_and_cache_rejection(self) -> None:
        fresh = _FakeResp(200, b'', {'Date': 'Mon, 07 Dec 2026 05:00:00 GMT'})
        self.assertTrue(_is_clock_authoritative_response(
            'https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/subPlaybackDispatch', fresh
        ))
        self.assertTrue(_is_clock_authoritative_response(
            'https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate', fresh
        ))
        cached_age = _FakeResp(200, b'', {'Date': 'Sun, 22 Nov 2026 02:10:46 GMT', 'Age': '1307029'})
        self.assertFalse(_is_clock_authoritative_response(
            'https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/subPlaybackDispatch', cached_age
        ))
        cached_hit = _FakeResp(200, b'', {'X-Cache': 'miss, hit-fresh'})
        self.assertFalse(_is_clock_authoritative_response(
            'https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/subPlaybackDispatch', cached_hit
        ))
        for cdn_url in (
            'https://aod.itunes.apple.com/itunes-assets/HLS/P1_lossless.m3u8',
            'https://is1-ssl.mzstatic.com/image/thumb/cover.jpg',
            'https://amp-api.music.apple.com/v1/catalog/jp/albums/1',
            'https://music.apple.com/jp/album/x/1',
        ):
            self.assertFalse(_is_clock_authoritative_response(cdn_url, fresh))

    def test_traced_http_isolates_stale_cdn_date_and_preserves_store_clock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state, store_state = _build_store_state(Path(td))
            clock = Clock(offset=0.0)

            def handler(url, body, headers, method):
                if 'aod.itunes.apple.com' in url:
                    return _FakeResp(
                        200,
                        b'#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=900000,CODECS="alac",AUDIO="audio-alac-stereo-44100-16"\nv.m3u8\n',
                        {
                            'Date': 'Sun, 22 Nov 2026 02:10:46 GMT',
                            'Age': '1307029',
                            'X-Cache': 'miss, hit-fresh',
                        },
                    )
                if url.endswith('/subPlaybackDispatch'):
                    # Simulate live store response matching real wall time (offset ~ 0).
                    return _FakeResp(
                        200,
                        plistlib.dumps({
                            'status': 0,
                            'songList': [{
                                'mp-hls-playlist-url': 'https://aod.itunes.apple.com/v4/P1_lossless.m3u8',
                            }],
                        }),
                        {},
                    )
                raise AssertionError(f'unexpected URL {url}')

            rt = Runtime.create(
                state,
                http=_ClockUpdatingHttp(handler, clock),
                clock=clock,
                user_agent='TestAgent/1.0',
                store_state=store_state,
            )
            ctx = rt._prepare_run_context(store_state=store_state, source='subplayback', skip_precheck=True)

            # Track 1 inspect: dispatch + stale CDN m3u8 fetch
            url1, master1, _ = _resolve_master_for_track(rt, ctx, '1720704575')
            self.assertIn('P1_lossless.m3u8', url1)
            self.assertEqual(len(master1.variants), 1)
            # Stale CDN Date header MUST NOT have skewed auth clock offset!
            self.assertEqual(clock.offset, 0.0)

            # Track 2 inspect: clock offset stays 0.0
            url2, _, _ = _resolve_master_for_track(rt, ctx, '1720704582')
            self.assertIn('P1_lossless.m3u8', url2)
            self.assertEqual(clock.offset, 0.0)


class AmdRetryAndErrorFlowTests(unittest.TestCase):
    def test_cli_resolve_master_retries_once_on_amd_action_and_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state, store_state = _build_store_state(Path(td))
            clock = Clock(offset=-1300000.0)  # simulated initial skew
            dispatch_calls = 0

            def handler(url, body, headers, method):
                nonlocal dispatch_calls
                if url.endswith('/subPlaybackDispatch'):
                    dispatch_calls += 1
                    if dispatch_calls == 1:
                        # First call rejected due to skewed OTP; server reply fixes clock.
                        clock.offset = 0.0
                        return _FakeResp(
                            200,
                            plistlib.dumps({
                                'pings': [],
                                'failureType': '',
                                'customerMessage': 'AMD-Action:subPlaybackDispatch:SM',
                                'm-allowed': False,
                                'headers': {},
                                'cookies': {},
                            }),
                            {},
                        )
                    return _FakeResp(
                        200,
                        plistlib.dumps({
                            'status': 0,
                            'songList': [{
                                'mp-hls-playlist-url': 'https://aod.itunes.apple.com/v4/P2_lossless.m3u8',
                            }],
                        }),
                        {},
                    )
                if 'aod.itunes.apple.com' in url:
                    return _FakeResp(
                        200,
                        b'#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=900000,CODECS="alac",AUDIO="audio-alac-stereo-44100-16"\nv.m3u8\n',
                        {'Date': 'Sun, 22 Nov 2026 02:10:46 GMT', 'Age': '1307029'},
                    )
                raise AssertionError(f'unexpected URL {url}')

            rt = Runtime.create(
                state,
                http=_ClockUpdatingHttp(handler, clock),
                clock=clock,
                user_agent='TestAgent/1.0',
                store_state=store_state,
            )
            ctx = rt._prepare_run_context(store_state=store_state, source='subplayback', skip_precheck=True)
            master_url, master, _ = _resolve_master_for_track(rt, ctx, '1720704847')
            self.assertEqual(dispatch_calls, 2)
            self.assertIn('P2_lossless.m3u8', master_url)
            self.assertEqual(len(master.variants), 1)
            self.assertEqual(clock.offset, 0.0)

    def test_cli_resolve_master_stops_after_one_amd_retry_and_raises_diagnosed_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state, store_state = _build_store_state(Path(td))
            clock = Clock(offset=0.0)
            dispatch_calls = 0

            def handler(url, body, headers, method):
                nonlocal dispatch_calls
                if url.endswith('/subPlaybackDispatch'):
                    dispatch_calls += 1
                    return _FakeResp(
                        200,
                        plistlib.dumps({
                            'failureType': '',
                            'customerMessage': 'AMD-Action:subPlaybackDispatch:SM',
                            'm-allowed': False,
                        }),
                        {},
                    )
                raise AssertionError(f'unexpected URL {url}')

            rt = Runtime.create(
                state,
                http=_ClockUpdatingHttp(handler, clock),
                clock=clock,
                user_agent='TestAgent/1.0',
                store_state=store_state,
            )
            ctx = rt._prepare_run_context(store_state=store_state, source='subplayback', skip_precheck=True)
            with self.assertRaises(PlaylistError) as err_ctx:
                _resolve_master_for_track(rt, ctx, '1720704847')
            self.assertEqual(dispatch_calls, 2)
            msg = str(err_ctx.exception)
            self.assertIn('m-allowed=false', msg)
            self.assertIn('AMD-Action:subPlaybackDispatch:SM', msg)
            self.assertIn('Next:', msg)

    def test_runtime_execute_single_track_retries_once_on_amd_and_diagnoses_persistent_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state, store_state = _build_store_state(Path(td))
            (state / 'fps_cert.der').write_bytes(b'\x30\x82\x00\x04\x01\x02\x03\x04')
            clock = Clock(offset=0.0)
            dispatch_calls = 0

            def handler(url, body, headers, method):
                nonlocal dispatch_calls
                if url.endswith('/subPlaybackDispatch'):
                    dispatch_calls += 1
                    return _FakeResp(
                        200,
                        plistlib.dumps({
                            'failureType': '',
                            'customerMessage': 'AMD-Action:subPlaybackDispatch:SM',
                            'm-allowed': False,
                        }),
                        {},
                    )
                raise AssertionError(f'unexpected URL {url}')

            rt = Runtime.create(
                state,
                http=_ClockUpdatingHttp(handler, clock),
                clock=clock,
                user_agent='TestAgent/1.0',
                store_state=store_state,
            )
            ctx = rt._prepare_run_context(store_state=store_state, source='subplayback', skip_precheck=True)
            link = StoreLink(kind='song', resource_id='1720704847', storefront='jp', url='https://music.apple.com/jp/song/x/1720704847', track_id='1720704847')
            with self.assertRaises(PlaylistError) as err_ctx:
                rt._execute_single_track(
                    ctx,
                    link=link,
                    adam_id='1720704847',
                    quality='alac',
                    target=Path(td) / 'out.m4a',
                )
            self.assertEqual(dispatch_calls, 2)
            msg = str(err_ctx.exception)
            self.assertIn('subPlaybackDispatch rejected', msg)
            self.assertIn('AMD-Action:subPlaybackDispatch:SM', msg)
            self.assertIn('Next:', msg)


if __name__ == '__main__':
    unittest.main()