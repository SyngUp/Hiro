"""IMPL-P: Classic asset fallback ordering and graceful runtime fallback (offline)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hiro import classic
from hiro.errors import MediaError
from hiro.runtime import Runtime
from hiro.urls import StoreLink


def _asset(flavor: str, size: int) -> classic.ClassicAsset:
    return classic.ClassicAsset(
        flavor=flavor,
        url='https://cdn.example/' + flavor,
        file_size=size,
        file_extension='m4p',
        kind='song',
        md5='',
        sinfs=((1, b'x'),),
        chunks=None,
        metadata={},
    )


class _FakeHttp:
    pass


class _Clock:
    def now(self) -> float:
        return 0.0


def _runtime(tmp: str) -> Runtime:
    return Runtime(Path(tmp), _FakeHttp(), _Clock(), 'test-UA')


class ClassicAssetOrderTests(unittest.TestCase):
    def test_audio_order_prefers_hq_then_size(self) -> None:
        assets = [_asset("HQ", 8736823), _asset("LW", 3686732), _asset("SLW", 1842666), _asset("LWHQ", 8160281)]
        ordered = classic.order_classic_assets(assets, prefer_video=False)
        self.assertEqual([a.flavor for a in ordered], ["HQ", "LWHQ", "LW", "SLW"])

    def test_empty_order(self) -> None:
        self.assertEqual(classic.order_classic_assets([], prefer_video=False), [])


class ClassicFallbackTests(unittest.TestCase):
    def _link(self) -> StoreLink:
        return StoreLink(kind='song', resource_id='212037801', storefront=None, url='u', track_id='212037801')

    def _call(self, rt: Runtime, assets, hls_url):
        return rt._try_execute_classic_assets(
            {},
            link=self._link(),
            adam_id='212037801',
            doc={},
            classic_assets=assets,
            hls_url=hls_url,
            quality='alac',
            video_quality='best',
            target=Path('out.m4a'),
            cdn_headers={},
        )

    def test_all_assets_fail_returns_none_when_hls_available(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rt = _runtime(tmp)
            assets = [_asset("HQ", 100), _asset("LW", 50)]
            err = MediaError('audio RK88 chain has no valid edges')
            with mock.patch.object(rt, '_execute_classic_track', side_effect=err) as patched:
                self.assertIsNone(self._call(rt, assets, 'https://hls/master.m3u8'))
                self.assertEqual(patched.call_count, len(assets))

    def test_all_assets_fail_raises_without_hls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rt = _runtime(tmp)
            assets = [_asset("HQ", 100), _asset("LW", 50)]
            with mock.patch.object(rt, '_execute_classic_track', side_effect=MediaError('boom')):
                with self.assertRaises(MediaError):
                    self._call(rt, assets, None)

    def test_falls_through_to_second_asset_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rt = _runtime(tmp)
            assets = [_asset("HQ", 100), _asset("LW", 50)]
            ok = {'output': 'x', 'bytes': 1}
            with mock.patch.object(rt, '_execute_classic_track', side_effect=[MediaError('boom'), ok]) as patched:
                self.assertEqual(self._call(rt, assets, 'https://hls/master.m3u8'), ok)
                self.assertEqual(patched.call_count, 2)

    def test_success_first_asset_no_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rt = _runtime(tmp)
            assets = [_asset("HQ", 100), _asset("LW", 50)]
            ok = {'output': 'y'}
            with mock.patch.object(rt, '_execute_classic_track', return_value=ok) as patched:
                self.assertEqual(self._call(rt, assets, None), ok)
                self.assertEqual(patched.call_count, 1)


if __name__ == "__main__":
    unittest.main()