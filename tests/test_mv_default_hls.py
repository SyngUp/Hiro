"""Tests for default enhanced-HLS music-video routing and inspection."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from hiro import cli
from hiro.errors import PlaylistError
from hiro.m3u8 import parse_master
from hiro.runtime import Runtime
from hiro.urls import StoreLink
from hiro.video_kd import derive_video_key


_SAMPLE_VIDEO_MASTER = """#EXTM3U
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-stereo-128",NAME="Stereo",DEFAULT=YES,URI="audio.m3u8"
#EXT-X-STREAM-INF:BANDWIDTH=441562,RESOLUTION=480x270,CODECS="avc1.64001f,mp4a.40.29",AUDIO="audio-stereo-128"
v_sd.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=3717279,RESOLUTION=1024x576,CODECS="avc1.64001f,mp4a.40.2",AUDIO="audio-stereo-128"
v_480p.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=8313914,RESOLUTION=1920x1080,CODECS="avc1.640028,mp4a.40.2",AUDIO="audio-stereo-128"
v_1080p.m3u8
"""


def _minimal_ctx(source: str = "subplayback") -> dict:
    return {
        "normalized_source": source,
        "store_profile": SimpleNamespace(storefront="143462-1,31"),
        "traced_http": mock.Mock(),
        "client": mock.Mock(),
        "session": SimpleNamespace(user_agent="HiroTest/1.0", cookies=None),
        "control_requests": [],
        "stats": {"media_request_count": 0},
    }


class DefaultMvHlsTests(unittest.TestCase):
    def test_default_subplayback_music_video_prefers_hls_without_dispatch(self) -> None:
        rt = object.__new__(Runtime)
        rt.user_agent = "HiroTest/1.0"
        rt.classic_seed_ctx = None
        link = StoreLink(
            kind="music-video",
            resource_id="1718892420",
            storefront="jp",
            url="https://music.apple.com/jp/music-video/1718892420",
        )
        expected = {"protocol": "hls", "variant": "1024x576"}
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.mp4"
            with mock.patch.object(rt, "_execute_hls_music_video", return_value=expected) as hls_mock, \
                 mock.patch.object(rt, "_call_dispatch") as dispatch_mock:
                res = rt._execute_single_track(
                    _minimal_ctx("subplayback"),
                    link=link,
                    adam_id="1718892420",
                    quality="alac",
                    video_quality="480p",
                    target=target,
                )
        self.assertEqual(res, expected)
        hls_mock.assert_called_once()
        dispatch_mock.assert_not_called()

    def test_music_video_hls_session_expiry_relogs_instead_of_classic_fallback(self) -> None:
        rt = object.__new__(Runtime)
        rt.user_agent = "HiroTest/1.0"
        rt.classic_seed_ctx = None
        link = StoreLink(
            kind="music-video",
            resource_id="1718892420",
            storefront="jp",
            url="https://music.apple.com/jp/music-video/1718892420",
        )
        expired_err = PlaylistError("session expired", status=401)
        expected = {"protocol": "hls", "variant": "1920x1080"}
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.mp4"
            with mock.patch.object(rt, "_execute_hls_music_video", side_effect=[expired_err, expected]) as hls_mock, \
                 mock.patch("hiro.runtime.classify_session_failure", return_value={"reason": "expired"}), \
                 mock.patch.object(rt, "_handle_session_expired", return_value=True) as relogin_mock, \
                 mock.patch.object(rt, "_call_dispatch") as dispatch_mock:
                res = rt._execute_single_track(
                    _minimal_ctx("subplayback"),
                    link=link,
                    adam_id="1718892420",
                    quality="alac",
                    video_quality="1080p",
                    target=target,
                )
        self.assertEqual(res, expected)
        self.assertEqual(hls_mock.call_count, 2)
        relogin_mock.assert_called_once()
        dispatch_mock.assert_not_called()

    def test_default_mv_dry_run_selects_video_hls_variant(self) -> None:
        master = parse_master(_SAMPLE_VIDEO_MASTER)
        ctx = _minimal_ctx("subplayback")
        rt = mock.Mock()
        rt.user_agent = "HiroTest/1.0"
        rt._prepare_run_context.return_value = ctx
        rt._resolve_song_meta.return_value = None
        stdout = io.StringIO()
        with mock.patch("hiro.cli._resolve_master_for_track", return_value=("https://cdn.example/master.m3u8", master, None)), \
             contextlib.redirect_stdout(stdout):
            rc = cli._run_inspect(
                SimpleNamespace(
                    quality="alac",
                    video_quality="480p",
                    source="subplayback",
                    out=None,
                    state="state",
                    store_state=None,
                    session=None,
                    skip_precheck=True,
                    json=True,
                ),
                rt,
                urls=["https://music.apple.com/jp/music-video/1718892420"],
                batch_mode=False,
                store_state="state",
                kwargs={
                    "source": "subplayback",
                    "video_quality": "480p",
                    "skip_precheck": True,
                },
                list_variants=False,
            )
        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["failed_count"], 0)
        track = payload["tracks"][0]
        self.assertEqual(track["quality"], "480p")
        self.assertEqual(track["selected_variant"]["resolution"], "1024x576")

    def test_video_kd_rejects_singular_basis(self) -> None:
        with self.assertRaisesRegex(ValueError, "singular"):
            derive_video_key(bytes(448))


if __name__ == "__main__":
    unittest.main()
