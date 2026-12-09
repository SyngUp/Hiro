"""Regression tests for IMPL-H: progressive / resume / muxer wiring into the media pipeline."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from hiro import classic
from hiro.errors import ConfigError, MediaError
from hiro.media_pipeline import (
    download_and_decrypt_classic,
    download_and_decrypt_segments,
    finalize_m4a_file,
    mux_av_tracks,
    part_path_for,
    resolve_muxer,
    write_plaintext_stream,
)
from tests._fixtures_mp4 import build_classic_mp4, build_init, build_segment
from tests.test_defrag import build_fragment, build_init as frag_build_init, top_types


class _Resp:
    def __init__(self, body: bytes) -> None:
        self.status = 200
        self.headers: dict = {}
        self.body = body


class _StreamClient:
    """Minimal stand-in for HttpClient exposing only stream_bytes()."""

    def __init__(self, data: bytes, *, fail_on_range: bool = False) -> None:
        self._data = data
        self._fail_on_range = fail_on_range
        self.calls: list[int] = []

    def stream_bytes(self, url, start: int = 0, *, headers=None, **kwargs):
        self.calls.append(int(start))
        if self._fail_on_range and start > 0:
            from hiro.net import StreamRangeError

            raise StreamRangeError("server ignored Range request", url=url, reason="HTTP 200")
        yield self._data[start:]


def _classic_fixture():
    k_v, iv_v = bytes(range(16)), bytes(range(16, 32))
    k_a, iv_a = bytes(range(32, 48)), bytes(range(48, 64))
    vid_pt = b"\x00\x00\x02\x40\x65" + b"PREFIX_16B_" + b"X" * 600
    aud_pt = b"AUDIO_FRAME_DATA" * 4
    enc = build_classic_mp4(
        video_samples=[vid_pt], video_key=k_v, video_iv=iv_v,
        audio_samples=[aud_pt], audio_key=k_a, audio_iv=iv_a,
    )
    asset = classic.ClassicAsset(
        flavor="SDMV", url="https://cdn.example.invalid/mv.m4v", file_size=len(enc),
        file_extension="m4v", kind="music-video", md5=hashlib.md5(enc).hexdigest(),
        sinfs=(), chunks=None, metadata={},
    )
    keys = {"video": (k_v, iv_v), "audio": (k_a, iv_a)}
    return asset, keys, enc


class ProgressiveWiringTests(unittest.TestCase):
    def test_write_plaintext_stream_forwards_progressive(self) -> None:
        key = bytes(range(16))
        init = build_init()
        seg = build_segment([bytes(range(64)), bytes(range(32))], key)
        with tempfile.TemporaryDirectory() as td, mock.patch(
            "hiro.media_pipeline.finalize_m4a_file"
        ) as fin:
            write_plaintext_stream(Path(td) / "a.m4a", init, [seg], key, progressive=True)
        self.assertTrue(fin.call_args.kwargs.get("progressive"))

    def test_download_and_decrypt_segments_forwards_progressive(self) -> None:
        key = bytes(range(16))
        init = build_init()
        seg = build_segment([bytes(range(64))], key)
        urls = {
            "https://cdn.example/init.mp4": init,
            "https://cdn.example/seg0.m4s": seg,
        }

        def fake_http(url, body=b"", headers=None, method="GET"):
            return _Resp(urls[url])

        media = SimpleNamespace(
            map_uri="init.mp4",
            map_range="",
            parts=[SimpleNamespace(uri="seg0.m4s", key=None, ranged=False)],
            segments=None,
        )
        with tempfile.TemporaryDirectory() as td, mock.patch(
            "hiro.media_pipeline.finalize_m4a_file"
        ) as fin:
            download_and_decrypt_segments(
                fake_http, media, key, b"", "https://cdn.example/", Path(td) / "a.m4a",
                progressive=True,
            )
        self.assertTrue(fin.call_args.kwargs.get("progressive"))

    def test_classic_forwards_progressive(self) -> None:
        asset, keys, enc = _classic_fixture()

        def fake_http(url, body=b"", headers=None, method="GET"):
            return _Resp(enc)

        with tempfile.TemporaryDirectory() as td, mock.patch(
            "hiro.media_pipeline.finalize_m4a_file"
        ) as fin:
            download_and_decrypt_classic(
                fake_http, asset, keys, Path(td) / "mv.m4v",
                progressive=True, verify_chunks=False,
            )
        self.assertTrue(fin.call_args.kwargs.get("progressive"))

    def test_progressive_finalize_removes_moof_from_download(self) -> None:
        samples_a = [(bytes([1, 2, 3, 4]), 1024), (bytes([5, 6, 7, 8, 9]), 1024)]
        samples_b = [(bytes([10, 11]), 1024)]
        data = frag_build_init() + build_fragment(1, samples_a, tfdt=0) + build_fragment(1, samples_b, tfdt=2048)
        with tempfile.TemporaryDirectory() as td:
            part = Path(td) / "download.part"
            part.write_bytes(data)
            finalize_m4a_file(part, progressive=True)
            out = part.read_bytes()
        types = top_types(out)
        self.assertIn(b"moov", types)
        self.assertIn(b"mdat", types)
        self.assertNotIn(b"moof", types)
        from hiro.defrag import defragment_bytes

        self.assertEqual(out, defragment_bytes(data))


class ResumeTests(unittest.TestCase):
    def _control(self, asset, keys, enc, root: Path) -> bytes:
        def fake_http(url, body=b"", headers=None, method="GET"):
            return _Resp(enc)

        out = root / "control.m4v"
        download_and_decrypt_classic(fake_http, asset, keys, out, verify_chunks=False)
        return out.read_bytes()

    def test_resume_from_half_box_matches_full_download(self) -> None:
        asset, keys, enc = _classic_fixture()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            expected = self._control(asset, keys, enc, root)
            out = root / "resumed.m4v"
            part = part_path_for(out)
            # Leave a .part whose final box is truncated (cuts near the end of mdat).
            part.write_bytes(enc[: len(enc) - 20])
            stream = _StreamClient(enc)

            def fake_http(url, body=b"", headers=None, method="GET"):
                return _Resp(enc)

            download_and_decrypt_classic(
                fake_http, asset, keys, out, verify_chunks=False,
                resume=True, stream_client=stream,
            )
            self.assertEqual(out.read_bytes(), expected)
            self.assertFalse(part.exists())
            self.assertTrue(stream.calls and stream.calls[0] > 0)

    def test_resume_falls_back_to_full_download_on_range_error(self) -> None:
        asset, keys, enc = _classic_fixture()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            expected = self._control(asset, keys, enc, root)
            out = root / "fallback.m4v"
            part = part_path_for(out)
            part.write_bytes(enc[: len(enc) - 20])
            stream = _StreamClient(enc, fail_on_range=True)

            def fake_http(url, body=b"", headers=None, method="GET"):
                return _Resp(enc)

            download_and_decrypt_classic(
                fake_http, asset, keys, out, verify_chunks=False,
                resume=True, stream_client=stream,
            )
            self.assertEqual(out.read_bytes(), expected)
            self.assertFalse(part.exists())
            self.assertTrue(stream.calls and stream.calls[0] > 0)


class MuxerWiringTests(unittest.TestCase):
    def test_resolve_muxer_mapping(self) -> None:
        self.assertEqual(resolve_muxer("none"), "python")
        self.assertEqual(resolve_muxer("python"), "python")
        self.assertEqual(resolve_muxer("ffmpeg"), "ffmpeg")
        self.assertEqual(resolve_muxer("auto"), "auto")
        self.assertEqual(resolve_muxer(""), "python")
        with self.assertRaises(ConfigError):
            resolve_muxer("bogus")

    def test_mux_av_tracks_auto_falls_back_to_ffmpeg(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            video = root / "v.mp4"
            audio = root / "a.m4a"
            video.write_bytes(b"v")
            audio.write_bytes(b"a")
            out = root / "out.mp4"

            def _fake_ffmpeg(v, a, part, *, faststart, ffmpeg_bin):
                Path(part).write_bytes(b"FFMPEG")

            with mock.patch("hiro.mux.mux_av_fmp4_files", side_effect=RuntimeError("boom")) as py_mux, \
                    mock.patch("hiro.media_pipeline._mux_av_tracks_ffmpeg", side_effect=_fake_ffmpeg) as ff_mux:
                written = mux_av_tracks(video, audio, out, muxer="auto")
            self.assertEqual(written, out)
            self.assertEqual(out.read_bytes(), b"FFMPEG")
            py_mux.assert_called_once()
            ff_mux.assert_called_once()

    def test_download_and_decrypt_dual_hls_reports_resolved_muxer(self) -> None:
        key = bytes(range(16))
        init = build_init()
        seg = build_segment([bytes(range(64))], key)
        urls = {
            "https://cdn.example/init.mp4": init,
            "https://cdn.example/seg0.m4s": seg,
        }

        def fake_http(url, body=b"", headers=None, method="GET"):
            return _Resp(urls[url])

        def media():
            return SimpleNamespace(
                map_uri="init.mp4", map_range="",
                parts=[SimpleNamespace(uri="seg0.m4s", key=None, ranged=False)],
                segments=None,
            )

        with tempfile.TemporaryDirectory() as td, \
                mock.patch("hiro.media_pipeline.mux_av_tracks",
                           side_effect=lambda v, a, tgt, **kw: (Path(tgt).write_bytes(b"x"), Path(tgt))[1]) as muxer:
            from hiro.media_pipeline import download_and_decrypt_dual_hls

            _written, info = download_and_decrypt_dual_hls(
                fake_http, media(), "https://cdn.example/", key,
                media(), "https://cdn.example/", key,
                Path(td) / "out.mp4", muxer="auto",
            )
        self.assertEqual(info["muxer"], "auto")
        self.assertEqual(muxer.call_args.kwargs.get("muxer"), "auto")


class RadioMuxerForwardingTests(unittest.TestCase):
    def _run_dual(self, muxer: str):
        from hiro import radio as radio_mod

        class _RadioResp:
            status = 200
            body = b"#EXTM3U\n"

        class _Pl:
            endlist = True
            segments: list = []

        def fake_http(url, body=b"", headers=None, method="GET"):
            return _RadioResp()

        calls: list[dict] = []

        def fake_stream(http, store_client, session, url, cert_der, out_path, **kwargs):
            Path(out_path).write_bytes(b"track")
            return {
                "key_uris": ["k"], "duration_requested": 1.0, "duration_recorded": 1.0,
                "segments_recorded": 1, "key_rotations": 0, "polls": 0,
                "base_decode_time": 0.0, "is_vod": True,
            }

        def fake_mux(video, audio, target, **kwargs):
            calls.append(kwargs)
            Path(target).write_bytes(b"muxed")

        with tempfile.TemporaryDirectory() as td, \
                mock.patch("hiro.radio.parse_radio_media_playlist", return_value=_Pl()), \
                mock.patch("hiro.radio.record_radio_stream", side_effect=fake_stream), \
                mock.patch("hiro.radio.mux_av_tracks", side_effect=fake_mux):
            radio_mod.record_radio_dual_stream(
                fake_http, None, None, "https://cdn.example/v.m3u8", "https://cdn.example/a.m3u8",
                None, Path(td) / "out.mp4", muxer=muxer,
            )
        return calls

    def test_dual_stream_forwards_muxer_python(self) -> None:
        calls = self._run_dual("python")
        self.assertTrue(calls)
        self.assertTrue(all(c.get("muxer") == "python" for c in calls))

    def test_dual_stream_forwards_muxer_auto(self) -> None:
        calls = self._run_dual("auto")
        self.assertTrue(calls)
        self.assertTrue(all(c.get("muxer") == "auto" for c in calls))


if __name__ == "__main__":
    unittest.main()
