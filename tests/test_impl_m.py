"""IMPL-M: SUBTITLES rendition parsing, WebVTT merge, sidecar download, and radio wiring."""

from __future__ import annotations

import inspect
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hiro import m3u8, radio
from hiro.errors import ConfigError


MASTER_WITH_SUBS = "\n".join([
    "#EXTM3U",
    '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aac_256",NAME="Audio",LANGUAGE="en",DEFAULT=YES,URI="a/256.m3u8"',
    '#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID="cc",NAME="English",LANGUAGE="en",FORCED=NO,CHARACTERISTICS="public.accessibility.transcribes-spoken-dialog",URI="vtt/en.m3u8"',
    '#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID="cc",NAME="Deutsch",LANGUAGE="de",FORCED=YES,URI="vtt/de.m3u8"',
    '#EXT-X-STREAM-INF:BANDWIDTH=2256000,RESOLUTION=960x540,CODECS="avc1.64001f,mp4a.40.2",AUDIO="aac_256",SUBTITLES="cc"',
    "v/2000.m3u8",
])

MASTER_NO_SUBS = "\n".join([
    "#EXTM3U",
    '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aac_256",NAME="Audio",URI="a/256.m3u8"',
    '#EXT-X-STREAM-INF:BANDWIDTH=256000,CODECS="mp4a.40.2",AUDIO="aac_256"',
    "a.m3u8",
])


class Resp:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self.body = body


def _http_for_playlist(body: bytes):
    def _call(url, _body, _headers, _method="GET"):
        return Resp(200, body)
    return _call


class MasterSubtitleTests(unittest.TestCase):
    def test_subtitle_rendition_fields(self) -> None:
        master = m3u8.parse_master(MASTER_WITH_SUBS)
        subs = master.subtitle_renditions()
        self.assertEqual(len(subs), 2)
        self.assertTrue(all(r.is_subtitles for r in subs))
        self.assertFalse(any(r.is_audio for r in subs))
        en = master.subtitle_renditions("cc")[0]
        self.assertEqual(en.language, "en")
        self.assertEqual(en.name, "English")
        self.assertEqual(en.uri, "vtt/en.m3u8")
        self.assertFalse(en.forced)
        self.assertTrue(master.subtitle_renditions("cc")[1].forced)

    def test_variant_carries_subtitles_group(self) -> None:
        master = m3u8.parse_master(MASTER_WITH_SUBS)
        self.assertEqual(master.variants[0].subtitles, "cc")

    def test_no_subtitles_is_empty_and_audio_intact(self) -> None:
        master = m3u8.parse_master(MASTER_NO_SUBS)
        self.assertEqual(master.subtitle_renditions(), ())
        self.assertEqual(len(master.audio_renditions()), 1)
        self.assertEqual(master.variants[0].subtitles, "")

    def test_group_filter_unknown_returns_empty(self) -> None:
        master = m3u8.parse_master(MASTER_WITH_SUBS)
        self.assertEqual(master.subtitle_renditions("missing"), ())


class MergeTests(unittest.TestCase):
    def test_merge_drops_repeated_headers(self) -> None:
        seg1 = "WEBVTT\nX-TIMESTAMP-MAP=LOCAL:00:00:00.000,MPEGTS:900000\n\n00:00:00.000 --> 00:00:01.000\nhi\n"
        seg2 = "WEBVTT\nX-TIMESTAMP-MAP=LOCAL:00:00:00.000,MPEGTS:900000\n\n00:00:01.000 --> 00:00:02.000\nbye\n"
        merged = radio.merge_webvtt_segments([seg1, seg2])
        self.assertTrue(merged.startswith("WEBVTT\n\n"))
        self.assertEqual(merged.count("WEBVTT"), 1)
        self.assertIn("hi", merged)
        self.assertIn("bye", merged)
        self.assertLess(merged.index("hi"), merged.index("bye"))

    def test_merge_skips_empty_segment(self) -> None:
        empty = "WEBVTT\nX-TIMESTAMP-MAP=LOCAL:00:00:00.000,MPEGTS:900000\n\n"
        cue = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nalpha\n"
        self.assertEqual(radio.merge_webvtt_segments([empty, cue]), "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nalpha\n")

    def test_merge_empty_list(self) -> None:
        self.assertEqual(radio.merge_webvtt_segments([]), "WEBVTT\n\n")


PLAYLIST_PLAIN = "\n".join([
    "#EXTM3U",
    "#EXT-X-PLAYLIST-TYPE:VOD",
    "#EXTINF:6,",
    "20261202/fileSequence_1.vtt",
    "#EXTINF:6,",
    "20261202/fileSequence_2.vtt",
    "#EXT-X-ENDLIST",
])

PLAYLIST_KEYED = "\n".join([
    "#EXTM3U",
    '#EXT-X-MAP:URI="sub_init.mp4"',
    '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://linear/seg-key",KEYFORMAT="com.apple.streamingkeydelivery"',
    "#EXTINF:6,",
    "20261202/fileSequence_9.vtt",
    "#EXT-X-ENDLIST",
])


def _seg_body(url: str) -> bytes:
    if url.endswith("fileSequence_1.vtt"):
        return b"WEBVTT\nX-TIMESTAMP-MAP=LOCAL:00:00:00.000,MPEGTS:900000\n\n00:00:00.000 --> 00:00:01.000\none\n"
    if url.endswith("fileSequence_2.vtt"):
        return b"WEBVTT\nX-TIMESTAMP-MAP=LOCAL:00:00:00.000,MPEGTS:900000\n\n00:00:01.000 --> 00:00:02.000\ntwo\n"
    return b"WEBVTT\n\n00:00:02.000 --> 00:00:03.000\nencrypted\n"


class DownloadTests(unittest.TestCase):
    def _run(self, tmp: Path, playlist_body: bytes, tracks, **kwargs):
        http = _http_for_playlist(playlist_body)
        with patch("hiro.radio._fetch_range_with_retry", side_effect=lambda _http, url, *a, **k: _seg_body(url)):
            return radio.download_radio_subtitles(http, tracks, tmp / "episode.mp4", overwrite=True, **kwargs)

    def test_plaintext_sidecar_written(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            res = self._run(tmp, PLAYLIST_PLAIN.encode(), [{"url": "https://cdn.example/vtt/index.m3u8", "language": "en", "name": "English"}])
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0]["mode"], "sidecar")
            self.assertIn("output", res[0])
            out = Path(res[0]["output"])
            self.assertEqual(out.name, "episode.vtt")
            body = out.read_text(encoding="utf-8")
            self.assertTrue(body.startswith("WEBVTT"))
            self.assertIn("one", body)
            self.assertIn("two", body)
            self.assertEqual(res[0]["cues"], 2)

    def test_multi_language_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            tracks = [
                {"url": "https://cdn.example/en.m3u8", "language": "en"},
                {"url": "https://cdn.example/de.m3u8", "language": "de"},
            ]
            res = self._run(tmp, PLAYLIST_PLAIN.encode(), tracks)
            names = sorted(Path(r["output"]).name for r in res)
            self.assertEqual(names, ["episode.de.vtt", "episode.en.vtt"])

    def test_off_mode_returns_empty(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            res = self._run(tmp, PLAYLIST_PLAIN.encode(), [{"url": "u", "language": "en"}], mode="off")
            self.assertEqual(res, [])
            self.assertEqual(list(tmp.glob("*.vtt")), [])

    def test_embed_falls_back_to_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            res = self._run(tmp, PLAYLIST_PLAIN.encode(), [{"url": "u", "language": "en"}], mode="embed")
            self.assertEqual(res[0]["mode"], "sidecar")
            self.assertTrue(res[0]["embed_fallback"])
            self.assertTrue((tmp / "episode.vtt").exists())

    def test_encrypted_subtitle_uses_decrypt_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            seen = {}
            def key_fetcher(key_info):
                seen["key_uri"] = key_info.uri
                class M:
                    key = b"K" * 16
                    iv = b"I" * 16
                return M()
            def decrypt_fn(seg, raw, material):
                seen["decrypt_called"] = True
                return b"WEBVTT\n\n00:00:02.000 --> 00:00:03.000\nencrypted\n"
            res = self._run(tmp, PLAYLIST_KEYED.encode(), [{"url": "u", "language": "en"}], key_fetcher=key_fetcher, decrypt_fn=decrypt_fn)
            self.assertTrue(seen.get("decrypt_called"))
            self.assertEqual(seen.get("key_uri"), "skd://linear/seg-key")
            self.assertEqual(res[0].get("error_type"), None)
            self.assertIn("encrypted", Path(res[0]["output"]).read_text(encoding="utf-8"))


class WiringTests(unittest.TestCase):
    def test_validate_mode(self) -> None:
        self.assertEqual(radio.validate_subtitles_mode(None), "sidecar")
        self.assertEqual(radio.validate_subtitles_mode("EMBED"), "embed")
        with self.assertRaises(ConfigError):
            radio.validate_subtitles_mode("bogus")

    def test_dual_stream_accepts_subtitle_params(self) -> None:
        params = inspect.signature(radio.record_radio_dual_stream).parameters
        self.assertIn("subtitle_tracks", params)
        self.assertIn("subtitles", params)

    def test_run_radio_accepts_subtitles(self) -> None:
        from hiro.runtime import Runtime
        params = inspect.signature(Runtime.run_radio).parameters
        self.assertIn("subtitles", params)


if __name__ == "__main__":
    unittest.main()