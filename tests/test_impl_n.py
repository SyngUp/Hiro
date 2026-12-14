"""Regression tests for IMPL-N: playlist cover sidecar uses playlist artwork, never per-track covers."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hiro.live import CatalogCollection, CatalogTrack, fetch_amp_catalog_tracks
from hiro.runtime import (
    MediaOutputs,
    Runtime,
    _write_collection_cover,
    _write_cover_sidecar,
)


def _track(adam_id: str, title: str, artist: str = "Band", **kw) -> CatalogTrack:
    return CatalogTrack(adam_id=adam_id, title=title, artist=artist, **kw)


def _collection(kind: str = "playlist", **kw) -> CatalogCollection:
    return CatalogCollection(
        kind=kind,
        resource_id="pl.demo",
        storefront="jp",
        title="My List",
        tracks=(_track("101", "One"), _track("102", "Two")),
        source="amp-catalog",
        **kw,
    )


def _fake_result(target) -> dict:
    return {
        "output": str(target),
        "bytes": 1,
        "variant": "v",
        "key_uri": "k",
        "metadata_applied": True,
        "artwork_embedded": False,
        "lyrics_status": "unavailable",
        "faststart": True,
    }


class _Resp:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self.body = body


class CatalogCollectionArtworkTests(unittest.TestCase):
    def test_defaults_are_empty(self) -> None:
        col = _collection()
        self.assertEqual(col.artwork_url, "")
        self.assertEqual(col.artwork_width, 0)
        self.assertEqual(col.artwork_height, 0)

    def test_to_dict_omits_empty_artwork(self) -> None:
        self.assertNotIn("artwork_url", _collection().to_dict())

    def test_to_dict_includes_artwork_when_set(self) -> None:
        col = _collection(artwork_url="https://cdn/art.jpg", artwork_width=1400, artwork_height=1400)
        self.assertEqual(col.to_dict()["artwork_url"], "https://cdn/art.jpg")

    def test_amp_playlist_collects_artwork(self) -> None:
        def handler(url, body, headers, method):
            return _Resp(200, json.dumps({
                "data": [{
                    "id": "pl.p1",
                    "type": "playlists",
                    "attributes": {
                        "name": "My Playlist",
                        "artwork": {"url": "https://cdn/art.jpg", "width": 1400, "height": 1400},
                    },
                    "relationships": {"tracks": {"data": [
                        {"id": "3001", "type": "songs", "attributes": {"name": "One"}},
                    ]}},
                }],
            }).encode("utf-8"))

        col = fetch_amp_catalog_tracks(handler, "playlist", "pl.p1", "jp", "dev-jwt")
        self.assertEqual(col.artwork_url, "https://cdn/art.jpg")
        self.assertEqual(col.artwork_width, 1400)
        self.assertEqual(col.artwork_height, 1400)

    def test_amp_playlist_without_artwork_defaults_empty(self) -> None:
        def handler(url, body, headers, method):
            return _Resp(200, json.dumps({
                "data": [{
                    "id": "pl.p2",
                    "type": "playlists",
                    "attributes": {"name": "No Art"},
                    "relationships": {"tracks": {"data": [
                        {"id": "4001", "type": "songs", "attributes": {"name": "Song"}},
                    ]}},
                }],
            }).encode("utf-8"))

        col = fetch_amp_catalog_tracks(handler, "playlist", "pl.p2", "jp", "dev-jwt")
        self.assertEqual(col.artwork_url, "")


class CollectionCoverWriteTests(unittest.TestCase):
    def test_writes_single_jpg_cover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = {"save_sidecars": True, "fsync": False, "traced_http": object()}
            col = _collection(artwork_url="https://cdn/art.jpg", artwork_width=1400, artwork_height=1400)
            with patch("hiro.runtime.fetch_artwork_cached", return_value=(b"IMG", "image/jpeg")):
                out = _write_collection_cover(Path(tmp), col, ctx, artwork_size=1000)
            self.assertIsNotNone(out)
            self.assertEqual(Path(out).name, "cover.jpg")
            self.assertEqual((Path(tmp) / "cover.jpg").read_bytes(), b"IMG")

    def test_png_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = {"save_sidecars": True, "fsync": False, "traced_http": object()}
            col = _collection(artwork_url="https://cdn/art.png")
            with patch("hiro.runtime.fetch_artwork_cached", return_value=(b"P", "image/png")):
                out = _write_collection_cover(Path(tmp), col, ctx)
            self.assertEqual(Path(out).name, "cover.png")

    def test_no_artwork_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = {"save_sidecars": True, "fsync": False, "traced_http": object()}
            with patch("hiro.runtime.fetch_artwork_cached") as fetch:
                out = _write_collection_cover(Path(tmp), _collection(), ctx)
            self.assertIsNone(out)
            fetch.assert_not_called()
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_first_download_creates_playlist_cover_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "playlists" / "My List"
            ctx = {"save_sidecars": True, "traced_http": object()}
            with patch("hiro.runtime.fetch_artwork_cached", return_value=(b"cover", "image/jpeg")):
                path = _write_collection_cover(directory, _collection(artwork_url="https://cdn/art.jpg"), ctx)
            self.assertEqual(path, str(directory / "cover.jpg"))
            self.assertEqual((directory / "cover.jpg").read_bytes(), b"cover")

    def test_disabled_cover_does_not_fetch_playlist_artwork(self) -> None:
        col = _collection(artwork_url="https://cdn/art.jpg")
        for options in ({"save_sidecars": False}, {"media_outputs": MediaOutputs(artwork_sidecar=False)}):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as tmp:
                ctx = {**options, "fsync": False, "traced_http": object()}
                with patch("hiro.runtime.fetch_artwork_cached") as fetch:
                    out = _write_collection_cover(Path(tmp), col, ctx)
                self.assertIsNone(out)
                fetch.assert_not_called()


class PlaylistRunWiringTests(unittest.TestCase):
    def _ctx(self) -> dict:
        return {
            "normalized_source": "subplayback",
            "control_requests": [],
            "stats": {"media_request_count": 0},
            "precheck": None,
            "traced_http": object(),
        }

    def _run(self, kind: str):
        flags: list = []
        cover_calls: list = []
        rt = object.__new__(Runtime)
        with tempfile.TemporaryDirectory() as tmp:
            prev = os.getcwd()
            os.chdir(tmp)
            try:
                def fake_exec(ctx, **kw):
                    flags.append(kw.get("write_track_cover"))
                    return _fake_result(kw["target"])

                col = _collection(kind=kind)
                with patch.object(rt, "_prepare_run_context", side_effect=lambda **kw: self._ctx()), \
                     patch.object(rt, "_run_subscription_precheck", lambda c: None), \
                     patch.object(rt, "_ensure_run_certificate", lambda c: (None, None)), \
                     patch.object(rt, "_start_lease", lambda c: None), \
                     patch.object(rt, "_renew_lease_if_needed", lambda c: None), \
                     patch.object(rt, "_stop_lease", lambda c: None), \
                     patch.object(rt, "_resolve_catalog", lambda c, link: col), \
                     patch.object(rt, "_execute_track_with_fallback", fake_exec), \
                     patch("hiro.runtime._write_collection_cover", side_effect=lambda *a, **k: cover_calls.append(a) or "x"):
                    summary = rt.run("https://music.apple.com/jp/playlist/demo/pl.demo", "alac", None)
            finally:
                os.chdir(prev)
        return summary, flags, cover_calls

    def test_playlist_skips_per_track_cover_and_writes_collection_cover_once(self) -> None:
        summary, flags, cover_calls = self._run("playlist")
        self.assertEqual(summary["succeeded_count"], 2)
        self.assertEqual(summary["collection"]["artwork_sidecar"], "x")
        self.assertEqual(flags, [False, False])
        self.assertEqual(len(cover_calls), 1)

    def test_album_keeps_per_track_cover_and_writes_no_collection_cover(self) -> None:
        summary, flags, cover_calls = self._run("album")
        self.assertEqual(summary["succeeded_count"], 2)
        self.assertEqual(flags, [True, True])
        self.assertEqual(len(cover_calls), 0)


class PlaylistBatchWiringTests(unittest.TestCase):
    def test_run_batch_playlist_vs_single_flags(self) -> None:
        flags: list = []
        cover_calls: list = []
        rt = object.__new__(Runtime)
        with tempfile.TemporaryDirectory() as tmp:
            prev = os.getcwd()
            os.chdir(tmp)
            try:
                def fake_exec(ctx, **kw):
                    flags.append((Path(kw["target"]).name, kw.get("write_track_cover")))
                    return _fake_result(kw["target"])

                def fake_resolve_meta(ctx, link, adam_id):
                    return _track(adam_id, "Single")

                ctx = {
                    "normalized_source": "subplayback",
                    "control_requests": [],
                    "stats": {"media_request_count": 0},
                    "precheck": None,
                    "traced_http": object(),
                }
                with patch.object(rt, "_prepare_run_context", side_effect=lambda **kw: ctx), \
                     patch.object(rt, "_run_subscription_precheck", lambda c: None), \
                     patch.object(rt, "_ensure_run_certificate", lambda c: (None, None)), \
                     patch.object(rt, "_start_lease", lambda c: None), \
                     patch.object(rt, "_renew_lease_if_needed", lambda c: None), \
                     patch.object(rt, "_stop_lease", lambda c: None), \
                     patch.object(rt, "_resolve_catalog", lambda c, link: _collection()), \
                     patch.object(rt, "_resolve_song_meta", fake_resolve_meta), \
                     patch.object(rt, "prefetch_song_metadata", lambda c, pairs: None), \
                     patch.object(rt, "_execute_track_with_fallback", fake_exec), \
                     patch("hiro.runtime._write_collection_cover", side_effect=lambda *a, **k: cover_calls.append(a) or "x"):
                    summary = rt.run_batch(
                        [
                            "https://music.apple.com/jp/playlist/demo/pl.demo",
                            "https://music.apple.com/jp/song/x/5001",
                        ],
                        "alac",
                        None,
                        song_concurrency=1,
                    )
            finally:
                os.chdir(prev)
        self.assertEqual(summary["succeeded_count"], 3)
        self.assertEqual(summary["collections"][0]["artwork_sidecar"], "x")
        self.assertEqual(len(flags), 3)
        self.assertEqual(sum(1 for _n, f in flags if f is False), 2)
        self.assertEqual(sum(1 for _n, f in flags if f is True), 1)
        self.assertEqual(len(cover_calls), 1)


if __name__ == "__main__":
    unittest.main()
