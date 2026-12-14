"""Offline regression tests for independent lyrics and artwork destinations."""
from dataclasses import replace
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from hiro.live import CatalogTrack
from hiro.runtime import MediaOutputs, Runtime, _media_outputs, _write_track_sidecars
from hiro.urls import StoreLink
from tests.test_impl_p_classic_fallback import _asset


class MediaOutputTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runtime = object.__new__(Runtime)
        self.link = StoreLink(kind="song", resource_id="101", storefront="jp", url="u")
        self.track = CatalogTrack(adam_id="101", title="Demo", artwork_url="https://example.org/art.jpg")
        self.ctx = dict(normalized_source="subplayback", traced_http=None, session=None,
                        control_requests=[], stats={"media_request_count": 0},
                        lyrics_format="lrc", save_sidecars=True, fsync=False)
        self.runtime._ensure_amp_lyrics_tokens = lambda ctx: ("dev", "user", None)
        ttml = '<tt><body><div><p begin="00:01.00">Hello</p></div></body></tt>'
        for name, value in (("fetch_amp_lyrics", {"ttml": ttml}), ("fetch_artwork_cached", (b"img", "image/jpeg"))):
            stub = patch("hiro.runtime." + name, return_value=value)
            stub.start()
            self.addCleanup(stub.stop)

    def classic(self, target, outputs, video=False):
        asset = _asset("HQ", 12)
        if video:
            asset = replace(asset, file_extension="m4v", kind="music-video", flavor="SDMV")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.touch()
        report = dict(metadata_applied=False, tracks_decrypted={}, boxes_patched=0,
                      chunk_verification={}, faststart=True)
        with patch("hiro.classic.derive_asset_keys", return_value={}), \
             patch("hiro.runtime.download_and_decrypt_classic", return_value=(target, report)) as writer:
            result = self.runtime._execute_classic_track(
                self.ctx, link=self.link, adam_id="101", doc={}, classic_assets=[asset],
                quality="aac", video_quality="best", target=target, cdn_headers={},
                track_meta=self.track, asset=asset, outputs=outputs,
            )
        return writer.call_args.kwargs["metadata"], result

    def test_classic_audio_uses_all_sixteen_combinations(self):
        for i, choices in enumerate(product((True, False), repeat=4)):
            with self.subTest(choices=choices):
                target = self.root / str(i) / "song.m4a"
                meta, result = self.classic(target, MediaOutputs(*choices))
                self.assertEqual((bool(meta.lyrics), target.with_suffix(".lrc").exists(),
                                  bool(meta.artwork), target.with_name("cover.jpg").exists()), choices)
                self.assertEqual(bool(result["lyrics_sidecar"]), choices[1])
                self.assertEqual(bool(result["artwork_sidecar"]), choices[3])

    def test_classic_video_skips_track_sidecars(self):
        for embed in (True, False):
            target = self.root / str(embed) / "video.m4v"
            meta, result = self.classic(target, MediaOutputs(embed_artwork=embed), video=True)
            self.assertEqual(bool(meta.artwork), embed)
            self.assertFalse(meta.lyrics)
            self.assertIsNone(result["lyrics_sidecar"])
            self.assertIsNone(result["artwork_sidecar"])
            self.assertEqual(list(target.parent.iterdir()), [target])

    def test_legacy_sidecar_default_is_shared(self):
        outputs = _media_outputs(self.ctx)
        self.assertEqual(outputs, MediaOutputs())
        self.assertEqual(_media_outputs({}), MediaOutputs(lyrics_sidecar=False, artwork_sidecar=False))
        _, info = self.runtime._prepare_media_metadata(self.ctx, self.track, link=self.link, adam_id="101")
        result = _write_track_sidecars(self.root / "song.m4a", info, self.ctx, outputs)
        self.assertTrue(Path(result["lyrics_sidecar"]).is_file())
        self.assertTrue(Path(result["artwork_sidecar"]).is_file())

    def test_failed_file_only_write_is_distinct_from_missing_lyrics(self):
        outputs = MediaOutputs(embed_lyrics=False, artwork_sidecar=False)
        _, info = self.runtime._prepare_media_metadata(
            self.ctx, self.track, link=self.link, adam_id="101", outputs=outputs,
        )
        with patch.object(Path, "open", side_effect=OSError("disk full")):
            result = _write_track_sidecars(self.root / "song.m4a", info, self.ctx, outputs)
        self.assertEqual(result["lyrics_status"], "sidecar_failed")
        self.assertIsNone(result["lyrics_sidecar"])
