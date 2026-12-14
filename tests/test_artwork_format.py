"""Tests for configurable cover artwork format (jpg/png) across URL, config, CLI, and runtime."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hiro import cli, radio
from hiro.config import apply_config_to_parser, load_config
from hiro.errors import ConfigError
from hiro.live import (
    ARTWORK_FORMATS,
    CatalogCollection,
    CatalogTrack,
    CoverCache,
    DEFAULT_ARTWORK_FORMAT,
    fetch_artwork,
    format_artwork_url,
    validate_artwork_format,
)
from hiro.media import IMAGE_TYPE_PNG, build_ilst_box, _iter_raw_boxes
from hiro.runtime import MediaOutputs, Runtime, _write_collection_cover, _write_cover_sidecar
from hiro.urls import StoreLink

FAKE_JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 32
FAKE_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


class _FakeResp:
    def __init__(self, status: int, body: bytes, headers: dict | None = None) -> None:
        self.status = status
        self.body = body
        self.headers = headers or {}


class ArtworkFormatValidationAndUrlTests(unittest.TestCase):
    def test_validate_artwork_format(self) -> None:
        self.assertEqual(DEFAULT_ARTWORK_FORMAT, "jpg")
        self.assertEqual(ARTWORK_FORMATS, ("jpg", "png"))
        for raw, expected in (
            ("jpg", "jpg"),
            ("JPG", "jpg"),
            ("jpeg", "jpg"),
            (" JPEG ", "jpg"),
            ("png", "png"),
            (" PNG ", "png"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(validate_artwork_format(raw), expected)

        for bad in ("webp", "gif", "bmp", "", "   ", 123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError):
                    validate_artwork_format(bad)  # type: ignore[arg-type]

    def test_format_artwork_url_rewrites_formats_and_preserves_parent_path(self) -> None:
        cases = (
            (
                "placeholder_png",
                "https://is1-ssl.mzstatic.com/image/thumb/x/cover.rgb.jpg/{w}x{h}bb.{f}",
                {"size": 600, "artwork_format": "png"},
                "https://is1-ssl.mzstatic.com/image/thumb/x/cover.rgb.jpg/600x600bb.png",
            ),
            (
                "literal_jpg_template_to_png",
                "https://is1-ssl.mzstatic.com/image/thumb/Music115/006025.rgb.jpg/{w}x{h}bb.jpg",
                {"size": 600, "artwork_format": "png"},
                "https://is1-ssl.mzstatic.com/image/thumb/Music115/006025.rgb.jpg/600x600bb.png",
            ),
            (
                "literal_jpg_with_query_to_png",
                "https://is1-ssl.mzstatic.com/image/thumb/x/{w}x{h}cc.jpg?foo=1#bar",
                {"size": 1000, "artwork_format": "png"},
                "https://is1-ssl.mzstatic.com/image/thumb/x/1000x1000cc.png?foo=1#bar",
            ),
            (
                "lookup_concrete_jpg_to_png",
                "https://is1-ssl.mzstatic.com/image/thumb/x/006025.rgb.jpg/100x100bb.jpg",
                {"size": 600, "artwork_format": "png"},
                "https://is1-ssl.mzstatic.com/image/thumb/x/006025.rgb.jpg/600x600bb.png",
            ),
            (
                "lookup_concrete_png_to_jpg_via_jpeg_alias",
                "https://is1-ssl.mzstatic.com/image/thumb/x/100x100bb.png",
                {"size": 600, "artwork_format": "jpeg"},
                "https://is1-ssl.mzstatic.com/image/thumb/x/600x600bb.jpg",
            ),
            (
                "max_variant_template_png",
                "https://is1-ssl.mzstatic.com/image/thumb/x/{w}x{h}bb.{f}",
                {"size": "max", "artwork_format": "png"},
                "https://is1-ssl.mzstatic.com/image/thumb/x/10000x0w-999.png",
            ),
            (
                "max_variant_lookup_png",
                "https://is1-ssl.mzstatic.com/image/thumb/x/100x100bb.jpg",
                {"variant": "max", "artwork_format": "png"},
                "https://is1-ssl.mzstatic.com/image/thumb/x/10000x0w-999.png",
            ),
            (
                "original_variant_unchanged",
                "https://is1-ssl.mzstatic.com/image/thumb/x/600x600bb.jpg",
                {"variant": "original", "artwork_format": "png"},
                "https://a5.mzstatic.com/us/r1000/0/x",
            ),
            (
                "static_non_template_url_unchanged",
                "https://cdn.example/cover.jpg",
                {"size": 600, "artwork_format": "png"},
                "https://cdn.example/cover.jpg",
            ),
        )
        for label, tmpl, kwargs, expected in cases:
            with self.subTest(label=label):
                self.assertEqual(format_artwork_url(tmpl, **kwargs), expected)

        with self.assertRaises(ConfigError):
            format_artwork_url("", artwork_format="webp")


class ArtworkFetchAndCacheFormatTests(unittest.TestCase):
    def test_fetch_artwork_and_fallback_preserve_png_format(self) -> None:
        calls: list[str] = []

        def http(url, body, headers, method):
            calls.append(url)
            if "10000x0w-999" in url or "a5.mzstatic.com" in url:
                return _FakeResp(404, b"")
            return _FakeResp(200, FAKE_PNG, {"Content-Type": "image/png"})

        tmpl = "https://is1-ssl.mzstatic.com/image/thumb/x/{w}x{h}bb.jpg"
        self.assertEqual(
            fetch_artwork(http, tmpl, size="max", artwork_format="png"),
            (FAKE_PNG, "image/png"),
        )
        self.assertEqual(
            calls,
            [
                "https://is1-ssl.mzstatic.com/image/thumb/x/10000x0w-999.png",
                "https://is1-ssl.mzstatic.com/image/thumb/x/5000x5000bb.png",
            ],
        )

        calls.clear()
        self.assertEqual(
            fetch_artwork(http, tmpl, variant="original", artwork_format="png"),
            (FAKE_PNG, "image/png"),
        )
        self.assertEqual(
            calls,
            [
                "https://a5.mzstatic.com/us/r1000/0/x",
                "https://is1-ssl.mzstatic.com/image/thumb/x/5000x5000bb.png",
            ],
        )

    def test_cover_cache_separates_png_and_deduplicates_jpeg_alias(self) -> None:
        calls: list[str] = []

        def http(url, body, headers, method):
            calls.append(url)
            if url.endswith(".png"):
                return _FakeResp(200, FAKE_PNG, {"Content-Type": "image/png"})
            return _FakeResp(200, FAKE_JPEG, {"Content-Type": "image/jpeg"})

        cache = CoverCache()
        tmpl = "https://img.example/{w}x{h}bb.jpg"
        self.assertEqual(cache.get(http, tmpl, size=600, artwork_format="jpg"), (FAKE_JPEG, "image/jpeg"))
        self.assertEqual(cache.get(http, tmpl, size=600, artwork_format="jpeg"), (FAKE_JPEG, "image/jpeg"))
        self.assertEqual(cache.get(http, tmpl, size=600, artwork_format="png"), (FAKE_PNG, "image/png"))
        self.assertEqual(
            calls,
            [
                "https://img.example/600x600bb.jpg",
                "https://img.example/600x600bb.png",
            ],
        )
        self.assertEqual(len(cache), 2)


class ConfigAndCliArtworkFormatTests(unittest.TestCase):
    def test_config_loads_and_applies_artwork_format(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "hiro.toml"
            cfg_path.write_text('artwork_format = "png"\n', encoding="utf-8")
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.global_values["artwork_format"], "png")

            parser = cli.build_parser(config=cfg)
            run_args = parser.parse_args(["run", "https://music.apple.com/jp/song/x/1"])
            self.assertEqual(run_args.artwork_format, "png")
            radio_args = parser.parse_args(["radio", "ra.978194965"])
            self.assertEqual(radio_args.artwork_format, "png")

            # Explicit CLI flag overrides hiro.toml
            override_args = parser.parse_args(
                ["run", "https://music.apple.com/jp/song/x/1", "--artwork-format", "jpeg"]
            )
            self.assertEqual(override_args.artwork_format, "jpg")

            # Kebab-case key and jpeg alias in TOML
            cfg_path.write_text('[run]\nartwork-format = "JPEG"\n', encoding="utf-8")
            cfg2 = load_config(cfg_path)
            self.assertEqual(cfg2.values_for(("run",))["artwork_format"], "jpg")
            parser2 = cli.build_parser()
            apply_config_to_parser(parser2, cfg2)
            self.assertEqual(
                parser2.parse_args(["run", "https://music.apple.com/jp/song/x/1"]).artwork_format,
                "jpg",
            )

    def test_config_rejects_invalid_artwork_format(self) -> None:
        for snippet in ('artwork_format = "webp"\n', 'artwork_format = ""\n', "artwork_format = 123\n"):
            with self.subTest(snippet=snippet), tempfile.TemporaryDirectory() as td:
                cfg_path = Path(td) / "hiro.toml"
                cfg_path.write_text(snippet, encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(cfg_path)

    def test_cli_forwards_artwork_format_only_when_non_default(self) -> None:
        parser = cli.build_parser()
        with patch.object(cli.Runtime, "create") as mock_create, patch.object(cli, "emit_action_output"):
            mock_rt = mock_create.return_value
            mock_rt.run.return_value = {"output": "a.m4a", "bytes": 1}
            args_png = parser.parse_args(
                ["run", "https://music.apple.com/jp/song/x/1", "--artwork-format", "png"]
            )
            self.assertEqual(cli._run(args_png), 0)
            self.assertEqual(mock_rt.run.call_args.kwargs.get("artwork_format"), "png")

            mock_rt.run.reset_mock()
            args_default = parser.parse_args(["run", "https://music.apple.com/jp/song/x/1"])
            self.assertEqual(cli._run(args_default), 0)
            self.assertNotIn("artwork_format", mock_rt.run.call_args.kwargs)

            mock_rt.run_radio.return_value = {"mode": "radio", "output": "r.m4a", "bytes": 1}
            radio_png = parser.parse_args(["radio", "ra.978194965", "--artwork-format", "png"])
            self.assertEqual(cli._radio(radio_png), 0)
            self.assertEqual(mock_rt.run_radio.call_args.kwargs.get("artwork_format"), "png")


class RuntimeAndRadioArtworkFormatTests(unittest.TestCase):
    def test_prepare_metadata_sidecar_and_mp4_covr_use_png(self) -> None:
        requested_urls: list[str] = []

        def fake_http(url, body, headers, method):
            requested_urls.append(url)
            return _FakeResp(200, FAKE_PNG, {"Content-Type": "image/png"})

        rt = object.__new__(Runtime)
        track = CatalogTrack(
            adam_id="101",
            title="Song",
            artist="Artist",
            artwork_url="https://is1-ssl.mzstatic.com/image/thumb/x/cover.rgb.jpg/{w}x{h}bb.jpg",
            artwork_width=3000,
            artwork_height=3000,
        )
        link = StoreLink(kind="song", resource_id="101", storefront="jp", url="https://music.apple.com/jp/song/x/101")
        ctx = {"traced_http": fake_http, "save_sidecars": True, "fsync": False}
        with patch("hiro.runtime.COVER_CACHE", CoverCache()):
            media_meta, meta_info = rt._prepare_media_metadata(
                ctx,
                track,
                link=link,
                adam_id="101",
                embed_metadata=True,
                outputs=MediaOutputs(embed_lyrics=False, lyrics_sidecar=False),
                artwork_size=1200,
                artwork_format="png",
            )

        self.assertEqual(
            requested_urls,
            ["https://is1-ssl.mzstatic.com/image/thumb/x/cover.rgb.jpg/1200x1200bb.png"],
        )
        self.assertIsNotNone(media_meta)
        assert media_meta is not None
        self.assertEqual(media_meta.artwork_mime, "image/png")
        ilst = build_ilst_box(media_meta)
        covr_payloads = [
            bytes(ilst[payload:end])
            for box_type, _start, payload, end in _iter_raw_boxes(ilst, 8)
            if box_type == b"covr"
        ]
        self.assertEqual(len(covr_payloads), 1)
        self.assertEqual(int.from_bytes(covr_payloads[0][8:12], "big"), IMAGE_TYPE_PNG)
        self.assertEqual(covr_payloads[0][16:], FAKE_PNG)

        with tempfile.TemporaryDirectory() as td:
            audio = Path(td) / "01 Song.m4a"
            audio.write_bytes(b"x")
            sidecar = _write_cover_sidecar(audio, meta_info, ctx)
            self.assertIsNotNone(sidecar)
            assert sidecar is not None
            self.assertEqual(Path(sidecar).name, "cover.png")
            self.assertEqual(Path(sidecar).read_bytes(), FAKE_PNG)

    def test_collection_cover_and_station_info_forward_png_format(self) -> None:
        requested: list[str] = []

        def fake_http(url, body, headers, method):
            requested.append(url)
            return _FakeResp(200, FAKE_PNG, {"Content-Type": "image/png"})

        col = CatalogCollection(
            kind="playlist",
            resource_id="pl.1",
            storefront="jp",
            title="List",
            tracks=(),
            source="amp-catalog",
            artwork_url="https://is1-ssl.mzstatic.com/image/thumb/p/{w}x{h}cc.jpg",
            artwork_width=1400,
            artwork_height=1400,
        )
        with tempfile.TemporaryDirectory() as td, patch("hiro.runtime.COVER_CACHE", CoverCache()):
            out = _write_collection_cover(
                Path(td),
                col,
                {"save_sidecars": True, "fsync": False, "traced_http": fake_http},
                artwork_size=1000,
                artwork_format="png",
            )
            self.assertIsNotNone(out)
            assert out is not None
            self.assertEqual(Path(out).name, "cover.png")
            self.assertEqual(Path(out).read_bytes(), FAKE_PNG)
        self.assertEqual(requested, ["https://is1-ssl.mzstatic.com/image/thumb/p/1000x1000cc.png"])

        def station_http(url, body, headers, method):
            return _FakeResp(
                200,
                json.dumps({
                    "data": [{
                        "id": "ra.978194965",
                        "attributes": {
                            "name": "Apple Music 1",
                            "isLive": True,
                            "playParams": {"id": "ra.978194965"},
                            "artwork": {
                                "url": "https://is1-ssl.mzstatic.com/image/thumb/s/{w}x{h}sr.jpg",
                                "width": 2000,
                                "height": 2000,
                            },
                        },
                    }]
                }).encode("utf-8"),
            )

        info = radio.fetch_station_info(
            station_http,
            "ra.978194965",
            "jp",
            "api_tok",
            "mut_tok",
            artwork_size=1200,
            artwork_format="png",
        )
        self.assertEqual(
            info.artwork_url,
            "https://is1-ssl.mzstatic.com/image/thumb/s/1200x1200sr.png",
        )


if __name__ == "__main__":
    unittest.main()
