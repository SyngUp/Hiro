"""Public acceptance tests for metadata language selection across Hiro."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from hiro import cli
from hiro.config import HiroConfig, load_config
from hiro.errors import ConfigError, FpsError
from hiro.live import (
    fetch_amp_artist_collection,
    fetch_amp_artist_songs,
    fetch_amp_catalog_tracks,
    fetch_amp_lyrics,
    fetch_amp_song_metadata,
    parse_ttml,
    render_lyrics,
    resolve_song_metadata,
    search_isrc,
)
from hiro.radio import fetch_station_info, fetch_station_next_tracks
from hiro.runtime import MediaOutputs, Runtime, _write_lyrics_sidecar
from hiro.urls import StoreLink
from tests.test_config_dryrun import _FakeResp, _InspectWorld, _make_fake_runtime


MULTI_LANG_TTML = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<tt xmlns="http://www.w3.org/ns/ttml" '
    'xmlns:itunes="http://music.apple.com/lyric-ttml-internal" '
    'xmlns:ttm="http://www.w3.org/ns/ttml#metadata" xml:lang="ja">'
    '<head><metadata><iTunesMetadata xmlns="http://music.apple.com/lyric-ttml-internal">'
    '<translations>'
    '<translation type="subtitle" xml:lang="zh-Hant"><text for="L1">繁體翻譯</text></translation>'
    '<translation type="subtitle" xml:lang="zh-Hans"><text for="L1">简体翻译</text></translation>'
    '<translation type="subtitle" xml:lang="en-US"><text for="L1">English translation</text></translation>'
    '</translations>'
    '</iTunesMetadata></metadata></head>'
    '<body><div>'
    '<p begin="00:01.000" end="00:03.000" itunes:key="L1">日本語の歌詞</p>'
    '</div></body></tt>'
)


def _query_map(url: str) -> dict[str, list[str]]:
    return parse_qs(urlsplit(url).query, keep_blank_values=True)


class LanguageValidationAndConfigTests(unittest.TestCase):
    """Validate language tag syntax, hiro.toml loading, and CLI overrides."""

    def test_validate_language_accepts_empty_and_valid_tags(self) -> None:
        from hiro.live import validate_language

        self.assertEqual(validate_language(None), "")
        self.assertEqual(validate_language(""), "")
        self.assertEqual(validate_language("   "), "")
        self.assertEqual(validate_language("en-US"), "en-US")
        self.assertEqual(validate_language(" zh-Hans_CN "), "zh-Hans_CN")
        self.assertEqual(validate_language("zh-Hans-CN"), "zh-Hans-CN")
        self.assertEqual(validate_language("ja-JP"), "ja-JP")
        self.assertEqual(validate_language("ja"), "ja")

    def test_validate_language_rejects_malformed_or_non_string_values(self) -> None:
        from hiro.live import validate_language

        for bad in ("en US", "en?foo=1", "en&l=ja", "123", "e", "en-", "en--US", "en/US", 123, True):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError):
                    validate_language(bad)  # type: ignore[arg-type]

    def test_toml_config_and_cli_override_including_empty_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "hiro.toml"
            cfg_path.write_text(
                '[defaults]\nlanguage = "en-US"\n\n[radio]\nlanguage = "ja-JP"\n',
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.values_for(("run",))["language"], "en-US")
            self.assertEqual(cfg.values_for(("radio",))["language"], "ja-JP")

            parser = cli.build_parser(config=cfg)
            run_default = parser.parse_args(["run", "https://music.apple.com/jp/song/demo/101"])
            self.assertEqual(run_default.language, "en-US")

            run_override = parser.parse_args(
                ["run", "--language", "zh-Hans-CN", "https://music.apple.com/jp/song/demo/101"],
            )
            self.assertEqual(run_override.language, "zh-Hans-CN")

            run_reset = parser.parse_args(
                ["run", "--language", "", "https://music.apple.com/jp/song/demo/101"],
            )
            self.assertEqual(run_reset.language, "")

            radio_default = parser.parse_args(["radio", "ra.123"])
            self.assertEqual(radio_default.language, "ja-JP")

            radio_override = parser.parse_args(["radio", "--language", "en-GB", "ra.123"])
            self.assertEqual(radio_override.language, "en-GB")

    def test_toml_config_rejects_invalid_language(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "hiro.toml"
            cfg_path.write_text('[run]\nlanguage = "not valid!"\n', encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertNotIn("unknown config key", str(ctx.exception).lower())


class AmpCatalogLanguageTests(unittest.TestCase):
    """Verify AMP catalog, pagination, MV, artist, ISRC, and radio language propagation."""

    def test_album_and_playlist_pagination_propagate_language_and_omit_when_empty(self) -> None:
        seen_urls: list[str] = []

        def fake_http(url: str, body: bytes, headers: dict, method: str) -> _FakeResp:
            seen_urls.append(url)
            if "/playlists/pl.1/tracks" in url:
                return _FakeResp(
                    200,
                    json.dumps({
                        "data": [{
                            "id": "202",
                            "type": "songs",
                            "attributes": {"name": "Track Two", "artistName": "Artist", "albumName": "Album"},
                        }],
                    }).encode(),
                )
            return _FakeResp(
                200,
                json.dumps({
                    "data": [{
                        "id": "pl.1",
                        "type": "playlists",
                        "attributes": {"name": "Localized Playlist"},
                        "relationships": {
                            "tracks": {
                                "data": [{
                                    "id": "201",
                                    "type": "songs",
                                    "attributes": {"name": "Track One", "artistName": "Artist", "albumName": "Album"},
                                }],
                                "next": "/v1/catalog/jp/playlists/pl.1/tracks?offset=1",
                            },
                        },
                    }],
                }).encode(),
            )

        col_default = fetch_amp_catalog_tracks(fake_http, "playlist", "pl.1", "jp", "dev-tok")
        self.assertEqual(len(col_default.tracks), 2)
        for u in seen_urls:
            self.assertNotIn("l", _query_map(u), f"default call must omit l: {u}")

        seen_urls.clear()
        col_en = fetch_amp_catalog_tracks(
            fake_http, "playlist", "pl.1", "jp", "dev-tok", language="en-US",
        )
        self.assertEqual(len(col_en.tracks), 2)
        self.assertEqual(len(seen_urls), 2)
        for u in seen_urls:
            self.assertEqual(_query_map(u).get("l"), ["en-US"], f"expected l=en-US on {u}")

    def test_song_and_music_video_metadata_use_matching_endpoint_and_language(self) -> None:
        seen_urls: list[str] = []

        def fake_http(url: str, body: bytes, headers: dict, method: str) -> _FakeResp:
            seen_urls.append(url)
            if "/v1/catalog/jp/music-videos/9001" in url:
                return _FakeResp(
                    200,
                    json.dumps({
                        "data": [{
                            "id": "9001",
                            "type": "music-videos",
                            "attributes": {"name": "Localized MV", "artistName": "MV Artist"},
                        }],
                    }).encode(),
                )
            if "/v1/catalog/jp/songs/1001" in url:
                return _FakeResp(
                    200,
                    json.dumps({
                        "data": [{
                            "id": "1001",
                            "type": "songs",
                            "attributes": {"name": "Localized Song", "artistName": "Song Artist"},
                        }],
                    }).encode(),
                )
            return _FakeResp(404, b"{}")

        song = fetch_amp_song_metadata(fake_http, "1001", "jp", "dev-tok", language="zh-Hans-CN")
        self.assertEqual(song.title, "Localized Song")
        self.assertEqual(_query_map(seen_urls[-1]).get("l"), ["zh-Hans-CN"])

        mv, _tok = resolve_song_metadata(
            fake_http,
            "9001",
            "jp",
            developer_token="dev-tok",
            language="en-US",
            kind="music-video",
        )
        self.assertIsNotNone(mv)
        assert mv is not None
        self.assertEqual(mv.title, "Localized MV")
        self.assertIn("/v1/catalog/jp/music-videos/9001", seen_urls[-1])
        self.assertEqual(_query_map(seen_urls[-1]).get("l"), ["en-US"])

    def test_artist_collection_and_isrc_propagate_language(self) -> None:
        seen_urls: list[str] = []

        def fake_http(url: str, body: bytes, headers: dict, method: str) -> _FakeResp:
            seen_urls.append(url)
            if "/artists/55/albums" in url:
                return _FakeResp(
                    200,
                    json.dumps({
                        "data": [{"id": "77", "type": "albums", "attributes": {"name": "Alb", "releaseDate": "2025-01-01"}}],
                    }).encode(),
                )
            if "/artists/55" in url:
                return _FakeResp(
                    200,
                    json.dumps({"data": [{"id": "55", "type": "artists", "attributes": {"name": "Art"}}]}).encode(),
                )
            if "/albums/77" in url:
                return _FakeResp(
                    200,
                    json.dumps({
                        "data": [{
                            "id": "77",
                            "type": "albums",
                            "attributes": {"name": "Alb"},
                            "relationships": {
                                "tracks": {"data": [{"id": "771", "type": "songs", "attributes": {"name": "S1"}}]},
                            },
                        }],
                    }).encode(),
                )
            if "filter[isrc]=USUM71703861" in url:
                return _FakeResp(
                    200,
                    json.dumps({
                        "data": [{"id": "881", "type": "songs", "attributes": {"name": "ISRC Song"}}],
                    }).encode(),
                )
            return _FakeResp(404, b"{}")

        col = fetch_amp_artist_collection(fake_http, "55", "jp", "dev-tok", language="en-US")
        self.assertEqual(len(col.tracks), 1)
        self.assertEqual(len(seen_urls), 3)
        for u in seen_urls:
            self.assertEqual(_query_map(u).get("l"), ["en-US"], f"missing l=en-US on {u}")

        seen_urls.clear()
        isrc_col = search_isrc(fake_http, "USUM71703861", "jp", "dev-tok", language="zh-Hans_CN")
        self.assertEqual(len(isrc_col.tracks), 1)
        self.assertEqual(_query_map(seen_urls[0]).get("l"), ["zh-Hans_CN"])

    def test_radio_station_info_and_next_tracks_propagate_language(self) -> None:
        seen_urls: list[str] = []

        def fake_http(url: str, body: bytes, headers: dict, method: str) -> _FakeResp:
            seen_urls.append(url)
            if "/stations/ra.99" in url:
                return _FakeResp(
                    200,
                    json.dumps({
                        "data": [{
                            "id": "ra.99",
                            "type": "stations",
                            "attributes": {
                                "name": "Station EN",
                                "playParams": {"id": "ra.99", "kind": "radioStation", "format": "tracks"},
                            },
                        }],
                    }).encode(),
                )
            if "/next-tracks/ra.99" in url:
                return _FakeResp(
                    200,
                    json.dumps({
                        "data": [{"id": "501", "type": "songs", "attributes": {"name": "Next Track"}}],
                    }).encode(),
                )
            return _FakeResp(404, b"{}")

        info = fetch_station_info(fake_http, "ra.99", "jp", "api-tok", "mut", language="en-US")
        self.assertEqual(info.name, "Station EN")
        self.assertEqual(_query_map(seen_urls[-1]).get("l"), ["en-US"])

        tracks = fetch_station_next_tracks(fake_http, "ra.99", "api-tok", "mut", limit=1, language="en-US")
        self.assertEqual(len(tracks), 1)
        self.assertEqual(_query_map(seen_urls[-1]).get("l"), ["en-US"])


class LyricsLanguageTests(unittest.TestCase):
    """Verify AMP localized lyrics fetching and TTML translation language selection."""

    def test_fetch_amp_lyrics_preserves_default_and_uses_localized_endpoints_when_set(self) -> None:
        seen_urls: list[str] = []

        def default_http(url: str, body: bytes, headers: dict, method: str) -> _FakeResp:
            seen_urls.append(url)
            return _FakeResp(
                200,
                json.dumps({"data": [{"attributes": {"ttml": MULTI_LANG_TTML}}]}).encode(),
            )

        res_default = fetch_amp_lyrics(default_http, "7001", "jp", "dev", "mut")
        self.assertIsNotNone(res_default)
        self.assertTrue(seen_urls[0].endswith("/v1/catalog/jp/songs/7001/lyrics"))

        seen_urls.clear()

        def fallback_http(url: str, body: bytes, headers: dict, method: str) -> _FakeResp:
            seen_urls.append(url)
            if "/syllable-lyrics" in url:
                return _FakeResp(404, b"{}")
            return _FakeResp(
                200,
                json.dumps({"data": [{"attributes": {"ttmlLocalizations": MULTI_LANG_TTML}}]}).encode(),
            )

        res_zh = fetch_amp_lyrics(fallback_http, "7001", "jp", "dev", "mut", language="zh-Hans_CN")
        self.assertIsNotNone(res_zh)
        self.assertEqual(len(seen_urls), 2)
        self.assertIn("/syllable-lyrics", seen_urls[0])
        self.assertIn("/lyrics", seen_urls[1])
        for u in seen_urls:
            q = _query_map(u)
            self.assertEqual(q.get("extend"), ["ttmlLocalizations"])
            self.assertEqual(q.get("l[lyrics]"), ["zh-Hans_CN"])

        with self.assertRaises(FpsError):
            fetch_amp_lyrics(
                lambda *a: _FakeResp(401, b"{}"), "7001", "jp", "dev", "mut", language="en-US",
            )

    def test_render_lyrics_selects_requested_translation_language(self) -> None:
        zh_hans = render_lyrics(MULTI_LANG_TTML, "lrc", translation=True, language="zh-Hans_CN")
        self.assertIn("简体翻译", zh_hans)
        self.assertNotIn("繁體翻譯", zh_hans)
        self.assertNotIn("English translation", zh_hans)

        en_lrc = render_lyrics(MULTI_LANG_TTML, "lrc", translation=True, language="en")
        self.assertIn("English translation", en_lrc)
        self.assertNotIn("简体翻译", en_lrc)

        fr_lrc = render_lyrics(MULTI_LANG_TTML, "lrc", translation=True, language="fr-FR")
        self.assertIn("日本語の歌詞", fr_lrc)
        self.assertNotIn("繁體翻譯", fr_lrc)
        self.assertNotIn("简体翻译", fr_lrc)
        self.assertNotIn("English translation", fr_lrc)


class CliDryRunLanguageTests(unittest.TestCase):
    """Verify end-to-end CLI --language propagation and URL ?l= non-adoption."""

    def test_cli_dry_run_forwards_language_and_ignores_url_query_l(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir()
            world = _InspectWorld()
            runtime = _make_fake_runtime(state_dir, world)
            session_path = state_dir / "session.json"
            buf = io.StringIO()
            with patch("hiro.cli.Runtime.create", return_value=runtime), \
                 patch("hiro.runtime.scrape_developer_token", return_value="dev-tok"), \
                 patch("hiro.cli.load_config", return_value=HiroConfig(path=None)), \
                 contextlib.redirect_stdout(buf):
                rc = cli.main([
                    "run",
                    "--dry-run",
                    "--skip-precheck",
                    "--language", "en-US",
                    "--state", str(state_dir),
                    "--session", str(session_path),
                    "https://music.apple.com/jp/album/demo/999?l=ja-JP",
                ])
            self.assertEqual(rc, 0)
            album_reqs = [u for _m, u in world.requests if "/v1/catalog/jp/albums/999" in u]
            self.assertTrue(album_reqs, world.requests)
            self.assertEqual(_query_map(album_reqs[0]).get("l"), ["en-US"])

            world.requests.clear()
            buf2 = io.StringIO()
            with patch("hiro.cli.Runtime.create", return_value=runtime), \
                 patch("hiro.runtime.scrape_developer_token", return_value="dev-tok"), \
                 patch("hiro.cli.load_config", return_value=HiroConfig(path=None)), \
                 contextlib.redirect_stdout(buf2):
                rc2 = cli.main([
                    "run",
                    "--dry-run",
                    "--skip-precheck",
                    "--state", str(state_dir),
                    "--session", str(session_path),
                    "https://music.apple.com/jp/album/demo/999?l=ja-JP",
                ])
            self.assertEqual(rc2, 0)
            album_reqs2 = [u for _m, u in world.requests if "/v1/catalog/jp/albums/999" in u]
            self.assertTrue(album_reqs2, world.requests)
            self.assertNotIn("l", _query_map(album_reqs2[0]), album_reqs2[0])

    def test_cli_radio_batch_mv_and_toml_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir()
            base_world = _InspectWorld()

            def world(url: str, body: bytes, headers: dict, method: str) -> _FakeResp:
                base_world.requests.append((str(method).upper(), str(url)))
                if "/v1/catalog/jp/stations/ra.77" in url:
                    return _FakeResp(
                        200,
                        json.dumps({
                            "data": [{
                                "id": "ra.77",
                                "type": "stations",
                                "attributes": {
                                    "name": "Station Localized",
                                    "playParams": {"id": "ra.77", "kind": "radioStation", "format": "tracks"},
                                },
                            }],
                        }).encode(),
                    )
                if "/v1/me/stations/next-tracks/ra.77" in url:
                    return _FakeResp(
                        200,
                        json.dumps({
                            "data": [{"id": "7701", "type": "songs", "attributes": {"name": "Radio Song"}}],
                        }).encode(),
                    )
                if "/v1/catalog/jp/music-videos/909" in url:
                    return _FakeResp(
                        200,
                        json.dumps({
                            "data": [{"id": "909", "type": "music-videos", "attributes": {"name": "MV Localized"}}],
                        }).encode(),
                    )
                return base_world(url, body, headers, method)

            runtime = _make_fake_runtime(state_dir, world)  # type: ignore[arg-type]
            session_path = state_dir / "session.json"
            cfg_path = root / "hiro.toml"
            cfg_path.write_text('[defaults]\nlanguage = "zh-Hans-CN"\n', encoding="utf-8")

            with patch("hiro.cli.Runtime.create", return_value=runtime), \
                 patch("hiro.runtime.scrape_developer_token", return_value="dev-tok"), \
                 patch.object(runtime, "_ensure_amp_lyrics_tokens", return_value=("api-tok", "mut", None)), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main([
                    "--config", str(cfg_path),
                    "radio", "--dry-run", "--skip-precheck", "--storefront", "jp",
                    "--state", str(state_dir), "--session", str(session_path), "ra.77",
                ])
            self.assertEqual(rc, 0)
            st_reqs = [u for _m, u in base_world.requests if "/stations/ra.77" in u]
            nt_reqs = [u for _m, u in base_world.requests if "/next-tracks/ra.77" in u]
            self.assertEqual(_query_map(st_reqs[0]).get("l"), ["zh-Hans-CN"])
            self.assertEqual(_query_map(nt_reqs[0]).get("l"), ["zh-Hans-CN"])

            base_world.requests.clear()
            with patch("hiro.cli.Runtime.create", return_value=runtime), \
                 patch("hiro.runtime.scrape_developer_token", return_value="dev-tok"), \
                 patch.object(runtime, "_ensure_amp_lyrics_tokens", return_value=("api-tok", "mut", None)), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc2 = cli.main([
                    "--config", str(cfg_path),
                    "run", "--dry-run", "--skip-precheck", "--language", "en-US",
                    "--state", str(state_dir), "--session", str(session_path),
                    "https://music.apple.com/jp/music-video/demo/909",
                    "https://music.apple.com/jp/station/demo/ra.77",
                ])
            self.assertEqual(rc2, 0)
            mv_reqs = [u for _m, u in base_world.requests if "/music-videos/909" in u]
            st_reqs2 = [u for _m, u in base_world.requests if "/stations/ra.77" in u]
            nt_reqs2 = [u for _m, u in base_world.requests if "/next-tracks/ra.77" in u]
            self.assertEqual(_query_map(mv_reqs[0]).get("l"), ["en-US"])
            self.assertEqual(_query_map(st_reqs2[0]).get("l"), ["en-US"])
            self.assertEqual(_query_map(nt_reqs2[0]).get("l"), ["en-US"])

            base_world.requests.clear()
            with patch("hiro.cli.Runtime.create", return_value=runtime), \
                 patch("hiro.runtime.scrape_developer_token", return_value="dev-tok"), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc3 = cli.main([
                    "--config", str(cfg_path),
                    "run", "--dry-run", "--skip-precheck", "--language", "",
                    "--state", str(state_dir), "--session", str(session_path),
                    "https://music.apple.com/jp/album/demo/999",
                ])
            self.assertEqual(rc3, 0)
            alb_reqs3 = [u for _m, u in base_world.requests if "/albums/999" in u]
            self.assertNotIn("l", _query_map(alb_reqs3[0]), alb_reqs3[0])

    def test_hiro_toml_example_documents_and_loads_language_key(self) -> None:
        example = Path(__file__).resolve().parents[1] / "hiro.toml.example"
        text = example.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^#?\s*language\s*=")
        load_config(example)


MIXED_TYPE_TTML = (
    '<tt><head><translations type="subtitle">'
    '<translation xml:lang="ja" type="replacement"><text for="L1">Japanese</text></translation>'
    '<translation xml:lang="zh-Hans"><text for="L1">Simplified</text></translation>'
    '<translation xml:lang="ZH_hant_HK"><text for="L1">Traditional</text></translation>'
    '</translations></head><body><div><p key="L1" begin="1s">Original</p></div></body></tt>'
)


class LanguageEdgeTests(unittest.TestCase):
    """Regression tests for continuation URLs, cache isolation, retries, and TTML edge cases."""

    def test_artist_next_replaces_stale_languages_and_keeps_other_pairs(self) -> None:
        for language in ("", "zh-Hans_CN"):
            with self.subTest(language=language):
                http = Mock(side_effect=[
                    _FakeResp(200, b'{"next":"/songs?offset=5&l=en&l=ja&x=&x=2"}'),
                    _FakeResp(200, b'{"data":[]}'),
                ])
                fetch_amp_artist_songs(http, "1", "jp", "dev", language=language)
                query = _query_map(http.call_args.args[0])
                self.assertEqual(query.get("l", []), [language] if language else [])
                self.assertEqual(query["offset"], ["5"])
                self.assertEqual(query["x"], ["", "2"])

    def test_isrc_pagination_preserves_language_across_pages(self) -> None:
        http = Mock(side_effect=[
            _FakeResp(200, json.dumps({
                "data": [{"id": "9901", "type": "songs", "attributes": {"name": "I1"}}],
                "next": "/v1/catalog/jp/songs?filter[isrc]=JPP102500001&offset=1",
            }).encode()),
            _FakeResp(200, json.dumps({
                "data": [{"id": "9902", "type": "songs", "attributes": {"name": "I2"}}],
            }).encode()),
        ])
        col = search_isrc(http, "JPP102500001", "jp", "dev", language="en-US")
        self.assertEqual([t.adam_id for t in col.tracks], ["9901", "9902"])
        self.assertEqual(http.call_count, 2)
        for call in http.call_args_list:
            self.assertEqual(_query_map(call.args[0]).get("l"), ["en-US"])

    def test_metadata_cache_separates_language_and_resource_type(self) -> None:
        rt = Runtime.__new__(Runtime)
        ctx: dict = dict(session=None, traced_http=None)
        with patch("hiro.runtime.resolve_song_metadata", return_value=(None, "dev")) as lookup:
            for language, kind in (("en", "song"), ("ja", "song"), ("ja", "music-video"),
                                   ("ja", "music-videos"), ("en", "songs")):
                ctx["language"] = language
                link = StoreLink(kind=kind, resource_id="1", storefront="jp", url="u")
                rt._resolve_song_meta(ctx, link, "1")
            self.assertEqual(
                [(c.kwargs["language"], c.kwargs["kind"]) for c in lookup.call_args_list],
                [("en", "song"), ("ja", "song"), ("ja", "music-video")],
            )

    def test_empty_syllable_response_falls_back_but_token_rejection_does_not(self) -> None:
        http = Mock(side_effect=[
            _FakeResp(200, b'{"data":[{"attributes":{"ttmlLocalizations":" ","ttml":""}}]}'),
            _FakeResp(200, b'{"data":[{"attributes":{"ttmlLocalizations":"<tt/>","ttml":"old"}}]}'),
        ])
        doc = fetch_amp_lyrics(http, "1", "jp", "dev", "mut", language="ja")
        self.assertIsNotNone(doc)
        assert doc is not None
        self.assertEqual(doc["ttml"], "<tt/>")
        self.assertEqual(
            [urlsplit(c.args[0]).path.split("/")[-1] for c in http.call_args_list],
            ["syllable-lyrics", "lyrics"],
        )
        http = Mock(return_value=_FakeResp(403, b"{}"))
        with self.assertRaises(FpsError):
            fetch_amp_lyrics(http, "1", "jp", "dev", "mut", language="ja")
        http.assert_called_once()

    def test_station_and_queue_retries_keep_language(self) -> None:
        rt = Runtime.__new__(Runtime)
        http = Mock(side_effect=[
            _FakeResp(401, b"{}"),
            _FakeResp(200, b'{"data":[{"id":"ra.123","attributes":{"playParams":{"format":"tracks"}}}]}'),
            _FakeResp(401, b"{}"),
            _FakeResp(200, b'{"data":[{"id":"1","type":"songs","attributes":{"name":"Song"}}]}'),
        ])
        ctx = dict(session=None, client=None, traced_http=http, control_requests=[], stats={"media_request_count": 0})
        with patch.object(rt, "_prepare_run_context", return_value=ctx), \
             patch.object(rt, "_ensure_amp_lyrics_tokens", return_value=("dev", "mut", None)), \
             patch.object(rt, "_run_subscription_precheck"):
            result = rt.run_radio("ra.123", language=" en-US ", list_variants=True, track_limit=1)
        self.assertEqual(result["total"], 1)
        self.assertEqual(http.call_count, 4)
        for request in http.call_args_list:
            self.assertEqual(_query_map(request.args[0])["l"], ["en-US"])

    def test_flat_per_line_translations_keep_all_lines(self) -> None:
        ttml = (
            '<tt><head><translations type="replacement">'
            '<translation for="L1">One</translation><translation for="L2">Two</translation>'
            '</translations></head><body><div><p key="L1">1</p><p key="L2">2</p></div></body></tt>'
        )
        self.assertEqual(render_lyrics(ttml, "lrc"), "One\nTwo")

    def test_karaoke_word_timing_does_not_overwrite_a_replacement(self) -> None:
        ttml = MIXED_TYPE_TTML.replace('type="subtitle"', 'type="replacement"')
        ttml = ttml.replace("Original", '<span begin="1s">Original</span>')
        self.assertEqual(render_lyrics(ttml, "karaoke"), "[00:01.00]<00:01.00>Original")
        self.assertEqual(render_lyrics(ttml, "karaoke", language="ja"), "[00:01.00]Japanese")

    def test_translation_type_belongs_to_selected_track(self) -> None:
        for language, style, expected in (
            (None, "replacement", "Japanese"),
            ("ja-JP", "replacement", "Japanese"),
            ("zh_Hant_TW", "subtitle", "Original\nTraditional"),
            ("fr", "", "Original"),
        ):
            with self.subTest(language=language):
                self.assertEqual(parse_ttml(MIXED_TYPE_TTML, language=language).translation_type, style)
                self.assertEqual(
                    render_lyrics(MIXED_TYPE_TTML, "lrc", language=language).replace("[00:01.00]", ""),
                    expected,
                )

    def test_embedded_and_sidecar_lyrics_use_the_same_translation_after_refresh(self) -> None:
        rt = Runtime.__new__(Runtime)
        ctx = dict(
            session=None, traced_http=None, language="zh-Hant-TW", lyrics_format="lrc",
            media_user_token_source="cache", media_user_token="old",
        )
        link = StoreLink(kind="song", resource_id="1", storefront="jp", url="u")
        with patch.object(rt, "_ensure_amp_lyrics_tokens", side_effect=[("dev", "old", None), ("dev", "new", None)]), \
             patch("hiro.runtime.fetch_amp_lyrics", side_effect=[FpsError("expired"), {"ttml": MIXED_TYPE_TTML}]) as fetch, \
             tempfile.TemporaryDirectory() as tmp:
            meta, info = rt._prepare_media_metadata(ctx, None, link=link, adam_id="1")
            path = _write_lyrics_sidecar(Path(tmp) / "1.m4a", info, ctx, MediaOutputs())
            self.assertEqual([c.kwargs["language"] for c in fetch.call_args_list], ["zh-Hant-TW"] * 2)
            assert meta is not None and path is not None
            self.assertIn("Traditional", meta.lyrics)
            self.assertEqual(Path(path).read_text(encoding="utf-8").strip(), meta.lyrics)


if __name__ == "__main__":
    unittest.main()
