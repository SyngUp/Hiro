"""Regression tests for IMPL-K: AMDecrypt-aligned behavior defaults."""
from __future__ import annotations

import inspect
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from hiro import cli, live, media_pipeline, net
from hiro.config import load_config
from hiro.errors import ConfigError, FpsError, PlaylistError
from hiro.live import CatalogCollection, CatalogTrack, render_lyrics
from hiro.runtime import Runtime, _write_cover_sidecar, _write_lyrics_sidecar
from hiro.urls import StoreLink
from tests._fixtures_mp4 import build_init, build_segment
from tests.test_tags_lyrics_cover import TTML_SYLLABLE


class DefaultConstantsTests(unittest.TestCase):
    def test_net_and_live_constants(self) -> None:
        self.assertEqual(net.DEFAULT_RETRIES, 8)
        self.assertEqual(net.DEFAULT_STREAM_IDLE_TIMEOUT, 60.0)
        self.assertEqual(live.DEFAULT_ARTWORK_SIZE, 5000)

    def test_runtime_signature_defaults(self) -> None:
        run_sig = inspect.signature(Runtime.run)
        for name, expected in (
            ("artwork_size", 5000),
            ("song_concurrency", 4),
            ("lyrics_format", "lrc"),
            ("save_sidecars", True),
            ("resume", True),
            ("progressive", True),
            ("fsync", True),
        ):
            self.assertEqual(run_sig.parameters[name].default, expected, msg=name)
        batch_sig = inspect.signature(Runtime.run_batch)
        self.assertEqual(batch_sig.parameters["song_concurrency"].default, 4)
        self.assertEqual(batch_sig.parameters["save_sidecars"].default, True)
        self.assertEqual(batch_sig.parameters["resume"].default, True)
        self.assertEqual(batch_sig.parameters["progressive"].default, True)
        self.assertEqual(batch_sig.parameters["fsync"].default, True)


class ParserAndConfigTests(unittest.TestCase):
    def test_parser_defaults_and_reverse_switches(self) -> None:
        parser = cli.build_parser()
        a = parser.parse_args(["run", "https://x/song/1"])
        self.assertTrue(a.save_sidecars)
        self.assertEqual(a.lyrics_format, "lrc")
        self.assertEqual(a.artwork_size, 5000)
        self.assertTrue(a.resume)
        self.assertTrue(a.progressive)
        self.assertTrue(a.fsync)
        self.assertEqual(a.song_concurrency, 4)
        b = parser.parse_args(["run", "https://x/song/1", "--no-sidecars", "--no-resume", "--no-progressive", "--no-fsync", "--song-concurrency", "1"])
        self.assertFalse(b.save_sidecars)
        self.assertFalse(b.resume)
        self.assertFalse(b.progressive)
        self.assertFalse(b.fsync)
        self.assertEqual(b.song_concurrency, 1)
        c = parser.parse_args(["run", "https://x/song/1", "--save-sidecars"])
        self.assertTrue(c.save_sidecars)

    def test_config_maps_new_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "hiro.toml"
            cfg.write_text(
                "save_sidecars = false\nresume = false\nfsync = false\n"
                "lyrics_format = \"lrc\"\nartwork_size = 600\nsong_concurrency = 2\n",
                encoding="utf-8",
            )
            config = load_config(cfg)
        values = config.global_values
        self.assertFalse(values["save_sidecars"])
        self.assertFalse(values["resume"])
        self.assertFalse(values["fsync"])
        self.assertEqual(values["lyrics_format"], "lrc")
        self.assertEqual(values["artwork_size"], 600)
        self.assertEqual(values["song_concurrency"], 2)

    def test_config_rejects_bad_song_concurrency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "hiro.toml"
            cfg.write_text("song_concurrency = 0\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(cfg)


class LyricsSidecarTests(unittest.TestCase):
    def test_sidecar_renders_translation_and_pronunciation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audio = Path(td) / "track.m4a"
            audio.write_bytes(b"x")
            meta = {"lyrics_ttml": TTML_SYLLABLE, "lyrics_format": "lrc"}
            path = _write_lyrics_sidecar(audio, meta, {"save_sidecars": True, "fsync": False})
            self.assertIsNotNone(path)
            content = Path(str(path)).read_text(encoding="utf-8")
            expected = render_lyrics(TTML_SYLLABLE, "lrc", translation=True, transliteration=True)
            self.assertEqual(content, expected if expected.endswith("\n") else expected + "\n")
            self.assertIn("hello-jp", content)
            self.assertIn("konnichiwa", content)

    def test_sidecar_fsync_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audio = Path(td) / "track.m4a"
            audio.write_bytes(b"x")
            meta = {"lyrics_ttml": TTML_SYLLABLE, "lyrics_format": "lrc"}
            with patch("hiro.runtime.os.fsync") as fsync_on:
                _write_lyrics_sidecar(audio, meta, {"save_sidecars": True, "fsync": True})
                self.assertTrue(fsync_on.called)
            with patch("hiro.runtime.os.fsync") as fsync_off:
                _write_lyrics_sidecar(audio, meta, {"save_sidecars": True, "fsync": False})
                self.assertFalse(fsync_off.called)


class MediaPipelineFsyncTests(unittest.TestCase):
    def _write(self, target: Path, fsync: bool) -> None:
        key = bytes(range(16))
        init = build_init()
        seg = build_segment([bytes(range(64))], key)
        media_pipeline.write_plaintext_stream(target, init, [seg], key, fsync=fsync)

    def test_fsync_defaults_on(self) -> None:
        key = bytes(range(16))
        init = build_init()
        seg = build_segment([bytes(range(64))], key)
        with tempfile.TemporaryDirectory() as td, patch("hiro.media_pipeline.os.fsync") as spy:
            media_pipeline.write_plaintext_stream(Path(td) / "a.m4a", init, [seg], key)
            self.assertTrue(spy.called)

    def test_fsync_off_skips_flush(self) -> None:
        with tempfile.TemporaryDirectory() as td, patch("hiro.media_pipeline.os.fsync") as spy:
            target = Path(td) / "b.m4a"
            self._write(target, fsync=False)
            self.assertFalse(spy.called)
            self.assertTrue(target.is_file())


class CollectionConcurrencyTests(unittest.TestCase):
    album = "https://music.apple.com/jp/album/example/123"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.runtime = object.__new__(Runtime)
        ctx = {"normalized_source": "subplayback", "stats": {"media_request_count": 0},
               "control_requests": [], "lease_enabled": False, "lease_state": None}
        self.runtime._prepare_run_context = lambda **kw: ctx
        self.runtime._run_subscription_precheck = lambda c: None
        self.runtime._ensure_run_certificate = lambda c: (None, None)
        self.runtime._execute_track_with_fallback = self.execute
        self.ids = ("101", "102", "103", "104", "105")
        self.runtime._resolve_catalog = lambda c, link: CatalogCollection(
            kind=link.kind, resource_id=link.resource_id, storefront="jp",
            title="Collection", source="test",
            tracks=tuple(CatalogTrack(adam_id=i, title="Same", kind="song") for i in self.ids),
        )

    @staticmethod
    def execute(ctx, **kwargs):
        return {
            "output": str(kwargs["target"]), "bytes": 1, "variant": "v", "key_uri": "k",
            "metadata_applied": True, "artwork_embedded": False,
            "lyrics_status": "unavailable", "faststart": True,
        }

    def test_cli_single_album_runs_in_parallel_and_keeps_selection_order(self):
        second_started = threading.Event()

        def execute(ctx, **kwargs):
            if kwargs["adam_id"] == "101":
                if not second_started.wait(timeout=5):
                    raise RuntimeError("second track did not run concurrently")
            elif kwargs["adam_id"] == "103":
                second_started.set()
            elif kwargs["adam_id"] == "104":
                raise ValueError("unavailable")
            kwargs["target"].write_bytes(b"synthetic output")
            return self.execute(ctx, **kwargs)

        self.runtime._execute_track_with_fallback = execute
        args = cli.build_parser().parse_args([
            "run", self.album, "--song-concurrency", "2", "--tracks", "1,3-5",
            "--name-template", "{title}", "--save-playlist", "-o", str(self.out),
        ])
        with patch.object(Runtime, "create", return_value=self.runtime), \
             patch("concurrent.futures.ThreadPoolExecutor", wraps=ThreadPoolExecutor) as pool, \
             patch.object(cli, "emit_action_output") as emit:
            self.assertEqual(args.func(args), 1)  # One track failed.
        self.assertEqual(pool.call_args.kwargs["max_workers"], 2)
        summary = emit.call_args.args[1]
        self.assertEqual(summary["song_concurrency"], 2)
        self.assertEqual([t["adam_id"] for t in summary["succeeded"]], ["101", "103", "105"])
        self.assertEqual([t["index"] for t in summary["succeeded"]], [1, 2, 4])
        self.assertEqual([t["index"] for t in summary["failed"]], [3])
        playlist = Path(summary["playlist"]).read_text(encoding="utf-8").splitlines()
        self.assertEqual(playlist[2::2], ["./Same.m4a", "./Same (103).m4a", "./Same (105).m4a"])

    def test_one_worker_or_lease_keeps_collection_serial(self):
        for options in ({"song_concurrency": 1}, {"lease": True, "song_concurrency": 3}):
            with self.subTest(options=options), patch("concurrent.futures.ThreadPoolExecutor") as pool:
                result = self.runtime.run(self.album, out=str(self.out), **options)
                pool.assert_not_called()
                self.assertEqual(result["song_concurrency"], 1)
                self.assertEqual(result["succeeded_count"], len(self.ids))

    def test_deferred_names_follow_input_order_even_after_dispatch_failure(self):
        self.ids = ("101", "102", "103")
        third_ready = threading.Event()
        third_reserved = threading.Event()

        def execute(ctx, **kwargs):
            track_id = kwargs["adam_id"]
            if track_id == "102":
                raise ValueError("unavailable before naming")
            if track_id == "101":
                self.assertTrue(third_ready.wait(timeout=5))
            else:
                third_ready.set()
            track = CatalogTrack(adam_id=track_id, title="Same", content_rating="explicit")
            kwargs["target"] = kwargs["target_resolver"]("AAC", "256kbps", track)
            if track_id == "101":
                self.assertTrue(third_reserved.wait(timeout=5))  # Downloads must still overlap.
            else:
                third_reserved.set()
            return self.execute(ctx, **kwargs)

        self.runtime._execute_track_with_fallback = execute
        for batch in (False, True):
            with self.subTest(batch=batch):
                third_ready.clear()
                third_reserved.clear()
                options = dict(out=str(self.out), name_template="{title} {tag}", song_concurrency=2)
                if batch:
                    result = self.runtime.run_batch([self.album], **options)
                else:
                    result = self.runtime.run(self.album, **options)
                self.assertEqual([t["adam_id"] for t in result["failed"]], ["102"])
                self.assertEqual([Path(t["output"]).name for t in result["succeeded"]],
                                 ["Same [E].m4a", "Same [E] (103).m4a"])

    def test_interrupt_does_not_start_waiting_tracks(self):
        started = []
        ready = threading.Barrier(3, timeout=5)
        release = threading.Event()

        def execute(ctx, **kwargs):
            started.append(kwargs["adam_id"])
            ready.wait()
            release.wait(timeout=5)
            return self.execute(ctx, **kwargs)

        def interrupt(*args, **kwargs):
            try:
                ready.wait()
                raise KeyboardInterrupt
            finally:
                release.set()

        self.runtime._execute_track_with_fallback = execute
        with patch("concurrent.futures.wait", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
            self.runtime.run(self.album, out=str(self.out), song_concurrency=2)
        self.assertCountEqual(started, self.ids[:2])

    def test_unfinished_first_track_does_not_block_next_free_worker(self):
        self.ids = ("101", "102", "103")
        last_written = threading.Event()

        def execute(ctx, **kwargs):
            track_id = kwargs["adam_id"]
            if track_id == "101" and not last_written.wait(timeout=5):
                raise RuntimeError("free worker was not refilled")
            _write_cover_sidecar(kwargs["target"], {"artwork_bytes": track_id.encode()}, ctx,
                                 overwrite=kwargs["overwrite"])
            if track_id == "103":
                last_written.set()
            return self.execute(ctx, **kwargs)

        self.runtime._execute_track_with_fallback = execute
        for batch in (False, True):
            with self.subTest(batch=batch):
                out = self.out / str(batch)
                last_written.clear()
                out.mkdir()
                (out / "cover.jpg").write_bytes(b"original")
                options = dict(out=str(out), name_template="{title}", song_concurrency=2, overwrite=True)
                if batch:
                    result = self.runtime.run_batch([self.album], **options)
                else:
                    result = self.runtime.run(self.album, **options)
                self.assertEqual(result["failed"], [])
                self.assertEqual(result["song_concurrency"], 2)
                self.assertEqual((out / "cover.jpg").read_bytes(), b"103")
                self.assertEqual([Path(t["output"]).name for t in result["succeeded"]],
                                 ["Same.m4a", "Same (102).m4a", "Same (103).m4a"])

    def test_concurrent_cover_creation_preserves_existing_files(self):
        for ext, mime in (("jpg", "image/jpeg"), ("png", "image/png")):
            cover = self.out / f"cover.{ext}"
            ctx = {"save_sidecars": True, "fsync": False}
            ready = threading.Barrier(4, timeout=5)

            def write(track_id):
                ready.wait()
                info = {"artwork_bytes": track_id.encode(), "artwork_mime": mime}
                return _write_cover_sidecar(self.out / f"{track_id}.m4a", info, ctx)

            with self.subTest(ext=ext), ThreadPoolExecutor(max_workers=4) as pool:
                paths = list(pool.map(write, self.ids[:4]))
                self.assertEqual(paths, [str(cover)] * 4)
                self.assertIn(cover.read_bytes(), [item.encode() for item in self.ids[:4]])
                self.assertEqual(sum(item['status'] == 'written' for item in ctx['auxiliary_outputs']), 1)
                self.assertEqual(sum(item['status'] == 'kept_existing' for item in ctx['auxiliary_outputs']), 3)
                cover.write_bytes(b"original")
                self.assertEqual(list(pool.map(write, self.ids[:4])), [str(cover)] * 4)
                self.assertEqual(cover.read_bytes(), b"original")

    def test_concurrent_cached_lyrics_failures_share_one_refresh(self):
        ctx = {"session": None, "traced_http": None, "media_user_token": "old",
               "media_user_token_source": "cache", "lyrics_init_lock": threading.Lock()}
        ready = threading.Barrier(4, timeout=5)
        refreshed = threading.Event()
        refreshes = []

        def ensure(ctx, *, force_refresh=False):
            if force_refresh:
                refreshes.append(True)
                ctx.update(media_user_token="new", media_user_token_source="live")
                refreshed.set()
            return "dev", ctx["media_user_token"], None

        def fetch(http, track_id, storefront, dev, token, *, language=None):
            if token == "old":
                ready.wait()
                # One response arrives after a sibling has replaced the cached value.
                if track_id == "101":
                    self.assertTrue(refreshed.wait(timeout=5))
                raise FpsError("expired cached value")
            return {"ttml": TTML_SYLLABLE}

        def prepare(track_id):
            link = StoreLink(kind="song", resource_id=track_id, storefront="jp", url="u")
            _, info = self.runtime._prepare_media_metadata(ctx, None, link=link, adam_id=track_id)
            return info["lyrics_status"]

        with patch.object(self.runtime, "_ensure_amp_lyrics_tokens", side_effect=ensure), \
             patch("hiro.runtime.fetch_amp_lyrics", side_effect=fetch), \
             ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(prepare, self.ids[:4])), ["embedded"] * 4)
        self.assertEqual(len(refreshes), 1)

    def test_concurrent_relogin_runs_once_and_reuses_refreshed_session(self):
        from types import SimpleNamespace

        old_session = SimpleNamespace(guid="g1", token="old")
        new_session = SimpleNamespace(guid="g1", token="new")
        self.runtime.state_dir = self.out
        ctx = {
            "session": old_session,
            "store_profile": SimpleNamespace(guid="g1"),
            "store_state": self.out,
            "session_path": None,
            "relogin_lock": threading.Lock(),
            "lyrics_init_lock": threading.Lock(),
            "relogin_options": {
                "enabled": True,
                "email": "user@example.com",
                "password_file": None,
                "password_provider": lambda: "secret",
                "two_factor": None,
            },
        }
        ready = threading.Barrier(2, timeout=5)
        logged_in = threading.Event()
        logins = []

        def fake_login(*_args, **_kwargs):
            logins.append(True)
            logged_in.set()

        def handle(delayed):
            if delayed:
                self.assertTrue(logged_in.wait(timeout=5))
            else:
                ready.wait()
            return self.runtime._handle_session_expired(
                ctx, {"expired": True, "reason": "401"}, failed_session=old_session,
            )

        with patch("hiro.runtime.inspect_relogin_readiness", return_value={"can_auto_relogin": True, "command": "hiro login"}), \
             patch.object(self.runtime, "login", side_effect=fake_login), \
             patch.object(self.runtime, "store_session", return_value=new_session), \
             ThreadPoolExecutor(max_workers=3) as pool:
            self.assertEqual(list(pool.map(handle, (False, False, True))), [True, True, True])
        self.assertEqual(len(logins), 1)
        self.assertIs(ctx["session"], new_session)

        with patch("hiro.runtime.inspect_relogin_readiness", return_value={"can_auto_relogin": True, "command": "hiro login"}), \
             self.assertRaises(PlaylistError) as err:
            self.runtime._handle_session_expired(
                ctx, {"expired": True, "reason": "401"}, failed_session=new_session,
            )
        self.assertTrue(err.exception.detail.get("relogin_exhausted"))

    def test_invalid_concurrency_rejected_before_inspection(self):
        for mode in ([], ["--dry-run"], ["--list-variants"]):
            args = cli.build_parser().parse_args(["run", self.album, "--song-concurrency", "9", *mode])
            with self.subTest(mode=mode), patch.object(Runtime, "create", return_value=self.runtime), \
                 patch.object(cli, "_run_inspect") as inspect_run:
                with self.assertRaisesRegex(ConfigError, "--song-concurrency"):
                    args.func(args)
                inspect_run.assert_not_called()

    def test_repeated_playlist_track_has_distinct_targets(self):
        self.ids = ("101",) * 3
        result = self.runtime.run("https://music.apple.com/jp/playlist/list/pl.123",
                                  out=str(self.out), name_template="{title}")
        self.assertEqual([Path(t["output"]).name for t in result["succeeded"]],
                         ["Same.m4a", "Same (101).m4a", "Same (101-2).m4a"])

    def test_single_song_accepts_configured_concurrency(self):
        cfg = self.out / "hiro.toml"
        cfg.write_text("[run]\nsong_concurrency = 2\n", encoding="utf-8")
        args = cli.build_parser(config=load_config(cfg)).parse_args([
            "run", "https://music.apple.com/jp/song/example/101", "-o", str(self.out / "song.m4a"),
        ])
        self.assertEqual(args.song_concurrency, 2)
        with patch.object(Runtime, "create", return_value=self.runtime), patch.object(cli, "emit_action_output"):
            self.assertEqual(args.func(args), 0)

    def test_invalid_worker_count_fails_before_catalog_lookup(self):
        for count in (0, 9):
            with self.assertRaises(ConfigError):
                self.runtime.run(self.album, out=str(self.out), song_concurrency=count)


class BatchConcurrencyTests(unittest.TestCase):
    def _run(self, song_concurrency: int):
        state = {"active": 0, "max": 0, "lock": threading.Lock(), "targets": [], "ids": []}

        def fake_exec(ctx, **kwargs):
            adam_id = kwargs["adam_id"]
            target = kwargs["target"]
            with state["lock"]:
                state["active"] += 1
                state["max"] = max(state["max"], state["active"])
                state["targets"].append(str(target))
                state["ids"].append(adam_id)
            time.sleep(0.03)
            with state["lock"]:
                state["active"] -= 1
            return {
                "output": str(target), "bytes": 1, "variant": "v", "key_uri": "k",
                "metadata_applied": True, "artwork_embedded": False,
                "lyrics_status": "unavailable", "faststart": True,
            }

        def fake_resolve(ctx, link, adam_id):
            return CatalogTrack(adam_id=str(adam_id), title="Same", kind="song")

        ctx = {
            "normalized_source": "subplayback",
            "stats": {"media_request_count": 0},
            "control_requests": [],
            "precheck": None,
            "lease_enabled": False,
            "lease_state": None,
        }
        rt = object.__new__(Runtime)
        urls = [
            "https://music.apple.com/jp/song/x/%d" % i
            for i in (101, 102, 103, 104)
        ]
        with patch.object(rt, "_prepare_run_context", lambda **kw: ctx), \
             patch.object(rt, "_run_subscription_precheck", lambda c: None), \
             patch.object(rt, "_ensure_run_certificate", lambda c: (None, None)), \
             patch.object(rt, "_start_lease", lambda c: None), \
             patch.object(rt, "_renew_lease_if_needed", lambda c: None), \
             patch.object(rt, "_stop_lease", lambda c: None), \
             patch.object(rt, "_resolve_song_meta", fake_resolve), \
             patch.object(rt, "_execute_track_with_fallback", fake_exec):
            with tempfile.TemporaryDirectory() as td:
                summary = rt.run_batch(urls, "alac", td, song_concurrency=song_concurrency)
        return summary, state

    def test_batch_runs_songs_concurrently_and_keeps_names_unique(self) -> None:
        summary, state = self._run(4)
        self.assertEqual(summary["succeeded_count"], 4)
        self.assertEqual(summary["failed_count"], 0)
        self.assertGreaterEqual(state["max"], 2)
        self.assertEqual(len(set(state["targets"])), 4)

    def test_song_concurrency_one_falls_back_to_serial(self) -> None:
        summary, state = self._run(1)
        self.assertEqual(summary["succeeded_count"], 4)
        self.assertEqual(state["max"], 1)


if __name__ == "__main__":
    unittest.main()
