"""Offline regression tests for independent lyrics and artwork destinations."""
from dataclasses import replace
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from hiro.cli import _format_run_summary
from hiro.live import CatalogCollection, CatalogTrack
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

    def classic(self, target, outputs, video=False, overwrite=False):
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
                overwrite=overwrite, track_meta=self.track, asset=asset, outputs=outputs,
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

    def test_existing_sidecars_respect_overwrite_flag(self):
        target = self.root / "existing" / "song.m4a"
        target.parent.mkdir(parents=True, exist_ok=True)
        lrc = target.with_suffix(".lrc")
        cover = target.with_name("cover.jpg")
        lrc.write_text("custom lyrics\n", encoding="utf-8")
        cover.write_bytes(b"custom-cover")

        _, kept = self.classic(target, MediaOutputs(), overwrite=False)
        self.assertEqual(lrc.read_text(encoding="utf-8"), "custom lyrics\n")
        self.assertEqual(cover.read_bytes(), b"custom-cover")
        self.assertEqual(kept["lyrics_sidecar"], str(lrc))
        self.assertEqual(kept["artwork_sidecar"], str(cover))
        self.assertEqual(kept["lyrics_sidecar_status"], "kept_existing")
        self.assertEqual(kept["artwork_sidecar_status"], "kept_existing")

        _, replaced = self.classic(target, MediaOutputs(), overwrite=True)
        self.assertIn("Hello", lrc.read_text(encoding="utf-8"))
        self.assertEqual(cover.read_bytes(), b"img")
        self.assertEqual(replaced["lyrics_sidecar"], str(lrc))
        self.assertEqual(replaced["artwork_sidecar"], str(cover))

    def test_shared_output_dir_playlists_keep_cover_summary_accurate(self):
        p1 = CatalogCollection(
            kind="playlist", resource_id="pl.1", storefront="jp", title="First",
            tracks=(CatalogTrack(adam_id="1", title="One", kind="song"),),
            source="amp-catalog", artwork_url="https://example.org/p1.jpg",
        )
        p2 = CatalogCollection(
            kind="playlist", resource_id="pl.2", storefront="jp", title="Second",
            tracks=(CatalogTrack(adam_id="2", title="Two", kind="song"),),
            source="amp-catalog", artwork_url="https://example.org/p2.jpg",
        )
        urls = [
            "https://music.apple.com/jp/playlist/first/pl.1",
            "https://music.apple.com/jp/playlist/second/pl.2",
        ]
        by_id = {"pl.1": p1, "pl.2": p2}
        covers = {"https://example.org/p1.jpg": (b"cover-1", "image/jpeg"),
                  "https://example.org/p2.jpg": (b"cover-2", "image/jpeg")}

        def fake_exec(_ctx, **kw):
            return {
                "output": str(kw["target"]), "bytes": 10, "variant": "alac",
                "key_uri": "skd://k", "metadata_applied": True,
                "artwork_embedded": True, "artwork_sidecar": None,
                "lyrics_sidecar": None, "lyrics_status": "unavailable", "faststart": True,
            }

        for overwrite, expected_bytes, winner in ((False, b"cover-1", 0), (True, b"cover-2", 1)):
            with self.subTest(overwrite=overwrite):
                shared = self.root / f"shared-{overwrite}"
                ctx = dict(self.ctx, traced_http=object())
                with patch.object(self.runtime, "_prepare_run_context", return_value=ctx), \
                     patch.object(self.runtime, "_run_subscription_precheck"), \
                     patch.object(self.runtime, "_ensure_run_certificate", return_value=(b"", {})), \
                     patch.object(self.runtime, "_resolve_catalog", side_effect=lambda _c, link: by_id[link.resource_id]), \
                     patch.object(self.runtime, "_start_lease"), \
                     patch.object(self.runtime, "_renew_lease_if_needed"), \
                     patch.object(self.runtime, "_stop_lease", return_value=None), \
                     patch.object(self.runtime, "_execute_track_with_fallback", side_effect=fake_exec), \
                     patch("hiro.runtime.fetch_artwork_cached", side_effect=lambda _cache, _http, url, **_kw: covers[url]):
                    summary = self.runtime.run_batch(urls, out=str(shared), overwrite=overwrite, song_concurrency=1)
                cover_path = shared / "cover.jpg"
                self.assertEqual(cover_path.read_bytes(), expected_bytes)
                self.assertEqual(summary["collections"][winner].get("artwork_sidecar"), str(cover_path))
                self.assertNotIn("artwork_sidecar", summary["collections"][1 - winner])
                outcomes = [item for item in summary['auxiliary_outputs'] if item['kind'] == 'collection_artwork']
                self.assertEqual([item['status'] for item in outcomes], ['written', 'written' if overwrite else 'kept_existing'])
                self.assertTrue(all(item['path'] == str(cover_path) for item in outcomes))
                self.assertIn("playlist_covers=1", _format_run_summary(summary))


class AtomicAuxiliaryWriteTests(unittest.TestCase):
    def test_summary_kept_sidecars_do_not_count_as_new_outputs(self):
        item = {'artwork_embedded': False, 'artwork_sidecar': 'out/cover.jpg', 'artwork_sidecar_status': 'kept_existing',
                'lyrics_sidecar': 'out/song.txt', 'lyrics_sidecar_status': 'kept_existing', 'lyrics_status': 'kept_existing'}
        text = _format_run_summary({'mode': 'batch', 'total': 1, 'succeeded_count': 1, 'failed_count': 0, 'succeeded': [item]})
        self.assertIn('artwork=0/1', text)
        self.assertIn('lyrics=0/1', text)
        self.assertIn('sidecars_kept=2', text)
        self.assertNotIn('sidecars_written=', text)
        self.assertNotIn('sidecars_failed=', text)
        single = _format_run_summary(item)
        self.assertIn('artwork=kept_existing', single)
        self.assertIn('lyrics=kept_existing', single)
        self.assertIn('sidecars_kept=2', single)

    def test_summary_old_schema_retains_path_based_compatibility(self):
        item = {'artwork_embedded': False, 'artwork_sidecar': 'out/cover.jpg', 'lyrics_status': 'sidecar', 'lyrics_sidecar': 'out/song.txt'}
        text = _format_run_summary({'mode': 'batch', 'succeeded': [item]})
        self.assertIn('artwork=1/1', text)
        self.assertIn('lyrics=1/1', text)
        self.assertIn('sidecars_written=2', text)

    def test_summary_auxiliary_states_report_collection_and_playlist_actions(self):
        result = {'mode': 'radio', 'station_type': 'tracks', 'total': 1, 'succeeded_count': 1, 'auxiliary_outputs': [
            {'kind': 'collection_artwork', 'status': 'kept_existing', 'path': 'out/cover.jpg'},
            {'kind': 'playlist', 'status': 'written', 'path': 'out/playlist.m3u8'},
            {'kind': 'lyrics', 'status': 'failed', 'path': 'out/song.txt'},
            {'kind': 'artwork', 'status': 'unavailable', 'path': None},
        ]}
        text = _format_run_summary(result)
        self.assertIn('sidecars_written=1', text)
        self.assertIn('sidecars_kept=1', text)
        self.assertIn('sidecars_failed=1', text)

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ctx = {'save_sidecars': True, 'save_playlist': True, 'fsync': False, 'traced_http': object()}
        self.audio = self.root / 'song.bin'
        self.audio.write_bytes(b'synthetic input')
        self.collection = CatalogCollection(kind='playlist', resource_id='p', storefront='jp', title='List', tracks=(), source='synthetic', artwork_url='https://example.test/art')
        for name, value in [('render_lyrics', 'new text'), ('fetch_artwork_cached', (b'new cover', 'image/jpeg'))]:
            stub = patch('hiro.runtime.' + name, return_value=value)
            stub.start()
            self.addCleanup(stub.stop)

    def write(self, kind, overwrite):
        from hiro.runtime import _write_lyrics_sidecar, _write_cover_sidecar, _write_collection_cover, _write_batch_playlist
        if kind == 'lyrics':
            return _write_lyrics_sidecar(self.audio, {'lyrics_ttml': 'synthetic text', 'lyrics_format': 'plain'}, self.ctx, overwrite=overwrite)
        if kind == 'cover':
            return _write_cover_sidecar(self.audio, {'artwork_bytes': b'new cover'}, self.ctx, overwrite=overwrite)
        if kind == 'collection':
            return _write_collection_cover(self.root, self.collection, self.ctx, overwrite=overwrite)
        return _write_batch_playlist(self.root, [{'output': str(self.audio), 'title': 'Item'}], self.ctx, overwrite=overwrite)

    def destination(self, kind):
        return self.root / {'lyrics': 'song.txt', 'cover': 'cover.jpg', 'collection': 'cover.jpg', 'playlist': 'playlist.m3u8'}[kind]

    def test_all_auxiliary_outputs_keep_existing_then_atomically_replace(self):
        for kind in ('lyrics', 'cover', 'collection', 'playlist'):
            with self.subTest(kind=kind):
                target = self.destination(kind)
                target.write_bytes(b'original complete')
                self.write(kind, False)
                self.assertEqual(target.read_bytes(), b'original complete')
                self.assertEqual(self.write(kind, True), str(target))
                self.assertNotEqual(target.read_bytes(), b'original complete')
                self.assertEqual(list(self.root.glob('.hiro-*.part')), [])

    def test_partial_write_failure_and_cancel_leave_old_files_intact(self):
        real_open = Path.open
        for kind in ('lyrics', 'cover', 'collection', 'playlist'):
            for failure in (OSError('disk full'), KeyboardInterrupt()):
                with self.subTest(kind=kind, failure=type(failure).__name__):
                    target = self.destination(kind)
                    target.write_bytes(b'original complete')
                    class PartialWriter:
                        def __init__(self, handle):
                            self.handle = handle
                        def __enter__(self):
                            return self
                        def write(self, payload):
                            self.handle.write(payload[:3])
                            raise failure
                        def __exit__(self, *args):
                            self.handle.close()
                    def open_file(path, *args, **kwargs):
                        handle = real_open(path, *args, **kwargs)
                        return PartialWriter(handle) if path.name.startswith('.hiro-') else handle
                    with patch.object(Path, 'open', open_file):
                        if isinstance(failure, KeyboardInterrupt):
                            with self.assertRaises(KeyboardInterrupt):
                                self.write(kind, True)
                        else:
                            self.assertIsNone(self.write(kind, True))
                    self.assertEqual(target.read_bytes(), b'original complete')
                    self.assertEqual(list(self.root.glob('.hiro-*.part')), [])
                    self.assertEqual(self.write(kind, True), str(target))

    def test_commit_failure_preserves_old_file(self):
        from hiro.runtime import _atomic_write_user_file
        target = self.root / 'result.txt'
        target.write_bytes(b'original complete')
        with patch('hiro.runtime._commit_part', side_effect=OSError('install failed')):
            with self.assertRaises(OSError):
                _atomic_write_user_file(target, b'new text', overwrite=True, fsync=False)
        self.assertEqual(target.read_bytes(), b'original complete')
        self.assertEqual(list(self.root.glob('.hiro-*.part')), [])

    def test_playlist_uses_context_overwrite_when_not_explicit(self):
        from hiro.runtime import _write_batch_playlist
        target = self.destination('playlist')
        target.write_bytes(b'custom list')
        entries = [{'output': str(self.audio), 'title': 'Item'}]
        _write_batch_playlist(self.root, entries, self.ctx)
        self.assertEqual(target.read_bytes(), b'custom list')
        _write_batch_playlist(self.root, entries, {**self.ctx, 'overwrite': True})
        self.assertIn(b'#EXTM3U', target.read_bytes())

    def test_each_auxiliary_outcome_has_four_distinct_states(self):
        for kind in ('lyrics', 'cover', 'collection', 'playlist'):
            with self.subTest(kind=kind):
                target = self.destination(kind)
                if target.exists():
                    target.unlink()
                self.write(kind, False)
                result = self.ctx['auxiliary_outputs'][-1]
                self.assertEqual(result['status'], 'written')
                self.assertEqual(result['path'], str(target))
                self.write(kind, False)
                result = self.ctx['auxiliary_outputs'][-1]
                self.assertEqual(result['status'], 'kept_existing')
                self.assertEqual(result['path'], str(target))
                self.assertEqual(result['reason'], 'overwrite_disabled')
                with patch('hiro.runtime._atomic_write_user_file', side_effect=OSError('disk full')):
                    self.assertIsNone(self.write(kind, True))
                self.assertEqual(self.ctx['auxiliary_outputs'][-1]['status'], 'failed')
                self.assertEqual(self.ctx['auxiliary_outputs'][-1]['path'], str(target))
                disabled = dict(self.ctx)
                self.ctx.update(save_sidecars=False, save_playlist=False)
                self.assertIsNone(self.write(kind, False))
                self.assertEqual(self.ctx['auxiliary_outputs'][-1]['status'], 'unavailable')
                self.ctx.update(disabled)

    def test_existing_lyrics_are_retained_when_new_content_unavailable(self):
        from hiro.runtime import _write_track_sidecars
        target = self.destination('lyrics')
        target.write_text('custom text', encoding='utf-8')
        info = {'lyrics_ttml': '', 'lyrics_format': 'plain', 'lyrics_status': 'unavailable', 'artwork_embedded': False}
        result = _write_track_sidecars(self.audio, info, self.ctx, MediaOutputs())
        self.assertEqual(result['lyrics_status'], 'kept_existing')
        self.assertEqual(result['lyrics_sidecar_status'], 'kept_existing')
        self.assertEqual(result['lyrics_sidecar'], str(target))
        self.assertEqual(result['artwork_sidecar_status'], 'unavailable')
        self.assertEqual(target.read_text(encoding='utf-8'), 'custom text')

    def test_optional_outcome_contains_actual_collection_path(self):
        from hiro.runtime import _write_collection_cover
        target = self.destination('collection')
        target.write_bytes(b'custom cover')
        outcome = {}
        with patch('hiro.runtime.fetch_artwork_cached', side_effect=AssertionError('fetch should be skipped')):
            self.assertIsNone(_write_collection_cover(self.root, self.collection, self.ctx, outcome=outcome))
        self.assertEqual(outcome, {'kind': 'collection_artwork', 'status': 'kept_existing', 'path': str(target), 'reason': 'overwrite_disabled'})


class PlaylistBoundaryTests(unittest.TestCase):
    def test_playlist_paths_relocate_outside_directory_and_keep_unicode_spaces(self):
        from hiro.runtime import _write_batch_playlist
        with TemporaryDirectory() as td:
            root = Path(td)
            out = root / 'lists'
            out.mkdir()
            sources = [root / 'elsewhere' / '中文 空格.bin', out / 'nested' / 'inside.bin', out / '#marker.bin']
            for source in sources:
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(b'synthetic text')
            ctx = {'save_playlist': True, 'fsync': False}
            path = _write_batch_playlist(out, [{'output': str(source), 'title': 'Item'} for source in sources], ctx)
            self.assertEqual(path, str(out / 'playlist.m3u8'))
            lines = Path(path).read_text(encoding='utf-8').splitlines()
            self.assertEqual(len(lines), 7)
            self.assertEqual([(out / line).resolve() for line in lines[2::2]], [source.resolve() for source in sources])
            self.assertTrue(lines[6].startswith('./#'))
            self.assertIn('中文 空格.bin', lines[2])

    def test_playlist_title_controls_cannot_inject_path_lines(self):
        from hiro.runtime import _write_batch_playlist
        with TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'item.bin'
            source.write_bytes(b'text')
            title = 'line one' + chr(13) + chr(10) + '#EXTINF:-1,injected' + chr(0) + ' title' + chr(0x2028) + 'last'
            path = _write_batch_playlist(root, [{'output': str(source), 'title': title}], {'save_playlist': True, 'fsync': False})
            lines = Path(path).read_text(encoding='utf-8').splitlines()
            self.assertEqual(len(lines), 3)
            self.assertEqual(lines[1], '#EXTINF:-1,line one #EXTINF:-1,injected title last')
            self.assertEqual((root / lines[2]).resolve(), source.resolve())

    def test_missing_or_directory_entry_preserves_complete_old_playlist(self):
        from hiro.runtime import _write_batch_playlist
        with TemporaryDirectory() as td:
            root = Path(td)
            playlist = root / 'playlist.m3u8'
            for invalid in (root / 'missing.bin', root):
                with self.subTest(invalid=invalid.name):
                    playlist.write_bytes(b'custom complete list')
                    outcome = {}
                    result = _write_batch_playlist(root, [{'output': str(invalid)}], {'save_playlist': True}, overwrite=True, outcome=outcome)
                    self.assertIsNone(result)
                    self.assertEqual(outcome['status'], 'failed')
                    self.assertEqual(outcome['reason'], 'invalid_entries')
                    self.assertEqual(outcome['path'], str(playlist))
                    self.assertEqual(playlist.read_bytes(), b'custom complete list')
                    self.assertEqual(list(root.glob('.hiro-*.part')), [])

    def test_cross_volume_relative_failure_uses_exact_file_uri(self):
        from hiro.runtime import _write_batch_playlist
        with TemporaryDirectory() as td:
            root = Path(td)
            source = root / '中文 空格.bin'
            source.write_bytes(b'text')
            with patch('hiro.runtime.os.path.relpath', side_effect=ValueError('different volume')):
                path = _write_batch_playlist(root, [{'output': str(source)}], {'save_playlist': True, 'fsync': False})
            self.assertEqual(Path(path).read_text(encoding='utf-8').splitlines()[2], source.resolve().as_uri())

    def test_control_character_path_is_rejected_without_writing(self):
        from hiro.runtime import _write_batch_playlist
        with TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'item.bin'
            source.write_bytes(b'text')
            class InvalidPath:
                def is_file(self):
                    return True
                def __str__(self):
                    return 'bad' + chr(10) + 'path'
            with patch.object(Path, 'resolve', return_value=InvalidPath()):
                outcome = {}
                self.assertIsNone(_write_batch_playlist(root, [{'output': 'synthetic'}], {'save_playlist': True}, overwrite=True, outcome=outcome))
            self.assertEqual(outcome['status'], 'failed')
            self.assertFalse((root / 'playlist.m3u8').exists())

    def test_empty_success_set_is_unavailable_without_creating_playlist(self):
        from hiro.runtime import _write_batch_playlist
        with TemporaryDirectory() as td:
            root = Path(td)
            outcome = {}
            self.assertIsNone(_write_batch_playlist(root, [], {'save_playlist': True}, outcome=outcome))
            self.assertEqual(outcome['status'], 'unavailable')
            self.assertEqual(outcome['reason'], 'no_entries')
            self.assertEqual(list(root.iterdir()), [])
