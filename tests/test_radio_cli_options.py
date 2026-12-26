"""Regressions for output options shared by run and radio."""

from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace
import tempfile
import threading
import unittest
from unittest.mock import patch

from hiro import radio
from hiro.errors import ConfigError, PlaylistError
from hiro.live import CatalogTrack
from hiro.runtime import MediaOutputs, Runtime


class RadioOutputOptionsTests(unittest.TestCase):
    def test_explicit_output_intent_is_preserved_in_station_previews(self):
        from hiro.urls import OutputPath
        with tempfile.TemporaryDirectory() as root, self.station_runtime(root, streaming=True) as (rt, _ctx):
            exact = OutputPath(str(Path(root) / 'no-extension'), 'file')
            preview = rt.run_radio('ra.123', out=exact, dry_run=True)
            self.assertEqual(preview['planned_output'], str(exact))
            self.assertEqual(preview['output_interpretation']['reason'], 'explicit_file')
            self.assertFalse(Path(exact).exists())
        with tempfile.TemporaryDirectory() as root, self.station_runtime(root) as (rt, _ctx):
            out = OutputPath(str(Path(root) / 'folder.m4a'), 'directory')
            preview = rt.run_radio('ra.123', out=out, dry_run=True)
            self.assertEqual(preview['output_interpretation']['reason'], 'explicit_directory')
            self.assertFalse(Path(out).exists())
            with self.assertRaises(ConfigError):
                rt.run_radio('ra.123', out=OutputPath(str(Path(root) / 'one'), 'file'), dry_run=True)

    @contextmanager
    def station_runtime(self, root, *, streaming=False):
        rt = Runtime.create(root)
        info = radio.StationInfo(
            'ra.123', 'Test Station', 'us', streaming,
            'streaming' if streaming else 'editorial',
            {'id': 'ra.123', 'format': 'stream' if streaming else 'tracks'},
            artwork_url='https://cdn.example/cover.jpg',
            requires_subscription=False,
        )
        ctx = {
            'normalized_source': 'subplayback',
            'session': SimpleNamespace(storefront='us', user_agent='test'),
            'client': object(), 'traced_http': lambda *_a, **_kw: None,
            'control_requests': [], 'stats': {'media_request_count': 0},
            'precheck': None,
        }
        tracks = [CatalogTrack(adam_id='101', title='Same'), CatalogTrack(adam_id='102', title='Same')]
        with ExitStack() as stack:
            stack.enter_context(patch.object(rt, '_prepare_run_context', return_value=ctx))
            stack.enter_context(patch.object(rt, '_ensure_amp_lyrics_tokens', return_value=('dev', 'mut', None)))
            stack.enter_context(patch.object(rt, '_run_subscription_precheck', return_value={'ok': True}))
            stack.enter_context(patch.object(rt, '_ensure_run_certificate', return_value=(b'cert', {})))
            stack.enter_context(patch.object(rt, '_start_lease'))
            stack.enter_context(patch.object(rt, '_renew_lease_if_needed'))
            stack.enter_context(patch.object(rt, '_stop_lease'))
            stack.enter_context(patch('hiro.runtime.fetch_station_info', return_value=info))
            stack.enter_context(patch('hiro.runtime.fetch_station_next_tracks', return_value=tracks))
            if streaming:
                stack.enter_context(patch('hiro.runtime.fetch_radio_play_asset', return_value=radio.RadioAsset(
                    'https://cdn.example/master.m3u8', '', '', {}, False,
                )))
                stack.enter_context(patch('hiro.runtime.resolve_radio_playlist', return_value=radio.ResolvedRadioStream(
                    hls_url='https://cdn.example/master.m3u8', media_url='https://cdn.example/audio.m3u8',
                )))
                stack.enter_context(patch('hiro.runtime.inspect_mp4_artifact', return_value={'codec': 'mp4a'}))
            yield rt, ctx

    @staticmethod
    def track_result(_ctx, **kwargs):
        target = kwargs['target']
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b'audio')
        return {
            'output': str(target), 'bytes': 5, 'variant': kwargs['quality'], 'key_uri': None,
            'metadata_applied': False, 'artwork_embedded': False, 'lyrics_status': 'sidecar',
            'lyrics_sidecar': str(target.with_suffix('.lrc')), 'artwork_sidecar': str(target.with_name('cover.jpg')),
            'faststart': True,
        }

    def test_stream_template_dry_run_path_matches_recording(self):
        def record(*args, **kwargs):
            target = Path(args[5])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b'audio')
            return {
                'output': str(target), 'bytes': 5, 'is_vod': False,
                'duration_requested': 30.0, 'duration_recorded': 30.0,
                'segments_recorded': 2, 'key_uris': [], 'key_rotations': 0, 'polls': 1,
            }
        with tempfile.TemporaryDirectory() as root, self.station_runtime(root, streaming=True) as (rt, _ctx):
            with patch('hiro.runtime.record_radio_stream', side_effect=record):
                options = dict(out=root, name_template='{id} - {title}', dir_template='radio/{title}', embed_artwork=False)
                dry = rt.run_radio('ra.123', dry_run=True, **options)
                result = rt.run_radio('ra.123', **options)
            self.assertEqual(dry['planned_output'], result['output'])
            self.assertIn('ra.123 - Test Station.m4a', result['output'])

    def test_stream_subtitle_failure_marks_partial_and_preserves_av(self):
        def record(*args, **kwargs):
            target = Path(args[5])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('synthetic output', encoding='utf-8')
            return {
                'output': str(target), 'bytes': 16, 'is_vod': False,
                'duration_requested': 30.0, 'duration_recorded': 30.0,
                'segments_recorded': 2, 'key_uris': [], 'key_rotations': 0, 'polls': 1,
                'subtitles': [{'status': 'failed', 'language': 'en', 'error': 'subtitle unavailable'}],
            }
        with tempfile.TemporaryDirectory() as root, self.station_runtime(root, streaming=True) as (rt, _ctx):
            with patch('hiro.runtime.record_radio_stream', side_effect=record):
                result = rt.run_radio('ra.123', out=root, embed_artwork=False, alac_repair=False)
            self.assertEqual(result['status'], 'partial_success')
            self.assertEqual(result['subtitle_failed_count'], 1)
            self.assertIn('subtitle unavailable', result['warnings'][0])
            self.assertEqual(Path(result['output']).read_text(encoding='utf-8'), 'synthetic output')

    def test_run_station_forwards_independent_output_destinations(self):
        outputs = MediaOutputs(embed_lyrics=False, embed_artwork=False)
        options = dict(
            media_outputs=outputs, save_sidecars=True, lyrics_format='ttml',
            alac_repair=False, ffmpeg_verify=True, fsync=False,
            quality_priority=('aac',), save_playlist=True, song_concurrency=2,
        )
        with tempfile.TemporaryDirectory() as root:
            rt = Runtime.create(root)
            with patch.object(rt, 'run_radio', return_value={}) as run_radio:
                rt.run('https://music.apple.com/us/station/ra.123', **options)
            for name, value in options.items():
                self.assertEqual(run_radio.call_args.kwargs[name], value)
            self.assertTrue(run_radio.call_args.kwargs['fetch_lyrics'])
            self.assertTrue(run_radio.call_args.kwargs['embed_artwork'])

    def test_track_station_honors_context_and_exports_playlist(self):
        outputs = MediaOutputs(embed_lyrics=False, embed_artwork=False)
        seen = []
        def execute(ctx, **kwargs):
            seen.append((dict(ctx), kwargs))
            return self.track_result(ctx, **kwargs)

        with tempfile.TemporaryDirectory() as root, self.station_runtime(root) as (rt, ctx):
            out = Path(root) / 'downloads'
            with patch.object(rt, '_execute_single_track', side_effect=execute):
                result = rt.run_radio(
                    'ra.123', out=str(out), media_outputs=outputs,
                    lyrics_format='ttml', alac_repair=False, ffmpeg_verify=True,
                    fsync=False, quality_priority=('aac',), save_playlist=True,
                    song_concurrency=1,
                )
            self.assertEqual(result['succeeded_count'], 2)
            self.assertEqual(ctx['media_outputs'], outputs)
            self.assertEqual(ctx['lyrics_format'], 'ttml')
            self.assertFalse(ctx['alac_repair'])
            self.assertTrue(ctx['ffmpeg_verify'])
            self.assertFalse(ctx['fsync'])
            self.assertEqual(ctx['quality_priority'], ('aac',))
            self.assertEqual(ctx['muxer_backend'], 'python')
            self.assertEqual(seen[0][1]['outputs'], outputs)
            self.assertTrue(result['succeeded'][0]['lyrics_sidecar'].endswith('.lrc'))
            playlist = Path(result['playlist']).read_text(encoding='utf-8')
            self.assertEqual(playlist.count('#EXTINF:'), 2)

    def test_track_station_default_sidecars_and_switches(self):
        with tempfile.TemporaryDirectory() as root, self.station_runtime(root) as (rt, ctx):
            with patch.object(rt, '_execute_single_track', side_effect=self.track_result):
                rt.run_radio('ra.123', out=root)
                self.assertEqual(ctx['media_outputs'], MediaOutputs())
                rt.run_radio('ra.123', out=root, save_sidecars=False)
                self.assertEqual(ctx['media_outputs'], MediaOutputs(lyrics_sidecar=False, artwork_sidecar=False))
                rt.run_radio('ra.123', out=root, fetch_lyrics=False, embed_artwork=False)
                self.assertEqual(ctx['media_outputs'], MediaOutputs(False, False, False, False))

    def test_track_station_falls_back_to_requested_quality_priority(self):
        qualities = []
        def execute(ctx, **kwargs):
            qualities.append(kwargs['quality'])
            if kwargs['quality'] == 'alac':
                raise PlaylistError('unavailable', quality='alac')
            return self.track_result(ctx, **kwargs)

        with tempfile.TemporaryDirectory() as root, self.station_runtime(root) as (rt, _ctx):
            with patch.object(rt, '_execute_single_track', side_effect=execute):
                result = rt.run_radio('ra.123', out=root, quality='alac', quality_priority=('aac',), song_concurrency=1)
            self.assertEqual(qualities, ['alac', 'aac', 'alac', 'aac'])
            self.assertEqual(result['succeeded_count'], 2)

    def test_track_station_concurrency_preserves_unique_names_and_order(self):
        barrier = threading.Barrier(2)
        def execute(ctx, **kwargs):
            barrier.wait(timeout=5)
            return self.track_result(ctx, **kwargs)

        with tempfile.TemporaryDirectory() as root, self.station_runtime(root) as (rt, _ctx):
            with patch.object(rt, '_execute_single_track', side_effect=execute):
                result = rt.run_radio('ra.123', out=root, song_concurrency=2)
            self.assertEqual(result['song_concurrency'], 2)
            self.assertEqual(result['succeeded_count'], 2)
            self.assertEqual([item['adam_id'] for item in result['succeeded']], ['101', '102'])
            self.assertEqual(len({item['output'] for item in result['succeeded']}), 2)

    def test_station_dry_run_paths_match_download_with_templates(self):
        def execute(ctx, **kwargs):
            if kwargs.get('target_resolver'):
                kwargs['target'] = kwargs['target_resolver']('AAC', '256kbps', kwargs['track_meta'])
            return self.track_result(ctx, **kwargs)

        for name_template, dir_template in (('{title}', 'station'), ('{codec} - {title}', '{codec}/{quality}')):
            with self.subTest(template=name_template), tempfile.TemporaryDirectory() as root, self.station_runtime(root) as (rt, _ctx):
                out = Path(root) / 'planned'
                stream = SimpleNamespace(
                    quality='auto', candidate_index=0, source='subplayback',
                    codec_tag='AAC', quality_tag='256kbps', rank=(1,),
                )
                with patch.object(rt, '_execute_single_track', side_effect=execute), \
                     patch.object(rt, '_prefetch_track_stream', return_value=stream):
                    options = dict(out=str(out), name_template=name_template, dir_template=dir_template)
                    dry = rt.run_radio('ra.123', dry_run=True, **options)
                    self.assertFalse(out.exists())
                    result = rt.run_radio('ra.123', **options)
                self.assertEqual(
                    [item['planned_output'] for item in dry['tracks']],
                    [item['output'] for item in result['succeeded']],
                )

    def test_record_stream_no_fsync_reaches_finalizer(self):
        from tests.test_defrag import build_init, build_fragment
        from hiro.net import Response

        playlist = b'#EXTM3U\n#EXT-X-TARGETDURATION:1\n#EXT-X-MAP:URI="init.mp4"\n#EXTINF:1.0,\nseg.m4s\n#EXT-X-ENDLIST\n'
        init = build_init(track_id=1, timescale=48000, handler=b'soun', codec=b'mp4a')
        fragment = build_fragment(1, [(b'audio', 48000)], tfdt=0)
        def http(url, *_args):
            body = init if url.endswith('init.mp4') else fragment if url.endswith('seg.m4s') else playlist
            return Response(200, {}, body, url)

        with tempfile.TemporaryDirectory() as root:
            with patch('hiro.radio.os.fsync') as fsync, patch('hiro.radio.finalize_m4a_file') as finalize:
                radio.record_radio_stream(
                    http, object(), object(), 'https://cdn.example/media.m3u8', None,
                    Path(root) / 'record.m4a', fsync=False,
                )
            fsync.assert_not_called()
            self.assertFalse(finalize.call_args.kwargs['fsync'])

    def test_invalid_song_concurrency_fails_before_context_or_network(self):
        with tempfile.TemporaryDirectory() as root:
            rt = Runtime.create(root)
            with patch.object(rt, '_prepare_run_context', side_effect=AssertionError('network context reached')):
                with self.assertRaises(ConfigError):
                    rt.run_radio('ra.123', song_concurrency=0)

    def test_stream_cover_sidecar_and_verification_independent_of_metadata(self):
        captured = {}
        def record(*args, **kwargs):
            captured.update(kwargs)
            target = Path(args[5])
            target.write_bytes(b'audio')
            return {
                'output': str(target), 'bytes': 5, 'is_vod': False,
                'duration_requested': 30.0, 'duration_recorded': 30.0,
                'segments_recorded': 2, 'key_uris': [], 'key_rotations': 0, 'polls': 1,
            }
        with tempfile.TemporaryDirectory() as root, self.station_runtime(root, streaming=True) as (rt, _ctx):
            with patch('hiro.runtime.record_radio_stream', side_effect=record), \
                 patch('hiro.runtime.fetch_artwork', return_value=(b'cover', 'image/jpeg')), \
                 patch('hiro.runtime._ffmpeg_decode_verify', return_value=True) as verify:
                result = rt.run_radio(
                    'ra.123', out=str(Path(root) / 'stream.m4a'), embed_metadata=False,
                    media_outputs=MediaOutputs(embed_artwork=False), save_playlist=True,
                    alac_repair=False, ffmpeg_verify=True, fsync=False,
                )
            self.assertIsNone(captured['metadata'])
            self.assertFalse(captured['fsync'])
            self.assertFalse(result['artwork_embedded'])
            self.assertEqual(Path(result['artwork_sidecar']).read_bytes(), b'cover')
            self.assertTrue(Path(result['playlist']).is_file())
            self.assertTrue(result['alac_repair']['ffmpeg_verified'])
            verify.assert_called_once()


if __name__ == '__main__':
    unittest.main()
