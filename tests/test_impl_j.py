from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from hiro import cli
from hiro.config import load_config
from hiro.errors import ConfigError
from hiro.live import CatalogTrack
from hiro.runtime import (
    _resolve_batch_output_dir,
    _resolve_single_output,
    _track_output_dir,
)
from hiro.urls import (
    DEFAULT_DIR_TEMPLATE,
    DEFAULT_NAME_TEMPLATE,
    format_dir_name,
    format_track_filename,
    validate_dir_template,
)


VIDEO_KIND = 'music-video'


class DefaultNameTemplateTests(unittest.TestCase):
    def test_default_template_value(self) -> None:
        self.assertEqual(DEFAULT_NAME_TEMPLATE, '{disc}-{track:02d} {title}')

    def test_zero_padding_and_disc_default(self) -> None:
        track = CatalogTrack(adam_id='1', title='Song A', track_number=3, disc_number=2)
        self.assertEqual(format_track_filename(track), '2-03 Song A.m4a')
        no_disc = CatalogTrack(adam_id='2', title='Song B', track_number=9)
        self.assertEqual(format_track_filename(no_disc), '1-09 Song B.m4a')

    def test_missing_track_falls_back_to_title(self) -> None:
        track = CatalogTrack(adam_id='3', title='Only Title', disc_number=1)
        self.assertEqual(format_track_filename(track), 'Only Title.m4a')

    def test_safe_cleaning_and_empty_fallback(self) -> None:
        track = CatalogTrack(adam_id='4', title='A/B: C*D?', track_number=1)
        self.assertEqual(format_track_filename(track), '1-01 A_B_ C_D_.m4a')
        self.assertEqual(format_track_filename(CatalogTrack(adam_id='5')), '5.m4a')

    def test_legacy_artist_title_template_compatible(self) -> None:
        track = CatalogTrack(adam_id='6', title='Song', artist='Band')
        self.assertEqual(format_track_filename(track, template='{artist} - {title}'), 'Band - Song.m4a')


class DirTemplateTests(unittest.TestCase):
    def test_default_dir_template(self) -> None:
        self.assertEqual(DEFAULT_DIR_TEMPLATE, '{album_artist}/{album}')
        track = CatalogTrack(adam_id='1', album='Best Album', album_artist='Band X')
        self.assertEqual(format_dir_name(track), 'Band X/Best Album')

    def test_dir_template_sanitizes_field_values(self) -> None:
        track = CatalogTrack(adam_id='1', album='A/B', album_artist='Band')
        self.assertEqual(format_dir_name(track), 'Band/A_B')

    def test_dir_template_missing_fields_yield_empty(self) -> None:
        self.assertEqual(format_dir_name(CatalogTrack(adam_id='1')), '')

    def test_validate_dir_template(self) -> None:
        self.assertEqual(validate_dir_template('{artist}/{album}'), '{artist}/{album}')
        for bad in ('../{album}', '/{album}', 'a\\b', '{unknown}', ''):
            with self.assertRaises(ConfigError):
                validate_dir_template(bad)


class OutputDirectoryTests(unittest.TestCase):
    def test_batch_default_dir_is_downloads(self) -> None:
        previous = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            try:
                os.chdir(tmp)
                self.assertEqual(_resolve_batch_output_dir(None), Path('downloads'))
                self.assertTrue(Path('downloads').is_dir())
            finally:
                os.chdir(previous)

    def test_single_default_song_is_flat_downloads(self) -> None:
        self.assertEqual(_resolve_single_output(None, '123', 'song'), Path('downloads') / '123.m4a')

    def test_single_default_video_uses_mv_videos(self) -> None:
        self.assertEqual(
            _resolve_single_output(None, '123', VIDEO_KIND),
            Path('downloads') / 'music-videos' / '123.mp4',
        )

    def test_track_output_dir_applies_album_template_only_for_default_collection(self) -> None:
        track = CatalogTrack(adam_id='1', album='Best Album', album_artist='Band X')
        self.assertEqual(
            _track_output_dir(Path('downloads'), track, 'album', is_default=True),
            Path('downloads') / 'Band X' / 'Best Album',
        )
        self.assertEqual(
            _track_output_dir(Path('downloads'), track, 'album', is_default=False),
            Path('downloads'),
        )
        self.assertEqual(
            _track_output_dir(Path('downloads'), track, 'playlist', is_default=True),
            Path('downloads'),
        )
        video_kind = 'music-video'
        self.assertEqual(
            _track_output_dir(Path('downloads'), track, video_kind, is_default=True),
            Path('downloads') / 'music-videos',
        )
        self.assertEqual(
            _track_output_dir(Path('downloads'), track, 'playlist', is_default=True),
            Path('downloads'),
        )

    def test_custom_dir_template_override(self) -> None:
        track = CatalogTrack(adam_id='1', album='Best Album', album_artist='Band X')
        self.assertEqual(
            _track_output_dir(Path('downloads'), track, 'album', is_default=True, dir_template='{album_artist}'),
            Path('downloads') / 'Band X',
        )


class ConfigAndCliDirTemplateTests(unittest.TestCase):
    def test_config_accepts_dir_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'hiro.toml'
            cfg.write_text('[run]\ndir_template = "{artist}/{album}"\n', encoding='utf-8')
            loaded = load_config(cfg)
            self.assertEqual(loaded.values_for(('run',))['dir_template'], '{artist}/{album}')

    def test_cli_run_accepts_dir_template(self) -> None:
        args = cli.build_parser().parse_args(
            ['run', '--dir-template', '{artist}/{album}', 'https://example.com/x']
        )
        self.assertEqual(args.dir_template, '{artist}/{album}')


if __name__ == '__main__':
    unittest.main()