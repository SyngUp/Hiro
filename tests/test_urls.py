import unittest
import errno
from pathlib import Path
import tempfile
from unittest.mock import patch

from hiro.urls import parse_link
from hiro.errors import LinkError
from hiro.errors import ConfigError
from hiro.urls import read_batch_file
from hiro.urls import parse_track_ranges, parse_track_selection, select_tracks
from hiro.urls import sanitize_filename, format_track_filename, append_filename_suffix
from hiro.urls import OutputPath, interpret_output_path

BASE = 'https://music.apple.com'


class LinkTests(unittest.TestCase):
    def test_output_intent_is_explicit_and_extensionless_default_is_stable(self) -> None:
        from hiro.runtime import _resolve_single_output, _resolve_batch_output_dir
        from hiro.cli import _plan_single_output_path
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / 'new-output'
            self.assertEqual(interpret_output_path(str(directory))['reason'], 'extensionless_directory')
            planned = _plan_single_output_path(str(directory), '1', 'song')
            self.assertFalse(directory.exists())
            self.assertEqual(planned, directory / '1.m4a')
            self.assertEqual(_resolve_single_output(str(directory), '1', 'song'), planned)
            self.assertEqual(_plan_single_output_path(str(directory), '1', 'song'), planned)
            exact = OutputPath(str(root / 'no-extension'), 'file')
            self.assertEqual(_resolve_single_output(exact, '1', 'song', default_dir_layout=True), Path(exact))
            self.assertEqual(_plan_single_output_path(exact, '1', 'song', default_dir_layout=True), Path(exact))
            Path(exact).touch()
            with self.assertRaises(ConfigError):
                interpret_output_path(str(exact))
            self.assertEqual(interpret_output_path(exact)['mode'], 'file')
            with self.assertRaises(ConfigError):
                _resolve_batch_output_dir(exact)
            with self.assertRaises(ConfigError):
                interpret_output_path(OutputPath(str(directory), 'file'))
            dotted = OutputPath(str(root / 'folder.m4a'), 'directory')
            self.assertEqual(_plan_single_output_path(dotted, '1', 'song'), Path(dotted) / '1.m4a')
            self.assertFalse(Path(dotted).exists())

    def test_windows_device_names_include_extensions_and_superscripts(self) -> None:
        for name in ('CON.txt', 'NUL .data', 'com\u00b9.log', 'LPT\u00b2', 'COM\u00b3.txt', 'CONIN$'):
            with self.subTest(name=name):
                cleaned = sanitize_filename(name)
                self.assertNotEqual(cleaned, name)
                self.assertIn('_', cleaned.split('.')[0])
        self.assertEqual(sanitize_filename('CON'), 'CON_')
        self.assertEqual(sanitize_filename('normal.track'), 'normal.track')

    def test_unicode_names_fit_filesystem_and_suffix_budgets_without_collisions(self) -> None:
        titles = ['\U0001f600' * 180, '\u97f3' * 180, 'x' * 500]
        with tempfile.TemporaryDirectory() as tmp:
            for title in titles:
                first = format_track_filename({'title': title, 'adam_id': '1'}, template='{title}')
                second = append_filename_suffix(first, '(123456789012345-22)')
                for name in (first, second):
                    self.assertLessEqual(len(name.encode('utf-8')), 191)
                    self.assertLessEqual(len(name.encode('utf-16-le')) // 2, 191)
                    (Path(tmp) / name).touch()
                    (Path(tmp) / (name + '.' + 'a' * 58)).touch()
                self.assertNotEqual(first, second)
        self.assertNotEqual(sanitize_filename('x' * 500 + 'a'), sanitize_filename('x' * 500 + 'b'))

    def test_duplicate_generated_targets_reserve_temporary_suffix_space(self) -> None:
        from hiro.live import CatalogTrack
        from hiro.runtime import _unique_batch_target, _unique_station_target
        track = CatalogTrack(adam_id='123456789012345', title='\U0001f600' * 180)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            used = set()
            targets = [_unique_batch_target(root, track, '{title}', used) for _ in range(4)]
            station_used = set()
            station_name = format_track_filename({'title': track.title}, template='{title}')
            targets += [_unique_station_target(root, station_name, 'ra.123456789', station_used) for _ in range(4)]
            self.assertEqual(len({path.name for path in targets[:4]}), 4)
            self.assertEqual(len({path.name for path in targets[4:]}), 4)
            for path in targets:
                self.assertLessEqual(len(path.name.encode('utf-8')), 191)
                path.with_name(path.name + '.resume.part').touch()


    def test_track_selection_validates_actual_bounds_without_expanding(self) -> None:
        self.assertEqual(parse_track_ranges('4,1-2,2-3'), ((1, 4),))
        self.assertEqual(parse_track_selection('1-3,2', total=3), frozenset({1, 2, 3}))
        self.assertEqual(select_tracks(['a', 'b', 'c'], '3,1'), ['a', 'c'])
        for spec in ('1,99', '1-9223372036854775807'):
            with self.subTest(spec=spec), self.assertRaises(ConfigError) as caught:
                select_tracks(['a', 'b'], spec)
            self.assertEqual(caught.exception.detail['code'], 'tracks_out_of_range')
        self.assertEqual(parse_track_ranges('1-9223372036854775807'), ((1, 9223372036854775807),))
        with self.assertRaises(ConfigError):
            parse_track_selection('1-9223372036854775807')
        with self.assertRaises(ConfigError):
            select_tracks([], '1')

    def test_track_selection_rejects_exceptional_numbers_as_input_errors(self) -> None:
        for spec in ('²', '١', '1-²', 'NaN', 'inf', '0', '-1', '9' * 5000, '1,' * 9000):
            with self.subTest(spec=spec[:20]), self.assertRaises(ConfigError):
                parse_track_ranges(spec)

    def test_batch_bom_comments_blanks_and_source_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'urls.txt'
            source.write_text('# links\n\n' + BASE + '/us/song/demo/1\n', encoding='utf-8-sig')
            self.assertEqual(read_batch_file(source), [BASE + '/us/song/demo/1'])
            source.write_text('# links\n\ninvalid\n', encoding='utf-8-sig')
            with self.assertRaises(LinkError) as caught:
                parse_link(read_batch_file(source)[0].strip())
            self.assertEqual(caught.exception.detail['line'], 3)
            self.assertEqual(caught.exception.detail['path'], str(source))

    def test_batch_encoding_and_permission_errors_are_structured(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'urls.txt'
            source.write_bytes(b'\xef\xbb\xbf# links\r\n\r\n\xff')
            with self.assertRaises(ConfigError) as caught:
                read_batch_file(source)
            self.assertEqual(caught.exception.detail['line'], 3)
            self.assertIn('UTF-8', str(caught.exception))
            with patch.object(Path, 'read_bytes', side_effect=PermissionError(errno.EACCES, 'denied')):
                with self.assertRaises(ConfigError) as denied:
                    read_batch_file(source)
            self.assertEqual(denied.exception.detail['code'], 'input_read_failed')
            self.assertEqual(denied.exception.detail['path'], str(source))

    def test_config_bom_and_encoding_error_location(self) -> None:
        from hiro.config import load_config
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'options.toml'
            source.write_text('[run]\nquality = "aac"\n', encoding='utf-8-sig')
            self.assertEqual(load_config(source).values_for(('run',))['quality'], 'aac')
            source.write_bytes(b'[run]\n# options\n\xff')
            with self.assertRaises(ConfigError) as caught:
                load_config(source)
            self.assertEqual(caught.exception.detail['line'], 3)
            self.assertEqual(caught.exception.detail['code'], 'input_encoding_invalid')
            source.write_text('[run]\nquality = [\n', encoding='utf-8')
            with self.assertRaises(ConfigError) as syntax:
                load_config(source)
            self.assertEqual(syntax.exception.detail['code'], 'config_syntax_invalid')
            self.assertGreaterEqual(syntax.exception.detail['line'], 2)
            with patch.object(Path, 'read_bytes', side_effect=PermissionError(errno.EACCES, 'denied')):
                with self.assertRaises(ConfigError) as denied:
                    load_config(source)
            self.assertEqual(denied.exception.detail['code'], 'input_read_failed')

    def test_album(self) -> None:
        link = parse_link(BASE + '/us/album/whenever-you-need-somebody/1624945511')
        self.assertEqual((link.kind, link.resource_id), ('album', '1624945511'))
        self.assertEqual(link.storefront, 'us')

    def test_album_with_track(self) -> None:
        link = parse_link(BASE + '/us/album/x/1624945511?i=1624945512')
        self.assertEqual(link.track_id, '1624945512')

    def test_song(self) -> None:
        link = parse_link(BASE + '/jp/song/you-move-me/1624945520')
        self.assertEqual((link.kind, link.resource_id), ('song', '1624945520'))

    def test_playlist_keeps_prefix(self) -> None:
        link = parse_link(BASE + '/us/playlist/essentials/pl.3950454ced8c45a3b0cc693c2a7db97b')
        self.assertEqual(link.kind, 'playlist')
        self.assertTrue(link.resource_id.startswith('pl.'))

    def test_video(self) -> None:
        link = parse_link(BASE + '/us/music-video/something/1234567')
        self.assertEqual(link.kind, 'music-video')

    def test_rejects_foreign_host(self) -> None:
        with self.assertRaises(LinkError):
            parse_link('https://example.com/us/album/x/1')

    def test_rejects_bad_scheme(self) -> None:
        with self.assertRaises(LinkError):
            parse_link('ftp://music.apple.com/us/album/x/1')

    def test_rejects_non_numeric_id(self) -> None:
        with self.assertRaises(LinkError):
            parse_link(BASE + '/us/album/x/notanid')

    def test_rejects_unknown_kind(self) -> None:
        with self.assertRaises(LinkError):
            parse_link(BASE + '/us/station/xyz')
