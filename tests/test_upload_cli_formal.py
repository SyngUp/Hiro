"""Offline contract checks for the upload CLI and login library initialization."""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
import io
import json
from pathlib import Path
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

from tests.upload_test_support import isolate_upload_test

from hiro import cli
from hiro.cli_upload import _upload
from hiro.config import load_config
from hiro.errors import ConfigError, HiroError


@dataclass
class Options:
    state: Path | str = 'state'
    store_state: Path | str | None = None
    session_file: Path | str | None = None
    proxy: str | None = None
    cafile: str | None = None
    insecure: bool = False
    timeout: float = 30.0
    retries: int = 0
    deadline: float = 300.0
    verify: bool = True
    transcode: str = 'auto'
    bitrate: int = 256
    title: str | None = None
    artist: str | None = None
    album: str | None = None
    album_artist: str | None = None
    track_number: int | None = None
    track_count: int | None = None
    year: int | None = None
    mode: str = 'auto'
    fingerprint_file: Path | None = None


def result(*, failed=0, dry_run=False):
    items = [{'source': 'audio/song.m4a', 'ok': True, 'title': 'Song',
              'cloud_id': 'cloud-fixture', 'universal_id': 'id-fixture',
              'work_completed': True, 'library_verified': True,
              'media_verified': True, 'uploaded_bytes': 4096, 'transcoded': False}]
    if failed:
        items.append({'source': 'audio/missing.flac', 'ok': False, 'error': 'media unavailable'})
    if dry_run:
        items[0]['prepared'] = {'codec': 'aac', 'transcoded': False}
    return {'mode': 'upload-dry-run' if dry_run else 'upload', 'total': len(items),
            'succeeded_count': 1, 'failed_count': failed, 'items': items}


class UploadCliTests(unittest.TestCase):
    def setUp(self):
        isolate_upload_test(self)
        self.api = ModuleType('hiro.upload')
        self.api.UploadOptions = Options
        self.api.upload_files = Mock(return_value=result())
        self.api.compute_fingerprint = Mock(return_value={'output': 'audio/song.fingerprint.json', 'kind': 'signature'})
        self.api.initialize_library = Mock(return_value={'initialized': True, 'daap_ready': True})
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(sys.modules, {'hiro.upload': self.api}))

    def run_cli(self, args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(['--no-config', *args])
        return rc, out.getvalue()

    def test_help_and_dispatch(self):
        parser = cli.build_parser()
        self.assertIn('upload', parser.format_help())
        args = parser.parse_args(['upload', 'audio/song.m4a'])
        self.assertIs(args.func, _upload)
        self.assertEqual(args.files, ['audio/song.m4a'])
        for argv in (['--help'], ['upload', '--help']):
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as caught:
                cli.main(argv)
            self.assertEqual(caught.exception.code, 0)
        self.api.upload_files.assert_not_called()

    def test_upload_and_local_fingerprint_have_independent_help_and_parser_options(self):
        for command in (["upload"], ["upload", "fingerprint"]):
            output = io.StringIO()
            with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as caught:
                cli.main([*command, "--help"])
            self.assertEqual(caught.exception.code, 0)
            text = output.getvalue()
            self.assertNotRegex(text, "[\u3400-\u9fff]")
            self.assertLess(text.index("Command options:"), text.index("Common options:"))
            if len(command) == 2:
                for option in ("--output", "--duration", "--overwrite", "--json"):
                    self.assertIn(option, text)
                for option in ("--dry-run", "--mode", "--title", "--insecure"):
                    self.assertNotIn(option, text)
            else:
                self.assertIn("--dry-run", text)
                for option in ("--output", "--duration", "--overwrite", "--insecure"):
                    self.assertNotIn(option, text)
        for extra in (["--output", "out.json"], ["--duration", "40"], ["--overwrite"], ["--insecure"], ["--no-insecure"]):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                cli.build_parser().parse_args(["upload", "song.m4a", *extra])
            self.assertEqual(caught.exception.code, 2)
        self.api.upload_files.assert_not_called()
        self.api.compute_fingerprint.assert_not_called()

    def test_defaults_and_json(self):
        rc, text = self.run_cli(['upload', 'audio/song.m4a', '--json'])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text), result())
        paths, options = self.api.upload_files.call_args.args
        self.assertEqual(paths, [Path('audio/song.m4a')])
        self.assertEqual(options, Options())
        self.assertEqual(self.api.upload_files.call_args.kwargs, {})

    def test_all_options_forwarded(self):
        rc, _ = self.run_cli(['upload', 'audio/song.flac', '--state', 'account',
            '--store-state', 'store', '--session', 'saved.json', '--proxy', 'http://proxy.invalid:8080',
            '--cacert', 'roots.pem', '--timeout', '12.5', '--retries', '2', '--deadline', '90',
            '--no-verify', '--transcode', 'always', '--bitrate', '192', '--title', 'Song',
            '--artist', 'Artist', '--album', 'Album', '--album-artist', 'Group',
            '--track-number', '2', '--track-count', '8', '--year', '2026'])
        self.assertEqual(rc, 0)
        self.assertEqual(self.api.upload_files.call_args.args[1], Options(
            state='account', store_state='store', session_file='saved.json',
            proxy='http://proxy.invalid:8080', cafile='roots.pem', timeout=12.5, retries=2,
            deadline=90.0, verify=False, transcode='always', bitrate=192, title='Song',
            artist='Artist', album='Album', album_artist='Group', track_number=2,
            track_count=8, year=2026))

    def test_three_upload_modes_and_precomputed_fingerprint(self):
        for mode in ('auto', 'file', 'fingerprint'):
            rc, _ = self.run_cli(['upload', 'audio/song.m4a', '--mode', mode])
            self.assertEqual(rc, 0)
            self.assertEqual(self.api.upload_files.call_args.args[1].mode, mode)
        rc, _ = self.run_cli(['upload', 'audio/song.m4a', '--mode', 'fingerprint',
                              '--fingerprint-file', 'audio/song.afp'])
        self.assertEqual(rc, 0)
        self.assertEqual(self.api.upload_files.call_args.args[1].fingerprint_file, Path('audio/song.afp'))

    def test_precomputed_fingerprint_rejects_batch_and_file_only_mode(self):
        for args in (['upload', 'a.m4a', 'b.m4a', '--fingerprint-file', 'song.afp'],
                     ['upload', 'a.m4a', '--mode', 'file', '--fingerprint-file', 'song.afp']):
            self.assertEqual(self.run_cli(args)[0], 2)
        self.api.upload_files.assert_not_called()

    def test_local_fingerprint_command_forwards_only_compute_arguments(self):
        rc, text = self.run_cli(['upload', 'fingerprint', 'audio/song.flac', '-o', 'audio/song.afp',
                                 '--duration', '45', '--overwrite', '--json'])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text)['kind'], 'signature')
        self.api.compute_fingerprint.assert_called_once_with(
            Path('audio/song.flac'), Path('audio/song.afp'), duration=45.0, overwrite=True)
        self.api.upload_files.assert_not_called()
        self.api.initialize_library.assert_not_called()

    def test_local_fingerprint_json_before_parent_between_commands_and_after_file(self):
        for argv in (["--json", "upload", "fingerprint", "audio/song.flac"],
                     ["upload", "--json", "fingerprint", "audio/song.flac"],
                     ["upload", "fingerprint", "audio/song.flac", "--json"]):
            with self.subTest(argv=argv):
                self.api.compute_fingerprint.reset_mock()
                rc, text = self.run_cli(argv)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(text), {"output": "audio/song.fingerprint.json", "kind": "signature"})
                self.api.compute_fingerprint.assert_called_once_with(
                    Path("audio/song.flac"), None, duration=120.0, overwrite=False)
        self.api.upload_files.assert_not_called()
        self.api.initialize_library.assert_not_called()

    def test_local_fingerprint_defaults(self):
        rc, text = self.run_cli(['upload', 'fingerprint', 'audio/song.flac'])
        self.assertEqual(rc, 0)
        self.assertIn('fingerprint: saved', text)
        self.api.compute_fingerprint.assert_called_once_with(
            Path('audio/song.flac'), None, duration=120.0, overwrite=False)

    def test_local_fingerprint_invalid_arguments(self):
        for args in (['fingerprint'], ['fingerprint', 'a', 'b'], ['fingerprint', 'a', '--duration', 'nan'],
                     ['fingerprint', 'a', '--duration', '0'], ['fingerprint', 'a', '--dry-run'],
                     ['fingerprint', 'a', '--mode', 'auto'], ['fingerprint', 'a', '--title', 'Title']):
            with self.subTest(args=args):
                self.assertEqual(self.run_cli(['upload', *args, '--json'])[0], 2)
        self.api.compute_fingerprint.assert_not_called()
        self.api.upload_files.assert_not_called()

    def test_local_fingerprint_flags_rejected_for_upload(self):
        for args in (['a.m4a', '--output', 'out.json'], ['a.m4a', '--duration', '40'], ['a.m4a', '--overwrite']):
            self.assertEqual(self.run_cli(['upload', *args, '--json'])[0], 2)
        self.api.upload_files.assert_not_called()

    def test_reserved_filename_can_be_uploaded_with_explicit_relative_path(self):
        rc, _ = self.run_cli(['upload', './fingerprint', '--mode', 'file'])
        self.assertEqual(rc, 0)
        self.api.compute_fingerprint.assert_not_called()
        self.assertEqual(self.api.upload_files.call_args.args[0], [Path('fingerprint')])

    def test_fingerprint_bundle_accepts_metadata_overrides(self):
        rc, _ = self.run_cli(['upload', 'song.fingerprint.json', '--mode', 'fingerprint',
                              '--title', 'Song', '--artist', 'Artist', '--album', 'Album'])
        self.assertEqual(rc, 0)
        options = self.api.upload_files.call_args.args[1]
        self.assertEqual((options.mode, options.title, options.artist, options.album),
                         ('fingerprint', 'Song', 'Artist', 'Album'))

    def test_mode_config_and_cli_override(self):
        config = self.config('[upload]\nmode="fingerprint"\nfingerprint-file="song.afp"\n')
        args = cli.build_parser(config=config).parse_args(['upload', 'song.m4a', '--mode', 'auto'])
        self.assertEqual(args.mode, 'auto')
        self.assertEqual(args.fingerprint_file, 'song.afp')
        with self.assertRaises(ConfigError):
            self.config('[upload]\nmode="invalid"\n')

    def test_batch_keeps_results_and_returns_one_for_partial_failure(self):
        self.assertEqual(Options().mode, 'auto')
        self.api.upload_files.return_value = result(failed=1)
        rc, text = self.run_cli(['upload', 'audio/song.m4a', 'audio/missing.flac',
                                 '--artist', 'Shared', '--album', 'Batch', '--json'])
        self.assertEqual(rc, 1)
        self.assertEqual(len(json.loads(text)['items']), 2)
        self.assertEqual(len(self.api.upload_files.call_args.args[0]), 2)
        self.assertEqual(self.api.upload_files.call_args.args[1].artist, 'Shared')

    def test_ambiguous_batch_metadata_rejected(self):
        for extra in (['--title', 'Same'], ['--track-number', '1']):
            rc, _ = self.run_cli(['upload', 'a.m4a', 'b.m4a', *extra])
            self.assertEqual(rc, 2)
        self.api.upload_files.assert_not_called()

    def test_tls_insecure_rejected_even_for_dry_run(self):
        for extra in ([], ['--dry-run']):
            rc, _ = self.run_cli(['upload', 'a.m4a', '--insecure', *extra, '--json'])
            self.assertEqual(rc, 2)
        self.api.upload_files.assert_not_called()

    def test_invalid_timeout_retries_deadline_and_track_bounds(self):
        for extra in (['--timeout', 'nan'], ['--timeout', '0'], ['--retries', '-1'],
                      ['--deadline', 'inf'], ['--deadline', '0'],
                      ['--track-number', '3', '--track-count', '2']):
            with self.subTest(extra=extra):
                rc, _ = self.run_cli(['upload', 'a.m4a', *extra])
                self.assertEqual(rc, 2)
        self.api.upload_files.assert_not_called()

    def test_parser_rejects_missing_file_invalid_choice_and_integer(self):
        for args in (['upload'], ['upload', 'a', '--transcode', 'bad'],
                     ['upload', 'a', '--bitrate', '0'], ['upload', 'a', '--year', '-1']):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    cli.build_parser().parse_args(args)
                self.assertEqual(caught.exception.code, 2)

    def test_dry_run_uses_public_preparation_only_api(self):
        self.api.upload_files.return_value = result(dry_run=True)
        rc, text = self.run_cli(['upload', 'a.flac', '--dry-run', '--json'])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text)['mode'], 'upload-dry-run')
        self.assertIn('prepared', json.loads(text)['items'][0])
        self.assertEqual(self.api.upload_files.call_args.kwargs, {'dry_run': True})
        self.api.initialize_library.assert_not_called()

    def test_human_summary_reports_verification(self):
        rc, text = self.run_cli(['upload', 'a.m4a'])
        self.assertEqual(rc, 0)
        for expected in ('1/1 succeeded', 'work=complete', 'library=verified', 'media=verified'):
            self.assertIn(expected, text)

    def test_no_verify_summary_is_explicit(self):
        payload = result()
        payload['items'][0].update(library_verified=True, media_verified=False)
        self.api.upload_files.return_value = payload
        rc, text = self.run_cli(['upload', 'a.m4a', '--no-verify'])
        self.assertEqual(rc, 0)
        self.assertIn('media=skipped', text)
        self.assertIn('library=verified', text)

    def test_fingerprint_only_success_reports_library_only_without_claiming_upload(self):
        payload = result()
        payload['items'][0].update(library_verified=True, media_verified=False, verification='library-only')
        self.api.upload_files.return_value = payload
        rc, text = self.run_cli(['upload', 'song.fingerprint.json', '--mode', 'fingerprint'])
        self.assertEqual(rc, 0)
        for expected in ('added (fingerprint)', 'library=verified', 'media=skipped', 'verification=library-only'):
            self.assertIn(expected, text)
        self.assertNotIn('uploaded:', text)
        self.assertNotIn('media=unverified', text)

    def test_global_domain_error_is_two(self):
        self.api.upload_files.side_effect = ConfigError('session unavailable')
        rc, text = self.run_cli(['upload', 'a.m4a'])
        self.assertEqual(rc, 2)
        self.assertEqual(text, '')

    def test_runtime_failure_is_one(self):
        self.api.upload_files.side_effect = RuntimeError('unexpected failure')
        self.assertEqual(self.run_cli(['upload', 'a.m4a'])[0], 1)

    def test_error_output_redacts_tokens(self):
        payload = result(failed=1)
        payload['items'][1]['error'] = 'token=fixture-sensitive-value'
        self.api.upload_files.return_value = payload
        rc, text = self.run_cli(['upload', 'a.m4a', '--json'])
        self.assertEqual(rc, 1)
        self.assertNotIn('fixture-sensitive-value', text)

    def test_logging_json_config_flags_at_both_levels(self):
        for args in (['--json', '-q', 'upload', 'a.m4a'],
                     ['upload', 'a.m4a', '--json', '-v']):
            rc, text = self.run_cli(args)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(text)['mode'], 'upload')

    def config(self, text):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / 'upload.toml'
        path.write_text(text, encoding='utf-8')
        return load_config(path)

    def test_toml_upload_defaults_and_cli_precedence(self):
        config = self.config('[upload]\nstate="account"\ntranscode="never"\nbitrate=192\nverify=false\n'
            'deadline=60.0\ntimeout=12.0\nretries=1\nartist="Shared"\ntrack-count=9\nyear=2026\n')
        args = cli.build_parser(config=config).parse_args(['upload', 'a.m4a', '--verify', '--bitrate', '256'])
        self.assertEqual((args.state, args.transcode, args.bitrate, args.verify), ('account', 'never', 256, True))
        self.assertEqual((args.deadline, args.artist, args.track_count), (60.0, 'Shared', 9))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(args.func(args), 0)

    def test_config_invalid_upload_values(self):
        for text in ('deadline=0', 'bitrate=0', 'year=true', 'transcode="bad"',
                     'verify=true\nno-verify=true', 'library-init=true\nno-library-init=true'):
            with self.subTest(text=text), self.assertRaises(ConfigError):
                self.config('[upload]\n' + text)

    def test_config_insecure_is_unsupported_for_upload(self):
        config = self.config('[upload]\ninsecure=true\n')
        with self.assertRaises(ConfigError) as caught:
            cli.build_parser(config=config)
        self.assertIn("not supported", str(caught.exception))
        self.api.upload_files.assert_not_called()

    def login(self, extra=(), *, fail=False):
        runtime = Mock()
        runtime.login.return_value = {'session': 'fixture-not-created.json', 'guid_shape': 'fixture'}
        if fail:
            runtime.login.side_effect = ConfigError('login failed')
        with patch.object(cli.Runtime, 'create', return_value=runtime), \
             patch.object(cli, '_read_secret', return_value='fixture-password'), \
             patch.object(cli, '_two_factor', return_value=None):
            rc, text = self.run_cli(['login', '--email', 'user@example.invalid', '--json', *extra])
        return rc, text, runtime

    def test_login_initializes_after_saved_session_with_same_network_options(self):
        rc, text, runtime = self.login(['--state', 'account', '--store-state', 'store',
            '--proxy', 'http://proxy.invalid:8080', '--cacert', 'roots.pem', '--timeout', '14', '--retries', '2'])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text)['library'], {'initialized': True, 'daap_ready': True})
        self.assertEqual(self.api.initialize_library.call_args.args[0], Options(
            state='account', store_state='store', session_file='fixture-not-created.json',
            proxy='http://proxy.invalid:8080', cafile='roots.pem', timeout=14.0, retries=2))
        runtime.login.assert_called_once()

    def test_login_initialization_failure_keeps_login_and_redacts_error(self):
        self.api.initialize_library.side_effect = HiroError('token=fixture-sensitive-value')
        rc, text, runtime = self.login()
        self.assertEqual(rc, 0)
        payload = json.loads(text)
        self.assertEqual(payload['session'], 'fixture-not-created.json')
        self.assertFalse(payload['library']['initialized'])
        self.assertNotIn('fixture-sensitive-value', text)
        self.assertIn('error', payload['library'])
        self.assertEqual(self.api.initialize_library.call_args.args[0].store_state, 'state')
        runtime.login.assert_called_once()

    def test_login_skip_is_explicit_and_configurable(self):
        rc, text, _ = self.login(['--no-library-init'])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(text)['library']['skipped'])
        self.api.initialize_library.assert_not_called()
        config = self.config('[login]\nlibrary-init=false\n')
        args = cli.build_parser(config=config).parse_args(['login', '--email', 'user@example.invalid'])
        self.assertFalse(args.library_init)
        args = cli.build_parser(config=config).parse_args(['login', '--email', 'user@example.invalid', '--library-init'])
        self.assertTrue(args.library_init)

    def test_failed_login_does_not_initialize(self):
        rc, _, _ = self.login(fail=True)
        self.assertEqual(rc, 2)
        self.api.initialize_library.assert_not_called()

    def test_login_summary_covers_all_library_states(self):
        for library, expected in (({'initialized': True}, 'library=initialized'),
                                  ({'initialized': False, 'error': 'temporary'}, 'session saved'),
                                  ({'initialized': False, 'skipped': True}, 'library=skipped')):
            self.assertIn(expected, cli._format_login_summary({'library': library}))


if __name__ == '__main__':
    unittest.main()
