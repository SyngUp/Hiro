from __future__ import annotations

import contextlib
import gc
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from unittest import mock

from hiro import cli
from hiro.runtime import Runtime
from hiro.urls import STORE_HOST


class CliStoreStateTests(unittest.TestCase):
    def test_login_parser_defaults(self):
        args = cli.build_parser().parse_args(['login', '--email', 'user@example.com'])
        self.assertEqual(args.state, 'state')
        self.assertIsNone(args.store_state)
        self.assertFalse(hasattr(args, 'use_pet'))
        self.assertFalse(hasattr(args, 'platform'))

    def test_login_parser_store_state_and_rejects_deprecated_flags(self):
        parser = cli.build_parser()
        args = parser.parse_args([
            'login', '--email', 'user@example.com',
            '--state', 'acct', '--store-state', 'store_dir',
        ])
        self.assertEqual(args.state, 'acct')
        self.assertEqual(args.store_state, 'store_dir')
        for removed in ('--use-pet', '--no-pet', '--platform'):
            argv = ['login', '--email', 'user@example.com', removed]
            if removed == '--platform':
                argv.append('macos')
            with self.subTest(flag=removed), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    parser.parse_args(argv)
                self.assertEqual(ctx.exception.code, 2)

    def test_run_parser_rejects_deprecated_pet_and_platform_flags(self):
        parser = cli.build_parser()
        for extra in (['--use-pet'], ['--platform', 'macos']):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    parser.parse_args(['run', 'https://music.example/song/1', *extra])
                self.assertEqual(ctx.exception.code, 2)

    def test_run_parser_defaults_and_store_state(self):
        parser = cli.build_parser()
        args_default = parser.parse_args(['run', 'https://music.example/song/1'])
        self.assertEqual(args_default.state, 'state')
        self.assertIsNone(args_default.store_state)
        self.assertEqual(args_default.source, 'subplayback')

        args_explicit = parser.parse_args([
            'run', 'https://music.example/song/1',
            '--state', 'acct', '--store-state', 'store_dir',
            '--source', 'enhanced-hls',
        ])
        self.assertEqual(args_explicit.state, 'acct')
        self.assertEqual(args_explicit.store_state, 'store_dir')
        self.assertEqual(args_explicit.source, 'enhanced-hls')
    def test_login_forwards_default_store_state(self):
        captured = {}

        def fake_login(self, email, password, two_factor=None, *, store_state=None):
            captured['state_dir'] = str(self.state_dir)
            captured['email'] = email
            captured['password'] = password
            captured['store_state'] = store_state
            return {'status': 'ok'}

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / 'my-state'
            pw_file = Path(tmp) / 'pw.txt'
            pw_file.write_text('secret-pass\n', encoding='utf-8')
            out = io.StringIO()
            with patch.object(Runtime, 'login', fake_login), patch(
                'hiro.upload.initialize_library', return_value={'initialized': True, 'daap_ready': True},
            ) as library_init, contextlib.redirect_stdout(out):
                code = cli.main([
                    'login', '--email', 'user@example.com',
                    '--password-file', str(pw_file),
                    '--state', str(state_dir),
                    '--json',
                ])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue()), {
            'status': 'ok', 'library': {'initialized': True, 'daap_ready': True},
        })
        library_init.assert_called_once()
        self.assertEqual(library_init.call_args.args[0].store_state, str(state_dir))
        self.assertEqual(captured['email'], 'user@example.com')
        self.assertEqual(captured['password'], 'secret-pass')
        self.assertEqual(captured['store_state'], str(state_dir))

    def test_login_forwards_explicit_store_state(self):
        calls = []

        def fake_login(self, email, password, two_factor=None, *, store_state=None):
            calls.append({'store_state': store_state})
            return {'ok': True}

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / 'acct'
            store_dir = Path(tmp) / 'store'
            pw_file = Path(tmp) / 'pw.txt'
            pw_file.write_text('pw', encoding='utf-8')
            with patch.object(Runtime, 'login', fake_login), patch(
                'hiro.upload.initialize_library', return_value={'initialized': True, 'daap_ready': True},
            ) as library_init, contextlib.redirect_stdout(io.StringIO()):
                code1 = cli.main([
                    'login', '--email', 'user@example.com',
                    '--password-file', str(pw_file),
                    '--state', str(state_dir),
                    '--store-state', str(store_dir),
                ])
        self.assertEqual(code1, 0)
        self.assertEqual(calls, [{'store_state': str(store_dir)}])
        library_init.assert_called_once()
        self.assertEqual(library_init.call_args.args[0].store_state, str(store_dir))

    def test_run_forwards_store_state_default_and_explicit(self):
        calls = []

        def fake_run(self, url, quality='alac', out=None, *, spck=None, seed=None,
                     store_state=None, source='subplayback', session_path=None, cert_path=None, **kwargs):
            calls.append({'url': url, 'quality': quality, 'out': out, 'store_state': store_state, 'source': source})
            return {'done': True}

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / 'acct'
            store_dir = Path(tmp) / 'store'
            with patch.object(Runtime, 'run', fake_run), contextlib.redirect_stdout(io.StringIO()):
                code1 = cli.main([
                    'run', f'https://{STORE_HOST}/us/song/1',
                    '--state', str(state_dir),
                ])
                code2 = cli.main([
                    'run', f'https://{STORE_HOST}/us/song/2',
                    '--quality', 'aac', '-o', 'out.m4a',
                    '--source', 'enhanced-hls',
                    '--state', str(state_dir),
                    '--store-state', str(store_dir),
                ])
        self.assertEqual(code1, 0)
        self.assertEqual(code2, 0)
        self.assertEqual(calls, [
            {'url': f'https://{STORE_HOST}/us/song/1', 'quality': 'alac', 'out': None, 'store_state': str(state_dir), 'source': 'subplayback'},
            {'url': f'https://{STORE_HOST}/us/song/2', 'quality': 'aac', 'out': 'out.m4a', 'store_state': str(store_dir), 'source': 'enhanced-hls'},
        ])

class CliOnboardingTests(unittest.TestCase):
    def test_empty_invocation_only_checks_presence_and_gives_next_step(self):
        import os
        previous = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            try:
                os.chdir(tmp)
                for device, session, expected in ((False, False, 'device new'), (True, False, 'login --email'), (True, True, 'session show')):
                    with self.subTest(device=device, session=session):
                        Path('state').mkdir(exist_ok=True)
                        if device:
                            Path('state/device.json').write_text('synthetic private device', encoding='utf-8')
                        if session:
                            Path('state/session.json').write_text('synthetic private session', encoding='utf-8')
                        out = io.StringIO()
                        with patch.object(cli, 'load_config') as config, patch.object(Runtime, 'create') as create, patch.object(Path, 'read_text', side_effect=AssertionError('must not read contents')), patch.object(Path, 'read_bytes', side_effect=AssertionError('must not read contents')), contextlib.redirect_stdout(out):
                            self.assertEqual(cli.main([]), 0)
                        config.assert_not_called()
                        create.assert_not_called()
                        self.assertIn('Welcome to Hiro', out.getvalue())
                        self.assertIn('Next: hiro ' + expected, out.getvalue())
                        self.assertNotIn('synthetic private', out.getvalue())
            finally:
                os.chdir(previous)

    def test_full_english_help_covers_every_entry_without_loading_config(self):
        import argparse
        def entries(parser, prefix=()):
            yield prefix, parser
            children = dict(getattr(parser, "command_parsers", {}))
            for action in parser._actions:
                if isinstance(action, argparse._SubParsersAction):
                    children.update(action.choices)
            for name, child in children.items():
                yield from entries(child, (*prefix, name))
        with patch.object(cli, "load_config", side_effect=AssertionError("help must not load config")):
            for command, parser in entries(cli.build_parser()):
                with self.subTest(command=command):
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as caught:
                        cli.main([*command, "--help"])
                    self.assertEqual(caught.exception.code, 0)
                    text = output.getvalue()
                    self.assertNotRegex(text, "[\u3400-\u9fff]")
                    self.assertIn("Common options:", text)
                    titles = [title + ":" for title in ("Arguments", "Commands", "Command options", "Common options") if title + ":" in text]
                    self.assertEqual([text.index(title) for title in titles], sorted(text.index(title) for title in titles))
                    for removed in ("--help-all", "--human", "--no-json"):
                        self.assertNotIn(removed, text)
                        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as rejected:
                            parser.parse_args([removed])
                        self.assertEqual(rejected.exception.code, 2)
        for command, flag in ((["run", "one"], "--no-explain-config"),
                              (["repair-alac", "one"], "--no-in-place"),
                              (["device", "new"], "--no-remote"),
                              (["device", "remove"], "--no-yes")):
            with self.subTest(flag=flag), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                cli.build_parser().parse_args([*command, flag])
            self.assertEqual(caught.exception.code, 2)
        for command in ("run", "radio"):
            with self.subTest(command=command), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                cli.build_parser().parse_args([command, "one", "--muxer", "none"])
            self.assertEqual(caught.exception.code, 2)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
            cli.main(["run", "--help"])
        self.assertIn("--quality-priority", output.getvalue())

    def test_login_reports_account_and_library_stages_without_changing_json(self):
        from hiro.errors import NetError
        for status in ('initialized', 'failed', 'skipped'):
            with self.subTest(status=status):
                library_result = {'initialized': True, 'daap_ready': True}
                response = {'session': 'custom/saved.json', 'guid_shape': 'store-12hex'}
                runtime = SimpleNamespace(login=lambda *args, **kwargs: dict(response))
                out, err = io.StringIO(), io.StringIO()
                with patch.object(Runtime, 'create', return_value=runtime), patch.object(cli, '_read_secret', return_value='synthetic password'), patch('hiro.upload.initialize_library', return_value=library_result, side_effect=NetError('offline') if status == 'failed' else None) as initialize, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    flags = ['--no-library-init'] if status == 'skipped' else []
                    self.assertEqual(cli.main(['--no-config', 'login', '--email', 'user@example.invalid', *flags]), 0)
                self.assertIn('Account sign-in: successful', out.getvalue())
                self.assertIn('custom/saved.json', out.getvalue())
                self.assertIn('hiro session show' if status == 'skipped' else 'hiro upload FILE --dry-run', out.getvalue())
                self.assertNotIn('synthetic password', out.getvalue() + err.getvalue())
                if status == 'failed':
                    self.assertIn('Cloud library: not initialized', out.getvalue())
                    self.assertIn('session is saved', out.getvalue())
                elif status == 'skipped':
                    initialize.assert_not_called()
                    self.assertIn('Cloud library: skipped with --no-library-init', out.getvalue())
                else:
                    self.assertIn('Cloud library: initialized', out.getvalue())
                if status != 'skipped':
                    self.assertIn('library', err.getvalue())
                structured = io.StringIO()
                with patch.object(Runtime, 'create', return_value=runtime), patch.object(cli, '_read_secret', return_value='synthetic password'), patch('hiro.upload.initialize_library', return_value=library_result, side_effect=NetError('offline') if status == 'failed' else None), contextlib.redirect_stdout(structured), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(cli.main(['--no-config', 'login', '--email', 'user@example.invalid', '--json', *flags]), 0)
                payload = json.loads(structured.getvalue())
                expected_library = library_result if status == 'initialized' else {'initialized': False, 'skipped': True} if status == 'skipped' else {'initialized': False, 'error': str(NetError('offline'))}
                self.assertEqual(payload, {**response, 'library': expected_library})


class CliPackagingTests(unittest.TestCase):
    def test_version_flag_prints_version_and_exits_zero(self) -> None:
        from hiro import __version__

        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cli.build_parser().parse_args(['--version'])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f'hiro {__version__}')

    def test_error_formatting_for_hiro_and_unexpected_errors(self) -> None:
        from hiro.errors import ConfigError

        def raise_hiro(self, *_args, **_kwargs):
            raise ConfigError('missing state')

        def raise_other(self, *_args, **_kwargs):
            raise RuntimeError('unexpected failure')

        err = io.StringIO()
        with patch.object(Runtime, 'run', raise_hiro), contextlib.redirect_stderr(err):
            rc1 = cli.main(['run', f'https://{STORE_HOST}/us/song/1'])
        self.assertEqual(rc1, 2)
        self.assertIn('[ERROR] [config] missing state', err.getvalue())

        err2 = io.StringIO()
        with patch.object(Runtime, 'run', raise_other), contextlib.redirect_stderr(err2):
            rc2 = cli.main(['run', f'https://{STORE_HOST}/us/song/1'])
        self.assertEqual(rc2, 1)
        self.assertIn('[ERROR] unexpected failure', err2.getvalue())

    def test_module_entrypoint_help_and_version(self) -> None:
        import subprocess
        import sys

        proc_help = subprocess.run(
            [sys.executable, '-m', 'hiro', '--help'],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_help.returncode, 0, msg=proc_help.stderr)
        for cmd in ('run', 'login', 'device', 'session', 'doctor'):
            self.assertIn(cmd, proc_help.stdout)
        parser = cli.build_parser()
        for removed in ('identity', 'link', 'spc', 'ckc'):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                parser.parse_args([removed])
            self.assertEqual(ctx.exception.code, 2)
        for argv in (
            ['login', '--email', 'u@example.com', '--sms'],
            ['login', '--email', 'u@example.com', '--sms-phone', '1'],
            ['login', '--email', 'u@example.com', '--backend', 'native'],
            ['run', 'https://example.com/song/1', '--sms'],
            ['run', 'https://example.com/song/1', '--backend', 'native'],
            ['device', 'new', '--backend', 'native'],
        ):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                parser.parse_args(argv)
            self.assertEqual(ctx.exception.code, 2)

        proc_ver = subprocess.run(
            [sys.executable, '-m', 'hiro', '--version'],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_ver.returncode, 0, msg=proc_ver.stderr)
        self.assertTrue(proc_ver.stdout.strip().startswith('hiro '))

    def test_two_factor_file_channel_reads_without_deleting_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code_file = Path(tmp) / 'code.txt'
            code_file.write_text(' 654321\n', encoding='utf-8')
            err = io.StringIO()
            reader = cli._two_factor('file:' + str(code_file))
            with contextlib.redirect_stderr(err):
                code = reader()
            self.assertEqual(code, '654321')
            self.assertTrue(code_file.exists())
            self.assertEqual(err.getvalue(), '')

    def test_login_help_describes_direct_only_and_omits_deprecated_flags(self) -> None:
        parser = cli.build_parser()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
            parser.parse_args(['login', '--help'])
        self.assertEqual(ctx.exception.code, 0)
        help_text = buf.getvalue()
        self.assertIn('Sign in to the store', help_text)
        self.assertIn('desktop systems', help_text)
        self.assertNotIn('--use-pet', help_text)
        self.assertNotIn('--no-pet', help_text)
        self.assertNotIn('--platform', help_text)

    def test_run_emits_single_line_fps_cert_notice_on_stderr_and_updates_help(self) -> None:
        for source, expected in (
            ('fetched', 'fetched and cached at'),
            ('cache', 'loaded from cache:'),
            ('explicit', 'loaded from --cert:'),
        ):
            with self.subTest(source=source):
                def fake_run(*_args, _source=source, **_kwargs):
                    return {'done': True, 'fps_cert': {'source': _source, 'path': 'state/fps_cert.der'}}

                gc.collect()
                out = io.StringIO()
                err = io.StringIO()
                runtime = SimpleNamespace(run=fake_run)
                with patch.object(Runtime, 'create', return_value=runtime) as create, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli.main(['run', f'https://{STORE_HOST}/us/song/1', '--json'])
                create.assert_called_once()
                self.assertEqual(rc, 0)
                parsed = json.loads(out.getvalue())
                self.assertEqual(parsed['fps_cert']['source'], source)
                err_lines = [line for line in err.getvalue().splitlines() if line.strip()]
                self.assertEqual(len(err_lines), 1, err.getvalue())
                self.assertIn(expected, err_lines[0])

        parser = cli.build_parser()
        help_buf = io.StringIO()
        with contextlib.redirect_stdout(help_buf), self.assertRaises(SystemExit) as ctx:
            parser.parse_args(['run', '--help'])
        self.assertEqual(ctx.exception.code, 0)
        normalized = ' '.join(help_buf.getvalue().split()).replace('- ', '-')
        self.assertIn('auto-fetched cache', normalized)

class CancellationTests(unittest.TestCase):
    def test_serial_cancel_keeps_success_failure_unstarted_and_recovery(self):
        from hiro.cancellation import RunCancelled
        from hiro.runtime import _run_song_jobs
        with tempfile.TemporaryDirectory() as directory:
            def run(pos, value, reserve):
                if pos == 3:
                    error = KeyboardInterrupt()
                    error.add_note('Recovery inputs retained in local-mux; read RECOVER.txt')
                    raise error
                return ('ok' if pos == 1 else 'err'), {'index': pos, 'url': value, 'output': 'completed.txt' if pos == 1 else None}
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(RunCancelled) as caught:
                list(_run_song_jobs([(f'https://example.invalid/song/{n}',) for n in range(4)], run, song_concurrency=1, lease=False, ordered_targets=False, summary_context={'output_dir': directory, 'input_url': 'https://example.invalid/album/1'}))
            summary = caught.exception.partial_summary
            self.assertEqual((summary['succeeded_count'], summary['failed_count'], summary['not_started_count']), (1, 2, 1))
            self.assertIn('local-mux', summary['recovery_notes'][0])
            self.assertEqual(len(Path(summary['progress_path']).read_text(encoding='utf-8').splitlines()), 2)

    def test_parallel_cancel_notifies_before_drain_and_keeps_completed_results(self):
        import concurrent.futures
        import threading
        from hiro import runtime
        from hiro.cancellation import RunCancelled, notify_cancel
        entered = threading.Barrier(3)
        draining = threading.Event()
        calls = []
        errors = io.StringIO()
        def run(pos, value, reserve):
            calls.append(pos)
            entered.wait(timeout=5)
            self.assertTrue(draining.wait(timeout=5))
            self.assertIn('stopping new work', errors.getvalue())
            return ('ok' if pos == 1 else 'err'), {'index': pos, 'title': value}
        def interrupt(*args, **kwargs):
            entered.wait(timeout=5)
            raise KeyboardInterrupt()
        def notify(error):
            notify_cancel(error)
            draining.set()
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(errors):
            with patch('concurrent.futures.wait', side_effect=interrupt), patch.object(runtime, 'notify_cancel', side_effect=notify), self.assertRaises(RunCancelled) as caught:
                list(runtime._run_song_jobs([('one',), ('two',), ('three',), ('four',)], run, song_concurrency=2, lease=False, ordered_targets=False, summary_context={'output_dir': directory}))
            self.assertEqual(sorted(calls), [1, 2])
            result = caught.exception.partial_summary
            self.assertEqual((result['succeeded_count'], result['failed_count'], result['not_started_count']), (1, 1, 2))
            self.assertEqual(result['total'], 4)

    def test_batch_cancel_deduplicates_yielded_results_and_preserves_other_inputs(self):
        from hiro.runtime import _run_song_jobs
        from hiro.cancellation import RunCancelled
        succeeded, failed = [], [{'url': 'https://example.invalid/invalid', 'error': 'bad input'}]
        def run(pos, value, reserve):
            if pos == 2:
                raise KeyboardInterrupt()
            return 'ok', {'index': pos, 'url': 'https://example.invalid/song/1'}
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(RunCancelled) as caught:
                for state, item in _run_song_jobs([('one',), ('two',)], run, song_concurrency=1, lease=False, ordered_targets=False, known_succeeded=succeeded, known_failed=failed, summary_context={'output_dir': directory, 'additional_not_started': [{'url': 'https://example.invalid/station/9'}]}):
                    succeeded.append(item)
            summary = caught.exception.partial_summary
            self.assertEqual((summary['succeeded_count'], summary['failed_count'], summary['not_started_count']), (1, 2, 1))
            self.assertEqual(summary['total'], 4)

    def test_normal_scheduler_records_before_batch_completion_and_keeps_order(self):
        from hiro.runtime import _run_song_jobs
        with tempfile.TemporaryDirectory() as directory:
            def run(pos, value, reserve):
                return 'ok', {'index': pos, 'title': value}
            jobs = _run_song_jobs([('one',), ('two',)], run, song_concurrency=1, lease=False, ordered_targets=False, summary_context={'output_dir': directory})
            self.assertEqual(next(jobs)[1]['index'], 1)
            progress = list(Path(directory).glob('.hiro-reports/progress-*.jsonl'))
            self.assertEqual(len(progress), 1)
            self.assertEqual(len(progress[0].read_text(encoding='utf-8').splitlines()), 1)
            self.assertEqual(next(jobs)[1]['index'], 2)
            self.assertEqual(list(jobs), [])

    def test_parallel_target_reservation_and_return_order_remain_stable(self):
        import threading
        from hiro.runtime import _run_song_jobs
        second_started = threading.Event()
        reserved = []
        def run(pos, value, reserve):
            if pos == 1:
                self.assertTrue(second_started.wait(timeout=5))
            else:
                second_started.set()
            with reserve(pos):
                reserved.append(pos)
            return 'ok', {'index': pos, 'title': value, 'key_uri': 'private-key-material'}
        with tempfile.TemporaryDirectory() as directory:
            results = list(_run_song_jobs([('first',), ('second',)], run, song_concurrency=2, lease=False, ordered_targets=True, summary_context={'output_dir': directory}))
            self.assertEqual(reserved, [1, 2])
            self.assertEqual([payload['index'] for state, payload in results], [1, 2])
            journal = next(Path(directory).glob('.hiro-reports/progress-*.jsonl'))
            self.assertNotIn('private-key-material', journal.read_text(encoding='utf-8'))

    def test_auto_mux_does_not_fallback_for_process_control_exceptions(self):
        from hiro.media_pipeline import mux_av_tracks
        for error in (KeyboardInterrupt(), SystemExit(7)):
            with self.subTest(error=type(error).__name__), tempfile.TemporaryDirectory() as directory:
                with patch('hiro.mux.mux_av_fmp4_files', side_effect=error), patch('hiro.media_pipeline._mux_av_tracks_ffmpeg') as fallback:
                    with self.assertRaises(type(error)):
                        mux_av_tracks('video.txt', 'audio.txt', Path(directory) / 'out.txt', muxer='auto')
                    fallback.assert_not_called()

    def test_cli_cancelled_json_exit_report_retry_and_recovery(self):
        from hiro.cancellation import RunCancelled
        with tempfile.TemporaryDirectory() as directory:
            error = RunCancelled({'mode': 'batch', 'output_dir': directory, 'total': 3, 'succeeded_count': 1, 'failed_count': 1, 'not_started_count': 1, 'succeeded': [{'url': 'https://example.invalid/song/1', 'output': 'finished.txt'}], 'failed': [{'url': 'https://example.invalid/song/2'}], 'not_started': [{'url': 'https://example.invalid/song/3'}]})
            error.add_note('Recovery inputs retained in local-mux')
            out, err = io.StringIO(), io.StringIO()
            with patch.object(Runtime, 'create', return_value=mock.Mock(run=mock.Mock(side_effect=error))), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(['--no-config', 'run', 'https://music.apple.com/us/song/synthetic/1', '--json'])
            self.assertEqual(code, 130, err.getvalue() + out.getvalue())
            payload = json.loads(out.getvalue())
            self.assertEqual(payload['status'], 'cancelled')
            self.assertEqual(payload['succeeded_count'], 1)
            self.assertIn('Recovery inputs retained', payload['recovery_notes'][0])
            report = json.loads(Path(payload['report_path']).read_text(encoding='utf-8'))
            self.assertEqual(report['not_started_count'], 1)
            retry = Path(payload['retry_file']).read_text(encoding='utf-8')
            self.assertNotIn('/song/1', retry)
            self.assertIn('/song/2', retry)
            self.assertIn('/song/3', retry)
            self.assertIn('stopping new work', err.getvalue())

    def test_worker_cancel_preserves_recovery_notes_and_never_dispatches_later_items(self):
        from hiro.runtime import _run_song_jobs
        from hiro.cancellation import RunCancelled
        calls = []
        def run(pos, value, reserve):
            calls.append(pos)
            if pos == 1:
                error = KeyboardInterrupt()
                error.add_note('Recovery directory: retained-mux')
                raise error
            return 'ok', {'index': pos}
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()) as errors:
            with self.assertRaises(RunCancelled) as caught:
                list(_run_song_jobs([('one',), ('two',), ('three',)], run, song_concurrency=2, lease=False, ordered_targets=True, summary_context={'output_dir': directory}))
            self.assertEqual(calls, [1])
            self.assertEqual(caught.exception.partial_summary['not_started_count'], 2)
            self.assertIn('retained-mux', caught.exception.partial_summary['recovery_notes'][0])
            self.assertEqual(errors.getvalue().count('Cancellation requested:'), 1)

    def test_cli_raw_cancellation_uses_selected_inputs_and_human_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            out, err = io.StringIO(), io.StringIO()
            args = SimpleNamespace(json=False, _cancel_inputs=['https://example.invalid/song/1'], report_dir=directory)
            error = KeyboardInterrupt()
            error.add_note('Recovery directory: retained-mux')
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(cli._emit_cancelled(args, error), 130)
            self.assertIn('cancelled', out.getvalue())
            self.assertIn('Not started: 0', out.getvalue())
            self.assertIn('retained-mux', out.getvalue())
            self.assertTrue(list(Path(directory).glob('*/result.json')))

    def test_upload_cancel_preserves_completed_and_current_work_without_network(self):
        from hiro.cancellation import RunCancelled
        from hiro.upload import service
        client = mock.Mock(uploaded_bytes=0, blob_requests=0)
        client.__exit__ = mock.Mock()
        def upload_one(*args, **kwargs):
            if client.upload_one.call_count == 1:
                return {'cloud_id': 12, 'work_completed': True}
            client.item_result = {'cloud_id': 123, 'stage': 'awaiting_verification', 'uploaded_bytes': 7}
            raise KeyboardInterrupt()
        client.upload_one.side_effect = upload_one
        @contextlib.contextmanager
        def prepare(source, **kwargs):
            yield SimpleNamespace(path=Path(source), metadata={'item-name': 'Synthetic', 'duration': 1000, 'size': 7, 'sample-rate': 44100}, transcoded=False)
        @contextlib.contextmanager
        def stable(source):
            yield source
        with tempfile.TemporaryDirectory() as directory, contextlib.chdir(directory):
            with patch.object(service, '_validate'), patch.object(service, 'prepare_audio', side_effect=prepare), patch.object(service, '_stable_audio', side_effect=stable), patch.object(service, '_digest', return_value='synthetic-digest'), patch.object(service, 'CloudLibrary', return_value=client), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(RunCancelled) as caught:
                service.upload_files(['one.txt', 'two.txt', 'three.txt'], service.UploadOptions(mode='file'))
            summary = caught.exception.partial_summary
            self.assertEqual((summary['succeeded_count'], summary['failed_count'], summary['not_started_count']), (1, 1, 1))
            self.assertEqual(summary['items'][1]['cloud_id'], 123)
            self.assertEqual(summary['items'][1]['stage'], 'awaiting_verification')
            client.__exit__.assert_called_once()
            args = SimpleNamespace(json=True, report_dir=directory, command='upload')
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli._emit_cancelled(args, caught.exception), 130)
            payload = json.loads(output.getvalue())
            retry = Path(payload['retry_file']).read_text(encoding='utf-8')
            self.assertIn('two.txt', retry)
            self.assertIn('three.txt', retry)
            self.assertNotIn('one.txt', retry)

if __name__ == '__main__':
    unittest.main()
