"""Regressions for configuration precedence, shell use, and safe local output."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from hiro import cli
from hiro.cli_support import read_password_file, two_factor_callback
from hiro.config import HiroConfig, load_config
from hiro.errors import ConfigError, MediaError
from hiro.runtime import Runtime
from hiro.urls import STORE_HOST
from tests.test_impl_c_pipeline import _damaged_mp4


class CliAuditTests(unittest.TestCase):
    def invoke(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli.main(argv)
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_interspersed_urls_preserve_order_and_reject_unknown_flags(self):
        parser = cli.build_parser()
        args = parser.parse_args(['run', 'one', '--quality', 'aac', 'two', '--tracks', '1', 'three'])
        self.assertEqual(args.urls, ['one', 'two', 'three'])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            parser.parse_args(['run', 'one', '--conf', 'some.toml'])
        self.assertEqual(exc.exception.code, 2)

    def test_directory_validation_is_a_usage_error(self):
        for command in ('run', 'radio'):
            for option in ('--dir-template', '--playlist-dir-template', '--disc-dir-template'):
                with self.subTest(command=command, option=option):
                    with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as exc:
                        cli.main([command, 'one', option, '../bad'])
                    self.assertEqual(exc.exception.code, 2)
                    self.assertIn(option, err.getvalue())
                    self.assertNotIn('Traceback', err.getvalue())

    def test_explicit_inspection_mode_overrides_configured_mode(self):
        for command in ('run', 'radio'):
            for configured, explicit in (('list_variants', '--dry-run'), ('dry_run', '--list-variants')):
                config = HiroConfig(command_values={(command,): {configured: True}})
                args = cli.build_parser(config=config).parse_args([command, 'one', explicit])
                self.assertTrue(getattr(args, explicit[2:].replace('-', '_')))
                self.assertFalse(getattr(args, configured))

    def test_bool_defaults_can_be_reversed(self):
        config = HiroConfig(command_values={('run',): {
            'insecure': True, 'no_metadata': True, 'no_alac_repair': True,
            'no_faststart': True, 'fsync': False,
        }})
        args = cli.build_parser(config=config).parse_args([
            'run', 'one', '--no-insecure', '--metadata', '--alac-repair', '--faststart', '--fsync',
        ])
        self.assertFalse(args.insecure)
        self.assertFalse(args.no_metadata)
        self.assertFalse(args.no_alac_repair)
        self.assertFalse(args.no_faststart)
        self.assertTrue(args.fsync)

    def test_help_version_and_no_config_survive_bad_default(self):
        with patch.object(cli, 'load_config', side_effect=ConfigError('bad config')) as loader:
            for flags in (['--help'], ['run', '--help'], ['--version'], ['device', 'verify', '--version']):
                with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as exc:
                    cli.main(flags)
                self.assertEqual(exc.exception.code, 0)
            with patch('hiro.doctor.build_doctor_report', return_value={}), patch('hiro.doctor.doctor_report_ok', return_value=False):
                self.assertEqual(self.invoke(['doctor', '--no-config'])[0], 0)
            loader.assert_not_called()

    def test_new_config_sections_and_finite_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.toml'
            path.write_text('[device.migrate-wrapper]\nstate="migrated"\n[device.restore-backup]\nstate="old"\n[classic.derive]\nstate="seed"\n[repair-alac]\norder=12\n', encoding='utf-8')
            config = load_config(path)
            self.assertEqual(config.values_for(('device', 'migrate-wrapper'))['state'], 'migrated')
            self.assertEqual(config.values_for(('repair-alac',))['order'], 12)
            path.write_text('[network]\ntimeout=nan\n', encoding='utf-8')
            with self.assertRaises(ConfigError):
                load_config(path)
        for value in ('nan', 'inf', '-1', '0'):
            with patch.object(Runtime, 'create') as create:
                self.assertEqual(self.invoke(['run', f'https://{STORE_HOST}/us/song/1', '--timeout', value])[0], 2)
                create.assert_not_called()

    def test_two_factor_command_has_bounded_wait_and_cleans_tree(self):
        process, cleanup = Mock(), Mock()
        process.communicate.side_effect = subprocess.TimeoutExpired("private-command", 30, output="867530", stderr="private-output")
        with patch("hiro.cli_support._start_two_factor_command", return_value=(process, cleanup)):
            with self.assertRaises(ConfigError) as caught:
                two_factor_callback("cmd:private-command")()
        process.communicate.assert_called_once_with(timeout=30.0)
        cleanup.assert_called_once()
        process.wait.assert_called_once_with(timeout=5)
        process.stdout.close.assert_called_once()
        process.stderr.close.assert_called_once()
        self.assertIn("timed out", str(caught.exception))
        self.assertIn("file:", str(caught.exception))
        self.assertNotIn("867530", str(caught.exception))
        self.assertNotIn("private-command", str(caught.exception))
        self.assertNotIn("private-output", str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__)

    def test_two_factor_command_failure_and_invalid_output_are_private(self):
        for returncode, output in ((1, "867530"), (0, ""), (0, "sensitive-text"), (0, "１２３４５６")):
            with self.subTest(returncode=returncode, output=output):
                process, cleanup = Mock(returncode=returncode), Mock()
                process.communicate.return_value = (output, "private-stderr")
                with patch("hiro.cli_support._start_two_factor_command", return_value=(process, cleanup)):
                    with self.assertRaises(ConfigError) as caught:
                        two_factor_callback("cmd:private-command")()
                self.assertNotIn("private", str(caught.exception))
                self.assertNotIn("867530", str(caught.exception))
                self.assertNotIn("sensitive-text", str(caught.exception))
                self.assertIn("file:", str(caught.exception))
                cleanup.assert_called_once()

    def test_two_factor_command_success_and_cancel_clean_up(self):
        for result in (("123456\n", ""), KeyboardInterrupt()):
            process, cleanup = Mock(returncode=0), Mock()
            if isinstance(result, BaseException):
                process.communicate.side_effect = result
            else:
                process.communicate.return_value = result
            with patch("hiro.cli_support._start_two_factor_command", return_value=(process, cleanup)):
                if isinstance(result, BaseException):
                    with self.assertRaises(KeyboardInterrupt):
                        two_factor_callback("cmd:helper")()
                else:
                    self.assertEqual(two_factor_callback("cmd:helper")(), "123456")
            cleanup.assert_called_once()

    def test_two_factor_command_windows_job_assigned_before_resume(self):
        import ctypes
        from hiro.cli_support import _start_two_factor_command
        kernel, native, process = Mock(), Mock(), Mock()
        kernel.CreateJobObjectW.return_value = 42
        native.NtResumeProcess.return_value = 0
        process._handle = 43
        with patch("hiro.cli_support.os.name", "nt"), patch.object(ctypes, "WinDLL", side_effect=[kernel, native], create=True), patch("hiro.cli_support.subprocess.Popen", return_value=process) as start:
            returned, cleanup = _start_two_factor_command("helper")
            self.assertIs(returned, process)
            self.assertEqual(start.call_args.kwargs["creationflags"], 4)
            self.assertEqual(start.call_args.kwargs["stdin"], subprocess.DEVNULL)
            kernel.AssignProcessToJobObject.assert_called_once_with(42, 43)
            native.NtResumeProcess.assert_called_once_with(43)
            cleanup()
            kernel.CloseHandle.assert_called_once_with(42)

    def test_two_factor_command_posix_uses_private_process_group(self):
        from hiro.cli_support import _start_two_factor_command
        process = Mock(pid=4242)
        with patch("hiro.cli_support.os.name", "posix"), patch("hiro.cli_support.signal.SIGKILL", 9, create=True), patch("hiro.cli_support.subprocess.Popen", return_value=process) as start, patch("hiro.cli_support.os.killpg", create=True) as kill:
            returned, cleanup = _start_two_factor_command("helper")
            self.assertIs(returned, process)
            self.assertTrue(start.call_args.kwargs["start_new_session"])
            self.assertEqual(start.call_args.kwargs["stdin"], subprocess.DEVNULL)
            cleanup()
            kill.assert_called_once()
            self.assertEqual(kill.call_args.args[0], 4242)

    def test_two_factor_command_start_failure_hides_command(self):
        with patch("hiro.cli_support._start_two_factor_command", side_effect=OSError("private-command 867530")):
            with self.assertRaises(ConfigError) as caught:
                two_factor_callback("cmd:private-command")()
        self.assertNotIn("private-command", str(caught.exception))
        self.assertNotIn("867530", repr(caught.exception.detail))
        self.assertTrue(caught.exception.__suppress_context__)

    def test_interactive_two_factor_keeps_json_stdout_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            pw = Path(tmp) / 'password'
            pw.write_text(' password with spaces \n', encoding='utf-8')
            def login(email, password, two_factor, **kwargs):
                self.assertEqual(password, ' password with spaces ')
                self.assertEqual(two_factor(), '123456')
                return {'ok': True}
            runtime = SimpleNamespace(login=login)
            with patch.object(Runtime, 'create', return_value=runtime), patch(
                'hiro.upload.initialize_library', return_value={'initialized': True, 'daap_ready': True},
            ) as library_init, patch('sys.stdin', io.StringIO('123456\n')):
                rc, out, err = self.invoke(['login', '--email', 'test@example.invalid', '--password-file', str(pw), '--json'])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {'ok': True, 'library': {'initialized': True, 'daap_ready': True}})
            library_init.assert_called_once()
            self.assertIn('verification code', err)
            code = Path(tmp) / 'code'
            code.write_text('123456\n', encoding='utf-8')
            self.assertEqual(two_factor_callback('file:' + str(code))(), '123456')
            self.assertTrue(code.exists())
            self.assertEqual(read_password_file(pw), ' password with spaces ')

    def test_repair_preserves_existing_output_and_copies_clean_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, out = Path(tmp) / 'source.m4a', Path(tmp) / 'output.m4a'
            source.write_bytes(_damaged_mp4())
            out.write_bytes(b'keep me')
            self.assertNotEqual(self.invoke(['repair-alac', str(source), '-o', str(out)])[0], 0)
            self.assertEqual(out.read_bytes(), b'keep me')
            self.assertEqual(self.invoke(['repair-alac', str(source), '-o', str(out), '--overwrite'])[0], 0)
            clean_copy = Path(tmp) / 'copy.m4a'
            self.assertEqual(self.invoke(['repair-alac', str(out), '-o', str(clean_copy)])[0], 0)
            self.assertEqual(clean_copy.read_bytes(), out.read_bytes())
            original = source.read_bytes()
            with patch.object(cli, 'repair_alac_file', side_effect=MediaError('simulated repair failure')):
                self.assertNotEqual(self.invoke(['repair-alac', str(source)])[0], 0)
            self.assertEqual(source.read_bytes(), original)
            self.assertFalse(list(Path(tmp).glob('.*.part')))

    def test_repair_defaults_to_copy_and_explicit_in_place_keeps_backup(self):
        scan = SimpleNamespace(container_kind='mp4', total_frames=2, escape_frames=1, damaged_frames=[1])
        def repair(source, target, **kwargs):
            Path(target).write_bytes(b'repaired synthetic content')
            return SimpleNamespace(repaired_count=1)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source.m4a'
            source.write_bytes(b'original synthetic content')
            with patch.object(cli, 'scan_alac_file', return_value=scan), patch.object(cli, 'repair_alac_file', side_effect=repair), patch.object(cli, 'format_alac_broken_tag', return_value=''):
                rc, _, _ = self.invoke(['repair-alac', str(source)])
                self.assertEqual(rc, 0)
                self.assertEqual(source.read_bytes(), b'original synthetic content')
                self.assertEqual(source.with_name('source.repaired.m4a').read_bytes(), b'repaired synthetic content')
                rc, text, _ = self.invoke(['repair-alac', str(source), '--in-place'])
                self.assertEqual(rc, 0)
                self.assertEqual(source.read_bytes(), b'repaired synthetic content')
                backup = source.with_name('source.m4a.bak')
                self.assertEqual(backup.read_bytes(), b'original synthetic content')
                self.assertIn(str(backup), text)
                self.assertIn('Restore', text)
                self.assertEqual(self.invoke(['repair-alac', str(source), '-o', str(source), '--overwrite'])[0], 2)
                self.assertEqual(self.invoke(['repair-alac', str(source), '--in-place'])[0], 0)
                self.assertEqual(backup.read_bytes(), b'original synthetic content')
                self.assertTrue(source.with_name('source.m4a.bak.1').is_file())

    def test_positive_artwork_and_repair_parameters(self):
        for argv in (['run', 'one', '--artwork-size', '-1'], ['radio', 'ra.1', '--artwork-size', '0'], ['repair-alac', 'one', '--order', '-1'], ['repair-alac', 'one', '--half-window', '0']):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                cli.build_parser().parse_args(argv)
            self.assertEqual(exc.exception.code, 2)

    def test_seed_show_outputs_full_hex_and_conflicts_with_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed = bytes(range(128)) * 3
            (Path(tmp) / 'media_d80.bin').write_bytes(seed)
            rc, out, _ = self.invoke(['classic', 'media-d80', '--state', tmp, '--show'])
            self.assertEqual(rc, 0)
            self.assertIn(seed.hex(), out)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(['classic', 'media-d80', '--show', '--set', 'seed.bin'])

    def test_radio_receives_all_shared_output_flags(self):
        run_radio = Mock(return_value={'ffmpeg_verified': True})
        with patch.object(Runtime, 'create', return_value=SimpleNamespace(run_radio=run_radio)):
            rc, _, _ = self.invoke(['radio', 'ra.1', '--no-embed-lyrics', '--no-sidecars', '--lyrics-format', 'karaoke', '--ffmpeg-verify', '--no-fsync', '--song-concurrency', '2'])
        self.assertEqual(rc, 0)
        kwargs = run_radio.call_args.kwargs
        self.assertFalse(kwargs['media_outputs'].embed_lyrics)
        self.assertFalse(kwargs['save_sidecars'])
        self.assertEqual(kwargs['lyrics_format'], 'karaoke')
        self.assertTrue(kwargs['ffmpeg_verify'])
        self.assertFalse(kwargs['fsync'])
        self.assertEqual(kwargs['song_concurrency'], 2)

    def test_radio_strict_verification_requires_an_explicit_success_result(self):
        for verified, expected in ((False, 'verification_failed'), (None, 'not_verified')):
            with self.subTest(verified=verified):
                run_radio = Mock(return_value={'ffmpeg_verified': verified})
                with patch.object(Runtime, 'create', return_value=SimpleNamespace(run_radio=run_radio)):
                    rc, out, _ = self.invoke(['radio', 'ra.1', '--ffmpeg-verify', '--json'])
                self.assertEqual(rc, 3)
                self.assertEqual(json.loads(out)['status'], expected)

    def test_run_station_quality_matches_radio_without_overriding_explicit_quality(self):
        for flags, quality in (([], 'auto'), (['--quality', 'alac'], 'alac')):
            run = Mock(return_value={})
            with patch.object(Runtime, 'create', return_value=SimpleNamespace(run=run)):
                rc, _, _ = self.invoke(['run', f'https://{STORE_HOST}/us/station/ra.123', *flags])
            self.assertEqual(rc, 0)
            self.assertEqual(run.call_args.args[1], quality)

    def test_json_requires_explicit_flag_before_or_after_subcommand(self):
        payload = {"output": "track.m4a", "title": "原始标题"}
        url = f"https://{STORE_HOST}/us/song/1"
        for argv in (["--json", "run", url], ["run", url, "--json"]):
            with self.subTest(argv=argv), patch.object(Runtime, "create", return_value=SimpleNamespace(run=Mock(return_value=payload))):
                rc, out, _ = self.invoke(["--no-config", *argv])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), payload)
        with patch.object(Runtime, "create", return_value=SimpleNamespace(run=Mock(return_value=payload))):
            rc, out, _ = self.invoke(["--no-config", "run", url])
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("run: "), out)

    def test_json_after_double_dash_is_input_and_does_not_change_errors(self):
        run = Mock(return_value={"mode": "batch", "total": 2, "succeeded": [], "failed": []})
        with patch.object(Runtime, "create", return_value=SimpleNamespace(run_batch=run)):
            rc, out, _ = self.invoke(["--no-config", "run", "one", "--", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(run.call_args.args[0], ["one", "--json"])
        self.assertFalse(out.lstrip().startswith("{"), out)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            cli.main(["--no-config", "doctor", "--bad", "--", "--json"])
        self.assertEqual(caught.exception.code, 2)

    def test_toml_json_is_rejected_in_every_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            for section in ("", "[defaults]\n", "[run]\n", "[doctor]\n", "[upload]\n"):
                for value in ("true", "false"):
                    with self.subTest(section=section, value=value):
                        path.write_text(section + "json=" + value + "\n", encoding="utf-8")
                        with self.assertRaises(ConfigError):
                            load_config(path)

    def test_query_output_defaults_to_text_and_explicit_json_at_both_levels(self):
        payload = {"available": True, "name": "本地名称"}
        for argv, json_mode in ((["doctor"], False), (["--json", "doctor"], True), (["doctor", "--json"], True)):
            with self.subTest(argv=argv), tempfile.TemporaryDirectory() as tmp:
                with patch("hiro.doctor.build_doctor_report", return_value=payload), patch("hiro.doctor.doctor_report_ok", return_value=True):
                    rc, output, _ = self.invoke(["--no-config", *argv, "--state", tmp])
                self.assertEqual(rc, 0)
                if json_mode:
                    self.assertEqual(json.loads(output), payload)
                else:
                    self.assertIn("本地名称", output)
                    with self.assertRaises(json.JSONDecodeError):
                        json.loads(output)

    def test_quiet_retains_result_and_doctor_combines_checks(self):
        with patch.object(Runtime, 'create', return_value=SimpleNamespace(run=Mock(return_value={'output': 'track.m4a'}))):
            rc, out, _ = self.invoke(['run', f'https://{STORE_HOST}/us/song/1', '-q'])
        self.assertEqual(rc, 0)
        self.assertIn('track.m4a', out)
        with patch('hiro.doctor.build_doctor_report', return_value={'local': True}) as local, patch('hiro.doctor.probe_endpoints', return_value={'endpoint': {'ok': False}}) as net, patch('hiro.doctor.doctor_report_ok', return_value=False), patch('hiro.net.HttpClient'):
            rc, out, _ = self.invoke(['doctor', '--net', '--selftest', '--strict', '--timeout', '0.1', '--json'])
            self.assertEqual(rc, 1)
            self.assertTrue(local.call_args.kwargs['selftest'])
            self.assertEqual(net.call_args.kwargs['timeout'], 0.1)
            self.assertIn('network', json.loads(out))
