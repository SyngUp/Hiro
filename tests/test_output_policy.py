from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hiro import cli
from hiro.auth.adi_state import PROFILE_STORE
from hiro.backends.port import DeviceProfile
from tests._fixtures_mp4 import build_classic_mp4
from hiro.identity import build_identity
from hiro.log import REDACTED, print_stdout, setup_logging
from hiro.runtime import Runtime
from hiro.urls import STORE_HOST
from tests.test_device_admin import _create_hiro_device_dir, _make_state_body, _make_wrapper_guid


class OutputPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.addCleanup(setup_logging)

    def test_run_single_default_summary_json_and_quiet(self) -> None:
        sample_result = {
            "source": "subplayback",
            "quality": "alac",
            "output": "out/01 - Track.m4a",
            "bytes": 2_097_152,
            "artwork_embedded": True,
            "lyrics_status": "embedded",
            "faststart": True,
            "verification": {
                "ok": True,
                "warnings": [],
                "actual": {"duration_ms": 185400, "sample_rate": 44100, "bytes": 2_097_152},
            },
            "fps_cert": {"source": "cache", "path": "state/fps_cert.der"},
        }

        def fake_run(self, *_args, **_kwargs):
            return dict(sample_result)

        out = io.StringIO()
        err = io.StringIO()
        with patch.object(Runtime, "run", fake_run), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["run", f"https://{STORE_HOST}/us/song/1"])
        self.assertEqual(rc, 0)
        text = out.getvalue().strip()
        self.assertFalse(text.startswith("{"))
        self.assertIn("out/01 - Track.m4a", text)
        self.assertIn("2.00 MiB", text)
        self.assertIn("alac 44100Hz", text)
        self.assertIn("duration=185.40s", text)
        self.assertIn("artwork=yes", text)
        self.assertIn("lyrics=embedded", text)

        out_json = io.StringIO()
        with patch.object(Runtime, "run", fake_run), contextlib.redirect_stdout(out_json), contextlib.redirect_stderr(io.StringIO()):
            rc_json = cli.main(["run", f"https://{STORE_HOST}/us/song/1", "--json"])
        self.assertEqual(rc_json, 0)
        self.assertEqual(json.loads(out_json.getvalue())["output"], "out/01 - Track.m4a")

        out_q = io.StringIO()
        err_q = io.StringIO()
        with patch.object(Runtime, "run", fake_run), contextlib.redirect_stdout(out_q), contextlib.redirect_stderr(err_q):
            rc_q = cli.main(["run", f"https://{STORE_HOST}/us/song/1", "-q"])
        self.assertEqual(rc_q, 0)
        self.assertIn("out/01 - Track.m4a", out_q.getvalue())
        self.assertEqual(err_q.getvalue(), "")

    def test_run_batch_summary_counts_and_redacts_errors(self) -> None:
        batch_result = {
            "mode": "batch",
            "source": "subplayback",
            "quality": "alac",
            "output_dir": "downloads",
            "total": 2,
            "succeeded_count": 1,
            "failed_count": 1,
            "succeeded": [{
                "index": 1,
                "adam_id": "101",
                "title": "First",
                "output": "downloads/01 - First.m4a",
                "bytes": 1048576,
                "artwork_embedded": True,
                "lyrics_status": "unavailable",
            }],
            "failed": [{
                "index": 2,
                "adam_id": "102",
                "title": "Second",
                "error": "HTTP 401 token=supersecret123",
            }],
        }
        with patch.object(Runtime, "run_batch", return_value=batch_result):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["run", f"https://{STORE_HOST}/us/song/1", "https://example.com/song/2"])
        self.assertEqual(rc, 1)
        text = out.getvalue()
        self.assertIn("1/2 succeeded, 1 failed", text)
        self.assertIn("dir=downloads", text)
        self.assertIn("1.00 MiB", text)
        self.assertIn("artwork=1/1", text)
        self.assertIn("lyrics=0/1", text)
        self.assertNotIn("supersecret123", text)
        self.assertIn(REDACTED, text)

    def test_failed_summaries_list_every_item_with_context(self) -> None:
        failed = [{
            "index": number + 2,
            "adam_id": str(100 + number),
            "title": "Same title",
            "url": f"https://example.invalid/collection/{number}",
            "output": f"out/item-{number}.m4a",
            "error_type": "NetError",
            "error": f"request failed for item {number}",
        } for number in range(1, 9)]
        for mode in ("batch", "radio"):
            with self.subTest(mode=mode):
                text = cli._format_run_summary({
                    "mode": mode, "station_type": "tracks",
                    "total": 10, "succeeded_count": 2,
                    "failed_count": 8, "failed": failed,
                })
                self.assertEqual(text.count("  failed "), 8)
                self.assertNotIn("more failed", text)
                for number, item in enumerate(failed, 1):
                    self.assertIn(f"failed {number}/8: Same title", text)
                    self.assertIn(f"item={item['index']} | id={item['adam_id']}", text)
                    self.assertIn(f"URL: {item['url']}", text)
                    self.assertIn(f"Output: {item['output']}", text)
                    self.assertIn(f"Reason: NetError: {item['error']}", text)

    def test_failed_summary_redacts_context_and_indents_multiline_errors(self) -> None:
        text = "\n".join(cli._format_failed_items([None, {
            "index": 4,
            "adam_id": "104",
            "title": "First line\nSecond line token=synthetic-title-secret",
            "url": "https://user:synthetic-url-secret@example.invalid/item/104?token=synthetic-query-secret",
            "output": "out/token=synthetic-path-secret",
            "error_type": "NetError",
            "error": "HTTP 503 token=synthetic-error-secret\nTry again later",
        }, {
            "url": "https://example.invalid/unresolved",
            "error_type": "LinkError",
        }, {}]))
        self.assertIn("failed 1/3: First line Second line", text)
        self.assertIn("Reason: NetError: HTTP 503", text)
        self.assertIn("\n      Try again later", text)
        self.assertIn("Reason: LinkError", text)
        self.assertNotIn("Reason: LinkError: LinkError", text)
        self.assertIn("failed 3/3: unknown", text)
        for secret in ("title", "url", "query", "path", "error"):
            self.assertNotIn(f"synthetic-{secret}-secret", text)
        self.assertIn(REDACTED, text)

    def test_run_batch_quiet_keeps_all_failures_and_json_keeps_records(self) -> None:
        failed = [{
            "index": number, "adam_id": str(number),
            "title": f"Item {number}", "error": f"Failure {number}",
        } for number in range(1, 9)]
        batch_result = {
            "mode": "batch", "total": 8, "succeeded_count": 0,
            "failed_count": 8, "failed": failed,
        }
        for json_mode in (False, True):
            with self.subTest(json=json_mode), patch.object(Runtime, "create") as create:
                create.return_value.run_batch.return_value = batch_result
                out, err = io.StringIO(), io.StringIO()
                args = ["--no-config", "run", "https://example.invalid/a", "https://example.invalid/b", "-q"]
                if json_mode:
                    args.append("--json")
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli.main(args)
                self.assertEqual(rc, 1)
                self.assertEqual(err.getvalue(), "")
                if json_mode:
                    self.assertEqual(json.loads(out.getvalue()), batch_result)
                else:
                    self.assertEqual(out.getvalue().count("  failed "), 8)
                    self.assertIn("failed 8/8: Item 8", out.getvalue())
                    self.assertIn("Reason: Failure 8", out.getvalue())

    def test_failed_or_unavailable_verification_is_not_success(self) -> None:
        for sample, strict, expected in (({'verification': {'ok': False, 'warnings': ['decode failed']}}, False, 'verification_failed'), ({'ffmpeg_verified': False}, True, 'verification_failed'), ({'ffmpeg_verified': None}, True, 'not_verified'), ({'alac_repair': {'damaged': 2, 'repaired': 1}}, False, 'verification_failed')):
            with self.subTest(sample=sample, strict=strict), patch.object(Runtime, 'create') as create:
                sample['output'] = 'synthetic.m4a'
                create.return_value.run.return_value = sample
                out = io.StringIO()
                args = ['--no-config', 'run', f'https://{STORE_HOST}/us/song/1', '-q']
                if strict:
                    args.append('--ffmpeg-verify')
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    rc = cli.main(args)
                self.assertEqual(rc, 3)
                self.assertIn(expected, out.getvalue())
                self.assertIn('synthetic.m4a', out.getvalue())
        batch = {'mode': 'batch', 'total': 1, 'succeeded_count': 1, 'failed_count': 0, 'succeeded': [{'title': 'Example', 'verification': {'ok': False}}]}
        self.assertIn('Example: verification_failed', cli._format_run_summary(batch))
        self.assertEqual(cli._result_exit_code(batch), 3)

    def test_decode_check_is_bounded_and_noninteractive(self) -> None:
        import subprocess
        import hiro.runtime as runtime_module
        with patch.object(runtime_module.shutil, 'which', return_value='ffmpeg'), patch.object(runtime_module.subprocess, 'run', side_effect=subprocess.TimeoutExpired('ffmpeg', 300)) as process:
            self.assertIs(runtime_module._ffmpeg_decode_verify(Path('synthetic.bin')), False)
            self.assertEqual(process.call_args.kwargs['timeout'], 300.0)
            self.assertEqual(process.call_args.kwargs['stdin'], subprocess.DEVNULL)
            self.assertIn('-nostdin', process.call_args.args[0])

    def test_json_errors_have_stable_structure_at_all_cli_boundaries(self) -> None:
        from hiro.errors import ConfigError, NetError
        scenarios = [(['--json', '--config', 'missing.toml', 'doctor'], None, 2), (['--json', 'run', '--unknown-option'], None, 2), (['--json', 'run', f'https://{STORE_HOST}/us/song/1'], NetError('offline token=synthetic-error-token'), 2), (['--json', 'run', f'https://{STORE_HOST}/us/song/1'], RuntimeError('synthetic failure'), 1)]
        for argv, error, expected in scenarios:
            with self.subTest(argv=argv, error=error), patch.object(Runtime, 'create') as create:
                create.return_value.run.side_effect = error
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    rc = cli.main(['--no-config', *argv] if '--config' not in argv else argv)
                self.assertEqual(rc, expected)
                payload = json.loads(out.getvalue())
                self.assertFalse(payload['ok'])
                self.assertEqual(payload['status'], 'failed')
                self.assertEqual(set(payload['error']), {'code', 'stage', 'message', 'retryable', 'next_step'})
                self.assertNotIn('synthetic-error-token', out.getvalue())
                self.assertTrue(payload['error']['next_step'])
        self.assertTrue(cli._json_requested(['--json']))
        self.assertFalse(cli._json_requested(['--no-json']))
        for flag in ('--human', '--no-json'):
            with self.subTest(removed_flag=flag), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    cli.main(['--no-config', 'session', 'show', flag])
            self.assertEqual(raised.exception.code, 2)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(['--no-config', '--json', 'session', 'show', flag])
            self.assertEqual(rc, 2)
            payload = json.loads(out.getvalue())
            self.assertFalse(payload['ok'])
            self.assertEqual(payload['status'], 'failed')
            self.assertEqual(set(payload['error']), {'code', 'stage', 'message', 'retryable', 'next_step'})

    def test_batch_report_persists_full_failures_and_exact_retry_items(self) -> None:
        from hiro.batch_report import save_batch_report
        failures = [{'index': number, 'adam_id': str(number), 'title': f'Item {number}', 'url': f'https://example.invalid/us/album/demo/100?i={number}', 'error': 'HTTP 503 token=synthetic-report-secret', 'key_uri': 'do not persist'} for number in range(1, 9)]
        summary = {'mode': 'batch', 'total': 9, 'succeeded_count': 1, 'failed_count': 8, 'failed': failures, 'succeeded': [{'title': 'Success', 'url': 'https://example.invalid/us/song/99'}]}
        with tempfile.TemporaryDirectory() as tmp:
            first = save_batch_report(summary, directory=tmp)
            second = save_batch_report(summary, directory=tmp)
            self.assertNotEqual(first['report_path'], second['report_path'])
            data = Path(first['report_path']).read_text(encoding='utf-8')
            self.assertNotIn('synthetic-report-secret', data)
            self.assertNotIn('key_uri', data)
            self.assertEqual(len(json.loads(data)['failed']), 8)
            retries = [line for line in Path(first['retry_file']).read_text(encoding='utf-8').splitlines() if line and not line.startswith('#')]
            self.assertEqual(len(retries), 8)
            self.assertNotIn('https://example.invalid/us/song/99', retries)
            self.assertIn('i=8', retries[-1])
            collection = {'mode': 'batch', 'collection': {'storefront': 'jp'}, 'failed': [{'adam_id': '123', 'title': 'No source URL', 'error': 'unavailable'}]}
            saved = save_batch_report(collection, directory=tmp)
            retry_text = Path(saved['retry_file']).read_text(encoding='utf-8')
            self.assertIn(f'https://{STORE_HOST}/jp/song/123', retry_text)
            self.assertEqual(json.loads(Path(saved['report_path']).read_text(encoding='utf-8'))['retry_unavailable_count'], 0)

    def test_local_input_errors_precede_runtime_or_password_side_effects(self) -> None:
        cases = [['run', 'not-a-link'], ['run', f'https://{STORE_HOST}/us/song/1', '--duration', 'nan'], ['run', f'https://{STORE_HOST}/us/song/1', '--concurrency', '0'], ['run', f'https://{STORE_HOST}/us/song/1', '--tracks', '²'], ['login', '--email', '  '], ['radio', 'invalid-station'] ]
        for argv in cases:
            with self.subTest(argv=argv), patch.object(Runtime, 'create') as create, patch.object(cli, '_read_secret') as secret:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(cli.main(['--no-config', *argv]), 2)
                create.assert_not_called()
                secret.assert_not_called()

    def test_explicit_missing_device_directory_has_actionable_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / 'missing'
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(['--no-config', '--json', 'device', 'list', '--state', str(missing)])
            self.assertEqual(rc, 2)
            self.assertIn('directory does not exist', json.loads(out.getvalue())['error']['message'])
            self.assertFalse(missing.exists())

    def test_login_summary_omits_credentials_and_includes_guid_shape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pw_file = root / "pw.txt"
            pw_file.write_text("secret-pass", encoding="utf-8")
            sess_file = root / "session.json"
            sess_file.write_text(
                json.dumps({
                    "dsid": "9988776655",
                    "passwordToken": "secret-pt-value",
                    "guid": "AABBCCDDEEFF",
                    "storefront": "143441-1,29",
                    "cookies": [],
                }),
                encoding="utf-8",
            )

            def fake_login(self, *_args, **_kwargs):
                return {
                    "adsid": "secret-adsid-99",
                    "dsid": "9988776655",
                    "storefront": "143441-1,29",
                    "session": str(sess_file),
                }

            out = io.StringIO()
            with patch.object(Runtime, "login", fake_login), patch(
                'hiro.upload.initialize_library', return_value={'initialized': True, 'daap_ready': True},
            ) as library_init, contextlib.redirect_stdout(out):
                rc = cli.main([
                    "login", "--email", "u@example.com",
                    "--password-file", str(pw_file),
                    "--state", str(root),
                ])
        self.assertEqual(rc, 0)
        text = out.getvalue().strip()
        self.assertIn("storefront=143441-1,29", text)
        self.assertIn("guid=store-12hex", text)
        self.assertIn('library=initialized', text)
        library_init.assert_called_once()
        self.assertIn(str(sess_file), text)
        self.assertNotIn("9988776655", text)
        self.assertNotIn("secret-adsid-99", text)
        self.assertNotIn("secret-pt-value", text)

    def test_classic_derive_and_decrypt_summaries_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sinf2_file = root / "a.sinf2"
            sinf2_file.write_bytes(b"dummy")
            with patch("hiro.classic.derive_track_key_iv", return_value=(b"\x11" * 16, b"\x22" * 16, 4)):
                out_cd = io.StringIO()
                with contextlib.redirect_stdout(out_cd):
                    rc_cd = cli.main(["classic", "derive", "--sinf2", str(sinf2_file), "--track", "audio"])
                self.assertEqual(rc_cd, 0)
                self.assertIn("classic derive: track=audio", out_cd.getvalue())

                out_cd_j = io.StringIO()
                with contextlib.redirect_stdout(out_cd_j):
                    rc_cd_j = cli.main(["classic", "derive", "--sinf2", str(sinf2_file), "--json"])
                self.assertEqual(rc_cd_j, 0)
                self.assertEqual(json.loads(out_cd_j.getvalue())["key"], "11" * 16)

            k_a, iv_a = bytes(range(16)), bytes(range(16, 32))
            in_p = root / "in.m4p"
            out_p = root / "out.m4a"
            keys_p = root / "keys.json"
            in_p.write_bytes(build_classic_mp4(audio_samples=[b"A" * 32], audio_key=k_a, audio_iv=iv_a))
            keys_p.write_text(json.dumps({"tracks": {"audio": {"key": k_a.hex(), "iv": iv_a.hex()}}}), encoding="utf-8")
            out_dec = io.StringIO()
            with contextlib.redirect_stdout(out_dec):
                rc_dec = cli.main(["classic", "decrypt", str(in_p), "-o", str(out_p), "--keys-json", str(keys_p)])
            self.assertEqual(rc_dec, 0)
            self.assertIn("classic decrypt:", out_dec.getvalue())
            self.assertNotIn("{", out_dec.getvalue())

    def test_device_action_and_query_output_policies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_hiro = root / "src-hiro"
            _create_hiro_device_dir(src_hiro)
            dst_hiro = root / "dst-hiro"

            out_imp = io.StringIO()
            with contextlib.redirect_stdout(out_imp):
                rc_imp = cli.main(["device", "import", str(src_hiro), "--state", str(dst_hiro)])
            self.assertEqual(rc_imp, 0)
            self.assertIn("device import:", out_imp.getvalue())
            self.assertNotIn("{", out_imp.getvalue())

            out_list_human = io.StringIO()
            with contextlib.redirect_stdout(out_list_human), contextlib.redirect_stderr(io.StringIO()):
                rc_list_human = cli.main(["device", "list", str(root)])
            self.assertEqual(rc_list_human, 0)
            self.assertFalse(out_list_human.getvalue().lstrip().startswith("{"))
            self.assertIn("device list:", out_list_human.getvalue())
            out_list = io.StringIO()
            with contextlib.redirect_stdout(out_list), contextlib.redirect_stderr(io.StringIO()):
                rc_list = cli.main(["device", "list", str(root), "--json"])
            self.assertEqual(rc_list, 0)
            self.assertGreaterEqual(json.loads(out_list.getvalue())["count"], 1)

            out_rm = io.StringIO()
            with contextlib.redirect_stdout(out_rm):
                rc_rm = cli.main(["device", "remove", "--state", str(dst_hiro), "--yes"])
            self.assertEqual(rc_rm, 0)
            self.assertIn("device remove:", out_rm.getvalue())
            self.assertNotIn("{", out_rm.getvalue())

        fake_unbind = {
            "removed": True,
            "method": "POST",
            "http_status": 200,
            "pod": "55",
            "target": {"device_name": "Pixel-Old", "guid_shape": "store-12hex", "guid_preview": "AABB...EEFF"},
        }
        with patch("hiro.device_cli.remove_remote_device_slot", return_value=fake_unbind):
            out_ub = io.StringIO()
            with contextlib.redirect_stdout(out_ub):
                rc_ub = cli.main(["device", "unbind", "--remote", "--index", "1", "--yes"])
            self.assertEqual(rc_ub, 0)
            self.assertIn("device unbind: target=Pixel-Old (store-12hex)", out_ub.getvalue())

            out_ub_j = io.StringIO()
            with contextlib.redirect_stdout(out_ub_j):
                rc_ub_j = cli.main(["device", "unbind", "--remote", "--index", "1", "--yes", "--json"])
            self.assertEqual(rc_ub_j, 0)
            self.assertTrue(json.loads(out_ub_j.getvalue())["removed"])

        fake_profile = DeviceProfile(
            android_id="0123456789abcdef",
            guid=_make_wrapper_guid("0123456789abcdef"),
            state=_make_state_body(),
            storefront="143441-1,29",
        )
        class _FakeRuntime:
            def __init__(self, state_dir):
                self.state_dir = Path(state_dir)

            def provision_device(self, username, start_url=None):
                _create_hiro_device_dir(self.state_dir)
                return fake_profile

        with tempfile.TemporaryDirectory() as tmp, \
             patch("hiro.device_cli.Runtime.create", side_effect=lambda state_dir, **_kw: _FakeRuntime(state_dir)):
            out_new = io.StringIO()
            with contextlib.redirect_stdout(out_new):
                rc_new = cli.main(["device", "new", "--username", "bob", "--state", str(Path(tmp) / "new-device")])
            self.assertEqual(rc_new, 0)
            self.assertIn("device new:", out_new.getvalue())
            self.assertNotIn("{", out_new.getvalue())

    def test_queries_default_to_readable_output_and_reject_removed_switches(self) -> None:
        sample = {'ready': False, 'session_path': 'chosen.json', 'guidance': 'Sign in again to refresh this session.'}
        with patch.object(cli, 'summarize_session_file', return_value=dict(sample)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(['--no-config', 'session', 'show'])
            self.assertEqual(rc, 0)
            self.assertFalse(out.getvalue().lstrip().startswith('{'))
            self.assertIn('needs attention', out.getvalue())
            self.assertIn('chosen.json', out.getvalue())
            self.assertIn(sample['guidance'], out.getvalue())
            out_json = io.StringIO()
            with contextlib.redirect_stdout(out_json), contextlib.redirect_stderr(io.StringIO()):
                rc_json = cli.main(['--no-config', 'session', 'show', '--json'])
            self.assertEqual(rc_json, 0)
            self.assertEqual(json.loads(out_json.getvalue()), sample)
        for flag in ('--human', '--no-json'):
            with self.subTest(flag=flag), patch.object(cli, 'summarize_session_file', return_value=dict(sample)) as summarize:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        cli.main(['--no-config', 'session', 'show', flag])
                self.assertEqual(raised.exception.code, 2)
                out_rejected = io.StringIO()
                with contextlib.redirect_stdout(out_rejected), contextlib.redirect_stderr(io.StringIO()):
                    rc_rejected = cli.main(['--no-config', '--json', 'session', 'show', flag])
                self.assertEqual(rc_rejected, 2)
                summarize.assert_not_called()
            payload = json.loads(out_rejected.getvalue())
            self.assertFalse(payload['ok'])
            self.assertEqual(payload['status'], 'failed')
            self.assertEqual(set(payload['error']), {'code', 'stage', 'message', 'retryable', 'next_step'})

    def test_query_commands_require_explicit_json(self) -> None:
        out_human = io.StringIO()
        with contextlib.redirect_stdout(out_human), contextlib.redirect_stderr(io.StringIO()):
            rc_human = cli.main(["doctor"])
        self.assertEqual(rc_human, 0)
        self.assertFalse(out_human.getvalue().lstrip().startswith("{"))
        self.assertIn("doctor:", out_human.getvalue())
        self.assertIn("Backends", out_human.getvalue())
        out_doc = io.StringIO()
        with contextlib.redirect_stdout(out_doc), contextlib.redirect_stderr(io.StringIO()):
            rc_doc = cli.main(["doctor", "--json"])
        self.assertEqual(rc_doc, 0)
        self.assertIn("backends", json.loads(out_doc.getvalue()))

    def test_summary_print_survives_strict_gbk_stdout(self) -> None:
        raw = io.BytesIO()
        wrapped = io.TextIOWrapper(raw, encoding="gbk", errors="strict")
        with contextlib.redirect_stdout(wrapped):
            print_stdout("run: リック・アストリー.m4a | 1.00 MiB")
            wrapped.flush()
        decoded = raw.getvalue().decode("gbk")
        self.assertIn("run:", decoded)
        self.assertIn("\\u30fb", decoded)


if __name__ == "__main__":
    unittest.main()
