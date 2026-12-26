from __future__ import annotations

import contextlib
import io
import json
from dataclasses import replace
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hiro import cli
from hiro.auth.adi_state import PROFILE_STORE
from hiro.auth.store import STORE_BAG_URL, StoreClient
from hiro.backends.port import DeviceProfile, load_store_session
from hiro.identity import build_identity
from hiro.runtime import Runtime
from tests.test_device_admin import _create_hiro_device_dir, _make_state_body
from tests.test_runtime import FakeHttp, FakeResponse, TestRuntime


def _make_profile(profile_id: int) -> DeviceProfile:
    ident = build_identity('0123456789abcdef')
    return DeviceProfile(
        android_id=ident.android_id,
        guid=ident.guid,
        state=replace(_make_state_body(), profile=profile_id),
        storefront='143441-1,29',
    )


class CliIntegrationTests(unittest.TestCase):
    def test_doctor_reports_login_and_device_capabilities(self) -> None:
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(buf):
            rc = cli.main(['doctor', '--state', tmp, '--json'])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertIn('playback_sources', payload)
        self.assertIn('backends', payload)
        self.assertIn('key_sources', payload)
        self.assertNotIn('sms_verification', payload)
        self.assertIn('login', payload)
        self.assertTrue(payload['login']['available'])
        self.assertEqual(payload['login']['session_output'], 'session.json')
        self.assertEqual(payload['login']['flows'], ['store-password'])
        self.assertEqual(payload['login']['deprecated_flows'], ['gsa-pet'])
        self.assertIn('device', payload)
        self.assertTrue(payload['device']['available'])
        self.assertEqual(
            payload['device']['commands'],
            ['new', 'import', 'list', 'show', 'verify', 'export', 'remove', 'slots', 'unbind', 'restore-backup', 'migrate-wrapper'],
        )

    def test_device_subcommands_registered_on_main_cli(self) -> None:
        parser = cli.build_parser()
        for subcmd in ('list', 'show', 'verify', 'remove'):
            args = parser.parse_args(['device', subcmd, '--state', 'tmp-s'])
            self.assertEqual(args.command, 'device')
            self.assertEqual(args.device_command, subcmd)
        args_exp = parser.parse_args(['device', 'export', 'dest-dir', '--state', 'tmp-s'])
        self.assertEqual(args_exp.device_command, 'export')
        self.assertEqual(args_exp.dest, 'dest-dir')

    def test_login_session_out_forwarded_by_cli(self) -> None:
        captured = {}

        def fake_login(self, email, password, two_factor=None, *,
                       store_state=None, session_out=None):
            captured.update({
                'email': email,
                'store_state': store_state,
                'session_out': session_out,
            })
            return {'adsid': '1', 'dsid': '2', 'storefront': '143441', 'session': str(session_out)}

        with tempfile.TemporaryDirectory() as tmp:
            pw = Path(tmp) / 'pw.txt'
            pw.write_text('secret', encoding='utf-8')
            out_path = Path(tmp) / 'custom' / 'my-session.json'
            buf = io.StringIO()
            with mock.patch.object(Runtime, 'login', fake_login), mock.patch(
                'hiro.upload.initialize_library', return_value={'initialized': True, 'daap_ready': True},
            ) as library_init, contextlib.redirect_stdout(buf):
                rc = cli.main([
                    'login', '--email', 'u@example.com', '--password-file', str(pw),
                    '--state', str(Path(tmp) / 'st'),
                    '--session-out', str(out_path),
                    '--json',
                ])
        self.assertEqual(rc, 0)
        self.assertEqual(captured['session_out'], str(out_path))
        self.assertEqual(json.loads(buf.getvalue())['session'], str(out_path))
        self.assertEqual(json.loads(buf.getvalue())['library'], {'initialized': True, 'daap_ready': True})
        library_init.assert_called_once()
        self.assertEqual(library_init.call_args.args[0].session_file, str(out_path))

    def test_runtime_login_writes_custom_session_out_consumable_by_run(self) -> None:
        auth_url = 'https://buy.example/auth'

        def handler(url, body, headers, method):
            if method == 'GET' and url.startswith(STORE_BAG_URL):
                return FakeResponse(200, plistlib.dumps({
                    'authenticateAccount': auth_url,
                    'storeFrontId': '143462',
                    'storefront-header-suffix': '-1,31',
                }))
            if method == 'POST' and url == auth_url:
                return FakeResponse(
                    200,
                    plistlib.dumps({
                        'm-allowed': True,
                        'action': {'kind': 'SetUserAndReset'},
                        'dsPersonId': '778899',
                        'passwordToken': 'tok-xyz',
                    }),
                    headers=[('x-set-apple-store-front', '143462-1,31')],
                )
            raise AssertionError('unexpected url: ' + url)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'acct'
            store_state = root / 'store'
            state.mkdir()
            store_state.mkdir()
            (state / 'device.json').write_text(json.dumps(_make_profile(0xFFFFFFFFFFFFFFFE).to_dict()), encoding='utf-8')
            (store_state / 'device.json').write_text(json.dumps(_make_profile(PROFILE_STORE).to_dict()), encoding='utf-8')
            custom_session = root / 'out' / 'run-session.json'
            rt = TestRuntime.create(state, http=FakeHttp(handler), clock=lambda: 1700000000.0,
                                    user_agent='ua', store_state=store_state)
            res = rt.login('u@example.com', 'pw', session_out=custom_session)
            self.assertEqual(res['session'], str(custom_session))
            self.assertTrue(custom_session.is_file())
            loaded = load_store_session(custom_session)
            self.assertEqual(loaded.dsid, '778899')
            self.assertEqual(loaded.password_token, 'tok-xyz')
            self.assertEqual(loaded.storefront, '143462-1,31')

    def test_store_client_load_bag_unwraps_urlbag(self) -> None:
        def fake_http(url, body, headers, method='GET'):
            payload = json.dumps({
                'urlBag': {
                    'authenticateAccount': 'https://auth.example/auth/v1/native/fast',
                    'sign-sap-setup': 'https://fpinit.example/v1/signSapSetup/legacy',
                    'storeFrontId': '143462',
                    'storefront-header-suffix': '-1,31',
                }
            }).encode('utf-8')
            return FakeResponse(200, payload)

        client = StoreClient(fake_http, guid='AABBCCDDEEFF', machine_id_header='m', otp_header=lambda: 'o')
        bag = client.load_bag()
        self.assertEqual(bag['authenticateAccount'], 'https://auth.example/auth/v1/native/fast')
        self.assertEqual(bag['sign-sap-setup'], 'https://fpinit.example/v1/signSapSetup/legacy')
        self.assertEqual(client.storefront, '143462-1,31')

    def test_runtime_import_device_accepts_hiro_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / 'hiro-src'
            dst = root / 'hiro-dst'
            _create_hiro_device_dir(src)
            rt = Runtime.create(dst, http=object(), clock=lambda: 0.0)
            profile = rt.import_device(src)
            self.assertIsInstance(profile, DeviceProfile)
            self.assertTrue((dst / 'device.json').is_file())
            self.assertEqual(profile.storefront, '143441-1,29')

    def test_main_cli_device_roundtrip_hiro_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / 'src-hiro'
            _create_hiro_device_dir(src)
            state_root = root / 'pool'
            dev_dir = state_root / 'd1'
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(cli.main(['device', 'import', str(src), '--state', str(dev_dir)]), 0)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(cli.main(['device', 'list', str(state_root), '--json']), 0)
            self.assertEqual(json.loads(buf.getvalue())['count'], 1)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(cli.main(['device', 'verify', '--state', str(dev_dir), '--json']), 0)
            self.assertTrue(json.loads(buf.getvalue())['ok'])


    def test_login_and_run_reject_removed_pet_and_platform_flags(self) -> None:
        parser = cli.build_parser()
        for argv in (
            ['login', '--email', 'u@example.com', '--use-pet'],
            ['login', '--email', 'u@example.com', '--platform', 'macos'],
            ['run', 'https://music.example/song/1', '--use-pet'],
            ['run', 'https://music.example/song/1', '--platform', 'macos'],
        ):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    parser.parse_args(argv)
                self.assertEqual(ctx.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
