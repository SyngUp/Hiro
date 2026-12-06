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
        with contextlib.redirect_stdout(buf):
            rc = cli.main(['doctor'])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertIn('playback_sources', payload)
        self.assertIn('backends', payload)
        self.assertIn('key_sources', payload)
        self.assertIn('sms_verification', payload)
        self.assertIn('login', payload)
        self.assertTrue(payload['login']['available'])
        self.assertEqual(payload['login']['session_output'], 'session.json')
        self.assertIn('gsa-pet', payload['login']['flows'])
        self.assertIn('device', payload)
        self.assertTrue(payload['device']['available'])
        self.assertEqual(
            payload['device']['commands'],
            ['new', 'import', 'list', 'show', 'verify', 'export', 'remove'],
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

        def fake_login(self, email, password, two_factor=None, verification=None, *,
                       store_state=None, use_pet=None, session_out=None):
            captured.update({
                'email': email,
                'store_state': store_state,
                'use_pet': use_pet,
                'session_out': session_out,
            })
            return {'adsid': '1', 'dsid': '2', 'storefront': '143441', 'session': str(session_out)}

        with tempfile.TemporaryDirectory() as tmp:
            pw = Path(tmp) / 'pw.txt'
            pw.write_text('secret', encoding='utf-8')
            out_path = Path(tmp) / 'custom' / 'my-session.json'
            buf = io.StringIO()
            with mock.patch.object(Runtime, 'login', fake_login), contextlib.redirect_stdout(buf):
                rc = cli.main([
                    'login', '--email', 'u@example.com', '--password-file', str(pw),
                    '--state', str(Path(tmp) / 'st'),
                    '--session-out', str(out_path),
                    '--json',
                ])
        self.assertEqual(rc, 0)
        self.assertEqual(captured['session_out'], str(out_path))
        self.assertEqual(json.loads(buf.getvalue())['session'], str(out_path))

    def test_runtime_login_writes_custom_session_out_consumable_by_run(self) -> None:
        auth_url = 'https://buy.example/auth'

        def handler(url, body, headers, method):
            if method == 'GET' and url == STORE_BAG_URL:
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
            res = rt.login('u@example.com', 'pw', use_pet=False, session_out=custom_session)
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
                self.assertEqual(cli.main(['device', 'list', str(state_root)]), 0)
            self.assertEqual(json.loads(buf.getvalue())['count'], 1)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(cli.main(['device', 'verify', '--state', str(dev_dir)]), 0)
            self.assertTrue(json.loads(buf.getvalue())['ok'])


    def test_store_pet_login_handles_dict_headers_and_multi_set_cookie_raw_headers(self) -> None:
        from hiro.net import Response
        from hiro.auth.store import _header

        self.assertEqual(_header({'X-Set-Apple-Store-Front': '143462-1,31'}, 'x-set-apple-store-front'), '143462-1,31')

        class _FakeSap:
            def sign(self, body: bytes) -> bytes:
                return b'SIG'

        def fake_http(url, body, headers, method='GET'):
            if method == 'GET':
                return Response(200, {'Content-Type': 'application/json'},
                                json.dumps({'urlBag': {'authenticateAccount': 'https://auth.example/fast'}}).encode(),
                                url)
            reply = plistlib.dumps({'status': 0, 'dsPersonId': '555', 'passwordToken': 'pt-555'})
            raw_hdrs = (
                ('x-set-apple-store-front', '143462-1,31'),
                ('Set-Cookie', 'mz_at0-555=aaa; Path=/; Domain=.apple.com'),
                ('Set-Cookie', 'mz_at_ssl-555=bbb; Path=/; Domain=.apple.com'),
                ('Set-Cookie', 'X-Dsid=555; Path=/; Domain=.apple.com'),
            )
            return Response(200, dict(raw_hdrs), reply, url, raw_headers=raw_hdrs)

        client = StoreClient(fake_http, guid='AABBCCDDEEFF', machine_id_header='m', otp_header=lambda: 'o', sap=_FakeSap())
        sess = client.login_with_pet('u@example.com', '555', 'pet-tok')
        self.assertEqual(sess.storefront, '143462-1,31')
        cookie_names = sorted(c.name for c in sess.cookies.cookies)
        self.assertEqual(cookie_names, ['X-Dsid', 'mz_at0-555', 'mz_at_ssl-555'])

    def test_login_platform_flag_forwarded_by_cli(self) -> None:
        captured = {}

        def fake_login(self, email, password, two_factor=None, verification=None, *,
                       store_state=None, use_pet=None, session_out=None, platform=None):
            captured['platform'] = platform
            return {'adsid': '1', 'dsid': '2', 'storefront': '143462-1,31', 'session': 's.json'}

        with tempfile.TemporaryDirectory() as tmp:
            pw = Path(tmp) / 'pw.txt'
            pw.write_text('secret', encoding='utf-8')
            for plat in ('android', 'macos'):
                captured.clear()
                buf = io.StringIO()
                with mock.patch.object(Runtime, 'login', fake_login), contextlib.redirect_stdout(buf):
                    rc = cli.main([
                        'login', '--email', 'u@example.com', '--password-file', str(pw),
                        '--state', str(Path(tmp) / 'st'), '--platform', plat,
                    ])
                self.assertEqual(rc, 0)
                self.assertEqual(captured['platform'], plat)

    def test_port_store_login_auto_platform_selects_by_device_profile(self) -> None:
        from types import SimpleNamespace
        from hiro.auth.store import Cookie, CookieJar, DEFAULT_AGENT, StoreSession
        from hiro.auth_types import AccountSession
        from hiro.backends.port import PortBackend
        from hiro.errors import ConfigError

        seen = []

        class FakeStoreClient:
            def __init__(self, platform):
                self.platform = platform
                self.sap = None

            def login_with_pet(self, email, dsid, pet, extra_headers=None, *, guid=None, platform=None):
                seen.append((self.platform, self.sap, guid, platform, extra_headers is not None))
                jar = CookieJar()
                jar.cookies.append(Cookie('amp', 'a', '.itunes.apple.com', '/', None))
                return StoreSession(
                    guid=guid or 'g', user_agent=DEFAULT_AGENT, machine_id='m',
                    storefront='143462-1,31', cookies=jar,
                    account={'dsPersonId': dsid, 'passwordToken': 'pt'},
                )

        account = AccountSession(
            email='u@example.com', adsid='a1',
            store_credentials={'dsid': '777', 'pet': 'pet1', 'guid': 'SHORT12'},
        )
        with tempfile.TemporaryDirectory() as tmp:
            st = Path(tmp)
            backend = PortBackend(
                sap_opener=lambda _c, plat: f'sap-{plat}',
                client_factory=lambda _p, _s, platform='android': FakeStoreClient(platform),
            )
            backend._device = lambda _d: SimpleNamespace()  # type: ignore[method-assign]
            backend._identity_headers = lambda _p: (lambda: {}, lambda: {'X-Test': '1'})  # type: ignore[method-assign]

            # store profile -> auto selects android with full 111B guid and no macOS pet_headers
            backend._store_profile = lambda _d: SimpleNamespace(platform_name='store', guid='LONG-GUID-111', store_id='SHORT12')  # type: ignore[method-assign]
            backend.store_login(state_dir=st, out=st / 's1.json', account=account, email='u@example.com', mode='pet')
            self.assertEqual(seen[-1], ('android', 'sap-android', 'LONG-GUID-111', 'android', False))

            # mac profile -> auto selects macos with pet_headers
            backend._store_profile = lambda _d: SimpleNamespace(platform_name='mac', guid='MAC12', store_id='MAC12')  # type: ignore[method-assign]
            backend.store_login(state_dir=st, out=st / 's2.json', account=account, email='u@example.com', mode='pet')
            self.assertEqual(seen[-1], ('macos', 'sap-macos', 'SHORT12', None, True))

            # invalid platform raises ConfigError
            with self.assertRaises(ConfigError):
                backend.store_login(state_dir=st, out=st / 's3.json', account=account, email='u@example.com', mode='pet', platform='ios')


if __name__ == '__main__':
    unittest.main()
