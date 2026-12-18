"""IMPL-S: storefront propagation, 5113 classification, and login alignment tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import hiro.backends.port as port_mod
from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.backends.port import PortBackend, _storefront_from_response
from hiro.identity import build_identity
from hiro.runtime import Runtime
from hiro.session import classify_session_failure, write_run_session

ANDROID_ID = '4b83c5e60a33f2d6'


def _profile(storefront: str = '143441-1,29') -> DeviceProfile:
    ident = build_identity(ANDROID_ID)
    return DeviceProfile(
        android_id=ident.android_id,
        guid=ident.guid,
        state=StateBody(
            profile=PROFILE_STORE,
            profile_data=bytes(60),
            secondary=bytes(272),
            encrypted_seed=bytes(32),
            extra_data=bytes(8),
        ),
        storefront=storefront,
    )


class _Resp:
    def __init__(self, headers=None):
        self.status = 200
        self.body = b''
        self.headers = headers or {}
        self.raw_headers = None


class PlaybackCodeClassificationTests(unittest.TestCase):
    def test_playback_service_codes_are_not_session_expiry(self) -> None:
        for code in ('5113', '3077', '3046'):
            with self.subTest(code=code):
                self.assertIsNone(classify_session_failure(doc={'failureType': code}))
                self.assertIsNone(classify_session_failure(doc={'errorCode': code, 'status': code}))

    def test_genuine_session_codes_still_expire(self) -> None:
        info = classify_session_failure(doc={'failureType': '2034'})
        self.assertIsNotNone(info)
        assert info is not None
        self.assertTrue(info['expired'])


class StorefrontHeaderParsingTests(unittest.TestCase):
    def test_prefers_x_set_and_accepts_x_header(self) -> None:
        self.assertEqual(
            _storefront_from_response(_Resp({'X-Set-Foo-Store-Front': '143462-1,31'})),
            '143462-1,31',
        )
        self.assertEqual(
            _storefront_from_response(_Resp({'X-Foo-Store-Front': '143462-1,31'})),
            '143462-1,31',
        )
        self.assertEqual(_storefront_from_response(_Resp({})), '')
        self.assertEqual(_storefront_from_response(None), '')


class PortBootstrapStorefrontTests(unittest.TestCase):
    def test_bootstrap_provision_uses_response_storefront(self) -> None:
        captured = {}

        def fake_provision(http, identity, spim, *, now, storefront, finish_url=None, **kw):
            captured['storefront'] = storefront
            return _profile(storefront)

        backend = PortBackend(http=lambda *a, **k: None, clock=lambda: 1700000000.0,
                              storefront='143441-1,29')

        class _Client:
            bag = {'amd-finish-provisioning': 'https://auth.example/finish'}

        client = _Client()
        ident = build_identity(ANDROID_ID)
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(port_mod, 'provision_store_from_challenge', fake_provision):
            backend._attach_login_provisioner(client, ident, Path(tmp))
            client.provisioner(
                b'\x01' * 347, {}, _Resp({'X-Set-Foo-Store-Front': '143462-1,31'}),
            )
            self.assertEqual(captured['storefront'], '143462-1,31')
            saved = json.loads((Path(tmp) / 'device.json').read_text(encoding='utf-8'))
            self.assertEqual(saved['storefront'], '143462-1,31')

    def test_bootstrap_falls_back_to_default_without_header(self) -> None:
        captured = {}

        def fake_provision(http, identity, spim, *, now, storefront, finish_url=None, **kw):
            captured['storefront'] = storefront
            return _profile(storefront)

        backend = PortBackend(http=lambda *a, **k: None, clock=lambda: 1700000000.0,
                              storefront='143441-1,29')

        class _Client:
            bag = {'amd-finish-provisioning': 'https://auth.example/finish'}

        client = _Client()
        ident = build_identity(ANDROID_ID)
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(port_mod, 'provision_store_from_challenge', fake_provision):
            backend._attach_login_provisioner(client, ident, Path(tmp))
            client.provisioner(b'\x01' * 347, {}, _Resp({}))
            self.assertEqual(captured['storefront'], '143441-1,29')


class BackendStorefrontPropagationTests(unittest.TestCase):
    def test_backend_uses_persisted_session_storefront(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            write_run_session(
                state / 'store.json',
                {'dsid': '1', 'passwordToken': 'tok', 'guid': 'AABBCCDDEEFF', 'cookies': []},
                storefront='143462-1,31',
            )
            rt = Runtime.create(state, http=lambda *a, **k: None, clock=lambda: 1700000000.0)
            backend = rt.backend()
            self.assertEqual(getattr(backend, 'storefront'), '143462-1,31')

    def test_backend_for_other_state_also_carries_account_storefront(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'state'
            state.mkdir()
            other = Path(tmp) / 'other'
            other.mkdir()
            write_run_session(
                state / 'store.json',
                {'dsid': '1', 'passwordToken': 'tok', 'guid': 'AABBCCDDEEFF', 'cookies': []},
                storefront='143462-1,31',
            )
            rt = Runtime.create(state, http=lambda *a, **k: None, clock=lambda: 1700000000.0)
            backend = rt.backend_for(other)
            self.assertEqual(getattr(backend, 'storefront'), '143462-1,31')

    def test_provision_device_passes_explicit_storefront(self) -> None:
        class _FakeProvisionBackend:
            store_profile_required = True

            def __init__(self):
                self.kw = {}

            def availability(self):
                return True, ()

            def provision(self, state_dir, **kw):
                self.kw = kw
                (Path(state_dir) / 'device.json').write_text(
                    json.dumps(_profile(kw.get('storefront') or '143441-1,29').to_dict()),
                    encoding='utf-8',
                )
                return object()

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            rt = Runtime.create(state, http=lambda *a, **k: None, clock=lambda: 1700000000.0)
            fake = _FakeProvisionBackend()
            rt._backend = fake
            profile = rt.provision_device('user@example.com', storefront='143462-1,31')
            self.assertEqual(fake.kw.get('storefront'), '143462-1,31')
            self.assertEqual(profile.storefront, '143462-1,31')


class LoginStorefrontAlignmentTests(unittest.TestCase):
    def test_login_rewrites_device_json_to_session_storefront(self) -> None:
        class _FakeInfo:
            dsid = '12345'
            password_token = 'tok'
            storefront = '143462-1,31'
            user_agent = 'ua'
            raw = {
                'dsid': '12345',
                'passwordToken': 'tok',
                'storefront': '143462-1,31',
                'guid': 'AABBCCDDEEFF',
                'cookies': [],
            }

        class _FakeBackend:
            store_profile_required = True
            storefront = '143441-1,29'

            def availability(self):
                return True, ()

            def store_login(self, **kwargs):
                return _FakeInfo()

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / 'device.json').write_text(
                json.dumps(_profile('143441-1,29').to_dict()), encoding='utf-8',
            )
            rt = Runtime.create(state, http=lambda *a, **k: None,
                                clock=lambda: 1700000000.0, store_state=state)
            rt._backend = _FakeBackend()
            out = rt.login('user@example.com', 'pw')
            self.assertEqual(out['storefront'], '143462-1,31')
            saved = json.loads((state / 'device.json').read_text(encoding='utf-8'))
            self.assertEqual(saved['storefront'], '143462-1,31')


class StoreLoginProvisionedGuardTests(unittest.TestCase):
    class _Sap:
        def sign(self, data):
            return b'\x00' * 16

    class _Http:
        def __init__(self, handler):
            self.handler = handler
            self.calls = []

        def __call__(self, url, body, headers, method='POST'):
            self.calls.append(url)
            return self.handler(url, body, headers, method)

    class _R:
        def __init__(self, status, body=b'', headers=None):
            self.status = status
            self.body = body
            self.headers = headers or {}
            self.raw_headers = None

    def test_existing_adi_does_not_bootstrap_via_sp(self):
        from hiro.auth.store import StoreClient, StoreError

        provision_calls = []

        def handler(url, body, headers, method):
            if 'bag.xml' in url:
                return self._R(200, json.dumps({'authenticateAccount': 'https://auth.example/native'}).encode())
            if url.endswith('/native'):
                return self._R(200, json.dumps({'customerMessage': 'AMD-Action::SP'}).encode())
            raise AssertionError('unexpected url ' + url)

        def provisioner(spim, result=None, response=None):
            provision_calls.append(1)
            return _profile()

        client = StoreClient(
            self._Http(handler), profile=_profile('143462-1,31'), sap=self._Sap(),
            clock=lambda: 1700000000.0, user_agent='UA/Android',
            protocol='android_amp', provisioner=provisioner,
        )
        with self.assertRaises(StoreError):
            client.login('u@example.com', 'pw', None, platform='android')
        self.assertEqual(provision_calls, [])


class PortExistingProfileNoProvisionerTests(unittest.TestCase):
    def test_existing_profile_branch_does_not_attach_provisioner(self):
        import hiro.backends.port as port_mod
        from hiro.backends.port import PortBackend

        class _StubClient:
            def __init__(self, *a, **k):
                self.provisioner = None
                self.sap = None
                self.bag = {}

            def login(self, *a, **k):
                class _S:
                    dsid = '1'
                    password_token = 'tok'
                    storefront = '143462-1,31'
                    user_agent = 'ua'

                    def to_dict(self):
                        return {'dsid': '1', 'passwordToken': 'tok', 'storefront': '143462-1,31', 'cookies': []}

                return _S()

            def base_headers(self):
                return {}

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / 'device.json').write_text(json.dumps(_profile('143441-1,29').to_dict()), encoding='utf-8')
            backend = PortBackend(http=lambda *a, **k: None, clock=lambda: 1700000000.0, store_state=state)
            backend.sap_opener = lambda client, platform='android': None
            backend._attach_login_provisioner = mock.Mock()
            with mock.patch.object(port_mod, 'StoreClient', _StubClient), \
                    mock.patch.object(port_mod, '_write_json'), \
                    mock.patch.object(port_mod.session_mod, 'write_run_session'):
                info = backend.store_login(state_dir=state, out=state / 'out.json',
                                           email='u@example.com', password='pw')
            backend._attach_login_provisioner.assert_not_called()
            self.assertEqual(info.storefront, '143462-1,31')


class ProvisionerBackupAndIdentityTests(unittest.TestCase):
    def test_reprovision_backs_up_and_preserves_identity(self):
        import hiro.backends.port as port_mod
        from hiro.backends.port import PortBackend

        captured = {}

        def fake(http, identity, spim, *, now, storefront, finish_url=None, **kw):
            captured['guid'] = getattr(identity, 'guid', '')
            captured['storefront'] = storefront
            p = _profile(storefront)
            p.guid = getattr(identity, 'guid', '') or p.guid
            return p

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            existing = _profile('143441-1,29')
            existing.guid = 'ABCDEF123456'
            (state / 'device.json').write_text(json.dumps(existing.to_dict()), encoding='utf-8')
            backend = PortBackend(http=lambda *a, **k: None, clock=lambda: 1700000000.0)

            class _C:
                bag = {'amd-finish-provisioning': 'https://auth.example/finish'}

            c = _C()
            ident = build_identity(ANDROID_ID)
            with mock.patch.object(port_mod, 'provision_store_from_challenge', fake):
                backend._attach_login_provisioner(c, ident, state)
                c.provisioner(b'\x01' * 347, {}, _Resp({'X-Set-Foo-Store-Front': '143462-1,31'}))
            self.assertEqual(captured['guid'], 'ABCDEF123456')
            backups = list(state.glob('device.json.bak-*'))
            self.assertEqual(len(backups), 1)
            saved = json.loads((state / 'device.json').read_text(encoding='utf-8'))
            self.assertEqual(saved['storefront'], '143462-1,31')
            self.assertEqual(saved['guid'], 'ABCDEF123456')


class RestoreBackupCliTests(unittest.TestCase):
    def test_device_restore_backup_restores_latest(self):
        import contextlib
        import io
        from hiro.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / 'device.json').write_text('{"storefront": "BROKEN"}', encoding='utf-8')
            backup = state / 'device.json.bak-20260101-000000'
            restored = json.dumps(_profile('143462-1,31').to_dict())
            backup.write_text(restored, encoding='utf-8')
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(['device', 'restore-backup', '--state', str(state), '--json'])
            self.assertEqual(rc, 0)
            self.assertEqual((state / 'device.json').read_text(encoding='utf-8'), restored)
            payload = json.loads(buf.getvalue())
            self.assertEqual(Path(payload['backup']).read_text(encoding='utf-8'), '{"storefront": "BROKEN"}')
            self.assertEqual(payload['from'], 'device.json.bak-20260101-000000')


class TurkeyStorefrontAndUaHealingTests(unittest.TestCase):
    def test_turkey_storefront_region_and_language(self) -> None:
        from hiro.auth.profile import storefront_country, storefront_region
        from hiro.live import resolve_storefront_language, storefront_country_code

        self.assertEqual(storefront_country('143480-2,31'), 'tr')
        self.assertEqual(storefront_region('143480-2,31'), ('tr_TR', 'Europe/Istanbul'))
        self.assertEqual(storefront_country_code('143480-2,31'), 'tr')
        lang, warn = resolve_storefront_language('143480-2,31')
        self.assertEqual(lang, 'tr-TR')
        self.assertIsNone(warn)

    def test_reconcile_heals_legacy_dt_user_agent_in_device_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            prof = _profile('143480-2,31')
            prof.agent = 'Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:65)'
            (state / 'device.json').write_text(json.dumps(prof.to_dict()), encoding='utf-8')
            rt = Runtime.create(state, http=lambda *a, **k: None, clock=lambda: 1700000000.0)
            self.assertTrue(rt._reconcile_device_storefront(state, '143480-2,31'))
            saved = json.loads((state / 'device.json').read_text(encoding='utf-8'))
            self.assertEqual(
                saved['user_agent'],
                'Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:66)',
            )


if __name__ == '__main__':
    unittest.main()
