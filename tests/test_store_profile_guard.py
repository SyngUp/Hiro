import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hiro.auth.adi_state import PROFILE_GRANDSLAM, PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.auth.store import StoreClient, StoreError
from hiro.errors import ConfigError
from hiro.runtime import Runtime


def _make_store_profile(guid: str = 'ABCDEF123456') -> DeviceProfile:
    return DeviceProfile(
        android_id='',
        guid=guid,
        store_guid=guid,
        device_id='3f2504e0-4f89-11d3-9a0c-0305e82c3301',
        state=StateBody(
            profile=PROFILE_STORE,
            profile_data=bytes(60),
            secondary=bytes(272),
            encrypted_seed=bytes(32),
            extra_data=bytes(8),
        ),
    )


def _make_gsa_profile(secondary_size: int = 384, guid: str = '112233445566') -> DeviceProfile:
    return DeviceProfile(
        android_id='4b83c5e60a33f2d6',
        guid=guid,
        store_guid=guid,
        device_id='3f2504e0-4f89-11d3-9a0c-0305e82c3301',
        platform_name='android',
        state=StateBody(
            profile=PROFILE_GRANDSLAM,
            profile_data=bytes(60),
            secondary=bytes(secondary_size),
            encrypted_seed=bytes(32),
            extra_data=bytes(8),
        ),
    )


class _DummyHttp:
    def __init__(self) -> None:
        self.calls = []

    def request(self, method, url, headers=None, body=None):
        self.calls.append((method, url))
        raise AssertionError('unexpected network call: ' + str(url))


class StoreProfileGuardTests(unittest.TestCase):
    def test_store_client_accepts_store_profile(self) -> None:
        profile = _make_store_profile('FEDCBA654321')
        client = StoreClient(
            lambda *a, **kw: None,
            profile=profile,
            sap=None,
            clock=lambda: 1700000000.0,
        )
        self.assertEqual(client.guid, 'FEDCBA654321')
        self.assertEqual(client.machine_id_header, profile.machine_id_header())
        self.assertIs(client.profile, profile)

    def test_store_client_rejects_android_gsa_profile_384b(self) -> None:
        gsa_profile = _make_gsa_profile(secondary_size=384)
        with self.assertRaises(StoreError) as ctx:
            StoreClient(
                lambda *a, **kw: None,
                profile=gsa_profile,
                sap=None,
                clock=lambda: 1700000000.0,
            )
        message = str(ctx.exception)
        self.assertIn('Store 登录需要 store 档案', message)
        self.assertIn('GSA', message)
        self.assertIn('384B', message)

    def test_store_client_rejects_mac_gsa_profile_400b(self) -> None:
        gsa_profile = _make_gsa_profile(secondary_size=400)
        with self.assertRaises(StoreError) as ctx:
            StoreClient(
                lambda *a, **kw: None,
                profile=gsa_profile,
                sap=None,
                clock=lambda: 1700000000.0,
            )
        message = str(ctx.exception)
        self.assertIn('Store 登录需要 store 档案', message)
        self.assertIn('GSA', message)
        self.assertIn('400B', message)

    def test_runtime_login_rejects_missing_store_profile(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            state_dir = Path(folder) / 'main'
            state_dir.mkdir()
            (state_dir / 'device.json').write_text(
                json.dumps(_make_gsa_profile(384).to_dict()), encoding='utf-8'
            )
            http = _DummyHttp()
            runtime = Runtime.create(state_dir, http=http, clock=lambda: 1700000000.0)
            with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls:
                with self.assertRaises(ConfigError) as ctx:
                    runtime.login('user@example.com', 'secret')
            gsa_cls.assert_not_called()
            self.assertEqual(http.calls, [])
            message = str(ctx.exception)
            self.assertIn('store', message)
            self.assertIn('置备', message)
            self.assertIn('store 状态目录', message)

    def test_runtime_login_rejects_non_store_profile_in_store_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            main_dir = Path(folder) / 'main'
            store_dir = Path(folder) / 'store'
            main_dir.mkdir()
            store_dir.mkdir()
            (main_dir / 'device.json').write_text(
                json.dumps(_make_gsa_profile(384).to_dict()), encoding='utf-8'
            )
            (store_dir / 'device.json').write_text(
                json.dumps(_make_gsa_profile(384).to_dict()), encoding='utf-8'
            )
            http = _DummyHttp()
            runtime = Runtime.create(
                main_dir, http=http, clock=lambda: 1700000000.0, store_state=store_dir
            )
            with mock.patch('hiro.backends.port.GrandSlamClient') as gsa_cls:
                with self.assertRaises(StoreError) as ctx:
                    runtime.login('user@example.com', 'secret')
            gsa_cls.assert_not_called()
            self.assertEqual(http.calls, [])
            message = str(ctx.exception)
            self.assertIn('Store 登录需要 store 档案', message)
            self.assertIn('GSA', message)

    def test_runtime_run_does_not_fallback_to_main_state(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            main_dir = Path(folder) / 'main'
            main_dir.mkdir()
            (main_dir / 'device.json').write_text(
                json.dumps(_make_store_profile().to_dict()), encoding='utf-8'
            )
            http = _DummyHttp()
            runtime = Runtime.create(main_dir, http=http, clock=lambda: 1700000000.0)
            with self.assertRaises(ConfigError) as ctx:
                runtime.run('https://music.apple.com/us/song/x/1234')
            self.assertEqual(http.calls, [])
            self.assertIn('store 状态目录', str(ctx.exception))

    def test_runtime_run_explicit_store_state_validates_profile(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            main_dir = Path(folder) / 'main'
            bad_store_dir = Path(folder) / 'bad-store'
            good_store_dir = Path(folder) / 'good-store'
            main_dir.mkdir()
            bad_store_dir.mkdir()
            good_store_dir.mkdir()
            (main_dir / 'device.json').write_text(
                json.dumps(_make_gsa_profile(384).to_dict()), encoding='utf-8'
            )
            (bad_store_dir / 'device.json').write_text(
                json.dumps(_make_gsa_profile(384).to_dict()), encoding='utf-8'
            )
            (good_store_dir / 'device.json').write_text(
                json.dumps(_make_store_profile('112233AABBCC').to_dict()), encoding='utf-8'
            )
            http = _DummyHttp()
            runtime = Runtime.create(main_dir, http=http, clock=lambda: 1700000000.0)
            with self.assertRaises(StoreError) as ctx:
                runtime.run(
                    'https://music.apple.com/us/song/x/1234',
                    store_state=bad_store_dir,
                )
            self.assertIn('GSA', str(ctx.exception))
            with mock.patch.object(runtime, 'open_sap', side_effect=RuntimeError('reached-sap')) as sap_mock:
                with self.assertRaisesRegex(RuntimeError, 'reached-sap'):
                    runtime.run(
                        'https://music.apple.com/us/song/x/1234',
                        store_state=good_store_dir,
                        source='enhanced-hls',
                    )
            passed_client = sap_mock.call_args.args[0]
            self.assertIsInstance(passed_client, StoreClient)
            self.assertEqual(passed_client.guid, '112233AABBCC')

if __name__ == '__main__':
    unittest.main()