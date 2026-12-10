import unittest

import base64
import hashlib
import plistlib
from types import SimpleNamespace

from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.identity import (
    android_client_info,
    android_device_model,
    android_user_agent,
    build_identity,
    store_guid_from_android_id,
)
from hiro.auth.profile import DeviceProfile, GSA_LOOKUP, STORE_BAG_URL, hardware_hash, provision_store


class HardwareTests(unittest.TestCase):
    def test_hash_is_stable_and_twenty_bytes(self) -> None:
        first = hardware_hash('4b83c5e60a33f2d6')
        self.assertEqual(len(first), 20)
        self.assertEqual(first, hardware_hash('4b83c5e60a33f2d6'))
        self.assertNotEqual(first, hardware_hash('0000000000000000'))


class ProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.identity = build_identity('4b83c5e60a33f2d6')
        self.state = StateBody(
            profile=PROFILE_STORE,
            profile_data=bytes(range(60)),
            secondary=bytes((index * 11 + 3) & 0xFF for index in range(272)),
            encrypted_seed=bytes(range(32)),
            extra_data=bytes(8),
        )
        self.profile = DeviceProfile(android_id=self.identity.android_id, guid=self.identity.guid, state=self.state)

    def test_machine_id_header_is_base64_of_profile_data(self) -> None:
        header = self.profile.machine_id_header()
        self.assertEqual(len(header), 80)
        self.assertEqual(base64.b64decode(header), bytes(range(60)))

    def test_otp_header_changes_with_clock(self) -> None:
        first = self.profile.otp_header(1700000000)
        second = self.profile.otp_header(1700000030)
        self.assertEqual(len(first), 32)
        self.assertNotEqual(first, second)
        self.assertEqual(first, self.profile.otp_header(1700000000))

    def test_grand_slam_android_profile_decodes_a_key(self) -> None:
        profile = DeviceProfile(android_id='0' * 16, guid='x', state=StateBody(
            profile=PROFILE_STORE - 1, profile_data=bytes(60), secondary=bytes(384),
            encrypted_seed=bytes(32), extra_data=bytes(8),
        ))
        self.assertEqual(len(profile.device_key()), 16)
        header = profile.otp_header(1700000000)
        self.assertEqual(len(base64.b64decode(header)), 28)
        self.assertEqual(base64.b64decode(header)[:4], bytes([0, 0, 0, 5]))

    def test_windows_grand_slam_profile_decodes_key_and_otp(self) -> None:
        profile = DeviceProfile(android_id='0' * 16, guid='x', state=StateBody(
            profile=PROFILE_STORE - 1, profile_data=bytes(60), secondary=bytes(208),
            encrypted_seed=bytes(32), extra_data=bytes(8),
        ))
        self.assertEqual(len(profile.device_key()), 16)
        header = base64.b64decode(profile.otp_header(1700000000))
        self.assertEqual(len(header), 28)
        self.assertEqual(header[:4], bytes([0, 0, 0, 5]))
        self.assertEqual(header[24:28], bytes([0, 0, 0, 2]))
        unsupported = DeviceProfile(android_id='0' * 16, guid='x', state=StateBody(
            profile=PROFILE_STORE - 1, profile_data=bytes(60), secondary=bytes(224),
            encrypted_seed=bytes(32), extra_data=bytes(8),
        ))
        with self.assertRaises(ValueError):
            unsupported.device_key()
    def test_round_trip(self) -> None:
        restored = DeviceProfile.from_dict(self.profile.to_dict())
        self.assertEqual(restored.android_id, self.profile.android_id)
        self.assertEqual(restored.state.secondary, self.state.secondary)
        self.assertEqual(restored.otp_header(1700000000), self.profile.otp_header(1700000000))

class StoreIdTests(unittest.TestCase):
    def state(self) -> StateBody:
        return StateBody(
            profile=PROFILE_STORE, profile_data=bytes(range(60)), secondary=bytes(272),
            encrypted_seed=bytes(32), extra_data=bytes(8),
        )

    def test_explicit_store_guid_wins(self) -> None:
        profile = DeviceProfile(android_id='0' * 16, guid='x' * 111, state=self.state(),
                                store_guid='abcdef123456')
        self.assertEqual(profile.store_id, 'ABCDEF123456')

    def test_twelve_character_guid_is_used_directly(self) -> None:
        profile = DeviceProfile(android_id='', guid='ABCDEF123456', state=self.state())
        self.assertEqual(profile.store_id, 'ABCDEF123456')

    def test_falls_back_to_the_android_id(self) -> None:
        profile = DeviceProfile(android_id='4b83c5e60a33f2d6', guid='x' * 111, state=self.state())
        self.assertEqual(profile.store_id, store_guid_from_android_id('4b83c5e60a33f2d6'))

    def test_missing_both_is_rejected(self) -> None:
        profile = DeviceProfile(android_id='', guid='x' * 111, state=self.state())
        with self.assertRaises(ValueError):
            profile.store_id


class ProvisionStoreHeadersTests(unittest.TestCase):
    def _run_provision(self, ident, **kwargs):
        from unittest.mock import patch

        captured: list[tuple[str, str, dict]] = []

        def fake_http(url: str, body: bytes, headers: dict, method: str):
            captured.append((method, url, dict(headers)))
            if url == STORE_BAG_URL:
                payload = {'amd-finish-provisioning': 'https://auth.itunes.apple.com/auth/v1/otp/1.5/finish'}
            elif url == GSA_LOOKUP:
                payload = {'urls': {'midStartProvisioning': 'https://gsd.apple.com/grandslam/MidService/startMachineProvisioning'}}
            elif url.endswith('/startMachineProvisioning'):
                payload = {'Response': {'Status': {'ec': 0}, 'spim': b'\x01' * 347}}
            elif url.endswith('/finish'):
                payload = {'transportKey': b'\x02' * 16, 'settingInfo': b'\x03' * 375}
            else:
                raise AssertionError(f'unexpected URL {url}')
            return SimpleNamespace(status=200, body=plistlib.dumps(payload, fmt=plistlib.FMT_XML), headers={})

        fake_state = StateBody(
            profile=PROFILE_STORE,
            profile_data=bytes(range(60)),
            secondary=bytes(272),
            encrypted_seed=bytes(32),
            extra_data=bytes(8),
        )

        class _FakeSession:
            def __init__(self, *args, **kwargs):
                pass

            def request(self) -> bytes:
                return b'\x04' * 260

            def finish(self, ptm: bytes, trust_key: bytes) -> StateBody:
                return fake_state

        with patch('hiro.auth.profile.StoreProvisioningSession', _FakeSession):
            profile = provision_store(fake_http, ident, now=1700000000.0, **kwargs)
        return profile, captured

    def test_provision_store_uses_consistent_android_control_and_store_headers(self) -> None:
        ident = build_identity('4b83c5e60a33f2d6')
        model, os_ver, build, _dt = android_device_model(ident.android_id)
        expected_ua = android_user_agent(ident.android_id)
        expected_client_info = android_client_info(ident.android_id)
        expected_lu = hashlib.sha256(ident.device_id.encode('utf-8')).hexdigest()

        profile, captured = self._run_provision(ident, storefront='143465-2,29')

        self.assertEqual(len(captured), 4)
        _, _, bag_hdrs = captured[0]
        _, _, lookup_hdrs = captured[1]
        _, start_url, start_hdrs = captured[2]
        _, _, finish_hdrs = captured[3]

        self.assertEqual(bag_hdrs['User-Agent'], expected_ua)
        self.assertEqual(bag_hdrs['Accept-Language'], 'zh-CN')
        self.assertEqual(finish_hdrs['User-Agent'], expected_ua)
        self.assertEqual(finish_hdrs['Accept-Language'], 'zh-CN')

        self.assertIn('gsd.apple.com', start_url)
        for ctrl in (lookup_hdrs, start_hdrs):
            self.assertEqual(ctrl['User-Agent'], 'AppleMusic/6.0')
            self.assertEqual(ctrl['X-Apple-Client-App-Name'], 'Music')
            self.assertEqual(ctrl['X-MMe-Client-Info'], expected_client_info)
            self.assertIn(f'<{model}> <Android;{os_ver};{build}>', ctrl['X-MMe-Client-Info'])
            self.assertNotIn('MacBookPro', ctrl['X-MMe-Client-Info'])
            self.assertNotEqual(ctrl['User-Agent'], 'akd/1.0')
            self.assertEqual(ctrl['X-Mme-Device-Id'], ident.device_id)
            self.assertEqual(ctrl['X-Apple-I-MD-LU'], expected_lu)
            self.assertEqual(ctrl['X-Apple-Locale'], 'zh_CN')
            self.assertEqual(ctrl['X-Apple-I-TimeZone'], 'Asia/Shanghai')

        self.assertEqual(profile.agent, expected_ua)
        self.assertEqual(profile.local_user_hash, expected_lu)

    def test_provision_store_persists_overridden_local_user_hash(self) -> None:
        ident = build_identity('4b83c5e60a33f2d6')
        override_lu = 'a' * 64
        profile, captured = self._run_provision(
            ident,
            start_url='https://gsd.apple.com/grandslam/MidService/startMachineProvisioning',
            start_headers={'X-Apple-I-MD-LU': override_lu},
        )
        start_hdrs = captured[1][2]
        sent_lu = [v for k, v in start_hdrs.items() if k.lower() == 'x-apple-i-md-lu']
        self.assertEqual(sent_lu, [override_lu])
        self.assertEqual(profile.local_user_hash, override_lu)