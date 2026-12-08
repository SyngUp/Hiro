import unittest

import base64
import plistlib

from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.identity import build_identity, store_guid_from_android_id
from hiro.auth.profile import DeviceProfile, hardware_hash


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