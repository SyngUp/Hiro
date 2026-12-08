from __future__ import annotations

import unittest
from pathlib import Path

from hiro.auth.adi_arithmetic import generate_store_otp
from hiro.auth.adi_device import decode_android_device_key
from hiro.auth.adi_mac import decode_mac_device_key
from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.adi_store import decode_store_device_key, decode_store_secondary
from hiro.auth.profile import DeviceProfile
from tests._fixtures_auth import import_store_profile

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = REPO_ROOT / 'dev' / 'tmp' / 'b1-state' / 'store'
HAS_FIXTURE = (
    (FIXTURE_DIR / 'identity.json').is_file()
    and (FIXTURE_DIR / 'adi.pb').is_file()
)

EXPECTED_KEY_HEX = '9b0e5982ebf00ca7bdd7648d9377cf3e'
EXPECTED_OTP_HEX = '52459cfc6256dfe6b470927edd000f04'
REFERENCE_COUNTER = 58000000


class StoreDeviceKeyPathTests(unittest.TestCase):
    def test_store_device_key_uses_two_step_secondary_decode(self) -> None:
        secondary = bytes((index * 11 + 3) & 0xFF for index in range(272))
        state = StateBody(
            profile=PROFILE_STORE,
            profile_data=bytes(range(60)),
            secondary=secondary,
            encrypted_seed=bytes(range(32)),
            extra_data=bytes(8),
        )
        profile = DeviceProfile(android_id='4b83c5e60a33f2d6', guid='ABCDEF123456', state=state)
        expected = decode_store_device_key(decode_store_secondary(secondary))
        self.assertEqual(profile.device_key(), expected)
        self.assertNotEqual(profile.device_key(), decode_store_device_key(secondary))

    def test_non_store_profile_branches_unchanged(self) -> None:
        android_sec = bytes((index * 5 + 1) & 0xFF for index in range(384))
        android_profile = DeviceProfile(
            android_id='0' * 16,
            guid='x',
            state=StateBody(
                profile=PROFILE_STORE - 1,
                profile_data=bytes(60),
                secondary=android_sec,
                encrypted_seed=bytes(32),
                extra_data=bytes(8),
            ),
        )
        self.assertEqual(android_profile.device_key(), decode_android_device_key(android_sec))

        mac_sec = bytes((index * 7 + 2) & 0xFF for index in range(400))
        mac_profile = DeviceProfile(
            android_id='0' * 16,
            guid='x',
            state=StateBody(
                profile=PROFILE_STORE - 1,
                profile_data=bytes(60),
                secondary=mac_sec,
                encrypted_seed=bytes(32),
                extra_data=bytes(8),
            ),
        )
        self.assertEqual(mac_profile.device_key(), decode_mac_device_key(mac_sec))

        from hiro.auth.adi_windows import decode_windows_device_key
        win_sec = bytes((i * 19 + 5) & 0xFF for i in range(208))
        win_profile = DeviceProfile(
            android_id='0' * 16,
            guid='x',
            state=StateBody(
                profile=PROFILE_STORE - 1,
                profile_data=bytes(60),
                secondary=win_sec,
                encrypted_seed=bytes(32),
                extra_data=bytes(8),
            ),
        )
        self.assertEqual(win_profile.device_key(), decode_windows_device_key(win_sec))

        unsupported_profile = DeviceProfile(
            android_id='0' * 16,
            guid='x',
            state=StateBody(
                profile=PROFILE_STORE - 1,
                profile_data=bytes(60),
                secondary=bytes(224),
                encrypted_seed=bytes(32),
                extra_data=bytes(8),
            ),
        )
        with self.assertRaises(ValueError):
            unsupported_profile.device_key()

    @unittest.skipUnless(HAS_FIXTURE, 'provisioned Store fixture state is absent')
    def test_provisioned_store_fixture_matches_reference(self) -> None:
        profile = import_store_profile(FIXTURE_DIR)
        key = profile.device_key()
        self.assertEqual(key.hex(), EXPECTED_KEY_HEX)
        otp = generate_store_otp(profile.state.seed(), REFERENCE_COUNTER, key)
        self.assertEqual(otp.hex(), EXPECTED_OTP_HEX)


if __name__ == '__main__':
    unittest.main()
