import unittest

from hiro.identity import (
    ANDROID_DEVICE_MODELS,
    ZERO_SEGMENT,
    android_client_info,
    android_device_model,
    android_id_from_username,
    android_user_agent,
    build_identity,
    device_info,
    f2_from_android_id,
    f4_from_android_id,
    identity_from_username,
    normalize_android_user_agent,
    store_guid_from_android_id,
)
from hiro.errors import IdentityError

# Ground truth: this GUID appears verbatim in a captured request and in the
# wrapper state directory, so it pins the F1 and F4 derivations.
KNOWN_ANDROID_ID = '4b83c5e60a33f2d6'
KNOWN_GUID = '2c3362d531abd4c8b7ad8024e64f1d0a63ca.00000000000000.00000000000000.56630dc1f5028e.00000000000000.00000000000000'


class IdentityTests(unittest.TestCase):
    def test_android_id_is_sixteen_hex(self) -> None:
        value = android_id_from_username('someone@example.com')
        self.assertEqual(len(value), 16)
        self.assertEqual(value, value.lower())
        int(value, 16)

    def test_android_id_is_stable_and_distinct(self) -> None:
        a = android_id_from_username('alpha')
        self.assertEqual(a, android_id_from_username('alpha'))
        self.assertNotEqual(a, android_id_from_username('beta'))

    def test_empty_username_rejected(self) -> None:
        with self.assertRaises(IdentityError):
            android_id_from_username('')

    def test_known_guid_matches_capture(self) -> None:
        identity = build_identity(KNOWN_ANDROID_ID)
        self.assertEqual(identity.guid, KNOWN_GUID)
        self.assertEqual(len(identity.guid), 111)

    def test_f4_is_sha1_tail(self) -> None:
        self.assertEqual(f4_from_android_id(KNOWN_ANDROID_ID), '56630dc1f5028e')

    def test_device_info_has_nine_segments(self) -> None:
        info = device_info(KNOWN_ANDROID_ID)
        self.assertEqual(len(info.split('/')), 9)
        self.assertTrue(info.endswith('/' + KNOWN_ANDROID_ID))

    def test_bad_android_id_rejected(self) -> None:
        for bad in ('xyz', 'ABCDEF0123456789', '4b83c5e60a33f2d'):
            with self.assertRaises(IdentityError):
                build_identity(bad)

class StoreGuidTests(unittest.TestCase):
    def test_value_is_twelve_uppercase_hex_digits(self) -> None:
        value = store_guid_from_android_id(KNOWN_ANDROID_ID)
        self.assertEqual(len(value), 12)
        self.assertEqual(value, value.upper())
        int(value, 16)

    def test_value_is_stable_and_distinct(self) -> None:
        first = store_guid_from_android_id(KNOWN_ANDROID_ID)
        self.assertEqual(first, store_guid_from_android_id(KNOWN_ANDROID_ID))
        self.assertNotEqual(first, store_guid_from_android_id('0000000000000000'))

    def test_value_is_not_the_wrapper_guid(self) -> None:
        identity = build_identity(KNOWN_ANDROID_ID)
        self.assertNotIn(store_guid_from_android_id(KNOWN_ANDROID_ID), identity.guid)

    def test_identity_from_username_derives_stable_per_device_f2(self) -> None:
        ident_a1 = identity_from_username('someone@example.com')
        ident_a2 = identity_from_username('someone@example.com')
        ident_b = identity_from_username('other@example.com')
        parts = ident_a1.guid.split('.')
        self.assertEqual(len(parts), 6)
        self.assertEqual(ident_a1.guid, ident_a2.guid)
        self.assertEqual(parts[1], f2_from_android_id(ident_a1.android_id))
        self.assertNotEqual(parts[1], ZERO_SEGMENT)
        self.assertNotEqual(parts[1], ident_b.guid.split('.')[1])
        explicit_zero = identity_from_username('someone@example.com', f2=ZERO_SEGMENT)
        self.assertEqual(explicit_zero.guid.split('.')[0], parts[0])
        self.assertEqual(explicit_zero.guid.split('.')[1], ZERO_SEGMENT)

    def test_android_device_models_all_use_dt_66_and_normalize_legacy_ua(self) -> None:
        from hiro.auth.adi_state import PROFILE_STORE, StateBody
        from hiro.auth.profile import DeviceProfile

        for model, os_ver, build, dt in ANDROID_DEVICE_MODELS:
            self.assertEqual(dt, '66', f'{model} must use dt:66')
        self.assertTrue(android_user_agent(KNOWN_ANDROID_ID).endswith('(dt:66)'))
        self.assertEqual(
            normalize_android_user_agent('Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:65)'),
            'Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:66)',
        )
        self.assertEqual(
            normalize_android_user_agent('Music/6.0 Android/14 model/SM-S918B build/UP1A.231005.007 (dt:67) '),
            'Music/6.0 Android/14 model/SM-S918B build/UP1A.231005.007 (dt:66)',
        )
        # Non-Android custom user agents stay untouched.
        self.assertEqual(normalize_android_user_agent('CustomAgent/1.0 (dt:65)'), 'CustomAgent/1.0 (dt:65)')
        state = StateBody(
            profile=PROFILE_STORE,
            profile_data=bytes(60),
            secondary=bytes(272),
            encrypted_seed=bytes(32),
            extra_data=bytes(8),
        )
        for platform_name in ('store', 'android', ''):
            prof = DeviceProfile(
                android_id=KNOWN_ANDROID_ID,
                guid=KNOWN_GUID,
                state=state,
                platform_name=platform_name,
                agent='Music/6.0 Android/13 model/CPH2451 build/TP1A.220905.001 (dt:64)',
            )
            self.assertEqual(
                prof.user_agent(),
                'Music/6.0 Android/13 model/CPH2451 build/TP1A.220905.001 (dt:66)',
            )

    def test_android_client_info_matches_device_model(self) -> None:
        model, os_ver, build, _dt = android_device_model(KNOWN_ANDROID_ID)
        info = android_client_info(KNOWN_ANDROID_ID)
        self.assertEqual(
            info,
            f'<{model}> <Android;{os_ver};{build}> <com.apple.AuthKit/1 (com.apple.android.music/6.0)>',
        )

    def test_port_backend_provision_preserves_existing_f2_and_locks_file_permissions(self) -> None:
        import json
        import os
        import stat
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from hiro.auth.adi_state import PROFILE_STORE, StateBody
        from hiro.auth.profile import DeviceProfile
        from hiro.backends.port import PortBackend

        seen_identities = []

        def fake_provision_store(http, ident, **kwargs):
            seen_identities.append(ident)
            state = StateBody(
                profile=PROFILE_STORE,
                profile_data=bytes(60),
                secondary=bytes(272),
                encrypted_seed=bytes(32),
                extra_data=bytes(8),
            )
            return DeviceProfile(
                android_id=ident.android_id,
                guid=ident.guid,
                state=state,
                store_guid=store_guid_from_android_id(ident.android_id),
                device_id=ident.device_id,
            )

        backend = PortBackend(http=object(), clock=lambda: 1700000000.0)
        with tempfile.TemporaryDirectory() as tmp, patch('hiro.backends.port.provision_store', fake_provision_store):
            fresh_dir = Path(tmp) / 'fresh'
            backend.provision(fresh_dir, username='fresh@example.com')
            expected_fresh_f2 = f2_from_android_id(android_id_from_username('fresh@example.com'))
            self.assertEqual(seen_identities[-1].guid.split('.')[1], expected_fresh_f2)
            if os.name == 'posix':
                for fname in ('identity.json', 'device.json'):
                    mode = stat.S_IMODE((fresh_dir / fname).stat().st_mode)
                    self.assertEqual(mode, 0o600, f'{fname} mode={oct(mode)}')

            # Legacy state directory with identity.json preserves existing zero F2
            existing_dir = Path(tmp) / 'existing-id'
            existing_dir.mkdir()
            legacy = identity_from_username('legacy@example.com', f2=ZERO_SEGMENT)
            (existing_dir / 'identity.json').write_text(
                json.dumps({
                    'username': 'legacy@example.com',
                    'android_id': legacy.android_id,
                    'guid': legacy.guid,
                    'device_id': legacy.device_id,
                }),
                encoding='utf-8',
            )
            backend.provision(existing_dir, username='legacy@example.com')
            self.assertEqual(seen_identities[-1].guid, legacy.guid)
            self.assertEqual(seen_identities[-1].guid.split('.')[1], ZERO_SEGMENT)

            # Legacy state directory with ONLY device.json (no identity.json) also preserves existing F2
            device_only_dir = Path(tmp) / 'existing-device-only'
            device_only_dir.mkdir()
            legacy_dev = identity_from_username('deviceonly@example.com', f2=ZERO_SEGMENT)
            (device_only_dir / 'device.json').write_text(
                json.dumps({
                    'android_id': legacy_dev.android_id,
                    'guid': legacy_dev.guid,
                    'device_id': legacy_dev.device_id,
                }),
                encoding='utf-8',
            )
            backend.provision(device_only_dir, username='deviceonly@example.com')
            self.assertEqual(seen_identities[-1].guid, legacy_dev.guid)
            self.assertEqual(seen_identities[-1].guid.split('.')[1], ZERO_SEGMENT)
