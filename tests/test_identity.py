import unittest

from hiro.identity import (
    build_identity,
    android_id_from_username,
    device_info,
    f4_from_android_id,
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
