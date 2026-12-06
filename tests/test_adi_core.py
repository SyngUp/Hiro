import unittest

from hiro.auth.adi_core import (
    android_hash,
    compute_otp_mac,
    expand_arithmetic_digest,
    generate_android_otp,
    machine_id_header,
    otp_header,
    store_counter_message,
    time_counter,
)


class HashTests(unittest.TestCase):
    def test_digest_shape_and_determinism(self) -> None:
        digest = android_hash(b'hello')
        self.assertEqual(len(digest), 32)
        self.assertEqual(digest, android_hash(b'hello'))
        self.assertNotEqual(digest, android_hash(b'hellp'))

    def test_multi_block_message(self) -> None:
        self.assertEqual(len(android_hash(bytes(range(200)))), 32)

    def test_expand_digest_is_64_bytes(self) -> None:
        expanded = expand_arithmetic_digest(android_hash(b'x'))
        self.assertEqual(len(expanded), 64)

    def test_counter_message_is_55_bytes(self) -> None:
        self.assertEqual(len(store_counter_message(bytes(32), 12345)), 55)


class OtpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = bytes(range(32))
        self.key = bytes(range(16))

    def test_otp_is_deterministic(self) -> None:
        first = generate_android_otp(self.seed, 100, self.key)
        second = generate_android_otp(self.seed, 100, self.key)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 16)

    def test_otp_changes_with_counter(self) -> None:
        self.assertNotEqual(
            generate_android_otp(self.seed, 100, self.key),
            generate_android_otp(self.seed, 101, self.key),
        )

    def test_otp_changes_with_key(self) -> None:
        self.assertNotEqual(
            generate_android_otp(self.seed, 100, self.key),
            generate_android_otp(self.seed, 100, bytes(16)),
        )

    def test_mac_rejects_bad_key(self) -> None:
        with self.assertRaises(ValueError):
            compute_otp_mac((bytes(32),), bytes(15))

    def test_store_header_lengths_match_observed(self) -> None:
        # A captured request carried a 32-character X-AMD and an 80-character AMD-M.
        payload = generate_android_otp(self.seed, 100, self.key)
        self.assertEqual(len(otp_header(payload)), 32)
        self.assertEqual(len(machine_id_header(bytes(60))), 80)

    def test_time_counter_steps_every_thirty_seconds(self) -> None:
        self.assertEqual(time_counter(0), 0)
        self.assertEqual(time_counter(29), 0)
        self.assertEqual(time_counter(30), 1)
        self.assertEqual(time_counter(59), 1)
