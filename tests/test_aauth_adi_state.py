import unittest

from hiro.auth.adi_core import aes_block_encrypt
from hiro.auth.adi_state import PROFILE_STORE, StateBody, decode_state_seed


class SeedTests(unittest.TestCase):
    def test_decode_is_inverse_of_block_cbc(self) -> None:
        key = bytes(range(16))
        iv = bytes(range(16, 32))
        seed = bytes(range(32))
        ciphertext = bytearray(32)
        previous = iv
        for offset in range(0, 32, 16):
            block = bytes(x ^ y for x, y in zip(seed[offset:offset + 16], previous))
            previous = aes_block_encrypt(key, block)
            ciphertext[offset:offset + 16] = previous
        self.assertEqual(decode_state_seed(bytes(ciphertext), key, iv), seed)

    def test_rejects_wrong_length(self) -> None:
        with self.assertRaises(ValueError):
            decode_state_seed(bytes(31), bytes(16), bytes(16))


class StateBodyTests(unittest.TestCase):
    def test_store_profile_requires_272_bytes(self) -> None:
        body = StateBody(profile=PROFILE_STORE, profile_data=bytes(60), secondary=bytes(272),
                         encrypted_seed=bytes(32), extra_data=bytes(8))
        body.validate()
        with self.assertRaises(ValueError):
            StateBody(profile=PROFILE_STORE, profile_data=bytes(60), secondary=bytes(384),
                      encrypted_seed=bytes(32), extra_data=bytes(8)).validate()

    def test_round_trip_dict(self) -> None:
        body = StateBody(profile=PROFILE_STORE, profile_data=bytes(range(60)),
                         secondary=bytes(range(256)) * 1 + bytes(16),
                         encrypted_seed=bytes(range(32)), extra_data=bytes(8), option=7)
        restored = StateBody.from_dict(body.to_dict())
        self.assertEqual(restored, body)

    def test_rejects_unknown_profile(self) -> None:
        with self.assertRaises(ValueError):
            StateBody(profile=1, profile_data=bytes(60), secondary=bytes(272),
                      encrypted_seed=bytes(32), extra_data=bytes(8)).validate()
