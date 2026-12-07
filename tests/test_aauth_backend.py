import unittest

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from tests._fixtures_auth import encrypt_block
from hiro.auth.backend import (
    AES_SBOX,
    expand_aes128_key,
    recover_aes128_key,
)

KEY = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
PLAIN = bytes.fromhex('00112233445566778899aabbccddeeff')
CIPHER = bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')


class AesTests(unittest.TestCase):
    def test_sbox_is_a_permutation(self) -> None:
        self.assertEqual(len(set(AES_SBOX)), 256)
        self.assertEqual(AES_SBOX[0x00], 0x63)
        self.assertEqual(AES_SBOX[0x53], 0xED)

    def test_encrypt_block_matches_fips197(self) -> None:
        schedule = expand_aes128_key(KEY)
        self.assertEqual(encrypt_block(schedule, PLAIN), CIPHER)

    def test_encrypt_block_matches_cryptography(self) -> None:
        key = bytes(range(16))
        block = bytes(range(16, 32))
        schedule = expand_aes128_key(key)
        encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        expected = encryptor.update(block) + encryptor.finalize()
        self.assertEqual(encrypt_block(schedule, block), expected)

    def test_recover_key_from_last_round_key(self) -> None:
        for key in (KEY, bytes(range(16)), b'\x00' * 16, b'\xff' * 16):
            schedule = expand_aes128_key(key)
            self.assertEqual(recover_aes128_key(bytes(schedule[10])), key)

    def test_recover_rejects_bad_length(self) -> None:
        with self.assertRaises(ValueError):
            recover_aes128_key(b'\x00' * 15)
