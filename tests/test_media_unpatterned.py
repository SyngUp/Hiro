import unittest

from hiro.crypto import cbc_encrypt
from hiro.media import decrypt_subsamples


def _encrypt_blocks(key: bytes, iv: bytes, data: bytes) -> bytes:
    aligned = len(data) // 16 * 16
    return (cbc_encrypt(key, iv, data[:aligned]) if aligned else b'') + data[aligned:]


class UnpatternedSubsampleTests(unittest.TestCase):
    def test_split_block_across_two_subsamples(self) -> None:
        key = bytes(range(16))
        iv = bytes([7]) * 16
        plain = bytes(index for index in range(32))
        cipher = _encrypt_blocks(key, iv, plain)
        out = decrypt_subsamples(cipher, iv, key, ((0, 8), (0, 24)), 0, 0)
        self.assertEqual(out, plain)

    def test_clear_regions_preserved_across_split_block(self) -> None:
        key = bytes(range(16))
        iv = bytes([3]) * 16
        clear_head = b'HEAD'
        plain_enc = bytes(index for index in range(48))
        cipher_enc = _encrypt_blocks(key, iv, plain_enc)
        clear_mid = b'MID'
        sample = clear_head + cipher_enc[:8] + clear_mid + cipher_enc[8:]
        out = decrypt_subsamples(sample, iv, key, ((4, 8), (3, 40)), 0, 0)
        expected = clear_head + plain_enc[:8] + clear_mid + plain_enc[8:]
        self.assertEqual(out, expected)

    def test_many_tiny_subsamples_match_compact_reference(self) -> None:
        key = bytes(range(16))
        iv = bytes([9]) * 16
        plain = bytes(range(64))
        cipher = _encrypt_blocks(key, iv, plain)
        subsamples = tuple((0, 8) for _ in range(8))
        out = decrypt_subsamples(cipher, iv, key, subsamples, 0, 0)
        self.assertEqual(out, plain)

    def test_single_subsample_unchanged(self) -> None:
        key = bytes(range(16))
        iv = bytes([1]) * 16
        plain = bytes(range(32))
        cipher = _encrypt_blocks(key, iv, plain)
        self.assertEqual(decrypt_subsamples(cipher, iv, key, ((0, 32),), 0, 0), plain)


if __name__ == '__main__':
    unittest.main()