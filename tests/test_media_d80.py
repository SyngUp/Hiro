"""Per-account Classic media VM seed (d80): binding, slot fill, file loading."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hiro import classic
from hiro.errors import MediaError


def _seed(fill: int = 0x5A) -> bytes:
    return bytes((fill + i) & 0xFF for i in range(384))


class _MediaD80TestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_seed = classic._MEDIA_D80
        classic._MEDIA_D80 = None
        self._env = mock.patch.dict(
            os.environ, {"HIRO_MEDIA_D80": "", "HIRO_MEDIA_D80_FILE": ""}
        )
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        classic._MEDIA_D80 = self._saved_seed


class MediaD80BindingTests(_MediaD80TestBase):
    def test_default_is_unset_without_account_material(self) -> None:
        self.assertIsNone(classic.media_d80())
        self.assertIsNone(classic._MEDIA_D80)
        with self.assertRaises(MediaError):
            classic._fill_audio_d80_slot(bytearray(512))

    def test_set_expects_384_bytes(self) -> None:
        seed = _seed()
        classic.set_media_d80(seed)
        self.assertEqual(classic.media_d80(), seed)
        # The slot image is the seed padded with zeros to 512 bytes.
        self.assertEqual(classic._MEDIA_D80, seed + bytes(128))
        with self.assertRaises(ValueError):
            classic.set_media_d80(b"\x00" * 10)
        with self.assertRaises(ValueError):
            classic.set_media_d80(b"\x00" * 383)

    def test_slot_fill_uses_explicit_or_bound_seed(self) -> None:
        sd = classic._AUD_SLOTS["d80"]
        custom = _seed(0x10)
        classic.set_media_d80(custom)
        custom_slot = bytearray(512)
        classic._fill_audio_d80_slot(custom_slot)
        expected = bytearray(512)
        for i in range(512):
            expected[i] = classic._MEDIA_D80[i] ^ (((-31 * (sd + i)) & 0xFF) ^ 0xBB)
        self.assertEqual(custom_slot, expected)

        explicit = _seed(0x70)
        explicit_slot = bytearray(512)
        classic._fill_audio_d80_slot(explicit_slot, explicit)
        self.assertNotEqual(explicit_slot, custom_slot)
        explicit_padded = explicit + bytes(128)
        for i in range(512):
            self.assertEqual(
                explicit_slot[i], explicit_padded[i] ^ (((-31 * (sd + i)) & 0xFF) ^ 0xBB)
            )

    def test_load_file_binds_and_rejects_wrong_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "seed.bin"
            path.write_bytes(_seed(0x80))
            classic.load_media_d80_file(path)
            self.assertEqual(classic.media_d80(), _seed(0x80))

            bad = Path(tmp) / "bad.bin"
            bad.write_bytes(b"\x01\x02\x03")
            with self.assertRaises(ValueError):
                classic.load_media_d80_file(bad)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
