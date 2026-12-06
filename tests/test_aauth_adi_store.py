import unittest

from hiro.auth.adi_store import (
    AffineMap,
    DECODED_KEY_OFFSETS,
    ENCODED_KEY_OFFSETS,
    WORD_MASK,
    decode_store_byte_maps,
    decode_store_device_key,
    decode_store_secondary,
)
from hiro.auth.tables_gen import TABLES
from hiro.auth.store_tables import MATRIX_CODECS


class TableTests(unittest.TestCase):
    def test_generated_tables_are_plausible(self) -> None:
        self.assertEqual(len(MATRIX_CODECS), 8)
        self.assertEqual(len(WORD_MASK), 4)
        self.assertEqual(len(ENCODED_KEY_OFFSETS), 16)
        self.assertEqual(len(DECODED_KEY_OFFSETS), 16)
        for codec in MATRIX_CODECS:
            self.assertEqual(len(codec['basis_offset']), 8)
            self.assertEqual(len(codec['columns']), 8)
            for column in codec['columns']:
                self.assertLess(column['source_byte'], 64)
                self.assertEqual(len(column['column_map']), 8)

    def test_bytes_tables_are_correctly_typed(self) -> None:
        # These two tables are plain uint8 arrays; a wrong element width would
        # push values above 255 and fail here.
        self.assertLessEqual(max(TABLES['adi/data/tables.hpp:encoded_key_offsets']), 255)
        self.assertLessEqual(max(TABLES['adi/data/tables.hpp:decoded_key_offsets']), 255)


class MapTests(unittest.TestCase):
    def test_affine_map_is_linear_plus_offset(self) -> None:
        mapping = AffineMap(offset=0, basis=bytes(1 << bit for bit in range(8)))
        self.assertEqual(mapping.apply(0x00), 0)
        self.assertEqual(mapping.apply(0x01), 1)
        self.assertEqual(mapping.apply(0xFF), 0xFF)

    def test_byte_maps_need_64_bytes(self) -> None:
        with self.assertRaises(ValueError):
            decode_store_byte_maps(bytes(63))

    def test_byte_maps_are_deterministic(self) -> None:
        first = decode_store_byte_maps(bytes(range(64)))
        self.assertEqual(first, decode_store_byte_maps(bytes(range(64))))
        self.assertEqual(len(first), 8)


class SecondaryTests(unittest.TestCase):
    def test_decode_requires_aligned_input(self) -> None:
        with self.assertRaises(ValueError):
            decode_store_secondary(bytes(17))

    def test_decode_is_deterministic_and_permuted(self) -> None:
        data = bytes(range(16)) * 17
        first = decode_store_secondary(data)
        self.assertEqual(len(first), len(data))
        self.assertEqual(first, decode_store_secondary(data))
        self.assertNotEqual(first[:16], data[:16])


class DeviceKeyTests(unittest.TestCase):
    def test_device_key_shape_and_determinism(self) -> None:
        opaque = bytes((index * 9) & 0xFF for index in range(272))
        key = decode_store_device_key(opaque)
        self.assertEqual(len(key), 16)
        self.assertEqual(key, decode_store_device_key(opaque))

    def test_different_states_give_different_keys(self) -> None:
        self.assertNotEqual(decode_store_device_key(bytes(272)),
                            decode_store_device_key(bytes([1]) * 272))

    def test_rejects_wrong_length(self) -> None:
        with self.assertRaises(ValueError):
            decode_store_device_key(bytes(271))
