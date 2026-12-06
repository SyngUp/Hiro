import unittest

from hiro.auth import parameters


class ParameterTests(unittest.TestCase):
    def test_state_parses_completely(self) -> None:
        value = parameters.state()
        self.assertEqual(len(value.body_key.program_key), 16)
        self.assertEqual(len(value.schema.field_mask), 16)
        self.assertEqual(len(value.schema.record_tags), 6)
        self.assertEqual(len(value.seed_cipher.key), 16)
        self.assertEqual(len(value.secondary_cipher.output_maps), 4)
        self.assertEqual(len(value.mixed_key.sources), 16)

    def test_store_reuses_common_sections(self) -> None:
        value = parameters.store()
        self.assertEqual(value.body_key, parameters.state().body_key)
        self.assertNotEqual(value.secondary_cipher.key, parameters.state().secondary_cipher.key)

    def test_schema_tags_are_distinct(self) -> None:
        tags = parameters.state().schema.record_tags
        self.assertEqual(len(set(tags)), len(tags))

    def test_linear_map_is_bit_affine(self) -> None:
        linear = parameters.LinearMap(basis=bytes([1, 2, 4, 8, 16, 32, 64, 128]))
        self.assertEqual(linear.apply(0x01), 1)
        self.assertEqual(linear.apply(0x80), 128)
        self.assertEqual(linear.apply(0x03), 3)
