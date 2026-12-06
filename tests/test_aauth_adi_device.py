import unittest

from hiro.auth.adi_device import (
    ANDROID_KEY_OFFSETS,
    ANDROID_MIXING_POSITIONS,
    ANDROID_SECONDARY,
    android_secondary_parameters,
    decode_android_device_key,
    decode_android_final_round_key,
    decode_gsa_secondary,
    mix_android_key_state,
)


class ParameterTests(unittest.TestCase):
    def test_table_sizes(self) -> None:
        self.assertEqual(len(ANDROID_SECONDARY), 80)
        self.assertEqual(len(ANDROID_KEY_OFFSETS), 16)
        self.assertEqual(len(ANDROID_MIXING_POSITIONS), 368)

    def test_secondary_parameters_split(self) -> None:
        parameters = android_secondary_parameters()
        self.assertEqual(len(parameters.key), 16)
        self.assertEqual(len(parameters.iv), 16)
        self.assertEqual(len(parameters.whitening), 16)
        self.assertEqual(len(parameters.output_maps), 4)


class SecondaryTests(unittest.TestCase):
    def test_decode_is_block_aligned_and_deterministic(self) -> None:
        parameters = android_secondary_parameters()
        data = bytes(range(256)) * 3
        first = decode_gsa_secondary(data[:384], parameters)
        second = decode_gsa_secondary(data[:384], parameters)
        self.assertEqual(len(first), 384)
        self.assertEqual(first, second)

    def test_rejects_unaligned_input(self) -> None:
        parameters = android_secondary_parameters()
        with self.assertRaises(ValueError):
            decode_gsa_secondary(bytes(17), parameters)


class MixTests(unittest.TestCase):
    def test_mix_returns_same_length_and_is_deterministic(self) -> None:
        state = bytes((index * 5) & 0xFF for index in range(384))
        first = mix_android_key_state(state)
        self.assertEqual(len(first), 384)
        self.assertEqual(first, mix_android_key_state(state))
        self.assertNotEqual(first, state)

    def test_mix_rejects_wrong_length(self) -> None:
        with self.assertRaises(ValueError):
            mix_android_key_state(bytes(383))


class DeviceKeyTests(unittest.TestCase):
    def test_key_shape_and_determinism(self) -> None:
        opaque = bytes((index * 11) & 0xFF for index in range(384))
        key = decode_android_device_key(opaque)
        self.assertEqual(len(key), 16)
        self.assertEqual(key, decode_android_device_key(opaque))

    def test_different_states_give_different_keys(self) -> None:
        first = decode_android_device_key(bytes(384))
        second = decode_android_device_key(bytes([1]) * 384)
        self.assertNotEqual(first, second)

    def test_final_round_key_is_sixteen_bytes(self) -> None:
        mixed = bytes((index * 3) & 0xFF for index in range(384))
        self.assertEqual(len(decode_android_final_round_key(mixed)), 16)
