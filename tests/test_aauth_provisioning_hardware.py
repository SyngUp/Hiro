import unittest

from hiro.auth.provisioning_hardware import (
    make_provisioning_hardware_seed,
    mix_provisioning_hardware_seed,
)

# Vectors produced by tools/oracle/harness.cpp, compiled against the reference
# implementation in Ubuntu with fixed inputs. They pin the transpiled hardware
# adjustment functions byte for byte.
# Inputs are generated exactly as tools/oracle/harness.cpp does: hw[i] = i*7+1,
# params[i] = i*13+5 (mod 256).
HW = bytes((index * 7 + 1) & 0xFF for index in range(20))
PARAMS = bytes((index * 13 + 5) & 0xFF for index in range(128))
EXPECTED_SEED = (
    '1723b2aa5753b3f9b0c1b28ace228f2678679d82a38b0c51d2e48b42e75a37e9be5edefa8f40f9'
    'dab6f06516f0b0b558153876be02a1050e01dff2e9ccff4bfd351cc62abc5f02c35b37f8a5a6b4d'
    '0ed774ed92f4705656ed170979f920869314c20f0cde65aca57562da3cb63e37ad70553803732db5b'
    'af00db15dbe196bcf98b385e6a9a7cea1b75dce978618ed61188d239d8a53929b051c64616e3d9d9'
    '7ca2812a9ac5'
)
EXPECTED_MIXED = (
    '18bfe5c4d9a2d0d110a801174e098f225dbfc6256ad35a2058046bab64915df6f17d16e7e2a90c'
    '2f4db8d092a328'
)


class OracleVectorTests(unittest.TestCase):
    def test_seed_matches_reference(self) -> None:
        seed = make_provisioning_hardware_seed(HW, PARAMS)
        self.assertEqual(len(seed), 165)
        self.assertEqual(seed.hex(), EXPECTED_SEED)

    def test_mix_matches_reference(self) -> None:
        seed = make_provisioning_hardware_seed(HW, PARAMS)
        mixed = mix_provisioning_hardware_seed(seed, PARAMS)
        self.assertEqual(len(mixed), 46)
        self.assertEqual(mixed.hex(), EXPECTED_MIXED)

    def test_outputs_react_to_inputs(self) -> None:
        other = bytes((index + 1) & 0xFF for index in range(20))
        self.assertNotEqual(make_provisioning_hardware_seed(other, PARAMS).hex(), EXPECTED_SEED)
        seed = make_provisioning_hardware_seed(HW, PARAMS)
        other_seed = make_provisioning_hardware_seed(other, PARAMS)
        self.assertNotEqual(mix_provisioning_hardware_seed(other_seed, PARAMS).hex(), EXPECTED_MIXED)

    def test_rejects_bad_lengths(self) -> None:
        with self.assertRaises(ValueError):
            make_provisioning_hardware_seed(bytes(19), PARAMS)
        with self.assertRaises(ValueError):
            mix_provisioning_hardware_seed(bytes(79), PARAMS)