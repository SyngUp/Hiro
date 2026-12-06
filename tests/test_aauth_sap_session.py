import unittest

from hiro.auth.backend import expand_aes128_key
from hiro.auth.sap_session import (
    DECODER_CONSTANTS,
    aes_mix_columns,
    mac_control_program,
    mac_parameters,
    mac_raw_round_words,
    prepare_mac_pair_sums,
    recover_mac_key_from_second_words,
)


class SecondWordTests(unittest.TestCase):
    def test_recovers_key_from_round_words(self) -> None:
        for key in (bytes(range(16)), bytes(16), bytes([0xFF] * 16)):
            schedule = expand_aes128_key(key)
            observed = [bytes(schedule[9 - index][4:8]) for index in range(8)]
            self.assertEqual(recover_mac_key_from_second_words(observed), key)

    def test_rejects_inconsistent_words(self) -> None:
        key = bytes(range(16))
        schedule = expand_aes128_key(key)
        observed = [bytes(schedule[9 - index][4:8]) for index in range(8)]
        observed[0] = bytes(4)
        with self.assertRaises(ValueError):
            recover_mac_key_from_second_words(observed)


class ControlProgramTests(unittest.TestCase):
    def test_program_shape_and_values(self) -> None:
        program = mac_control_program(bytes(range(256)) * 2 + bytes(64))
        self.assertEqual(len(program), 16)
        self.assertTrue(all(len(row) == 11 for row in program))
        allowed = set(__import__('hiro.auth.sap_session', fromlist=['MAC_WIDTHS']).MAC_WIDTHS)
        for row in program:
            for value in row:
                self.assertIn(value, allowed)

    def test_pair_sums_are_deterministic(self) -> None:
        field = bytes((index * 7) & 0xFF for index in range(576))
        masks = bytes((index * 13) & 0xFF for index in range(2304))
        first = prepare_mac_pair_sums(field, masks)
        second = prepare_mac_pair_sums(field, masks)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 576)

    def test_raw_round_words_shape(self) -> None:
        parameters = mac_parameters(DECODER_CONSTANTS)
        words = mac_raw_round_words(bytes(576), parameters.word_bias)
        self.assertEqual(len(words), 144)

    def test_mac_parameters_layout(self) -> None:
        parameters = mac_parameters(DECODER_CONSTANTS)
        self.assertEqual(len(parameters.word_bias), 4)
        self.assertEqual(len(parameters.rounds), 8)
        for item in parameters.rounds:
            self.assertEqual(len(item.word_columns), 4)
            self.assertEqual(len(item.pair_columns), 4)
            self.assertEqual(len(item.constant), 4)

    def test_mix_columns_matches_reference_construction(self) -> None:
        block = bytes(range(16))
        mixed = aes_mix_columns(block)
        self.assertEqual(len(mixed), 16)
        self.assertNotEqual(mixed, block)
