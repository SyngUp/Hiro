import unittest

from hiro.auth.provisioning_session import (
    make_selector_input,
    parse_end_parameters,
    parse_selector_source,
    parse_start_parameters,
    read_challenge_fields,
    take_selector_entropy,
    verify_challenge,
)


class ParameterTests(unittest.TestCase):
    def test_start_parameters_layout(self) -> None:
        value = parse_start_parameters()
        self.assertEqual(len(value.selector.key), 16)
        self.assertEqual(len(value.hardware), 272)
        self.assertEqual(len(value.spim.key), 16)
        self.assertEqual(len(value.response_key.input_matrix_codecs), 4)
        self.assertEqual(len(value.response_key.round_key_masks), 176)
        self.assertEqual(len(value.hash_suffix), 24)
        self.assertEqual(len(value.digest_key), 16)

    def test_selector_source_layout(self) -> None:
        key, iv = parse_selector_source()
        self.assertEqual(len(key), 16)
        self.assertEqual(len(iv), 16)

    def test_end_parameters_layout(self) -> None:
        value = parse_end_parameters()
        self.assertEqual(len(value.key_derivation_key), 16)
        self.assertEqual(len(value.authentication_key), 16)


class ChallengeTests(unittest.TestCase):
    def _challenge(self) -> bytes:
        data = bytearray(347)
        data[0:4] = (4).to_bytes(4, 'big')
        data[4:8] = (240).to_bytes(4, 'big')
        data[264:268] = (52).to_bytes(4, 'big')
        data[268:272] = (4).to_bytes(4, 'big')
        data[320:324] = (0xED9281D8).to_bytes(4, 'big')
        return bytes(data)

    def test_fields_extracted(self) -> None:
        fields = read_challenge_fields(self._challenge())
        self.assertEqual(len(fields.encrypted_material), 240)
        self.assertEqual(len(fields.encrypted_digest_parameter), 16)
        self.assertEqual(len(fields.echoed_server_field), 60)

    def test_bad_layout_rejected(self) -> None:
        with self.assertRaises(ValueError):
            read_challenge_fields(bytes(324))

    def test_challenge_verification_needs_matching_tag(self) -> None:
        challenge = self._challenge()
        self.assertFalse(verify_challenge(challenge, bytes(16)))
        self.assertFalse(verify_challenge(bytes(300), bytes(16)))


class SelectorTests(unittest.TestCase):
    def test_skips_zero_bytes(self) -> None:
        chosen = take_selector_entropy(bytes([0, 1, 0, 2]) + bytes(range(3, 33)))
        self.assertEqual(len(chosen), 32)
        self.assertNotIn(0, chosen)

    def test_rejects_insufficient_entropy(self) -> None:
        with self.assertRaises(ValueError):
            take_selector_entropy(bytes(31))

    def test_selector_input_is_masked(self) -> None:
        key = bytes(range(16))
        iv = bytes(range(16, 32))
        first = make_selector_input(bytes(range(1, 33)), key, iv, bytes(16))
        masked = make_selector_input(bytes(range(1, 33)), key, iv, bytes([0xFF] * 16))
        self.assertEqual(len(first), 32)
        self.assertNotEqual(first, masked)
