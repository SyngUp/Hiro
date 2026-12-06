import unittest

from hiro.auth.sap_core import (
    KeyMaterialParameters,
    KeyStreamState,
    decode_key_stream_byte,
    initial_state,
)
from hiro.auth.sap_signing import (
    assemble_signature,
    request_authenticator,
    request_digest,
    sign_request,
)


class KeyStreamTests(unittest.TestCase):
    def test_state_is_four_words(self) -> None:
        state = initial_state()
        self.assertIsInstance(state, KeyStreamState)
        for value in (state.first, state.second, state.third, state.fourth):
            self.assertTrue(0 <= value <= 0xFFFFFFFF)

    def test_stream_is_deterministic(self) -> None:
        first = decode_key_stream_byte(initial_state(), 0x42)
        second = decode_key_stream_byte(initial_state(), 0x42)
        self.assertEqual(first, second)
        self.assertEqual(first[0], (0x42 ^ initial_state().first) & 0xFF)

    def test_stream_advances(self) -> None:
        state = initial_state()
        _, next_state = decode_key_stream_byte(state, 1)
        self.assertNotEqual((state.first, state.second, state.third, state.fourth),
                            (next_state.first, next_state.second, next_state.third, next_state.fourth))


class SigningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = bytes(range(16))
        self.nonce = bytes(range(16, 32))
        self.blob = bytes(range(256)) * 2  # 512 bytes is not allowed
        self.blob = bytes(448)
        self.body = b'{"a":1}'

    def test_digest_covers_blob_then_body(self) -> None:
        import hashlib
        self.assertEqual(request_digest(self.blob, self.body),
                         hashlib.sha1(self.blob + self.body).digest())

    def test_rejects_wrong_blob_length(self) -> None:
        with self.assertRaises(ValueError):
            request_digest(b'\x00' * 512, self.body)

    def test_signature_layout(self) -> None:
        signature = sign_request(self.key, self.nonce, self.blob, self.body)
        self.assertEqual(signature[0], 2)
        self.assertEqual(signature[1:17], self.nonce)
        self.assertEqual(len(signature), 37 + len(self.blob))
        self.assertEqual(int.from_bytes(signature[33:37], 'big'), len(self.blob))
        self.assertEqual(signature[37:], self.blob)

    def test_authenticator_depends_on_body_and_nonce(self) -> None:
        first = request_authenticator(self.key, self.nonce, self.blob, self.body)
        self.assertEqual(len(first), 16)
        self.assertNotEqual(first, request_authenticator(self.key, self.nonce, self.blob, b'other'))
        other_nonce = bytes(16)
        self.assertNotEqual(first, request_authenticator(self.key, other_nonce, self.blob, self.body))

    def test_assemble_round_trips_fields(self) -> None:
        authenticator = bytes(16)
        built = assemble_signature(self.nonce, authenticator, self.blob)
        self.assertEqual(built[17:33], authenticator)