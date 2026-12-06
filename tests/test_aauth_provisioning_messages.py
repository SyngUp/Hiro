import unittest

import hashlib

from hiro.auth.provisioning_messages import (
    BodyEntropy,
    CipherParameters,
    assemble_cpim,
    encrypt_input,
    encrypt_response_body,
    make_body,
    make_payload,
    payload_digest,
)


class BodyTests(unittest.TestCase):
    def _entropy(self) -> BodyEntropy:
        return BodyEntropy(session_random=bytes(range(32)), first_nonce=bytes(range(20)),
                           second_nonce=bytes(range(20)), padding=bytes(12))

    def test_body_layout(self) -> None:
        body = make_body(bytes(range(32)), bytes(range(20)), self._entropy(), 123456789, 1700000000)
        self.assertEqual(len(body), 160)
        self.assertEqual(int.from_bytes(body[0:4], 'big'), 32)
        self.assertEqual(int.from_bytes(body[36:40], 'big'), 32)
        self.assertEqual(int.from_bytes(body[132:140], 'big'), 123456789)
        self.assertEqual(int.from_bytes(body[140:144], 'big'), 1700000000)
        self.assertEqual(int.from_bytes(body[144:148], 'big'), 2)

    def test_body_rejects_bad_entropy(self) -> None:
        with self.assertRaises(ValueError):
            make_body(bytes(32), bytes(20), BodyEntropy(bytes(31), bytes(20), bytes(20), bytes(12)), 1, 2)


class CipherTests(unittest.TestCase):
    def test_encrypt_input_is_deterministic_and_masked(self) -> None:
        parameters = CipherParameters(key=bytes(range(16)), iv=bytes(range(16, 32)),
                                      input_mask=bytes(range(16)))
        first = encrypt_input(bytes(32), parameters)
        self.assertEqual(len(first), 32)
        self.assertEqual(first, encrypt_input(bytes(32), parameters))
        self.assertNotEqual(first, bytes(32))

    def test_cpim_layout(self) -> None:
        packet = assemble_cpim(bytes(range(16)), bytes(range(192)), bytes(range(60)))
        self.assertEqual(len(packet), 276)
        self.assertEqual(packet[3], 5)
        self.assertEqual(packet[4:20], bytes(range(16)))
        self.assertEqual(packet[23], 160)
        self.assertEqual(packet[216:276], bytes(range(60)))

    def test_payload_digest_and_length(self) -> None:
        ciphertext = bytes(range(160))
        parameter = bytes(16)
        suffix = bytes(24)
        self.assertEqual(payload_digest(ciphertext, parameter, suffix),
                         hashlib.sha256(ciphertext + parameter + suffix).digest())
        self.assertEqual(len(make_payload(ciphertext, parameter, suffix)), 192)

    def test_response_body_round_trip(self) -> None:
        from hiro.auth.adi_core import aes_block_decrypt
        key = bytes(range(16))
        nonce = bytes(range(16, 32))
        plaintext = bytes((index * 5) & 0xFF for index in range(160))
        ciphertext = encrypt_response_body(plaintext, key, nonce)
        previous = bytes(nonce)
        out = bytearray(160)
        for offset in range(0, 160, 16):
            block = ciphertext[offset:offset + 16]
            decoded = aes_block_decrypt(key, block)
            for index in range(16):
                out[offset + index] = decoded[index] ^ previous[index]
            previous = block
        self.assertEqual(bytes(out), plaintext)
