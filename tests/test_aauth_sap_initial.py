import unittest

import hashlib
import hmac as hmac_module

from tests._fixtures_auth import decode_initial_oaep
from hiro.auth.sap_initial import (
    assemble_initial_request,
    encode_initial_oaep,
    encrypt_initial_payload,
    hmac_sha1,
    mgf1_sha1,
    rsa_public,
)


class OaepTests(unittest.TestCase):
    def test_mgf1_matches_reference_construction(self) -> None:
        seed = bytes(range(20))
        expected = hashlib.sha1(seed + b'\x00\x00\x00\x00').digest() + hashlib.sha1(seed + b'\x00\x00\x00\x01').digest()
        self.assertEqual(mgf1_sha1(seed, 40), expected)

    def test_oaep_round_trip(self) -> None:
        message = bytes(range(36))
        seed = bytes(range(20))
        encoded = encode_initial_oaep(message, seed)
        self.assertEqual(len(encoded), 256)
        self.assertEqual(decode_initial_oaep(encoded), message)

    def test_oaep_rejects_oversize_message(self) -> None:
        with self.assertRaises(ValueError):
            encode_initial_oaep(bytes(215), bytes(20))


class PayloadTests(unittest.TestCase):
    def test_payload_is_three_blocks_and_starts_with_version(self) -> None:
        cipher = encrypt_initial_payload(bytes(16), bytes(16), bytes(11), bytes(16), bytes(16))
        self.assertEqual(len(cipher), 48)
        self.assertNotEqual(cipher, bytes(48))

    def test_payload_depends_on_device_type(self) -> None:
        first = encrypt_initial_payload(bytes(16), bytes(16), bytes(11), bytes(16), bytes(16), device_type=66)
        second = encrypt_initial_payload(bytes(16), bytes(16), bytes(11), bytes(16), bytes(16), device_type=67)
        self.assertNotEqual(first, second)

    def test_rejects_bad_padding_length(self) -> None:
        with self.assertRaises(ValueError):
            encrypt_initial_payload(bytes(16), bytes(16), bytes(10), bytes(16), bytes(16))


class PacketTests(unittest.TestCase):
    def test_packet_layout_and_mac(self) -> None:
        encrypted = bytes(range(48))
        packet = assemble_initial_request(bytes(8), bytes(256), bytes(16), encrypted, bytes(20))
        self.assertEqual(len(packet), 354)
        self.assertEqual(packet[0], 1)
        self.assertEqual(packet[1], 8)
        self.assertEqual(packet[285], 48)
        self.assertEqual(packet[286:334], encrypted)
        self.assertEqual(packet[334:354], hmac_module.new(bytes(20), encrypted, hashlib.sha1).digest())

    def test_hmac_matches_stdlib(self) -> None:
        key, message = b'key', b'message'
        self.assertEqual(hmac_sha1(key, message), hmac_module.new(key, message, hashlib.sha1).digest())

    def test_rsa_public_is_modular_exponentiation(self) -> None:
        modulus = (1 << 2047) + 1
        block = (1 << 100) + 7
        result = int.from_bytes(rsa_public(block.to_bytes(256, 'big'), modulus.to_bytes(256, 'big')), 'big')
        self.assertEqual(result, pow(block, 65537, modulus))
