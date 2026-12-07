import unittest

import hashlib

from hiro.auth.adi_core import aes_block_encrypt
from hiro.auth.backend import expand_aes128_key
from tests._fixtures_auth import decrypt_end_payload
from hiro.auth.provisioning import (
    MatrixCodec,
    MatrixColumn,
    ResponseKeyParameters,
    SpimParameters,
    compute_end_packet_tag,
    decode_spim_material,
    derive_end_payload_key,
    has_end_packet_format,
    invert_provisioning_byte_map,
    verify_end_packet,
    EndParameters,
    PTM_MARKER,
)

IDENTITY = bytes(1 << bit for bit in range(8))


class MapTests(unittest.TestCase):
    def test_identity_inverts_to_itself(self) -> None:
        self.assertEqual(invert_provisioning_byte_map(IDENTITY), IDENTITY)

    def test_inverse_composes_to_identity(self) -> None:
        basis = bytes([0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A, 0x2F])
        inverse = invert_provisioning_byte_map(basis)
        for value in range(256):
            self.assertEqual(
                __import__('hiro.auth.provisioning', fromlist=['apply_linear']).apply_linear(
                    inverse, __import__('hiro.auth.provisioning', fromlist=['apply_linear']).apply_linear(basis, value)
                ),
                value,
            )

    def test_singular_map_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            invert_provisioning_byte_map(bytes(8))


class RoundKeyTests(unittest.TestCase):
    def _parameters(self, key: bytes) -> ResponseKeyParameters:
        codecs = tuple(
            MatrixCodec(offset=0, basis_offset=IDENTITY,
                        columns=tuple(MatrixColumn(source_byte=index, row_mask=0, column_map=IDENTITY)
                                      for index in range(8)))
            for _ in range(4)
        )
        return ResponseKeyParameters(
            input_matrix_codecs=codecs,
            encoded_key_maps=(IDENTITY,) * 4,
            decoded_key_maps=(IDENTITY,) * 4,
            round_key_masks=bytes(176),
        )

    def test_round_keys_are_validated(self) -> None:
        from hiro.auth.provisioning import decode_response_round_keys
        key = bytes(range(16))
        schedule = expand_aes128_key(key)
        material = bytearray(240)
        for position in range(176):
            material[position] = schedule[position // 16][position % 16]
        material[176:240] = bytes(64)
        decoded = decode_response_round_keys(bytes(material), self._parameters(key))
        self.assertEqual(decoded[0], key)
        self.assertEqual(decoded[10], bytes(schedule[10]))

    def test_rejects_non_schedule(self) -> None:
        from hiro.auth.provisioning import decode_response_round_keys
        material = bytes(range(240))
        with self.assertRaises(ValueError):
            decode_response_round_keys(material, self._parameters(bytes(16)))


class PacketTests(unittest.TestCase):
    def _packet(self, key: bytes) -> bytes:
        size = 311
        packet = bytearray(size)
        packet[0:4] = (4).to_bytes(4, 'big')
        packet[20:24] = (size - 55).to_bytes(4, 'big')
        packet[size - 31:size - 27] = PTM_MARKER.to_bytes(4, 'big')
        for index in range(24, size - 31):
            packet[index] = (index * 7) & 0xFF
        tag = compute_end_packet_tag(bytes(packet), key)
        packet[size - 27:size - 27 + len(tag)] = tag
        return bytes(packet)

    def test_framing_and_tag(self) -> None:
        key = bytes(range(16))
        packet = self._packet(key)
        self.assertTrue(has_end_packet_format(packet))
        self.assertTrue(verify_end_packet(packet, key))
        self.assertFalse(verify_end_packet(packet, bytes(16)))

    def test_bad_length_rejected(self) -> None:
        self.assertFalse(has_end_packet_format(bytes(300)))

    def test_end_payload_round_trip(self) -> None:
        key = bytes(range(16))
        iv = bytes(range(16, 32))
        plaintext = bytes(range(256))
        ciphertext = bytearray(256)
        previous = iv
        for offset in range(0, 256, 16):
            block = bytes(x ^ y for x, y in zip(plaintext[offset:offset + 16], previous))
            previous = aes_block_encrypt(key, block)
            ciphertext[offset:offset + 16] = previous
        self.assertEqual(decrypt_end_payload(bytes(ciphertext), key, iv), plaintext)

    def test_spim_material_round_trip(self) -> None:
        key = bytes(range(16))
        iv = bytes(range(16, 32))
        plaintext = bytes((index * 3) & 0xFF for index in range(240))
        ciphertext = bytearray(240)
        previous = iv
        for offset in range(0, 240, 16):
            block = bytes(x ^ y for x, y in zip(plaintext[offset:offset + 16], previous))
            previous = aes_block_encrypt(key, block)
            ciphertext[offset:offset + 16] = previous
        self.assertEqual(decode_spim_material(bytes(ciphertext), SpimParameters(key, iv)), plaintext)
