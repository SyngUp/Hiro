from __future__ import annotations

from dataclasses import dataclass

from .adi_core import aes_block_decrypt
from .tables_gen import TABLES

MASK32 = 0xFFFFFFFF

INITIAL_KEY_STREAM = tuple(TABLES['sap/data/keys.hpp:initial_key_stream_state'])
KEY_MATERIAL_MASK = bytes(TABLES['sap/data/keys.hpp:key_material_mask'])


@dataclass(frozen=True)
class KeyStreamState:
    first: int
    second: int
    third: int
    fourth: int


COEFFICIENTS = tuple(TABLES['sap/data/keys.hpp:key_stream_coefficients'])


def decode_key_stream_byte(state: KeyStreamState, value: int):
    a, b, c, d = state.first, state.second, state.third, state.fourth
    mixed = (a + value * COEFFICIENTS[0] + COEFFICIENTS[1]) & MASK32
    reduced = (mixed ^ (mixed % 257)) & MASK32
    combined = (reduced + b - c) & MASK32
    feedback = ((combined ^ d) + COEFFICIENTS[2]) & MASK32
    first = ((b + feedback + c - (d ^ feedback)) ^ COEFFICIENTS[3]) & MASK32
    output = (value ^ a) & 0xFF
    return output, KeyStreamState(
        first=first,
        second=((b + feedback) ^ first) & MASK32,
        third=((c ^ feedback) - first) & MASK32,
        fourth=((d ^ feedback) - first) & MASK32,
    )


def initial_state() -> KeyStreamState:
    return KeyStreamState(*INITIAL_KEY_STREAM)


def unmask_key_material(data: bytes) -> bytes:
    if len(data) != 1248:
        raise ValueError('expected a 1248-byte SAP key-material block')
    mask = KEY_MATERIAL_MASK
    return bytes(byte ^ mask[index % len(mask)] for index, byte in enumerate(data))


@dataclass(frozen=True)
class KeyMaterialParameters:
    key: bytes
    iv: bytes
    input_mask: bytes
    output_mask: bytes


def decode_key_material_blocks(data: bytes, parameters: KeyMaterialParameters) -> bytes:
    if len(data) != 1248:
        raise ValueError('expected a 1248-byte SAP key-material block')
    state = initial_state()
    previous = parameters.iv
    out = bytearray(len(data))
    for offset in range(0, len(data), 16):
        ciphertext = bytearray(16)
        for byte in range(16):
            decoded = (data[offset + byte] ^ state.first) & 0xFF
            _, state = decode_key_stream_byte(state, decoded)
            ciphertext[byte] = decoded ^ parameters.input_mask[byte]
        plaintext = aes_block_decrypt(parameters.key, bytes(ciphertext))
        for byte in range(16):
            out[offset + byte] = plaintext[byte] ^ previous[byte] ^ parameters.output_mask[byte]
        previous = bytes(ciphertext)
    return bytes(out)


def decode_key_material(data: bytes, parameters: KeyMaterialParameters) -> bytes:
    unmasked = unmask_key_material(data)
    state = initial_state()
    staged = bytearray(len(unmasked))
    for index, byte in enumerate(unmasked):
        output, state = decode_key_stream_byte(state, byte)
        staged[index] = output
    return decode_key_material_blocks(bytes(staged), parameters)


@dataclass(frozen=True)
class KeyMaterialFields:
    small_fields: tuple
    large_fields: tuple
    final_field: bytes


def parse_key_material_fields(material: bytes, position_mask: bytes) -> KeyMaterialFields:
    if len(material) != 1248:
        raise ValueError('expected a 1248-byte SAP key-material block')
    offset = 0

    def read_byte() -> int:
        nonlocal offset
        value = material[offset] ^ position_mask[offset % 16]
        offset += 1
        return value

    def read_field(size: int) -> bytes:
        nonlocal offset
        length = 0
        for _ in range(4):
            length = (length << 8) | read_byte()
        if length != size:
            raise ValueError('unexpected SAP material field length %d' % length)
        value = bytes(read_byte() for _ in range(size))
        return value

    small = tuple(read_field(16) for _ in range(3))
    large = tuple(read_field(576) for _ in range(2))
    final = read_field(16)
    while offset < len(material):
        if read_byte() != 0:
            raise ValueError('SAP material tail is not zero padded')
    return KeyMaterialFields(small_fields=small, large_fields=large, final_field=final)