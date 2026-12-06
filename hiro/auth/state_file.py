"""Bound ADI state file envelope, body serialization, encryption, and MAC verification."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from .adi_core import aes_block_encrypt, aes_block_decrypt
from .tables_gen import TABLES

STATE_DATA = bytes(TABLES['adi/parameters.cpp:state_data'])
STATE_BODY_OUTPUT_MASK = bytes(TABLES['adi/data/tables.hpp:state_body_output_mask'])
TAG_KEY_BASE = bytes(TABLES['adi/data/tables.hpp:state_file_tag_key_base_message'])


@dataclass(frozen=True)
class StateParameters:
    """Cryptographic parameters and record tags for bound ADI state files."""

    program_key: bytes
    input_whitening: bytes
    output_whitening: bytes
    field_mask: bytes
    outer_tag: int
    record_tags: tuple


def state_parameters() -> StateParameters:
    """Decode and return the static ``StateParameters`` descriptor."""
    if len(STATE_DATA) < 92:
        raise ValueError('state parameter blob is truncated')
    offset = 0

    def take(size: int) -> bytes:
        nonlocal offset
        value = STATE_DATA[offset:offset + size]
        offset += size
        return value

    program_key = take(16)
    input_whitening = take(16)
    output_whitening = take(16)
    field_mask = take(16)
    outer_tag = int.from_bytes(take(4), 'big')
    record_tags = tuple(int.from_bytes(take(4), 'big') for _ in range(6))
    return StateParameters(program_key, input_whitening, output_whitening,
                           field_mask, outer_tag, record_tags)


@dataclass(frozen=True)
class StateFileView:
    """Parsed envelope view of a bound ADI state file."""

    version: int
    prefix: bytes
    iv: bytes
    ciphertext: bytes
    authentication_tag: bytes


def parse_state_file(data: bytes) -> StateFileView:
    """Parse a raw bound ADI state file envelope into a ``StateFileView``."""
    minimum = 8 + 16 + 16 + 20
    if len(data) < minimum:
        raise ValueError('truncated ADI state file')
    version = int.from_bytes(data[0:4], 'big')
    if version not in (1, 3):
        raise ValueError('unsupported ADI state file version')
    prefix_size = int.from_bytes(data[4:8], 'big')
    if prefix_size > len(data) - minimum:
        raise ValueError('ADI state prefix exceeds the file boundary')
    iv_offset = 8 + prefix_size
    ciphertext_offset = iv_offset + 16
    tag_offset = len(data) - 20
    ciphertext_size = tag_offset - ciphertext_offset
    if ciphertext_size <= 0 or ciphertext_size % 16:
        raise ValueError('ADI ciphertext is not a complete sequence of blocks')
    return StateFileView(
        version=version,
        prefix=data[8:8 + prefix_size],
        iv=data[iv_offset:ciphertext_offset],
        ciphertext=data[ciphertext_offset:tag_offset],
        authentication_tag=data[tag_offset:],
    )


def _append_record(out: bytearray, tag: int, value: bytes) -> None:
    out += tag.to_bytes(4, 'big')
    out += len(value).to_bytes(4, 'big')
    out += value


def serialize_state_body(state, padding: bytes, parameters: StateParameters | None = None) -> bytes:
    """Serialize and mask a ``StateBody`` record block with explicit ``padding``."""
    parameters = parameters or state_parameters()
    secondary_size = len(state.secondary)
    store = state.profile == 0xFFFFFFFFFFFFFFFF and secondary_size == 272
    gsa = state.profile == 0xFFFFFFFFFFFFFFFE and secondary_size in (208, 384, 400)
    if not (store or gsa):
        raise ValueError('unsupported ADI profile or secondary size')
    area_size = 8 + 60 + secondary_size + 32 + 8 + 5 * 8 + (12 if state.option is not None else 0)
    unpadded = 12 + area_size
    if len(padding) != (16 - unpadded % 16) % 16:
        raise ValueError('incorrect ADI body padding length')
    out = bytearray()
    out += (1).to_bytes(4, 'big')
    out += parameters.outer_tag.to_bytes(4, 'big')
    out += area_size.to_bytes(4, 'big')
    out += parameters.record_tags[0].to_bytes(4, 'big')
    out += (8).to_bytes(4, 'big')
    out += state.profile.to_bytes(8, 'big')
    _append_record(out, parameters.record_tags[1], state.profile_data)
    _append_record(out, parameters.record_tags[2], state.secondary)
    _append_record(out, parameters.record_tags[3], state.encrypted_seed)
    if state.option is not None:
        out += parameters.record_tags[4].to_bytes(4, 'big')
        out += (4).to_bytes(4, 'big')
        out += int(state.option).to_bytes(4, 'big')
    _append_record(out, parameters.record_tags[5], state.extra_data)
    out += padding
    for index in range(len(out)):
        out[index] ^= parameters.field_mask[index % 16]
    return bytes(out)


def parse_state_body(encoded: bytes, parameters: StateParameters | None = None):
    """Unmask and parse a serialized ADI state body into a ``StateBody`` instance."""
    from .adi_state import StateBody
    parameters = parameters or state_parameters()
    if len(encoded) < 16 or len(encoded) % 16:
        raise ValueError('invalid ADI body alignment')
    data = bytearray(encoded[index] ^ parameters.field_mask[index % 16]
                     for index in range(len(encoded)))
    number = lambda offset: int.from_bytes(data[offset:offset + 4], 'big')
    if number(0) != 1 or number(4) != parameters.outer_tag:
        raise ValueError('unsupported ADI body header')
    area_size = number(8)
    if area_size > len(data) - 12 or len(data) - 12 - area_size > 15:
        raise ValueError('invalid ADI body record area')
    end = 12 + area_size
    cursor = 12
    profile = None
    fields = {}
    while cursor + 8 <= end:
        tag = number(cursor)
        size = number(cursor + 4)
        cursor += 8
        if cursor + size > end:
            raise ValueError('ADI record exceeds the body area')
        value = bytes(data[cursor:cursor + size])
        cursor += size
        if tag == parameters.record_tags[0] and size == 8:
            profile = int.from_bytes(value, 'big')
        else:
            fields[tag] = value
    tags = parameters.record_tags
    if profile is None:
        raise ValueError('missing or unsupported ADI body record')
    profile_data = fields.get(tags[1])
    secondary = fields.get(tags[2])
    encrypted_seed = fields.get(tags[3])
    extra = fields.get(tags[5])
    option = int.from_bytes(fields[tags[4]], 'big') if tags[4] in fields else None
    if profile_data is None or secondary is None or encrypted_seed is None or extra is None:
        raise ValueError('missing or unsupported ADI body record')
    return StateBody(profile=profile, profile_data=profile_data, secondary=secondary,
                     encrypted_seed=encrypted_seed, extra_data=extra, option=option)

def encode_state_file_body(body: bytes, key: bytes, iv: bytes) -> bytes:
    """Encrypt a block-aligned state body under ``key`` and ``iv``."""
    if not body or len(body) % 16:
        raise ValueError('state-file body must contain complete AES blocks')
    previous = bytes(iv)
    out = bytearray(len(body))
    for offset in range(0, len(body), 16):
        block = bytes(body[offset + index] ^ STATE_BODY_OUTPUT_MASK[index] ^ previous[index]
                      for index in range(16))
        previous = aes_block_encrypt(key, block)
        out[offset:offset + 16] = previous
    return bytes(out)


def decode_state_file_body(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypt a block-aligned state body ciphertext under ``key`` and ``iv``."""
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError('state-file body must contain complete AES blocks')
    previous = bytes(iv)
    out = bytearray(len(ciphertext))
    for offset in range(0, len(ciphertext), 16):
        block = ciphertext[offset:offset + 16]
        plain = aes_block_decrypt(key, block)
        for index in range(16):
            out[offset + index] = plain[index] ^ previous[index] ^ STATE_BODY_OUTPUT_MASK[index]
        previous = block
    return bytes(out)


def compute_state_file_tag(data: bytes, key: bytes) -> bytes:
    """Compute the 20-byte authentication tag for a state file envelope."""
    digest = hashlib.sha1(data[4:-20]).digest()
    return aes_block_encrypt(key, digest[:16]) + digest[16:20]


def verify_state_file_tag(data: bytes, key: bytes) -> bool:
    """Verify the trailing 20-byte authentication tag of ``data`` against ``key``."""
    view = parse_state_file(data)
    expected = compute_state_file_tag(data, key)
    return all(expected[index] == view.authentication_tag[index] for index in range(20))


def derive_state_file_tag_key(digest: bytes) -> bytes:
    """Derive the 16-byte tag authentication key from a 16-byte first-stage digest."""
    if len(digest) != 16:
        raise ValueError('first-stage digest must be 16 bytes')
    message = bytearray(TAG_KEY_BASE)
    for index in range(16):
        message[16 + index] ^= digest[index]
    return hashlib.md5(bytes(message)).digest()


def derive_state_file_body_key(digest: bytes, parameters: StateParameters | None = None) -> bytes:
    """Derive the 16-byte state-body AES key from a 16-byte first-stage digest."""
    parameters = parameters or state_parameters()
    if len(digest) != 16:
        raise ValueError('first-stage digest must be 16 bytes')
    block = bytes(digest[index] ^ parameters.input_whitening[index] for index in range(16))
    key = aes_block_encrypt(parameters.program_key, block)
    return bytes(key[index] ^ parameters.output_whitening[index] for index in range(16))


def encode_bound_state_file(digest: bytes, body: bytes, version: int, prefix: bytes, iv: bytes,
                            parameters: StateParameters | None = None) -> bytes:
    """Encrypt, frame, and authenticate a complete bound ADI state file."""
    parameters = parameters or state_parameters()
    if version not in (1, 3):
        raise ValueError('unsupported ADI state file version')
    body_key = derive_state_file_body_key(digest, parameters)
    ciphertext = encode_state_file_body(body, body_key, iv)
    out = bytearray()
    out += version.to_bytes(4, 'big')
    out += len(prefix).to_bytes(4, 'big')
    out += prefix
    out += iv
    out += ciphertext
    out += bytes(20)
    tag = compute_state_file_tag(bytes(out), derive_state_file_tag_key(digest))
    out[-20:] = tag
    return bytes(out)


def decode_bound_state_file(digest: bytes, data: bytes, parameters: StateParameters | None = None) -> bytes:
    """Authenticate and decrypt a bound ADI state file using ``digest``."""
    parameters = parameters or state_parameters()
    view = parse_state_file(data)
    if not verify_state_file_tag(data, derive_state_file_tag_key(digest)):
        raise ValueError('ADI state-file authentication failed')
    body_key = derive_state_file_body_key(digest, parameters)
    return decode_state_file_body(view.ciphertext, body_key, view.iv)


def state_file_profile_hash(name: str) -> int | None:
    """Extract the 32-bit profile hash from an ``adi-<hex>.pb`` filename, or ``None`` for ``adi.pb``."""
    if name == 'adi.pb':
        return None
    if len(name) != 15 or not name.startswith('adi-') or not name.endswith('.pb'):
        raise ValueError('invalid ADI state-file name')
    return int(name[4:12], 16)


def native_state_binding(profile_hash: int) -> int:
    """Compute the 32-bit native binding identifier for ``profile_hash``."""
    return (profile_hash + 0x6D50370C) & 0xFFFFFFFF