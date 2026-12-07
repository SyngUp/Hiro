"""Test-only auth helpers and encoders moved out of hiro.auth.* (R2-21/23/26/27/33/34)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from hiro.auth.adi_core import aes_block_decrypt, aes_block_encrypt
from hiro.auth.adi_state import StateBody
from hiro.auth.profile import DeviceProfile
from hiro.deprecated.srp import GENERATOR, GROUP_PRIME, encode_number, password_key, sha256
from hiro.auth.backend import _mix_columns, _shift_rows, _sub_bytes, add_round_key
from hiro.auth.state_file import STATE_BODY_OUTPUT_MASK, StateParameters, compute_state_file_tag, derive_state_file_body_key, derive_state_file_tag_key, state_parameters
from hiro.auth.state_import import STATE_NAME, load_state_directory, profile_from
from hiro.auth.sap_initial import mgf1_sha1


class SrpServer:
    """In-memory SRP-6a test-double server used to verify client exchanges offline."""

    # Test double mirroring the same formulas, used to check the client end to end.

    def __init__(self, username: str, password: str, salt: bytes, iterations: int, secret: bytes | None = None) -> None:
        self.username = username
        self.salt = salt
        self.iterations = iterations
        self.derived = password_key(password, salt, iterations)
        exponent = int.from_bytes(sha256(salt, sha256(b':', self.derived)), 'big')
        self.verifier = pow(GENERATOR, exponent, GROUP_PRIME)
        self.b = int.from_bytes(secret or os.urandom(32), 'big')
        encoded_modulus = encode_number(GROUP_PRIME)
        padded_generator = bytearray(len(encoded_modulus))
        padded_generator[-1] = GENERATOR
        self.multiplier = int.from_bytes(sha256(encoded_modulus, bytes(padded_generator)), 'big')
        self.public = (self.multiplier * self.verifier + pow(GENERATOR, self.b, GROUP_PRIME)) % GROUP_PRIME

    def public_bytes(self) -> bytes:
        """Return the big-endian encoded server ephemeral public key ``B``."""
        return encode_number(self.public)

    def finish(self, client_public: bytes) -> tuple:
        """Compute ``(M1, M2, session_key)`` given the client public value ``A``."""
        client = int.from_bytes(client_public, 'big')
        scrambling = int.from_bytes(sha256(encode_number(client), encode_number(self.public)), 'big')
        premaster = pow(client * pow(self.verifier, scrambling, GROUP_PRIME) % GROUP_PRIME, self.b, GROUP_PRIME)
        session_key = sha256(encode_number(premaster))
        encoded_modulus = encode_number(GROUP_PRIME)
        padded_generator = bytearray(len(encoded_modulus))
        padded_generator[-1] = GENERATOR
        mixed = bytes(a ^ b for a, b in zip(sha256(encoded_modulus), sha256(bytes(padded_generator))))
        username_hash = sha256(self.username.encode('utf-8'))
        client_proof = sha256(mixed, username_hash, self.salt, client_public, self.public_bytes(), session_key)
        server_proof = sha256(client_public, client_proof, session_key)
        return client_proof, server_proof, session_key


def encrypt_block(schedule, block: bytes) -> bytes:
    """Encrypt a single 16-byte block using a pre-expanded AES-128 key schedule."""
    state = add_round_key(list(block), schedule[0])
    for round_index in range(1, 10):
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _mix_columns(state)
        state = add_round_key(state, schedule[round_index])
    state = _sub_bytes(state)
    state = _shift_rows(state)
    state = add_round_key(state, schedule[10])
    return bytes(state)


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


def native_state_binding(profile_hash: int) -> int:
    """Compute the 32-bit native binding identifier for ``profile_hash``."""
    return (profile_hash + 0x6D50370C) & 0xFFFFFFFF


def import_store_profile(directory, name: str = STATE_NAME, *,
                         storefront: str = "143441-1,29") -> DeviceProfile:
    """Build a device profile from a reference store state directory."""
    identity, state = load_state_directory(directory, name, require_store=True)
    return profile_from(identity, state, storefront)


def import_device_profile(directory, name: str = STATE_NAME, *,
                          storefront: str = "143441-1,29") -> DeviceProfile:
    """Build a device profile from any reference state directory.

    GrandSlam (macOS/Android) directories carry the anisette inputs the login
    path needs, so they are accepted alongside store profiles.
    """
    identity, state = load_state_directory(directory, name)
    return profile_from(identity, state, storefront)


def decrypt_end_payload(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypt a 256-byte PTM payload ciphertext with AES-CBC under ``key`` and ``iv``."""
    if len(ciphertext) != 256:
        raise ValueError('expected a 256-byte PTM payload')
    previous = bytes(iv)
    out = bytearray(256)
    for offset in range(0, 256, 16):
        block = ciphertext[offset:offset + 16]
        plaintext = aes_block_decrypt(key, block)
        for index in range(16):
            out[offset + index] = plaintext[index] ^ previous[index]
        previous = block
    return bytes(out)


def decode_initial_oaep(encoded: bytes) -> bytes:
    """Decode a 256-byte RSA-OAEP-SHA1 block back to its message bytes."""
    # Local inverse used by the tests; the client only encodes.
    if len(encoded) != 256:
        raise ValueError('OAEP block must be 256 bytes')
    masked_seed = encoded[1:21]
    database = bytearray(encoded[21:])
    seed = bytes(a ^ b for a, b in zip(masked_seed, mgf1_sha1(bytes(database), 20)))
    db_mask = mgf1_sha1(seed, len(database))
    for index in range(len(database)):
        database[index] ^= db_mask[index]
    if database[0:20] != hashlib.sha1(b'').digest():
        raise ValueError('OAEP label hash mismatch')
    marker = database.find(1, 20)
    if marker < 0:
        raise ValueError('OAEP separator missing')
    return bytes(database[marker + 1:])
