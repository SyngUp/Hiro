from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Iterable

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK = 16


def require_key(key: bytes) -> bytes:
    key = bytes(key)
    if len(key) not in (16, 24, 32):
        raise ValueError('AES key must be 16/24/32 bytes, got ' + str(len(key)))
    return key


def ecb_encrypt(key: bytes, data: bytes) -> bytes:
    key = require_key(key)
    if len(data) % BLOCK:
        raise ValueError('ECB data must be a multiple of 16 bytes')
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(data) + enc.finalize()


def ecb_decrypt(key: bytes, data: bytes) -> bytes:
    key = require_key(key)
    if len(data) % BLOCK:
        raise ValueError('ECB data must be a multiple of 16 bytes')
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return dec.update(data) + dec.finalize()


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    key = require_key(key)
    if len(iv) != BLOCK:
        raise ValueError('IV must be 16 bytes')
    if len(data) % BLOCK:
        raise ValueError('CBC data must be a multiple of 16 bytes')
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    key = require_key(key)
    if len(iv) != BLOCK:
        raise ValueError('IV must be 16 bytes')
    if len(data) % BLOCK:
        raise ValueError('CBC data must be a multiple of 16 bytes')
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def cbc_encrypt_blockwise(key: bytes, iv: bytes, blocks: Iterable[bytes]) -> bytes:
    # SAMPLE-AES (cbcs): each 16-byte block restarts the chain under the same IV.
    key = require_key(key)
    if len(iv) != BLOCK:
        raise ValueError('IV must be 16 bytes')
    out = bytearray()
    for block in blocks:
        if len(block) != BLOCK:
            raise ValueError('blockwise CBC requires 16-byte blocks')
        out += cbc_encrypt(key, iv, block)
    return bytes(out)


def cbc_decrypt_blockwise(key: bytes, iv: bytes, blocks: Iterable[bytes]) -> bytes:
    key = require_key(key)
    if len(iv) != BLOCK:
        raise ValueError('IV must be 16 bytes')
    out = bytearray()
    for block in blocks:
        if len(block) != BLOCK:
            raise ValueError('blockwise CBC requires 16-byte blocks')
        out += cbc_decrypt(key, iv, block)
    return bytes(out)


def sha1(data: bytes) -> bytes:
    return hashlib.sha1(data).digest()


def sha1_hex(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def b64decode(text: str) -> bytes:
    return base64.b64decode(text + '=' * (-len(text) % 4))


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def be32(value: int) -> bytes:
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError('value does not fit in u32')
    return value.to_bytes(4, 'big')


def read_be32(data: bytes, offset: int = 0) -> int:
    return int.from_bytes(data[offset:offset + 4], 'big')
