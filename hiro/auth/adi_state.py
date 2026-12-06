from __future__ import annotations

from dataclasses import dataclass

from .adi_core import aes_block_decrypt
from .parameters import state as state_parameters

PROFILE_STORE = 0xFFFFFFFFFFFFFFFF
PROFILE_GRANDSLAM = 0xFFFFFFFFFFFFFFFE


@dataclass(frozen=True)
class StateBody:
    # Mirrors the reference state body, but Hiro persists it as JSON instead of
    # the hardware-bound adi.pb envelope: nothing on the wire depends on that
    # container, so its key derivation and file format are not needed.
    profile: int
    profile_data: bytes
    secondary: bytes
    encrypted_seed: bytes
    extra_data: bytes
    option: int | None = None

    def validate(self) -> None:
        if self.profile == PROFILE_STORE:
            if len(self.secondary) != 272:
                raise ValueError('store profiles carry a 272-byte secondary block')
        elif self.profile == PROFILE_GRANDSLAM:
            if len(self.secondary) not in (208, 384, 400):
                raise ValueError('grandslam profiles carry 208, 384 or 400 bytes')
        else:
            raise ValueError('unsupported ADI profile identifier')
        if len(self.profile_data) != 60:
            raise ValueError('profile data must be 60 bytes')
        if len(self.encrypted_seed) != 32:
            raise ValueError('encrypted seed must be 32 bytes')
        if len(self.extra_data) != 8:
            raise ValueError('extra data must be 8 bytes')

    def seed(self) -> bytes:
        parameters = state_parameters().seed_cipher
        return decode_state_seed(self.encrypted_seed, parameters.key, parameters.iv)

    def to_dict(self) -> dict:
        return {
            'profile': self.profile,
            'profile_data': self.profile_data.hex(),
            'secondary': self.secondary.hex(),
            'encrypted_seed': self.encrypted_seed.hex(),
            'extra_data': self.extra_data.hex(),
            'option': self.option,
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'StateBody':
        body = cls(
            profile=int(data['profile']),
            profile_data=bytes.fromhex(data['profile_data']),
            secondary=bytes.fromhex(data['secondary']),
            encrypted_seed=bytes.fromhex(data['encrypted_seed']),
            extra_data=bytes.fromhex(data['extra_data']),
            option=data.get('option'),
        )
        body.validate()
        return body


def decode_state_seed(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(ciphertext) != 32:
        raise ValueError('encrypted seed must be 32 bytes')
    previous = bytes(iv)
    out = bytearray(32)
    for offset in range(0, 32, 16):
        block = ciphertext[offset:offset + 16]
        plaintext = aes_block_decrypt(key, block)
        for index in range(16):
            out[offset + index] = plaintext[index] ^ previous[index]
        previous = block
    return bytes(out)
