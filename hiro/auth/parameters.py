from __future__ import annotations

from dataclasses import dataclass, field

from .tables_gen import TABLES


class Reader:
    # Mirrors the reference Reader: sequential reads over a decoded blob.

    def __init__(self, data):
        self.data = bytes(data)
        self.cursor = 0

    def byte(self) -> int:
        if self.cursor >= len(self.data):
            raise ValueError('truncated algorithm parameters')
        value = self.data[self.cursor]
        self.cursor += 1
        return value

    def word(self) -> int:
        value = 0
        for _ in range(4):
            value = (value << 8) | self.byte()
        return value

    def read(self, size: int) -> bytes:
        if size > len(self.data) - self.cursor:
            raise ValueError('truncated algorithm parameters')
        value = self.data[self.cursor:self.cursor + size]
        self.cursor += size
        return value


@dataclass(frozen=True)
class BodyKey:
    program_key: bytes
    input_whitening: bytes
    output_whitening: bytes


@dataclass(frozen=True)
class Schema:
    field_mask: bytes
    outer_tag: int
    record_tags: tuple


@dataclass(frozen=True)
class SeedCipher:
    key: bytes
    iv: bytes


@dataclass(frozen=True)
class LinearMap:
    basis: bytes

    def apply(self, value: int) -> int:
        result = 0
        for bit in range(8):
            if value & (1 << bit):
                result ^= self.basis[bit]
        return result


@dataclass(frozen=True)
class SecondaryCipher:
    key: bytes
    iv: bytes
    whitening: bytes
    output_maps: tuple


@dataclass(frozen=True)
class MixedKey:
    sources: tuple
    offsets: bytes
    mapped_sources: LinearMap


@dataclass(frozen=True)
class StateParameters:
    body_key: BodyKey
    schema: Schema
    seed_cipher: SeedCipher
    secondary_cipher: SecondaryCipher
    mixed_key: MixedKey


@dataclass(frozen=True)
class StoreParameters:
    body_key: BodyKey
    schema: Schema
    seed_cipher: SeedCipher
    secondary_cipher: SecondaryCipher


def _read_body_key(reader: Reader) -> BodyKey:
    return BodyKey(
        program_key=reader.read(16),
        input_whitening=reader.read(16),
        output_whitening=reader.read(16),
    )


def _read_schema(reader: Reader) -> Schema:
    field_mask = reader.read(16)
    outer_tag = reader.word()
    record_tags = tuple(reader.word() for _ in range(6))
    return Schema(field_mask=field_mask, outer_tag=outer_tag, record_tags=record_tags)


def _read_secondary_cipher(reader: Reader) -> SecondaryCipher:
    key = reader.read(16)
    iv = reader.read(16)
    whitening = reader.read(16)
    maps = tuple(LinearMap(basis=reader.read(8)) for _ in range(4))
    return SecondaryCipher(key=key, iv=iv, whitening=whitening, output_maps=maps)


def _read_state() -> StateParameters:
    reader = Reader(TABLES['adi/parameters.cpp:state_data'])
    body_key = _read_body_key(reader)
    schema = _read_schema(reader)
    seed_cipher = SeedCipher(key=reader.read(16), iv=reader.read(16))
    secondary = _read_secondary_cipher(reader)
    sources = tuple(tuple(reader.read(3)) for _ in range(16))
    offsets = reader.read(16)
    mapped = LinearMap(basis=reader.read(8))
    if reader.cursor != len(reader.data):
        raise ValueError('state parameters have %d unread bytes' % (len(reader.data) - reader.cursor))
    return StateParameters(
        body_key=body_key,
        schema=schema,
        seed_cipher=seed_cipher,
        secondary_cipher=secondary,
        mixed_key=MixedKey(sources=sources, offsets=offsets, mapped_sources=mapped),
    )


def _read_store(state: StateParameters) -> StoreParameters:
    reader = Reader(TABLES['adi/parameters.cpp:store_data'])
    secondary = _read_secondary_cipher(reader)
    if reader.cursor != len(reader.data):
        raise ValueError('store parameters have unread bytes')
    return StoreParameters(
        body_key=state.body_key,
        schema=state.schema,
        seed_cipher=state.seed_cipher,
        secondary_cipher=secondary,
    )


_STATE = None
_STORE = None


def state() -> StateParameters:
    global _STATE
    if _STATE is None:
        _STATE = _read_state()
    return _STATE


def store() -> StoreParameters:
    global _STORE
    if _STORE is None:
        _STORE = _read_store(state())
    return _STORE
