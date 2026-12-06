"""FairPlay Content Key Context (CKC) TLV parsing and key-unwrap helpers."""

from __future__ import annotations

from dataclasses import dataclass

from .crypto import be32, cbc_decrypt, ecb_decrypt, ecb_encrypt, read_be32, sha1
from .errors import CkcError

TAG_R1 = 0xEA74C4645D5EFEE9
TAG_ENCRYPTED_CK = 0x58B38165AF0E3D5A
TAG_DURATION_CK = 0x47ACF6A418CD091A
TAG_HDCP = 0x2E52F1530D8DDB4A

HEADER_LEN = 28
SLAB_HEADER_LEN = 16

KNOWN_SLABS = {
    'R1': TAG_R1,
    'EncryptedCK': TAG_ENCRYPTED_CK,
    'DurationCK': TAG_DURATION_CK,
    'HDCPEnforcement': TAG_HDCP,
}


@dataclass(frozen=True)
class CkcMessage:
    """Parsed CKC container header, outer IV, and encrypted payload bytes."""

    version: int
    reserved: int
    iv: bytes
    payload: bytes

    @property
    def payload_len(self) -> int:
        """Return the byte length of the encrypted CKC payload."""
        return len(self.payload)


@dataclass(frozen=True)
class Slab:
    """Single tag-length-value (TLV) block extracted from a decrypted CKC payload."""

    tag: int
    value: bytes
    total: int

    @property
    def name(self) -> str:
        """Return the known slab name for ``tag``, or its hexadecimal representation."""
        for name, code in KNOWN_SLABS.items():
            if code == self.tag:
                return name
        return hex(self.tag)


@dataclass(frozen=True)
class CkcKey:
    """Unwrapped FairPlay content key, IV, echoed R1 challenge, and parsed TLV slabs."""

    key: bytes
    iv: bytes
    r1: bytes
    slabs: tuple


def parse_ckc(data: bytes) -> CkcMessage:
    """Parse a binary CKC message into a ``CkcMessage``, raising ``CkcError`` if malformed."""
    data = bytes(data)
    if len(data) < HEADER_LEN:
        raise CkcError('CKC is shorter than its header', length=len(data))
    version = read_be32(data, 0)
    reserved = read_be32(data, 4)
    iv = data[8:24]
    payload_len = read_be32(data, 24)
    if payload_len % 16:
        raise CkcError('CKC payload is not 16-byte aligned', payload_len=payload_len)
    expected = HEADER_LEN + payload_len
    if len(data) != expected:
        raise CkcError('CKC length does not match its declared payload', declared=expected, actual=len(data))
    return CkcMessage(version=version, reserved=reserved, iv=iv, payload=data[HEADER_LEN:])


def parse_slabs(buffer: bytes) -> tuple:
    """Parse a decrypted CKC payload buffer into a tuple of ``Slab`` entries."""
    slabs = []
    offset = 0
    total_buffer = len(buffer)
    while offset < total_buffer:
        if total_buffer - offset < SLAB_HEADER_LEN:
            raise CkcError('truncated TLV header', offset=offset)
        tag = int.from_bytes(buffer[offset:offset + 8], 'big')
        total = read_be32(buffer, offset + 8)
        vlen = read_be32(buffer, offset + 12)
        if total % 16:
            raise CkcError('TLV total is not 16-byte aligned', tag=hex(tag), total=total)
        if vlen > total:
            raise CkcError('TLV value is longer than its block', tag=hex(tag), vlen=vlen, total=total)
        end = offset + SLAB_HEADER_LEN + total
        if end > total_buffer:
            raise CkcError('TLV overruns the buffer', tag=hex(tag), offset=offset)
        slabs.append(Slab(tag=tag, value=buffer[offset + SLAB_HEADER_LEN:offset + SLAB_HEADER_LEN + vlen], total=total))
        offset = end
    return tuple(slabs)


def ckc_wrap_key(r1: bytes, anti_replay_seed: bytes) -> bytes:
    """Derive the AES-CBC wrap key from ``r1`` and the 16-byte ``anti_replay_seed``."""
    # AES-ECB(SHA1(R1)[0:16], antiReplaySeed): the server derives the CBC key
    # from the seed the client put in the SPC, so the client can derive it too.
    if len(anti_replay_seed) != 16:
        raise CkcError('anti-replay seed must be 16 bytes', length=len(anti_replay_seed))
    if len(r1) == 0:
        raise CkcError('R1 is empty')
    return ecb_encrypt(sha1(r1)[:16], bytes(anti_replay_seed))


def unwrap_ckc(ckc: CkcMessage, *, r1: bytes, anti_replay_seed: bytes, sk: bytes) -> CkcKey:
    """Decrypt ``ckc`` using SPC session material and extract the content key and IV."""
    if len(sk) != 16:
        raise CkcError('session key must be 16 bytes', length=len(sk))
    wrap_key = ckc_wrap_key(r1, anti_replay_seed)
    plaintext = cbc_decrypt(wrap_key, ckc.iv, ckc.payload)
    slabs = parse_slabs(plaintext)

    by_tag = {slab.tag: slab for slab in slabs}
    if TAG_ENCRYPTED_CK not in by_tag:
        raise CkcError('CKC has no EncryptedCK block', tags=[hex(s.tag) for s in slabs])
    if TAG_R1 in by_tag and by_tag[TAG_R1].value != bytes(r1):
        raise CkcError('CKC R1 does not echo the SPC R1')

    encrypted = by_tag[TAG_ENCRYPTED_CK].value
    if len(encrypted) != 32:
        raise CkcError('EncryptedCK must hold a 16-byte IV and a 16-byte parcel', length=len(encrypted))
    content_iv = encrypted[0:16]
    content_key = ecb_decrypt(sk, encrypted[16:32])
    return CkcKey(key=content_key, iv=content_iv, r1=bytes(r1), slabs=slabs)


def build_ckc_for_test(*, r1: bytes, anti_replay_seed: bytes, sk: bytes, content_key: bytes, content_iv: bytes, iv_seed: bytes = b'0123456789abcdef') -> bytes:
    """Construct a synthetic binary CKC payload for offline unit tests."""
    # Server-side construction used only by tests: mirrors the reference
    # implementation so the client path can be checked without the network.
    if len(content_key) != 16 or len(content_iv) != 16 or len(iv_seed) != 16:
        raise CkcError('test CKC inputs must be 16 bytes each')
    encrypted_ck = bytes(content_iv) + ecb_encrypt(sk, bytes(content_key))
    payload = slab_bytes(TAG_R1, bytes(r1)) + slab_bytes(TAG_ENCRYPTED_CK, encrypted_ck)
    wrap_key = ckc_wrap_key(r1, anti_replay_seed)
    from .crypto import cbc_encrypt
    ciphertext = cbc_encrypt(wrap_key, iv_seed, payload)
    return be32(1) + be32(0) + iv_seed + be32(len(ciphertext)) + ciphertext


def slab_bytes(tag: int, value: bytes) -> bytes:
    """Encode a single 16-byte-padded CKC TLV slab for ``tag`` and ``value``."""
    total = ((len(value) // 16) + 1) * 16
    padding = b'\x00' * (total - len(value))
    return tag.to_bytes(8, 'big') + be32(total) + be32(len(value)) + value + padding
