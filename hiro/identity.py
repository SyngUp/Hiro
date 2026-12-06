from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .errors import IdentityError

# wrapper uses 1469598103934665603 as the FNV-1a 64 offset basis, not the
# standard 14695981039346656037. Copying the value verbatim is required: a
# corrected basis yields a device identity nothing else in the ecosystem knows.
FNV1A64_OFFSET_BASIS = 1469598103934665603
FNV1A64_PRIME = 1099511628211
MASK64 = 0xFFFFFFFFFFFFFFFF

SEGMENT_LEN = 14
F1_LEN = 36
GUID_LEN = 111
ZERO_SEGMENT = '0' * SEGMENT_LEN

DEVICE_INFO_PREFIX = 'amp/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US'


def android_id_from_username(username: str) -> str:
    if not username:
        raise IdentityError('username must not be empty')
    h = FNV1A64_OFFSET_BASIS
    for byte in username.encode('utf-8'):
        h ^= byte
        h = (h * FNV1A64_PRIME) & MASK64
    return format(h, '016x')


def f4_from_android_id(android_id: str) -> str:
    return hashlib.sha1(android_id.encode('utf-8')).hexdigest()[-SEGMENT_LEN:]


def f1_from_android_id(android_id: str, f2: str = ZERO_SEGMENT) -> str:
    try:
        from kotone import build_guid
    except ImportError as error:
        raise IdentityError('kotone is required for GUID segment 1') from error
    guid = build_guid(android_id, f2=f2)
    return guid.split('.')[0]


def device_info(android_id: str, prefix: str = DEVICE_INFO_PREFIX) -> str:
    return prefix + '/' + android_id


@dataclass(frozen=True)
class DeviceIdentity:
    android_id: str
    guid: str
    device_id: str = ''
    origin: str = 'derived'

    @property
    def f1(self) -> str:
        return self.guid.split('.')[0]

    @property
    def f4(self) -> str:
        return self.guid.split('.')[3]

    @property
    def device_info(self) -> str:
        return device_info(self.android_id)

    @property
    def hardware_hash(self) -> bytes:
        return hardware_hash_from_android_id(self.android_id)

    def to_dict(self) -> dict:
        return {
            'android_id': self.android_id,
            'device_id': self.device_id,
            'guid': self.guid,
            'origin': self.origin,
            'device_info': self.device_info,
        }


def build_identity(android_id: str, f2: str = ZERO_SEGMENT, origin: str = 'derived') -> DeviceIdentity:
    android_id = android_id.strip()
    if len(android_id) != 16 or any(c not in '0123456789abcdef' for c in android_id):
        raise IdentityError('android_id must be 16 lowercase hex characters', value=android_id)
    if len(f2) != SEGMENT_LEN or '.' in f2:
        raise IdentityError('f2 must be 14 characters without a dot')
    f1 = f1_from_android_id(android_id, f2)
    if len(f1) != F1_LEN:
        raise IdentityError('GUID segment 1 has unexpected length', length=len(f1))
    device_id = device_id_from_android_id(android_id)
    guid = '.'.join([f1, f2, ZERO_SEGMENT, f4_from_android_id(android_id), ZERO_SEGMENT, ZERO_SEGMENT])
    if len(guid) != GUID_LEN:
        raise IdentityError('GUID must be 111 characters', length=len(guid))
    return DeviceIdentity(android_id=android_id, guid=guid, device_id=device_id, origin=origin)


def identity_from_username(username: str, f2: str = ZERO_SEGMENT) -> DeviceIdentity:
    return build_identity(android_id_from_username(username), f2=f2, origin='username')


STORE_GUID_LEN = 12


def store_guid_from_android_id(android_id: str) -> str:
    # The Android store protocol carries a 12-character hexadecimal GUID (six
    # bytes), which is a different value from the 111-character wrapper GUID.
    digest = hashlib.sha1(('hiro:store-guid:v1:' + android_id).encode('utf-8')).hexdigest()
    return digest[:STORE_GUID_LEN].upper()


DEVICE_ID_LEN = 36


def device_id_from_android_id(android_id: str) -> str:
    # The store control channel identifies the device with a 36-character
    # UUID-shaped string (32 hex digits with four dashes), not with the GUID.
    digest = hashlib.sha1(('hiro:device-id:v1:' + android_id).encode('utf-8')).hexdigest()[:32]
    return '-'.join([digest[0:8], digest[8:12], digest[12:16], digest[16:20], digest[20:32]])


def hardware_hash_from_android_id(android_id: str) -> bytes:
    if not android_id:
        raise IdentityError('android_id must not be empty')
    return hashlib.sha1(('hiro:hardware:v1:' + android_id).encode('utf-8')).digest()
