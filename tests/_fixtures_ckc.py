"""Test-only CKC synthesis fixtures moved out of hiro.ckc (R1-005)."""
from __future__ import annotations

import contextlib
import functools
from unittest import mock

from hiro.ckc import TAG_ENCRYPTED_CK, TAG_R1, ckc_wrap_key
from hiro.crypto import be32, ecb_encrypt
from hiro.errors import CkcError


def build_ckc_for_test(*, r1: bytes, anti_replay_seed: bytes, sk: bytes, content_key: bytes, content_iv: bytes, iv_seed: bytes = b'0123456789abcdef') -> bytes:
    """Construct a synthetic binary CKC payload for offline unit tests."""
    # Server-side construction used only by tests: mirrors the reference
    # implementation so the client path can be checked without the network.
    if len(content_key) != 16 or len(content_iv) != 16 or len(iv_seed) != 16:
        raise CkcError('test CKC inputs must be 16 bytes each')
    encrypted_ck = bytes(content_iv) + ecb_encrypt(sk, bytes(content_key))
    payload = slab_bytes(TAG_R1, bytes(r1)) + slab_bytes(TAG_ENCRYPTED_CK, encrypted_ck)
    wrap_key = ckc_wrap_key(r1, anti_replay_seed)
    from hiro.crypto import cbc_encrypt
    ciphertext = cbc_encrypt(wrap_key, iv_seed, payload)
    return be32(1) + be32(0) + iv_seed + be32(len(ciphertext)) + ciphertext


def slab_bytes(tag: int, value: bytes) -> bytes:
    """Encode a single 16-byte-padded CKC TLV slab for ``tag`` and ``value``."""
    total = ((len(value) // 16) + 1) * 16
    padding = b'\x00' * (total - len(value))
    return tag.to_bytes(8, 'big') + be32(total) + be32(len(value)) + value + padding


@contextlib.contextmanager
def fixed_spc_rng(spck: bytes | None = None, seed: int | None = None):
    """Inject deterministic spck/seed into hiro.spc.build_spc for offline tests (R1-034/039)."""
    from hiro import spc as spc_mod
    real_build_spc = spc_mod.build_spc

    def _wrapped(*args, **kwargs):
        if spck is not None and kwargs.get("spck") is None:
            kwargs["spck"] = spck
        if seed is not None and kwargs.get("seed") is None:
            kwargs["seed"] = seed
        return real_build_spc(*args, **kwargs)

    with mock.patch.object(spc_mod, "build_spc", side_effect=_wrapped):
        yield


def with_fixed_spc(spck: bytes | None = None, seed: int | None = None):
    """Method decorator wrapping a test in fixed_spc_rng(spck, seed)."""
    def _decorator(fn):
        @functools.wraps(fn)
        def _inner(*args, **kwargs):
            with fixed_spc_rng(spck=spck, seed=seed):
                return fn(*args, **kwargs)
        return _inner
    return _decorator
