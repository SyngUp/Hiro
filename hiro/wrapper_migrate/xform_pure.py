"""Closed-form pure-Python ciphertext transform for wrapper containers."""
from __future__ import annotations

from .derive_pure import (
    _EQ_RKS,
    _F_XFORM,
    _ISBOX,
    _aes_dec_block,
    _aes_expand_key,
    _inv_mix_cols,
    _inv_shift_rows,
)

_R0_ZERO = bytes.fromhex("8db1bfda706ca80b1a8a829abdfdd660")
_R0_DEPS = (
    (2, 7, 9), (10, 13, 15), (4, 8, 14), (5, 11, 12),
    (7,), (13,), (14,), (11,),
    (1, 2, 9), (0, 10, 15), (3, 4, 8), (5, 6, 12),
    (1, 2, 7), (0, 13, 15), (3, 8, 14), (5, 6, 11),
)
_K_FINAL_XOR = bytes.fromhex("68799d3eb4732f993c9089f7d6a1458c")
_MASK_OUT = bytes.fromhex("b23b2c23f9306504e7ac16d0d1ccd9e0")


def _derive_aes_key(ca60: bytes) -> bytes:
    s = [0] * 16
    for i in range(16):
        v = _R0_ZERO[i]
        ft = _F_XFORM[i & 3]
        for p in _R0_DEPS[i]:
            v ^= ft[ca60[p]]
        s[i] = v
    for rk in _EQ_RKS:
        s = _inv_mix_cols(_inv_shift_rows([_ISBOX[x] for x in s]))
        s = [s[i] ^ rk[i] for i in range(16)]
    s = _inv_shift_rows([_ISBOX[x] for x in s])
    u = [[s[4 * c + r] for r in (2, 3, 0, 1)] for c in range(4)]
    w = (
        u[0],
        [u[1][j] ^ u[2][j] ^ u[3][j] for j in range(4)],
        [u[0][j] ^ u[2][j] ^ u[3][j] for j in range(4)],
        [u[0][j] ^ u[1][j] ^ u[2][j] for j in range(4)],
    )
    return bytes(w[c][j] ^ _K_FINAL_XOR[4 * c + j] for c in range(4) for j in range(4))


def xform_ct(ca60: bytes, iv: bytes, ct: bytes) -> bytes:
    """Decrypt and mask wrapper container ciphertext blocks."""
    if len(ca60) != 16 or len(iv) != 16 or not ct or len(ct) % 16:
        raise ValueError("invalid ca60/iv/ct length")
    rks = _aes_expand_key(_derive_aes_key(ca60))
    out = bytearray(len(ct))
    prev = iv
    for off in range(0, len(ct), 16):
        blk = ct[off : off + 16]
        dec = _aes_dec_block(blk, rks)
        for j in range(16):
            out[off + j] = dec[j] ^ prev[j] ^ _MASK_OUT[j]
        prev = blk
    return bytes(out)
