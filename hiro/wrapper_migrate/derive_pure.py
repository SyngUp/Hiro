"""Closed-form pure-Python key derivation for wrapper containers."""
from __future__ import annotations

_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)
_isb = bytearray(256)
for _i, _v in enumerate(_SBOX):
    _isb[_v] = _i
_ISBOX = bytes(_isb)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


_GM2 = bytes(_gmul(x, 2) for x in range(256))
_GM3 = bytes(_gmul(x, 3) for x in range(256))
_GM9 = bytes(_gmul(x, 9) for x in range(256))
_GMB = bytes(_gmul(x, 11) for x in range(256))
_GMD = bytes(_gmul(x, 13) for x in range(256))
_GME = bytes(_gmul(x, 14) for x in range(256))


def _shift_rows(s: list[int]) -> list[int]:
    return [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]


def _inv_shift_rows(s: list[int]) -> list[int]:
    return [
        s[0], s[13], s[10], s[7],
        s[4], s[1], s[14], s[11],
        s[8], s[5], s[2], s[15],
        s[12], s[9], s[6], s[3],
    ]


def _mix_cols(s: list[int]) -> list[int]:
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
        out[4 * c] = _GM2[a0] ^ _GM3[a1] ^ a2 ^ a3
        out[4 * c + 1] = a0 ^ _GM2[a1] ^ _GM3[a2] ^ a3
        out[4 * c + 2] = a0 ^ a1 ^ _GM2[a2] ^ _GM3[a3]
        out[4 * c + 3] = _GM3[a0] ^ a1 ^ a2 ^ _GM2[a3]
    return out


def _inv_mix_cols(s: list[int]) -> list[int]:
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
        out[4 * c] = _GME[a0] ^ _GMB[a1] ^ _GMD[a2] ^ _GM9[a3]
        out[4 * c + 1] = _GM9[a0] ^ _GME[a1] ^ _GMB[a2] ^ _GMD[a3]
        out[4 * c + 2] = _GMD[a0] ^ _GM9[a1] ^ _GME[a2] ^ _GMB[a3]
        out[4 * c + 3] = _GMB[a0] ^ _GMD[a1] ^ _GM9[a2] ^ _GME[a3]
    return out


def _aes_expand_key(key: bytes) -> list[list[int]]:
    w = list(key)
    rcon = 1
    for i in range(4, 44):
        t = w[4 * (i - 1) : 4 * i]
        if i % 4 == 0:
            t = [_SBOX[t[1]] ^ rcon, _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
            rcon = _xtime(rcon)
        p = w[4 * (i - 4) : 4 * (i - 3)]
        w.extend(p[j] ^ t[j] for j in range(4))
    return [w[16 * r : 16 * (r + 1)] for r in range(11)]


def _aes_dec_block(blk: bytes, rks: list[list[int]]) -> list[int]:
    s = [blk[i] ^ rks[10][i] for i in range(16)]
    for r in range(9, 0, -1):
        s = _inv_shift_rows(s)
        s = [_ISBOX[x] for x in s]
        rk = rks[r]
        s = [s[i] ^ rk[i] for i in range(16)]
        s = _inv_mix_cols(s)
    s = _inv_shift_rows(s)
    s = [_ISBOX[x] for x in s]
    rk0 = rks[0]
    return [s[i] ^ rk0[i] for i in range(16)]


_F_XFORM = [
    bytes.fromhex(
        "009c09c0b4165071c93fe6636c52a5e5bd3841336df6707c3751c79044ad8998"
        "663bff2fedb2c1fc272bd2da8b1c19a31ea61a11e1a1254668f9059ac8df0a32"
        "7da76e8c3507ef671401cdb9af7a215ee0157794cae9f276c3a949ce59d89f87"
        "f0f826175f404f2d4b3efe4cbfb399699dc27b7404d00656852375a8fd8fabae"
        "b0c4643cf736d91bbe9291f582f4c51fde4a47bcba0b8e8a4dc6ebe24ee81239"
        "9b78b51810dd72ecd6e429f10d08cb7eb6d10ccf02fa2a575a8620558465ea61"
        "9360d4d7ccacdb5dfb8853a4b76f8d3430796bd5e328ee5c9eb86a3aa245bb83"
        "5442f3e7a07f1d0e2cd3dc9580aa03b173245b224397318158622e3d0f139648"
    ),
    bytes.fromhex(
        "00d0a6bad1ac5e12b09af29b39dd107632503fa74d19ee0ef6935b754252d5ec"
        "6c7e7dcac156032053be3060d7a1dcf9ef7bc0df47351fd91d6b11683bb7b30f"
        "80f8c7857f6ebf778dd3f7e29840b1c890da295408af4ed4a3910cf4fa34e4f5"
        "17a8e133835c626f889e865feab4fceb8aa2b83821e59fed4a1bd66a78b23cde"
        "02bb8ee809a42f445579d22251186936fd31e748067aae64c29c15abf1ad8b61"
        "a0e9574994c6fbcb4b412ce31e672659b56de6c3bd0a04e074f0707324279d28"
        "5acda91a97bc2efe724c65db82925d3e468f2a2b4f873dcc8c96992da543c914"
        "2545c57184f3aa8923663a01377c588113b905ce630d0bffb6951cd8c40716cf"
    ),
    bytes.fromhex(
        "00d7e3b8c21e30e4bc25e6e519058552401d3d72e8716f6593f70af8b692c724"
        "fa9a491aa75a6739bb96c4f2579f0ef32bd64c0b1554079baffb55bd23beb0ea"
        "6199b2168e70aea983cf5b12e75e4f11ecc0c5781f7b8a2984b302bfc6627f48"
        "fe8f0d77a12d34cb4a0f7d3ef6f42ffc4e948cb469829d536ed01881d82e98c3"
        "3297ada291efdc885979aa37035f90149e7e31229c4bd11cff2ca4de6ae009f9"
        "7a6cf5176350088dedd9c8956001dbac4289ccbaa564ce43b50636ebfd4104cd"
        "6d3a518044281bddd4f0586687d546745c107c8babe2a675a8563fdf13730cb1"
        "68473b6bc938762145a0d386f1a3da4d5dd2c1b927e1e92a3c20b7333526caee"
    ),
    bytes.fromhex(
        "00f1ada41f5c82f9990d4094674d23b9a08889df3e77eda832bc41ff6af8ec02"
        "60db573c8f13d3fc9d1903b21238d7cf2f6646512a5684ae290f098bb678c810"
        "5b39a555d4dd7f6527d50c1506717d2220b747ba364fe8bff31c05e630818770"
        "ef75afceaaab634bdc86145e689f1a6195338dd6c476a7fa1d72ac6d91047ec7"
        "c579c91625f0d9b580cb85425f7a4ee597d058599b9ca983e27c8c50a631433f"
        "2890442dbb8a62f73798e0214abe115253b05ab46e480accee927bcd2cc0ca3b"
        "690ea3da6b26b3e32be774d8ea45b82464ebc6935d8e1e011773f5e13dfd359e"
        "4c181be9d1086cb1f2c33a2e0b49965434a1ded2f46ff6fefba2e4bd9a07c2c1"
    ),
]
_F_INV: list[bytes] = []
for _tbl in _F_XFORM:
    _inv = bytearray(256)
    for _i, _v in enumerate(_tbl):
        _inv[_v] = _i
    _F_INV.append(bytes(_inv))

_S2_RKS = [
    bytes.fromhex(h)
    for h in (
        "fd1b96454b0c9f15ec05a676823c7ea4",
        "b91603723ec7923e21fb1f3ce3962abd",
        "8f9c24bd49cdb256221910477fd6a2b4",
        "635a7ee1b36ea8de3d4c7d47b8d3c78c",
        "807f1359d2909012e2269c5ae0a57176",
        "ad168be9f767467068f041079ce569be",
        "1fea8e657a7b757bd938aa2b5ba260ef",
        "198210b203cd526e4a1edf9b57f27b52",
        "b525a259362501dcf9833df3b3428103",
    )
]
_EQ_RKS = [_inv_mix_cols(list(_S2_RKS[8 - _r])) for _r in range(9)]

_S1_IN_MAP = (10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5)
_S1_IN_XOR = bytes.fromhex("230c5cca24f4b4c3ff745a32430f4273")
_S1_RKS = [
    bytes.fromhex(h)
    for h in (
        "df7c6a6151b82b209176b0400c881f37",
        "db7269ffd7fa76c81bbcf29f4a04d9bf",
        "36841e917c80c72ea7f2aed17008d819",
        "dd97ab3fad9f732606e5c2c07a6505ee",
        "dd6a2555a70f20bb7a988b84d707f8a2",
        "c5bc946412bb6cc6182b3f5bbf241fe0",
        "f27bcb924d5fd47288e340169a582cd0",
        "5db6af4ec7ee839e980a3b2ad555ef58",
        "b0e62bec65b3c4b438056bfaffebe864",
    )
]
_S12_LINKS: tuple[tuple[tuple[int, ...], int], ...] = (
    ((8,), 196), ((9,), 67), ((10,), 54), ((11,), 131),
    ((0, 8, 12), 90), ((1, 9, 13), 40), ((2, 10, 14), 213), ((3, 11, 15), 154),
    ((0, 4, 12), 32), ((1, 5, 13), 199), ((2, 6, 14), 44), ((3, 7, 15), 104),
    ((4, 8, 12), 105), ((5, 9, 13), 184), ((6, 10, 14), 215), ((7, 11, 15), 207),
)
_OUT_LINKS: tuple[tuple[tuple[int, ...], int], ...] = (
    ((1, 5, 9), 87), ((0, 4, 8), 231), ((0, 8, 12), 42), ((2, 6, 10), 149),
    ((6, 10, 14), 252), ((3, 11, 15), 32), ((3, 7, 11), 75), ((4,), 112),
    ((2, 10, 14), 235), ((4, 8, 12), 215), ((5, 9, 13), 27), ((7,), 11),
    ((7, 11, 15), 241), ((5,), 108), ((6,), 168), ((1, 9, 13), 198),
)
_POS_TO_FROW = (1, 0, 0, 2, 2, 3, 3, 0, 2, 0, 1, 3, 3, 1, 2, 1)


def derive_ca60(cb80_2: bytes) -> bytes:
    """Derive the 16-byte ca60 transform key from cb80_2."""
    if len(cb80_2) != 16:
        raise ValueError("cb80_2 must be 16 bytes")
    s = [cb80_2[_S1_IN_MAP[i]] ^ _S1_IN_XOR[i] for i in range(16)]
    for rk in _S1_RKS:
        s = _mix_cols(_shift_rows([_SBOX[x] for x in s]))
        s = [s[i] ^ rk[i] for i in range(16)]
    s = _shift_rows([_SBOX[x] for x in s])
    s2: list[int] = []
    for used, c in _S12_LINKS:
        v = c
        for u in used:
            v ^= s[u]
        s2.append(v)
    for rk in _S2_RKS:
        s2 = _mix_cols(_shift_rows([_SBOX[x] for x in s2]))
        s2 = [s2[i] ^ rk[i] for i in range(16)]
    s2 = _shift_rows([_SBOX[x] for x in s2])
    out = bytearray(16)
    for p, (used, c) in enumerate(_OUT_LINKS):
        v = c
        for u in used:
            v ^= s2[u]
        out[p] = _F_INV[_POS_TO_FROW[p]][v]
    return bytes(out)


_derive_ca60 = derive_ca60
