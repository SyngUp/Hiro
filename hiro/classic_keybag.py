"""Pure-Python Classic subKeyBag import and account-field derivation.

Decrypts a ``00080009`` subscription key bag using the per-session sbsync
plaintext and account identifiers via pure-Python lifted implementations of
the ``x16``, ``439570``, and ``408230`` transforms, then decodes its h3
account fields (``x16``, ``C384``) via ``classic_sids``. Runtime dependencies
are standard-library only; no native library, external sample, or
expected-output file is read.
"""
from __future__ import annotations

import hashlib as _hashlib
import hmac as _hmac
import struct as _struct

from . import classic_sids as _cs

_U32X4 = _struct.Struct(">4I")
_Table256 = tuple[int, ...]

_S_TAIL = bytes.fromhex(
    "615cc31cf832af9782204a861270fb4191eda0c670975ffb28227731b5e4bc1bc9"
    "36973677ebd308e097c67fa5f50f568c670207c25857b9c12ab41840e6fb0b95d2"
    "c0507770da815eec390268d98bd9a9af22ac1bee23278ab87a407d318a65ae1eb3"
    "bce6299e116bb7753bd9d07d649b33a187fb51ff90fa8e26af98cf4de5b0d68e74"
    "93216b7ac7e8af521d691b580f6dec24f1ee0e6208910772bc2a706f5e60eedafa"
    "4c1561263e5e2a981df9e0a72b7bfe6213b19a7e66ebf7393c20c434d39aa36e82"
    "074a9cadbe0caa5cc612"
)
_PRE_PLAIN0 = bytes.fromhex("afe76991af30cd893ce46add020ab49d")
_CONST16 = bytes.fromhex("14f408180c0470103c14080804043030")
_MASK32 = bytes.fromhex(
    "4ba81b2fd060b67e6bd73371c80e4184d71d0e74b13137b9c2830b83059539c0"
)
_INR_MASK = bytes.fromhex("0ae1c833b15d1936fd275f400358b352")
_X_IV = bytes.fromhex("d7a0ee73c681f9612df6e0bafd555f6f")
_H2_MAC_KEY = bytes.fromhex("6e4f51c73e54d5566dc1db5dd913cd5f")


def _D(data: bytes | bytearray) -> bytes:
    """Apply the affine decode transform used by the stack table."""
    return bytes((0xA7 * value + 0x12) & 0xFF for value in data)


def _E(data: bytes | bytearray) -> bytes:
    """Apply the affine encode transform used by the stack table."""
    return bytes((0x17 * value + 0x62) & 0xFF for value in data)


# =============================================================================
# Shared AES-128 Tables (computed once at import time from GF(2^8))
# =============================================================================

_RCON = (
    0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
    0x20000000, 0x40000000, 0x80000000, 0x1B000000, 0x36000000,
)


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


def _init_aes_tables() -> tuple[
    _Table256, _Table256,
    _Table256, _Table256, _Table256, _Table256,
    _Table256, _Table256, _Table256, _Table256,
    _Table256, _Table256, _Table256, _Table256,
]:
    exp = [0] * 256
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x ^= _xtime(x)
    exp[255] = 1

    sbox = [0] * 256
    isbox = [0] * 256
    for i in range(256):
        inv = 0 if i == 0 else exp[255 - log[i]]
        s = (
            inv
            ^ ((inv << 1) | (inv >> 7))
            ^ ((inv << 2) | (inv >> 6))
            ^ ((inv << 3) | (inv >> 5))
            ^ ((inv << 4) | (inv >> 4))
            ^ 0x63
        ) & 0xFF
        sbox[i] = s
        isbox[s] = i

    te0: list[int] = []
    te1: list[int] = []
    te2: list[int] = []
    te3: list[int] = []
    td0: list[int] = []
    td1: list[int] = []
    td2: list[int] = []
    td3: list[int] = []
    imc0: list[int] = []
    imc1: list[int] = []
    imc2: list[int] = []
    imc3: list[int] = []

    for i in range(256):
        s = sbox[i]
        s2 = _xtime(s)
        s3 = s2 ^ s
        te0.append((s2 << 24) | (s << 16) | (s << 8) | s3)
        te1.append((s3 << 24) | (s2 << 16) | (s << 8) | s)
        te2.append((s << 24) | (s3 << 16) | (s2 << 8) | s)
        te3.append((s << 24) | (s << 16) | (s3 << 8) | s2)

        u = isbox[i]
        e, n, d, b = _gmul(u, 0x0E), _gmul(u, 0x09), _gmul(u, 0x0D), _gmul(u, 0x0B)
        td0.append((e << 24) | (n << 16) | (d << 8) | b)
        td1.append((b << 24) | (e << 16) | (n << 8) | d)
        td2.append((d << 24) | (b << 16) | (e << 8) | n)
        td3.append((n << 24) | (d << 16) | (b << 8) | e)

        e, n, d, b = _gmul(i, 0x0E), _gmul(i, 0x09), _gmul(i, 0x0D), _gmul(i, 0x0B)
        imc0.append((e << 24) | (n << 16) | (d << 8) | b)
        imc1.append((b << 24) | (e << 16) | (n << 8) | d)
        imc2.append((d << 24) | (b << 16) | (e << 8) | n)
        imc3.append((n << 24) | (d << 16) | (b << 8) | e)

    return (
        tuple(sbox), tuple(isbox),
        tuple(te0), tuple(te1), tuple(te2), tuple(te3),
        tuple(td0), tuple(td1), tuple(td2), tuple(td3),
        tuple(imc0), tuple(imc1), tuple(imc2), tuple(imc3),
    )


(
    _SBOX, _ISBOX,
    _TE0, _TE1, _TE2, _TE3,
    _TD0, _TD1, _TD2, _TD3,
    _IMC0, _IMC1, _IMC2, _IMC3,
) = _init_aes_tables()


def _unpack_u32x4(buf: bytes) -> tuple[int, int, int, int]:
    a, b, c, d = _U32X4.unpack(buf)
    return int(a), int(b), int(c), int(d)


# =============================================================================
# Lifted x16: Affine-Domain 4-Stage Byte Hash / Compression (256 B -> 16 B)
# =============================================================================

_X16_B_INIT = bytes.fromhex(
    "12cfd5434fac4b99a780042aa8dfbf98ac7df3c38eff9c0e662e65b206029f5b"
    "de5ea572a70e217d915e89ea188d6e3993e08574d71835ef5a2e553cfd25430b"
)
_X16_C_INIT = bytes.fromhex(
    "fdb3b586200138a9015ad4a724a753acb8bb7b422ea8b0ba3f2daccd1ad9a7db"
    "ec2cb797eb4af06fe12b93ec253ab6085fbf0ab70bd8cb161f266e1a13017a05"
)
_X16_T_DEC = bytes.fromhex(
    "42ae34cdc3bb8af1cee48ff668ce1cbc9edc211292c12afd3f9ee0f6e028f764"
    "466b83fcaadaa1a283262fb5987d0590b1b6af809245a9ff76c84481c063375d"
)

_X16_DEC = tuple(((-0x59 * y) + 0x12) & 0xFF for y in range(256))
_X16_ENC = tuple((23 * x + 0x62) & 0xFF for x in range(256))
_X16_ROL1 = tuple(((x << 1) | (x >> 7)) & 0xFF for x in range(256))
_X16_ROL3 = tuple(((x << 3) | (x >> 5)) & 0xFF for x in range(256))
_X16_ROR1 = tuple(((x >> 1) | (x << 7)) & 0xFF for x in range(256))
_X16_ROR2 = tuple(((x >> 2) | (x << 6)) & 0xFF for x in range(256))
_X16_ROR3 = tuple(((x >> 3) | (x << 5)) & 0xFF for x in range(256))


def _rol8(x: int, r: int) -> int:
    r &= 7
    return ((x << r) | (x >> (8 - r))) & 0xFF


def _rol8z(x: int, r: int) -> int:
    r &= 7
    return 0 if r == 0 else ((x << r) | (x >> (8 - r))) & 0xFF


def _ror8z(x: int, r: int) -> int:
    r &= 7
    return 0 if r == 0 else ((x >> r) | (x << (8 - r))) & 0xFF


def _maj(a: int, b: int, c: int) -> int:
    return (a & b) | (c & (a | b))


def _mux(s: int, a: int, b: int) -> int:
    return (s & a) | ((~s & 0xFF) & b)


# =============================================================================
# Lifted x439: Dual-AES White-Box Cascade with Linear Bridges & Output S-Boxes
# =============================================================================

_X439_KEY1 = bytes.fromhex("08c502e482c99bed6584c9fd522b1695")

_X439_RKS2_BYTES = (
    bytes.fromhex("31b29b5c9d67686d41c5537617db1fdf"),
    bytes.fromhex("ca1cf89f44f8f89f003288ed7aa8810e"),
    bytes.fromhex("ce1613ab385de60c0f4aaf8e1b3b0d0c"),
    bytes.fromhex("0c0dfcc94aa9e273c59d365c6ecc8ffc"),
    bytes.fromhex("db2188d2b1eb054a9337413c42fabe1c"),
    bytes.fromhex("0390e0d1a3528ec7bdaba7508298646f"),
    bytes.fromhex("87df18bf06032cbf154109c20453b929"),
    bytes.fromhex("a2111f72075b9bb3931531d7b179fbfa"),
    bytes.fromhex("cdebf0baf5445801d08d3bebb088b78a"),
    bytes.fromhex("1f9d3492a21f58b419a516cc7597a4c1"),
    bytes.fromhex("ea71eec5f4e297b54e98d7e7e074e645"),
)

_X439_OUT_TAB = (
    bytes.fromhex(
        "86d80311b708483eea138d5347271a7d1fac329bef4a26df0b518393664e6920"
        "fba909b5363bba4babfde59a77aae8ca749d735a21af3f942bbe42b2a47b751e"
        "5de3d9198a248c54419fe734db80896dfc918bbd2d0787bba167a6458e59d7c9"
        "25ccc89ed6cf92cb4c9800e98829f730c3a87e04156c55edf2c4432e35c52876"
        "619922cd6a392ad06f44b30c8133ff027864f957f540d29612e4725f10795bf8"
        "8ffee10aeb2cb105da2f38c12306625cc77fb8c6a03d1682de6b17181b5885a3"
        "f3ad52493790ae149cb063e6c2f0dc3ab91d0e01bcb66895b47ad5d1fa4fa77c"
        "f4e00f97eed46ec03c46ec5e700d504de2f6ce8431561ca2bff1656071ddd3a5"
    ),
    bytes.fromhex(
        "6fb3afcb3606f2cc8081dce4ebd490c29869bf14022dc043899e8e0918d8b524"
        "7092bcc3f9e9eea0f325a6319d1bef1a738de5bd5404aa00e07213ed6a16b762"
        "858375942b1d3f2158a1dd0f0163b2885630e2ca50d1657dcdfcf4076c0cba29"
        "87f5b8449135fae39c4fa7399ad9527199dec5c13dd061ea964de75e9b23683a"
        "5b3efdfe1159a917bef82ff02641b1b60b516ea5d54997e832a3acf7840a154b"
        "a89fc40e20db5d1947791ef177b47e95cec8dfec4a3be15a05cf746b5f46b976"
        "d72a57c9fb4866278c037b0d127c6da43745d6101c088b1f67b055422238d360"
        "34825340ab2cad335cf64c3ce6da7a288ac6a2bb8f4e78ae649386ff2ed27fc7"
    ),
    bytes.fromhex(
        "e80307cd65956febe952c65e249b42813c9958bd8d2ffe2e77aa167e967f4b62"
        "c0a5beb3c3bce1ed5669056cf3f8405c4dd65433513bef83ab531c08170f9c31"
        "f2486e43b11d938476da1f5a6079ce80d11a34b99e100a49874f00a84547e398"
        "c98b46ad1b3e2026b8d50241122dd3ecddc423a1182b39e46178220bf1305b66"
        "9f37c1908c9a0992a4d9fa75e585afc8dff7b5b767b27450e7d2c7c58f3594a2"
        "b44c0e68d0d8bbeef064ff2189369728f9f5a64e197b3a2aa9bfc214e206383f"
        "ccf4dccb2c9d0d635711136dd7db7388825f6a1e707a71cf04ba3db615fd29fb"
        "a0015dfcdecae07cd432278e0cac4a86b07255446b5991aea7ea7d8aa3e625f6"
    ),
    bytes.fromhex(
        "55f4cca08e843282f235ec958322c137ace3e12dfd5860150f6faf439d698c13"
        "f76224f6d311da5f5c94045917b451f3863fd7bd1c5a4d2ee8ae561dfce0e767"
        "c37bdb6e0ef8c24503934a7c5d682548a62134e9e23cc43a4b8ff581aa99b679"
        "912338736d0aa9f0ffd49ebb069c7047897144dd72d12bcdc56a540205d5eeb1"
        "27887d9a6c31d90b6bfb1801c7cf418a0740332ab846ed9f2f193e5242610cd6"
        "fe4975e6eade09a864ba36f9a3bc1650ce30b2adbf4f90b3eb63148574c0b91f"
        "986508391000c85378c9a25bc69228faef3b877a809657df4cdca17e128da7a5"
        "b7a42c7fab268b4e1a9be4b077d829be5e76d2e51b97cbcaf11ed03db520660d"
    ),
)


def _expand_aes128_enc_words(key16: bytes) -> tuple[int, ...]:
    w = list(_unpack_u32x4(key16))
    sb = _SBOX
    for r in range(10):
        t = w[-1]
        sub = (
            (sb[(t >> 16) & 0xFF] << 24)
            | (sb[(t >> 8) & 0xFF] << 16)
            | (sb[t & 0xFF] << 8)
            | sb[t >> 24]
        ) ^ _RCON[r]
        w0 = w[-4] ^ sub
        w1 = w[-3] ^ w0
        w2 = w[-2] ^ w1
        w3 = w[-1] ^ w2
        w.extend((w0, w1, w2, w3))
    return tuple(w)


_X439_RK1 = _expand_aes128_enc_words(_X439_KEY1)
_X439_RK2 = tuple(word for rk in _X439_RKS2_BYTES for word in _unpack_u32x4(rk))


def _aes128_enc_words(
    s0: int, s1: int, s2: int, s3: int, rk: tuple[int, ...]
) -> tuple[int, int, int, int]:
    te0, te1, te2, te3, sb = _TE0, _TE1, _TE2, _TE3, _SBOX
    s0 ^= rk[0]
    s1 ^= rk[1]
    s2 ^= rk[2]
    s3 ^= rk[3]
    for r in range(4, 40, 4):
        t0 = te0[s0 >> 24] ^ te1[(s1 >> 16) & 0xFF] ^ te2[(s2 >> 8) & 0xFF] ^ te3[s3 & 0xFF] ^ rk[r]
        t1 = te0[s1 >> 24] ^ te1[(s2 >> 16) & 0xFF] ^ te2[(s3 >> 8) & 0xFF] ^ te3[s0 & 0xFF] ^ rk[r + 1]
        t2 = te0[s2 >> 24] ^ te1[(s3 >> 16) & 0xFF] ^ te2[(s0 >> 8) & 0xFF] ^ te3[s1 & 0xFF] ^ rk[r + 2]
        t3 = te0[s3 >> 24] ^ te1[(s0 >> 16) & 0xFF] ^ te2[(s1 >> 8) & 0xFF] ^ te3[s2 & 0xFF] ^ rk[r + 3]
        s0, s1, s2, s3 = t0, t1, t2, t3
    t0 = (sb[s0 >> 24] << 24) | (sb[(s1 >> 16) & 0xFF] << 16) | (sb[(s2 >> 8) & 0xFF] << 8) | sb[s3 & 0xFF]
    t1 = (sb[s1 >> 24] << 24) | (sb[(s2 >> 16) & 0xFF] << 16) | (sb[(s3 >> 8) & 0xFF] << 8) | sb[s0 & 0xFF]
    t2 = (sb[s2 >> 24] << 24) | (sb[(s3 >> 16) & 0xFF] << 16) | (sb[(s0 >> 8) & 0xFF] << 8) | sb[s1 & 0xFF]
    t3 = (sb[s3 >> 24] << 24) | (sb[(s0 >> 16) & 0xFF] << 16) | (sb[(s1 >> 8) & 0xFF] << 8) | sb[s2 & 0xFF]
    return t0 ^ rk[40], t1 ^ rk[41], t2 ^ rk[42], t3 ^ rk[43]


# =============================================================================
# Lifted x408: White-Box Key-Derived AES-128-CBC Decryption
# =============================================================================

_X408_H0 = bytes.fromhex(
    "317f8fbcde889864365291736a0bb0ec30d128eb4ee35ad87e6d1c00c0cf0d4b"
    "09a5f995d6ba11743a1a678216e7c36c4571f266a6fd5efb9637a325a10f6ec5"
    "657a68ef86b3619bbb55beac2cc213415bda6f338ef4ce22e1dfc13fdcb804d3"
    "e269d54d5c350acbb9e98d7c7090b7ed9a858097485605183cab27b5bf762f17"
    "20aff3f8f14fc42675847b12ea29f0ad429439bdddff210134a9771d99e89e63"
    "f72e3e58152ba42a5392a810e447cdee1f8b4643d908aa14604a5d9f59c71b40"
    "49fab2b4a28c3878323d0302f68344790e8106d09d896bc61972d2b62d875123"
    "c9e6a0e51e0757cacca7504cfe628a24930cfcdbf5aed7d4b15f3b7dc8e0549c"
)
_X408_H1 = bytes.fromhex(
    "b80388e33ac85fe0d964b4990e2440dfb72b8e28593ef8de9656b386d8a731a8"
    "84499890ee1c85084d3c5597268ff5f79fdd0bd1b07f4f635c9454d7f238875d"
    "cc89eca111be80bfa3b50cfc43d251bb75d6ebdbd010ca2af017a99ccd00e933"
    "ae9afd254be69d7641cb3016c929a0e43634132c7469aafa9baf37570518f9ff"
    "aded32d5a56f0dba2d4e198366f6097e611465a47ce7fe4cbdf367efdc27b662"
    "02917d1e6ac3501ab95afbda0f81156c12a677c1427039718ab13b44c7f1c05b"
    "c26058c69379e8786d82072122e1ac3546b27b8c0a8bd32e476bab2f20920672"
    "04c45ebc956e1f7ae2ea1be58dc545d44a9ea2ce23531d73cf52683d013ff448"
)
_X408_H2 = bytes.fromhex(
    "a0db835ea22f92cc428c0a07ca5c34dc44135bad8409aa108b30b8ba43d23d40"
    "33d04bea88be1b5078c856d372826b1dc6bc0f7077f293474afce8227ce316d1"
    "741a4c80f4462a3f520223087dee62fec306f975a34dc755df1220177f31ec2b"
    "48e1a8da6fc1514fe986ab2ccb590597b7f8aea72dd5283b613e795d5ac03969"
    "9f9e76d60bd76df7d88f67415fa68d6399f3b66ed438ef0187e7fbebffbb8e36"
    "b0de650e5804bdfd3711a1730d7160954e19d9963a8918a9f529c964b5a41f85"
    "81e498b435e566682654c49490cf272ee2c26a499a0345578afa7a329ddde625"
    "af21c5f09ca57bed00b2e09b24acb1b91c3c91bfcdf67e0c1eb3f153ce15146c"
)
_X408_H3 = bytes.fromhex(
    "df663ab7c61218e0b09716ad3e58675729b62dbc72c1030f0ef6bb0943648aa5"
    "aa813719f0d5a3b8cbd8338d10e1ce1cda41a738fec991711f307a905d00b283"
    "20fd8fcf3cee5cb9b376a092dd5aa8685bac77bef2c3402608e8862b1af55e2e"
    "4e351b7f244fa9ec63ab310cc0fa533d59492f87858bca9925286c886abac704"
    "f83902af460bb5e3d9fbf1e7f3bfe91570e4d3ae82622256dc349ea67d84d6fc"
    "01ed420a894aef6bc494989da47473807c138e3f6d9660b1076593e261e68c4d"
    "521e79c5ccc80605d7ea9ad2d43647d0326e234b506fd1ebb4f71df97b480da2"
    "541745f42c9f7eff9bdebd115fc251a1784ccd75552144db2a276995e59c143b"
)

_X408_C_PRE = _unpack_u32x4(bytes.fromhex("1e93797000000000ba7a4052149671f0"))

_X408_RK_B: tuple[tuple[int, int, int, int], ...] = tuple(
    _unpack_u32x4(bytes.fromhex(h))
    for h in (
        "b3f7d0b0e9e4b1ed3d1cfeb91061d422",
        "54a3b12ae79a811462f08897f1d3fcdb",
        "69ee732a00b474b477351537d287118d",
        "3b974112eed1f35ac6e0ff46cdcae525",
        "5aaae6b4e19ca76251da92f89a135ec6",
        "b45ebcf65e23c0a8eebc951e3e0df6df",
        "6c46f4eaceb5828b2d40bae59b89c300",
        "71936cee3cf4e7a05acf32c331b965cc",
        "fbbbb041b826a9ecabd58da487d7c6cb",
        "31b29b5c9d67686d41c5537617db1fdf",
    )
)


def _x408_derive_eff_key_words(key: bytes) -> tuple[int, int, int, int]:
    h0, h1, h2, h3 = _X408_H0, _X408_H1, _X408_H2, _X408_H3
    wa = (h0[key[2]] << 24) | (h1[key[10]] << 16) | (h2[key[9]] << 8) | h3[key[5]]
    wb = (h0[key[15]] << 24) | (h1[key[8]] << 16) | (h2[key[3]] << 8) | h3[key[1]]
    wc = (h0[key[13]] << 24) | (h1[key[6]] << 16) | (h2[key[12]] << 8) | h3[key[7]]
    wd = (h0[key[11]] << 24) | (h1[key[4]] << 16) | (h2[key[0]] << 8) | h3[key[14]]

    c0, c1, c2, c3 = _X408_C_PRE
    s0 = wa ^ wc ^ wd ^ c0
    s1 = wa ^ c1
    s2 = wb ^ wc ^ wd ^ c2
    s3 = wa ^ wb ^ wc ^ c3

    td0, td1, td2, td3 = _TD0, _TD1, _TD2, _TD3
    for rk0, rk1, rk2, rk3 in _X408_RK_B[:9]:
        t0 = td0[s0 >> 24] ^ td1[(s3 >> 16) & 0xFF] ^ td2[(s2 >> 8) & 0xFF] ^ td3[s1 & 0xFF] ^ rk0
        t1 = td0[s1 >> 24] ^ td1[(s0 >> 16) & 0xFF] ^ td2[(s3 >> 8) & 0xFF] ^ td3[s2 & 0xFF] ^ rk1
        t2 = td0[s2 >> 24] ^ td1[(s1 >> 16) & 0xFF] ^ td2[(s0 >> 8) & 0xFF] ^ td3[s3 & 0xFF] ^ rk2
        t3 = td0[s3 >> 24] ^ td1[(s2 >> 16) & 0xFF] ^ td2[(s1 >> 8) & 0xFF] ^ td3[s0 & 0xFF] ^ rk3
        s0, s1, s2, s3 = t0, t1, t2, t3

    isb = _ISBOX
    rk0, rk1, rk2, rk3 = _X408_RK_B[9]
    y0 = ((isb[s0 >> 24] << 24) | (isb[(s3 >> 16) & 0xFF] << 16) | (isb[(s2 >> 8) & 0xFF] << 8) | isb[s1 & 0xFF]) ^ rk0
    y1 = ((isb[s1 >> 24] << 24) | (isb[(s0 >> 16) & 0xFF] << 16) | (isb[(s3 >> 8) & 0xFF] << 8) | isb[s2 & 0xFF]) ^ rk1
    y2 = ((isb[s2 >> 24] << 24) | (isb[(s1 >> 16) & 0xFF] << 16) | (isb[(s0 >> 8) & 0xFF] << 8) | isb[s3 & 0xFF]) ^ rk2
    y3 = ((isb[s3 >> 24] << 24) | (isb[(s2 >> 16) & 0xFF] << 16) | (isb[(s1 >> 8) & 0xFF] << 8) | isb[s0 & 0xFF]) ^ rk3
    return y0, y1 ^ y2 ^ y3, y0 ^ y2 ^ y3, y0 ^ y1 ^ y2


def _expand_aes128_dec_rks(
    k0: int, k1: int, k2: int, k3: int
) -> list[tuple[int, int, int, int]]:
    sb = _SBOX
    w = [k0, k1, k2, k3]
    for r in range(10):
        t = w[-1]
        sub = (
            (sb[(t >> 16) & 0xFF] << 24)
            | (sb[(t >> 8) & 0xFF] << 16)
            | (sb[t & 0xFF] << 8)
            | sb[t >> 24]
        ) ^ _RCON[r]
        w0 = w[-4] ^ sub
        w1 = w[-3] ^ w0
        w2 = w[-2] ^ w1
        w3 = w[-1] ^ w2
        w.extend((w0, w1, w2, w3))

    imc0, imc1, imc2, imc3 = _IMC0, _IMC1, _IMC2, _IMC3
    rks: list[tuple[int, int, int, int]] = [(w[40], w[41], w[42], w[43])]
    for r in range(9, 0, -1):
        base = r * 4
        x0, x1, x2, x3 = w[base], w[base + 1], w[base + 2], w[base + 3]
        rks.append((
            imc0[x0 >> 24] ^ imc1[(x0 >> 16) & 0xFF] ^ imc2[(x0 >> 8) & 0xFF] ^ imc3[x0 & 0xFF],
            imc0[x1 >> 24] ^ imc1[(x1 >> 16) & 0xFF] ^ imc2[(x1 >> 8) & 0xFF] ^ imc3[x1 & 0xFF],
            imc0[x2 >> 24] ^ imc1[(x2 >> 16) & 0xFF] ^ imc2[(x2 >> 8) & 0xFF] ^ imc3[x2 & 0xFF],
            imc0[x3 >> 24] ^ imc1[(x3 >> 16) & 0xFF] ^ imc2[(x3 >> 8) & 0xFF] ^ imc3[x3 & 0xFF],
        ))
    rks.append((w[0], w[1], w[2], w[3]))
    return rks


def parse_sbsync_tlvs(sbsync_plain: bytes) -> list[bytes]:
    """Parse a 16-byte-aligned sbsync plaintext into its TLV value list."""
    if not isinstance(sbsync_plain, (bytes, bytearray, memoryview)):
        raise TypeError("sbsync_plain must be bytes-like")
    pt = bytes(sbsync_plain)
    if len(pt) < 16 or len(pt) % 16:
        raise ValueError("expected 16-byte-aligned sbsync plaintext")
    out: list[bytes] = []
    off = 0
    while off < len(pt):
        if off + 16 > len(pt):
            raise ValueError("truncated sbsync TLV")
        plen, vlen = _struct.unpack(">II", pt[off + 8 : off + 16])
        if off + 16 + plen > len(pt) or vlen > plen:
            raise ValueError("invalid sbsync TLV lengths")
        out.append(pt[off + 16 : off + 16 + vlen])
        off += 16 + plen
    if off != len(pt) or len(out) < 9:
        raise ValueError("invalid sbsync TLV layout")
    return out


_P0_RAW = _E(
    _PRE_PLAIN0
    + bytes(
        a ^ b
        for a, b in zip(
            _MASK32,
            bytes.fromhex("63113818040430305c74") + bytes(22),
        )
    )
    + _S_TAIL
)
_K26 = bytes.fromhex(
    "ecec4848a4a49090ecec4848a4a49090ecec4848a4a45050acac"
)


def traw_from_sbsync(sbsync_plain: bytes, mid18: bytes) -> bytes:
    """Build the 256-byte Traw table exactly as libCoreFP does.

    Native order: decode-domain XOR mid18[0:18], raw-byte addition of the
    K26 delta over bytes 0..25, then decode-domain XOR tlv8[0:48]; bytes
    48..255 stay at the static libCoreFP table values.
    """
    if len(mid18) != 18:
        raise ValueError("mid18 must be 18 bytes")
    tlvs = parse_sbsync_tlvs(sbsync_plain)
    tlv8 = tlvs[8]
    if len(tlv8) < 48:
        raise ValueError("sbsync TLV#8 too short")
    table = bytearray(_P0_RAW)
    for i in range(18):
        table[i] = _E(bytes([_D(table[i : i + 1])[0] ^ mid18[i]]))[0]
    for i in range(26):
        table[i] = (table[i] + _K26[i]) & 0xFF
    for i in range(48):
        table[i] = _E(bytes([_D(table[i : i + 1])[0] ^ tlv8[i]]))[0]
    return bytes(table)


def x16_from_traw(traw: bytes) -> bytes:
    """Run the lifted X16 preparation slice on a 256-byte Traw table."""
    if not isinstance(traw, (bytes, bytearray, memoryview)):
        raise TypeError("traw must be bytes-like")
    data = bytes(traw)
    if len(data) != 256:
        raise ValueError("traw must be 256 bytes")

    dec = _X16_DEC
    rol1, rol3 = _X16_ROL1, _X16_ROL3
    ror1, ror2, ror3 = _X16_ROR1, _X16_ROR2, _X16_ROR3
    rol8, rol8z, ror8z = _rol8, _rol8z, _ror8z
    maj, mux = _maj, _mux

    # Stage 1: Tile and decode bytes 0..25 into 319-byte state A
    head26 = [dec[b] for b in data[:26]]
    A = [head26[i % 26] for i in range(319)]

    # Stage 2: 1276-step lagged ARX diffusion over A (uint32-wrapped lags mod 319)
    for i in range(1276):
        i0 = i % 319
        i1 = ((i - 13) & 0xFFFFFFFF) % 319
        i2 = ((i - 57) & 0xFFFFFFFF) % 319
        i3 = ((i - 155) & 0xFFFFFFFF) % 319
        A[i0] = ((A[i0] ^ rol3[A[i1]]) + ror3[A[i2]] - ror1[A[i3]]) & 0xFF

    # Stage 3: Straight-line cross-mixing across A (319B), B (64B), C (64B), T (64B)
    B = list(_X16_B_INIT)
    C = list(_X16_C_INIT)
    T = _X16_T_DEC

    l0 = C[A[102] & 0x3F]
    C[14] = (C[14] ^ maj(C[12], (l0 * l0) & 0xFF, ((~C[24] & 0x3C) | (C[24] & 0x6B)))) & 0xFF

    m_c33 = maj(C[33], B[5], 0x3B) ^ 0x65
    B[59] = (B[59] - (((m_c33 & 0x11) ^ 0x01) | (B[27] & ((m_c33 | 0x11) ^ 0x64)))) & 0xFF

    l1 = B[A[152] & 0x3F]
    l2 = T[A[38] & 0x3F]
    A[117] = (A[117] ^ (((l2 * 0x3C) + pow(l1, 3, 256)) & 0xFF)) & 0xFF
    C[20] = (C[20] + B[15]) & 0xFF
    A[190] = (A[190] ^ 0x29) & 0xFF
    B[60] = (B[60] - mux(B[14], A[108], maj(B[33], C[6], 0x01))) & 0xFF
    A[2] = pow(C[25], 4, 256)
    C[56] = (C[56] + 0x3C) & 0xFF
    B[37] = 0x83

    l3 = B[A[102] & 0x3F]
    B[18] = (B[18] ^ (C[25] & 0x1E) ^ (mux(C[11], l3, A[152]) & 0xE1)) & 0xFF

    l4 = T[A[254] & 0x3F]
    B[62] = (B[62] - ((l4 + 4) & 0x3C) + 0xC0) & 0xFF
    C[15] = A[45]
    A[186] = mux(B[12], B[33] ^ 0xD2, rol8z(0x48, A[116])) & 0xFF
    C[1] = pow(ror8z(0x59, A[254]), 3, 256)

    l5 = B[A[69] & 0x3F]
    C[60] = (C[60] + (ror8z(l5, C[60]) | 0x28)) & 0xFF
    B[30] = 0x06

    l6 = T[A[82] & 0x3F]
    B[59] = (B[59] ^ C[33]) & 0xFF

    l7 = T[B[60] & 0x3F]
    C[59] = (C[59] ^ ((l7 * l7) & 0xFF)) & 0xFF

    l8 = B[A[236] & 0x3F]
    l9 = C[A[117] & 0x3F]
    l10 = T[l9 & 0x3F]
    l11 = C[A[233] & 0x3F]
    B[55] = (B[55] + 153 * l11) & 0xFF

    l12 = T[A[157] & 0x3F]
    l13 = B[A[185] & 0x3F]
    B[2] = (((l13 & 0x37) | (A[155] & 0xC8)) * ror8z(0x61, l12)) & 0xFF

    l14 = T[A[26] & 0x3F]
    l14_x = l14 ^ 0x42
    C[54] = (
        C[54]
        ^ (((((l14_x & 0xB4) | (((l14_x | 0xB4) ^ 0x42) & B[42])) | (A[199] & 0xF6)) ^ 0x46) | 0x08)
        ^ 0x46
    ) & 0xFF

    l15 = B[A[36] & 0x3F]
    C[58] = (-((l15 ^ 0x99) | 0xF9) + 0x61) & 0xFF

    l16 = B[A[21] & 0x3F]
    A[115] = (A[115] ^ l16) & 0xFF

    l17 = B[A[125] & 0x3F]
    A[57] = (A[57] ^ ((maj(A[32], l17, 0xCF) + 0x3C) & 0xFF)) & 0xFF

    l18 = C[A[190] & 0x3F]
    A[108] = (A[108] ^ rol8(l18, 4)) & 0xFF

    l19 = B[A[149] & 0x3F]
    C[7] = (A[141] | rol8z(0xCF, l19) | 0x7B) & 0xFF
    C[20] = (C[20] ^ ((A[244] + 0x29) & 0x5A) ^ 0x21) & 0xFF

    l20 = B[A[82] & 0x3F]
    m218 = maj(A[218], B[28], 0x8E)
    A[234] = (A[234] - maj((l20 & 0x50) | (C[15] & 0xAF), maj(m218, B[16], l6 ^ 0xE1), 0xDC)) & 0xFF

    l21 = C[A[215] & 0x3F]
    B[42] = (
        B[42]
        ^ ((((l21 & 0x74) ^ 0x89) & B[15]) | ((((l21 & 0x74) ^ 0x82) & 0x5C) ^ 0x09) | (B[15] & 0x54))
    ) & 0xFF

    l22 = C[A[16] & 0x3F]
    C[0] = 0x3C

    l23 = C[((l6 ^ 0x42) & 0x3F) ^ 0x23]
    B[20] = maj(l23, C[15] ^ 0xCF, 0xF6) & 0xFF
    B[32] = C[33] // 5

    l24 = B[A[104] & 0x3F]
    B[24] = (B[24] ^ (l24 >> 1)) & 0xFF

    l25 = C[A[32] & 0x3F]
    l26 = C[A[232] & 0x3F]
    B[13] = (B[13] - ((C[15] // 3) | l26)) & 0xFF
    A[211] = (A[211] ^ A[251]) & 0xFF

    l27 = C[A[158] & 0x3F]
    m10 = maj(l10, C[21], (A[100] & 0xCC) ^ 0x11) ^ 0x3C
    m29 = maj(A[29], (A[216] << 1) & 0xFF, m10)
    l28 = T[(m29 + 0x3C) & 0x3F]
    l29 = B[A[123] & 0x3F]
    l30 = B[A[113] & 0x3F]
    l31 = T[((l8 & 0xF6) ^ 0x19) & 0x37]
    C[23] = (C[23] - ((l31 | l30) // 3)) & 0xFF

    l32 = B[A[241] & 0x3F]
    l33 = T[A[1] & 0x3F]
    l34 = B[A[26] & 0x3F]
    C[31] = (C[31] - mux(B[49], maj(l33, l32, 0x12), (l34 * 3) & 0xFF)) & 0xFF

    m8 = (l8 & 0xF6) ^ 0x51
    B[50] = (B[50] ^ pow(maj(A[183], m8, 0x59), 2, 256)) & 0xFF

    l35 = B[(C[15] ^ 0x0F) & 0x3F]
    A[217] = l35 // 5
    A[253] = (A[253] - (A[98] // 10)) & 0xFF
    A[94] = (A[94] ^ (C[15] & 0x20)) & 0xFF

    l36 = T[A[62] & 0x3F]
    l37 = T[A[229] & 0x3F]
    l38 = C[(C[15] ^ 0x0F) & 0x0F]

    r27 = rol8(l27, 5) ^ 0xF3
    t_s10 = (
        ((((l28 * 3) & 0xFF) ^ 0x66) & 0x82) ^ 0x02
        | ((r27 & 0x15) | ((r27 & 0x68) ^ 0x60))
        ^ 0x11
    )

    S = [
        ((l6 ^ 0xE1) + 0x97) & 0xFF,
        (mux(B[44], 0xB4, l22) + 0x78) & 0xFF,
        (A[156] + C[25] - pow(A[168], 3, 256) + 0x97) & 0xFF,
        0x66,
        0x78,
        ((-l36) + rol8z(((A[55] + 0xF0) & 0x0A) | (m8 & 0xF5), B[33] - l29) + 0xA9 + (C[15] ^ 0xCF)) & 0xFF,
        (A[215] + 0x78) & 0xFF,
        (m218 + 0xCD) & 0xFF,
        (maj((l38 << 1) & 0xFF, m8, 0xC0) + (((A[229] ^ 0xFF) // 5) ^ 0x59) + (l25 & 0x46) + 0x78) & 0xFF,
        (m29 + 0x04 + m8) & 0xFF,
        (0x22 - t_s10) & 0xFF,
        (((((l37 ^ 0x42) & 0xB9) | (rol8z(0xEF, m218) & 0x46)) ^ 0x3C) + 0x21) & 0xFF,
        0x5D,
        (0x04 + (~C[15] & 0xCF)) & 0xFF,
        0x5D,
        (m10 + 0x21) & 0xFF,
    ]

    # Stage 4: Fold B, C, A into S, finalize with 256-step ARX-XOR, and re-encode
    for i in range(64):
        S[i & 15] ^= B[i] ^ C[i]
    for i in range(319):
        S[i & 15] ^= A[i]
    for i in range(256):
        S[i & 15] ^= rol1[S[(i - 7) & 15]] ^ ror2[S[(i - 37) & 15]] ^ ror3[S[(i - 177) & 15]]

    enc = _X16_ENC
    return bytes(enc[x] for x in S)


def run439(inr: bytes) -> bytes:
    """Run the lifted 439570 key transform on a 16-byte inr value."""
    if not isinstance(inr, (bytes, bytearray, memoryview)):
        raise TypeError("inr must be bytes-like")
    data = bytes(inr)
    if len(data) != 16:
        raise ValueError("inr must be 16 bytes")

    # Stage 1: AES-128 under _X439_KEY1
    w0, w1, w2, w3 = _aes128_enc_words(*_unpack_u32x4(data), _X439_RK1)

    # Stage 2: 4-column linear bridge
    b0 = w0
    b1 = w0 ^ w1 ^ w2
    b2 = w1 ^ w2 ^ w3
    b3 = w0 ^ w1 ^ w3

    # Stage 3: 10-round AES under recovered round keys _X439_RK2
    c0, c1, c2, c3 = _aes128_enc_words(b0, b1, b2, b3, _X439_RK2)

    # Stage 4: Post-cipher 4-column linear bridge
    y0 = c1
    y1 = c1 ^ c2 ^ c3
    y2 = c0 ^ c2 ^ c3
    y3 = c0 ^ c1 ^ c2

    # Stage 5: Per-lane bijective substitution and fixed byte permutation
    t0, t1, t2, t3 = _X439_OUT_TAB
    return bytes((
        t1[(y1 >> 8) & 0xFF],
        t0[y3 & 0xFF],
        t3[y0 >> 24],
        t1[(y3 >> 8) & 0xFF],
        t2[(y1 >> 16) & 0xFF],
        t0[y0 & 0xFF],
        t2[(y2 >> 16) & 0xFF],
        t0[y2 & 0xFF],
        t2[(y3 >> 16) & 0xFF],
        t1[(y0 >> 8) & 0xFF],
        t2[(y0 >> 16) & 0xFF],
        t3[y1 >> 24],
        t1[(y2 >> 8) & 0xFF],
        t3[y2 >> 24],
        t0[y1 & 0xFF],
        t3[y3 >> 24],
    ))


def decrypt_408(ciphertext: bytes, key_y: bytes) -> bytes:
    """Run the lifted 408230 block transform on ciphertext with a 16-byte key."""
    if not isinstance(ciphertext, (bytes, bytearray, memoryview)):
        raise TypeError("ciphertext must be bytes-like")
    if not isinstance(key_y, (bytes, bytearray, memoryview)):
        raise TypeError("Y must be bytes-like")
    buf = bytes(ciphertext)
    key = bytes(key_y)
    if len(key) != 16:
        raise ValueError("Y must be 16 bytes")
    if len(buf) % 16 != 0:
        raise ValueError("ciphertext length must be a multiple of 16")
    if not buf:
        return b""

    k0, k1, k2, k3 = _x408_derive_eff_key_words(key)
    rks = _expand_aes128_dec_rks(k0, k1, k2, k3)
    rk_in0, rk_in1, rk_in2, rk_in3 = rks[0]
    rk_mid = rks[1:10]
    rk_out0, rk_out1, rk_out2, rk_out3 = rks[10]

    td0, td1, td2, td3 = _TD0, _TD1, _TD2, _TD3
    isb = _ISBOX
    unpack_from = _U32X4.unpack_from
    pack_into = _U32X4.pack_into

    p0, p1, p2, p3 = unpack_from(_X_IV, 0)
    out = bytearray(len(buf))

    for off in range(0, len(buf), 16):
        c0, c1, c2, c3 = unpack_from(buf, off)
        s0 = c0 ^ rk_in0
        s1 = c1 ^ rk_in1
        s2 = c2 ^ rk_in2
        s3 = c3 ^ rk_in3

        for r0, r1, r2, r3 in rk_mid:
            t0 = td0[s0 >> 24] ^ td1[(s3 >> 16) & 0xFF] ^ td2[(s2 >> 8) & 0xFF] ^ td3[s1 & 0xFF] ^ r0
            t1 = td0[s1 >> 24] ^ td1[(s0 >> 16) & 0xFF] ^ td2[(s3 >> 8) & 0xFF] ^ td3[s2 & 0xFF] ^ r1
            t2 = td0[s2 >> 24] ^ td1[(s1 >> 16) & 0xFF] ^ td2[(s0 >> 8) & 0xFF] ^ td3[s3 & 0xFF] ^ r2
            t3 = td0[s3 >> 24] ^ td1[(s2 >> 16) & 0xFF] ^ td2[(s1 >> 8) & 0xFF] ^ td3[s0 & 0xFF] ^ r3
            s0, s1, s2, s3 = t0, t1, t2, t3

        o0 = ((isb[s0 >> 24] << 24) | (isb[(s3 >> 16) & 0xFF] << 16) | (isb[(s2 >> 8) & 0xFF] << 8) | isb[s1 & 0xFF]) ^ rk_out0 ^ p0
        o1 = ((isb[s1 >> 24] << 24) | (isb[(s0 >> 16) & 0xFF] << 16) | (isb[(s3 >> 8) & 0xFF] << 8) | isb[s2 & 0xFF]) ^ rk_out1 ^ p1
        o2 = ((isb[s2 >> 24] << 24) | (isb[(s1 >> 16) & 0xFF] << 16) | (isb[(s0 >> 8) & 0xFF] << 8) | isb[s3 & 0xFF]) ^ rk_out2 ^ p2
        o3 = ((isb[s3 >> 24] << 24) | (isb[(s2 >> 16) & 0xFF] << 16) | (isb[(s1 >> 8) & 0xFF] << 8) | isb[s0 & 0xFF]) ^ rk_out3 ^ p3

        pack_into(out, off, o0, o1, o2, o3)
        p0, p1, p2, p3 = c0, c1, c2, c3

    return bytes(out)


def decrypt_subkeybag(
    subkeybag: bytes,
    sbsync_plain: bytes,
    dsid: int,
    mid18: bytes,
) -> dict[str, bytes]:
    """Decrypt a ``00080009`` subKeyBag using sbsync plaintext and account ids."""
    bag = bytes(subkeybag)
    if len(bag) < 8 or bag[:4].hex() != "00080009" or (len(bag) - 8) % 16:
        raise ValueError("invalid subKeyBag framing")
    traw = traw_from_sbsync(sbsync_plain, mid18)
    xraw = x16_from_traw(traw)
    t_plain = _D(traw)
    s_plain = bytes([*_D(xraw), *t_plain[16:255]])
    digest = _hashlib.md5(_struct.pack(">Q", dsid) + s_plain).digest()
    inr = bytes(a ^ b for a, b in zip(digest, _INR_MASK))
    key_y = run439(inr)
    plaintext = decrypt_408(bag[8:], key_y)
    pad = plaintext[0]
    if not 1 <= pad <= len(plaintext) - 1:
        raise ValueError("invalid 408230 padding length")
    h2_len = len(plaintext) - 1 - pad
    h2 = plaintext[1 : 1 + h2_len]
    if h2[:4].hex() != "00080009":
        raise ValueError("decrypted h2 header mismatch")
    if not _hmac.compare_digest(
        _hmac.digest(_H2_MAC_KEY, h2[:-20], "sha1"), h2[-20:]
    ):
        raise ValueError("h2 HMAC verification failed")
    h3 = h2[4:-20]
    return {"h2": h2, "h3": h3, "inr": inr, "Y": key_y, "Xraw": xraw}


def derive_h3_account_fields(h3: bytes, android_id: str) -> tuple[bytes, bytes] | None:
    """Return record2 ``(x16, C384)`` from h3, or ``None`` for partial bags."""
    return _cs.derive_h3_account_fields(h3, android_id)
