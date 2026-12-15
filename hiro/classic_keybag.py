# mypy: ignore-errors
"""Pure-Python Classic subKeyBag import and account-field derivation.

Decrypts a ``00080009`` subscription key bag using the per-session sbsync
plaintext and account identifiers, then decodes its h3 account fields
(``x16``, ``C384``) through the statically lifted semantic IR evaluator in
``classic_sids``. Runtime dependencies are standard-library only; no native
library, external sample, or expected-output file is read.
"""
from __future__ import annotations

import hashlib as _hashlib
import hmac as _hmac
import json as _json
import lzma as _lzma
import struct as _struct
import threading as _threading
from pathlib import Path as _Path

from . import classic_sids as _cs

_IR_PATH = _Path(__file__).resolve().parent / "data" / "classic_keybag_ir.xz"
_IR_LOCK = _threading.Lock()
_IR_CACHE: dict | None = None
_IMAGE_LOCK = _threading.Lock()
_IMAGES: dict[str, tuple[object, dict]] = {}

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


def _D(data: bytes) -> bytes:
    """Apply the affine decode transform used by the stack table."""
    return bytes((0xA7 * value + 0x12) & 0xFF for value in data)


def _E(data: bytes) -> bytes:
    """Apply the affine encode transform used by the stack table."""
    return bytes((0x17 * value + 0x62) & 0xFF for value in data)


def _load_ir() -> dict:
    global _IR_CACHE
    if _IR_CACHE is None:
        with _IR_LOCK:
            if _IR_CACHE is None:
                raw = _lzma.decompress(_IR_PATH.read_bytes())
                _IR_CACHE = _json.loads(raw)
    return _IR_CACHE


def _get_image(kind: str) -> tuple[object, dict]:
    cached = _IMAGES.get(kind)
    if cached is None:
        with _IMAGE_LOCK:
            cached = _IMAGES.get(kind)
            if cached is None:
                entry = _load_ir()[kind]
                cached = (_cs.SemanticImage(entry["payload"]), entry["meta"])
                _IMAGES[kind] = cached
    return cached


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
    if len(traw) != 256:
        raise ValueError("traw must be 256 bytes")
    image, meta = _get_image("x16")
    evaluator = _cs.FastEvaluator(image)
    evaluator.mem.map(0x7FFFFFFF0000, 0x10000)
    evaluator.mem.map(0x555555599000, 0x1000)
    for address, hexdata in meta["stack_ranges"]:
        evaluator.mem.write(address, bytes.fromhex(hexdata))
    for address, hexdata in meta["ext_ranges"]:
        evaluator.mem.write(address, bytes.fromhex(hexdata))
    evaluator.mem.write(meta["tbuf"], traw)
    for name, value in meta["regs"].items():
        evaluator.set(name, value)
    evaluator.pc = meta["entry"]
    evaluator.flags = {
        name: int((meta["eflags"] >> bit) & 1)
        for name, bit in (
            ("cf", 0), ("pf", 2), ("af", 4), ("zf", 6), ("sf", 7), ("of", 11)
        )
    }
    for idx, value in meta["xmm"].items():
        evaluator.set("xmm" + idx, value)
    evaluator.run(meta["entry"], stop=[meta["stop"]], max_steps=5_000_000)
    rbx = evaluator.get("rbx")
    return evaluator.mem.read(rbx + 8, 16)


def run439(inr: bytes) -> bytes:
    """Run the lifted 439570 key transform on a 16-byte inr value."""
    if len(inr) != 16:
        raise ValueError("inr must be 16 bytes")
    image, meta = _get_image("x439")
    evaluator = _cs.FastEvaluator(image)
    evaluator.mem.map(meta["stack_base"], meta["stack_size"])
    for address, hexdata in meta["stack_ranges"]:
        evaluator.mem.write(address, bytes.fromhex(hexdata))
    evaluator.mem.write(meta["in_ptr"], inr)
    for name, value in meta["regs"].items():
        evaluator.set(name, value)
    evaluator.pc = meta["entry"]
    evaluator.flags = {name: 0 for name in ("cf", "pf", "af", "zf", "sf", "of")}
    heap = [meta["heap_base"]]
    mapped: set[int] = set()

    def ensure(addr: int, size: int) -> None:
        lo = addr & ~0xFFF
        hi = (addr + size + 0xFFF) & ~0xFFF
        for page in range(lo, hi, 0x1000):
            if page not in mapped:
                evaluator.mem.map(page, 0x1000)
                mapped.add(page)

    def hook_malloc(cpu) -> None:
        size = cpu.get("rdi")
        addr = heap[0]
        heap[0] += (size + 0xFFF) & ~0xFFF
        ensure(addr, max(size, 0x1000))
        cpu.return_from_hook(addr)

    def hook_ret0(cpu) -> None:
        cpu.return_from_hook(0)

    def hook_const(cpu) -> None:
        cpu.return_from_hook(0x12345678)

    def hook_zero16(cpu) -> None:
        cpu.mem.write(cpu.get("rdi"), b"\x00" * 16)
        cpu.return_from_hook(0)

    hb = 0x7FFFF6E56000
    evaluator.hooks[hb + 0x6FFE40] = hook_malloc
    evaluator.hooks[hb + 0x6FFE50] = hook_ret0
    evaluator.hooks[hb + 0x6FFEC0] = hook_const
    evaluator.hooks[hb + 0x6FFE90] = hook_zero16
    evaluator.hooks[hb + 0x6FFFA0] = hook_zero16
    evaluator.run(meta["entry"], stop=[meta["stop"]], max_steps=10_000_000)
    return bytes(evaluator.mem.read(meta["out_ptr"], 16))


def decrypt_408(ciphertext: bytes, key_y: bytes) -> bytes:
    """Run the lifted 408230 block transform on ciphertext with a 16-byte key."""
    if len(key_y) != 16:
        raise ValueError("Y must be 16 bytes")
    image, meta = _get_image("x408")
    evaluator = _cs.FastEvaluator(image)
    evaluator.mem.map(meta["stack_base"], meta["stack_size"])
    for address, hexdata in meta["stack_ranges"]:
        evaluator.mem.write(address, bytes.fromhex(hexdata))
    in_ptr = meta["in_ptr"]
    out_ptr = meta["out_ptr"]
    x_ptr = meta["x_ptr"]
    struct_ptr = meta["struct"]
    fs_base = meta["fs_base"]

    def ensure_pages(addr: int, size: int) -> None:
        lo = addr & ~0xFFF
        hi = (addr + size + 0xFFF) & ~0xFFF
        for page in range(lo, hi, 0x1000):
            if page not in mapped:
                evaluator.mem.map(page, 0x1000)
                mapped.add(page)

    mapped: set[int] = set()
    stack_lo = meta["stack_base"]
    stack_hi = stack_lo + meta["stack_size"]
    for addr, size in (
        (in_ptr, len(ciphertext) + 0x100),
        (out_ptr, len(ciphertext) + 0x100),
        (x_ptr, 0x1000),
        (struct_ptr, 0x1000),
        (fs_base, 0x1000),
    ):
        if not (stack_lo <= addr < stack_hi):
            ensure_pages(addr, size)
    if not (stack_lo <= fs_base < stack_hi):
        ensure_pages(fs_base, 0x1000)
    evaluator.mem.write(fs_base + 0x28, _struct.pack("<Q", 0xDEADBEEFCAFEBABE))
    evaluator.mem.write(in_ptr, ciphertext)
    evaluator.mem.write(x_ptr, _X_IV + key_y)
    r9 = (((struct_ptr & 0xFFFFFFFF) ^ 0x770278C2) * 0x0C0680D7) & 0xFFFFFFFF
    fields = {
        0: in_ptr,
        8: out_ptr,
        0x10: x_ptr,
        0x18: (9 ^ r9) & 0xFFFFFFFF,
        0x20: meta["y_ptr"],
        0x28: ((r9 + 0x54DB0560 + len(ciphertext)) & 0xFFFFFFFF) | (0x170 << 32),
        0x30: 0,
        0x38: 0,
    }
    for offset, value in fields.items():
        evaluator.mem.put(struct_ptr + offset, value)
    for name, value in meta["regs"].items():
        evaluator.set(name, value)
    evaluator.pc = meta["entry"]
    evaluator.flags = {name: 0 for name in ("cf", "pf", "af", "zf", "sf", "of")}
    evaluator.run(meta["entry"], stop=[meta["stop"]], max_steps=30_000_000)
    return bytes(evaluator.mem.read(out_ptr, len(ciphertext)))


def decrypt_subkeybag(
    subkeybag: bytes,
    sbsync_plain: bytes,
    dsid: int,
    mid18: bytes,
) -> dict:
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
