"""Pure-Python sbsync packet generation (708B) - ported from tmp/s5b_generate.py."""

import hashlib
import hmac
import json
import math
import os
import struct
import sys
import time
from collections import Counter
from typing import Optional

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    def _aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return enc.update(data) + enc.finalize()

    def _aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return enc.update(data) + enc.finalize()

    def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return dec.update(data) + dec.finalize()
except ImportError:
    from Crypto.Cipher import AES  # type: ignore

    def _aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
        return AES.new(key, AES.MODE_ECB).encrypt(data)

    def _aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        return AES.new(key, AES.MODE_CBC, iv).encrypt(data)

    def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        return AES.new(key, AES.MODE_CBC, iv).decrypt(data)


# === 协议与算法固定常量（来自 S4/S5 实证） ===
HEADER_4B = bytes.fromhex('04020001')
MAC_KEY_MASK_20B = bytes.fromhex('298b81fbf2218cfdf4dafd4f09990ea5c67a26c1')
WB3_MASTER_KEY = bytes.fromhex('7a957c7bca06e4622d6ceaaac939c690')
INNER_IV_16B = bytes.fromhex('26ec5af12f71ab6ad2943eae684dd8c3')
TLV2_CONST42 = struct.pack('>I', 0x42)
TLV3_CONST0 = struct.pack('>I', 0x0)
TLV4_VERSION = bytes.fromhex('01490000')
TLV12_CONST16 = bytes.fromhex('00000001000000000000000000000000')
TLV13_CONST12 = bytes.fromhex('000000010000000005000002')
FSI_EXPIRY_WINDOW_SECONDS = 30 * 86400
PROV_BLOB_DEFAULT_LEN = 103

# 向后兼容别名（协议固定常量）
DEFAULT_TLV2_CONST42 = TLV2_CONST42
DEFAULT_TLV3_CONST0 = TLV3_CONST0
DEFAULT_TLV4_VERSION = TLV4_VERSION
DEFAULT_TLV12 = TLV12_CONST16
DEFAULT_TLV13 = TLV13_CONST12

# === 离线历史样本回归常量（来自 dev/tmp/S4-rk42.json 与 S4-io-regs.json） ===
# 仅供 run_selftest 与离线样本逐字节复现显式传参使用；产品路径禁止作为默认值隐式回落。
DEFAULT_MACHINE_ID_18B = bytes.fromhex('3b28f739c3319708347dde1836c1ab6eb66a')
DEFAULT_DSID = 0x3E843A243
DEFAULT_IN60 = bytes.fromhex(
    'dd61854cd4fb516f8730127ea7349bc41117d0ff5ef0b1619a99642e3444fddb'
    '9605dad7b298b01a632298e58850b4ea8769dfd0df0e68a010d2cfa3'
)
DEFAULT_TLV9 = bytes.fromhex('0000000000000000000000006b14b636')
DEFAULT_TLV10 = bytes.fromhex(
    '0000000432d0d3a3d82c81e42e3a3b6ceef70ceae324099486c37d74dcf3e3c8'
    'f612628bf43f4dcd472cd2db2c8ddc4b97a709b5a0dd1d86668d6f41861e33f8'
    '676812a8118f612a533f4c9bb9605a7c4173c7b6cce775d14dde661b3fefa973'
    '04e35a66290f46'
)
DEFAULT_TLV11 = bytes.fromhex('000000006b3c4334')

# 14 条 16B 对齐 TLV 定义（总计 672B = 42 * 16B）
# 元组: (name, tag_8b, padded_len, default_val_len)
TLV_TAGS = [
    ('sync_type',     bytes.fromhex('0fce6514f2ff4860'), 16,   4),
    ('dsid',          bytes.fromhex('8e338ed8f25c1ca1'), 16,   8),
    ('const_42',      bytes.fromhex('5fcac2ce0b03ac4a'), 16,   4),
    ('const_0',       bytes.fromhex('31aec49c4e24b122'), 16,   4),
    ('version_0149',  bytes.fromhex('991cf04adddb793e'), 16,   4),
    ('unix_ts',       bytes.fromhex('191244a82046603d'), 16,   8),
    ('in_payload_60', bytes.fromhex('7cec558d741cf3f5'), 64,  60),
    ('nonce_4b',      bytes.fromhex('2c23cac3ac541d05'), 16,   4),
    ('token_48b',     bytes.fromhex('9c89d589224c9b38'), 64,  48),
    ('field_16b',     bytes.fromhex('5581caa1d0a845b3'), 32,  16),
    ('prov_blob_103', bytes.fromhex('8ae076c3bcdfd5d8'), 112, 103),
    ('fsi_expiry',    bytes.fromhex('38ed5984ca76529d'), 16,   8),
    ('const_16b',     bytes.fromhex('c48273000e5f4895'), 32,  16),
    ('const_12b',     bytes.fromhex('bdc367843cf56853'), 16,  12),
]


def machine_id18_from_guid(guid: str) -> bytes:
    """从设备 111 字符点分 GUID（或 36 hex 首段）派生 18 字节 machine_id18."""
    if not isinstance(guid, str) or not guid.strip():
        raise ValueError('guid must be a non-empty string with a 36-hex (18-byte) first segment')
    first = guid.strip().split('.', 1)[0]
    if len(first) != 36:
        raise ValueError(f'guid first segment must be 36 hex chars (18 bytes), got {len(first)}')
    try:
        mid18 = bytes.fromhex(first)
    except ValueError as exc:
        raise ValueError('guid first segment is not valid hex') from exc
    if len(mid18) != 18:
        raise ValueError(f'machine_id18 must be 18 bytes, got {len(mid18)}')
    return mid18


def derive_keys(
    context_12b: bytes,
    dsid: int,
    machine_id18: bytes,
    header_4b: bytes = HEADER_4B,
) -> tuple[bytes, bytes, bytes]:
    """派生 H(20B)、mac_key(20B) 与 AES-128 会话密钥 raw_k16(16B)."""
    if len(header_4b) != 4 or len(machine_id18) != 18 or len(context_12b) != 12:
        raise ValueError('header(4B), machine_id18(18B), context(12B) length mismatch')
    msg42 = header_4b + machine_id18 + struct.pack('>Q', dsid) + context_12b
    h20 = hashlib.sha1(msg42).digest()
    mac_key = bytes(a ^ b for a, b in zip(h20, MAC_KEY_MASK_20B))
    raw_k16 = _aes_ecb_encrypt(WB3_MASTER_KEY, h20[:16])
    return h20, mac_key, raw_k16


def build_plaintext_672(
    dsid: int,
    sync_type: int,
    in60: bytes,
    *,
    timestamp: Optional[int] = None,
    nonce4: Optional[bytes] = None,
    tlv8: Optional[bytes] = None,
    tlv9: Optional[bytes] = None,
    tlv10: Optional[bytes] = None,
    tlv11: Optional[bytes] = None,
    tlv12: bytes = TLV12_CONST16,
    tlv13: bytes = TLV13_CONST12,
    tlv_pads: Optional[list[bytes]] = None,
) -> bytes:
    """装配 14 条 16B 对齐 TLV，输出固定 672B 明文."""
    if len(in60) != 60:
        raise ValueError(f'in60 must be 60 bytes, got {len(in60)}')
    ts = int(time.time()) if timestamp is None else int(timestamp)
    n4 = os.urandom(4) if nonce4 is None else nonce4
    # TLV #8 经 12 份样本统计验证符合均匀随机分布，默认取 os.urandom(48)
    t8 = os.urandom(48) if tlv8 is None else tlv8
    # TLV #9 高 12B 为 0，低 4B 为建态 Unix 秒时间戳；动态默认取当前 ts
    t9 = struct.pack('>QQ', 0, ts) if tlv9 is None else tlv9
    # TLV #10 经 H1 线上对照实证纯随机 103B 已被 subPlaybackDispatch(302) 放行
    t10 = os.urandom(PROV_BLOB_DEFAULT_LEN) if tlv10 is None else tlv10
    # TLV #11 经 7 个独立建态样本反推为 t9 + 30 天（sync_type=303 时等于 ts）
    expiry_ts = ts if int(sync_type) == 303 else ts + FSI_EXPIRY_WINDOW_SECONDS
    t11 = struct.pack('>Q', expiry_ts) if tlv11 is None else tlv11
    if len(n4) != 4:
        raise ValueError(f'nonce4 must be 4 bytes, got {len(n4)}')
    if len(t8) != 48:
        raise ValueError(f'tlv8 must be 48 bytes, got {len(t8)}')
    if len(t9) != 16:
        raise ValueError(f'tlv9 must be 16 bytes, got {len(t9)}')
    if not (1 <= len(t10) <= 112):
        raise ValueError(f'tlv10 length must be in 1..112, got {len(t10)}')
    if len(t11) != 8:
        raise ValueError(f'tlv11 must be 8 bytes, got {len(t11)}')
    if len(tlv12) != 16:
        raise ValueError(f'tlv12 must be 16 bytes, got {len(tlv12)}')
    if not (1 <= len(tlv13) <= 16):
        raise ValueError(f'tlv13 length must be in 1..16, got {len(tlv13)}')

    values = [
        struct.pack('>I', sync_type),
        struct.pack('>Q', dsid),
        TLV2_CONST42,
        TLV3_CONST0,
        TLV4_VERSION,
        struct.pack('>Q', ts),
        in60,
        n4,
        t8,
        t9,
        t10,
        t11,
        tlv12,
        tlv13,
    ]
    if tlv_pads is not None and len(tlv_pads) != 14:
        raise ValueError(f'tlv_pads must have 14 entries, got {len(tlv_pads)}')

    chunks: list[bytes] = []
    for idx, ((_, tag, plen, _), val) in enumerate(zip(TLV_TAGS, values)):
        vlen = len(val)
        pad_len = plen - vlen
        if pad_len < 0:
            raise ValueError(f'TLV #{idx} value length {vlen} exceeds plen {plen}')
        if tlv_pads is not None:
            pad = tlv_pads[idx]
            if len(pad) != pad_len:
                raise ValueError(f'TLV #{idx} pad length mismatch: expected {pad_len}, got {len(pad)}')
        else:
            pad = os.urandom(pad_len)
        chunks.append(tag + struct.pack('>II', plen, vlen) + val + pad)

    plain = b''.join(chunks)
    assert len(plain) == 672, f'plain length={len(plain)}'
    return plain


def generate_sbsync(
    dsid: int,
    sync_type: int,
    in60: bytes,
    machine_id18: bytes,
    context: Optional[bytes] = None,
    tlv8: Optional[bytes] = None,
    tlv10: Optional[bytes] = None,
    *,
    timestamp: Optional[int] = None,
    nonce4: Optional[bytes] = None,
    tlv9: Optional[bytes] = None,
    tlv11: Optional[bytes] = None,
    tlv12: bytes = TLV12_CONST16,
    tlv13: bytes = TLV13_CONST12,
    tlv_pads: Optional[list[bytes]] = None,
) -> bytes:
    """生成完整 708B sbsync 输出包.

    结构: HEADER_4B(4) || context(12) || AES-128-CBC(raw_k16, IV16, plain672)(672) || HMAC-SHA1(mac_key, body688)(20).
    """
    ctx = os.urandom(12) if context is None else context
    if len(ctx) != 12:
        raise ValueError(f'context must be 12 bytes, got {len(ctx)}')
    _, mac_key, raw_k16 = derive_keys(ctx, dsid=dsid, machine_id18=machine_id18)
    plain672 = build_plaintext_672(
        dsid=dsid,
        sync_type=sync_type,
        in60=in60,
        timestamp=timestamp,
        nonce4=nonce4,
        tlv8=tlv8,
        tlv9=tlv9,
        tlv10=tlv10,
        tlv11=tlv11,
        tlv12=tlv12,
        tlv13=tlv13,
        tlv_pads=tlv_pads,
    )
    ct672 = _aes_cbc_encrypt(raw_k16, INNER_IV_16B, plain672)
    body688 = HEADER_4B + ctx + ct672
    mac20 = hmac.new(mac_key, body688, hashlib.sha1).digest()
    pkt = body688 + mac20
    assert len(pkt) == 708
    return pkt


def parse_plaintext_672(plain_672b: bytes) -> list[dict]:
    """解析 672B 明文中的 14 条 16B 对齐 TLV（保留实际 vlen 与 pad）."""
    if len(plain_672b) != 672:
        raise ValueError(f'plain_672b must be 672 bytes, got {len(plain_672b)}')
    out = []
    off = 0
    for idx, (name, exp_tag, exp_plen, exp_vlen) in enumerate(TLV_TAGS):
        if off + 16 > 672:
            raise ValueError(f'TLV #{idx} header exceeds 672B plaintext at offset {off}')
        tag = plain_672b[off:off + 8]
        plen, vlen = struct.unpack('>II', plain_672b[off + 8:off + 16])
        if vlen > plen or off + 16 + plen > 672:
            raise ValueError(f'TLV #{idx} invalid lengths plen={plen} vlen={vlen} at offset {off}')
        val = plain_672b[off + 16:off + 16 + vlen]
        pad = plain_672b[off + 16 + vlen:off + 16 + plen]
        out.append({
            'idx': idx,
            'name': name,
            'tag_ok': (tag == exp_tag),
            'plen_ok': (plen == exp_plen),
            'vlen_default_ok': (vlen == exp_vlen),
            'plen': plen,
            'vlen': vlen,
            'val': val,
            'pad': pad,
        })
        off += 16 + plen
    if off != 672:
        raise ValueError(f'TLV total offset mismatch: {off}')
    return out


def decrypt_sbsync(
    pkt_708b: bytes,
    dsid: int,
    machine_id18: bytes,
) -> dict:
    """离线校验 MAC 并解密 708B sbsync 包，返回 14 条 TLV 明文结构."""
    if len(pkt_708b) != 708:
        raise ValueError(f'packet must be 708 bytes, got {len(pkt_708b)}')
    hdr = pkt_708b[:4]
    ctx = pkt_708b[4:16]
    ct672 = pkt_708b[16:688]
    mac20 = pkt_708b[688:708]
    h20, mac_key, raw_k16 = derive_keys(ctx, dsid=dsid, machine_id18=machine_id18, header_4b=hdr)
    exp_mac = hmac.new(mac_key, pkt_708b[:688], hashlib.sha1).digest()
    mac_ok = (exp_mac == mac20)
    plain672 = _aes_cbc_decrypt(raw_k16, INNER_IV_16B, ct672)
    if mac_ok:
        tlvs = parse_plaintext_672(plain672)
    else:
        try:
            tlvs = parse_plaintext_672(plain672)
        except ValueError:
            tlvs = []
    return {
        'header_ok': (hdr == HEADER_4B),
        'mac_ok': mac_ok,
        'context': ctx,
        'h20': h20,
        'mac_key': mac_key,
        'raw_k16': raw_k16,
        'plain672': plain672,
        'tlvs': tlvs,
    }


def _chi2_z_p(chi2: float, df: int = 255) -> tuple[float, float]:
    z = ((chi2 / df) ** (1.0 / 3.0) - (1.0 - 2.0 / (9.0 * df))) / math.sqrt(2.0 / (9.0 * df))
    p = 0.5 * math.erfc(z / math.sqrt(2.0))
    return z, p


def _byte_stats(data: bytes) -> dict:
    n = len(data)
    cnt = Counter(data)
    ent = -sum((c / n) * math.log2(c / n) for c in cnt.values())
    exp = n / 256.0
    chi2 = sum(((cnt.get(i, 0) - exp) ** 2) / exp for i in range(256))
    z, p = _chi2_z_p(chi2, 255)
    mean = sum(data) / n
    bit1 = sum(bin(b).count('1') for b in data) / (n * 8.0)
    xs = list(data)
    num = sum((xs[i] - mean) * (xs[i + 1] - mean) for i in range(n - 1))
    den = sum((x - mean) ** 2 for x in xs)
    r1 = num / den if den > 0 else 0.0
    return {
        'n': n,
        'uniq': len(cnt),
        'entropy': ent,
        'chi2': chi2,
        'z': z,
        'p': p,
        'mean': mean,
        'bit1': bit1,
        'lag1_r': r1,
    }


def run_selftest(tmp_dir: str) -> int:
    """Run offline sbsync packet replay and byte-distribution self-tests against *tmp_dir* fixtures."""
    regs_path = os.path.join(tmp_dir, 'S4-io-regs.json')
    regs_by_name = {}
    if os.path.exists(regs_path):
        with open(regs_path, encoding='utf-8') as f:
            for item in json.load(f):
                regs_by_name[f'S4-io-{item["round"]}-out.bin'] = item

    print('=== [1] 历史 7 份样本精确重放自检 ===')
    hist7_files = [
        'S4-io-1-out.bin',
        'S4-io-2-out.bin',
        'S4-io-3-out.bin',
        'S4-deep-1-out.bin',
        'S4-deep-2-out.bin',
        'S2b-out-1.bin',
        'S2b-out-2.bin',
    ]
    hist_ok = 0
    all_decrypted = {}
    for fn in hist7_files:
        with open(os.path.join(tmp_dir, fn), 'rb') as f:
            pkt = f.read()
        dec = decrypt_sbsync(pkt, dsid=DEFAULT_DSID, machine_id18=DEFAULT_MACHINE_ID_18B)
        all_decrypted[fn] = dec
        tlvs = dec['tlvs']
        # 输入优先取记录的 regs/json；无单独 regs 记录的样本取其默认常量（sync_type=302, dsid=DEFAULT_DSID, in60=DEFAULT_IN60）
        if fn in regs_by_name:
            r = regs_by_name[fn]
            dsid = int(r['v3lno_call_regs']['rsi'], 16)
            sync_type = int(r['v3lno_call_regs']['rdx'], 16)
            in60 = bytes.fromhex(r['in_60b_hex'])
            ctx = bytes.fromhex(r['out_context'])
            src = 'S4-io-regs.json'
        else:
            dsid = DEFAULT_DSID
            sync_type = 302
            in60 = DEFAULT_IN60
            ctx = pkt[4:16]
            src = 'default+hdr_ctx'

        ts = int.from_bytes(tlvs[5]['val'], 'big')
        nonce4 = tlvs[7]['val']
        tlv8 = tlvs[8]['val']
        pads = [t['pad'] for t in tlvs]
        rebuilt = generate_sbsync(
            dsid=dsid,
            sync_type=sync_type,
            in60=in60,
            machine_id18=DEFAULT_MACHINE_ID_18B,
            context=ctx,
            tlv8=tlv8,
            tlv10=DEFAULT_TLV10,
            timestamp=ts,
            nonce4=nonce4,
            tlv9=DEFAULT_TLV9,
            tlv11=DEFAULT_TLV11,
            tlv_pads=pads,
        )
        exact = (rebuilt == pkt)
        if exact:
            hist_ok += 1
        print(
            f'[HIST7] {fn:18s} src={src:15s} sync={sync_type} ts={ts} '
            f'ctx={ctx.hex()} rk={dec["raw_k16"].hex()} EXACT_708B_MATCH={exact}'
        )
    print(f'HIST7_SUMMARY: {hist_ok}/{len(hist7_files)} EXACT_708B_MATCH')

    print('\n=== [2] 探针 3 份样本补充重放自检 ===')
    probe3_files = ['S4-rk42.json', 'S4-blk42.json', 'S5-probe.json']
    probe_ok = 0
    for fn in probe3_files:
        with open(os.path.join(tmp_dir, fn), encoding='utf-8') as f:
            d = json.load(f)
        pkt = bytes.fromhex(d['final_out'])
        dec = decrypt_sbsync(pkt, dsid=DEFAULT_DSID, machine_id18=DEFAULT_MACHINE_ID_18B)
        all_decrypted[fn] = dec
        tlvs = dec['tlvs']
        rebuilt = generate_sbsync(
            dsid=DEFAULT_DSID,
            sync_type=302,
            in60=DEFAULT_IN60,
            machine_id18=DEFAULT_MACHINE_ID_18B,
            context=pkt[4:16],
            tlv8=tlvs[8]['val'],
            tlv10=DEFAULT_TLV10,
            timestamp=int.from_bytes(tlvs[5]['val'], 'big'),
            nonce4=tlvs[7]['val'],
            tlv9=DEFAULT_TLV9,
            tlv11=DEFAULT_TLV11,
            tlv_pads=[t['pad'] for t in tlvs],
        )
        exact = (rebuilt == pkt)
        if exact:
            probe_ok += 1
        print(f'[PROBE3] {fn:16s} ts={int.from_bytes(tlvs[5]["val"], "big")} EXACT_708B_MATCH={exact}')
    print(f'PROBE3_SUMMARY: {probe_ok}/{len(probe3_files)} EXACT_708B_MATCH')

    print('\n=== [3] 新样本 new1/new2 对照校验（S5-new-io.json vs S5-new{1,2}-out.bin） ===')
    with open(os.path.join(tmp_dir, 'S5-new-io.json'), encoding='utf-8') as f:
        new_io = json.load(f)
    new_replay_ok = 0
    for item, bin_fn in zip(new_io, ['S5-new1-out.bin', 'S5-new2-out.bin']):
        with open(os.path.join(tmp_dir, bin_fn), 'rb') as f:
            pkt = f.read()
        bin_eq_json = (pkt == bytes.fromhex(item['out_hex']))
        dec = decrypt_sbsync(pkt, dsid=int(item['dsid']), machine_id18=DEFAULT_MACHINE_ID_18B)
        all_decrypted[bin_fn] = dec
        tlvs = dec['tlvs']
        ts = int.from_bytes(tlvs[5]['val'], 'big')

        # 3a. 直接以 S5-new-io.json 输入 + 离线历史常量调用 generate_sbsync（不预先解密新样本）
        direct_pkt = generate_sbsync(
            dsid=int(item['dsid']),
            sync_type=int(item['sync_type']),
            in60=bytes.fromhex(item['in60_hex']),
            machine_id18=DEFAULT_MACHINE_ID_18B,
            context=pkt[4:16],
            tlv8=None,
            tlv10=DEFAULT_TLV10,
            timestamp=ts,
            tlv9=DEFAULT_TLV9,
            tlv11=DEFAULT_TLV11,
        )
        # 列出明文层与默认模板逐 TLV 差异
        direct_dec = decrypt_sbsync(direct_pkt, dsid=int(item['dsid']), machine_id18=DEFAULT_MACHINE_ID_18B)
        diff_tlvs = []
        for idx in range(14):
            a, b = direct_dec['tlvs'][idx], tlvs[idx]
            if a['vlen'] != b['vlen'] or a['val'] != b['val']:
                diff_tlvs.append(f"#{idx}({a['name']}:gen_len={a['vlen']} vs real_len={b['vlen']})")

        # 3b. 使用解密后实际观测到的变体字段 + tlv8 重放验证全 708B（含 688B body + 20B MAC）
        replay_pkt = generate_sbsync(
            dsid=int(item['dsid']),
            sync_type=int(item['sync_type']),
            in60=tlvs[6]['val'],
            machine_id18=DEFAULT_MACHINE_ID_18B,
            context=pkt[4:16],
            tlv8=tlvs[8]['val'],
            tlv10=tlvs[10]['val'],
            timestamp=ts,
            nonce4=tlvs[7]['val'],
            tlv9=tlvs[9]['val'],
            tlv11=tlvs[11]['val'],
            tlv13=tlvs[13]['val'],
            tlv_pads=[t['pad'] for t in tlvs],
        )
        exact_708 = (replay_pkt == pkt)
        body688_eq = (replay_pkt[:688] == pkt[:688])
        mac20_eq = (replay_pkt[688:] == pkt[688:])
        if exact_708:
            new_replay_ok += 1
        print(
            f'[NEW] {item["name"]} ({bin_fn}) bin==json:{bin_eq_json} sync_type={item["sync_type"]} '
            f'mac_ok={dec["mac_ok"]} direct_exact={direct_pkt == pkt}'
        )
        print(f'      direct_vs_real_tlv_diffs={diff_tlvs}')
        print(
            f'      tlv8==tlv8_src.val48:{tlvs[8]["val"].hex() == item["tlv8_src"]["val48"]} '
            f'replay_body688={body688_eq} replay_mac20={mac20_eq} EXACT_708B_MATCH={exact_708}'
        )
    print(f'NEW2_SUMMARY: {new_replay_ok}/2 EXACT_708B_MATCH (after aligning observed sync_type=303/304 fields & tlv8)')

    print('\n=== [4] TLV #8 (48B) 与 TLV #10 (103B/106B) 12 样本统计分析 ===')
    all_names = hist7_files + probe3_files + ['S5-new1-out.bin', 'S5-new2-out.bin']
    t8_samples = [all_decrypted[fn]['tlvs'][8]['val'] for fn in all_names]
    st8_12 = _byte_stats(b''.join(t8_samples))
    st8_10 = _byte_stats(b''.join(t8_samples[:10]))
    hds = [
        sum(bin(x ^ y).count('1') for x, y in zip(t8_samples[i], t8_samples[j]))
        for i in range(len(t8_samples)) for j in range(i + 1, len(t8_samples))
    ]
    fixed_pos = [pos for pos in range(48) if len({v[pos] for v in t8_samples}) == 1]
    print(
        f'[TLV#8-12] n={st8_12["n"]}B uniq={st8_12["uniq"]}/256 H={st8_12["entropy"]:.4f} bit/B '
        f'chi2={st8_12["chi2"]:.2f} (df=255, z={st8_12["z"]:.3f}, p={st8_12["p"]:.4f}) '
        f'mean={st8_12["mean"]:.2f} bit1={st8_12["bit1"]:.4f} lag1_r={st8_12["lag1_r"]:.4f}'
    )
    print(
        f'[TLV#8-10] n={st8_10["n"]}B uniq={st8_10["uniq"]}/256 H={st8_10["entropy"]:.4f} bit/B '
        f'chi2={st8_10["chi2"]:.2f} (df=255, p={st8_10["p"]:.4f})'
    )
    print(
        f'[TLV#8-PAIR] pairs={len(hds)} mean_HD={sum(hds)/len(hds):.2f}/384 '
        f'({sum(hds)/len(hds)/384*100:.2f}%) min={min(hds)} max={max(hds)} fixed_pos={fixed_pos}'
    )

    t10_hist10_eq = sum(1 for fn in all_names[:10] if all_decrypted[fn]['tlvs'][10]['val'] == DEFAULT_TLV10)
    t10_all12_eq = sum(1 for fn in all_names if all_decrypted[fn]['tlvs'][10]['val'] == DEFAULT_TLV10)
    t10_new2 = all_decrypted['S5-new2-out.bin']['tlvs'][10]['val']
    lcp = 0
    while lcp < min(len(DEFAULT_TLV10), len(t10_new2)) and DEFAULT_TLV10[lcp] == t10_new2[lcp]:
        lcp += 1
    print(
        f'[TLV#10] hist10_const={t10_hist10_eq}/10 all12_const={t10_all12_eq}/12 '
        f'new1_eq={all_decrypted["S5-new1-out.bin"]["tlvs"][10]["val"] == DEFAULT_TLV10} '
        f'new2_len={len(t10_new2)} common_prefix_with_default={lcp}B'
    )

    pad_all = b''.join(t['pad'] for fn in all_names for t in all_decrypted[fn]['tlvs'])
    st_pad = _byte_stats(pad_all)
    print(
        f'[TLV-PAD] n={st_pad["n"]}B uniq={st_pad["uniq"]}/256 H={st_pad["entropy"]:.4f} bit/B '
        f'chi2={st_pad["chi2"]:.2f} (df=255, p={st_pad["p"]:.4f}) bit1={st_pad["bit1"]:.4f}'
    )

    print('\n=== [5] 动态参数端到端生成-解密闭环自检 ===')
    fresh = generate_sbsync(DEFAULT_DSID, 302, DEFAULT_IN60, DEFAULT_MACHINE_ID_18B)
    fresh_dec = decrypt_sbsync(fresh, dsid=DEFAULT_DSID, machine_id18=DEFAULT_MACHINE_ID_18B)
    fresh_tlvs = fresh_dec['tlvs']
    fresh_ts = int.from_bytes(fresh_tlvs[5]['val'], 'big')
    rt_ok = (
        len(fresh) == 708
        and fresh_dec['header_ok']
        and fresh_dec['mac_ok']
        and all(t['tag_ok'] and t['plen_ok'] and t['vlen_default_ok'] for t in fresh_tlvs)
        and int.from_bytes(fresh_tlvs[0]['val'], 'big') == 302
        and int.from_bytes(fresh_tlvs[1]['val'], 'big') == DEFAULT_DSID
        and fresh_tlvs[6]['val'] == DEFAULT_IN60
        and fresh_tlvs[9]['val'] == struct.pack('>QQ', 0, fresh_ts)
        and len(fresh_tlvs[10]['val']) == PROV_BLOB_DEFAULT_LEN
        and fresh_tlvs[11]['val'] == struct.pack('>Q', fresh_ts + FSI_EXPIRY_WINDOW_SECONDS)
    )
    print(f'[ROUNDTRIP] len={len(fresh)} header_ok={fresh_dec["header_ok"]} mac_ok={fresh_dec["mac_ok"]} 14tlv_roundtrip_ok={rt_ok}')

    return 0 if (hist_ok == len(hist7_files) and probe_ok == len(probe3_files) and new_replay_ok == 2 and rt_ok) else 1


if __name__ == '__main__':
    sys.exit(run_selftest(os.path.dirname(os.path.abspath(__file__))))
