from __future__ import annotations

from dataclasses import dataclass

from .crypto import BLOCK, cbc_decrypt
from .errors import MediaError

CONTAINERS = {
    'moov', 'trak', 'mdia', 'minf', 'stbl', 'moof', 'traf', 'mvex', 'sinf', 'schi', 'stsd', 'edts', 'dinf',
}


@dataclass(frozen=True)
class Box:
    type: str
    start: int
    size: int

    @property
    def payload_start(self) -> int:
        return self.start + 8

    @property
    def end(self) -> int:
        return self.start + self.size


def iter_boxes(data: bytes, start: int = 0, end: int | None = None):
    end = len(data) if end is None else end
    offset = start
    while offset + 8 <= end:
        size = int.from_bytes(data[offset:offset + 4], 'big')
        box_type = data[offset + 4:offset + 8].decode('latin-1')
        header = 8
        if size == 1:
            if offset + 16 > end:
                return
            size = int.from_bytes(data[offset + 8:offset + 16], 'big')
            header = 16
        elif size == 0:
            size = end - offset
        if size < header or offset + size > end:
            raise MediaError('malformed box', box=box_type, offset=offset, size=size)
        yield Box(type=box_type, start=offset, size=size)
        offset += size


def find_path(data: bytes, path: list) -> list:
    current = [(0, len(data))]
    for name in path:
        found = []
        for start, end in current:
            for box in iter_boxes(data, start, end):
                if box.type == name:
                    found.append((box.payload_start, box.end))
        current = found
        if not current:
            return []
    return current


def _sample_entry_child_start(data: bytes, box_type: str, payload: int, end: int) -> int:
    # ISO/IEC 14496-12 puts 28 fixed bytes on AudioSampleEntry and 78 on
    # VisualSampleEntry; synthetic unit-test fixtures use 8 fixed bytes.
    preferred = 78 if box_type in ('encv', 'avc1') else 28
    for skip in (preferred, 8):
        pos = payload + skip
        if pos + 8 > end:
            continue
        try:
            boxes = list(iter_boxes(data, pos, end))
        except MediaError:
            continue
        if boxes and boxes[-1].end == end:
            return pos
    return payload + preferred


def _decode_tenc_payload(payload: bytes) -> dict:
    if len(payload) < 24:
        raise MediaError('tenc box too short')
    version = payload[0]
    # ISO/IEC 23001-7 s8.2: byte 4 reserved, byte 5 crypt/skip (v1+),
    # byte 6 default_isProtected, byte 7 default_Per_Sample_IV_Size,
    # bytes 8..24 default_KID, followed by optional default_constant_IV.
    pattern = payload[5] if version > 0 else 0
    is_protected = payload[6]
    iv_size = payload[7]
    kid = payload[8:24]
    constant_iv = b''
    if is_protected and iv_size == 0 and len(payload) > 24:
        const_len = payload[24]
        if len(payload) < 25 + const_len:
            raise MediaError('tenc constant IV truncated')
        constant_iv = payload[25:25 + const_len]
    return {
        'version': version,
        'is_protected': bool(is_protected),
        'iv_size': iv_size,
        'kid': kid,
        'crypt_byte_block': (pattern >> 4) & 0x0F,
        'skip_byte_block': pattern & 0x0F,
        'constant_iv': constant_iv,
    }


def parse_tenc_entries(data: bytes) -> dict:
    # Returns 1-based sample_description_index -> tenc dict for protected entries.
    entries = find_path(data, ['moov', 'trak', 'mdia', 'minf', 'stbl', 'stsd'])
    if not entries:
        raise MediaError('no stsd found')
    start, end = entries[0]
    sample_entries = list(iter_boxes(data, start + 8, end))
    found = {}
    for index, entry in enumerate(sample_entries, start=1):
        child_start = _sample_entry_child_start(data, entry.type, entry.payload_start, entry.end)
        for sinf in iter_boxes(data, child_start, entry.end):
            if sinf.type != 'sinf':
                continue
            for child in iter_boxes(data, sinf.payload_start, sinf.end):
                if child.type != 'schi':
                    continue
                for tenc in iter_boxes(data, child.payload_start, child.end):
                    if tenc.type != 'tenc':
                        continue
                    found[index] = _decode_tenc_payload(data[tenc.payload_start:tenc.end])
    return found


def parse_tenc(data: bytes) -> dict:
    # moov/trak/mdia/minf/stbl/stsd/<entry>/sinf/schi/tenc
    found = parse_tenc_entries(data)
    if not found:
        raise MediaError('no tenc box under stsd')
    return found[min(found)]


def decrypt_subsamples(sample: bytes, iv: bytes, key: bytes, subsamples, crypt_blocks: int = 0, skip_blocks: int = 0) -> bytes:
    # ISO/IEC 23001-7 cbcs: each subsample protected range uses a continuous
    # AES-128-CBC chain starting from the sample IV.
    if len(iv) not in (8, 16):
        raise MediaError('sample IV must be 8 or 16 bytes', length=len(iv))
    full_iv = iv + b'\x00' * (BLOCK - len(iv)) if len(iv) == 8 else iv
    out = bytearray()
    if not subsamples:
        subsamples = ((0, len(sample)),)
    cursor = 0
    for clear_bytes, encrypted_bytes in subsamples:
        out += sample[cursor:cursor + clear_bytes]
        cursor += clear_bytes
        region = sample[cursor:cursor + encrypted_bytes]
        cursor += encrypted_bytes
        out += _decrypt_region(region, full_iv, key, crypt_blocks, skip_blocks)
    if cursor < len(sample):
        out += sample[cursor:]
    return bytes(out)


def _decrypt_region(region: bytes, iv: bytes, key: bytes, crypt_blocks: int, skip_blocks: int) -> bytes:
    if crypt_blocks == 0 or skip_blocks == 0:
        aligned = len(region) // BLOCK * BLOCK
        if aligned == 0:
            return region
        return cbc_decrypt(key, iv, region[:aligned]) + region[aligned:]
    out = bytearray()
    index = 0
    chain_iv = iv
    pattern = crypt_blocks * BLOCK + skip_blocks * BLOCK
    while index < len(region):
        crypt_end = min(index + crypt_blocks * BLOCK, len(region))
        crypted = region[index:crypt_end]
        aligned = len(crypted) // BLOCK * BLOCK
        if aligned:
            out += cbc_decrypt(key, chain_iv, crypted[:aligned])
            chain_iv = crypted[aligned - BLOCK:aligned]
        out += crypted[aligned:]
        out += region[crypt_end:min(index + pattern, len(region))]
        index += pattern
    return bytes(out)


def _parse_tfhd(moof: bytes, tfhd: Box) -> tuple:
    payload = moof[tfhd.payload_start:tfhd.end]
    flags = int.from_bytes(payload[1:4], 'big')
    pos = 8
    sample_desc_index = 1
    default_sample_size = 0
    if flags & 0x000001:
        pos += 8
    if flags & 0x000002:
        sample_desc_index = int.from_bytes(payload[pos:pos + 4], 'big')
        pos += 4
    if flags & 0x000008:
        pos += 4
    if flags & 0x000010:
        default_sample_size = int.from_bytes(payload[pos:pos + 4], 'big')
        pos += 4
    return sample_desc_index, default_sample_size


def decrypt_fragment(moof: bytes, mdat: bytes, *, key: bytes, tenc: dict, iv: bytes | None = None) -> bytes:
    # Minimal fragmented-MP4 path: trun sample sizes drive the offsets and senc
    # carries per-sample IVs and/or subsample tables. tenc may be a single tenc
    # dict or a 1-based sample_description_index mapping from parse_tenc_entries.
    traf = find_path(moof, ['moof', 'traf'])
    if not traf:
        raise MediaError('moof has no traf')
    tenc_map = tenc if (tenc and all(isinstance(k, int) for k in tenc)) else None
    out = bytearray(mdat)
    for start, end in traf:
        children = list(iter_boxes(moof, start, end))
        truns = [b for b in children if b.type == 'trun']
        sencs = [b for b in children if b.type == 'senc']
        tfhds = [b for b in children if b.type == 'tfhd']
        if not truns:
            continue
        sample_desc_index, default_sample_size = _parse_tfhd(moof, tfhds[0]) if tfhds else (1, 0)
        if tenc_map is not None:
            active_tenc = tenc_map.get(sample_desc_index) or tenc_map[min(tenc_map)]
        else:
            active_tenc = tenc
        iv_size = active_tenc.get('iv_size', 16)
        default_iv = iv or active_tenc.get('constant_iv') or b'\x00' * (iv_size or 16)
        cursor = None
        ivs = _senc_ivs(moof, sencs[0], iv_size=iv_size) if sencs else []
        sample_index = 0
        for trun in truns:
            payload = moof[trun.payload_start:trun.end]
            flags = int.from_bytes(payload[1:4], 'big')
            count = int.from_bytes(payload[4:8], 'big')
            offset = 0
            position = 8
            if flags & 0x000001:
                offset = int.from_bytes(payload[position:position + 4], 'big', signed=True)
                position += 4
            if flags & 0x000004:
                position += 4
            if cursor is None:
                # trun data_offset is relative to the moof; the mdat payload starts
                # right after the moof box header.
                cursor = offset - (len(moof) + 8)
                if cursor < 0:
                    raise MediaError('trun data offset points outside the mdat payload')
            for _ in range(count):
                if flags & 0x000100:
                    position += 4
                if flags & 0x000200:
                    size = int.from_bytes(payload[position:position + 4], 'big')
                    position += 4
                elif default_sample_size > 0:
                    size = default_sample_size
                else:
                    raise MediaError('trun without per-sample sizes is unsupported')
                if flags & 0x000400:
                    position += 4
                if flags & 0x000800:
                    position += 4
                sample = bytes(out[cursor:cursor + size])
                if sample_index < len(ivs):
                    raw_iv, subsamples = ivs[sample_index]
                    sample_iv = raw_iv if raw_iv else default_iv
                else:
                    sample_iv, subsamples = default_iv, ()
                out[cursor:cursor + size] = decrypt_subsamples(
                    sample, sample_iv, key, subsamples,
                    active_tenc.get('crypt_byte_block', 0), active_tenc.get('skip_byte_block', 0),
                )
                cursor += size
                sample_index += 1
    return bytes(out)


def _senc_ivs(moof: bytes, senc: Box, *, iv_size: int = 16) -> list:
    # Each entry is (iv, subsamples); iv is empty when iv_size == 0 (constant IV in tenc).
    payload = moof[senc.payload_start:senc.end]
    if len(payload) < 8:
        return []
    flags = int.from_bytes(payload[1:4], 'big')
    count = int.from_bytes(payload[4:8], 'big')
    position = 8
    entries = []
    for _ in range(count):
        if iv_size > 0:
            iv = payload[position:position + iv_size]
            position += iv_size
        else:
            iv = b''
        subsamples = ()
        if flags & 0x000002:
            subs = int.from_bytes(payload[position:position + 2], 'big')
            position += 2
            pairs = []
            for _ in range(subs):
                clear = int.from_bytes(payload[position:position + 2], 'big')
                encrypted = int.from_bytes(payload[position + 2:position + 6], 'big')
                position += 6
                pairs.append((clear, encrypted))
            subsamples = tuple(pairs)
        entries.append((bytes(iv), subsamples))
    return entries


SAMPLE_ENTRY_ALIAS = {'enca': 'mp4a', 'encv': 'avc1', 'encs': 'mp4a'}
CONTAINERS = CONTAINERS | {'stsd'}


def strip_protection(init: bytes) -> bytes:
    # A decrypted track must stop advertising encryption: a demuxer that still sees
    # enca/encv plus sinf treats the plaintext samples as ciphertext. Box types are
    # four bytes wide, so they are renamed in place and every offset stays valid.
    data = bytearray(init)
    _relabel(data, 0, len(data))
    return bytes(data)


def _relabel(data: bytearray, start: int, end: int) -> None:
    offset = start
    while offset + 8 <= end:
        size = int.from_bytes(data[offset:offset + 4], 'big')
        header = 8
        if size == 1:
            if offset + 16 > end:
                return
            size = int.from_bytes(data[offset + 8:offset + 16], 'big')
            header = 16
        elif size == 0:
            size = end - offset
        if size < header or offset + size > end:
            return
        box_type = data[offset + 4:offset + 8].decode('latin-1')
        payload = offset + header
        if box_type in SAMPLE_ENTRY_ALIAS:
            child_start = _sample_entry_child_start(bytes(data), box_type, payload, offset + size)
            original = _frma(bytes(data), child_start, offset + size)
            name = (original or SAMPLE_ENTRY_ALIAS[box_type])[:4]
            data[offset + 4:offset + 8] = name.encode('latin-1')
            _relabel(data, child_start, offset + size)
        elif box_type == 'sinf':
            data[offset + 4:offset + 8] = b'free'
        elif box_type in CONTAINERS:
            child = payload + 8 if box_type == 'stsd' else payload
            _relabel(data, child, offset + size)
        offset += size


def _frma(data: bytes, start: int, end: int) -> str:
    # sinf/frma records the real format of an encrypted sample entry.
    for box in iter_boxes(data, start, end):
        if box.type != 'sinf':
            continue
        for child in iter_boxes(data, box.payload_start, box.end):
            if child.type != 'frma':
                continue
            payload = data[child.payload_start:child.end]
            if len(payload) >= 4:
                return payload[:4].decode('latin-1').strip()
    return ''