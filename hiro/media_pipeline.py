from __future__ import annotations

import contextlib
import contextvars
from pathlib import Path

from .crypto import BLOCK, cbc_encrypt
from .errors import MediaError
from .log import format_bytes, get_logger
from .media import Box, decrypt_fragment, find_path, iter_boxes, parse_tenc, parse_tenc_entries, strip_protection

_log = get_logger('media')
_STREAM_TOTAL_SEGMENTS: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    'hiro_stream_total_segments',
    default=None,
)


@contextlib.contextmanager
def segment_progress_context(total_segments: int | None):
    """Provide total segment count to write_plaintext_stream without changing caller signatures."""
    token = _STREAM_TOTAL_SEGMENTS.set(total_segments)
    try:
        yield
    finally:
        _STREAM_TOTAL_SEGMENTS.reset(token)

def parse_segment(segment: bytes):
    # Returns (moof bytes, mdat start offset, mdat bytes) for one media segment.
    boxes = list(iter_boxes(segment))
    moof = None
    mdat_offset = None
    mdat_size = None
    for box in boxes:
        if box.type == 'moof':
            moof = segment[box.start:box.end]
        elif box.type == 'mdat':
            mdat_offset = box.payload_start
            mdat_size = box.end - box.payload_start
    if moof is None or mdat_offset is None:
        raise MediaError('segment needs both moof and mdat')
    return moof, mdat_offset, segment[mdat_offset:mdat_offset + mdat_size]


def decrypt_segment(segment: bytes, key: bytes, tenc: dict, iv: bytes | None = None) -> bytes:
    moof, offset, mdat = parse_segment(segment)
    plain = decrypt_fragment(moof, mdat, key=key, tenc=tenc, iv=iv)
    return segment[:offset] + plain + segment[offset + len(mdat):]


def _require_tenc_entries(init: bytes) -> dict:
    entries = parse_tenc_entries(init)
    if not entries:
        raise MediaError('no tenc box under stsd')
    if not any(entry.get('is_protected') for entry in entries.values()):
        raise MediaError('init segment does not declare protected samples')
    return entries


def decrypt_media(init: bytes, segments, key: bytes, iv: bytes | None = None, *, strip: bool = True) -> bytes:
    tencs = _require_tenc_entries(init)
    out = bytearray(strip_protection(init) if strip else init)
    for segment in segments:
        out += decrypt_segment(segment, key, tencs, iv)
    return bytes(out)


def write_plaintext(path, init: bytes, segments, key: bytes, iv: bytes | None = None, *, strip: bool = True) -> Path:
    data = decrypt_media(init, segments, key, iv, strip=strip)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return target


def write_plaintext_stream(
    path,
    init: bytes,
    segments,
    key: bytes,
    iv: bytes | None = None,
    *,
    strip: bool = True,
    segment_keys=None,
    total_segments: int | None = None,
) -> Path:
    # Same output as write_plaintext, but one segment is held in memory at a time,
    # which matters for full-length lossless tracks. When segment_keys is given,
    # it yields one (key, iv) pair per segment for playlists with key rotation.
    tencs = _require_tenc_entries(init)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    key_iter = iter(segment_keys) if segment_keys is not None else None
    total = total_segments if total_segments is not None else _STREAM_TOTAL_SEGMENTS.get()
    if total is None and hasattr(segments, '__len__'):
        try:
            total = len(segments)
        except TypeError:
            total = None
    step = max(1, (total + 3) // 4) if (total is not None and total > 0) else 5
    init_out = strip_protection(init) if strip else init
    written_bytes = len(init_out)
    count = 0
    last_logged = 0
    with target.open('wb') as handle:
        handle.write(init_out)
        for segment in segments:
            count += 1
            if key_iter is not None:
                seg_key, seg_iv = next(key_iter)
            else:
                seg_key, seg_iv = key, iv
            plain = decrypt_segment(segment, seg_key, tencs, seg_iv)
            handle.write(plain)
            written_bytes += len(plain)
            if total is not None and total > 0:
                if count % step == 0 or count == total:
                    pct = min(100, int(round(count * 100.0 / total)))
                    _log.info('segments: %d/%d (%d%%, %s)', count, total, pct, format_bytes(written_bytes))
                    last_logged = count
            elif count % step == 0:
                _log.info('segments: %d downloaded/decrypted (%s)', count, format_bytes(written_bytes))
                last_logged = count
    if count > 0 and count != last_logged:
        if total is not None and total > 0:
            pct = min(100, int(round(count * 100.0 / total)))
            _log.info('segments: %d/%d (%d%%, %s)', count, total, pct, format_bytes(written_bytes))
        else:
            _log.info('segments: %d downloaded/decrypted (%s)', count, format_bytes(written_bytes))
    return target


def build_box(box_type: str, payload: bytes) -> bytes:
    return (8 + len(payload)).to_bytes(4, 'big') + box_type.encode('ascii') + payload


def build_tenc(crypt_blocks: int = 0, skip_blocks: int = 0, iv_size: int = 16) -> bytes:
    payload = bytearray(24)
    payload[0] = 0          # version 0
    payload[6] = 1          # default_isProtected
    payload[7] = iv_size    # default_Per_Sample_IV_Size
    payload[8:24] = bytes(range(16))
    return build_box('tenc', bytes(payload))


def build_init(video: bool = False) -> bytes:
    # ftyp + moov/trak/mdia/minf/stbl/stsd/<entry>/sinf/schi/tenc
    entry_type = 'encv' if video else 'enca'
    sinf = build_box('sinf', build_box('schi', build_tenc()))
    sample_entry = build_box(entry_type, bytes(8) + sinf)
    stsd = build_box('stsd', (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + sample_entry)
    stbl = build_box('stbl', stsd)
    minf = build_box('minf', stbl)
    mdia = build_box('mdia', minf)
    trak = build_box('trak', mdia)
    moov = build_box('moov', trak)
    ftyp = build_box('ftyp', b'iso6' + (0).to_bytes(4, 'big') + b'iso6mp41')
    return ftyp + moov


def build_segment(samples, key: bytes, iv: bytes = bytes(16)) -> bytes:
    # One trun with per-sample sizes plus a senc with per-sample IVs.
    encrypted = bytearray()
    sizes = []
    for sample in samples:
        aligned = len(sample) // BLOCK * BLOCK
        cipher = (cbc_encrypt(key, iv, sample[:aligned]) if aligned else b'') + sample[aligned:]
        encrypted += cipher
        sizes.append(len(cipher))
    trun_payload = bytearray()
    trun_payload += bytes([0, 0x00, 0x02, 0x01])  # version 0, flags: data-offset + sample-size
    trun_payload += len(sizes).to_bytes(4, 'big')
    data_offset = 0  # patched below once the moof size is known
    trun_payload += data_offset.to_bytes(4, 'big', signed=True)
    for size in sizes:
        trun_payload += size.to_bytes(4, 'big')
    senc_payload = bytearray()
    senc_payload += bytes([0, 0, 0, 0])
    senc_payload += len(sizes).to_bytes(4, 'big')
    for _ in sizes:
        senc_payload += iv
    traf = build_box('traf', build_box('trun', bytes(trun_payload)) + build_box('senc', bytes(senc_payload)))
    moof = build_box('moof', traf)
    # data offset is relative to the start of the moof
    data_offset = len(moof) + 8
    patched = bytearray(trun_payload)
    patched[8:12] = data_offset.to_bytes(4, 'big', signed=True)
    traf = build_box('traf', build_box('trun', bytes(patched)) + build_box('senc', bytes(senc_payload)))
    moof = build_box('moof', traf)
    mdat = build_box('mdat', bytes(encrypted))
    return moof + mdat
