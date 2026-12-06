from __future__ import annotations

import contextlib
import contextvars
import errno
import os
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


def part_path_for(path) -> Path:
    """Return the temporary .part path co-located with the target output file."""
    target = Path(path)
    return target.with_name(target.name + '.part')


def _refuse_overwrite(target: Path) -> MediaError:
    return MediaError(
        'output file already exists; refusing to overwrite '
        '(remove the existing file, choose another output path, or pass overwrite=True)',
        path=str(target),
    )


def _check_output_target(target: Path, *, overwrite: bool) -> None:
    if target.is_dir():
        raise MediaError('output path is a directory', path=str(target))
    if not overwrite and (target.exists() or target.is_symlink()):
        raise _refuse_overwrite(target)


def _cleanup_part(part: Path) -> None:
    try:
        part.unlink()
    except OSError:
        pass


def _commit_part(part: Path, target: Path, *, overwrite: bool) -> None:
    if overwrite:
        os.replace(part, target)
        return
    if target.exists() or target.is_symlink():
        raise _refuse_overwrite(target)
    if os.name == 'nt':
        try:
            os.rename(part, target)
            return
        except FileExistsError as exc:
            raise _refuse_overwrite(target) from exc
    try:
        os.link(part, target)
    except FileExistsError as exc:
        raise _refuse_overwrite(target) from exc
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.EXDEV, errno.EMLINK):
            raise
        if target.exists() or target.is_symlink():
            raise _refuse_overwrite(target) from exc
        os.replace(part, target)
        return
    _cleanup_part(part)


def write_plaintext(
    path,
    init: bytes,
    segments,
    key: bytes,
    iv: bytes | None = None,
    *,
    strip: bool = True,
    overwrite: bool = False,
    keep_part_on_error: bool = False,
) -> Path:
    target = Path(path)
    _check_output_target(target, overwrite=overwrite)
    data = decrypt_media(init, segments, key, iv, strip=strip)
    target.parent.mkdir(parents=True, exist_ok=True)
    part = part_path_for(target)
    try:
        with part.open('wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _commit_part(part, target, overwrite=overwrite)
    except BaseException:
        if not keep_part_on_error:
            _cleanup_part(part)
        raise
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
    overwrite: bool = False,
    keep_part_on_error: bool = False,
) -> Path:
    # Same output as write_plaintext, but one segment is held in memory at a time,
    # which matters for full-length lossless tracks. When segment_keys is given,
    # it yields one (key, iv) pair per segment for playlists with key rotation.
    target = Path(path)
    _check_output_target(target, overwrite=overwrite)
    tencs = _require_tenc_entries(init)
    target.parent.mkdir(parents=True, exist_ok=True)
    part = part_path_for(target)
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
    try:
        with part.open('wb') as handle:
            handle.write(init_out)
            handle.flush()
            for segment in segments:
                count += 1
                if key_iter is not None:
                    seg_key, seg_iv = next(key_iter)
                else:
                    seg_key, seg_iv = key, iv
                plain = decrypt_segment(segment, seg_key, tencs, seg_iv)
                handle.write(plain)
                handle.flush()
                written_bytes += len(plain)
                if total is not None and total > 0:
                    if count % step == 0 or count == total:
                        pct = min(100, int(round(count * 100.0 / total)))
                        _log.info('segments: %d/%d (%d%%, %s)', count, total, pct, format_bytes(written_bytes))
                        last_logged = count
                elif count % step == 0:
                    _log.info('segments: %d downloaded/decrypted (%s)', count, format_bytes(written_bytes))
                    last_logged = count
            handle.flush()
            os.fsync(handle.fileno())
        _commit_part(part, target, overwrite=overwrite)
    except BaseException:
        if not keep_part_on_error:
            _cleanup_part(part)
        raise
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
