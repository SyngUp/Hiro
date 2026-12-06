"""Fragmented MP4 decryption pipeline, streaming file writer, and HLS media acquisition."""

from __future__ import annotations

import contextlib
import contextvars
import errno
import os
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from pathlib import Path
from urllib.parse import urljoin

from . import m3u8 as playlist_mod
from .crypto import BLOCK, cbc_encrypt
from .errors import ConfigError, MediaError, NetError, PlaylistError
from .log import format_bytes, get_logger, sanitize_url
from .media import (
    Box,
    FASTSTART_HEAD_TYPES,
    TrackMetadata,
    _patch_moov_chunk_offsets,
    decrypt_classic_mp4,
    decrypt_fragment,
    find_path,
    is_faststart_boxes,
    iter_boxes,
    list_top_level_boxes,
    parse_tenc,
    parse_tenc_entries,
    patch_mfra_offsets,
    patch_moof_base_offsets,
    strip_protection,
    upsert_moov_metadata,
)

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
    """Extract ``(moof_bytes, mdat_payload_offset, mdat_bytes)`` from one fMP4 media segment."""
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
    """Decrypt a single fMP4 media segment and return the plaintext segment bytes."""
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
    """Decrypt an init segment and sequence of fMP4 segments into an in-memory byte buffer."""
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


_STREAM_COPY_CHUNK = 1024 * 1024


def finalize_m4a_file(
    path,
    *,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
) -> Path:
    """Stream-remux an MP4/M4A file in place with faststart (moov first) and/or metadata tags."""
    target = Path(path)
    top = list_top_level_boxes(target)
    if not top:
        return target
    moov_indices = [idx for idx, entry in enumerate(top) if entry[0] == 'moov']
    if not moov_indices:
        return target
    has_meta = metadata is not None and not metadata.is_empty()
    already_faststart = is_faststart_boxes([entry[0].encode('latin-1') for entry in top])
    if not has_meta and (not faststart or already_faststart):
        return target

    moov_idx = moov_indices[0]
    _, moov_start, moov_size = top[moov_idx]
    with target.open('rb') as src:
        src.seek(moov_start)
        new_moov = src.read(moov_size)
    if has_meta and metadata is not None:
        new_moov = upsert_moov_metadata(new_moov, metadata)

    if faststart:
        head = [
            i for i, e in enumerate(top)
            if e[0].encode('latin-1') in FASTSTART_HEAD_TYPES and i != moov_idx
        ]
        tail = [i for i in range(len(top)) if i != moov_idx and i not in head]
        order = head + [moov_idx] + tail
    else:
        order = list(range(len(top)))

    def _build_offset_map(moov_len: int) -> list[tuple[int, int, int]]:
        cursor = 0
        mapping: list[tuple[int, int, int]] = []
        for idx in order:
            _bt, b_start, b_size = top[idx]
            b_len = moov_len if idx == moov_idx else b_size
            mapping.append((b_start, b_start + b_size, cursor))
            cursor += b_len
        return mapping

    offset_map = _build_offset_map(len(new_moov))
    patched_moov, resized = _patch_moov_chunk_offsets(new_moov, offset_map)
    if resized:
        offset_map = _build_offset_map(len(patched_moov))
        patched_moov, _ = _patch_moov_chunk_offsets(patched_moov, offset_map)

    tmp = target.with_name(target.name + '.mux.part')
    try:
        with target.open('rb') as src, tmp.open('wb') as dst:
            for idx in order:
                if idx == moov_idx:
                    dst.write(patched_moov)
                    continue
                b_type, b_start, b_size = top[idx]
                src.seek(b_start)
                if b_type in ('moof', 'mfra'):
                    raw = src.read(b_size)
                    if b_type == 'moof':
                        raw = patch_moof_base_offsets(raw, offset_map)
                    else:
                        raw = patch_mfra_offsets(raw, offset_map)
                    dst.write(raw)
                else:
                    remaining = b_size
                    while remaining > 0:
                        chunk = src.read(min(_STREAM_COPY_CHUNK, remaining))
                        if not chunk:
                            raise MediaError('unexpected EOF while remuxing box', box=b_type)
                        dst.write(chunk)
                        remaining -= len(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp, target)
    except BaseException:
        _cleanup_part(tmp)
        raise
    return target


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
    metadata: TrackMetadata | None = None,
    faststart: bool = False,
) -> Path:
    """Decrypt media in memory and atomically write the output file with optional M4A metadata."""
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
        if faststart or (metadata is not None and not metadata.is_empty()):
            finalize_m4a_file(part, metadata=metadata, faststart=faststart)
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
    metadata: TrackMetadata | None = None,
    faststart: bool = False,
) -> Path:
    """Stream-decrypt media segments to disk with optional key rotation and M4A finalization."""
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
        if faststart or (metadata is not None and not metadata.is_empty()):
            finalize_m4a_file(part, metadata=metadata, faststart=faststart)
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


DEFAULT_CONCURRENCY = 4
MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 8
DEFAULT_SEGMENT_RETRIES = 2
DEFAULT_SEGMENT_BACKOFF = 0.5
RETRYABLE_SEGMENT_STATUSES = frozenset({408, 429, 500, 502, 503, 504})


def validate_concurrency(value: int) -> int:
    """Validate segment download concurrency (1..8)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(
            f'concurrency must be an integer between {MIN_CONCURRENCY} and {MAX_CONCURRENCY}',
            concurrency=value,
        )
    if value < MIN_CONCURRENCY or value > MAX_CONCURRENCY:
        raise ConfigError(
            f'concurrency must be between {MIN_CONCURRENCY} and {MAX_CONCURRENCY}',
            concurrency=value,
        )
    return value


def _is_ssl_error_text(error: BaseException) -> bool:
    text = str(error).lower()
    return (
        'certificate_verify_failed' in text
        or 'certificate verify failed' in text
        or 'unable to get local issuer certificate' in text
        or 'self-signed certificate' in text
        or 'self signed certificate' in text
        or 'ssl:' in text
    )


def _fetch_range_with_retry(
    http,
    url: str,
    headers: dict | None,
    byte_range: tuple[int, int] | None = None,
    *,
    label: str = 'segment',
    retries: int = DEFAULT_SEGMENT_RETRIES,
    backoff_base: float = DEFAULT_SEGMENT_BACKOFF,
    sleep_fn=time.sleep,
) -> bytes:
    """Fetch an idempotent GET/Range media resource with bounded retry on transient failures."""
    req_headers = dict(headers or {})
    if byte_range is not None:
        start, length = byte_range
        req_headers['Range'] = 'bytes=%d-%d' % (start, start + length - 1)
    max_retries = max(0, int(retries))
    attempt = 0
    while True:
        try:
            response = http(url, b'', req_headers, 'GET')
        except (NetError, OSError) as exc:
            if attempt < max_retries and not _is_ssl_error_text(exc):
                delay = float(backoff_base) * (2 ** attempt)
                attempt += 1
                _log.debug(
                    'segment retry %d/%d after %.2fs for %s %s (%s)',
                    attempt,
                    max_retries,
                    delay,
                    label,
                    sanitize_url(url),
                    type(exc).__name__,
                )
                if delay > 0:
                    sleep_fn(delay)
                continue
            raise
        status = int(getattr(response, 'status', 0) or 0)
        if status in (200, 206):
            return response.body
        if status in RETRYABLE_SEGMENT_STATUSES and attempt < max_retries:
            delay = float(backoff_base) * (2 ** attempt)
            attempt += 1
            _log.debug(
                'segment retry %d/%d after %.2fs for %s %s (HTTP %d)',
                attempt,
                max_retries,
                delay,
                label,
                sanitize_url(url),
                status,
            )
            if delay > 0:
                sleep_fn(delay)
            continue
        raise PlaylistError(f'{label} HTTP {status}', status=status)


def iter_segments_concurrent(
    parts,
    fetch_part,
    *,
    concurrency: int = DEFAULT_CONCURRENCY,
):
    """Fetch segments concurrently via ThreadPoolExecutor and yield bodies strictly in part index order."""
    workers = validate_concurrency(concurrency)
    items = list(parts)
    total = len(items)
    if total == 0:
        return
    if workers == 1 or total == 1:
        for idx, part in enumerate(items):
            yield fetch_part(idx, part)
        return

    max_workers = min(workers, total)
    max_window = max(max_workers * 2, max_workers)
    pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix='hiro-seg')
    in_flight: dict[Future, int] = {}
    ready: dict[int, bytes] = {}
    next_submit = 0
    next_emit = 0
    failed = False
    try:
        while next_emit < total:
            while (
                next_submit < total
                and len(in_flight) < max_workers
                and (next_submit - next_emit) < max_window
            ):
                idx = next_submit
                fut = pool.submit(fetch_part, idx, items[idx])
                in_flight[fut] = idx
                next_submit += 1
            done, _ = wait(in_flight, return_when=FIRST_COMPLETED)
            for fut in done:
                idx = in_flight.pop(fut)
                ready[idx] = fut.result()
            while next_emit in ready:
                yield ready.pop(next_emit)
                next_emit += 1
    except BaseException:
        failed = True
        for fut in in_flight:
            fut.cancel()
        raise
    finally:
        pool.shutdown(wait=not failed, cancel_futures=failed)


def _join_media_url(base_url: str, uri: str) -> str:
    if uri.startswith(('http://', 'https://')):
        return uri
    return urljoin(base_url, uri)


def download_and_decrypt_segments(
    http,
    media,
    key: bytes,
    iv: bytes,
    base_url: str,
    out_path,
    headers: dict | None = None,
    *,
    keys_by_uri: dict | None = None,
    overwrite: bool = False,
    keep_part_on_error: bool = False,
    metadata: TrackMetadata | None = None,
    faststart: bool = False,
    concurrency: int = DEFAULT_CONCURRENCY,
    segment_retries: int = DEFAULT_SEGMENT_RETRIES,
    segment_backoff: float = DEFAULT_SEGMENT_BACKOFF,
    sleep_fn=time.sleep,
) -> Path:
    """Download HLS/fMP4 segments (optionally concurrently), decrypt in index order, and commit atomically."""
    workers = validate_concurrency(concurrency)
    target = Path(out_path)
    _check_output_target(target, overwrite=overwrite)

    init_bytes = b''
    if media.map_uri:
        map_range = playlist_mod.parse_range(media.map_range) if getattr(media, 'map_range', '') else None
        init_bytes = _fetch_range_with_retry(
            http,
            _join_media_url(base_url, media.map_uri),
            headers,
            map_range,
            label='init segment',
            retries=segment_retries,
            backoff_base=segment_backoff,
            sleep_fn=sleep_fn,
        )

    parts = getattr(media, 'parts', ()) or tuple(playlist_mod.MediaPart(uri=uri) for uri in media.segments)

    def _fetch_part(idx: int, part) -> bytes:
        byte_range = (part.offset, part.length) if getattr(part, 'ranged', False) else None
        return _fetch_range_with_retry(
            http,
            _join_media_url(base_url, part.uri),
            headers,
            byte_range,
            label=f'segment {idx}',
            retries=segment_retries,
            backoff_base=segment_backoff,
            sleep_fn=sleep_fn,
        )

    segment_keys = None
    if keys_by_uri:
        def _part_keys():
            for part in parts:
                uri = part.key.uri if getattr(part, 'key', None) else ''
                entry = keys_by_uri.get(uri)
                if entry is None:
                    yield key, iv
                elif hasattr(entry, 'key') and hasattr(entry, 'iv'):
                    yield entry.key, entry.iv
                else:
                    yield entry[0], entry[1]
        segment_keys = _part_keys()

    bodies = iter_segments_concurrent(parts, _fetch_part, concurrency=workers)
    return write_plaintext_stream(
        target,
        init_bytes,
        bodies,
        key,
        iv,
        segment_keys=segment_keys,
        total_segments=len(parts),
        overwrite=overwrite,
        keep_part_on_error=keep_part_on_error,
        metadata=metadata,
        faststart=faststart,
    )


CLASSIC_DOWNLOAD_CHUNK_BYTES = 8 * 1024 * 1024


def _download_classic_bytes(
    http,
    url: str,
    headers: dict | None,
    *,
    expected_size: int | None = None,
    retries: int = DEFAULT_SEGMENT_RETRIES,
    backoff_base: float = DEFAULT_SEGMENT_BACKOFF,
    sleep_fn=time.sleep,
) -> bytes:
    if expected_size is not None and expected_size > CLASSIC_DOWNLOAD_CHUNK_BYTES:
        first = _fetch_range_with_retry(
            http,
            url,
            headers,
            byte_range=(0, CLASSIC_DOWNLOAD_CHUNK_BYTES),
            label='classic chunk 1',
            retries=retries,
            backoff_base=backoff_base,
            sleep_fn=sleep_fn,
        )
        if len(first) >= expected_size:
            return first
        buf = bytearray(first)
        offset = len(buf)
        chunk_idx = 2
        last_log_t = time.monotonic()
        while offset < expected_size:
            length = min(CLASSIC_DOWNLOAD_CHUNK_BYTES, expected_size - offset)
            chunk = _fetch_range_with_retry(
                http,
                url,
                headers,
                byte_range=(offset, length),
                label=f'classic chunk {chunk_idx}',
                retries=retries,
                backoff_base=backoff_base,
                sleep_fn=sleep_fn,
            )
            if not chunk:
                break
            buf.extend(chunk)
            offset += len(chunk)
            chunk_idx += 1
            now = time.monotonic()
            if now - last_log_t >= 2.0 or offset >= expected_size:
                pct = min(100, int(offset * 100 / expected_size))
                _log.info('classic download: %s / %s (%d%%)', format_bytes(offset), format_bytes(expected_size), pct)
                last_log_t = now
        return bytes(buf)

    return _fetch_range_with_retry(
        http,
        url,
        headers,
        byte_range=None,
        label='classic asset',
        retries=retries,
        backoff_base=backoff_base,
        sleep_fn=sleep_fn,
    )


def download_and_decrypt_classic(
    http,
    asset,
    keys_by_track: dict,
    out_path,
    *,
    headers: dict | None = None,
    overwrite: bool = False,
    keep_part_on_error: bool = False,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
    verify_chunks: bool = True,
    patch_boxes: bool = True,
    retries: int = DEFAULT_SEGMENT_RETRIES,
    backoff_base: float = DEFAULT_SEGMENT_BACKOFF,
    sleep_fn=time.sleep,
) -> tuple[Path, dict]:
    """Download, verify, decrypt, and atomically commit a non-fragmented Classic MP4/M4V/M4P asset."""
    from .classic import verify_classic_chunks

    target = Path(out_path)
    _check_output_target(target, overwrite=overwrite)
    target.parent.mkdir(parents=True, exist_ok=True)
    part = part_path_for(target)
    try:
        raw = _download_classic_bytes(
            http,
            asset.url,
            headers,
            expected_size=getattr(asset, 'file_size', None),
            retries=retries,
            backoff_base=backoff_base,
            sleep_fn=sleep_fn,
        )
        chunk_report = None
        if verify_chunks:
            chunk_report = verify_classic_chunks(
                raw,
                getattr(asset, 'chunks', None),
                expected_md5=getattr(asset, 'md5', '') or '',
                expected_size=getattr(asset, 'file_size', None),
            )
            if not chunk_report['ok']:
                raise MediaError(
                    'classic asset integrity check failed: ' + '; '.join(chunk_report['errors']),
                    errors=chunk_report['errors'],
                )
        plaintext, dec_stats = decrypt_classic_mp4(raw, keys_by_track, patch_boxes=patch_boxes)
        part.write_bytes(plaintext)
        apply_meta = metadata is not None and not metadata.is_empty()
        if apply_meta or faststart:
            finalize_m4a_file(
                part,
                metadata=metadata if apply_meta else None,
                faststart=faststart,
            )
        _commit_part(part, target, overwrite=overwrite)
    except BaseException:
        if not keep_part_on_error:
            _cleanup_part(part)
        raise
    info = {
        'tracks_decrypted': dec_stats['tracks_decrypted'],
        'boxes_patched': dec_stats['boxes_patched'],
        'total_bytes': target.stat().st_size,
        'chunk_verification': chunk_report,
        'faststart': bool(faststart),
        'metadata_applied': bool(apply_meta),
    }
    return target, info


def build_classic_mp4(
    *,
    audio_samples: list[bytes] | None = None,
    audio_key: bytes | None = None,
    audio_iv: bytes | None = None,
    video_samples: list[bytes] | None = None,
    video_key: bytes | None = None,
    video_iv: bytes | None = None,
    subtitle_samples: list[bytes] | None = None,
    subtitle_key: bytes | None = None,
    subtitle_iv: bytes | None = None,
    use_co64: bool = False,
) -> bytes:
    """Build a synthetic encrypted non-fragmented Classic MP4/M4V container for offline tests."""
    from .media import CLASSIC_VIDEO_CHUNK, CLASSIC_VIDEO_OFFSET, CLASSIC_VIDEO_STRIDE

    def _enc_full(sample: bytes, k: bytes, iv: bytes) -> bytes:
        nblk = (len(sample) // BLOCK) * BLOCK
        return (cbc_encrypt(k, iv, sample[:nblk]) if nblk else b'') + sample[nblk:]

    def _enc_video(sample: bytes, k: bytes, iv: bytes) -> bytes:
        buf = bytearray(sample)
        chunks: list[tuple[int, int]] = []
        pos = CLASSIC_VIDEO_OFFSET
        while pos < len(buf):
            nblk = (min(CLASSIC_VIDEO_CHUNK, len(buf) - pos) // BLOCK) * BLOCK
            if nblk > 0:
                chunks.append((pos, nblk))
            pos += CLASSIC_VIDEO_STRIDE
        if chunks:
            cat = b''.join(bytes(buf[p : p + n]) for p, n in chunks)
            ct = cbc_encrypt(k, iv, cat)
            cur = 0
            for p, n in chunks:
                buf[p : p + n] = ct[cur : cur + n]
                cur += n
        return bytes(buf)

    tracks_spec: list[tuple[bytes, str, list[bytes]]] = []
    if video_samples is not None and video_key is not None and video_iv is not None:
        tracks_spec.append((b'vide', 'drmi', [_enc_video(s, video_key, video_iv) for s in video_samples]))
    if audio_samples is not None and audio_key is not None and audio_iv is not None:
        tracks_spec.append((b'soun', 'drms', [_enc_full(s, audio_key, audio_iv) for s in audio_samples]))
    if subtitle_samples is not None and subtitle_key is not None and subtitle_iv is not None:
        tracks_spec.append((b'clcp', 'c608', [_enc_full(s, subtitle_key, subtitle_iv) for s in subtitle_samples]))
    if not tracks_spec:
        raise ValueError('build_classic_mp4 requires at least one track')

    ftyp = build_box('ftyp', b'M4V ' + (0).to_bytes(4, 'big') + b'M4V mp42isom')

    def _build_moov(chunk_offsets: list[int]) -> bytes:
        traks = bytearray()
        for idx, (handler, entry_4cc, enc_samples) in enumerate(tracks_spec):
            hdlr_payload = (0).to_bytes(4, 'big') + (0).to_bytes(4, 'big') + handler + bytes(12)
            hdlr = build_box('hdlr', hdlr_payload)
            sinf = build_box('sinf', build_box('frma', (b'avc1' if entry_4cc == 'drmi' else b'mp4a')))
            sample_entry = build_box(entry_4cc, bytes(8) + sinf)
            stsd = build_box('stsd', (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + sample_entry)
            stsz_payload = (0).to_bytes(4, 'big') + (0).to_bytes(4, 'big') + len(enc_samples).to_bytes(4, 'big')
            for s in enc_samples:
                stsz_payload += len(s).to_bytes(4, 'big')
            stsz = build_box('stsz', stsz_payload)
            stsc_payload = (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + len(enc_samples).to_bytes(4, 'big') + (1).to_bytes(4, 'big')
            stsc = build_box('stsc', stsc_payload)
            if use_co64:
                co_box = build_box('co64', (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + chunk_offsets[idx].to_bytes(8, 'big'))
            else:
                co_box = build_box('stco', (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + chunk_offsets[idx].to_bytes(4, 'big'))
            stbl = build_box('stbl', stsd + stsz + stsc + co_box)
            minf = build_box('minf', stbl)
            mdia = build_box('mdia', hdlr + minf)
            traks += build_box('trak', mdia)
        return build_box('moov', bytes(traks))

    dummy_moov = _build_moov([0] * len(tracks_spec))
    mdat_data_start = len(ftyp) + len(dummy_moov) + 8
    offsets: list[int] = []
    mdat_payload = bytearray()
    for _h, _e, enc_samples in tracks_spec:
        offsets.append(mdat_data_start + len(mdat_payload))
        for s in enc_samples:
            mdat_payload += s
    moov = _build_moov(offsets)
    assert len(moov) == len(dummy_moov)
    mdat = build_box('mdat', bytes(mdat_payload))
    return ftyp + moov + mdat


def build_box(box_type: str, payload: bytes) -> bytes:
    """Build a standard 8-byte-header ISO BMFF box from its 4CC type and payload."""
    return (8 + len(payload)).to_bytes(4, 'big') + box_type.encode('ascii') + payload


def build_tenc(crypt_blocks: int = 0, skip_blocks: int = 0, iv_size: int = 16) -> bytes:
    """Build a synthetic ``tenc`` box for test fixtures."""
    payload = bytearray(24)
    payload[0] = 0          # version 0
    payload[6] = 1          # default_isProtected
    payload[7] = iv_size    # default_Per_Sample_IV_Size
    payload[8:24] = bytes(range(16))
    return build_box('tenc', bytes(payload))


def build_init(video: bool = False) -> bytes:
    """Build a minimal protected fMP4 initialization segment for tests."""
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
    """Build a minimal encrypted fMP4 media segment (``moof`` + ``mdat``) for tests."""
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
