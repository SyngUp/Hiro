"""Test-only MP4 inspection/remux and synthetic encrypted MP4 fixtures moved out of hiro.media / hiro.media_pipeline (R1-030/032/033)."""
from __future__ import annotations

import os
import struct
from pathlib import Path

from hiro.crypto import BLOCK, cbc_encrypt
from hiro.errors import MediaError
from hiro.media import (
    CLASSIC_VIDEO_CHUNK,
    CLASSIC_VIDEO_OFFSET,
    CLASSIC_VIDEO_STRIDE,
    FASTSTART_HEAD_TYPES,
    IMAGE_TYPE_JPEG,
    IMAGE_TYPE_PNG,
    TrackMetadata,
    _iter_raw_boxes,
    _patch_moov_chunk_offsets,
    is_faststart_boxes,
    list_top_level_boxes,
    patch_mfra_offsets,
    patch_moof_base_offsets,
    strip_protection,
    upsert_moov_metadata,
)
from hiro.media_pipeline import _check_output_target, _cleanup_part, _commit_part, _require_tenc_entries, decrypt_segment, finalize_m4a_file, part_path_for


def is_faststart(source: bytes | bytearray | Path | str) -> bool:
    """Return True if the MP4/M4A bytes or file places moov before all mdat/moof boxes."""
    boxes = list_top_level_boxes(source)
    return is_faststart_boxes([b[0].encode('latin-1') for b in boxes])


def remux_mp4_bytes(
    data: bytes,
    *,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
) -> bytes:
    """Inject MP4 metadata/artwork and/or move moov ahead of mdat/moof (faststart)."""
    top = list(_iter_raw_boxes(data))
    if not top:
        return data
    moov_indices = [idx for idx, entry in enumerate(top) if entry[0] == b'moov']
    if not moov_indices:
        return data
    has_meta = metadata is not None and not metadata.is_empty()
    already_faststart = is_faststart_boxes([entry[0] for entry in top])
    if not has_meta and (not faststart or already_faststart):
        return data

    moov_idx = moov_indices[0]
    _, moov_start, _, moov_end = top[moov_idx]
    new_moov = data[moov_start:moov_end]
    if has_meta and metadata is not None:
        new_moov = upsert_moov_metadata(new_moov, metadata)

    if faststart:
        head = [i for i, e in enumerate(top) if e[0] in FASTSTART_HEAD_TYPES and i != moov_idx]
        tail = [i for i in range(len(top)) if i != moov_idx and i not in head]
        order = head + [moov_idx] + tail
    else:
        order = list(range(len(top)))

    def _build_offset_map(moov_len: int) -> list[tuple[int, int, int]]:
        cursor = 0
        mapping: list[tuple[int, int, int]] = []
        for idx in order:
            _bt, b_start, _bp, b_end = top[idx]
            b_len = moov_len if idx == moov_idx else (b_end - b_start)
            mapping.append((b_start, b_end, cursor))
            cursor += b_len
        return mapping

    offset_map = _build_offset_map(len(new_moov))
    patched_moov, resized = _patch_moov_chunk_offsets(new_moov, offset_map)
    if resized:
        offset_map = _build_offset_map(len(patched_moov))
        patched_moov, _ = _patch_moov_chunk_offsets(patched_moov, offset_map)

    out = bytearray()
    for idx in order:
        if idx == moov_idx:
            out += patched_moov
            continue
        b_type, b_start, _bp, b_end = top[idx]
        chunk = data[b_start:b_end]
        if b_type == b'moof':
            chunk = patch_moof_base_offsets(chunk, offset_map)
        elif b_type == b'mfra':
            chunk = patch_mfra_offsets(chunk, offset_map)
        out += chunk
    return bytes(out)


def read_mp4_metadata(source: bytes | bytearray | Path | str) -> dict:
    """Read standard iTunes/MP4 ilst tags and cover artwork info from bytes or file."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        moov_data = None
        for b_type, b_start, _bp, b_end in _iter_raw_boxes(source):
            if b_type == b'moov':
                moov_data = bytes(source[b_start:b_end])
                break
    else:
        path = Path(source)
        moov_data = None
        for b_type, b_start, b_size in list_top_level_boxes(path):
            if b_type == 'moov':
                with path.open('rb') as handle:
                    handle.seek(b_start)
                    moov_data = handle.read(b_size)
                break
    if not moov_data:
        return {}
    top = list(_iter_raw_boxes(moov_data))
    if not top:
        return {}
    _, _, moov_payload, moov_end = top[0]
    ilst_slice = None
    for c_type, _cs, c_payload, c_end in _iter_raw_boxes(moov_data, moov_payload, moov_end):
        if c_type != b'udta':
            continue
        for u_type, _us, u_payload, u_end in _iter_raw_boxes(moov_data, c_payload, c_end):
            if u_type != b'meta' or u_end - u_payload < 4:
                continue
            for m_type, _ms, m_payload, m_end in _iter_raw_boxes(moov_data, u_payload + 4, u_end):
                if m_type == b'ilst':
                    ilst_slice = (m_payload, m_end)
                    break
    if ilst_slice is None:
        return {}
    text_map = {
        b'\xa9nam': 'title',
        b'\xa9ART': 'artist',
        b'\xa9alb': 'album',
        b'aART': 'album_artist',
        b'\xa9day': 'year',
        b'\xa9gen': 'genre',
        b'\xa9wrt': 'composer',
        b'\xa9lyr': 'lyrics',
    }
    result: dict = {}
    for item_type, _is, item_payload, item_end in _iter_raw_boxes(moov_data, ilst_slice[0], ilst_slice[1]):
        for d_type, _ds, d_payload, d_end in _iter_raw_boxes(moov_data, item_payload, item_end):
            if d_type != b'data' or d_end - d_payload < 8:
                continue
            indicator = int.from_bytes(moov_data[d_payload:d_payload + 4], 'big')
            value = moov_data[d_payload + 8:d_end]
            if item_type in text_map:
                result[text_map[item_type]] = value.decode('utf-8', 'replace')
            elif item_type == b'trkn' and len(value) >= 6:
                _, trk, tot = struct.unpack('>HHH', value[:6])
                result['track_number'] = trk
                if tot:
                    result['track_total'] = tot
            elif item_type == b'disk' and len(value) >= 6:
                _, dsk, tot = struct.unpack('>HHH', value[:6])
                result['disc_number'] = dsk
                if tot:
                    result['disc_total'] = tot
            elif item_type == b'covr':
                result['artwork_bytes'] = len(value)
                result['artwork_type'] = 'jpeg' if indicator == IMAGE_TYPE_JPEG else ('png' if indicator == IMAGE_TYPE_PNG else str(indicator))
            break
    return result


def decrypt_media(init: bytes, segments, key: bytes, iv: bytes | None = None, *, strip: bool = True) -> bytes:
    """Decrypt an init segment and sequence of fMP4 segments into an in-memory byte buffer."""
    tencs = _require_tenc_entries(init)
    out = bytearray(strip_protection(init) if strip else init)
    for segment in segments:
        out += decrypt_segment(segment, key, tencs, iv)
    return bytes(out)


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
    stz2_field_size: int | None = None,
) -> bytes:
    """Build a synthetic encrypted non-fragmented Classic MP4/M4V container for offline tests."""
    from hiro.media import CLASSIC_VIDEO_CHUNK, CLASSIC_VIDEO_OFFSET, CLASSIC_VIDEO_STRIDE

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
            if stz2_field_size is None:
                stsz_payload = (0).to_bytes(4, 'big') + (0).to_bytes(4, 'big') + len(enc_samples).to_bytes(4, 'big')
                for s in enc_samples:
                    stsz_payload += len(s).to_bytes(4, 'big')
                size_box = build_box('stsz', stsz_payload)
            else:
                stz2_payload = bytearray(12)
                stz2_payload[7] = stz2_field_size
                stz2_payload[8:12] = len(enc_samples).to_bytes(4, 'big')
                if stz2_field_size == 16:
                    for s in enc_samples:
                        stz2_payload += len(s).to_bytes(2, 'big')
                elif stz2_field_size == 8:
                    for s in enc_samples:
                        stz2_payload.append(len(s))
                elif stz2_field_size == 4:
                    for i in range(0, len(enc_samples), 2):
                        hi = len(enc_samples[i]) & 0x0F
                        lo = (len(enc_samples[i + 1]) & 0x0F) if i + 1 < len(enc_samples) else 0
                        stz2_payload.append((hi << 4) | lo)
                else:
                    raise ValueError(f'unsupported stz2_field_size: {stz2_field_size}')
                size_box = build_box('stz2', bytes(stz2_payload))
            stsc_payload = (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + len(enc_samples).to_bytes(4, 'big') + (1).to_bytes(4, 'big')
            stsc = build_box('stsc', stsc_payload)
            if use_co64:
                co_box = build_box('co64', (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + chunk_offsets[idx].to_bytes(8, 'big'))
            else:
                co_box = build_box('stco', (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + chunk_offsets[idx].to_bytes(4, 'big'))
            stbl = build_box('stbl', stsd + size_box + stsc + co_box)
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
    # ftyp + moov/(mvhd + trak/(tkhd + mdia/(mdhd + hdlr + minf/stbl/stsd/<entry>/sinf/schi/tenc)) + mvex/trex)
    entry_type = 'encv' if video else 'enca'
    handler = b'vide' if video else b'soun'
    timescale = 90000 if video else 44100
    sinf = build_box('sinf', build_box('schi', build_tenc()))
    sample_entry = build_box(entry_type, bytes(8) + sinf)
    stsd = build_box('stsd', (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + sample_entry)
    stbl = build_box('stbl', stsd)
    minf = build_box('minf', stbl)
    mdhd = build_box('mdhd', struct.pack('>IIIII', 0, 0, 0, timescale, 0) + bytes(4))
    hdlr = build_box('hdlr', bytes(8) + handler + bytes(12))
    mdia = build_box('mdia', mdhd + hdlr + minf)
    tkhd = build_box('tkhd', struct.pack('>IIIIII', 0x00000001, 0, 0, 1, 0, 0) + bytes(60))
    trak = build_box('trak', tkhd + mdia)
    mvhd = build_box('mvhd', struct.pack('>IIIII', 0, 0, 0, timescale, 0) + bytes(80))
    trex = build_box('trex', struct.pack('>IIIIII', 0, 1, 1, 1024, 0, 0))
    mvex = build_box('mvex', trex)
    moov = build_box('moov', mvhd + trak + mvex)
    ftyp = build_box('ftyp', b'iso6' + (0).to_bytes(4, 'big') + b'iso6mp41')
    return ftyp + moov


def build_segment(samples, key: bytes, iv: bytes = bytes(16)) -> bytes:
    """Build a minimal encrypted fMP4 media segment (``moof`` + ``mdat``) for tests."""
    # One tfhd + trun with per-sample sizes plus a senc with per-sample IVs.
    encrypted = bytearray()
    sizes = []
    for sample in samples:
        aligned = len(sample) // BLOCK * BLOCK
        cipher = (cbc_encrypt(key, iv, sample[:aligned]) if aligned else b'') + sample[aligned:]
        encrypted += cipher
        sizes.append(len(cipher))
    tfhd = build_box('tfhd', struct.pack('>II', 0x020000, 1))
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
    traf = build_box('traf', tfhd + build_box('trun', bytes(trun_payload)) + build_box('senc', bytes(senc_payload)))
    moof = build_box('moof', traf)
    # data offset is relative to the start of the moof
    data_offset = len(moof) + 8
    patched = bytearray(trun_payload)
    patched[8:12] = data_offset.to_bytes(4, 'big', signed=True)
    traf = build_box('traf', tfhd + build_box('trun', bytes(patched)) + build_box('senc', bytes(senc_payload)))
    moof = build_box('moof', traf)
    mdat = build_box('mdat', bytes(encrypted))
    return moof + mdat
