"""Pure-Python fragmented MP4 to progressive MP4 conversion (bounded memory).

Rebuild stts/stsc/stsz/stco (or co64) sample tables from fragmented moof/trun
metadata, drop mvex, and stream the media payload into one or more mdat boxes
(each capped below 2 GiB). Bit-identical content, no re-encode, no external
binaries. Ported for Hiro from the amdecrypt-ref defrag design, rewritten on top
of hiro.media ISO-BMFF primitives.
"""

from __future__ import annotations

import mmap
import os
import struct
from pathlib import Path
from typing import Any, Callable

from .errors import MediaError
from .media import _iter_raw_boxes, _pack_box

# Keep every emitted mdat payload below 2 GiB so the 8-byte header path stays valid.
_MAX_MDAT_PAYLOAD = 0x7FFFFF00
_MAX_SINGLE_SAMPLE = 0xFFFFFFFF - 16

AudioFallback = dict


def _u16(value: int) -> bytes:
    return struct.pack(">H", value)


def _u32(value: int) -> bytes:
    return struct.pack(">I", value)


def _u64(value: int) -> bytes:
    return struct.pack(">Q", value)


def _full_box(box_type: bytes, version: int, flags: int, payload: bytes) -> bytes:
    return _pack_box(box_type, struct.pack(">I", (version << 24) | flags) + payload)


def _read_uint(data: Any, offset: int, width: int) -> int:
    return int.from_bytes(bytes(data[offset:offset + width]), "big")


def iter_children(container: bytes) -> list[tuple[bytes, int, int, int]]:
    """Yield (type, start, payload_start, end) for the direct children of one box."""
    boxes = list(_iter_raw_boxes(container, 0, len(container)))
    if not boxes:
        return []
    _box_type, _start, payload_start, end = boxes[0]
    return list(_iter_raw_boxes(container, payload_start, end))


def find_child(container: bytes, box_type: bytes):
    """Return the first direct child box span of the requested type, or None."""
    for child in iter_children(container):
        if child[0] == box_type:
            return child
    return None


def _child_bytes(container: bytes, span: tuple[bytes, int, int, int]) -> bytes:
    return bytes(container[span[1]:span[3]])


def trak_track_id(trak: bytes) -> int:
    """Return the track_ID field from a trak tkhd box."""
    span = find_child(trak, b"tkhd")
    if span is None:
        return 0
    payload = trak[span[2]:span[3]]
    version = payload[0]
    off = 20 if version == 1 else 12
    if len(payload) < off + 4:
        return 0
    return _read_uint(payload, off, 4)


def _trak_mdhd(trak: bytes):
    mdia_span = find_child(trak, b"mdia")
    if mdia_span is None:
        return None
    mdia = bytes(trak[mdia_span[1]:mdia_span[3]])
    mdhd_span = find_child(mdia, b"mdhd")
    if mdhd_span is None:
        return None
    return mdia[mdhd_span[1]:mdhd_span[3]]


def trak_timescale(trak: bytes) -> int:
    """Return the media timescale from a trak mdhd box."""
    mdhd = _trak_mdhd(trak)
    if mdhd is None:
        return 0
    payload = mdhd[8:]
    version = payload[0]
    off = 20 if version == 1 else 12
    if len(payload) < off + 4:
        return 0
    return _read_uint(payload, off, 4)


def parse_mvhd(moov: bytes) -> tuple[int, int]:
    """Return (timescale, duration) from a moov mvhd box."""
    span = find_child(moov, b"mvhd")
    if span is None:
        raise MediaError("moov has no mvhd")
    payload = moov[span[2]:span[3]]
    version = payload[0]
    if version == 1:
        return _read_uint(payload, 20, 4), _read_uint(payload, 24, 8)
    return _read_uint(payload, 12, 4), _read_uint(payload, 16, 4)


def parse_trex_defaults(moov: bytes) -> dict[int, tuple[int, int, int]]:
    """Return per-track (default_duration, default_size, default_flags) from mvex trex boxes."""
    defaults: dict[int, tuple[int, int, int]] = {}
    span = find_child(moov, b"mvex")
    if span is None:
        return defaults
    mvex = bytes(moov[span[1]:span[3]])
    for child in iter_children(mvex):
        if child[0] != b"trex":
            continue
        payload = mvex[child[2]:child[3]]
        if len(payload) < 24:
            continue
        track_id = _read_uint(payload, 4, 4)
        duration = _read_uint(payload, 12, 4)
        size = _read_uint(payload, 16, 4)
        flags = _read_uint(payload, 20, 4)
        defaults[track_id] = (duration, size, flags)
    return defaults


_SAMPLE_ENTRY_FALLBACK = {
    b"mp4a": 1024,
    b"enca": 1024,
    b"ac-3": 1536,
    b"ec-3": 1536,
    b"alac": 4096,
}


def trak_sample_fallback(trak: bytes) -> int:
    """Return a codec-derived sample duration fallback for a trak (0 when unknown)."""
    mdia_span = find_child(trak, b"mdia")
    if mdia_span is None:
        return 0
    mdia = bytes(trak[mdia_span[1]:mdia_span[3]])
    minf_span = find_child(mdia, b"minf")
    if minf_span is None:
        return 0
    minf = mdia[minf_span[1]:minf_span[3]]
    stbl_span = find_child(minf, b"stbl")
    if stbl_span is None:
        return 0
    stbl = minf[stbl_span[1]:stbl_span[3]]
    stsd_span = find_child(stbl, b"stsd")
    if stsd_span is None:
        return 0
    payload = stbl[stsd_span[2]:stsd_span[3]]
    if len(payload) < 16:
        return 0
    entry_type = bytes(payload[12:16])
    return _SAMPLE_ENTRY_FALLBACK.get(entry_type, 0)


def _patch_mvhd_duration(box: bytes, duration: int) -> bytes:
    data = bytearray(box)
    version = data[8]
    if version == 1:
        struct.pack_into(">Q", data, 8 + 24, duration)
    else:
        struct.pack_into(">I", data, 8 + 16, duration)
    return bytes(data)


def _patch_tkhd_duration(box: bytes, duration: int) -> bytes:
    data = bytearray(box)
    version = data[8]
    if version == 1:
        struct.pack_into(">Q", data, 8 + 28, duration)
    else:
        struct.pack_into(">I", data, 8 + 20, duration)
    return bytes(data)


def _patch_mdhd_duration(box: bytes, duration: int) -> bytes:
    data = bytearray(box)
    version = data[8]
    if version == 1:
        struct.pack_into(">Q", data, 8 + 24, duration)
    else:
        struct.pack_into(">I", data, 8 + 16, duration)
    return bytes(data)


def _patch_edts_duration(edts: bytes, segment_duration: int) -> bytes:
    data = bytearray(edts)
    for span in iter_children(edts):
        if span[0] != b"elst":
            continue
        payload = span[2]
        version = data[payload]
        count = _read_uint(data, payload + 4, 4)
        pos = payload + 8
        for _ in range(count):
            if version == 1:
                struct.pack_into(">Q", data, pos, segment_duration)
                pos += 8 + 8 + 4
            else:
                struct.pack_into(">I", data, pos, segment_duration)
                pos += 4 + 4 + 4
    return bytes(data)


def _runs(values: list[int]) -> list[tuple[int, int]]:
    runs: list[tuple[int, int]] = []
    for value in values:
        if runs and runs[-1][1] == value:
            runs[-1] = (runs[-1][0] + 1, value)
        else:
            runs.append((1, value))
    return runs


def _make_stts(runs: list[tuple[int, int]]) -> bytes:
    payload = _u32(len(runs))
    for count, delta in runs:
        payload += _u32(count) + _u32(delta)
    return _full_box(b"stts", 0, 0, payload)


def _make_stsz(sizes: list[int]) -> bytes:
    if not sizes:
        uniform = 0
    else:
        uniform = sizes[0] if all(size == sizes[0] for size in sizes) else 0
    payload = _u32(uniform) + _u32(len(sizes))
    if not uniform:
        payload += b"".join(_u32(size) for size in sizes)
    return _full_box(b"stsz", 0, 0, payload)


def _make_ctts(offsets: list[int]) -> bytes:
    runs: list[tuple[int, int]] = []
    for value in offsets:
        if runs and runs[-1][1] == value:
            runs[-1] = (runs[-1][0] + 1, value)
        else:
            runs.append((1, value))
    version = 1 if any(value < 0 for value in offsets) else 0
    payload = _u32(len(runs))
    for count, value in runs:
        payload += _u32(count) + (value & 0xFFFFFFFF).to_bytes(4, "big")
    return _full_box(b"ctts", version, 0, payload)


def _make_stsc(chunks: list[dict[str, int]], desc_index: int = 1) -> bytes:
    entries: list[tuple[int, int, int]] = []
    for index, chunk in enumerate(chunks, start=1):
        if not entries or entries[-1][1] != chunk["count"]:
            entries.append((index, chunk["count"], desc_index))
    payload = _u32(len(entries))
    for first, count, desc in entries:
        payload += _u32(first) + _u32(count) + _u32(desc)
    return _full_box(b"stsc", 0, 0, payload)


def _make_stss(sample_numbers: list[int]) -> bytes:
    payload = _u32(len(sample_numbers))
    payload += b"".join(_u32(number) for number in sample_numbers)
    return _full_box(b"stss", 0, 0, payload)


def _make_chunk_offsets(chunks: list[dict[str, int]], co64: bool) -> bytes:
    if co64:
        payload = _u32(len(chunks)) + b"".join(_u64(chunk["offset"]) for chunk in chunks)
        return _full_box(b"co64", 0, 0, payload)
    payload = _u32(len(chunks)) + b"".join(_u32(chunk["offset"]) for chunk in chunks)
    return _full_box(b"stco", 0, 0, payload)


class _Track:
    def __init__(self, track_id: int, trak: bytes, timescale: int, fallback_duration: int) -> None:
        self.id = track_id
        self.trak = trak
        self.timescale = timescale
        self.fallback_duration = fallback_duration
        self.samples: list[tuple[int, int, int, int, bool]] = []
        self.rels: list[int] = []
        self.media_duration = 0
        self.movie_duration = 0
        self.desc_index = 1
        self.sync = True


def _parse_tfhd(payload: bytes) -> dict[str, Any]:
    flags = _read_uint(payload, 1, 3)
    result: dict[str, Any] = {
        "track_id": _read_uint(payload, 4, 4),
        "base_data_offset": None,
        "sample_desc_index": 1,
        "default_sample_duration": 0,
        "default_sample_size": 0,
        "default_sample_flags": 0,
        "flags": flags,
    }
    pos = 8
    if flags & 0x000001:
        result["base_data_offset"] = _read_uint(payload, pos, 8)
        pos += 8
    if flags & 0x000002:
        result["sample_desc_index"] = _read_uint(payload, pos, 4)
        pos += 4
    if flags & 0x000008:
        result["default_sample_duration"] = _read_uint(payload, pos, 4)
        pos += 4
    if flags & 0x000010:
        result["default_sample_size"] = _read_uint(payload, pos, 4)
        pos += 4
    if flags & 0x000020:
        result["default_sample_flags"] = _read_uint(payload, pos, 4)
        pos += 4
    return result


def _trun_header(payload: bytes) -> tuple[int, int, int, int | None, int | None, int]:
    version = payload[0]
    flags = _read_uint(payload, 1, 3)
    count = _read_uint(payload, 4, 4)
    pos = 8
    data_offset: int | None = None
    first_sample_flags: int | None = None
    if flags & 0x000001:
        data_offset = int.from_bytes(bytes(payload[pos:pos + 4]), "big", signed=True)
        pos += 4
    if flags & 0x000004:
        first_sample_flags = _read_uint(payload, pos, 4)
        pos += 4
    return version, flags, count, data_offset, first_sample_flags, pos


def _collect(buf: Any) -> tuple[bytes, bytes, list[_Track], int]:
    top = list(_iter_raw_boxes(buf, 0, len(buf)))
    ftyp = b""
    moov = b""
    for box_type, start, _payload_start, end in top:
        if box_type == b"ftyp" and not ftyp:
            ftyp = bytes(buf[start:end])
        elif box_type == b"moov" and not moov:
            moov = bytes(buf[start:end])
    if not ftyp:
        raise MediaError("no ftyp box found in fragmented MP4")
    if not moov:
        raise MediaError("no moov box found in fragmented MP4")
    mvhd_timescale, _mvhd_duration = parse_mvhd(moov)
    trex = parse_trex_defaults(moov)
    tracks: list[_Track] = []
    by_id: dict[int, _Track] = {}
    for child in iter_children(moov):
        if child[0] != b"trak":
            continue
        trak = bytes(moov[child[1]:child[3]])
        track_id = trak_track_id(trak)
        track = _Track(track_id, trak, trak_timescale(trak), trak_sample_fallback(trak))
        tracks.append(track)
        by_id[track_id] = track
    for box_type, start, _payload_start, end in top:
        if box_type != b"moof":
            continue
        moof = bytes(buf[start:end])
        moof_size = end - start
        for traf_span in iter_children(moof):
            if traf_span[0] != b"traf":
                continue
            traf = bytes(moof[traf_span[1]:traf_span[3]])
            tfhd_span = find_child(traf, b"tfhd")
            if tfhd_span is None:
                continue
            tfhd = _parse_tfhd(traf[tfhd_span[2]:tfhd_span[3]])
            fragment_track = by_id.get(tfhd["track_id"])
            if fragment_track is None:
                continue
            default_duration = tfhd["default_sample_duration"]
            default_size = tfhd["default_sample_size"]
            default_flags = tfhd["default_sample_flags"]
            trex_dur, trex_size, trex_flags = trex.get(tfhd["track_id"], (0, 0, 0))
            if not default_duration:
                default_duration = trex_dur or fragment_track.fallback_duration
            if not default_size:
                default_size = trex_size
            if not default_flags:
                default_flags = trex_flags
            base = tfhd["base_data_offset"] if tfhd["base_data_offset"] is not None else start
            fragment_track.desc_index = tfhd["sample_desc_index"] or 1
            cursor: int | None = None
            truns = [child for child in iter_children(traf) if child[0] == b"trun"]
            for trun_span in truns:
                tpayload = traf[trun_span[2]:trun_span[3]]
                version, flags, count, data_offset, first_flags, pos = _trun_header(tpayload)
                if data_offset is not None:
                    cursor = base + data_offset
                elif cursor is None:
                    cursor = start + moof_size
                offset = cursor
                for sample_index in range(count):
                    duration = default_duration
                    size = default_size
                    sample_flags = first_flags if (sample_index == 0 and first_flags is not None) else default_flags
                    cto = 0
                    if flags & 0x000100:
                        duration = _read_uint(tpayload, pos, 4)
                        pos += 4
                    if flags & 0x000200:
                        size = _read_uint(tpayload, pos, 4)
                        pos += 4
                    if flags & 0x000400:
                        sample_flags = _read_uint(tpayload, pos, 4)
                        pos += 4
                    if flags & 0x000800:
                        if version == 1:
                            cto = int.from_bytes(bytes(tpayload[pos:pos + 4]), "big", signed=True)
                        else:
                            cto = _read_uint(tpayload, pos, 4)
                        pos += 4
                    if size <= 0:
                        raise MediaError("fragment sample has non-positive size")
                    sync = (sample_flags & 0x00010000) == 0
                    fragment_track.samples.append((offset, size, duration, cto, sync))
                    if not sync:
                        fragment_track.sync = False
                    offset += size
                cursor = offset
    if not any(track.samples for track in tracks):
        raise MediaError("no samples found in fragmented MP4")
    for track in tracks:
        track.media_duration = sum(sample[2] for sample in track.samples)
        if track.timescale and mvhd_timescale:
            track.movie_duration = int(round(track.media_duration * mvhd_timescale / track.timescale))
        else:
            track.movie_duration = track.media_duration
    return ftyp, moov, tracks, mvhd_timescale


def _layout(tracks: list[_Track], payload_limit: int) -> tuple[list[dict[str, Any]], dict[int, list[dict[str, int]]]]:
    mdats: list[dict[str, Any]] = []
    current: list[tuple[int, int]] = []
    current_len = 0
    for track_index, track in enumerate(tracks):
        for sample_index, sample in enumerate(track.samples):
            size = sample[1]
            if size > _MAX_SINGLE_SAMPLE:
                raise MediaError("sample too large for one mdat", size=size)
            if current and current_len + size > payload_limit:
                mdats.append({"samples": current, "payload_len": current_len})
                current = []
                current_len = 0
            current.append((track_index, sample_index))
            current_len += size
    if current:
        mdats.append({"samples": current, "payload_len": current_len})
    chunks: dict[int, list[dict[str, int]]] = {track.id: [] for track in tracks}
    relative = 0
    for mdat in mdats:
        payload_start = relative + 8
        offset = payload_start
        samples = mdat["samples"]
        index = 0
        while index < len(samples):
            track_index = samples[index][0]
            first_offset = offset
            count = 0
            while index < len(samples) and samples[index][0] == track_index:
                _ti, sample_index = samples[index]
                tracks[track_index].rels[sample_index] = offset
                offset += tracks[track_index].samples[sample_index][1]
                count += 1
                index += 1
            chunks[tracks[track_index].id].append({"offset": first_offset, "count": count})
        mdat["payload_len"] = offset - payload_start
        relative = offset
    return mdats, chunks


def _track_table_boxes(track: _Track, chunks: list[dict[str, int]], co64: bool) -> list[bytes]:
    sizes = [sample[1] for sample in track.samples]
    durations = [sample[2] for sample in track.samples]
    offsets = [sample[3] for sample in track.samples]
    boxes: list[bytes] = [_make_stts(_runs(durations))]
    if any(value != 0 for value in offsets):
        boxes.append(_make_ctts(offsets))
    boxes.append(_make_stsc(chunks, track.desc_index))
    boxes.append(_make_stsz(sizes))
    boxes.append(_make_chunk_offsets(chunks, co64))
    if not track.sync:
        sync_numbers = [index + 1 for index, sample in enumerate(track.samples) if sample[4]]
        boxes.append(_make_stss(sync_numbers))
    return boxes


def _patch_stbl(stbl: bytes, track: _Track, chunks: list[dict[str, int]], co64: bool) -> bytes:
    drop = {b"stts", b"stsc", b"stsz", b"stco", b"co64", b"ctts", b"stss", b"sdtp"}
    body = bytearray()
    for span in iter_children(stbl):
        if span[0] in drop:
            continue
        body += stbl[span[1]:span[3]]
    for box in _track_table_boxes(track, chunks, co64):
        body += box
    return _pack_box(b"stbl", bytes(body))


def _patch_minf(minf: bytes, track: _Track, chunks: list[dict[str, int]], co64: bool) -> bytes:
    body = bytearray()
    for span in iter_children(minf):
        if span[0] == b"stbl":
            body += _patch_stbl(bytes(minf[span[1]:span[3]]), track, chunks, co64)
        else:
            body += minf[span[1]:span[3]]
    return _pack_box(b"minf", bytes(body))


def _patch_mdia(mdia: bytes, track: _Track, chunks: list[dict[str, int]], co64: bool) -> bytes:
    body = bytearray()
    for span in iter_children(mdia):
        if span[0] == b"mdhd":
            body += _patch_mdhd_duration(bytes(mdia[span[1]:span[3]]), track.media_duration)
        elif span[0] == b"minf":
            body += _patch_minf(bytes(mdia[span[1]:span[3]]), track, chunks, co64)
        else:
            body += mdia[span[1]:span[3]]
    return _pack_box(b"mdia", bytes(body))


def _patch_trak(track: _Track, chunks: list[dict[str, int]], co64: bool) -> bytes:
    trak = track.trak
    body = bytearray()
    for span in iter_children(trak):
        if span[0] == b"tkhd":
            body += _patch_tkhd_duration(bytes(trak[span[1]:span[3]]), track.movie_duration)
        elif span[0] == b"edts":
            body += _patch_edts_duration(bytes(trak[span[1]:span[3]]), track.movie_duration)
        elif span[0] == b"mdia":
            body += _patch_mdia(bytes(trak[span[1]:span[3]]), track, chunks, co64)
        else:
            body += trak[span[1]:span[3]]
    return _pack_box(b"trak", bytes(body))


def _build_moov(moov: bytes, tracks: list[_Track], chunks: dict[int, list[dict[str, int]]], co64: bool, mvhd_timescale: int) -> bytes:
    del mvhd_timescale
    mvhd_duration = max((track.movie_duration for track in tracks if track.samples), default=0)
    body = bytearray()
    for span in iter_children(moov):
        box_type = span[0]
        if box_type == b"mvex":
            continue
        if box_type == b"mvhd":
            body += _patch_mvhd_duration(bytes(moov[span[1]:span[3]]), mvhd_duration)
            continue
        if box_type == b"trak":
            raw = bytes(moov[span[1]:span[3]])
            track_id = trak_track_id(raw)
            track = next((candidate for candidate in tracks if candidate.id == track_id), None)
            if track is not None and track.samples:
                body += _patch_trak(track, chunks.get(track_id, []), co64)
            else:
                body += raw
            continue
        body += moov[span[1]:span[3]]
    return _pack_box(b"moov", bytes(body))


def _assemble(ftyp: bytes, moov: bytes, tracks: list[_Track], mvhd_timescale: int, chunks: dict[int, list[dict[str, int]]]) -> bytes:
    placeholder = {track_id: [0 for _chunk in track_chunks] for track_id, track_chunks in chunks.items()}
    del placeholder
    empty_chunks = {track_id: [{"offset": 0, "count": chunk["count"]} for chunk in track_chunks] for track_id, track_chunks in chunks.items()}
    probe = _build_moov(moov, tracks, empty_chunks, False, mvhd_timescale)
    base = len(ftyp) + len(probe)
    need_co64 = False
    for track_chunks in chunks.values():
        if any(base + chunk["offset"] > 0xFFFFFFFF for chunk in track_chunks):
            need_co64 = True
            break
    if need_co64:
        probe = _build_moov(moov, tracks, empty_chunks, True, mvhd_timescale)
        base = len(ftyp) + len(probe)
    resolved: dict[int, list[dict[str, int]]] = {}
    for track_id, track_chunks in chunks.items():
        resolved[track_id] = [
            {"offset": base + chunk["offset"], "count": chunk["count"]} for chunk in track_chunks
        ]
    return _build_moov(moov, tracks, resolved, need_co64, mvhd_timescale)


def _emit(buf: Any, write: Callable[[bytes], Any], ftyp: bytes, moov: bytes, mdats: list[dict[str, Any]], tracks: list[_Track]) -> None:
    write(ftyp)
    write(moov)
    for mdat in mdats:
        payload_len = mdat["payload_len"]
        total = 8 + payload_len
        if total <= 0xFFFFFFFF:
            write(struct.pack(">I", total) + b"mdat")
        else:
            write(struct.pack(">I", 1) + b"mdat" + _u64(16 + payload_len))
        for track_index, sample_index in mdat["samples"]:
            source_offset, size = tracks[track_index].samples[sample_index][0], tracks[track_index].samples[sample_index][1]
            write(bytes(buf[source_offset:source_offset + size]))


def _defragment(buf: Any, write: Callable[[bytes], Any]) -> int:
    ftyp, moov, tracks, mvhd_timescale = _collect(buf)
    for track in tracks:
        track.rels = [0 for _sample in track.samples]
    mdats, chunks = _layout(tracks, _MAX_MDAT_PAYLOAD)
    final_moov = _assemble(ftyp, moov, tracks, mvhd_timescale, chunks)
    _emit(buf, write, ftyp, final_moov, mdats, tracks)
    return sum(len(track.samples) for track in tracks)


def defragment_bytes(data: bytes) -> bytes:
    """Convert fragmented MP4 bytes to progressive MP4 bytes (in memory)."""
    out = bytearray()

    def _sink(chunk: bytes) -> None:
        out.extend(chunk)

    _defragment(data, _sink)
    return bytes(out)


def defragment_file(src, dst, *, overwrite: bool = False) -> int:
    """Convert the fragmented MP4 at src into a progressive MP4 at dst.

    Two passes over an mmap keep memory bounded by per-sample metadata instead
    of the file payload. Returns the number of samples written.
    """
    source_path = Path(src)
    target = Path(dst)
    if target.exists() and not overwrite:
        raise MediaError("refusing to overwrite existing output", path=str(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".part")
    try:
        with source_path.open("rb") as handle:
            with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
                with temporary.open("wb") as out:
                    count = _defragment(mapped, out.write)
                    out.flush()
                    os.fsync(out.fileno())
        os.replace(temporary, target)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
    return count


__all__ = ["defragment_bytes", "defragment_file"]