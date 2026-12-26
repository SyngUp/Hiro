"""Pure-Python dual-track (video + audio) fragmented MP4 muxer for MV output.

Both inputs are already-decrypted fragmented MP4s (init segment plus
moof/mdat fragments). The merged output keeps every fragment intact except
for the traf tfhd track_ID, which is renumbered (video to 1, audio to 2);
fragments are interleaved by decode time and each stream tfdt is rebased to
start at zero. No ffmpeg, no re-encode. Ported from amdecrypt-ref mux.py onto
hiro.media / hiro.defrag ISO-BMFF primitives.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import struct
import tempfile
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Iterator

from .defrag import (
    _patch_mvhd_duration,
    _read_uint,
    find_child,
    iter_children,
    parse_mvhd,
    trak_timescale,
    trak_track_id,
)
from .errors import MediaError
from .log import get_logger
from .media import _iter_raw_boxes, _pack_box


def _split_moov(moov: bytes) -> tuple[bytes | None, list[bytes], bytes | None, list[bytes]]:
    mvhd: bytes | None = None
    traks: list[bytes] = []
    mvex: bytes | None = None
    rest: list[bytes] = []
    for span in iter_children(moov):
        raw = bytes(moov[span[1]:span[3]])
        if span[0] == b"mvhd":
            mvhd = raw
        elif span[0] == b"trak":
            traks.append(raw)
        elif span[0] == b"mvex":
            mvex = raw
        else:
            rest.append(raw)
    return mvhd, traks, mvex, rest


def _patch_tkhd_track_id(trak: bytes, new_id: int) -> bytes:
    span = find_child(trak, b"tkhd")
    if span is None:
        return trak
    data = bytearray(trak)
    payload = span[2]
    version = data[payload]
    off = payload + (20 if version == 1 else 12)
    struct.pack_into(">I", data, off, new_id)
    return bytes(data)


def _patch_trex_track_id(mvex: bytes, old_id: int, new_id: int) -> bytes:
    data = bytearray(mvex)
    for span in iter_children(mvex):
        if span[0] != b"trex":
            continue
        payload = span[2]
        track_id = _read_uint(data, payload + 4, 4)
        if track_id == old_id:
            struct.pack_into(">I", data, payload + 4, new_id)
    return bytes(data)


def _trex_boxes(mvex: bytes) -> list[bytes]:
    return [bytes(mvex[span[1]:span[3]]) for span in iter_children(mvex) if span[0] == b"trex"]


def _patch_moof_track_id(moof: bytes, old_id: int, new_id: int) -> bytes:
    data = bytearray(moof)
    for traf_span in iter_children(moof):
        if traf_span[0] != b"traf":
            continue
        traf_start = traf_span[1]
        traf = bytes(moof[traf_start:traf_span[3]])
        for child in iter_children(traf):
            if child[0] != b"tfhd":
                continue
            absolute = traf_start + child[2]
            track_id = _read_uint(data, absolute + 4, 4)
            if track_id == old_id:
                struct.pack_into(">I", data, absolute + 4, new_id)
    return bytes(data)


def _fragment_tfdt(fragment: bytes) -> int | None:
    moof_span = next((box for box in _iter_raw_boxes(fragment, 0, len(fragment)) if box[0] == b"moof"), None)
    if moof_span is None:
        return None
    moof = bytes(fragment[moof_span[1]:moof_span[3]])
    for traf_span in iter_children(moof):
        if traf_span[0] != b"traf":
            continue
        traf = bytes(moof[traf_span[1]:traf_span[3]])
        for child in iter_children(traf):
            if child[0] != b"tfdt":
                continue
            payload = traf[child[2]:child[3]]
            version = payload[0]
            if version == 1:
                return _read_uint(payload, 4, 8)
            return _read_uint(payload, 4, 4)
    return None


def split_init_fragments(data: bytes) -> tuple[bytes, list[bytes]]:
    """Split a fragmented MP4 into its init segment and its moof+mdat fragments."""
    boxes = list(_iter_raw_boxes(data, 0, len(data)))
    moov_end: int | None = None
    for box_type, _start, _payload_start, end in boxes:
        if box_type == b"moov":
            moov_end = end
            break
    if moov_end is None:
        raise MediaError("fragmented input has no moov box")
    init = bytes(data[0:moov_end])
    fragments: list[bytes] = []
    index = 0
    while index < len(boxes):
        box_type, start, _payload_start, end = boxes[index]
        if box_type == b"moof":
            fragment_end = end
            if index + 1 < len(boxes) and boxes[index + 1][0] == b"mdat":
                fragment_end = boxes[index + 1][3]
                index += 2
            else:
                index += 1
            fragments.append(bytes(data[start:fragment_end]))
            continue
        index += 1
    if not fragments:
        raise MediaError("fragmented input has no moof/mdat fragments")
    return init, fragments


def _find_moov(data: bytes) -> bytes:
    for box_type, start, _payload_start, end in _iter_raw_boxes(data, 0, len(data)):
        if box_type == b"moov":
            return bytes(data[start:end])
    raise MediaError("fragmented input has no moov box")


def build_merged_moov(video_init: bytes, audio_init: bytes, video_track_id: int = 1, audio_track_id: int = 2):
    """Merge video/audio init moov boxes; return (ftyp, moov, v_old, a_old, v_ts, a_ts)."""
    ftyp = b""
    for box_type, start, _payload_start, end in _iter_raw_boxes(video_init, 0, len(video_init)):
        if box_type == b"ftyp" and not ftyp:
            ftyp = bytes(video_init[start:end])
            break
    if not ftyp:
        raise MediaError("video init has no ftyp box")
    vmoov = _find_moov(video_init)
    amoov = _find_moov(audio_init)
    v_mvhd, v_traks, v_mvex, v_rest = _split_moov(vmoov)
    _a_mvhd, a_traks, a_mvex, _a_rest = _split_moov(amoov)
    if v_mvhd is None or not v_traks or not a_traks:
        raise MediaError("mux needs one video trak, one audio trak and a video mvhd")
    v_old = trak_track_id(v_traks[0])
    a_old = trak_track_id(a_traks[0])
    trak_v = _patch_tkhd_track_id(v_traks[0], video_track_id)
    trak_a = _patch_tkhd_track_id(a_traks[0], audio_track_id)
    mvex: bytes | None = None
    if v_mvex is not None:
        v_patched = _patch_trex_track_id(v_mvex, v_old, video_track_id)
        trex_children = _trex_boxes(v_patched)
        if a_mvex is not None:
            a_patched = _patch_trex_track_id(a_mvex, a_old, audio_track_id)
            trex_children += _trex_boxes(a_patched)
        mvex = _pack_box(b"mvex", b"".join(trex_children))
    elif a_mvex is not None:
        mvex = _patch_trex_track_id(a_mvex, a_old, audio_track_id)
    v_ts, v_dur = parse_mvhd(vmoov)
    a_ts, a_dur = parse_mvhd(amoov)
    new_dur = v_dur
    if v_ts and a_ts:
        new_dur = max(v_dur, int(a_dur * v_ts / a_ts))
    mvhd = _patch_mvhd_duration(v_mvhd, new_dur)
    payload = mvhd + trak_v + trak_a
    if mvex is not None:
        payload += mvex
    for child in v_rest:
        payload += child
    moov = _pack_box(b"moov", payload)
    return ftyp, moov, v_old, a_old, (trak_timescale(trak_v) or 90000), (trak_timescale(trak_a) or 48000)


class FragmentStore:
    """Disk-backed store of renumbered fragments, sorted by decode time on read."""

    def __init__(self, temp_path) -> None:
        self._handle = open(temp_path, "w+b")
        self._entries: list[tuple[float, int, int, int, int]] = []

    def add(self, kind: int, fragment: bytes, time_sec: float, timescale: int = 90000) -> None:
        """Append a renumbered fragment with its decode time and timescale to the store."""
        offset = self._handle.tell()
        self._handle.write(fragment)
        self._entries.append((time_sec, kind, offset, len(fragment), timescale))

    def _read(self, offset: int, length: int) -> bytes:
        self._handle.seek(offset)
        return self._handle.read(length)

    def normalize_timestamps(self) -> None:
        """Rebase every stored fragment tfdt so each stream starts at zero."""
        from .radio import rebase_fragment_timestamps

        minima: dict[int, int | None] = {0: None, 1: None}
        for _time, kind, offset, length, _ts in list(self._entries):
            tfdt = _fragment_tfdt(self._read(offset, length))
            if tfdt is None:
                continue
            current = minima.get(kind)
            if current is None or tfdt < current:
                minima[kind] = tfdt
        updated: list[tuple[float, int, int, int, int]] = []
        for time_sec, kind, offset, length, timescale in self._entries:
            base = minima.get(kind)
            data = self._read(offset, length)
            if base:
                rebased, _resolved = rebase_fragment_timestamps(data, base)
                data = rebased
                length = len(data)
                tfdt = _fragment_tfdt(data)
                if tfdt is not None and timescale:
                    time_sec = tfdt / timescale
                self._handle.seek(offset)
                self._handle.write(data)
            updated.append((time_sec, kind, offset, length, timescale))
        self._entries = updated

    def iter_sorted(self) -> Iterator[tuple[int, bytes]]:
        """Yield (kind, fragment bytes) in decode-time order (video first on ties)."""
        for _time, kind, offset, length, _ts in sorted(self._entries, key=lambda entry: (entry[0], entry[1])):
            yield kind, self._read(offset, length)

    def close(self) -> None:
        """Flush and close the backing temp file."""
        try:
            self._handle.flush()
        except (OSError, ValueError):
            pass
        self._handle.close()


def _write_stream(ftyp: bytes, moov: bytes, store: FragmentStore, out_path) -> None:
    with open(out_path, "wb") as handle:
        handle.write(ftyp)
        handle.write(moov)
        for _kind, fragment in store.iter_sorted():
            handle.write(fragment)


def mux_mv_streamed(video_init: bytes, audio_init: bytes, store: FragmentStore, out_path, video_track_id: int = 1, audio_track_id: int = 2) -> None:
    """Write a merged fragmented MP4 from a pre-populated, renumbered store."""
    ftyp, moov, _v_old, _a_old, _v_ts, _a_ts = build_merged_moov(video_init, audio_init, video_track_id, audio_track_id)
    _write_stream(ftyp, moov, store, out_path)


def mux_mv(video_init: bytes, audio_init: bytes, video_frags: list[bytes], audio_frags: list[bytes], video_track_id: int = 1, audio_track_id: int = 2) -> bytes:
    """In-memory merge (small MVs): return the merged fragmented MP4 bytes."""
    ftyp, moov, v_old, a_old, v_ts, a_ts = build_merged_moov(video_init, audio_init, video_track_id, audio_track_id)
    entries: list[tuple[float, int, bytes]] = []
    for fragment in video_frags:
        renumbered = _patch_moof_track_id(fragment, v_old, video_track_id)
        entries.append(((_fragment_tfdt(renumbered) or 0) / v_ts, 0, renumbered))
    for fragment in audio_frags:
        renumbered = _patch_moof_track_id(fragment, a_old, audio_track_id)
        entries.append(((_fragment_tfdt(renumbered) or 0) / a_ts, 1, renumbered))
    entries.sort(key=lambda entry: (entry[0], entry[1]))
    out = bytearray(ftyp)
    out += moov
    for _time, _kind, fragment in entries:
        out += fragment
    return bytes(out)


_COPY_CHUNK = 1024 * 1024
_DEFAULT_MEMORY_BUDGET = 64 * 1024 * 1024


def _file_box(handle, offset: int, file_size: int):
    if offset == file_size:
        return None
    handle.seek(offset)
    header = handle.read(8)
    if len(header) != 8:
        raise MediaError("truncated MP4 box header", offset=offset)
    size, kind = struct.unpack(">I4s", header)
    header_size = 8
    if size == 1:
        extended = handle.read(8)
        if len(extended) != 8:
            raise MediaError("truncated extended MP4 box header", offset=offset)
        size = struct.unpack(">Q", extended)[0]
        header_size = 16
    elif size == 0:
        size = file_size - offset
    if size < header_size or offset + size > file_size:
        raise MediaError("invalid MP4 box size", offset=offset, size=size)
    return kind, offset, offset + size


def _read_metadata(handle, offset: int, length: int, limit: int) -> bytes:
    if length > limit:
        raise MediaError("MP4 metadata exceeds mux memory budget; increase memory_budget_bytes or use another muxer", bytes=length, limit=limit)
    handle.seek(offset)
    data = handle.read(length)
    if len(data) != length:
        raise MediaError("input changed or ended during mux", offset=offset)
    return data


def _copy_range(source, target, offset: int, length: int, chunk_size: int) -> None:
    source.seek(offset)
    while length:
        block = source.read(min(length, chunk_size))
        if not block:
            raise MediaError("input changed or ended during mux", offset=source.tell())
        target.write(block)
        length -= len(block)


def _index_file(handle, database, kind: int, limit: int):
    file_size = os.fstat(handle.fileno()).st_size
    offset = 0
    init = None
    count = 0
    minimum = None
    while offset < file_size:
        box = _file_box(handle, offset, file_size)
        box_type, start, end = box
        if box_type == b"moov" and init is None:
            init = _read_metadata(handle, 0, end, limit)
        if box_type == b"moof":
            moof = _read_metadata(handle, start, end - start, limit)
            ticks = _fragment_tfdt(moof)
            if ticks is not None:
                minimum = ticks if minimum is None else min(minimum, ticks)
            following = _file_box(handle, end, file_size)
            fragment_end = following[2] if following and following[0] == b"mdat" else end
            database.execute("INSERT INTO fragments VALUES (?, ?, ?, ?, ?)",
                             (kind, start, end - start, fragment_end - end, None if ticks is None else str(ticks)))
            count += 1
            offset = fragment_end
        else:
            offset = end
    if init is None or not count:
        raise MediaError("fragmented input needs moov and moof boxes")
    return init, count, minimum or 0


def mux_av_fmp4_files(video_path, audio_path, out_path, *, video_track_id: int = 1, audio_track_id: int = 2, temp_dir=None, memory_budget_bytes: int = _DEFAULT_MEMORY_BUDGET) -> dict[str, int]:
    """Mux using disk-sorted offsets and bounded metadata/payload buffers.

    On failure, the error identifies a retained recovery directory with input
    snapshots and a partial output. Run this function again with those snapshots
    after freeing disk space or increasing the metadata budget. The output is
    replaced only after a complete write; snapshots are never decoded here.
    """
    if memory_budget_bytes < 4 * 1024 * 1024:
        raise MediaError("mux memory budget must be at least 4 MiB")
    limit = memory_budget_bytes // 32
    chunk_size = min(_COPY_CHUNK, limit)
    inputs = (Path(video_path), Path(audio_path))
    target = Path(out_path)
    if any(path.resolve() == target.resolve() for path in inputs):
        raise MediaError("mux output must differ from both inputs")
    target.parent.mkdir(parents=True, exist_ok=True)
    estimated = sum(path.stat().st_size for path in inputs) + 4 * 1024 * 1024
    available = shutil.disk_usage(target.parent).free
    get_logger("mux").info("mux: estimated output/staging space {} bytes; memory budget {} bytes", estimated, memory_budget_bytes)
    recovery = Path(tempfile.mkdtemp(prefix="hiro_mux_", dir=temp_dir or target.parent))
    part = recovery / "output.part"
    database = None
    try:
        (recovery / "RECOVER.txt").write_text(
            "Inputs are retained for finalization only. Do not play output.part: it may be incomplete.\n"
            "Free disk space or increase memory_budget_bytes before retrying.\n"
            "In your terminal, use cd to enter this recovery directory first.\n"
            "Use the same Python environment as Hiro and run this single command:\n"
            "python -c \"from hiro.mux import mux_av_fmp4_files; mux_av_fmp4_files('video.mp4', 'audio.mp4', 'recovered.mp4')\"\n"
            "A successful retry creates recovered.mp4 here; keep the snapshots until you have checked it.\n"
            "If a snapshot is missing, use the original input for that stream.\n", encoding="utf-8",
        )
        snapshots = []
        for path, name in zip(inputs, ("video.mp4", "audio.mp4")):
            snapshot = recovery / name
            try:
                os.link(path, snapshot)
            except OSError:
                required = path.stat().st_size + estimated
                if shutil.disk_usage(recovery).free < required:
                    raise OSError("insufficient space for input snapshot; original input kept")
                copying = recovery / (name + ".copy")
                with path.open("rb") as source, copying.open("xb") as output:
                    _copy_range(source, output, 0, path.stat().st_size, chunk_size)
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(copying, snapshot)
            snapshots.append(snapshot)
        available = shutil.disk_usage(target.parent).free
        if available < estimated:
            raise MediaError("insufficient disk space for mux; input snapshots kept, free space and retry finalization",
                             required_bytes=estimated, available_bytes=available)
        database = sqlite3.connect(recovery / "fragments.sqlite")
        database.execute("PRAGMA temp_store=FILE")
        database.execute("PRAGMA cache_size=-1024")
        database.execute("CREATE TABLE fragments (kind INTEGER, offset INTEGER, moof_size INTEGER, payload_size INTEGER, ticks TEXT)")
        with ExitStack() as stack:
            sources = [stack.enter_context(path.open("rb")) for path in snapshots]
            v_init, v_count, v_base = _index_file(sources[0], database, 0, limit)
            a_init, a_count, a_base = _index_file(sources[1], database, 1, limit)
            database.commit()
            ftyp, moov, v_old, a_old, v_ts, a_ts = build_merged_moov(v_init, a_init, video_track_id, audio_track_id)
            del v_init, a_init
            from .radio import rebase_fragment_timestamps

            rows = database.execute(
                "SELECT kind, offset, moof_size, payload_size FROM fragments ORDER BY "
                "CASE WHEN ticks IS NULL THEN 0 WHEN kind=0 THEN MAX(0, CAST(ticks AS REAL)-?)/? "
                "ELSE MAX(0, CAST(ticks AS REAL)-?)/? END, kind, offset",
                (v_base, v_ts, a_base, a_ts),
            )
            with part.open("xb") as output:
                output.write(ftyp)
                output.write(moov)
                for kind, offset, moof_size, payload_size in rows:
                    source = sources[kind]
                    moof_data = _read_metadata(source, offset, moof_size, limit)
                    old_id, new_id, base = (v_old, video_track_id, v_base) if kind == 0 else (a_old, audio_track_id, a_base)
                    moof_data = _patch_moof_track_id(moof_data, old_id, new_id)
                    if base:
                        moof_data, _ = rebase_fragment_timestamps(moof_data, base)
                    output.write(moof_data)
                    _copy_range(source, output, offset + moof_size, payload_size, chunk_size)
                output.flush()
                os.fsync(output.fileno())
        database.close()
        database = None
        # The staging area may be on another volume when temp_dir is explicit.
        if recovery.parent.resolve() != target.parent.resolve():
            fd, name = tempfile.mkstemp(prefix=".hiro-mux-", suffix=".part", dir=target.parent)
            local_part = Path(name)
            try:
                with os.fdopen(fd, "wb") as output, part.open("rb") as source:
                    _copy_range(source, output, 0, part.stat().st_size, chunk_size)
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(local_part, target)
            finally:
                local_part.unlink(missing_ok=True)
        else:
            os.replace(part, target)
    except (Exception, KeyboardInterrupt) as exc:
        if database is not None:
            database.close()
        if isinstance(exc, KeyboardInterrupt):
            exc.add_note(f"Mux recovery files retained at {recovery}; read RECOVER.txt before retrying")
            raise
        raise MediaError("mux finalization failed; retained inputs and partial output for retry",
                         recovery_dir=str(recovery), partial_output=str(part) if part.exists() else None,
                         original_inputs=[str(path) for path in inputs], reason=str(exc),
                         required_bytes=estimated, available_bytes=shutil.disk_usage(target.parent).free,
                         guidance="Read RECOVER.txt, free space or adjust memory_budget_bytes, then rerun finalization") from exc
    shutil.rmtree(recovery)
    return {"video_fragments": v_count, "audio_fragments": a_count}

__all__ = [
    "FragmentStore",
    "build_merged_moov",
    "mux_av_fmp4_files",
    "mux_mv",
    "mux_mv_streamed",
    "split_init_fragments",
]