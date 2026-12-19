"""Pure-Python HLS music-video sample decryption using Misuzu's NfcR codec.

The video track of Apple Music HLS MVs uses FairPlay ExtendedCK/CBCS.  Misuzu
provides the pure-Python NfcR AES-128-CBC/cbcs implementation; this module
parses the fMP4 ``senc``/``trun`` metadata, decrypts each sample's protected
ranges with that codec, and scatters the plaintext back into the original
segments.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

from .errors import ConfigError, MediaError
from .media import _parse_tfhd, _senc_ivs, find_path, iter_boxes
from .media_pipeline import parse_segment_fragments

__all__ = [
    "extract_segment_samples",
    "decrypt_video_segments",
    "derive_video_key_from_payload",
    "resolve_video_session_dir",
]


def extract_segment_samples(segment: bytes, *, iv_size: int = 0) -> list[tuple[int, int, bytes, tuple[tuple[int, int], ...]]]:
    """Return ``(seg_offset, size, sample, subsamples)`` records for one fMP4 segment."""
    raw_segment = bytes(segment)
    records: list[tuple[int, int, bytes, tuple[tuple[int, int], ...]]] = []
    for moof, mdat_off, _mdat in parse_segment_fragments(raw_segment):
        for start, end in find_path(moof, ["moof", "traf"]):
            children = list(iter_boxes(moof, start, end))
            sencs = [box for box in children if box.type == "senc"]
            truns = [box for box in children if box.type == "trun"]
            tfhds = [box for box in children if box.type == "tfhd"]
            if not truns:
                continue
            _sdi, default_size = _parse_tfhd(moof, tfhds[0]) if tfhds else (1, 0)
            ivs = _senc_ivs(moof, sencs[0], iv_size=iv_size) if sencs else []
            cursor = None
            sample_index = 0
            for trun in truns:
                payload = moof[trun.payload_start:trun.end]
                flags = int.from_bytes(payload[1:4], "big")
                count = int.from_bytes(payload[4:8], "big")
                data_offset = 0
                position = 8
                if flags & 0x000001:
                    data_offset = int.from_bytes(payload[position:position + 4], "big", signed=True)
                    position += 4
                if flags & 0x000004:
                    position += 4
                if (flags & 0x000001) or cursor is None:
                    cursor = data_offset - (len(moof) + 8)
                    if cursor < 0:
                        raise MediaError("trun data offset points outside the mdat payload")
                for _ in range(count):
                    if flags & 0x000100:
                        position += 4
                    if flags & 0x000200:
                        size = int.from_bytes(payload[position:position + 4], "big")
                        position += 4
                    elif default_size > 0:
                        size = default_size
                    else:
                        raise MediaError("trun without per-sample sizes is unsupported")
                    if flags & 0x000400:
                        position += 4
                    if flags & 0x000800:
                        position += 4
                    seg_offset = mdat_off + cursor
                    if seg_offset < 0 or seg_offset + size > len(raw_segment):
                        raise MediaError("sample range exceeds segment", offset=seg_offset, size=size)
                    sample = raw_segment[seg_offset:seg_offset + size]
                    subsamples: tuple[tuple[int, int], ...] = ()
                    if sample_index < len(ivs):
                        subsamples = tuple((int(clear), int(protected)) for clear, protected in ivs[sample_index][1])
                    if not subsamples:
                        subsamples = ((0, size),)
                    if sum(clear + protected for clear, protected in subsamples) != size:
                        raise MediaError(
                            "senc subsample ranges do not cover sample",
                            offset=seg_offset,
                            size=size,
                            subsamples=subsamples,
                        )
                    records.append((seg_offset, size, sample, subsamples))
                    cursor += size
                    sample_index += 1
    return records


def _load_misuzu_video_hls():
    try:
        from misuzu import video_hls as module
        return module
    except ImportError as first_error:
        extra = os.environ.get("HIRO_MISUZU_PATH")
        if extra:
            sys.path.insert(0, extra)
            try:
                from misuzu import video_hls as module
                return module
            except ImportError:
                pass
        raise ConfigError(
            "Misuzu is required for pure-Python HLS music-video decryption "
            "(install Misuzu or set HIRO_MISUZU_PATH)",
        ) from first_error


def _load_misuzu_video_kd():
    try:
        from misuzu import video_kd_fast as module
        return module
    except ImportError as first_error:
        extra = os.environ.get("HIRO_MISUZU_PATH")
        if extra:
            if extra not in sys.path:
                sys.path.insert(0, extra)
            try:
                from misuzu import video_kd_fast as module
                return module
            except ImportError:
                pass
        raise ConfigError(
            "Misuzu is required for pure-Python HLS music-video key derivation "
            "(install Misuzu or set HIRO_MISUZU_PATH)",
        ) from first_error


def derive_video_key_from_payload(extended_payload: bytes) -> bytes:
    """Derive the 16-byte HLS video AES key from a 448-byte ExtendedCK payload."""
    module = _load_misuzu_video_kd()
    return module.derive_video_key(extended_payload)


def resolve_video_session_dir(state_dir=None) -> Path:
    """Locate the native session directory consumed by the lifted video VM."""
    override = os.environ.get("HIRO_VIDEO_VM_SESSION")
    if override:
        path = Path(override).expanduser()
    elif state_dir is not None:
        path = Path(state_dir).expanduser()
    else:
        raise ConfigError("video VM session directory is not configured")
    required = ("ANDROID_ID", "MUSIC_TOKEN", "DEV_TOKEN", "IC-Info.sids", "adi.pb", "fsi.pdat")
    missing = [name for name in required if not (path / name).is_file()]
    if missing:
        raise ConfigError(
            "video VM session directory lacks native FairPlay session files; "
            "set HIRO_VIDEO_VM_SESSION to a directory containing ANDROID_ID, "
            "MUSIC_TOKEN, DEV_TOKEN, IC-Info.sids, adi.pb, fsi.pdat and mpl_db/",
            path=str(path),
            missing=missing,
        )
    return path


def decrypt_video_segments(
    segments,
    *,
    content_key=None,
    content_iv=None,
    session_dir=None,
    adam_id=None,
    key_uri=None,
    data_dir=None,
    runtime_dir=None,
    resume_snapshot=None,
    log_path=None,
) -> list[bytes]:
    """Decrypt all video samples in ``segments`` with Misuzu's pure-Python NfcR codec."""
    del session_dir, adam_id, key_uri, data_dir, runtime_dir, resume_snapshot, log_path
    raw_segments = [bytes(segment) for segment in segments]
    if not raw_segments:
        return []
    dump_dir = os.environ.get("HIRO_VIDEO_HLS_RAW_DIR")
    if dump_dir:
        dump_path = Path(dump_dir)
        dump_path.mkdir(parents=True, exist_ok=True)
        for index, segment in enumerate(raw_segments):
            (dump_path / f"video_{index:03d}.m4s").write_bytes(segment)
    module = _load_misuzu_video_hls()
    parsed = []
    samples = []
    for segment in raw_segments:
        records = extract_segment_samples(segment)
        parsed.append(records)
        for _offset, _size, sample, subsamples in records:
            samples.append(module.HlsSample(sample, subsamples))
    if not samples:
        return raw_segments
    if content_key is None:
        env_key = os.environ.get("HIRO_VIDEO_NFC_KEY")
        if env_key:
            content_key = bytes.fromhex(env_key)
    if content_iv is None:
        env_iv = os.environ.get("HIRO_VIDEO_NFC_IV")
        if env_iv:
            content_iv = bytes.fromhex(env_iv)
    plain_samples = module.decrypt_hls_samples(
        samples,
        content_key=content_key,
        content_iv=content_iv,
    )
    if len(plain_samples) != len(samples):
        raise MediaError(
            "video decryptor returned a different sample count",
            expected=len(samples),
            actual=len(plain_samples),
        )
    cursor = 0
    out_segments = []
    for segment, records in zip(raw_segments, parsed):
        out = bytearray(segment)
        for offset, size, _sample, _subsamples in records:
            plain = plain_samples[cursor]
            cursor += 1
            if len(plain) != size:
                raise MediaError(
                    "video decryptor returned a different sample size",
                    offset=offset,
                    expected=size,
                    actual=len(plain),
                )
            out[offset:offset + size] = plain
        out_segments.append(bytes(out))
    return out_segments
