"""Regression tests for IMPL-O: ALAC (version 1) sample-entry child parsing.

A version-1 AudioSampleEntry carries 16 extra bytes after the 28-byte
version-0 header (4 x u32 packet/frame fields), so its child boxes start at 44
bytes. These tests pin the fixed _sample_entry_child_start behaviour: the
encryption sinf box is relabelled to free so its schm scheme box can never leak
into the decoder extradata as the old 28-byte assumption allowed.
"""
from __future__ import annotations

import struct
import unittest

from hiro.media import (
    MediaError,
    _boxes_fill_exactly,
    _sample_entry_child_start,
    find_path,
    iter_boxes,
    parse_tenc,
    parse_tenc_entries,
    strip_protection,
)


def _box(box_type: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + box_type + payload


def _full(box_type: bytes, payload: bytes, version: int = 0, flags: int = 0) -> bytes:
    return _box(box_type, bytes([version]) + flags.to_bytes(3, "big") + payload)


def _cookie() -> bytes:
    # ALACSpecificConfig (24 bytes): frameLength, bitDepth, pb/mb/kb, channels,
    # maxRun, maxFrameBytes, avgBitRate, sampleRate.
    return (
        struct.pack(">I", 4096)
        + bytes([0, 16, 40, 10, 14, 2])
        + struct.pack(">H", 255)
        + struct.pack(">III", 0, 0, 44100)
    )


def _sinf(frma: bytes = b"alac") -> bytes:
    tenc = bytearray(24)
    tenc[0] = 0
    tenc[6] = 1
    tenc[7] = 16
    tenc[8:24] = bytes(range(16))
    schm = _box(b"schm", b"\x00\x00\x00\x00" + b"cbcs" + struct.pack(">I", 0x10000))
    schi = _box(b"schi", _box(b"tenc", bytes(tenc)))
    return _box(b"sinf", _box(b"frma", frma) + schm + schi)


def _audio_header(version: int) -> bytes:
    base = (
        bytes(6)
        + struct.pack(">H", 1)
        + bytes(8)
        + struct.pack(">HHI", 2, 16, 0)
        + struct.pack(">I", 44100 << 16)
    )
    if version == 0:
        return base
    if version == 1:
        return base + struct.pack(">IIII", 4096, 0, 0, 0)
    if version == 2:
        return base + bytes(36)
    raise ValueError(version)


def _audio_entry(entry_type: bytes, version: int, sinf_first: bool = False) -> bytes:
    alac = _full(b"alac", _cookie())
    kids = (_sinf() + alac) if sinf_first else (alac + _sinf())
    return _box(entry_type, _audio_header(version) + kids)


def _video_entry(entry_type: bytes, header_len: int) -> bytes:
    avcc = _box(b"avcC", b"\x01\x64\x00\x1f\xff")
    return _box(entry_type, bytes(header_len) + _sinf(b"avc1") + avcc)


def _make_init(entry: bytes) -> bytes:
    stsd = _full(b"stsd", struct.pack(">I", 1) + entry)
    stbl = _box(b"stbl", stsd)
    minf = _box(b"minf", stbl)
    mdia = _box(b"mdia", minf)
    trak = _box(b"trak", mdia)
    return _box(b"moov", trak)


def _stsd_entry(data: bytes):
    start, end = find_path(data, ["moov", "trak", "mdia", "minf", "stbl", "stsd"])[0]
    return next(iter_boxes(data, start + 8, end))


class SampleEntryChildStartTests(unittest.TestCase):
    def test_version_offsets(self) -> None:
        for version, offset in ((0, 28), (1, 44), (2, 64)):
            init = _make_init(_audio_entry(b"enca", version))
            box = _stsd_entry(init)
            got = _sample_entry_child_start(init, box.type, box.payload_start, box.end)
            self.assertEqual(got - box.payload_start, offset, msg="v%d" % version)

    def test_size_zero_fixed_fields_are_not_swallowed(self) -> None:
        # A version-1 header whose extra fields are all zero must not decode as a
        # single unbounded child box at payload+28; the children start at 44.
        init = _make_init(_audio_entry(b"enca", 1))
        box = _stsd_entry(init)
        self.assertFalse(_boxes_fill_exactly(init, box.payload_start + 28, box.end))
        self.assertTrue(_boxes_fill_exactly(init, box.payload_start + 44, box.end))

    def test_nonstandard_quicktime_header_uses_scan_fallback(self) -> None:
        # QuickTime SoundDescription variants can use a 40-byte header (3 x u32).
        entry = _box(
            b"enca",
            _audio_header(0) + struct.pack(">III", 0, 0, 0) + _full(b"alac", _cookie()) + _sinf(),
        )
        init = _make_init(entry)
        box = _stsd_entry(init)
        child = _sample_entry_child_start(init, box.type, box.payload_start, box.end)
        self.assertEqual(child - box.payload_start, 40)


class StripProtectionMatrixTests(unittest.TestCase):
    def test_audio_versions_and_encryption_types(self) -> None:
        for version in (0, 1, 2):
            for enc in (b"enca", b"encs"):
                for sinf_first in (False, True):
                    with self.subTest(version=version, enc=enc, sinf_first=sinf_first):
                        out = strip_protection(_make_init(_audio_entry(enc, version, sinf_first)))
                        entry = _stsd_entry(out)
                        self.assertEqual(entry.type, "alac")
                        child = _sample_entry_child_start(out, entry.type, entry.payload_start, entry.end)
                        types = [b.type for b in iter_boxes(out, child, entry.end)]
                        self.assertEqual(types, ["alac"])
                        self.assertNotIn("free", types)
                        self.assertNotIn("sinf", types)
                        self.assertNotIn("enca", types)
                        self.assertNotIn("encs", types)
                        self.assertNotIn("schm", types)

    def test_video_samples_unchanged(self) -> None:
        for header_len in (78, 8):
            with self.subTest(header_len=header_len):
                out = strip_protection(_make_init(_video_entry(b"encv", header_len)))
                entry = _stsd_entry(out)
                self.assertEqual(entry.type, "avc1")
                child = _sample_entry_child_start(out, entry.type, entry.payload_start, entry.end)
                types = [b.type for b in iter_boxes(out, child, entry.end)]
                self.assertEqual(types, ["avcC"])
                self.assertNotIn("free", types)
                self.assertNotIn("sinf", types)

    def test_version1_parse_tenc_entries(self) -> None:
        entries = parse_tenc_entries(_make_init(_audio_entry(b"enca", 1)))
        self.assertEqual(list(entries), [1])
        self.assertTrue(entries[1]["is_protected"])
        self.assertEqual(entries[1]["iv_size"], 16)
        self.assertEqual(entries[1]["kid"], bytes(range(16)))

    def test_strip_removes_tenc_access(self) -> None:
        out = strip_protection(_make_init(_audio_entry(b"enca", 1)))
        with self.assertRaises(MediaError):
            parse_tenc(out)


if __name__ == "__main__":
    unittest.main()
