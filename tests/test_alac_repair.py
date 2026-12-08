"""Unit tests for hiro.alac_repair (detection, parsing, decoding, and constrained recovery)."""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from hiro.alac_repair import (
    ALACConfig,
    decode_alac_packet,
    escape_frame_ok,
    is_chunk_size_signature,
    parse_alac_packets,
    repair_alac_bytes,
    repair_alac_file,
    scan_alac_bytes,
    scan_alac_file,
)
from hiro.errors import MediaError


def _box(box_type: str, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + box_type.encode("latin-1") + payload


def _make_escape_packet(left: list[int], right: list[int] | None, bits: int, frame_len: int = 4096) -> bytes:
    """Encode a valid ALAC escape packet (END=111 + zero padding)."""
    channels = 2 if right is not None else 1
    n = len(left)
    partial = 1 if n != frame_len else 0
    tag = 1 if channels == 2 else 0
    hdr = (tag << 20) | (partial << 3) | 1  # 23 bits
    val = hdr
    total_bits = 23
    if partial:
        val = (val << 32) | n
        total_bits += 32
    mask = (1 << bits) - 1
    for i in range(n):
        val = (val << bits) | (left[i] & mask)
        total_bits += bits
        if right is not None:
            val = (val << bits) | (right[i] & mask)
            total_bits += bits
    # Append END tag (111) and pad to byte boundary with zeros.
    val = (val << 3) | 0b111
    total_bits += 3
    pad = (8 - (total_bits % 8)) % 8
    val <<= pad
    total_bits += pad
    return val.to_bytes(total_bits // 8, "big")


def _build_alac_stsd(frame_len: int, bits: int, channels: int, sample_rate: int) -> bytes:
    cfg = struct.pack(
        ">IBBBBBBHIII",
        frame_len, 0, bits, 40, 10, 14, channels, 255, frame_len * channels * (bits // 8) + 4, 0, sample_rate
    )
    inner_alac = _box("alac", b"\x00\x00\x00\x00" + cfg)
    sample_entry_hdr = b"\x00" * 6 + struct.pack(">H", 1) + b"\x00" * 20
    entry = _box("alac", sample_entry_hdr + inner_alac)
    return _box("stsd", b"\x00\x00\x00\x00" + struct.pack(">I", 1) + entry)


def _build_classic_mp4(
    packets: list[bytes],
    *,
    frame_len: int = 4096,
    bits: int = 16,
    channels: int = 2,
    sample_rate: int = 44100,
    leading_free: bool = True,
    use_co64: bool = False,
) -> bytes:
    ftyp = _box("ftyp", b"M4A \x00\x00\x00\x00M4A isom")
    free = _box("free", b"\x00" * 24) if leading_free else b""
    skip = _box("skip", b"\x00" * 8) if leading_free else b""
    stsd = _build_alac_stsd(frame_len, bits, channels, sample_rate)
    stsz = _box("stsz", b"\x00" * 8 + struct.pack(">I", len(packets)) + b"".join(struct.pack(">I", len(p)) for p in packets))
    stsc = _box("stsc", b"\x00" * 4 + struct.pack(">IIII", 1, 1, len(packets), 1))
    mdat_payload = b"".join(packets)

    def build_moov(mdat_data_offset: int) -> bytes:
        if use_co64:
            co = _box("co64", b"\x00" * 4 + struct.pack(">IQ", 1, mdat_data_offset))
        else:
            co = _box("stco", b"\x00" * 4 + struct.pack(">II", 1, mdat_data_offset))
        stbl = _box("stbl", stsd + stsz + stsc + co)
        minf = _box("minf", stbl)
        mdia = _box("mdia", minf)
        tkhd = _box("tkhd", b"\x00" * 12 + struct.pack(">I", 1) + b"\x00" * 68)
        trak = _box("trak", tkhd + mdia)
        return _box("moov", trak)

    probe_moov = build_moov(0)
    mdat_data_offset = len(ftyp) + len(free) + len(skip) + len(probe_moov) + 8
    moov = build_moov(mdat_data_offset)
    mdat = _box("mdat", mdat_payload)
    return ftyp + free + skip + moov + mdat


def _build_fmp4(
    packets: list[bytes],
    *,
    frame_len: int = 4096,
    bits: int = 16,
    channels: int = 2,
    sample_rate: int = 44100,
) -> bytes:
    ftyp = _box("ftyp", b"iso5\x00\x00\x00\x01iso5mp41")
    stsd = _build_alac_stsd(frame_len, bits, channels, sample_rate)
    stbl = _box("stbl", stsd)
    minf = _box("minf", stbl)
    mdia = _box("mdia", minf)
    tkhd = _box("tkhd", b"\x00" * 12 + struct.pack(">I", 1) + b"\x00" * 68)
    trak = _box("trak", tkhd + mdia)
    trex = _box("trex", b"\x00" * 4 + struct.pack(">IIIII", 1, 1, frame_len, 0, 0))
    mvex = _box("mvex", trex)
    moov = _box("moov", trak + mvex)
    # Build moof with tfhd + trun (flags: data-offset-present | sample-size-present)
    tfhd = _box("tfhd", b"\x00\x00\x00\x00" + struct.pack(">I", 1))
    sizes = b"".join(struct.pack(">I", len(p)) for p in packets)
    # Calculate moof size with dummy data_offset first
    trun_flags = 0x000201
    dummy_trun = _box("trun", struct.pack(">IIi", trun_flags, len(packets), 0) + sizes)
    moof_size = len(_box("moof", _box("traf", tfhd + dummy_trun)))
    data_offset = moof_size + 8
    trun = _box("trun", struct.pack(">IIi", trun_flags, len(packets), data_offset) + sizes)
    moof = _box("moof", _box("traf", tfhd + trun))
    mdat = _box("mdat", b"".join(packets))
    return ftyp + moov + moof + mdat


class TestAlacEscapeDetector(unittest.TestCase):
    def test_compressed_frame_returns_none(self) -> None:
        # escape flag (bit 0 of top 23 bits) is 0
        pkt = bytes([0x20, 0x00, 0x00, 0x11, 0x22, 0x33])
        self.assertIsNone(escape_frame_ok(pkt, 4096, 2, 16))

    def test_valid_16bit_and_24bit_escape_frames(self) -> None:
        p16 = _make_escape_packet([100] * 4096, [-200] * 4096, 16)
        self.assertEqual(len(p16), 16388)
        self.assertEqual(p16[-1], 0xC0)
        self.assertTrue(escape_frame_ok(p16, 4096, 2, 16))

        p24 = _make_escape_packet([100000] * 4096, [-200000] * 4096, 24)
        self.assertEqual(len(p24), 24580)
        self.assertEqual(p24[-1], 0xC0)
        self.assertTrue(escape_frame_ok(p24, 4096, 2, 24))

    def test_valid_partial_escape_frame(self) -> None:
        p_part = _make_escape_packet([10, 20, 30, 40], [-10, -20, -30, -40], 16, frame_len=4096)
        self.assertTrue(escape_frame_ok(p_part, 4096, 2, 16))

    def test_corrupted_chunk_size_and_invisible_end_tag_detected(self) -> None:
        p16 = bytearray(_make_escape_packet([100] * 4096, [-200] * 4096, 16))
        p16[-4:] = bytes.fromhex("50800000")
        self.assertFalse(escape_frame_ok(bytes(p16), 4096, 2, 16))
        self.assertTrue(is_chunk_size_signature(bytes(p16[-4:]), 16))

        # Invisible corruption: END=111 preserved (top 3 of 9 bits) but non-zero padding (0b111111101)
        p24 = bytearray(_make_escape_packet([1000] * 4096, [2000] * 4096, 24))
        p24[-4:] = bytes.fromhex("005f2dfd")
        self.assertFalse(escape_frame_ok(bytes(p24), 4096, 2, 24))
        self.assertFalse(is_chunk_size_signature(bytes(p24[-4:]), 24))
        self.assertTrue(is_chunk_size_signature(bytes.fromhex("10600000"), 24))
        self.assertTrue(is_chunk_size_signature(bytes.fromhex("10800000"), 24))


class TestAlacContainerAndRepair(unittest.TestCase):
    def _synth_stereo_sine(self, n: int, scale: int) -> tuple[list[int], list[int]]:
        left = [int(round(scale * (0.6 * math.sin(2 * math.pi * i / 37.0) + 0.3 * math.cos(2 * math.pi * i / 13.0)))) for i in range(n)]
        right = [int(round(scale * (0.55 * math.sin(2 * math.pi * i / 37.0 + 0.15) + 0.25 * math.cos(2 * math.pi * i / 13.0 - 0.1)))) for i in range(n)]
        return left, right

    def test_classic_mp4_with_leading_free_and_co64(self) -> None:
        L, R = self._synth_stereo_sine(512, 12000)
        p0 = bytearray(_make_escape_packet(L[:256], R[:256], 16, frame_len=256))
        p1 = _make_escape_packet(L[256:], R[256:], 16, frame_len=256)
        p0[-4:] = bytes.fromhex("50800000")
        for use_co64 in (False, True):
            mp4 = _build_classic_mp4([bytes(p0), p1], frame_len=256, bits=16, leading_free=True, use_co64=use_co64)
            scan = scan_alac_bytes(mp4)
            self.assertEqual(scan.container_kind, "mp4")
            self.assertEqual(scan.total_frames, 2)
            self.assertEqual(scan.escape_frames, 2)
            self.assertEqual(len(scan.damaged_frames), 1)
            dmg = scan.damaged_frames[0]
            self.assertEqual(dmg.frame_index, 0)
            self.assertTrue(dmg.chunk_size_match)
            self.assertFalse(dmg.invisible_to_end_check)
            self.assertIsNotNone(dmg.l_anchor_range)
            assert dmg.l_anchor_range is not None
            self.assertLessEqual(dmg.l_anchor_range[0], L[255])
            self.assertLessEqual(L[255], dmg.l_anchor_range[1])

    def test_16bit_fmp4_repair_recovers_last_sample_accurately(self) -> None:
        L, R = self._synth_stereo_sine(1024, 15000)
        p0_clean = _make_escape_packet(L[:512], R[:512], 16, frame_len=512)
        p1_clean = _make_escape_packet(L[512:], R[512:], 16, frame_len=512)
        p0_bad = bytearray(p0_clean)
        p0_bad[-4:] = bytes.fromhex("50800000")
        fmp4 = _build_fmp4([bytes(p0_bad), p1_clean], frame_len=512, bits=16)

        repaired, report = repair_alac_bytes(fmp4, order=8, half_window=200)
        self.assertEqual(report.container_kind, "fmp4")
        self.assertEqual(report.damaged_count, 1)
        self.assertEqual(report.repaired_count, 1)
        rec = report.records[0]
        self.assertEqual(rec.method, "16bit_anchored_bruteforce_var2")
        self.assertFalse(rec.bit_perfect)
        self.assertGreater(rec.candidates_evaluated, 128)
        self.assertEqual(rec.new_tail4[-1], 0xC0)
        # Smooth dual-tone sine should be recovered within tiny error
        self.assertLess(abs(rec.repaired_l - L[511]), 15)
        self.assertLess(abs((rec.repaired_r or 0) - R[511]), 25)
        # Only trailing 4 bytes of damaged frame modified
        diff_bytes = sum(1 for a, b in zip(fmp4, repaired) if a != b)
        self.assertLessEqual(diff_bytes, 4)
        # Post-repair scan must report 0 damaged frames
        post_scan = scan_alac_bytes(repaired)
        self.assertEqual(len(post_scan.damaged_frames), 0)

    def test_24bit_invisible_damage_repair(self) -> None:
        L, R = self._synth_stereo_sine(1024, 4000000)
        # Ensure R[511] is non-zero so sign bit is deterministic
        p0_clean = _make_escape_packet(L[:512], R[:512], 24, frame_len=512)
        p1_clean = _make_escape_packet(L[512:], R[512:], 24, frame_len=512)
        p0_bad = bytearray(p0_clean)
        # Inject invisible damage (END=111 + non-zero padding, same tail as Shadows In The Night)
        p0_bad[-4:] = bytes.fromhex("005f2dfd")
        fmp4 = _build_fmp4([bytes(p0_bad), p1_clean], frame_len=512, bits=24, sample_rate=48000)

        scan = scan_alac_bytes(fmp4)
        self.assertEqual(len(scan.damaged_frames), 1)
        self.assertTrue(scan.damaged_frames[0].invisible_to_end_check)
        self.assertEqual(scan.damaged_frames[0].corrupted_l, L[511])

        repaired, report = repair_alac_bytes(fmp4, order=8, half_window=200)
        rec = report.records[0]
        self.assertEqual(rec.method, "24bit_var2_ar_interpolation")
        self.assertFalse(rec.bit_perfect)
        # Exact surviving L preserved bit-for-bit
        self.assertEqual(rec.repaired_l, L[511])
        assert rec.repaired_r is not None
        # Surviving sign bit preserved and smooth signal accurately reconstructed
        self.assertEqual(rec.repaired_r < 0, R[511] < 0)
        self.assertLess(abs(rec.repaired_r - R[511]), 5000)
        self.assertEqual(len(scan_alac_bytes(repaired).damaged_frames), 0)

    def test_clean_file_is_unchanged_and_file_api_works(self) -> None:
        L, R = self._synth_stereo_sine(256, 5000)
        p0 = _make_escape_packet(L, R, 16, frame_len=256)
        mp4 = _build_classic_mp4([p0], frame_len=256, bits=16)
        out, report = repair_alac_bytes(mp4)
        self.assertEqual(out, mp4)
        self.assertEqual(report.damaged_count, 0)
        self.assertEqual(report.repaired_count, 0)

        # Also test repair_alac_file on a damaged single-frame file (no right context)
        p0_bad = bytearray(p0)
        p0_bad[-4:] = bytes.fromhex("10600000")
        mp4_bad = _build_classic_mp4([bytes(p0_bad)], frame_len=256, bits=16)
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "in.m4a"
            dst = Path(td) / "out.m4a"
            src.write_bytes(mp4_bad)
            rep = repair_alac_file(src, dst, order=6, half_window=100)
            self.assertEqual(rep.repaired_count, 1)
            self.assertEqual(len(scan_alac_file(dst).damaged_frames), 0)

    def test_missing_moov_raises_media_error(self) -> None:
        with self.assertRaises(MediaError):
            scan_alac_bytes(_box("ftyp", b"M4A \x00\x00\x00\x00"))

    @unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg not installed")
    def test_pure_python_decoder_matches_ffmpeg_compressed_alac(self) -> None:
        L, R = self._synth_stereo_sine(4096, 12000)
        pcm = b"".join(struct.pack("<hh", l, r) for l, r in zip(L, R))
        with tempfile.TemporaryDirectory() as td:
            out_m4a = Path(td) / "enc.m4a"
            subprocess.run(
                ["ffmpeg", "-y", "-v", "error", "-f", "s16le", "-ar", "44100", "-ac", "2", "-i", "pipe:0", "-c:a", "alac", str(out_m4a)],
                input=pcm, check=True, capture_output=True,
            )
            raw = out_m4a.read_bytes()
            cfg, _kind, pkts = parse_alac_packets(raw)
            self.assertGreaterEqual(len(pkts), 1)
            dec_l, dec_r = decode_alac_packet(raw[pkts[0].offset:pkts[0].offset + pkts[0].size], cfg)
            self.assertEqual(dec_l, L)
            self.assertEqual(dec_r, R)


if __name__ == "__main__":
    unittest.main()
