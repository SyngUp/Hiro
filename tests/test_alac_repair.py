"""Unit tests for hiro.alac_repair (detection, parsing, decoding, and constrained recovery)."""

from __future__ import annotations

from datetime import datetime, timezone
import math
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from hiro.alac_repair import (
    ALACConfig,
    DamagedFrame,
    FrameRepairRecord,
    MAC_EPOCH_UNIX_OFFSET,
    MAX_ALAC_BROKEN_FRAMES,
    RepairReport,
    ScanResult,
    _BitReader,
    _decode_packet_bits,
    _decode_rice_block,
    decode_alac_packet,
    escape_frame_ok,
    extract_package_info,
    format_alac_broken_tag,
    is_chunk_size_signature,
    parse_alac_packets,
    repair_alac_bytes,
    repair_alac_file,
    scan_alac_bytes,
    scan_alac_file,
)
from hiro.errors import MediaError

# Hermetic fixture: a real ffmpeg-encoded 16-bit MONO (SCE) compressed partial
# frame (has_size=1, 128 samples, END tag + padding).  The ALAC bitstream
# carries the two interlacing bytes even for a mono element, so a decoder must
# consume them; skipping them desynchronises the whole frame.
FIXTURE_MONO_HEX = (
    "000010000001000000130c0136016600a200b000f9ff09ff1866f4e7fc9167fc9ba5913434b3a7fc09ff56184cd30eca9c2a987ba68e3a7a0c5d35b37b036dadeadf6c5459661abf8ab397119696b6d2ed17985b5ed331a636b0d213291ea950115bd41edf12e8cb26c9db4a72238a916920092adec4f8d5e92ca10f75e962af75ae698e301c5bc7ba22dd9378c31fc812eb6b09c8aa615b6b2df83961d216c23e276ba2680620117536e43abad729c0dcda507e068f928f26d8ad65eba9f78c99580d3b9ece9cbe9c43ac07fdc2b012ed507ccf5704b1cb34f3eba7e5f704bd8b91a5c6d9533c9571ec8f49f0717628ea0710d9f0"
)
FIXTURE_MONO_PCM = [3123,2535,-2118,2129,2429,2352,2247,2437,-193,5513,4519,2065,4973,6447,5441,1209,5932,2414,2322,3492,6223,2199,7730,8574,4476,5862,9222,4855,8361,6673,4174,5950,4106,5723,9508,8506,6270,6238,10385,7704,6479,5965,9899,10370,9425,11415,11908,8918,7053,11487,11499,10308,10085,6453,12517,6878,8454,7406,12436,11894,8441,9861,13064,8788,10636,9427,6826,12778,7752,10075,7199,9739,11196,10642,12530,7353,7574,7627,6496,12069,5934,7018,5326,9306,10060,7093,5846,6499,8172,9003,6774,7653,4466,3769,6640,7384,3585,9008,5590,6950,2859,7598,2125,3712,4325,5280,3299,6833,4334,476,4886,5917,3169,-537,-728,2361,4804,-1069,3225,-1525,-588,-2256,-2333,1202,358,-1340,-2995,-851]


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


    def test_mono_compressed_decoder_fixture(self) -> None:
        """Hermetic regression: a mono SCE compressed frame decodes sample-exact.

        The ALAC bitstream carries the two interlacing bytes (shift + left
        weight) for a mono element as well, even though the left weight is
        unused.  Skipping them for mono desynchronises the per-channel
        predictor header and corrupts every sample of the frame.
        """
        cfg = ALACConfig(
            frame_length=4096, compatible_version=0, bit_depth=16, pb=40, mb=10,
            kb=14, channels=1, max_run=0, max_frame_bytes=8196,
            avg_bit_rate=705600, sample_rate=44100,
        )
        pkt = bytes.fromhex(FIXTURE_MONO_HEX)
        left, right = decode_alac_packet(pkt, cfg)
        self.assertEqual(right, [])
        self.assertEqual(left, FIXTURE_MONO_PCM)
        # Only the 3-bit END tag + padding may remain after the last sample.
        _l, _r, end_bit = _decode_packet_bits(pkt, cfg)
        self.assertLessEqual(len(pkt) * 8 - end_bit, 10)

    @unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg not installed")
    def test_pure_python_decoder_matches_ffmpeg_mono_all_bit_depths(self) -> None:
        n = 6000
        for bits, fmt, scale in ((16, "s16le", 12000), (24, "s24le", 3000000)):
            mono = [int(round(scale * (0.6 * math.sin(2 * math.pi * i / 37.0) + 0.3 * math.cos(2 * math.pi * i / 13.0)))) for i in range(n)]
            if bits == 16:
                pcm = b"".join(struct.pack("<h", s) for s in mono)
            else:
                pcm = b"".join(struct.pack("<i", s)[0:3] for s in mono)
            with tempfile.TemporaryDirectory() as td:
                out = Path(td) / f"mono{bits}.m4a"
                subprocess.run(
                    ["ffmpeg", "-y", "-v", "error", "-f", fmt, "-ar", "44100",
                     "-ac", "1", "-i", "pipe:0", "-c:a", "alac", str(out)],
                    input=pcm, check=True, capture_output=True,
                )
                raw = out.read_bytes()
                cfg, _kind, pkts = parse_alac_packets(raw)
                self.assertEqual(cfg.channels, 1)
                self.assertEqual(cfg.bit_depth, bits)
                got: list[int] = []
                for loc in pkts:
                    dec_l, _dec_r = decode_alac_packet(raw[loc.offset:loc.offset + loc.size], cfg)
                    got.extend(dec_l)
                self.assertEqual(got[:n], mono)
                self.assertEqual(len(scan_alac_bytes(raw).damaged_frames), 0)

    @unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg not installed")
    def test_clean_compressed_frames_end_bit_alignment(self) -> None:
        """Clean compressed frames must stop within the final END+padding bits."""
        L, R = self._synth_stereo_sine(4096 * 2 + 200, 12000)
        pcm = b"".join(struct.pack("<hh", l, r) for l, r in zip(L, R))
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "clean.m4a"
            subprocess.run(
                ["ffmpeg", "-y", "-v", "error", "-f", "s16le", "-ar", "44100",
                 "-ac", "2", "-i", "pipe:0", "-c:a", "alac", str(out)],
                input=pcm, check=True, capture_output=True,
            )
            raw = out.read_bytes()
            cfg, _kind, pkts = parse_alac_packets(raw)
            self.assertEqual(len(scan_alac_bytes(raw).damaged_frames), 0)
            for loc in pkts:
                _l, _r, end_bit = _decode_packet_bits(raw[loc.offset:loc.offset + loc.size], cfg)
                self.assertLessEqual(loc.size * 8 - end_bit, 10)

class _BitWriter:
    def __init__(self) -> None:
        self.bits: list[int] = []

    def write(self, value: int, nbits: int) -> None:
        for shift in range(nbits - 1, -1, -1):
            self.bits.append((value >> shift) & 1)

    def to_bytes(self) -> bytes:
        pad = (8 - (len(self.bits) % 8)) % 8
        padded = self.bits + [0] * pad
        out = bytearray()
        for idx in range(0, len(padded), 8):
            byte = 0
            for bit in padded[idx:idx + 8]:
                byte = (byte << 1) | bit
            out.append(byte)
        return bytes(out)


def _encode_rice_scalar(bw: _BitWriter, coded: int, k: int, bps: int) -> None:
    if k == 0:
        if coded == 0:
            bw.write(0, 1)
            return
        bw.write(0b111111111, 9)
        bw.write(coded, bps)
        return
    if k == 1:
        if coded <= 8:
            for _ in range(coded):
                bw.write(1, 1)
            bw.write(0, 1)
            return
        bw.write(0b111111111, 9)
        bw.write(coded, bps)
        return
    m = (1 << k) - 1
    q, b = divmod(coded, m)
    if q > 8:
        bw.write(0b111111111, 9)
        bw.write(coded, bps)
        return
    for _ in range(q):
        bw.write(1, 1)
    bw.write(0, 1)
    if b == 0:
        bw.write(0, k - 1)
    else:
        t = b + 1
        bw.write(t >> 1, k - 1)
        bw.write(t & 1, 1)


class TestAlacRiceClampRegression(unittest.TestCase):
    """Regression for FFmpeg #25727/#25791: Rice history clamp tests coded, not val=coded+sign_mod."""

    @staticmethod
    def _build_post_zrun_trigger_bits(bps: int, trigger_coded: int, next_coded: int, next_k: int) -> _BitWriter:
        bw = _BitWriter()
        # Sample 0: history_init=10, rice_mod=40 -> k=1; coded=0 keeps history=10 (<128).
        _encode_rice_scalar(bw, 0, 1, bps)
        # Zero-run (Sample 1): clz(10)=28 -> k_z=4; zrun=1 (<0xFFFF) sets sign_mod=1, history=0.
        _encode_rice_scalar(bw, 1, 4, 16)
        # Sample 2: history=0 -> k=1; coded=trigger_coded (0xFFFF => val=0x10000).
        _encode_rice_scalar(bw, trigger_coded, 1, bps)
        # Sample 3: decoded with next_k (k=12 if unclamped history=0x280000, k=7 if clamped to 0xFFFF).
        _encode_rice_scalar(bw, next_coded, next_k, bps)
        return bw

    def test_zero_run_followed_by_coded_0xffff_does_not_clamp_history(self) -> None:
        # After sign_mod=1 + coded=0xFFFF (val=0x10000), history becomes 0x10000*40 = 2621440 -> k=12.
        # With the buggy `if val > 0xFFFF:` clamp, history was clamped to 0xFFFF -> k=7 (decoding 77 instead of 2500).
        bw16 = self._build_post_zrun_trigger_bits(bps=16, trigger_coded=0xFFFF, next_coded=5000, next_k=12)
        got16 = _decode_rice_block(_BitReader(bw16.to_bytes()), num_samples=4, bps=16, rice_mod=40, kb=14, history_init=10)
        self.assertEqual(got16, [0, 0, -32768, 2500])

        # 24-bit bps verifies exact positive sample 0x8000 (32768) and k=12 recovery.
        bw24 = self._build_post_zrun_trigger_bits(bps=24, trigger_coded=0xFFFF, next_coded=5000, next_k=12)
        got24 = _decode_rice_block(_BitReader(bw24.to_bytes()), num_samples=4, bps=24, rice_mod=40, kb=14, history_init=10)
        self.assertEqual(got24, [0, 0, 32768, 2500])

        # Contrast boundary: coded=0x10000 (> 0xFFFF) MUST clamp history=0xFFFF -> k=7.
        bw_clamp = self._build_post_zrun_trigger_bits(bps=24, trigger_coded=0x10000, next_coded=200, next_k=7)
        got_clamp = _decode_rice_block(_BitReader(bw_clamp.to_bytes()), num_samples=4, bps=24, rice_mod=40, kb=14, history_init=10)
        self.assertEqual(got_clamp, [0, 0, -32769, 100])

    def test_compressed_mono_packet_decodes_post_zrun_coded_0xffff_exact(self) -> None:
        bw = _BitWriter()
        # SCE tag=0 (3b), inst=0 (4b), unused=0 (12b), has_size=1 (1b), extra_bytes=0 (2b), is_uncompressed=0 (1b)
        bw.write(0, 3)
        bw.write(0, 4)
        bw.write(0, 12)
        bw.write(1, 1)
        bw.write(0, 2)
        bw.write(0, 1)
        bw.write(4, 32)  # num_samples = 4
        bw.write(0, 8)   # mix_bits
        bw.write(0, 8)   # mix_res
        bw.write(0, 4)   # pt
        bw.write(0, 4)   # qs
        bw.write(4, 3)   # rm=4 -> rice_mod = (4 * pb) // 4 = 40
        bw.write(0, 5)   # od=0 (no LPC coefs)
        # Rice payload
        _encode_rice_scalar(bw, 0, 1, 16)
        _encode_rice_scalar(bw, 1, 4, 16)
        _encode_rice_scalar(bw, 0xFFFF, 1, 16)
        _encode_rice_scalar(bw, 5000, 12, 16)
        expected_end_bit = len(bw.bits)
        bw.write(0b111, 3)  # END tag
        pkt = bw.to_bytes()

        cfg = ALACConfig(
            frame_length=4096, compatible_version=0, bit_depth=16, pb=40, mb=10,
            kb=14, channels=1, max_run=0, max_frame_bytes=1024,
            avg_bit_rate=705600, sample_rate=44100,
        )
        left, right, end_bit = _decode_packet_bits(pkt, cfg)
        self.assertEqual(right, [])
        self.assertEqual(left, [0, 0, -32768, 2500])
        self.assertEqual(end_bit, expected_end_bit)
        self.assertEqual(decode_alac_packet(pkt, cfg)[0], [0, 0, -32768, 2500])


class TestAlacBrokenTagAndPackageInfo(unittest.TestCase):
    @staticmethod
    def _dummy_damaged(frame_index: int, *, invisible: bool = False) -> DamagedFrame:
        return DamagedFrame(
            frame_index=frame_index,
            offset=0,
            size=16388,
            bit_depth=16,
            channels=2,
            sample_rate=44100,
            sample_count=4096,
            tail4=b"\x00\x5f\x2d\xfd" if invisible else b"\x50\x80\x00\x00",
            tail4_le32=0,
            escape_ok=False,
            chunk_size_match=not invisible,
            invisible_to_end_check=invisible,
            corrupted_l=0,
            corrupted_r=0,
            l_anchor_range=None,
            r_sign_bit=None,
        )

    @staticmethod
    def _dummy_record(frame_index: int, method: str) -> FrameRepairRecord:
        return FrameRepairRecord(
            frame_index=frame_index,
            offset=0,
            size=16388,
            bit_depth=16,
            method=method,
            bit_perfect=False,
            corrupted_l=0,
            corrupted_r=0,
            repaired_l=0,
            repaired_r=0,
            old_tail4=b"\x50\x80\x00\x00",
            new_tail4=b"\x00\x00\x01\xc0",
            channel_correlation=0.0,
            candidates_evaluated=0,
            cost_before=0.0,
            cost_after=0.0,
            elapsed_ms=0.1,
        )

    def test_extract_package_info_cases(self) -> None:
        want_dt = datetime(2024, 5, 12, 8, 30, 0, tzinfo=timezone.utc)
        mac_secs = int(want_dt.timestamp()) + MAC_EPOCH_UNIX_OFFSET
        cases = (
            (
                "v0_fullbox_swre",
                0,
                mac_secs,
                b"\x00\x00\x00\x00\x55\xc4Apple Core Media 1.25.36.42\x00",
                "2024-05-12T08:30:00Z",
                "Apple Core Media 1.25.36.42",
            ),
            (
                "v1_compact_und_swre",
                1,
                mac_secs,
                b"\x55\xc41.25.36.42",
                "2024-05-12T08:30:00Z",
                "1.25.36.42",
            ),
            (
                "plain_ascii_swre_not_stripped",
                0,
                0,
                b"ApplePackager 2.0\x00",
                "",
                "ApplePackager 2.0",
            ),
            ("no_udta", 0, mac_secs, None, "2024-05-12T08:30:00Z", ""),
            ("invalid_utf8_swre", 0, 0, b"\x00\x00\x00\x00\x55\xc4\xff\xfe", "", ""),
        )
        for name, ver, creation, swre, want_time, want_pkg in cases:
            with self.subTest(case=name):
                if ver == 1:
                    mvhd = _box("mvhd", b"\x01\x00\x00\x00" + struct.pack(">Q", creation) + b"\x00" * 20)
                else:
                    mvhd = _box("mvhd", b"\x00\x00\x00\x00" + struct.pack(">I", creation) + b"\x00" * 12)
                children = mvhd + (_box("udta", _box("swre", swre)) if swre is not None else b"")
                info = extract_package_info(_box("moov", children))
                self.assertEqual(info.packaged_at, want_time)
                self.assertEqual(info.packager, want_pkg)

    def test_format_alac_broken_tag_matches_amdl_contract(self) -> None:
        cfg = ALACConfig(4096, 0, 16, 40, 10, 14, 2, 255, 16388, 0, 44100)
        checked = datetime(2026, 12, 15, 20, 55, 0, tzinfo=timezone.utc)
        self.assertEqual(format_alac_broken_tag(None, checked_at=checked), "")
        self.assertEqual(
            format_alac_broken_tag(ScanResult(cfg, "mp4", 10, 1, ()), checked_at=checked),
            "",
        )

        damaged = (
            self._dummy_damaged(124, invisible=False),
            self._dummy_damaged(658, invisible=True),
        )
        report_end_only = RepairReport(
            config=cfg,
            container_kind="mp4",
            total_frames=2108,
            escape_frames=25,
            damaged_count=2,
            repaired_count=2,
            records=(
                self._dummy_record(124, "end_tag_only"),
                self._dummy_record(658, "end_tag_only"),
            ),
            damaged_frames=damaged,
            packaged_at="2024-01-01T00:00:00Z",
            packager="Apple;Pack=1.25",
        )
        # Exact AMDL golden vector (with by="amdl" and no conceal).
        self.assertEqual(
            format_alac_broken_tag(report_end_only, checked_at=checked, by="amdl"),
            "result=damaged; noEnd=1; hidden=1; oversize=0; frames=2108; escapes=25; "
            "format=16/44100; bad=#124@11.517:noEnd,#658@61.115:hidden; "
            "packaged=2024-01-01T00:00:00Z; packager=Apple Pack 1.25; "
            "endTagRepair=on; checked=2026-12-15T20:55:00Z; by=amdl",
        )

        # Hiro VAR concealment sets endTagRepair=on; conceal=on; ...; by=hiro.
        report_concealed = RepairReport(
            config=cfg,
            container_kind="mp4",
            total_frames=2108,
            escape_frames=25,
            damaged_count=2,
            repaired_count=2,
            records=(
                self._dummy_record(124, "16bit_anchored_bruteforce_var2"),
                self._dummy_record(658, "16bit_anchored_bruteforce_var2"),
            ),
            damaged_frames=damaged,
            packaged_at="2024-01-01T00:00:00Z",
            packager="Apple;Pack=1.25",
        )
        got_hiro = format_alac_broken_tag(report_concealed, checked_at=checked)
        self.assertIn("endTagRepair=on; conceal=on; checked=2026-12-15T20:55:00Z; by=hiro", got_hiro)

        # Scan-only (untouched) emits endTagRepair=off without conceal=on.
        scan_only = ScanResult(
            cfg, "mp4", 2108, 25, damaged,
            packaged_at="2024-01-01T00:00:00Z", packager="Apple;Pack=1.25",
        )
        got_scan = format_alac_broken_tag(scan_only, checked_at=checked)
        self.assertIn("endTagRepair=off; checked=2026-12-15T20:55:00Z; by=hiro", got_scan)
        self.assertNotIn("conceal=on", got_scan)

        # >50 damaged frames truncates bad= with ",…".
        many = tuple(self._dummy_damaged(i) for i in range(MAX_ALAC_BROKEN_FRAMES + 10))
        cfg48 = ALACConfig(4096, 0, 24, 40, 10, 14, 2, 255, 24580, 0, 48000)
        got_many = format_alac_broken_tag(
            ScanResult(cfg48, "mp4", 100, 60, many),
            end_tag_repaired=True,
            checked_at=checked,
        )
        self.assertIn("noEnd=60; hidden=0; oversize=0;", got_many)
        self.assertIn(",\u2026; endTagRepair=on;", got_many)


if __name__ == "__main__":
    unittest.main()
