import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from hiro.defrag import defragment_bytes, defragment_file
from hiro.media import _iter_raw_boxes


def _box(box_type: bytes, payload: bytes) -> bytes:
    return (8 + len(payload)).to_bytes(4, "big") + box_type + payload


def _full(box_type: bytes, version: int, flags: int, payload: bytes) -> bytes:
    return _box(box_type, ((version << 24) | flags).to_bytes(4, "big") + payload)


def build_init(track_id: int = 1, timescale: int = 48000, handler: bytes = b"soun", codec: bytes = b"mp4a") -> bytes:
    mvhd = _full(b"mvhd", 0, 0, struct.pack(">IIII", 0, 0, timescale, 0) + bytes(80))
    tkhd = _full(b"tkhd", 0, 0, struct.pack(">IIIII", 0, 0, track_id, 0, 0) + bytes(60))
    mdhd = _full(b"mdhd", 0, 0, struct.pack(">IIII", 0, 0, timescale, 0) + bytes(4))
    hdlr = _full(b"hdlr", 0, 0, bytes(4) + handler + bytes(12))
    sample_entry = _box(codec, bytes(8))
    stsd = _full(b"stsd", 0, 0, struct.pack(">I", 1) + sample_entry)
    stts = _full(b"stts", 0, 0, struct.pack(">I", 0))
    stsc = _full(b"stsc", 0, 0, struct.pack(">I", 0))
    stsz = _full(b"stsz", 0, 0, struct.pack(">II", 0, 0))
    stco = _full(b"stco", 0, 0, struct.pack(">I", 0))
    stbl = _box(b"stbl", stsd + stts + stsc + stsz + stco)
    minf = _box(b"minf", stbl)
    mdia = _box(b"mdia", mdhd + hdlr + minf)
    trak = _box(b"trak", tkhd + mdia)
    trex = _full(b"trex", 0, 0, struct.pack(">IIIII", track_id, 1, 0, 0, 0))
    moov = _box(b"moov", mvhd + trak + _box(b"mvex", trex))
    ftyp = _box(b"ftyp", b"iso6" + bytes(4) + b"iso6mp41")
    return ftyp + moov


def build_fragment(track_id: int, samples: list, tfdt: int = 0) -> bytes:
    tfhd = _box(b"tfhd", struct.pack(">II", 0x020000, track_id))
    tfdt_box = _full(b"tfdt", 1, 0, struct.pack(">Q", tfdt))

    def make_trun(data_offset: int) -> bytes:
        body = struct.pack(">IIi", 0x000301, len(samples), data_offset)
        for data, duration in samples:
            body += struct.pack(">II", duration, len(data))
        return _box(b"trun", body)

    placeholder = _box(b"moof", _box(b"traf", tfhd + tfdt_box + make_trun(0)))
    moof = _box(b"moof", _box(b"traf", tfhd + tfdt_box + make_trun(len(placeholder) + 8)))
    mdat = _box(b"mdat", b"".join(data for data, _duration in samples))
    return moof + mdat


def top_types(data: bytes) -> list:
    return [box_type for box_type, _start, _payload, _end in _iter_raw_boxes(data, 0, len(data))]


def child_types(box: bytes) -> list:
    first = next(iter(_iter_raw_boxes(box, 0, len(box))))
    return [child[0] for child in _iter_raw_boxes(box, first[2], first[3])]


class SyntheticDefragTests(unittest.TestCase):
    def setUp(self) -> None:
        self.samples_a = [(bytes([1, 2, 3, 4]), 1024), (bytes([5, 6, 7, 8, 9]), 1024)]
        self.samples_b = [(bytes([10, 11]), 1024)]
        self.data = build_init() + build_fragment(1, self.samples_a, tfdt=0) + build_fragment(1, self.samples_b, tfdt=2048)

    def test_output_is_progressive_structure(self) -> None:
        from hiro.defrag import FASTSTART_FREE_PADDING_BYTES

        out = defragment_bytes(self.data)
        types = top_types(out)
        self.assertEqual(types, [b"ftyp", b"moov", b"free", b"mdat"])
        ftyp_span = next(entry for entry in _iter_raw_boxes(out, 0, len(out)) if entry[0] == b"ftyp")
        self.assertEqual(out[ftyp_span[2]:ftyp_span[3]], b"M4A \x00\x00\x00\x00M4A isomiso2")
        free_span = next(entry for entry in _iter_raw_boxes(out, 0, len(out)) if entry[0] == b"free")
        self.assertEqual(free_span[3] - free_span[1], FASTSTART_FREE_PADDING_BYTES)
        moov_span = next(entry for entry in _iter_raw_boxes(out, 0, len(out)) if entry[0] == b"moov")
        moov = out[moov_span[1]:moov_span[3]]
        self.assertNotIn(b"mvex", child_types(moov))

    def test_tag_padding_sits_after_ilst_when_tagged(self) -> None:
        from hiro.defrag import FASTSTART_FREE_PADDING_BYTES
        from hiro.media import TrackMetadata, find_path

        out = defragment_bytes(self.data, metadata=TrackMetadata(title="Song"))
        self.assertEqual(top_types(out), [b"ftyp", b"moov", b"mdat"])
        moov = next(entry for entry in _iter_raw_boxes(out, 0, len(out)) if entry[0] == b"moov")
        udta = next(entry for entry in _iter_raw_boxes(out, moov[2], moov[3]) if entry[0] == b"udta")
        meta = next(entry for entry in _iter_raw_boxes(out, udta[2], udta[3]) if entry[0] == b"meta")
        children = list(_iter_raw_boxes(out, meta[2] + 4, meta[3]))
        self.assertEqual([child[0] for child in children], [b"hdlr", b"ilst", b"free"])
        self.assertEqual(children[2][3] - children[2][1], FASTSTART_FREE_PADDING_BYTES)
        expected = b"".join(data for data, _d in self.samples_a) + b"".join(data for data, _d in self.samples_b)
        mdat = next(entry for entry in _iter_raw_boxes(out, 0, len(out)) if entry[0] == b"mdat")
        self.assertEqual(out[mdat[2]:mdat[3]], expected)
        stco, _ = find_path(out, ["moov", "trak", "mdia", "minf", "stbl", "stco"])[0]
        second_chunk = mdat[2] + sum(len(data) for data, _ in self.samples_a)
        self.assertEqual(struct.unpack_from(">III", out, stco + 4), (2, mdat[2], second_chunk))

    def test_sample_payload_is_bit_identical(self) -> None:
        out = defragment_bytes(self.data)
        expected = b"".join(data for data, _d in self.samples_a) + b"".join(data for data, _d in self.samples_b)
        mdat_span = next(entry for entry in _iter_raw_boxes(out, 0, len(out)) if entry[0] == b"mdat")
        self.assertEqual(out[mdat_span[2]:mdat_span[3]], expected)

    def test_sample_tables_and_offsets(self) -> None:
        from hiro.defrag import find_child, iter_children

        out = defragment_bytes(self.data)
        moov_span = next(entry for entry in _iter_raw_boxes(out, 0, len(out)) if entry[0] == b"moov")
        moov = out[moov_span[1]:moov_span[3]]
        trak_span = next(entry for entry in iter_children(moov) if entry[0] == b"trak")
        trak = moov[trak_span[1]:trak_span[3]]
        tkhd_span = find_child(trak, b"tkhd")
        self.assertEqual(int.from_bytes(trak[tkhd_span[2] + 1:tkhd_span[2] + 4], "big"), 0x000003)
        mdia_span = find_child(trak, b"mdia")
        mdia = trak[mdia_span[1]:mdia_span[3]]
        minf_span = find_child(mdia, b"minf")
        minf = mdia[minf_span[1]:minf_span[3]]
        stbl_span = find_child(minf, b"stbl")
        stbl = minf[stbl_span[1]:stbl_span[3]]
        stsz_span = find_child(stbl, b"stsz")
        stsz_payload = stbl[stsz_span[2]:stsz_span[3]]
        sample_count = struct.unpack(">I", stsz_payload[8:12])[0]
        self.assertEqual(sample_count, 3)
        stco_span = find_child(stbl, b"stco")
        stco_payload = stbl[stco_span[2]:stco_span[3]]
        chunk_count = struct.unpack(">I", stco_payload[4:8])[0]
        self.assertEqual(chunk_count, 2)
        mdat_span = next(entry for entry in _iter_raw_boxes(out, 0, len(out)) if entry[0] == b"mdat")
        chunk_off_0, chunk_off_1 = struct.unpack(">II", stco_payload[8:16])
        self.assertEqual(chunk_off_0, mdat_span[2])
        self.assertEqual(chunk_off_1, mdat_span[2] + 9)

    def test_alac_stsd_collapse_clean_and_hires_normalization(self) -> None:
        from hiro.defrag import find_child, iter_children

        # Build an fMP4 with 2 duplicate ALAC entries (each carrying a stray free box)
        # declaring 16-bit / 1 Hz in AudioSampleEntry while the cookie declares 24-bit / 192 kHz,
        # plus seig sample groups and fragments referencing sample_desc_index=2.
        cookie = struct.pack(">IBBBBBBHIII", 4096, 0, 24, 40, 10, 14, 2, 255, 16384, 4608000, 192000)
        alac_child = _full(b"alac", 0, 0, cookie)
        stray_free = _box(b"free", b"X" * 32)
        ase_hdr = bytes(6) + struct.pack(">H", 1) + bytes(8) + struct.pack(">HH", 2, 16) + bytes(4) + struct.pack(">HH", 1, 0)
        entry = _box(b"alac", ase_hdr + alac_child + stray_free)
        stsd = _full(b"stsd", 0, 0, struct.pack(">I", 2) + entry + entry)
        seig_sbgp = _full(b"sbgp", 0, 0, b"seig" + struct.pack(">I", 0))
        seig_sgpd = _full(b"sgpd", 1, 0, b"seig" + struct.pack(">II", 0, 0))
        roll_sgpd = _full(b"sgpd", 1, 0, b"roll" + struct.pack(">IIh", 2, 1, -1))
        stbl = _box(
            b"stbl",
            stsd
            + _full(b"stts", 0, 0, struct.pack(">I", 0))
            + _full(b"stsc", 0, 0, struct.pack(">I", 0))
            + _full(b"stsz", 0, 0, struct.pack(">II", 0, 0))
            + _full(b"stco", 0, 0, struct.pack(">I", 0))
            + seig_sbgp
            + seig_sgpd
            + roll_sgpd,
        )
        mvhd = _full(b"mvhd", 0, 0, struct.pack(">IIII", 0, 0, 192000, 0) + bytes(80))
        tkhd = _full(b"tkhd", 0, 1, struct.pack(">IIIII", 0, 0, 1, 0, 0) + bytes(60))
        mdhd = _full(b"mdhd", 0, 0, struct.pack(">IIII", 0, 0, 192000, 0) + bytes(4))
        hdlr = _full(b"hdlr", 0, 0, bytes(4) + b"soun" + bytes(12))
        trak = _box(b"trak", tkhd + _box(b"mdia", mdhd + hdlr + _box(b"minf", stbl)))
        trex = _full(b"trex", 0, 0, struct.pack(">IIIII", 1, 1, 0, 0, 0))
        init = _box(b"ftyp", b"iso5" + struct.pack(">I", 1) + b"isomiso5hlsfcmfc") + _box(b"moov", mvhd + trak + _box(b"mvex", trex))
        # Fragment with sample_desc_index = 2 in tfhd.
        tfhd = _box(b"tfhd", struct.pack(">III", 0x020002, 1, 2))
        trun_body = struct.pack(">IIiII", 0x000301, 1, 0, 4096, 8)
        placeholder = _box(b"moof", _box(b"traf", tfhd + _box(b"trun", trun_body)))
        trun = _box(b"trun", struct.pack(">IIiII", 0x000301, 1, len(placeholder) + 8, 4096, 8))
        frag = _box(b"moof", _box(b"traf", tfhd + trun)) + _box(b"mdat", b"ABCDEFGH")

        out = defragment_bytes(init + frag)
        moov_span = next(e for e in _iter_raw_boxes(out, 0, len(out)) if e[0] == b"moov")
        moov = out[moov_span[1]:moov_span[3]]
        trak_span = find_child(moov, b"trak")
        mdia_span = find_child(moov[trak_span[1]:trak_span[3]], b"mdia")
        mdia = moov[trak_span[1]:trak_span[3]][mdia_span[1]:mdia_span[3]]
        minf_span = find_child(mdia, b"minf")
        minf = mdia[minf_span[1]:minf_span[3]]
        stbl_span = find_child(minf, b"stbl")
        stbl = minf[stbl_span[1]:stbl_span[3]]

        stbl_children = [c[0] for c in iter_children(stbl)]
        self.assertNotIn(b"sbgp", stbl_children)
        sgpd_spans = [c for c in iter_children(stbl) if c[0] == b"sgpd"]
        self.assertEqual(len(sgpd_spans), 1)
        self.assertEqual(stbl[sgpd_spans[0][2] + 4:sgpd_spans[0][2] + 8], b"roll")

        stsd_span = find_child(stbl, b"stsd")
        stsd_pl = stbl[stsd_span[2]:stsd_span[3]]
        self.assertEqual(struct.unpack(">I", stsd_pl[4:8])[0], 1)
        entries = list(_iter_raw_boxes(stsd_pl, 8, len(stsd_pl)))
        self.assertEqual(len(entries), 1)
        ebt, es, eps, ee = entries[0]
        self.assertEqual(ebt, b"alac")
        self.assertEqual(ee - es, 72)
        self.assertEqual(struct.unpack(">H", stsd_pl[eps + 18:eps + 20])[0], 24)
        self.assertEqual(struct.unpack(">H", stsd_pl[eps + 24:eps + 26])[0], 48000)
        kids = [c[0] for c in _iter_raw_boxes(stsd_pl, eps + 28, ee)]
        self.assertEqual(kids, [b"alac"])

        stsc_span = find_child(stbl, b"stsc")
        stsc_pl = stbl[stsc_span[2]:stsc_span[3]]
        self.assertEqual(struct.unpack(">III", stsc_pl[8:20])[2], 1)

    def test_heterogeneous_stsd_trex_desc_and_non_av_entries_preserved(self) -> None:
        from hiro.defrag import _clean_and_collapse_stsd, _clean_sample_entry, find_child
        from hiro.media import find_path, strip_protection

        # Distinct ac-3 configs must NOT be collapsed into 1 entry.
        def _ac3(acmod: int) -> bytes:
            dac3 = ((8 << 17) | (acmod << 11) | (10 << 5)).to_bytes(3, "big")
            fixed = bytes(6) + b"\x00\x01" + bytes(8) + struct.pack(">HH", 2, 16) + bytes(4) + struct.pack(">HH", 48000, 0)
            return _box(b"ac-3", fixed + _box(b"dac3", dac3))

        a, b = _ac3(2), _ac3(7)
        stsd_out, collapsed = _clean_and_collapse_stsd(_full(b"stsd", 0, 0, struct.pack(">I", 2) + a + b))
        self.assertFalse(collapsed)
        self.assertEqual(struct.unpack(">I", stsd_out[12:16])[0], 2)
        self.assertIn(b, stsd_out)

        # Non-AV sample entry (mett NUL-terminated MIME) must remain untouched.
        mett = _box(b"mett", bytes(6) + b"\x00\x01\x00application/ld+json\x00")
        self.assertEqual(_clean_sample_entry(mett), mett)

        # 64-bit extended box headers in strip_protection and trak_timescale.
        big_sinf = struct.pack(">I", 1) + b"sinf" + struct.pack(">Q", 16 + 12 + 8) + _box(b"frma", b"alac") + _box(b"schi", b"")
        enca = _box(b"enca", bytes(28) + big_sinf)
        self.assertEqual(strip_protection(enca)[4:8], b"alac")
        big_sbgp = struct.pack(">I", 1) + b"sbgp" + struct.pack(">Q", 16 + 12) + bytes(4) + b"seig" + struct.pack(">I", 0)
        self.assertEqual(strip_protection(big_sbgp), b"")

        # Per-chunk desc_index and trex default_sample_description_index inheritance.
        v1 = _box(b"avc1", bytes(78) + _box(b"avcC", b"\x01\x64"))
        v2 = _box(b"hvc1", bytes(78) + _box(b"hvcC", b"\x01\x01"))
        stsd_v = _full(b"stsd", 0, 0, struct.pack(">I", 2) + v1 + v2)
        mvhd = _full(b"mvhd", 0, 0, struct.pack(">IIII", 0, 0, 90000, 0) + bytes(80))
        tkhd = _full(b"tkhd", 0, 1, struct.pack(">IIIII", 0, 0, 1, 0, 0) + bytes(60))
        mdhd = _full(b"mdhd", 0, 0, struct.pack(">IIII", 0, 0, 90000, 0) + bytes(4))
        hdlr = _full(b"hdlr", 0, 0, bytes(4) + b"vide" + bytes(12))
        stbl = _box(b"stbl", stsd_v + _full(b"stts", 0, 0, struct.pack(">I", 0)) + _full(b"stsc", 0, 0, struct.pack(">I", 0)) + _full(b"stsz", 0, 0, struct.pack(">II", 0, 0)) + _full(b"stco", 0, 0, struct.pack(">I", 0)))
        trak = _box(b"trak", tkhd + _box(b"mdia", mdhd + hdlr + _box(b"minf", stbl)))
        trex = _full(b"trex", 0, 0, struct.pack(">IIIII", 1, 2, 1024, 0, 0))
        init = _box(b"ftyp", b"iso6" + bytes(4) + b"iso6mp41") + _box(b"moov", mvhd + trak + _box(b"mvex", trex))
        out = defragment_bytes(init + build_fragment(1, [(b"abcd", 1024)]))
        stsc_s, stsc_e = find_path(out, ["moov", "trak", "mdia", "minf", "stbl", "stsc"])[0]
        self.assertEqual(list(struct.iter_unpack(">3I", out[stsc_s + 8:stsc_e])), [(1, 1, 2)])

    def test_explicit_tfhd_base_data_offset_shifted_after_strip_protection(self) -> None:
        from hiro.media_pipeline import write_plaintext_stream
        from tests._fixtures_mp4 import build_init as enc_init

        init = enc_init()
        sample = b"ABCD"
        tfhd = _full(b"tfhd", 0, 0x000003, struct.pack(">IQ", 1, len(init)) + struct.pack(">I", 1))
        def _moof(off: int) -> bytes:
            trun = _full(b"trun", 0, 0x000301, struct.pack(">4I", 1, off, 1024, len(sample)))
            return _box(b"moof", _box(b"traf", tfhd + trun))
        seg = _moof(len(_moof(0)) + 8) + _box(b"mdat", sample)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "song.m4a"
            write_plaintext_stream(p, init, [seg], bytes(16), progressive=True, faststart=True, overwrite=True)
            data = p.read_bytes()
            mdat_span = next(e for e in _iter_raw_boxes(data, 0, len(data)) if e[0] == b"mdat")
            self.assertEqual(data[mdat_span[2]:mdat_span[3]], sample)

    def test_defragment_file_round_trip_and_overwrite_guard(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            src = root_p / "frag.mp4"
            dst = root_p / "prog.mp4"
            src.write_bytes(self.data)
            count = defragment_file(src, dst)
            self.assertEqual(count, 3)
            self.assertTrue(dst.exists())
            self.assertEqual(defragment_bytes(self.data), dst.read_bytes())
            with self.assertRaises(Exception):
                defragment_file(src, dst)


class RealDefragIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ffmpeg = shutil.which("ffmpeg")
        self.ffprobe = shutil.which("ffprobe")
        if not self.ffmpeg:
            self.skipTest("ffmpeg not available")

    def _gen(self, path: Path, codec: str = "aac") -> None:
        codec_args = ["-c:a", "alac"] if codec == "alac" else ["-c:a", "aac", "-b:a", "128k"]
        subprocess.run([self.ffmpeg, "-y", "-v", "error", "-f", "lavfi", "-i", "sine=frequency=440:duration=1.2",
                        *codec_args, "-movflags", "frag_keyframe+empty_moov+default_base_moof", str(path)], check=True)

    def _remux_ref(self, src: Path, ref: Path) -> None:
        subprocess.run([self.ffmpeg, "-y", "-v", "error", "-i", str(src), "-c", "copy", str(ref)], check=True)

    def _decode(self, path: Path) -> bytes:
        proc = subprocess.run([self.ffmpeg, "-v", "error", "-ignore_editlist", "1", "-i", str(path),
                               "-map", "0:a:0", "-f", "s16le", "-acodec", "pcm_s16le", "-"], capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_real_fmp4_defrag_decodes_sample_identically(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            src = root_p / "a.mp4"
            dst = root_p / "a_prog.mp4"
            ref = root_p / "a_ref.mp4"
            self._gen(src)
            self._remux_ref(src, ref)
            count = defragment_file(src, dst)
            self.assertGreater(count, 0)
            self.assertEqual(self._decode(ref), self._decode(dst))
            self.assertEqual(top_types(dst.read_bytes()), [b"ftyp", b"moov", b"free", b"mdat"])

    def test_real_alac_fmp4_defrag_decodes_bit_identically(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            src = root_p / "alac.m4a"
            dst = root_p / "alac_prog.m4a"
            self._gen(src, codec="alac")
            count = defragment_file(src, dst)
            self.assertGreater(count, 0)
            self.assertEqual(self._decode(src), self._decode(dst))
            self.assertEqual(top_types(dst.read_bytes()), [b"ftyp", b"moov", b"free", b"mdat"])

    def test_finalize_progressive_converts_fmp4(self) -> None:
        from hiro.media_pipeline import finalize_m4a_file
        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            path = root_p / "a.mp4"
            ref = root_p / "a_ref.mp4"
            self._gen(path)
            self._remux_ref(path, ref)
            expected = self._decode(ref)
            finalize_m4a_file(path, progressive=True)
            self.assertEqual(top_types(path.read_bytes()), [b"ftyp", b"moov", b"free", b"mdat"])
            self.assertEqual(self._decode(path), expected)

    def test_hybrid_moov_plus_moof_and_multi_traf_omit_offset(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            # Hybrid MP4 (initial moov sample table + trailing moof fragments).
            hybrid = root_p / "hybrid.mp4"
            prog = root_p / "prog.mp4"
            subprocess.run([self.ffmpeg, "-y", "-v", "error", "-f", "lavfi", "-i", "sine=duration=2",
                            "-c:a", "aac", "-frag_duration", "500000", str(hybrid)], check=True)
            defragment_file(hybrid, prog, overwrite=True)
            pkt_count = lambda p: subprocess.check_output(
                [self.ffprobe, "-v", "error", "-count_packets", "-show_entries", "stream=nb_read_packets", "-of", "csv=p=0", str(p)],
                text=True,
            ).strip()
            self.assertEqual(pkt_count(prog), pkt_count(hybrid))

            # Dual-track fMP4 with omitted tfhd base_data_offset and default-base-is-moof.
            mv = root_p / "mv.mp4"
            subprocess.run([
                self.ffmpeg, "-y", "-v", "error",
                "-f", "lavfi", "-i", "testsrc2=duration=1:size=64x64",
                "-f", "lavfi", "-i", "sine=duration=1",
                "-c:v", "libx264", "-c:a", "aac",
                "-movflags", "empty_moov+omit_tfhd_offset", "-frag_duration", "500000", str(mv),
            ], check=True)
            defragment_file(mv, prog, overwrite=True)
            audio_hash = lambda p: subprocess.check_output(
                [self.ffmpeg, "-v", "error", "-i", str(p), "-map", "0:a:0", "-c", "copy", "-f", "hash", "-hash", "sha256", "-"],
                text=True,
            ).strip()
            self.assertEqual(audio_hash(prog), audio_hash(mv))

    def test_quicktime_v2_wave_alac_preserves_legacy_fields_and_scans(self) -> None:
        from hiro.alac_repair import scan_alac_bytes
        from hiro.media import find_path

        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            src = root_p / "src.mov"
            dst = root_p / "dst.m4a"
            subprocess.run([
                self.ffmpeg, "-y", "-v", "error",
                "-f", "lavfi", "-i", "sine=duration=0.5:sample_rate=96000",
                "-c:a", "alac", "-sample_fmt", "s32",
                "-movflags", "empty_moov+default_base_moof", str(src),
            ], check=True)
            defragment_file(src, dst)
            data = dst.read_bytes()
            stsd_s, stsd_e = find_path(data, ["moov", "trak", "mdia", "minf", "stbl", "stsd"])[0]
            entry = data[stsd_s + 16:stsd_e]
            self.assertEqual(struct.unpack(">H", entry[8:10])[0], 2)
            self.assertEqual(struct.unpack(">H", entry[18:20])[0], 16)
            self.assertEqual(struct.unpack(">H", entry[24:26])[0], 1)
            self.assertGreater(scan_alac_bytes(data).total_frames, 0)


if __name__ == "__main__":
    unittest.main()