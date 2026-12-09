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
        out = defragment_bytes(self.data)
        types = top_types(out)
        self.assertEqual(types[0], b"ftyp")
        self.assertIn(b"moov", types)
        self.assertIn(b"mdat", types)
        self.assertNotIn(b"moof", types)
        moov_span = next(entry for entry in _iter_raw_boxes(out, 0, len(out)) if entry[0] == b"moov")
        moov = out[moov_span[1]:moov_span[3]]
        self.assertNotIn(b"mvex", child_types(moov))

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
        self.assertEqual(chunk_count, 1)
        mdat_span = next(entry for entry in _iter_raw_boxes(out, 0, len(out)) if entry[0] == b"mdat")
        chunk_offset = struct.unpack(">I", stco_payload[8:12])[0]
        self.assertEqual(chunk_offset, mdat_span[2])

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

    def _gen(self, path: Path) -> None:
        subprocess.run([self.ffmpeg, "-y", "-v", "error", "-f", "lavfi", "-i", "sine=frequency=440:duration=1.2",
                        "-c:a", "aac", "-b:a", "128k", "-movflags", "frag_keyframe+empty_moov+default_base_moof", str(path)], check=True)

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
            self._gen(src)
            count = defragment_file(src, dst)
            self.assertGreater(count, 0)
            self.assertEqual(self._decode(src), self._decode(dst))
            self.assertNotIn(b"moof", top_types(dst.read_bytes()))

    def test_finalize_progressive_converts_fmp4(self) -> None:
        from hiro.media_pipeline import finalize_m4a_file
        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            path = root_p / "a.mp4"
            self._gen(path)
            before = self._decode(path)
            finalize_m4a_file(path, progressive=True)
            self.assertNotIn(b"moof", top_types(path.read_bytes()))
            self.assertIn(b"moov", top_types(path.read_bytes()))
            self.assertEqual(self._decode(path), before)


if __name__ == "__main__":
    unittest.main()