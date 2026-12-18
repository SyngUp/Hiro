import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from hiro.errors import ConfigError
from hiro.mux import build_merged_moov, mux_av_fmp4_files, mux_mv
from hiro.media_pipeline import mux_av_tracks, resolve_muxer
from hiro.media import _iter_raw_boxes
from hiro.defrag import find_child, iter_children, trak_track_id
from tests.test_defrag import build_fragment, build_init, top_types


def _trak_ids(moov: bytes) -> list:
    ids = []
    for span in iter_children(moov):
        if span[0] == b"trak":
            ids.append(trak_track_id(bytes(moov[span[1]:span[3]])))
    return ids


def _fragment_track_ids(data: bytes) -> list:
    ids = []
    for box_type, start, _payload, end in _iter_raw_boxes(data, 0, len(data)):
        if box_type != b"moof":
            continue
        moof = data[start:end]
        for traf_span in iter_children(moof):
            if traf_span[0] != b"traf":
                continue
            traf = moof[traf_span[1]:traf_span[3]]
            tfhd = find_child(traf, b"tfhd")
            if tfhd is not None:
                ids.append(int.from_bytes(traf[tfhd[2] + 4:tfhd[2] + 8], "big"))
    return ids


def _moov_of(data: bytes) -> bytes:
    for box_type, start, _payload, end in _iter_raw_boxes(data, 0, len(data)):
        if box_type == b"moov":
            return data[start:end]
    raise AssertionError("no moov")


class SyntheticMuxTests(unittest.TestCase):
    def setUp(self) -> None:
        self.vinit = build_init(track_id=1, timescale=90000, handler=b"vide", codec=b"avc1")
        self.ainit = build_init(track_id=1, timescale=44100, handler=b"soun", codec=b"mp4a")
        self.vfrag = build_fragment(1, [(bytes([1, 2, 3, 4]), 3750), (bytes([5, 6]), 3750)], tfdt=0)
        self.afrag = build_fragment(1, [(bytes([7, 8, 9]), 1024)], tfdt=0)

    def test_public_python_muxer_and_legacy_alias(self) -> None:
        for value in ('python', 'none', 'py', ''):
            with self.subTest(value=value):
                self.assertEqual(resolve_muxer(value), 'python')
        self.assertEqual(resolve_muxer('auto'), 'auto')
        self.assertEqual(resolve_muxer('ffmpeg'), 'ffmpeg')
        with self.assertRaises(ConfigError):
            resolve_muxer('unknown')

    def test_mux_mv_renumbers_and_merges_tracks(self) -> None:
        out = mux_mv(self.vinit, self.ainit, [self.vfrag], [self.afrag])
        types = top_types(out)
        self.assertEqual(types[0], b"ftyp")
        self.assertEqual(types.count(b"moof"), 2)
        self.assertEqual(types.count(b"mdat"), 2)
        moov = _moov_of(out)
        self.assertEqual(_trak_ids(moov), [1, 2])
        mvex = find_child(moov, b"mvex")
        self.assertIsNotNone(mvex)
        mvex_box = moov[mvex[1]:mvex[3]]
        trex_count = len([span for span in iter_children(mvex_box) if span[0] == b"trex"])
        self.assertEqual(trex_count, 2)

    def test_fragments_interleaved_video_then_audio_on_tie(self) -> None:
        out = mux_mv(self.vinit, self.ainit, [self.vfrag], [self.afrag])
        self.assertEqual(_fragment_track_ids(out), [1, 2])

    def test_build_merged_moov_requires_two_traks(self) -> None:
        ftyp, moov, v_old, a_old, v_ts, a_ts = build_merged_moov(self.vinit, self.ainit)
        self.assertEqual(ftyp[4:8], b"ftyp")
        self.assertEqual(v_old, 1)
        self.assertEqual(a_old, 1)
        self.assertGreater(v_ts, 0)
        self.assertGreater(a_ts, 0)


class RealMuxIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ffmpeg = shutil.which("ffmpeg")
        self.ffprobe = shutil.which("ffprobe")
        if not self.ffmpeg or not self.ffprobe:
            self.skipTest("ffmpeg/ffprobe not available")

    def _gen_video(self, path: Path) -> None:
        subprocess.run([self.ffmpeg, "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc=duration=1:size=320x180:rate=24",
                        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "frag_keyframe+empty_moov+default_base_moof", str(path)], check=True)

    def _gen_audio(self, path: Path) -> None:
        subprocess.run([self.ffmpeg, "-y", "-v", "error", "-f", "lavfi", "-i", "sine=frequency=440:duration=1",
                        "-c:a", "aac", "-b:a", "128k", "-movflags", "frag_keyframe+empty_moov+default_base_moof", str(path)], check=True)

    def _framemd5(self, path: Path, selector: str) -> list:
        proc = subprocess.run([self.ffmpeg, "-v", "error", "-ignore_editlist", "1", "-i", str(path),
                               "-map", selector, "-f", "framemd5", "-"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [line.split(",")[-1].strip() for line in proc.stdout.splitlines() if line and not line.startswith("#")]

    def _probe(self, path: Path) -> str:
        proc = subprocess.run([self.ffprobe, "-v", "error", "-show_entries", "stream=codec_type,codec_name,width,height",
                               "-of", "compact", str(path)], capture_output=True, text=True, check=True)
        return proc.stdout

    def test_python_mux_preserves_av_samples(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            video = root_p / "v.mp4"
            audio = root_p / "a.m4a"
            out = root_p / "mux.mp4"
            self._gen_video(video)
            self._gen_audio(audio)
            mux_av_fmp4_files(video, audio, out)
            probe = self._probe(out)
            self.assertIn("codec_name=h264", probe)
            self.assertIn("codec_name=aac", probe)
            self.assertIn("width=320", probe)
            self.assertIn("height=180", probe)
            self.assertEqual(self._framemd5(video, "0:v:0"), self._framemd5(out, "0:v:0"))
            self.assertEqual(self._framemd5(audio, "0:a:0"), self._framemd5(out, "0:a:0"))
            null = subprocess.run([self.ffmpeg, "-v", "error", "-i", str(out), "-f", "null", "-"], capture_output=True, text=True)
            self.assertEqual(null.returncode, 0)
            self.assertEqual(null.stderr.strip(), "")

    def test_mux_av_tracks_python_and_muxer_selection(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            video = root_p / "v.mp4"
            audio = root_p / "a.m4a"
            out = root_p / "mux.mp4"
            self._gen_video(video)
            self._gen_audio(audio)
            written = mux_av_tracks(video, audio, out, muxer="python")
            self.assertEqual(written, out)
            self.assertIn("codec_name=h264", self._probe(out))
            with self.assertRaises(ConfigError):
                mux_av_tracks(video, audio, root_p / "bad.mp4", muxer="nope")

    def test_ffmpeg_fallback_muxer_still_works(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            video = root_p / "v.mp4"
            audio = root_p / "a.m4a"
            out = root_p / "mux_ff.mp4"
            self._gen_video(video)
            self._gen_audio(audio)
            mux_av_tracks(video, audio, out, muxer="ffmpeg", ffmpeg_bin=self.ffmpeg)
            probe = self._probe(out)
            self.assertIn("codec_name=h264", probe)
            self.assertIn("codec_name=aac", probe)


if __name__ == "__main__":
    unittest.main()