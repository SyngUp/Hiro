import contextlib
import shlex
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest import mock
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


class FileMuxResourceTests(unittest.TestCase):
    def inputs(self, root):
        video, audio = root / 'video.mp4', root / 'audio.mp4'
        video.write_bytes(build_init(timescale=1000, handler=b'vide', codec=b'avc1') +
                          build_fragment(1, [(b'later', 1000)], tfdt=9000) +
                          build_fragment(1, [(b'first', 1000)], tfdt=5000))
        audio.write_bytes(build_init(timescale=1000) + build_fragment(1, [(b'sound', 1000)], tfdt=12000))
        return video, audio

    def test_file_mux_sorts_offsets_rebases_and_avoids_whole_file_reads(self):
        from hiro.mux import _fragment_tfdt
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            video, audio = self.inputs(root)
            target = root / 'merged.mp4'
            with mock.patch.object(Path, 'read_bytes', side_effect=AssertionError('whole file read')):
                counts = mux_av_fmp4_files(video, audio, target)
            data = target.read_bytes()
            fragments = [data[start:end] for kind, start, _, end in _iter_raw_boxes(data, 0, len(data)) if kind == b'moof']
            self.assertEqual([_fragment_tfdt(fragment) for fragment in fragments], [0, 0, 4000])
            self.assertEqual(_fragment_track_ids(data), [1, 2, 1])
            self.assertEqual(counts, {'video_fragments': 2, 'audio_fragments': 1})
            self.assertEqual(list(root.glob('hiro_mux_*')), [])

    def test_file_mux_payload_reads_are_chunk_bounded(self):
        from hiro import mux
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            video, audio = self.inputs(root)
            video.write_bytes(build_init(handler=b'vide', codec=b'avc1') + build_fragment(1, [(b'x' * (3 * 1024 * 1024), 1)]))
            requests = []
            copy = mux._copy_range
            def checked_copy(source, output, offset, length, chunk_size):
                self.assertLessEqual(chunk_size, 128 * 1024)
                requests.append(length)
                return copy(source, output, offset, length, chunk_size)
            with mock.patch.object(mux, '_copy_range', side_effect=checked_copy):
                mux.mux_av_fmp4_files(video, audio, root / 'out.mp4', memory_budget_bytes=4 * 1024 * 1024)
            self.assertTrue(any(length > 3 * 1024 * 1024 for length in requests))

    def test_disk_failure_retains_inputs_partial_and_old_output_for_retry(self):
        from hiro import mux
        from hiro.errors import MediaError
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            video, audio = self.inputs(root)
            target = root / 'merged.mp4'
            target.write_text('old output', encoding='utf-8')
            with mock.patch.object(mux, '_copy_range', side_effect=OSError('disk full')):
                with self.assertRaises(MediaError) as caught:
                    mux.mux_av_fmp4_files(video, audio, target)
            recovery = Path(caught.exception.detail['recovery_dir'])
            self.assertEqual(target.read_text(encoding='utf-8'), 'old output')
            self.assertTrue((recovery / 'output.part').exists())
            self.assertTrue((recovery / 'RECOVER.txt').exists())
            instructions = (recovery / 'RECOVER.txt').read_text(encoding='utf-8')
            self.assertIn('use cd to enter this recovery directory', instructions)
            command = next(line for line in instructions.splitlines() if line.startswith('python -c '))
            arguments = shlex.split(command)
            self.assertEqual(arguments[:2], ['python', '-c'])
            self.assertEqual(len(arguments), 3)
            video.unlink()
            audio.unlink()
            with contextlib.chdir(recovery):
                exec(arguments[2], {})
            self.assertTrue((recovery / 'recovered.mp4').is_file())

    def test_metadata_budget_and_space_precheck_are_actionable(self):
        from hiro import mux
        from hiro.errors import MediaError
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            video, audio = self.inputs(root)
            with mock.patch.object(mux.shutil, 'disk_usage', return_value=mock.Mock(free=0)):
                with self.assertRaises(MediaError) as caught:
                    mux.mux_av_fmp4_files(video, audio, root / 'out.mp4')
            self.assertIn('required_bytes', caught.exception.detail)
            recovery = Path(caught.exception.detail['recovery_dir'])
            self.assertTrue((recovery / 'video.mp4').is_file())
            self.assertTrue((recovery / 'audio.mp4').is_file())
            video.write_bytes((200000).to_bytes(4, 'big') + b'moov' + b'x' * 199992)
            with self.assertRaises(MediaError) as caught:
                mux.mux_av_fmp4_files(video, audio, root / 'out.mp4', memory_budget_bytes=4 * 1024 * 1024)
            self.assertIn('memory budget', caught.exception.detail['reason'])
            self.assertTrue(Path(caught.exception.detail['recovery_dir']).is_dir())

    def test_copy_snapshot_fallback_and_separate_temp_directory(self):
        from hiro import mux
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            video, audio = self.inputs(root)
            staging = root / 'staging'
            staging.mkdir()
            with mock.patch.object(mux.os, 'link', side_effect=OSError('hard links unavailable')):
                result = mux.mux_av_fmp4_files(video, audio, root / 'out.mp4', temp_dir=staging)
            self.assertEqual(result['video_fragments'], 2)
            self.assertEqual(list(staging.iterdir()), [])
            self.assertTrue(video.is_file())
            self.assertTrue(audio.is_file())

    def test_invalid_box_is_reported_without_replacing_old_output(self):
        from hiro import mux
        from hiro.errors import MediaError
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            video, audio = self.inputs(root)
            target = root / 'out.mp4'
            target.write_text('old output', encoding='utf-8')
            video.write_bytes(b'\x00\x00\x00\x01moov')
            with self.assertRaises(MediaError) as caught:
                mux.mux_av_fmp4_files(video, audio, target)
            self.assertIn('truncated extended', caught.exception.detail['reason'])
            self.assertEqual(target.read_text(encoding='utf-8'), 'old output')

    def test_cancel_preserves_recovery_and_propagates(self):
        from hiro import mux
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            video, audio = self.inputs(root)
            with mock.patch.object(mux, '_copy_range', side_effect=KeyboardInterrupt()):
                with self.assertRaises(KeyboardInterrupt) as caught:
                    mux.mux_av_fmp4_files(video, audio, root / 'out.mp4')
            self.assertTrue(caught.exception.__notes__)
            self.assertTrue(list(root.glob('hiro_mux_*/RECOVER.txt')))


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