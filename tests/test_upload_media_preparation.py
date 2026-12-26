"""Offline audio preparation checks using synthetic fixtures and isolated fakes."""

from __future__ import annotations

import json
import struct
import subprocess
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import patch

from tests.upload_test_support import isolate_upload_test

from hiro.errors import ConfigError
from hiro.upload import media


def box(kind: bytes, payload: bytes = b'') -> bytes:
    return struct.pack('>I4s', len(payload) + 8, kind) + payload


def descriptor(kind: int, payload: bytes) -> bytes:
    return bytes([kind, len(payload)]) + payload


def tiny_mp4(*, sample_type=b'mp4a', handler=b'soun', rate=44100, duration=44100, tags=True, sample_count=1) -> bytes:
    config = descriptor(4, bytes([0x40, 0x15]) + bytes(3) + struct.pack('>II', 128000, 128000) + descriptor(5, bytes([0x12, 0x10])))
    esds = box(b'esds', bytes(4) + descriptor(3, bytes([0, 1, 0]) + config))
    entry = bytes(6) + struct.pack('>H', 1) + bytes(8) + struct.pack('>HHHHI', 2, 16, 0, 0, rate << 16) + esds
    stsd = box(b'stsd', bytes(4) + struct.pack('>I', 1) + box(sample_type, entry))
    stsz = box(b'stsz', bytes(4) + struct.pack('>II', 4, sample_count))
    stbl = box(b'stbl', stsd + stsz)
    mdhd = box(b'mdhd', bytes(12) + struct.pack('>II', 44100, duration) + bytes(4))
    hdlr = box(b'hdlr', bytes(8) + handler + bytes(12))
    track = box(b'trak', box(b'mdia', mdhd + hdlr + box(b'minf', stbl)))
    udta = b''
    if tags:
        def text(name: bytes, value: str) -> bytes:
            return box(name, box(b'data', struct.pack('>II', 1, 0) + value.encode('utf-8')))
        ilst = text(bytes([169]) + b'nam', 'Tagged song') + text(bytes([169]) + b'ART', 'Tagged artist')
        ilst += text(bytes([169]) + b'alb', 'Tagged album') + text(b'aART', 'Tagged album artist')
        ilst += text(bytes([169]) + b'day', '2024-06-02')
        ilst += box(b'trkn', box(b'data', bytes(8) + struct.pack('>HHHH', 0, 2, 9, 0)))
        ilst += box(b'pgap', box(b'data', bytes(8) + bytes([1])))
        udta = box(b'udta', box(b'meta', bytes(4) + box(b'ilst', ilst)))
    return box(b'ftyp', b'M4A ' + bytes(4) + b'isom') + box(b'moov', track + udta) + box(b'mdat', bytes([1, 2, 3, 4]))


class AudioPreparationTests(unittest.TestCase):
    def setUp(self):
        isolate_upload_test(self)
        self.temporary = tempfile.TemporaryDirectory(prefix='hiro-audio-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / 'source.m4a'
        self.source.write_bytes(tiny_mp4())

    def test_aac_direct_without_any_external_tool(self):
        before = self.source.read_bytes()
        stamp = self.source.stat().st_mtime_ns
        with patch.object(media.shutil, 'which', return_value=None), patch.object(media.subprocess, 'run', side_effect=AssertionError('external process')):
            with media.prepare_audio(self.source) as prepared:
                self.assertIsInstance(prepared, media.PreparedAudio)
                self.assertEqual(prepared.source, self.source)
                self.assertEqual(prepared.path, self.source)
                self.assertFalse(prepared.transcoded)
                self.assertEqual(prepared.warnings, ())
                values = prepared.metadata
                self.assertEqual(values['item-name'], 'Tagged song')
                self.assertEqual(values['artist-name'], 'Tagged artist')
                self.assertEqual(values['playlist-name'], 'Tagged album')
                self.assertEqual(values['album-artist'], 'Tagged album artist')
                self.assertEqual(values['year'], 2024)
                self.assertEqual(values['track-number'], 2)
                self.assertEqual(values['track-count'], 9)
                self.assertTrue(values['part-of-gapless-album'])
                self.assertEqual(values['duration'], 1000)
                self.assertEqual(values['sample-rate'], 44100)
                self.assertEqual(values['size'], len(before))
                self.assertEqual(values['format'], 'm4a')
                self.assertEqual(values['audio-codec'], 0x6d703461)
                self.assertEqual(values['audio-codec-sub-type'], 0)
                self.assertNotIn('persistent-id', values)
                self.assertNotIn('date', values)
                with self.assertRaises(FrozenInstanceError):
                    prepared.transcoded = True
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(self.source.stat().st_mtime_ns, stamp)
        self.assertTrue(self.source.exists())

    def test_metadata_overrides_and_empty_defaults(self):
        self.source.write_bytes(tiny_mp4(tags=False))
        with media.prepare_audio(self.source, title='Custom', artist='', album='', album_artist='Composer', track_number=1, track_count=3, year=2025, transcode='never') as prepared:
            self.assertEqual(prepared.metadata['item-name'], 'Custom')
            self.assertEqual(prepared.metadata['artist-name'], '')
            self.assertEqual(prepared.metadata['playlist-name'], '')
            self.assertEqual(prepared.metadata['album-artist'], 'Composer')
            self.assertEqual(prepared.metadata['year'], 2025)
        with media.prepare_audio(self.source) as prepared:
            self.assertEqual(prepared.metadata['item-name'], self.source.stem)
            self.assertEqual(prepared.metadata['track-number'], 0)
            self.assertNotIn('year', prepared.metadata)

    def test_invalid_options_and_source(self):
        for options in ({'transcode': 'bad'}, {'transcode': []}, {'bitrate': 0}, {'bitrate': True}, {'track_number': -1}, {'track_number': 4, 'track_count': 2}, {'year': 0}, {'year': 2024.5}, {'title': 23}):
            with self.subTest(options=options), self.assertRaises(ConfigError):
                with media.prepare_audio(self.source, **options):
                    pass
        for path in (self.root / 'missing.m4a', self.root):
            with self.assertRaises(ConfigError):
                with media.prepare_audio(path):
                    pass
        empty = self.root / 'empty.m4a'
        empty.touch()
        with self.assertRaises(ConfigError):
            with media.prepare_audio(empty):
                pass

    def test_protected_or_video_inputs_are_rejected(self):
        for sample_type, handler in ((b'enca', b'soun'), (bytes([100, 114, 109, 115]), b'soun'), (b'mp4a', b'vide')):
            self.source.write_bytes(tiny_mp4(sample_type=sample_type, handler=handler))
            with self.subTest(sample_type=sample_type, handler=handler), self.assertRaises(ConfigError), patch.object(media.subprocess, 'run', side_effect=AssertionError('external process')):
                with media.prepare_audio(self.source):
                    pass
        protected = self.root / 'protected.m4p'
        protected.write_bytes(tiny_mp4())
        with self.assertRaises(ConfigError):
            with media.prepare_audio(protected):
                pass
        self.source.write_bytes(tiny_mp4() + box(b'pssh', bytes(8)))
        with self.assertRaises(ConfigError):
            with media.prepare_audio(self.source):
                pass

    def test_invalid_or_zero_metadata_is_rejected(self):
        for data in (b'invalid', tiny_mp4(duration=0), tiny_mp4(sample_count=0), tiny_mp4().replace(bytes([0x12, 0x10]), bytes([0x17, 0x90]))):
            self.source.write_bytes(data)
            with self.subTest(data_length=len(data)), self.assertRaises(ConfigError):
                with media.prepare_audio(self.source):
                    pass

    def test_never_rejects_other_formats_without_probe(self):
        source = self.root / 'song.mp3'
        source.write_bytes(b'ordinary audio')
        with patch.object(media.subprocess, 'run', side_effect=AssertionError('external process')), self.assertRaises(ConfigError):
            with media.prepare_audio(source, transcode='never'):
                pass
        self.source.write_bytes(tiny_mp4(sample_type=b'alac'))
        with self.assertRaises(ConfigError):
            with media.prepare_audio(self.source, transcode='never'):
                pass

    def test_always_converts_with_list_command_and_cleans_output(self):
        before = self.source.read_bytes()
        calls = []
        def run(command, **kwargs):
            calls.append(command)
            self.assertIsInstance(command, list)
            self.assertIn('-nostdin', command)
            self.assertIn('-n', command)
            self.assertNotIn('-y', command)
            self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
            destination = Path(command[-1])
            self.assertNotEqual(destination, self.source)
            self.assertFalse(destination.exists())
            destination.write_bytes(tiny_mp4(tags=False))
            return subprocess.CompletedProcess(command, 0)
        with patch.object(media.shutil, 'which', return_value='ffmpeg'), patch.object(media.subprocess, 'run', side_effect=run):
            with media.prepare_audio(self.source, transcode='always', bitrate=192) as prepared:
                output = prepared.path
                self.assertTrue(prepared.transcoded)
                self.assertTrue(output.is_file())
                self.assertEqual(prepared.metadata['item-name'], 'Tagged song')
                self.assertEqual(prepared.metadata['size'], output.stat().st_size)
            self.assertFalse(output.exists())
            self.assertFalse(output.parent.exists())
        self.assertIn('192k', calls[0])
        self.assertEqual(self.source.read_bytes(), before)

    def test_conversion_failure_is_sanitized_and_partial_output_removed(self):
        outputs = []
        def run(command, **kwargs):
            destination = Path(command[-1])
            outputs.append(destination)
            destination.write_bytes(b'partial')
            return subprocess.CompletedProcess(command, 1, stderr=str(self.source).encode())
        with patch.object(media.shutil, 'which', return_value='ffmpeg'), patch.object(media.subprocess, 'run', side_effect=run):
            with self.assertRaises(ConfigError) as caught:
                with media.prepare_audio(self.source, transcode='always'):
                    pass
        self.assertNotIn(str(self.source), str(caught.exception))
        self.assertFalse(outputs[0].exists())
        self.assertFalse(outputs[0].parent.exists())

    def test_bad_conversion_output_is_rejected_and_cleaned(self):
        outputs = []
        def run(command, **kwargs):
            output = Path(command[-1])
            outputs.append(output)
            output.write_bytes(b'invalid result')
            return subprocess.CompletedProcess(command, 0)
        with patch.object(media.shutil, 'which', return_value='ffmpeg'), patch.object(media.subprocess, 'run', side_effect=run), self.assertRaises(ConfigError):
            with media.prepare_audio(self.source, transcode='always'):
                pass
        self.assertFalse(outputs[0].parent.exists())

    def test_cleans_output_when_consumer_raises(self):
        def convert(source, destination, bitrate):
            destination.write_bytes(tiny_mp4())
        with patch.object(media, '_convert', side_effect=convert):
            with self.assertRaisesRegex(RuntimeError, 'consumer'):
                with media.prepare_audio(self.source, transcode='always') as prepared:
                    output = prepared.path
                    raise RuntimeError('consumer')
        self.assertFalse(output.parent.exists())

    def test_missing_conversion_tool_is_actionable(self):
        with patch.object(media.shutil, 'which', return_value=None), self.assertRaisesRegex(ConfigError, 'ffmpeg'):
            with media.prepare_audio(self.source, transcode='always'):
                pass
        source = self.root / 'song.wav'
        source.write_bytes(b'ordinary audio')
        with patch.object(media.shutil, 'which', return_value=None), self.assertRaisesRegex(ConfigError, 'ffprobe'):
            with media.prepare_audio(source):
                pass

    def test_consumer_oserror_is_not_reclassified(self):
        def convert(source, destination, bitrate):
            destination.write_bytes(tiny_mp4())
        with patch.object(media, '_convert', side_effect=convert):
            with self.assertRaisesRegex(OSError, 'consumer'):
                with media.prepare_audio(self.source, transcode='always') as prepared:
                    output = prepared.path
                    raise OSError('consumer')
        self.assertFalse(output.parent.exists())

    def test_disguised_protected_mp4_is_rejected_before_probe(self):
        source = self.root / 'protected.mp3'
        source.write_bytes(tiny_mp4(sample_type=b'enca'))
        with patch.object(media.subprocess, 'run', side_effect=AssertionError('external process')), self.assertRaises(ConfigError):
            with media.prepare_audio(source):
                pass

    def test_ffprobe_failures_and_video_are_rejected(self):
        source = self.root / 'song.wav'
        source.write_bytes(b'ordinary audio')
        responses = [b'invalid json', b'{}', json.dumps({'streams': [{'codec_type': 'video'}]}).encode(), json.dumps({'streams': [{'codec_type': 'audio', 'sample_rate': '0', 'duration': '1'}]}).encode(), json.dumps({'streams': [{'codec_type': 'audio', 'codec_tag_string': 'enca'}]}).encode()]
        for response in responses:
            with self.subTest(response=response), patch.object(media.shutil, 'which', return_value='ffprobe'), patch.object(media.subprocess, 'run', return_value=subprocess.CompletedProcess(['ffprobe'], 0, stdout=response)), self.assertRaises(ConfigError):
                with media.prepare_audio(source):
                    pass
        with patch.object(media.shutil, 'which', return_value='ffprobe'), patch.object(media.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['ffprobe', str(source)], 60)):
            with self.assertRaises(ConfigError) as caught:
                with media.prepare_audio(source):
                    pass
        self.assertNotIn(str(source), str(caught.exception))


if __name__ == '__main__':
    unittest.main()
