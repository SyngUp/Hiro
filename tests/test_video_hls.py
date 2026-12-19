"""Tests for the pure-Python HLS music-video VM bridge."""

from __future__ import annotations

import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from hiro import video_hls
from hiro.errors import ConfigError


def _box(kind: str, payload: bytes) -> bytes:
    return struct.pack(">I4s", 8 + len(payload), kind.encode("ascii")) + payload


def _fullbox(kind: str, version: int, flags: int, payload: bytes) -> bytes:
    return _box(kind, bytes([version]) + flags.to_bytes(3, "big") + payload)


def _segment(samples: list[tuple[bytes, tuple[tuple[int, int], ...]]]) -> bytes:
    mdat_payload = b"".join(sample for sample, _subsamples in samples)
    mfhd = _fullbox("mfhd", 0, 0, (1).to_bytes(4, "big"))
    tfhd = _fullbox("tfhd", 0, 0, (1).to_bytes(4, "big"))
    subs = bytearray()
    for _sample, ranges in samples:
        subs += len(ranges).to_bytes(2, "big")
        for clear, protected in ranges:
            subs += clear.to_bytes(2, "big") + protected.to_bytes(4, "big")
    senc = _fullbox("senc", 0, 2, len(samples).to_bytes(4, "big") + bytes(subs))

    def make_moof(data_offset: int) -> bytes:
        items = bytearray()
        for sample, _ranges in samples:
            items += len(sample).to_bytes(4, "big")
        trun = _fullbox(
            "trun",
            0,
            0x000201,
            len(samples).to_bytes(4, "big") + data_offset.to_bytes(4, "big", signed=True) + bytes(items),
        )
        return _box("moof", mfhd + _box("traf", tfhd + senc + trun))

    dummy = make_moof(0)
    moof = make_moof(len(dummy) + 8)
    return moof + _box("mdat", mdat_payload)


class VideoHlsBridgeTests(unittest.TestCase):
    def test_extract_segment_samples_reads_senc_and_trun(self):
        seg = _segment([(b"a" * 20, ((4, 16),)), (b"b" * 30, ((5, 25),))])
        records = video_hls.extract_segment_samples(seg)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0][2], b"a" * 20)
        self.assertEqual(records[0][3], ((4, 16),))
        self.assertEqual(records[1][2], b"b" * 30)
        self.assertEqual(records[1][3], ((5, 25),))
        self.assertEqual(records[0][0] + 20, records[1][0])

    def test_decrypt_video_segments_uses_vm_and_scatters(self):
        seg = _segment([(b"a" * 20, ((4, 16),)), (b"b" * 30, ((5, 25),))])

        class FakeHlsSample:
            def __init__(self, sample, subsamples):
                self.sample = sample
                self.subsamples = subsamples

        seen = {}

        class FakeModule:
            HlsSample = FakeHlsSample

            @staticmethod
            def decrypt_hls_samples(samples, **kwargs):
                seen["samples"] = [(s.sample, s.subsamples) for s in samples]
                seen["kwargs"] = kwargs
                return [s.sample.upper() for s in samples]

        with mock.patch.object(video_hls, "_load_misuzu_video_hls", return_value=FakeModule):
            out = video_hls.decrypt_video_segments(
                [seg],
                content_key=bytes([7] * 16),
                content_iv=bytes([9] * 16),
            )
        self.assertEqual(seen["kwargs"]["content_key"], bytes([7] * 16))
        self.assertEqual(seen["kwargs"]["content_iv"], bytes([9] * 16))
        self.assertEqual(seen["samples"][0][1], ((4, 16),))
        records = video_hls.extract_segment_samples(out[0])
        self.assertEqual(records[0][2], b"A" * 20)
        self.assertEqual(records[1][2], b"B" * 30)

    def test_resolve_video_session_dir_accepts_env_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("ANDROID_ID", "MUSIC_TOKEN", "DEV_TOKEN", "IC-Info.sids", "adi.pb", "fsi.pdat"):
                (root / name).write_bytes(b"x")
            with mock.patch.dict(os.environ, {"HIRO_VIDEO_VM_SESSION": str(root)}):
                self.assertEqual(video_hls.resolve_video_session_dir(), root)

    def test_resolve_video_session_dir_reports_missing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("HIRO_VIDEO_VM_SESSION", None)
                with self.assertRaises(ConfigError):
                    video_hls.resolve_video_session_dir(tmp)

    def test_load_misuzu_error_is_config_error(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HIRO_MISUZU_PATH", None)
            with mock.patch("builtins.__import__", side_effect=ImportError("no misuzu")):
                with self.assertRaises(ConfigError):
                    video_hls._load_misuzu_video_hls()


if __name__ == "__main__":
    unittest.main()
