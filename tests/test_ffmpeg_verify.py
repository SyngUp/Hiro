"""Tests for the strict ffmpeg decode verification helper."""
from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest import mock

from hiro import runtime


class FfmpegVerifyTests(unittest.TestCase):
    def test_clean_decode_requires_no_stderr(self) -> None:
        with mock.patch('hiro.runtime.shutil.which', return_value='/usr/bin/ffmpeg'), \
             mock.patch('hiro.runtime.subprocess.run', return_value=SimpleNamespace(returncode=0, stderr=b'')) as run:
            self.assertTrue(runtime._ffmpeg_decode_verify(runtime.Path('/tmp/x.mp4')))
        args = run.call_args.args[0]
        self.assertIn('-xerror', args)
        self.assertIn('0:v:0?', args)
        self.assertIn('0:a:0?', args)

    def test_nonzero_exit_fails(self) -> None:
        with mock.patch('hiro.runtime.shutil.which', return_value='/usr/bin/ffmpeg'), \
             mock.patch('hiro.runtime.subprocess.run', return_value=SimpleNamespace(returncode=183, stderr=b'')):
            self.assertFalse(runtime._ffmpeg_decode_verify(runtime.Path('/tmp/x.mp4')))

    def test_stderr_fails_even_with_zero_exit(self) -> None:
        with mock.patch('hiro.runtime.shutil.which', return_value='/usr/bin/ffmpeg'), \
             mock.patch('hiro.runtime.subprocess.run', return_value=SimpleNamespace(returncode=0, stderr=b'error while decoding\n')):
            self.assertFalse(runtime._ffmpeg_decode_verify(runtime.Path('/tmp/x.mp4')))


if __name__ == '__main__':
    unittest.main()
