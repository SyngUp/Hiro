"""Regression tests for --quality HLS audio-group (GROUP-ID) support."""

import unittest

from hiro.errors import ConfigError, PlaylistError
from hiro.m3u8 import is_audio_group_quality, parse_master, validate_audio_group_name
from hiro.urls import validate_quality


MASTER = "\n".join([
    "#EXTM3U",
    '#EXT-X-STREAM-INF:BANDWIDTH=64000,CODECS="mp4a.40.2",AUDIO="audio-HE-stereo-64"',
    "he64.m3u8",
    '#EXT-X-STREAM-INF:BANDWIDTH=128000,CODECS="mp4a.40.2",AUDIO="audio-stereo-128"',
    "stereo128.m3u8",
    '#EXT-X-STREAM-INF:BANDWIDTH=256000,CODECS="mp4a.40.2",AUDIO="audio-stereo-256"',
    "stereo256.m3u8",
    '#EXT-X-STREAM-INF:BANDWIDTH=9000000,CODECS="alac",AUDIO="audio-alac-stereo-192000-24"',
    "alac_hires.m3u8",
    '#EXT-X-STREAM-INF:BANDWIDTH=1200000,CODECS="alac",AUDIO="audio-alac-stereo-44100-16"',
    "alac.m3u8",
    '#EXT-X-STREAM-INF:BANDWIDTH=768000,CODECS="ec-3",AUDIO="audio-atmos-16"',
    "atmos.m3u8",
])


class ValidateAudioGroupNameTests(unittest.TestCase):
    def test_valid_group_matrix(self) -> None:
        for group in (
            "audio-HE-stereo-64",
            "audio-HE2-stereo-32",
            "audio-alac-stereo-192000-24",
            "audio-alac-stereo-44-16",
            "audio-alac-44100-16",
            "audio-atmos-256",
            "audio-atmos-16",
            "audio-stereo-256",
            "audio-stereo-256-binaural",
            "audio-stereo-256-downmix",
            "audio-stereo-128",
            "audio-stereo-64",
            "audio-aac-stereo-44100-16",
            "audio-stereo-192000-24",
        ):
            with self.subTest(group=group):
                self.assertEqual(validate_audio_group_name(group), group)

    def test_rejects_malformed_or_out_of_range(self) -> None:
        for group in (
            "",
            "audio-",
            "audio-foobar-stereo-256",
            "audio-stereo-",
            "audio-alac-stereo-4-16",
            "audio-alac-stereo-999999-24",
            "audio-alac-stereo-48-8",
            "audio-alac-48",
            "audio-stereo-999999",
            "audio-stereo-4",
            "audio-stereo-0",
            "audio-stereo-192000-8",
        ):
            with self.subTest(group=group):
                with self.assertRaises(ConfigError):
                    validate_audio_group_name(group)

    def test_non_string_and_prefix(self) -> None:
        self.assertFalse(is_audio_group_quality("alac"))
        self.assertTrue(is_audio_group_quality("audio-stereo-256"))
        with self.assertRaises(ConfigError):
            validate_audio_group_name("stereo-256")  # type: ignore[arg-type]


class ValidateQualityRouterTests(unittest.TestCase):
    def test_aliases_unchanged(self) -> None:
        for alias in ("alac", "hi-res", "atmos", "ac3", "aac", "auto"):
            with self.subTest(alias=alias):
                self.assertEqual(validate_quality(alias), alias)
        self.assertEqual(validate_quality("AAC"), "aac")

    def test_group_names_preserved(self) -> None:
        self.assertEqual(validate_quality("audio-HE-stereo-64"), "audio-HE-stereo-64")
        self.assertEqual(
            validate_quality("audio-alac-stereo-192000-24"),
            "audio-alac-stereo-192000-24",
        )

    def test_unknown_alias_rejected(self) -> None:
        with self.assertRaises(ConfigError):
            validate_quality("flac")


class MasterGroupSelectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.master = parse_master(MASTER)

    def test_exact_group_selection(self) -> None:
        self.assertEqual(self.master.by_quality("audio-stereo-256").uri, "stereo256.m3u8")
        self.assertEqual(self.master.by_quality("audio-stereo-128").uri, "stereo128.m3u8")
        self.assertEqual(self.master.by_quality("audio-HE-stereo-64").uri, "he64.m3u8")
        chosen = self.master.by_quality("audio-alac-stereo-192000-24")
        self.assertEqual(chosen.uri, "alac_hires.m3u8")
        self.assertEqual((chosen.sample_rate, chosen.bit_depth), (192000, 24))

    def test_missing_group_lists_available(self) -> None:
        with self.assertRaises(PlaylistError) as ctx:
            self.master.by_quality("audio-stereo-999")
        message = str(ctx.exception)
        self.assertIn("available", message)
        self.assertIn("audio-stereo-256", message)

    def test_alias_selection_not_regressed(self) -> None:
        self.assertEqual(self.master.by_quality("hi-res").uri, "alac_hires.m3u8")
        self.assertEqual(self.master.by_quality("alac").uri, "alac_hires.m3u8")
        self.assertEqual(self.master.by_quality("atmos").uri, "atmos.m3u8")
        self.assertEqual(self.master.by_quality("aac").uri, "stereo256.m3u8")


if __name__ == "__main__":
    unittest.main()