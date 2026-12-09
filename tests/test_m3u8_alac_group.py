import unittest

from hiro.m3u8 import parse_alac_audio_group, parse_master


class AlacGroupParsingTests(unittest.TestCase):
    def test_group_variant_matrix(self) -> None:
        cases = {
            'audio-alac-stereo-44100-16': (44100, 16),
            'audio-alac-44100-16': (44100, 16),
            'audio-alac-stereo-44-16': (44100, 16),
            'audio-alac-44.1-16': (44100, 16),
            'audio-alac-stereo-48-24': (48000, 24),
            'audio-alac-96-24': (96000, 24),
            'audio-alac-stereo-96000-24': (96000, 24),
            'audio-alac-stereo-192000-24': (192000, 24),
            'audio-alac-stereo-48-20': (48000, 20),
        }
        for group, expected in cases.items():
            with self.subTest(group=group):
                self.assertEqual(parse_alac_audio_group(group), expected)

    def test_rejects_malformed_or_out_of_range(self) -> None:
        for group in ('audio-alac-stereo-4-16', 'audio-alac-stereo-999999-24',
                      'audio-alac-stereo-48-8', 'audio-aac-48-24', '', 'audio-alac-48'):
            with self.subTest(group=group):
                self.assertIsNone(parse_alac_audio_group(group))

    def test_non_string_rejected(self) -> None:
        self.assertIsNone(parse_alac_audio_group(None))  # type: ignore[arg-type]

    def test_master_selection_uses_short_group_names(self) -> None:
        master = parse_master('\n'.join([
            '#EXTM3U',
            '#EXT-X-STREAM-INF:BANDWIDTH=900000,CODECS="alac",AUDIO="audio-alac-stereo-44-16"',
            'low.m3u8',
            '#EXT-X-STREAM-INF:BANDWIDTH=3000000,CODECS="alac",AUDIO="audio-alac-stereo-96-24"',
            'high.m3u8',
        ]))
        chosen = master.by_quality('alac')
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.uri, 'high.m3u8')
        self.assertEqual(chosen.sample_rate, 96000)
        self.assertEqual(chosen.bit_depth, 24)
        low = [v for v in master.variants if v.uri == 'low.m3u8'][0]
        self.assertEqual((low.sample_rate, low.bit_depth), (44100, 16))


if __name__ == '__main__':
    unittest.main()