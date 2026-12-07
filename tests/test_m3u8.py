import unittest

from hiro.m3u8 import parse_master, parse_media
from tests._fixtures_misc import is_master, is_skd_key
from hiro.errors import PlaylistError

MASTER = '\n'.join([
    '#EXTM3U',
    '#EXT-X-STREAM-INF:BANDWIDTH=256000,CODECS="mp4a.40.2",AUDIO="audio-stereo-256"',
    'aac.m3u8',
    '#EXT-X-STREAM-INF:BANDWIDTH=9000000,CODECS="alac",AUDIO="audio-alac-stereo-192000-24"',
    'alac_hires.m3u8',
    '#EXT-X-STREAM-INF:BANDWIDTH=1200000,CODECS="alac",AUDIO="audio-alac-stereo-44100-16"',
    'alac.m3u8',
    '#EXT-X-STREAM-INF:BANDWIDTH=768000,CODECS="ec-3",AUDIO="audio-atmos-16"',
    'atmos.m3u8',
])

MEDIA = '\n'.join([
    '#EXTM3U',
    '#EXT-X-MAP:URI="init.mp4"',
    '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://amp-api.example/p1/c1",KEYFORMAT="com.apple.streamingkeydelivery"',
    'seg1.m4s',
    'seg2.m4s',
])


class MasterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.master = parse_master(MASTER)

    def test_variants_parsed(self) -> None:
        self.assertEqual(len(self.master.variants), 4)
        self.assertTrue(is_master(MASTER))

    def test_hi_res_selection(self) -> None:
        chosen = self.master.by_quality('hi-res')
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen.uri, 'alac_hires.m3u8')
        self.assertEqual(chosen.sample_rate, 192000)
        self.assertEqual(chosen.bit_depth, 24)

    def test_alac_prefers_highest_rate(self) -> None:
        chosen = self.master.by_quality('alac')
        self.assertEqual(chosen.uri, 'alac_hires.m3u8')

    def test_alac_respects_cap(self) -> None:
        chosen = self.master.by_quality('alac', alac_max=48000)
        self.assertEqual(chosen.uri, 'alac.m3u8')

    def test_atmos(self) -> None:
        chosen = self.master.by_quality('atmos')
        self.assertEqual(chosen.uri, 'atmos.m3u8')

    def test_aac(self) -> None:
        self.assertEqual(self.master.by_quality('aac').uri, 'aac.m3u8')

    def test_auto_prefers_hi_res(self) -> None:
        self.assertEqual(self.master.by_quality('auto').uri, 'alac_hires.m3u8')

    def test_unknown_quality_rejected(self) -> None:
        with self.assertRaises(PlaylistError):
            self.master.by_quality('flac')


class MediaTests(unittest.TestCase):
    def test_key_and_segments(self) -> None:
        media = parse_media(MEDIA)
        self.assertEqual(media.segments, ('seg1.m4s', 'seg2.m4s'))
        self.assertIsNotNone(media.key)
        self.assertTrue(is_skd_key(media.key))
        self.assertEqual(media.map_uri, 'init.mp4')

    def test_missing_key_yields_none(self) -> None:
        media = parse_media('\n'.join(['#EXTM3U', 'a.m4s']))
        self.assertIsNone(media.key)

    def test_empty_playlist_rejected(self) -> None:
        with self.assertRaises(PlaylistError):
            parse_media('#EXTM3U')
