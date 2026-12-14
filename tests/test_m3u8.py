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

    def test_aac_prefers_standard_stereo_over_downmix_and_binaural(self) -> None:
        playlist = parse_master('\n'.join([
            '#EXTM3U',
            '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-stereo-256-downmix",AUTOSELECT=YES,CHANNELS="2/-/DOWNMIX",NAME="songEnhanced"',
            '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-stereo-256-binaural",AUTOSELECT=YES,CHANNELS="2/-/BINAURAL",NAME="songEnhanced"',
            '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-stereo-256",AUTOSELECT=YES,CHANNELS="2",NAME="songEnhanced"',
            '#EXT-X-STREAM-INF:BANDWIDTH=273782,CODECS="mp4a.40.2",AUDIO="audio-stereo-256-downmix"',
            'aac_dm.m3u8',
            '#EXT-X-STREAM-INF:BANDWIDTH=272708,CODECS="mp4a.40.2",AUDIO="audio-stereo-256-binaural"',
            'aac_bm.m3u8',
            '#EXT-X-STREAM-INF:BANDWIDTH=270450,CODECS="mp4a.40.2",AUDIO="audio-stereo-256"',
            'aac_stereo.m3u8',
        ]))
        self.assertEqual(playlist.by_quality('aac').uri, 'aac_stereo.m3u8')
        self.assertEqual(playlist.by_quality('audio-stereo-256-downmix').uri, 'aac_dm.m3u8')
        self.assertEqual(playlist.by_quality('audio-stereo-256-binaural').uri, 'aac_bm.m3u8')

        # Also catches CHANNELS="2/-/DOWNMIX" / "2/-/BINAURAL" when GROUP-ID omits the suffix.
        by_channels = parse_master('\n'.join([
            '#EXTM3U',
            '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aud-sp",CHANNELS="2/-/DOWNMIX",NAME="Spatial"',
            '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aud-st",CHANNELS="2",NAME="Stereo"',
            '#EXT-X-STREAM-INF:BANDWIDTH=280000,CODECS="mp4a.40.2",AUDIO="aud-sp"',
            'spatial.m3u8',
            '#EXT-X-STREAM-INF:BANDWIDTH=260000,CODECS="mp4a.40.2",AUDIO="aud-st"',
            'stereo.m3u8',
        ]))
        self.assertEqual(by_channels.by_quality('aac').uri, 'stereo.m3u8')

        # Falls back to spatial AAC when no standard stereo variant exists.
        spatial_only = parse_master('\n'.join([
            '#EXTM3U',
            '#EXT-X-STREAM-INF:BANDWIDTH=273000,CODECS="mp4a.40.2",AUDIO="audio-stereo-256-downmix"',
            'aac_dm.m3u8',
        ]))
        self.assertEqual(spatial_only.by_quality('aac').uri, 'aac_dm.m3u8')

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


VIDEO_MASTER = '\n'.join([
    '#EXTM3U',
    '#EXT-X-VERSION:7',
    '#EXT-X-MEDIA:TYPE=AUDIO,LANGUAGE="en",GROUP-ID="audio-stereo-128",NAME="English",DEFAULT=YES,AUTOSELECT=YES,CHANNELS="2",URI="audio_128.m3u8"',
    '#EXT-X-MEDIA:TYPE=AUDIO,LANGUAGE="en",GROUP-ID="audio-stereo-256",NAME="English",DEFAULT=YES,AUTOSELECT=YES,CHANNELS="2",URI="audio_256.m3u8"',
    '#EXT-X-STREAM-INF:BANDWIDTH=1500000,AVERAGE-BANDWIDTH=1200000,HDCP-LEVEL=NONE,ALLOWED-CPC="com.apple.streamingkeydelivery:Baseline/AppleBaseline",VIDEO-RANGE=SDR,CODECS="avc1.64001f",RESOLUTION=864x486,AUDIO="audio-stereo-128"',
    'video_480p.m3u8',
    '#EXT-X-STREAM-INF:BANDWIDTH=6000000,AVERAGE-BANDWIDTH=5500000,HDCP-LEVEL=TYPE-0,ALLOWED-CPC="com.apple.streamingkeydelivery:Baseline/AppleBaseline",VIDEO-RANGE=SDR,CODECS="avc1.640028",RESOLUTION=1920x1080,AUDIO="audio-stereo-256"',
    'video_1080p_avc.m3u8',
    '#EXT-X-STREAM-INF:BANDWIDTH=5200000,AVERAGE-BANDWIDTH=4800000,HDCP-LEVEL=TYPE-0,ALLOWED-CPC="com.apple.streamingkeydelivery:Baseline/AppleBaseline",VIDEO-RANGE=SDR,CODECS="hvc1.2.20000000.L123.B0",RESOLUTION=1920x1080,AUDIO="audio-stereo-256"',
    'video_1080p_hevc.m3u8',
    '#EXT-X-STREAM-INF:BANDWIDTH=18000000,AVERAGE-BANDWIDTH=16000000,HDCP-LEVEL=TYPE-1,ALLOWED-CPC="com.apple.streamingkeydelivery:Main/AppleMain",VIDEO-RANGE=SDR,CODECS="hvc1.2.20000000.L150.B0",RESOLUTION=3840x2160,AUDIO="audio-stereo-256"',
    'video_4k.m3u8',
])


class VideoMasterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.master = parse_master(VIDEO_MASTER)

    def test_parses_ext_x_media_audio_renditions(self) -> None:
        renditions = self.master.audio_renditions()
        self.assertEqual(len(renditions), 2)
        self.assertEqual(renditions[1].group_id, 'audio-stereo-256')
        self.assertEqual(renditions[1].bitrate_hint, 256)
        self.assertTrue(renditions[1].default)

    def test_select_video_tiers_and_codec_preference(self) -> None:
        v_best = self.master.select_video('best')
        self.assertIsNotNone(v_best)
        assert v_best is not None
        self.assertEqual(v_best.uri, 'video_4k.m3u8')
        self.assertEqual((v_best.width, v_best.height), (3840, 2160))
        self.assertEqual(v_best.hdcp_level, 'TYPE-1')
        self.assertIn('Main', v_best.allowed_cpc)

        v_1080_hevc = self.master.select_video('1080p', prefer_hevc=True)
        assert v_1080_hevc is not None
        self.assertEqual(v_1080_hevc.uri, 'video_1080p_hevc.m3u8')

        v_1080_avc = self.master.select_video('1080p', prefer_hevc=False)
        assert v_1080_avc is not None
        self.assertEqual(v_1080_avc.uri, 'video_1080p_avc.m3u8')

        v_480 = self.master.select_video('480p')
        assert v_480 is not None
        self.assertEqual(v_480.uri, 'video_480p.m3u8')

        with self.assertRaises(PlaylistError):
            self.master.select_video('8k')

    def test_select_audio_for_variant_matches_group(self) -> None:
        v_1080 = self.master.select_video('1080p')
        assert v_1080 is not None
        aud = self.master.select_audio_for(v_1080)
        self.assertIsNotNone(aud)
        assert aud is not None
        self.assertEqual(aud.uri, 'audio_256.m3u8')

        v_480 = self.master.select_video('480p')
        assert v_480 is not None
        aud480 = self.master.select_audio_for(v_480)
        assert aud480 is not None
        self.assertEqual(aud480.uri, 'audio_128.m3u8')

    def test_parse_media_captures_keyformat_versions(self) -> None:
        text = '\n'.join([
            '#EXTM3U',
            '#EXT-X-MAP:URI="init.mp4"',
            '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://example/p1/c2",KEYFORMAT="com.apple.streamingkeydelivery",KEYFORMATVERSIONS="2"',
            'seg0.m4s',
        ])
        media = parse_media(text)
        assert media.key is not None
        self.assertEqual(media.key.keyformat_versions, '2')
