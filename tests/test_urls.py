import unittest

from hiro.urls import parse_link
from hiro.errors import LinkError

BASE = 'https://music.apple.com'


class LinkTests(unittest.TestCase):
    def test_album(self) -> None:
        link = parse_link(BASE + '/us/album/whenever-you-need-somebody/1624945511')
        self.assertEqual((link.kind, link.resource_id), ('album', '1624945511'))
        self.assertEqual(link.storefront, 'us')

    def test_album_with_track(self) -> None:
        link = parse_link(BASE + '/us/album/x/1624945511?i=1624945512')
        self.assertEqual(link.track_id, '1624945512')

    def test_song(self) -> None:
        link = parse_link(BASE + '/jp/song/you-move-me/1624945520')
        self.assertEqual((link.kind, link.resource_id), ('song', '1624945520'))

    def test_playlist_keeps_prefix(self) -> None:
        link = parse_link(BASE + '/us/playlist/essentials/pl.3950454ced8c45a3b0cc693c2a7db97b')
        self.assertEqual(link.kind, 'playlist')
        self.assertTrue(link.resource_id.startswith('pl.'))

    def test_video(self) -> None:
        link = parse_link(BASE + '/us/music-video/something/1234567')
        self.assertEqual(link.kind, 'music-video')

    def test_rejects_foreign_host(self) -> None:
        with self.assertRaises(LinkError):
            parse_link('https://example.com/us/album/x/1')

    def test_rejects_bad_scheme(self) -> None:
        with self.assertRaises(LinkError):
            parse_link('ftp://music.apple.com/us/album/x/1')

    def test_rejects_non_numeric_id(self) -> None:
        with self.assertRaises(LinkError):
            parse_link(BASE + '/us/album/x/notanid')

    def test_rejects_unknown_kind(self) -> None:
        with self.assertRaises(LinkError):
            parse_link(BASE + '/us/station/xyz')
