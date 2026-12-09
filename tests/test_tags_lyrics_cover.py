from __future__ import annotations

import threading
import unittest

from hiro.live import (
    CoverCache,
    LYRICS_FORMATS,
    fetch_artwork,
    fetch_artwork_cached,
    format_artwork_url,
    lyrics_sidecar_name,
    parse_ttml,
    parse_ttml_lyrics,
    render_lyrics,
)
from hiro.media import MediaError, TrackMetadata, _iter_raw_boxes, build_ilst_box

FAKE_JPEG = b'\xff\xd8\xff' + b'\x00' * 32


def _children(blob: bytes) -> list[tuple[str, bytes]]:
    return [
        (box_type.decode('latin-1'), bytes(blob[payload:end]))
        for box_type, _start, payload, end in _iter_raw_boxes(blob, 8)
    ]


def _atoms(blob: bytes, name: str) -> list[bytes]:
    return [payload for box_type, payload in _children(blob) if box_type == name]


def _data_value(payload: bytes) -> tuple[int, bytes]:
    """Decode a ``data`` atom body: size(4) 'data'(4) type(4) locale(4) value."""
    return int.from_bytes(payload[8:12], 'big'), payload[16:]


def _freeform(payload: bytes) -> tuple[str, str, str]:
    fields: dict[str, bytes] = {}
    offset = 0
    while offset + 8 <= len(payload):
        size = int.from_bytes(payload[offset:offset + 4], 'big')
        box_type = payload[offset + 4:offset + 8].decode('latin-1')
        fields[box_type] = payload[offset + 8:offset + size]
        offset += size
    return (
        fields['mean'][4:].decode('utf-8'),
        fields['name'][4:].decode('utf-8'),
        fields['data'][8:].decode('utf-8'),
    )


class Mp4ExtendedTagTests(unittest.TestCase):
    def test_extended_text_atoms(self) -> None:
        meta = TrackMetadata(
            title='Song',
            sort_title='Song (Sort)',
            sort_artist='Artist (Sort)',
            sort_album='Album (Sort)',
            sort_album_artist='Album Artist (Sort)',
            sort_composer='Composer (Sort)',
            copyright='(c) 2026 Label',
            publisher='Label Co',
            purchase_date='2026-01-02T00:00:00Z',
            track_title='Track Title',
            comment='note',
        )
        atoms = _children(build_ilst_box(meta))
        present = {box_type for box_type, _payload in atoms}
        for atom in ('sonm', 'soar', 'soal', 'soaa', 'soco', 'cprt', '\xa9pub', 'purd', '\xa9trk', '\xa9cmt'):
            self.assertIn(atom, present)
        copyright_payload = _atoms(build_ilst_box(meta), 'cprt')[0]
        self.assertEqual(_data_value(copyright_payload), (1, b'(c) 2026 Label'))
        self.assertEqual(_data_value(_atoms(build_ilst_box(meta), 'sonm')[0])[1], b'Song (Sort)')

    def test_freeform_barcode_and_isrc(self) -> None:
        meta = TrackMetadata(upc='0123456789012', isrc='USRC17607839')
        freeforms = [_freeform(payload) for payload in _atoms(build_ilst_box(meta), '----')]
        self.assertEqual(len(freeforms), 2)
        self.assertIn(('com.apple.iTunes', 'BARCODE', '0123456789012'), freeforms)
        self.assertIn(('com.apple.iTunes', 'ISRC', 'USRC17607839'), freeforms)

    def test_integer_id_widening_past_i32(self) -> None:
        small = _atoms(build_ilst_box(TrackMetadata(catalog_id=42)), 'cnID')[0]
        self.assertEqual(_data_value(small), (21, (42).to_bytes(4, 'big')))
        wide = _atoms(build_ilst_box(TrackMetadata(catalog_id=3_000_000_000)), 'cnID')[0]
        data_type, value = _data_value(wide)
        self.assertEqual(data_type, 21)
        self.assertEqual(len(value), 8)
        self.assertEqual(int.from_bytes(value, 'big'), 3_000_000_000)
        self.assertEqual(len(_data_value(_atoms(build_ilst_box(TrackMetadata(artist_id=7)), 'atID')[0])[1]), 4)
        self.assertEqual(len(_data_value(_atoms(build_ilst_box(TrackMetadata(playlist_id=7)), 'plID')[0])[1]), 8)

    def test_advisory_rating_is_one_byte(self) -> None:
        payload = _atoms(build_ilst_box(TrackMetadata(rating=1)), 'rtng')[0]
        self.assertEqual(_data_value(payload), (21, b'\x01'))
        self.assertEqual(_data_value(_atoms(build_ilst_box(TrackMetadata(rating=2)), 'rtng')[0]), (21, b'\x02'))
        self.assertEqual(_atoms(build_ilst_box(TrackMetadata(rating=0)), 'rtng'), [])

    def test_integer_atom_limits(self) -> None:
        with self.assertRaises(MediaError):
            build_ilst_box(TrackMetadata(catalog_id=2 ** 63))
        with self.assertRaises(MediaError):
            build_ilst_box(TrackMetadata(catalog_id=-1))
        with self.assertRaises(MediaError):
            build_ilst_box(TrackMetadata(rating=256))

    def test_is_empty_covers_extended_fields(self) -> None:
        self.assertTrue(TrackMetadata().is_empty())
        self.assertFalse(TrackMetadata(isrc='USRC17607839').is_empty())
        self.assertFalse(TrackMetadata(catalog_id=1).is_empty())
        self.assertFalse(TrackMetadata(rating=1).is_empty())


TTML_SYLLABLE = (
    '<tt xmlns="http://www.w3.org/ns/ttml" xmlns:ttm="http://www.w3.org/ns/ttml#metadata">'
    '<head><metadata><iTunesMetadata>'
    '<translations type="subtitle"><translation xml:lang="ja"><text for="L1">hello-jp</text></translation></translations>'
    '<transliterations><transliteration xml:lang="ja-Latn"><text for="L1">konnichiwa</text></transliteration></transliterations>'
    '</iTunesMetadata></metadata></head>'
    '<body><div>'
    '<p begin="0:01.000" end="0:04.000" ttm:key="L1">hello '
    '<span begin="0:01.500" end="0:02.000">world</span>'
    '<span ttm:role="x-bg"><span begin="0:02.500" end="0:03.000">(ooh)</span></span>!</p>'
    '</div></body></tt>'
)


class TtmlLyricsTests(unittest.TestCase):
    def test_plain_lyrics_keep_stanza_breaks(self) -> None:
        ttml = (
            '<tt xmlns="http://www.w3.org/ns/ttml"><body>'
            '<div><p begin="00:01.000" end="00:03.000">Line 1<br/>Line 1b</p>'
            '<p begin="00:04.000" end="00:06.000"><span>Line 2</span></p></div>'
            '<div><p begin="00:07.000" end="00:09.000">Chorus</p></div>'
            '</body></tt>'
        )
        self.assertEqual(parse_ttml_lyrics(ttml), 'Line 1\nLine 1b\nLine 2\n\nChorus')
        self.assertEqual(render_lyrics(ttml), 'Line 1\nLine 1b\nLine 2\n\nChorus')

    def test_synced_lrc_uses_line_begin(self) -> None:
        lrc = render_lyrics(TTML_SYLLABLE, 'lrc', translation=False, transliteration=False)
        self.assertEqual(lrc, '[00:01.00]hello world(ooh)!')

    def test_karaoke_lrc_marks_word_starts(self) -> None:
        karaoke = render_lyrics(TTML_SYLLABLE, 'karaoke', translation=False, transliteration=False)
        self.assertEqual(karaoke, '[00:01.00]hello <00:01.50>world<00:02.50>(ooh)!')

    def test_background_vocal_is_not_duplicated(self) -> None:
        plain = parse_ttml_lyrics(TTML_SYLLABLE)
        self.assertEqual(plain, 'hello world(ooh)!')
        self.assertEqual(plain.count('ooh'), 1)
        document = parse_ttml(TTML_SYLLABLE)
        segments = document.lines[0].segments
        self.assertEqual([segment.text for segment in segments], ['hello ', 'world', '(ooh)!'])
        self.assertEqual([segment.begin_ms for segment in segments], [None, 1500, 2500])

    def test_translation_and_transliteration_extra_lines(self) -> None:
        with_extra = render_lyrics(TTML_SYLLABLE, 'lrc', translation=True, transliteration=True)
        self.assertEqual(
            with_extra,
            '[00:01.00]hello world(ooh)!\n[00:01.00]hello-jp\n[00:01.00]konnichiwa',
        )
        translation_only = render_lyrics(TTML_SYLLABLE, 'lrc', translation=True)
        self.assertEqual(translation_only, '[00:01.00]hello world(ooh)!\n[00:01.00]hello-jp')

    def test_replacement_translation_replaces_line(self) -> None:
        ttml = (
            '<tt xmlns="http://www.w3.org/ns/ttml" xmlns:ttm="http://www.w3.org/ns/ttml#metadata">'
            '<head><metadata><iTunesMetadata><translations type="replacement">'
            '<translation for="L1">translated line</translation>'
            '</translations></iTunesMetadata></metadata></head>'
            '<body><div><p begin="0:02.000" end="0:05.000" ttm:key="L1">original line</p></div></body></tt>'
        )
        self.assertEqual(
            render_lyrics(ttml, 'lrc', translation=True),
            '[00:02.00]translated line',
        )

    def test_untimed_lines_stay_plain_in_lrc(self) -> None:
        ttml = '<tt xmlns="http://www.w3.org/ns/ttml"><body><div><p>no timing</p></div></body></tt>'
        self.assertEqual(render_lyrics(ttml, 'lrc'), 'no timing')
        self.assertEqual(render_lyrics(ttml, 'karaoke'), 'no timing')

    def test_ttml_format_returns_source(self) -> None:
        self.assertEqual(render_lyrics(TTML_SYLLABLE, 'ttml'), TTML_SYLLABLE)
        self.assertEqual(render_lyrics('', 'ttml'), '')

    def test_invalid_and_empty_documents(self) -> None:
        self.assertEqual(parse_ttml_lyrics(''), '')
        self.assertEqual(parse_ttml_lyrics('   '), '')
        self.assertEqual(parse_ttml_lyrics('<tt><body>'), '')
        self.assertTrue(parse_ttml('not xml').is_empty())
        self.assertEqual(render_lyrics('', 'lrc'), '')

    def test_millisecond_and_second_clocks(self) -> None:
        ttml = (
            '<tt xmlns="http://www.w3.org/ns/ttml"><body><div>'
            '<p begin="1.5s" end="2.5s">a</p>'
            '<p begin="250ms" end="500ms">b</p>'
            '<p begin="01:02.75" end="01:04.00">c</p>'
            '</div></body></tt>'
        )
        self.assertEqual(render_lyrics(ttml, 'lrc'), '[00:01.50]a\n[00:00.25]b\n[01:02.75]c')

    def test_sidecar_names_and_format_validation(self) -> None:
        self.assertEqual(lyrics_sidecar_name('dir/Track.m4a', 'lrc'), 'Track.lrc')
        self.assertEqual(lyrics_sidecar_name('dir/Track.m4a', 'karaoke'), 'Track.lrc')
        self.assertEqual(lyrics_sidecar_name('dir/Track.m4a', 'ttml'), 'Track.ttml')
        self.assertEqual(lyrics_sidecar_name('dir/Track.m4a'), 'Track.txt')
        self.assertEqual(lyrics_sidecar_name('', 'lrc'), 'lyrics.lrc')
        self.assertIn('karaoke', LYRICS_FORMATS)
        with self.assertRaises(ValueError):
            render_lyrics(TTML_SYLLABLE, 'srt')
        with self.assertRaises(ValueError):
            lyrics_sidecar_name('Track.m4a', 'srt')


class _FakeResponse:
    def __init__(self, status: int, body: bytes, headers: dict | None = None) -> None:
        self.status = status
        self.body = body
        self.headers = headers or {}


class CoverCacheTests(unittest.TestCase):
    def test_sequential_lookups_fetch_once(self) -> None:
        calls: list[str] = []
        def http(url, body, headers, method):
            calls.append(url)
            return _FakeResponse(200, FAKE_JPEG, {'Content-Type': 'image/jpeg'})
        cache = CoverCache()
        first = cache.get(http, 'https://img.example/{w}x{h}.jpg', size=600)
        second = cache.get(http, 'https://img.example/{w}x{h}.jpg', size=600)
        self.assertEqual(first, (FAKE_JPEG, 'image/jpeg'))
        self.assertEqual(second, first)
        self.assertEqual(calls, ['https://img.example/600x600.jpg'])
        self.assertEqual(cache.stats(), {'hits': 1, 'misses': 0, 'entries': 1})

    def test_concurrent_lookups_fetch_once(self) -> None:
        calls: list[str] = []
        guard = threading.Lock()
        def http(url, body, headers, method):
            with guard:
                calls.append(url)
            return _FakeResponse(200, FAKE_JPEG)
        cache = CoverCache()
        start = threading.Barrier(6)
        results: list[object] = []
        def worker() -> None:
            start.wait()
            results.append(cache.get(http, 'https://img.example/{w}x{h}.jpg', size=300))
        threads = [threading.Thread(target=worker) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(results), 6)
        for result in results:
            self.assertEqual(result, (FAKE_JPEG, 'image/jpeg'))

    def test_missing_artwork_is_cached(self) -> None:
        calls: list[str] = []
        def http(url, body, headers, method):
            calls.append(url)
            return _FakeResponse(404, b'')
        cache = CoverCache()
        self.assertIsNone(cache.get(http, 'https://img.example/{w}x{h}.jpg'))
        self.assertIsNone(cache.get(http, 'https://img.example/{w}x{h}.jpg'))
        self.assertEqual(len(calls), 1)
        self.assertEqual(cache.stats()['misses'], 1)

    def test_distinct_sizes_are_distinct_entries(self) -> None:
        calls: list[str] = []
        def http(url, body, headers, method):
            calls.append(url)
            return _FakeResponse(200, FAKE_JPEG)
        cache = CoverCache()
        cache.get(http, 'https://img.example/{w}x{h}.jpg', size=300)
        cache.get(http, 'https://img.example/{w}x{h}.jpg', size=900)
        self.assertEqual(calls, ['https://img.example/300x300.jpg', 'https://img.example/900x900.jpg'])
        self.assertEqual(len(cache), 2)
        cache.clear()
        self.assertEqual(len(cache), 0)

    def test_fetch_artwork_cached_helper(self) -> None:
        calls: list[str] = []
        def http(url, body, headers, method):
            calls.append(url)
            return _FakeResponse(200, FAKE_JPEG)
        cache = CoverCache()
        got = fetch_artwork_cached(cache, http, 'https://img.example/{w}x{h}.jpg')
        self.assertEqual(got, (FAKE_JPEG, 'image/jpeg'))
        fetch_artwork_cached(cache, http, 'https://img.example/{w}x{h}.jpg')
        self.assertEqual(len(calls), 1)

    def test_max_and_original_url_variants(self) -> None:
        template = 'https://is1-ssl.mzstatic.com/image/thumb/x/{w}x{h}bb.{f}'
        self.assertEqual(
            format_artwork_url(template, size='max'),
            'https://is1-ssl.mzstatic.com/image/thumb/x/10000x0w-999.jpg',
        )
        self.assertEqual(
            format_artwork_url(template, variant='max'),
            'https://is1-ssl.mzstatic.com/image/thumb/x/10000x0w-999.jpg',
        )
        self.assertEqual(
            format_artwork_url('https://is1-ssl.mzstatic.com/image/thumb/x/600x600bb.jpg', variant='original'),
            'https://a5.mzstatic.com/us/r1000/0/x',
        )
        self.assertEqual(
            format_artwork_url('https://is1-ssl.mzstatic.com/image/thumb/x/100x100bb.jpg', size='max'),
            'https://is1-ssl.mzstatic.com/image/thumb/x/10000x0w-999.jpg',
        )
        self.assertEqual(format_artwork_url('https://cdn.example/cover.jpg', variant='original'), 'https://cdn.example/cover.jpg')
        self.assertEqual(format_artwork_url('', size='max'), '')


    def test_max_artwork_falls_back_to_sized_url(self) -> None:
        calls: list[str] = []
        def http(url, body, headers, method):
            calls.append(url)
            if '10000x0w-999' in url:
                return _FakeResponse(404, b'')
            return _FakeResponse(200, FAKE_JPEG)
        template = 'https://is1-ssl.mzstatic.com/image/thumb/x/{w}x{h}bb.{f}'
        self.assertEqual(fetch_artwork(http, template, size='max'), (FAKE_JPEG, 'image/jpeg'))
        self.assertEqual(calls, [
            'https://is1-ssl.mzstatic.com/image/thumb/x/10000x0w-999.jpg',
            'https://is1-ssl.mzstatic.com/image/thumb/x/5000x5000bb.jpg',
        ])

    def test_original_artwork_falls_back_to_sized_url(self) -> None:
        calls: list[str] = []
        def http(url, body, headers, method):
            calls.append(url)
            if 'a5.mzstatic.com' in url:
                return _FakeResponse(404, b'')
            return _FakeResponse(200, FAKE_JPEG)
        template = 'https://is1-ssl.mzstatic.com/image/thumb/x/{w}x{h}bb.{f}'
        self.assertEqual(fetch_artwork(http, template, variant='original'), (FAKE_JPEG, 'image/jpeg'))
        self.assertEqual(calls[0], 'https://a5.mzstatic.com/us/r1000/0/x')
        self.assertEqual(calls[1], 'https://is1-ssl.mzstatic.com/image/thumb/x/5000x5000bb.jpg')


if __name__ == '__main__':
    unittest.main()
