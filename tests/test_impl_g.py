from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from hiro.errors import PlaylistError
from hiro.live import (
    fetch_amp_artist_collection,
    fetch_amp_artist_songs,
    fetch_amp_song_metadata,
    resolve_storefront_language,
    search_isrc,
    storefront_language,
)
from hiro.runtime import (
    Runtime,
    _quality_candidates,
    _write_batch_playlist,
    _write_cover_sidecar,
    lossless_mismatch_warning,
)
from hiro.urls import StoreLink, parse_link, validate_quality_priority


class _FakeResponse:
    def __init__(self, status, body=b''):
        self.status = status
        self.body = body
        self.headers = []


class _FakeHttp:
    def __init__(self, handler):
        self.handler = handler
        self.calls = 0

    def __call__(self, url, body=b'', headers=None, method='GET'):
        self.calls += 1
        return self.handler(url)


def _artist_handler(url: str):
    if '/artists/77/albums' in url:
        payload = {'data': [
            {'id': '9001', 'type': 'albums', 'attributes': {'name': 'First', 'releaseDate': '2019-05-01'}},
            {'id': '9002', 'type': 'albums', 'attributes': {'name': 'Second', 'releaseDate': '2021-01-01'}},
        ]}
        return _FakeResponse(200, json.dumps(payload).encode())
    if '/artists/77' in url:
        payload = {'data': [{'id': '77', 'type': 'artists', 'attributes': {'name': 'Demo Artist'}}]}
        return _FakeResponse(200, json.dumps(payload).encode())
    if '/albums/9001' in url:
        payload = {'data': [{
            'id': '9001',
            'attributes': {'name': 'First'},
            'relationships': {'tracks': {'data': [
                {'id': '11', 'type': 'songs', 'attributes': {'name': 'A1'}},
            ]}},
        }]}
        return _FakeResponse(200, json.dumps(payload).encode())
    if '/albums/9002' in url:
        payload = {'data': [{
            'id': '9002',
            'attributes': {'name': 'Second'},
            'relationships': {'tracks': {'data': [
                {'id': '21', 'type': 'songs', 'attributes': {'name': 'B1'}},
                {'id': '11', 'type': 'songs', 'attributes': {'name': 'A1 dup'}},
            ]}},
        }]}
        return _FakeResponse(200, json.dumps(payload).encode())
    return _FakeResponse(404)


class ArtistAndIsrcTests(unittest.TestCase):
    def test_artist_collection_expands_albums_and_dedups(self) -> None:
        http = _FakeHttp(_artist_handler)
        col = fetch_amp_artist_collection(http, '77', 'us', 'dev')
        self.assertEqual(col.kind, 'artist')
        self.assertEqual(col.title, 'Demo Artist')
        self.assertEqual([t.adam_id for t in col.tracks], ['11', '21'])
        self.assertEqual(col.source, 'amp-artist')

    def test_artist_songs_mode(self) -> None:
        def handler(url: str):
            if '/artists/77/songs' in url:
                payload = {'data': [{'id': '31', 'type': 'songs', 'attributes': {'name': 'S1'}}]}
                return _FakeResponse(200, json.dumps(payload).encode())
            payload = {'data': [{'id': '77', 'attributes': {'name': 'A'}}]}
            return _FakeResponse(200, json.dumps(payload).encode())

        col = fetch_amp_artist_collection(_FakeHttp(handler), '77', 'us', 'dev', include_songs=True)
        self.assertEqual(col.source, 'amp-artist-songs')
        self.assertEqual([t.adam_id for t in col.tracks], ['31'])

    def test_search_isrc(self) -> None:
        def handler(url: str):
            self.assertIn('filter[isrc]=USUM71703861', url)
            query = parse_qs(urlsplit(url).query)
            self.assertEqual(query.get('include[songs]'), ['albums,artists'])
            self.assertNotIn('include', query)
            payload = {'data': [{'id': '44', 'type': 'songs', 'attributes': {'name': 'Hit'}}]}
            return _FakeResponse(200, json.dumps(payload).encode())

        col = search_isrc(_FakeHttp(handler), 'USUM71703861', 'us', 'dev')
        self.assertEqual(col.kind, 'isrc')
        self.assertEqual([t.adam_id for t in col.tracks], ['44'])

    def test_artist_songs_and_isrc_scope_includes_across_pages(self) -> None:
        cases = [
            (
                'artist_songs',
                '/v1/catalog/jp/artists/77/songs?offset=1',
                lambda http: fetch_amp_artist_songs(http, '77', 'jp', 'dev', language='en-US'),
            ),
            (
                'isrc',
                '/v1/catalog/jp/songs?filter[isrc]=USUM71703861&offset=1',
                lambda http: list(search_isrc(http, 'USUM71703861', 'jp', 'dev', language='en-US').tracks),
            ),
        ]
        for label, next_path, runner in cases:
            with self.subTest(label=label):
                seen_urls: list[str] = []
                replies = iter([
                    {
                        'data': [{'id': '101', 'type': 'songs', 'attributes': {'name': 'One'}}],
                        'next': next_path,
                    },
                    {
                        'data': [{
                            'id': '102',
                            'type': 'songs',
                            'attributes': {'name': 'Two'},
                            'relationships': {
                                'albums': {'data': [{'id': '900', 'type': 'albums', 'attributes': {'trackCount': 10}}]},
                                'artists': {'data': [{'id': '555', 'type': 'artists', 'attributes': {'name': 'Art'}}]},
                            },
                        }],
                    },
                ])

                def handler(url: str):
                    seen_urls.append(url)
                    query = parse_qs(urlsplit(url).query)
                    self.assertEqual(query.get('include[songs]'), ['albums,artists'])
                    self.assertNotIn('include', query)
                    self.assertEqual(query.get('l'), ['en-US'])
                    return _FakeResponse(200, json.dumps(next(replies)).encode())

                tracks = runner(_FakeHttp(handler))
                self.assertEqual(len(seen_urls), 2)
                self.assertEqual([t.adam_id for t in tracks], ['101', '102'])
                self.assertEqual(tracks[1].album_id, '900')
                self.assertEqual(tracks[1].artist_id, '555')

    def test_paged_catalog_rejects_bad_continuations(self) -> None:
        next_path = '/v1/catalog/jp/artists/77/songs?offset=1'
        first = {'data': [{'id': '101', 'type': 'songs'}], 'next': next_path}
        for page, message in [
            (first, 'repeated catalog page'),
            ({'data': [], 'next': 'https://example.org/songs'}, 'unexpected catalog page origin'),
            ({'errors': []}, 'invalid catalog page data'),
        ]:
            with self.subTest(message=message):
                replies = iter([first, page])

                def handler(url: str):
                    return _FakeResponse(200, json.dumps(next(replies)).encode())

                with self.assertRaisesRegex(PlaylistError, message):
                    fetch_amp_artist_songs(_FakeHttp(handler), '77', 'jp', 'dev')

    def test_song_and_mv_metadata_use_scoped_includes(self) -> None:
        for kind, expected_key in [('songs', 'include[songs]'), ('music-video', 'include[music-videos]')]:
            with self.subTest(kind=kind):
                seen: list[str] = []

                def handler(url: str, body=b'', headers=None, method='GET'):
                    seen.append(url)
                    return _FakeResponse(200, json.dumps({
                        'data': [{'id': '123', 'type': 'songs', 'attributes': {'name': 'Item'}}],
                    }).encode())

                fetch_amp_song_metadata(handler, '123', 'jp', 'dev', kind=kind)
                query = parse_qs(urlsplit(seen[0]).query)
                self.assertEqual(query.get(expected_key), ['albums,artists'])
                self.assertNotIn('include', query)


class UrlAndConfigTests(unittest.TestCase):
    def test_parse_isrc_token(self) -> None:
        link = parse_link('isrc:USUM71703861')
        self.assertEqual(link.kind, 'isrc')
        self.assertEqual(link.resource_id, 'USUM71703861')
        with self.assertRaises(Exception):
            parse_link('isrc:not-an-isrc')

    def test_validate_quality_priority(self) -> None:
        self.assertEqual(validate_quality_priority('alac, aac'), ('alac', 'aac'))
        self.assertEqual(validate_quality_priority(['alac', 'alac', 'ac3']), ('alac', 'ac3'))
        self.assertEqual(validate_quality_priority(None), ())

    def test_storefront_language(self) -> None:
        self.assertEqual(storefront_language('jp'), 'ja-JP')
        self.assertEqual(storefront_language('143462-1,31'), 'ja-JP')
        lang, warn = resolve_storefront_language('999999-1')
        self.assertEqual(lang, 'en-US')
        self.assertIsNotNone(warn)
        self.assertIsNone(resolve_storefront_language('us')[1])


class PrefetchDedupTests(unittest.TestCase):
    def test_song_meta_inflight_dedup(self) -> None:
        payload = {'data': [{'id': '111', 'type': 'songs', 'attributes': {
            'name': 'Song', 'artistName': 'A', 'playParams': {'catalogId': '111'},
        }}]}

        def handler(url: str):
            time.sleep(0.05)
            return _FakeResponse(200, json.dumps(payload).encode())

        http = _FakeHttp(handler)
        ctx = {
            'session': SimpleNamespace(storefront='143441-1,29'),
            'traced_http': http,
            'developer_token': 'dev',
            'meta_cache': {},
            'meta_inflight': {},
            'meta_lock': threading.Lock(),
        }
        rt = Runtime.__new__(Runtime)
        link = StoreLink(kind='song', resource_id='111', storefront=None, url='u')
        results: list = []
        errors: list = []

        def worker():
            try:
                results.append(rt._resolve_song_meta(ctx, link, '111'))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(http.calls, 1)
        self.assertEqual(len(results), 4)
        self.assertTrue(all(item is not None for item in results))


class QualityFallbackTests(unittest.TestCase):
    def test_quality_candidates_dedup_and_order(self) -> None:
        self.assertEqual(_quality_candidates('alac', ('aac', 'alac')), ['alac', 'aac'])
        self.assertEqual(_quality_candidates('alac', ()), ['alac'])

    def test_lossless_mismatch_warning(self) -> None:
        self.assertIsNotNone(lossless_mismatch_warning('alac', 'mp4a'))
        self.assertIsNone(lossless_mismatch_warning('alac', 'alac'))
        self.assertIsNone(lossless_mismatch_warning('aac', 'mp4a'))

    def test_fallback_executes_next_quality(self) -> None:
        class _RT(Runtime):
            def _execute_single_track(self, ctx, *, quality, **kwargs):
                if quality == 'alac':
                    raise PlaylistError('no variant matches the requested quality', quality=quality)
                return {'quality': quality, 'verification': {'actual': {'codec': 'aac'}}}

        rt = _RT.__new__(_RT)
        result = rt._execute_track_with_fallback(
            {}, quality='alac', quality_priority=('aac',), link=None, adam_id='1', target=None,
        )
        self.assertEqual(result['quality'], 'aac')


class SidecarTests(unittest.TestCase):
    def test_write_batch_playlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            (out_dir / 'a.m4a').write_bytes(b'x')
            ctx = {'save_playlist': True}
            path = _write_batch_playlist(out_dir, [{'title': 'A', 'output': str(out_dir / 'a.m4a')}], ctx)
            self.assertIsNotNone(path)
            text = (out_dir / 'playlist.m3u8').read_text(encoding='utf-8')
            self.assertIn('#EXTM3U', text)
            self.assertIn('a.m4a', text)
            self.assertIsNone(_write_batch_playlist(out_dir, [], {'save_playlist': False}))

    def test_write_cover_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audio = Path(tmp) / 'song.m4a'
            audio.write_bytes(b'x')
            meta = {'artwork_bytes': b'COVER', 'artwork_mime': 'image/png'}
            path = _write_cover_sidecar(audio, meta, {'save_sidecars': True})
            self.assertIsNotNone(path)
            self.assertEqual((Path(tmp) / 'cover.png').read_bytes(), b'COVER')
            self.assertIsNone(_write_cover_sidecar(audio, {}, {'save_sidecars': True}))


if __name__ == '__main__':
    unittest.main()
