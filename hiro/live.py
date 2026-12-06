from __future__ import annotations

import base64
import json
import plistlib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin

from . import ckc as ckc_mod
from . import m3u8 as playlist_mod
from . import spc as spc_mod
from .errors import FpsError, PlaylistError
from .tokens import AMP_WEB, scrape_developer_token
from .media_pipeline import write_plaintext_stream

PLAY_HOST = 'https://play.itunes.apple.com'
FPS_URL = PLAY_HOST + '/WebObjects/MZPlay.woa/music/fps'
FPS_CERT_URL = 'https://s.mzstatic.com/skdtool_2021_certbundle.bin'
WEBPLAYBACK_URL = 'https://play.music.apple.com/WebObjects/MZPlay.woa/wa/webPlayback'
AMP_TOKEN_URL = PLAY_HOST + '/WebObjects/MZPlay.woa/wa/createMusicToken'
AMP_API_HOST = 'https://amp-api.music.apple.com'
AMP_CATALOG_URL = AMP_API_HOST + '/v1/catalog/%(storefront)s/%(collection)s/%(resource_id)s'
ITUNES_LOOKUP_URL = 'https://itunes.apple.com/lookup?id=%(resource_id)s&entity=song&country=%(storefront)s'
SF_API_TOKEN_URL = ('https://sf-api-token-service.itunes.apple.com'
                     '/apiToken?clientId=%(client)s&version=%(version)d')
CLIENT_ID = 'musicAndroid'
BUNDLE_ID = 'com.apple.android.music'
BUNDLE_VERSION = 'Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)'

STOREFRONT_COUNTRY_CODES: dict[str, str] = {
    '143441': 'us',
    '143442': 'fr',
    '143443': 'de',
    '143444': 'gb',
    '143445': 'at',
    '143446': 'be',
    '143447': 'fi',
    '143448': 'gr',
    '143449': 'ie',
    '143450': 'it',
    '143451': 'lu',
    '143452': 'nl',
    '143453': 'pt',
    '143454': 'es',
    '143455': 'ca',
    '143456': 'se',
    '143457': 'no',
    '143458': 'dk',
    '143459': 'ch',
    '143460': 'au',
    '143461': 'nz',
    '143462': 'jp',
    '143463': 'hk',
    '143464': 'sg',
    '143465': 'cn',
    '143466': 'kr',
    '143467': 'in',
    '143468': 'mx',
    '143470': 'tw',
    '143503': 'br',
}


@dataclass(frozen=True)
class CatalogTrack:
    adam_id: str
    title: str = ''
    track_number: int | None = None
    disc_number: int | None = None
    kind: str = 'songs'

    def to_dict(self) -> dict:
        return {
            'adam_id': self.adam_id,
            'title': self.title,
            'track_number': self.track_number,
            'disc_number': self.disc_number,
            'kind': self.kind,
        }


@dataclass(frozen=True)
class CatalogCollection:
    kind: str
    resource_id: str
    storefront: str
    title: str
    tracks: tuple[CatalogTrack, ...]
    source: str

    def to_dict(self) -> dict:
        return {
            'kind': self.kind,
            'id': self.resource_id,
            'storefront': self.storefront,
            'title': self.title,
            'catalog_source': self.source,
            'total_tracks': len(self.tracks),
        }


@dataclass
class KeyMaterial:
    key: bytes
    iv: bytes
    key_uri: str
    ckc_bytes: bytes


def request_media_user_token(store_client, session, developer_token: str, seconds: float) -> str:
    body = json.dumps({
        'guid': session.guid,
        'assertion': developer_token,
        'tcc-acceptance-date': str(int(seconds * 1000)),
    }).encode()
    headers = {
        'Content-Type': 'application/json; charset=UTF-8',
        'X-Apple-Requesting-Bundle-Id': BUNDLE_ID,
        'X-Apple-Requesting-Bundle-Version': BUNDLE_VERSION,
        'Accept': 'application/json',
    }
    response = store_client.request(session, AMP_TOKEN_URL, body, 'POST', headers)
    if response.status != 200:
        raise FpsError('createAmpToken HTTP %d' % response.status)
    return media_token(decode_amp_reply(response))


def decode_amp_reply(response) -> dict:
    # The live endpoint answers JSON on success and a plist on refusal.
    try:
        document = _json(response.body)
    except Exception:
        try:
            document = plistlib.loads(response.body)
        except Exception as exc:
            raise FpsError('createAmpToken returned an unreadable body') from exc
    if not isinstance(document, dict):
        raise FpsError('createAmpToken returned an unexpected document')
    return document


def media_token(document: dict) -> str:
    value = document.get('token')
    if isinstance(value, str) and value:
        return value
    for key, item in document.items():
        if key.endswith('_token') and isinstance(item, str) and item:
            return item
    raise FpsError('createAmpToken returned no token')


def request_api_token(store_client, session, *, version: int = 1) -> str:
    url = SF_API_TOKEN_URL % {'client': CLIENT_ID, 'version': version}
    response = store_client.request(session, url, b'', 'GET', {'Accept': '*/*'})
    if response.status != 200:
        raise FpsError('apiToken HTTP %d' % response.status)
    document = response.json() or {}
    value = document.get('token')
    if not isinstance(value, str) or not value:
        raise FpsError('apiToken returned no token')
    return value


def request_developer_token(store_client, session, http) -> str:
    # The apiToken service is device-gated; the public player bundle is the fallback.
    try:
        return request_api_token(store_client, session)
    except Exception:
        return scrape_developer_token(http)

def request_master_playlist(http, developer_token: str, media_user_token: str, adam_id: str,
                            user_agent: str) -> str:
    body = json.dumps({'salableAdamId': str(adam_id)}).encode()
    headers = {
        'Authorization': 'Bearer ' + developer_token,
        'media-user-token': media_user_token,
        'Content-Type': 'application/json',
        'Origin': 'https://music.apple.com',
        'User-Agent': user_agent,
    }
    response = http(WEBPLAYBACK_URL, body, headers, 'POST')
    if response.status != 200:
        raise PlaylistError('webPlayback HTTP %d' % response.status)
    document = _json(response.body)
    data = document.get('data') or []
    if not data:
        raise PlaylistError('webPlayback returned no items')
    attributes = data[0].get('attributes') or {}
    hls = attributes.get('hls')
    if isinstance(hls, str) and hls:
        return hls
    for asset in attributes.get('assets') or []:
        if asset.get('flavor') == '28:ctrp256' and asset.get('URL'):
            return asset['URL']
    raise PlaylistError('webPlayback returned neither hls nor a known asset flavor')


def select_variant(http, master_url: str, quality: str, headers: dict | None = None,
                   alac_max: int = 192000):
    response = http(master_url, b'', dict(headers or {}), 'GET')
    if response.status != 200:
        raise PlaylistError('master playlist HTTP %d' % response.status)
    master = playlist_mod.parse_master(response.text())
    variant = master.by_quality(quality, alac_max=alac_max)
    if variant is None:
        raise PlaylistError('no variant matches the requested quality', quality=quality)
    return variant, _join(master_url, variant.uri)


def fetch_media_playlist(http, variant_url: str, headers: dict | None = None):
    response = http(variant_url, b'', dict(headers or {}), 'GET')
    if response.status != 200:
        raise PlaylistError('media playlist HTTP %d' % response.status)
    return playlist_mod.parse_media(response.text())


def fetch_fps_certificate(http, headers: dict | None = None) -> bytes:
    response = http(FPS_CERT_URL, b'', dict(headers or {}), 'GET')
    if response.status != 200:
        raise FpsError('fps certificate HTTP %d' % response.status)
    if not response.body:
        raise FpsError('fps certificate response was empty')
    return response.body


def request_ckc(store_client, session, key_uri: str, adam_id: str, cert_der: bytes, guid: str,
                *, config: str | None = None, spck: bytes | None = None, seed: int | None = None,
                now: int | None = None, ckc: bytes | str | None = None,
                materials: spc_mod.SpcMaterials | None = None) -> KeyMaterial:
    # External CKC bypass: when ckc is already supplied (e.g. from subPlaybackDispatch),
    # skip the /fps round trip and unwrap directly with the provided or derived SPC materials.
    if ckc is not None:
        if materials is None:
            artifact = spc_mod.build_spc(cert_der, key_uri, int(adam_id), config=config, spck=spck,
                                         seed=seed, now=now)
            materials = artifact.materials
        blob = base64.b64decode(ckc) if isinstance(ckc, str) else bytes(ckc)
    else:
        artifact = spc_mod.build_spc(cert_der, key_uri, int(adam_id), config=config, spck=spck,
                                     seed=seed, now=now)
        materials = artifact.materials
        payload = {
            'guid': guid,
            'offline': 'true',
            'adamId': str(adam_id),
            'spc': base64.b64encode(artifact.data).decode('ascii'),
            'keyUri': key_uri,
        }
        body = json.dumps(payload).encode()
        response = store_client.request(session, FPS_URL, body, 'POST',
                                        {'Content-Type': 'application/json'})
        if response.status != 200:
            raise FpsError('fps HTTP %d' % response.status)
        reply = _json(response.body)
        if reply.get('status') not in (0, None):
            raise FpsError('fps rejected the SPC', status=reply.get('status'), code=reply.get('errorCode'))
        encoded = reply.get('ckc')
        if not encoded:
            raise FpsError('fps reply carried no CKC', keys=sorted(reply.keys()))
        blob = base64.b64decode(encoded)
    message = ckc_mod.parse_ckc(blob)
    key = ckc_mod.unwrap_ckc(message, r1=materials.r1,
                             anti_replay_seed=materials.anti_replay_seed, sk=materials.sk)
    return KeyMaterial(key=key.key, iv=key.iv, key_uri=key_uri, ckc_bytes=blob)
DISPATCH_URL = PLAY_HOST + '/WebObjects/MZPlay.woa/wa/subPlaybackDispatch'


def build_dispatch_body(guid: str, adam_id: str, *, kbsync: bytes = b'', sbsync: str = '',
                        price: str = '0', pricing_parameters: str = 'SUBS',
                        product_type: str = 'S') -> bytes:
    # The Android client sends a plist here; the JSON form of the same call is
    # answered with an AMD refusal, so the plist shape is the supported one.
    document = {
        'guid': guid,
        'salableAdamId': str(adam_id),
        'productType': product_type,
        'pricingParameters': pricing_parameters,
        'price': price,
    }
    if kbsync:
        document['kbsync'] = kbsync
    if sbsync:
        document['sbsync'] = sbsync
    return plistlib.dumps(document, fmt=plistlib.FMT_XML)


def request_sub_playback_dispatch(store_client, session, adam_id: str, *, kbsync: bytes = b'',
                                  sbsync: str = '', guid: str | None = None,
                                  require_items: bool = True) -> dict:
    body = build_dispatch_body(guid or session.guid, adam_id, kbsync=kbsync, sbsync=sbsync)
    headers = {'Content-Type': 'application/x-apple-plist', 'Accept': '*/*'}
    response = store_client.request(session, DISPATCH_URL, body, 'POST', headers)
    if response.status != 200:
        raise PlaylistError('subPlaybackDispatch HTTP %d' % response.status)
    try:
        document = plistlib.loads(response.body)
    except Exception as exc:
        raise PlaylistError('subPlaybackDispatch returned an unreadable body') from exc
    if not isinstance(document, dict):
        raise PlaylistError('subPlaybackDispatch returned an unexpected document')
    if require_items and not document.get('songList'):
        raise PlaylistError('subPlaybackDispatch returned no items')
    return document


def dispatch_playlist_url(document: dict) -> str:
    item = (document.get('songList') or [{}])[0]
    for key in ('mp-hls-playlist-url', 'hls-playlist-url'):
        value = item.get(key)
        if isinstance(value, str) and value:
            return value
    for asset in item.get('assets') or []:
        if asset.get('URL'):
            return asset['URL']
    raise PlaylistError('subPlaybackDispatch returned no playlist URL')


def dispatch_ckc(document: dict) -> bytes | None:
    item = (document.get('songList') or [{}])[0]
    encoded = item.get('ckc')
    if isinstance(encoded, str) and encoded:
        return base64.b64decode(encoded)
    return None

def _fetch_range(http, url: str, headers: dict | None, byte_range: tuple | None = None):
    req_headers = dict(headers or {})
    if byte_range is not None:
        start, length = byte_range
        req_headers['Range'] = 'bytes=%d-%d' % (start, start + length - 1)
    return http(url, b'', req_headers, 'GET')


def download_and_decrypt(http, media, key: bytes, iv: bytes, base_url: str, out_path,
                         headers: dict | None = None, *, keys_by_uri: dict | None = None,
                         overwrite: bool = False) -> Path:
    # Segments stream straight into the output file so a long lossless track never
    # holds the whole ciphertext and plaintext in memory at once.
    init_bytes = b''
    if media.map_uri:
        map_range = playlist_mod.parse_range(media.map_range) if getattr(media, 'map_range', '') else None
        response = _fetch_range(http, _join(base_url, media.map_uri), headers, map_range)
        if response.status not in (200, 206):
            raise PlaylistError('init segment HTTP %d' % response.status)
        init_bytes = response.body

    parts = getattr(media, 'parts', ()) or tuple(playlist_mod.MediaPart(uri=uri) for uri in media.segments)

    def bodies():
        for part in parts:
            byte_range = (part.offset, part.length) if part.ranged else None
            response = _fetch_range(http, _join(base_url, part.uri), headers, byte_range)
            if response.status not in (200, 206):
                raise PlaylistError('segment HTTP %d' % response.status)
            yield response.body

    segment_keys = None
    if keys_by_uri:
        def _part_keys():
            for part in parts:
                uri = part.key.uri if part.key else ''
                entry = keys_by_uri.get(uri)
                if entry is None:
                    yield key, iv
                elif isinstance(entry, KeyMaterial):
                    yield entry.key, entry.iv
                else:
                    yield entry[0], entry[1]
        segment_keys = _part_keys()

    return write_plaintext_stream(out_path, init_bytes, bodies(), key, iv, segment_keys=segment_keys, overwrite=overwrite)


def storefront_country_code(storefront: str | None, fallback: str = 'us') -> str:
    """Normalize a URL storefront ('jp') or numeric store header ('143462-1,31') to a 2-letter code."""
    if not storefront:
        return fallback
    raw = str(storefront).strip()
    if not raw:
        return fallback
    if len(raw) == 2 and raw.isalpha():
        return raw.lower()
    head = raw.split('-', 1)[0].split(',', 1)[0].strip()
    if head in STOREFRONT_COUNTRY_CODES:
        return STOREFRONT_COUNTRY_CODES[head]
    if len(head) == 2 and head.isalpha():
        return head.lower()
    return fallback


def _parse_amp_track_entry(entry: dict) -> CatalogTrack | None:
    if not isinstance(entry, dict):
        return None
    attrs = entry.get('attributes') if isinstance(entry.get('attributes'), dict) else {}
    play_params = attrs.get('playParams') if isinstance(attrs.get('playParams'), dict) else {}
    candidate_id = play_params.get('catalogId') or entry.get('id') or play_params.get('id')
    if candidate_id is None:
        return None
    adam_id = str(candidate_id).strip()
    if not adam_id.isdigit():
        return None
    raw_track = attrs.get('trackNumber')
    raw_disc = attrs.get('discNumber')
    return CatalogTrack(
        adam_id=adam_id,
        title=str(attrs.get('name') or ''),
        track_number=int(raw_track) if isinstance(raw_track, int) else None,
        disc_number=int(raw_disc) if isinstance(raw_disc, int) else None,
        kind=str(entry.get('type') or 'songs'),
    )


def fetch_amp_catalog_tracks(http, kind: str, resource_id: str, storefront: str,
                             developer_token: str, *, max_pages: int = 20) -> CatalogCollection:
    """Fetch ordered album or playlist tracks from the AMP web catalog API."""
    collection_map = {'album': 'albums', 'playlist': 'playlists'}
    collection_path = collection_map.get(kind)
    if not collection_path:
        raise PlaylistError('unsupported catalog collection kind', kind=kind)
    sf = storefront_country_code(storefront)
    url = AMP_CATALOG_URL % {
        'storefront': sf,
        'collection': collection_path,
        'resource_id': resource_id,
    }
    headers = {
        'Authorization': 'Bearer ' + developer_token,
        'Origin': AMP_WEB,
        'Accept': 'application/json',
    }
    response = http(url, b'', headers, 'GET')
    if response.status != 200:
        raise PlaylistError('amp catalog HTTP %d' % response.status, kind=kind, id=resource_id)
    try:
        doc = _json(response.body)
    except Exception as exc:
        raise PlaylistError('amp catalog returned invalid JSON', kind=kind, id=resource_id) from exc
    data = doc.get('data') if isinstance(doc, dict) else None
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise PlaylistError('amp catalog returned no collection data', kind=kind, id=resource_id)
    root_item = data[0]
    root_attrs = root_item.get('attributes') if isinstance(root_item.get('attributes'), dict) else {}
    title = str(root_attrs.get('name') or '')
    relationships = root_item.get('relationships') if isinstance(root_item.get('relationships'), dict) else {}
    tracks_rel = relationships.get('tracks') if isinstance(relationships.get('tracks'), dict) else {}
    tracks: list[CatalogTrack] = []
    page_items = tracks_rel.get('data') if isinstance(tracks_rel.get('data'), list) else []
    for item in page_items:
        parsed = _parse_amp_track_entry(item)
        if parsed is not None:
            tracks.append(parsed)
    next_path = tracks_rel.get('next')
    pages = 1
    while isinstance(next_path, str) and next_path and pages < max_pages:
        next_url = urljoin(AMP_API_HOST + '/', next_path)
        next_resp = http(next_url, b'', headers, 'GET')
        if next_resp.status != 200:
            raise PlaylistError('amp catalog page HTTP %d' % next_resp.status, kind=kind, id=resource_id)
        try:
            page_doc = _json(next_resp.body)
        except Exception as exc:
            raise PlaylistError('amp catalog page returned invalid JSON', kind=kind, id=resource_id) from exc
        for item in (page_doc.get('data') or []):
            parsed = _parse_amp_track_entry(item)
            if parsed is not None:
                tracks.append(parsed)
        next_path = page_doc.get('next')
        pages += 1
    if not tracks:
        raise PlaylistError('catalog collection contains no playable tracks', kind=kind, id=resource_id)
    return CatalogCollection(
        kind=kind,
        resource_id=str(resource_id),
        storefront=sf,
        title=title,
        tracks=tuple(tracks),
        source='amp-catalog',
    )


def fetch_itunes_lookup_tracks(http, album_id: str, storefront: str = 'us') -> CatalogCollection:
    """Fallback public album track lookup via the unauthenticated lookup API."""
    sf = storefront_country_code(storefront)
    url = ITUNES_LOOKUP_URL % {'resource_id': album_id, 'storefront': sf}
    response = http(url, b'', {'Accept': 'application/json'}, 'GET')
    if response.status != 200:
        raise PlaylistError('lookup API HTTP %d' % response.status, kind='album', id=album_id)
    try:
        doc = _json(response.body)
    except Exception as exc:
        raise PlaylistError('lookup API returned invalid JSON', kind='album', id=album_id) from exc
    results = doc.get('results') if isinstance(doc, dict) else None
    if not isinstance(results, list) or not results:
        raise PlaylistError('lookup API returned no results', kind='album', id=album_id)
    title = ''
    indexed: list[tuple[tuple[int, int, int], CatalogTrack]] = []
    for pos, row in enumerate(results):
        if not isinstance(row, dict):
            continue
        wrapper = row.get('wrapperType')
        if wrapper == 'collection' and not title:
            title = str(row.get('collectionName') or '')
            continue
        if wrapper != 'track':
            continue
        raw_id = row.get('trackId')
        if raw_id is None or not str(raw_id).isdigit():
            continue
        raw_disc = row.get('discNumber')
        raw_track = row.get('trackNumber')
        disc_num = int(raw_disc) if isinstance(raw_disc, int) else None
        track_num = int(raw_track) if isinstance(raw_track, int) else None
        kind_str = 'music-videos' if row.get('kind') == 'music-video' else 'songs'
        indexed.append((
            (disc_num or 1, track_num or (pos + 1), pos),
            CatalogTrack(
                adam_id=str(raw_id),
                title=str(row.get('trackName') or ''),
                track_number=track_num,
                disc_number=disc_num,
                kind=kind_str,
            ),
        ))
    indexed.sort(key=lambda pair: pair[0])
    tracks = tuple(pair[1] for pair in indexed)
    if not tracks:
        raise PlaylistError('lookup API returned no tracks for album', kind='album', id=album_id)
    return CatalogCollection(
        kind='album',
        resource_id=str(album_id),
        storefront=sf,
        title=title,
        tracks=tracks,
        source='itunes-lookup',
    )


def resolve_catalog_tracks(http, kind: str, resource_id: str, storefront: str = 'us', *,
                           developer_token: str | None = None,
                           get_developer_token=None) -> tuple[CatalogCollection, str | None]:
    """Resolve album/playlist tracks via AMP catalog API with lookup fallback for albums."""
    token = developer_token
    amp_error = None
    try:
        if not token:
            if get_developer_token is not None:
                token = get_developer_token()
            else:
                token = scrape_developer_token()
        collection = fetch_amp_catalog_tracks(http, kind, resource_id, storefront, token)
        return collection, token
    except Exception as exc:
        amp_error = exc
        if kind != 'album':
            if isinstance(exc, PlaylistError):
                raise
            raise PlaylistError(
                f'failed to resolve {kind} catalog via AMP API: {exc}',
                kind=kind,
                id=resource_id,
            ) from exc
    try:
        return fetch_itunes_lookup_tracks(http, resource_id, storefront), token
    except Exception as fallback_exc:
        raise PlaylistError(
            f'failed to resolve album catalog (AMP API: {amp_error}; lookup fallback: {fallback_exc})',
            kind=kind,
            id=resource_id,
        ) from fallback_exc


def _json(body: bytes):
    return json.loads(body.decode('utf-8'))


def _join(base: str, uri: str) -> str:
    if uri.startswith('http://') or uri.startswith('https://'):
        return uri
    if base.endswith('/'):
        return base + uri
    head = base.rsplit('/', 1)[0]
    return head + '/' + uri