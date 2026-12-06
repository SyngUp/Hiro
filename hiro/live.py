from __future__ import annotations

import base64
import json
import plistlib
from dataclasses import dataclass
from pathlib import Path

from . import ckc as ckc_mod
from . import m3u8 as playlist_mod
from . import spc as spc_mod
from .errors import FpsError, PlaylistError
from .tokens import scrape_developer_token
from .media_pipeline import write_plaintext_stream

PLAY_HOST = 'https://play.itunes.apple.com'
FPS_URL = PLAY_HOST + '/WebObjects/MZPlay.woa/music/fps'
FPS_CERT_URL = 'https://s.mzstatic.com/skdtool_2021_certbundle.bin'
WEBPLAYBACK_URL = 'https://play.music.apple.com/WebObjects/MZPlay.woa/wa/webPlayback'
AMP_TOKEN_URL = PLAY_HOST + '/WebObjects/MZPlay.woa/wa/createMusicToken'
SF_API_TOKEN_URL = ('https://sf-api-token-service.itunes.apple.com'
                     '/apiToken?clientId=%(client)s&version=%(version)d')
CLIENT_ID = 'musicAndroid'
BUNDLE_ID = 'com.apple.android.music'
BUNDLE_VERSION = 'Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)'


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
                         headers: dict | None = None, *, keys_by_uri: dict | None = None) -> Path:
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

    return write_plaintext_stream(out_path, init_bytes, bodies(), key, iv, segment_keys=segment_keys)


def _json(body: bytes):
    return json.loads(body.decode('utf-8'))


def _join(base: str, uri: str) -> str:
    if uri.startswith('http://') or uri.startswith('https://'):
        return uri
    if base.endswith('/'):
        return base + uri
    head = base.rsplit('/', 1)[0]
    return head + '/' + uri