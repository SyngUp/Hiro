"""High-level playback source selection, playlist resolution, and FairPlay CKC chain planning."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from . import ckc as ckc_mod
from . import m3u8 as playlist_mod
from . import spc as spc_mod
from .errors import FpsError, UnsupportedPath
from .identity import DeviceIdentity
from .net import HttpClient
from .urls import StoreLink, parse_link

FPS_URL = 'https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps'
WEBPLAYBACK_URL = 'https://play.music.apple.com/WebObjects/MZPlay.woa/wa/webPlayback'


class SessionProvider(Protocol):
    """Protocol supplying device identity, storefront, and signed auth tokens to the chain."""
    # Everything the chain needs from the logged-in side. Implemented by the
    # auth port; kept as a protocol so the pipeline can be exercised offline.

    def identity(self) -> DeviceIdentity:
        """Return the active ``DeviceIdentity``."""
        ...

    def storefront(self) -> str:
        """Return the active storefront identifier."""
        ...

    def signed_headers(self, body: bytes) -> dict:
        """Return signed request headers for ``body``."""
        ...

    def developer_token(self) -> str:
        """Return the bearer developer token."""
        ...

    def media_user_token(self) -> str:
        """Return the ``media-user-token`` header value."""
        ...


@dataclass(frozen=True)
class PlaybackSource:
    """Descriptor for a named playback dispatch source and its availability."""

    name: str
    available: bool
    missing: tuple = ()

    def require(self) -> None:
        """Raise ``UnsupportedPath`` if this playback source is unavailable."""
        if not self.available:
            raise UnsupportedPath('playback source is not implemented', source=self.name, missing=list(self.missing))


ENHANCED_HLS = PlaybackSource(name='enhanced-hls', available=True)
SUBPLAYBACK = PlaybackSource(name='subplayback', available=True)
PLAYBACK_SOURCES = {source.name: source for source in (ENHANCED_HLS, SUBPLAYBACK)}
PLAYBACK_SOURCE_ALIASES = {'subplayback-dispatch': 'subplayback'}


def resolve_playback_source(source: str) -> PlaybackSource | None:
    """Resolve a playback source name or alias to its ``PlaybackSource`` descriptor."""
    canonical = PLAYBACK_SOURCE_ALIASES.get(source, source)
    return PLAYBACK_SOURCES.get(canonical)


@dataclass
class ChainResult:
    """Resolved playlist, variant, content key, and segment summary for a chain run."""

    link: StoreLink
    master_url: str
    variant_uri: str
    quality_label: str
    key_uri: str
    key: bytes
    iv: bytes
    segments: tuple = ()
    artifacts: dict = field(default_factory=dict)

    def summary(self) -> dict:
        """Serialize key chain fields and hex-encoded key/IV into a summary dict."""
        return {
            'link': self.link.to_dict(),
            'master_url': self.master_url,
            'variant_uri': self.variant_uri,
            'quality': self.quality_label,
            'key_uri': self.key_uri,
            'key_hex': self.key.hex(),
            'iv_hex': self.iv.hex(),
            'segments': len(self.segments),
            'artifacts': self.artifacts,
        }


def resolve_m3u8(
    client: HttpClient,
    session: SessionProvider,
    adam_id: str,
    source: PlaybackSource = ENHANCED_HLS,
) -> str:
    """Resolve the master HLS playlist URL for ``adam_id`` via ``webPlayback``."""
    source.require()
    if source.name != 'enhanced-hls':
        raise UnsupportedPath('only enhancedHLS is implemented', source=source.name)
    headers = {
        'Authorization': 'Bearer ' + session.developer_token(),
        'media-user-token': session.media_user_token(),
        'Content-Type': 'application/json',
        'Origin': 'https://music.apple.com',
    }
    body = json.dumps({'salableAdamId': str(adam_id)}).encode()
    response = client.post(WEBPLAYBACK_URL, body, headers=headers)
    if response.status != 200:
        raise FpsError('webPlayback request failed', status=response.status)
    payload = response.json()
    data = (payload or {}).get('data') or []
    if not data:
        raise FpsError('webPlayback returned no items', keys=sorted((payload or {}).keys()))
    attributes = data[0].get('attributes') or {}
    hls = attributes.get('hls')
    if hls:
        return hls
    for asset in attributes.get('assets') or []:
        if asset.get('flavor') == '28:ctrp256':
            return asset.get('URL')
    raise FpsError('webPlayback returned neither hls nor a known asset flavor')


def fetch_key(
    client: HttpClient,
    session: SessionProvider,
    *,
    key_uri: str,
    adam_id: str,
    cert_der: bytes,
    config: str | None = None,
) -> tuple:
    """Build an SPC, exchange it at ``FPS_URL``, and return ``(artifact, message, key)``."""
    artifact = spc_mod.build_spc(cert_der, key_uri, int(adam_id), config=config)
    payload = {
        'guid': session.identity().guid,
        'offline': 'true',
        'adamId': str(adam_id),
        'spc': __import__('base64').b64encode(artifact.data).decode('ascii'),
        'keyUri': key_uri,
    }
    body = json.dumps(payload).encode()
    headers = session.signed_headers(body)
    headers.setdefault('Content-Type', 'application/json')
    response = client.post(FPS_URL, body, headers=headers)
    if response.status != 200:
        raise FpsError('fps request failed', status=response.status, url=FPS_URL)
    reply = response.json() or {}
    if reply.get('status') not in (0, None):
        raise FpsError('fps rejected the SPC', status=reply.get('status'), code=reply.get('errorCode'))
    encoded = reply.get('ckc')
    if not encoded:
        raise FpsError('fps reply carried no CKC', keys=sorted(reply.keys()))
    blob = __import__('base64').b64decode(encoded)
    message = ckc_mod.parse_ckc(blob)
    materials = artifact.materials
    key = ckc_mod.unwrap_ckc(
        message,
        r1=materials.r1,
        anti_replay_seed=materials.anti_replay_seed,
        sk=materials.sk,
    )
    return artifact, message, key


def plan_chain(
    url: str,
    *,
    quality: str = 'alac',
    source: str = 'enhanced-hls',
) -> dict:
    """Validate ``url``, ``quality``, and ``source`` and return a dry-run chain plan."""
    library = resolve_playback_source(source)
    if library is None:
        raise UnsupportedPath('unknown playback source', source=source)
    library.require()
    link = parse_link(url)
    return {'link': link.to_dict(), 'quality': quality, 'source': source}
