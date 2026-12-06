from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse

from .errors import LinkError

STORE_HOST = 'music.apple.com'
SUPPORTED_KINDS = ('album', 'song', 'playlist', 'artist', 'music-video')

PATH_RE = re.compile(r'^/([a-zA-Z-]{2,10})?/?([a-z-]+)/(?:[^/]+/)?([A-Za-z0-9._-]+)/?$')


@dataclass(frozen=True)
class StoreLink:
    kind: str
    resource_id: str
    storefront: str | None
    url: str
    track_id: str | None = None

    def to_dict(self) -> dict:
        return {
            'kind': self.kind,
            'id': self.resource_id,
            'storefront': self.storefront,
            'track_id': self.track_id,
            'url': self.url,
        }


def parse_link(url: str) -> StoreLink:
    if not url or not isinstance(url, str):
        raise LinkError('empty link')
    parsed = urlparse(url.strip())
    if parsed.scheme not in ('http', 'https'):
        raise LinkError('link must be http(s)', scheme=parsed.scheme)
    host = (parsed.hostname or '').lower()
    if not (host == STORE_HOST or host.endswith('.' + STORE_HOST)):
        raise LinkError('unsupported host', host=host)
    match = PATH_RE.match(parsed.path)
    if not match:
        raise LinkError('unrecognised store path', path=parsed.path)
    storefront, kind, resource_id = match.group(1), match.group(2), match.group(3)
    if kind not in SUPPORTED_KINDS:
        raise LinkError('unsupported resource kind', kind=kind)
    if kind == 'playlist':
        if not resource_id.startswith('pl.'):
            resource_id = 'pl.' + resource_id
    elif not resource_id.isdigit():
        raise LinkError('resource id must be numeric', id=resource_id)
    track_id = parse_qs(parsed.query).get('i', [None])[0]
    if track_id is not None and not track_id.isdigit():
        raise LinkError('track id must be numeric', track_id=track_id)
    return StoreLink(
        kind=kind,
        resource_id=resource_id,
        storefront=storefront.lower() if storefront else None,
        url=url.strip(),
        track_id=track_id,
    )
