from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .errors import ConfigError, LinkError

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


def parse_track_selection(spec: str) -> frozenset[int]:
    """Parse a 1-based track selector like '1,3,5-7' into a set of indices."""
    if not isinstance(spec, str) or not spec.strip():
        raise ConfigError('empty --tracks specification')
    selected: set[int] = set()
    for raw_part in spec.split(','):
        part = raw_part.strip()
        if not part:
            raise ConfigError('invalid --tracks specification', tracks=spec)
        if '-' in part:
            bounds = part.split('-')
            if len(bounds) != 2 or not bounds[0].strip().isdigit() or not bounds[1].strip().isdigit():
                raise ConfigError('invalid --tracks range', part=part, tracks=spec)
            start, end = int(bounds[0].strip()), int(bounds[1].strip())
            if start <= 0 or end < start:
                raise ConfigError('invalid --tracks range', part=part, tracks=spec)
            selected.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise ConfigError('invalid --tracks index', part=part, tracks=spec)
            idx = int(part)
            if idx <= 0:
                raise ConfigError('track indices must be >= 1', part=part, tracks=spec)
            selected.add(idx)
    return frozenset(selected)


def select_tracks(items, spec: str | None) -> list:
    """Filter an ordered sequence of tracks by a 1-based selector string."""
    ordered = list(items)
    if spec is None:
        return ordered
    indices = parse_track_selection(spec)
    selected = [item for idx, item in enumerate(ordered, 1) if idx in indices]
    if not selected:
        raise ConfigError(
            f'--tracks {spec!r} matched no tracks (available: 1-{len(ordered)})',
            tracks=spec,
            total=len(ordered),
        )
    return selected


def read_batch_file(path: str | Path) -> list[str]:
    """Read non-empty, non-comment URLs from a batch manifest file."""
    target = Path(path).expanduser()
    if not target.exists():
        raise ConfigError('batch file not found', path=str(target))
    if target.is_dir():
        raise ConfigError('batch file path is a directory', path=str(target))
    urls: list[str] = []
    for raw in target.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        urls.append(line)
    if not urls:
        raise ConfigError('batch file contains no URLs', path=str(target))
    return urls
