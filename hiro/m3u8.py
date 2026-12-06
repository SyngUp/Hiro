"""HLS master and media playlist parsing and variant selection helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .errors import PlaylistError

ATTR_RE = re.compile(r'([A-Z0-9-]+)=("[^"]*"|[^,]*)')

QUALITIES = ('alac', 'hi-res', 'atmos', 'ac3', 'aac', 'auto')


def _attrs(line: str, tag: str) -> dict:
    body = line[len(tag) + 1:]
    out = {}
    for key, value in ATTR_RE.findall(body):
        out[key.strip()] = value.strip().strip('\"')
    return out


@dataclass(frozen=True)
class Variant:
    """Single stream variant entry parsed from an ``#EXT-X-STREAM-INF`` tag."""

    uri: str
    bandwidth: int
    codecs: str
    audio: str
    resolution: str = ''

    @property
    def is_alac(self) -> bool:
        """Return ``True`` if the variant uses the ALAC codec."""
        return 'alac' in self.codecs

    @property
    def sample_rate(self) -> int:
        """Parse the audio sample rate in Hz from ``audio``, or return ``0``."""
        parts = self.audio.split('-')
        for part in reversed(parts):
            if part.isdigit() and int(part) in (44100, 48000, 88200, 96000, 176400, 192000):
                return int(part)
        return 0

    @property
    def bit_depth(self) -> int:
        """Parse the audio bit depth from ``audio``, or return ``0``."""
        parts = self.audio.split('-')
        for part in reversed(parts):
            if part.isdigit() and int(part) in (16, 24, 32):
                return int(part)
        return 0

    @property
    def is_hi_res(self) -> bool:
        """Return ``True`` for ALAC variants with sample rate above 48 kHz."""
        return self.is_alac and self.sample_rate > 48000

    @property
    def is_atmos(self) -> bool:
        """Return ``True`` if the variant carries Dolby Atmos (``ec-3``) audio."""
        return 'ec-3' in self.codecs and 'atmos' in self.audio.lower()

    @property
    def is_ac3(self) -> bool:
        """Return ``True`` if the variant uses the AC-3 codec."""
        return 'ac-3' in self.codecs

    @property
    def is_aac(self) -> bool:
        """Return ``True`` if the variant uses an AAC (``mp4a``) codec."""
        return 'mp4a' in self.codecs

    def describe(self) -> str:
        """Return a human-readable summary string for this stream variant."""
        bits = [self.audio or self.codecs, str(self.bandwidth)]
        if self.resolution:
            bits.append(self.resolution)
        return ' | '.join(bits)


@dataclass(frozen=True)
class KeyInfo:
    """Encryption key metadata parsed from an ``#EXT-X-KEY`` tag."""

    method: str
    uri: str
    iv: str = ''
    keyformat: str = ''

    @property
    def is_skd(self) -> bool:
        """Return ``True`` when the key URI uses the ``skd://`` scheme."""
        return self.uri.lower().startswith('skd://')


@dataclass(frozen=True)
class MediaPlaylist:
    """Parsed HLS media playlist containing segments, init map, and key descriptors."""

    segments: tuple
    key: KeyInfo | None
    map_uri: str = ''
    map_range: str = ''
    parts: tuple = ()

    def key_for(self, index: int) -> KeyInfo | None:
        """Return the ``KeyInfo`` active for segment ``index``, or ``None`` if clear."""
        # A playlist may switch keys between segments, so the key is a per-segment
        # property; the flat field only reports the last one seen.
        if index < len(self.parts):
            return self.parts[index].key
        return self.key


@dataclass(frozen=True)
class MasterPlaylist:
    """Parsed HLS master playlist holding available stream variants."""

    variants: tuple = field(default_factory=tuple)

    def by_quality(self, quality: str, *, alac_max: int = 192000, atmos_max: int = 16) -> Variant | None:
        """Select the best matching ``Variant`` for ``quality`` within ceiling limits."""
        if quality not in QUALITIES:
            raise PlaylistError('unknown quality', quality=quality)
        if quality == 'auto':
            for candidate in ('hi-res', 'alac', 'atmos', 'ac3', 'aac'):
                chosen = self.by_quality(candidate, alac_max=alac_max, atmos_max=atmos_max)
                if chosen is not None:
                    return chosen
            return None
        if quality in ('alac', 'hi-res'):
            candidates = [v for v in self.variants if v.is_alac and v.sample_rate <= alac_max]
            if quality == 'hi-res':
                candidates = [v for v in candidates if v.is_hi_res]
            if not candidates:
                return None
            return max(candidates, key=lambda v: (v.sample_rate, v.bit_depth, v.bandwidth))
        if quality == 'atmos':
            candidates = [v for v in self.variants if v.is_atmos]
            if not candidates:
                return None
            return max(candidates, key=lambda v: v.bandwidth)
        if quality == 'ac3':
            candidates = [v for v in self.variants if v.is_ac3]
            if not candidates:
                return None
            return max(candidates, key=lambda v: v.bandwidth)
        candidates = [v for v in self.variants if v.is_aac]
        if not candidates:
            return None
        return max(candidates, key=lambda v: v.bandwidth)


def is_master(text: str) -> bool:
    """Return ``True`` if ``text`` appears to be an HLS master playlist."""
    return '#EXT-X-STREAM-INF' in text


def parse_master(text: str, base_url: str = '') -> MasterPlaylist:
    """Parse an HLS master playlist into a ``MasterPlaylist`` of ``Variant`` entries."""
    variants = []
    pending = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#EXT-X-STREAM-INF:'):
            pending = _attrs(line, '#EXT-X-STREAM-INF')
            continue
        if line.startswith('#'):
            continue
        if pending is not None:
            variants.append(
                Variant(
                    uri=line,
                    bandwidth=int(pending.get('BANDWIDTH', '0') or 0),
                    codecs=pending.get('CODECS', ''),
                    audio=pending.get('AUDIO', ''),
                    resolution=pending.get('RESOLUTION', ''),
                )
            )
            pending = None
    if not variants:
        raise PlaylistError('master playlist has no variants')
    return MasterPlaylist(variants=tuple(variants))


@dataclass(frozen=True)
class MediaPart:
    """Single media segment reference with optional byte range and active ``KeyInfo``."""

    uri: str
    key: 'KeyInfo | None' = None
    offset: int = -1
    length: int = -1

    @property
    def ranged(self) -> bool:
        """Return ``True`` if this media part carries an explicit byte range."""
        return self.offset >= 0 and self.length > 0


def parse_range(value: str):
    """Parse an ``EXT-X-BYTERANGE`` string into ``(offset, length)`` or ``None``."""
    # EXT-X-BYTERANGE is '<length>[@<offset>]'; the offset is relative to the
    # previous sub-range of the same URI when it is omitted.
    if not value:
        return None
    text = value.strip().strip('\"')
    length, _, start = text.partition('@')
    try:
        return (int(start) if start else 0), int(length)
    except ValueError:
        return None


def parse_media(text: str) -> MediaPlaylist:
    """Parse an HLS media playlist into segments, parts, init map, and key info."""
    segments = []
    parts = []
    key = None
    map_uri = ''
    map_range = ''
    pending_range = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#EXT-X-KEY:'):
            attrs = _attrs(line, '#EXT-X-KEY')
            method = attrs.get('METHOD', 'NONE')
            if method != 'NONE':
                key = KeyInfo(
                    method=method,
                    uri=attrs.get('URI', ''),
                    iv=attrs.get('IV', ''),
                    keyformat=attrs.get('KEYFORMAT', ''),
                )
            else:
                # METHOD=NONE ends the protection range: later segments are clear.
                key = None
            continue
        if line.startswith('#EXT-X-MAP:'):
            attrs = _attrs(line, '#EXT-X-MAP')
            map_uri = attrs.get('URI', '')
            map_range = attrs.get('BYTERANGE', '')
            continue
        if line.startswith('#EXT-X-BYTERANGE:'):
            pending_range = parse_range(line.split(':', 1)[1])
            continue
        if line.startswith('#'):
            continue
        offset, length = pending_range if pending_range else (-1, -1)
        pending_range = None
        segments.append(line)
        parts.append(MediaPart(uri=line, key=key, offset=offset, length=length))
    if not segments:
        raise PlaylistError('media playlist has no segments')
    return MediaPlaylist(segments=tuple(segments), key=key, map_uri=map_uri,
                         map_range=map_range, parts=tuple(parts))
