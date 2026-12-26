"""Read and prepare ordinary local audio for upload without modifying its source."""

from __future__ import annotations

import json
import math
import re
import shutil
import struct
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from hiro.errors import ConfigError


@dataclass(frozen=True)
class PreparedAudio:
    """Source and prepared audio paths, upload metadata, and conversion details."""

    source: Path
    path: Path
    metadata: dict[str, Any]
    transcoded: bool
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class _AudioInfo:
    codec: str
    duration_ms: int
    sample_rate: int
    bit_rate: int
    tags: dict[str, Any]


class _InvalidAudio(ValueError):
    pass


_MP4_SUFFIXES = {'.m4a', '.mp4', '.m4b', '.alac'}
_OTHER_SUFFIXES = {'.mp3', '.flac', '.wav', '.wave', '.aac'}
_MAX_MOOV_SIZE = 32 * 1024 * 1024


def _uint(data: bytes, offset: int, size: int = 4) -> int:
    if offset < 0 or offset + size > len(data):
        raise _InvalidAudio('Truncated audio metadata.')
    return int.from_bytes(data[offset:offset + size], 'big')


def _boxes(data: bytes) -> Iterator[tuple[bytes, bytes]]:
    offset = 0
    count = 0
    while offset < len(data):
        count += 1
        if count > 100_000 or len(data) - offset < 8:
            raise _InvalidAudio('Invalid MP4 box structure.')
        size = _uint(data, offset)
        kind = data[offset + 4:offset + 8]
        header = 8
        if size == 1:
            size = _uint(data, offset + 8, 8)
            header = 16
        elif size == 0:
            size = len(data) - offset
        if size < header or offset + size > len(data):
            raise _InvalidAudio('Invalid MP4 box size.')
        if kind in {b'pssh', b'sinf', b'enca', b'encv', bytes([100, 114, 109, 115])}:
            raise ConfigError('Protected audio is not supported; supply an unprotected local audio file.')
        yield kind, data[offset + header:offset + size]
        offset += size


def _child(data: bytes, name: bytes) -> bytes | None:
    result = None
    for kind, payload in _boxes(data):
        if kind == name:
            if result is not None:
                raise _InvalidAudio('Duplicate MP4 metadata box.')
            result = payload
    return result


def _clock(data: bytes) -> tuple[int, int]:
    if not data:
        raise _InvalidAudio('Missing audio timing information.')
    if data[0] == 0:
        return _uint(data, 12), _uint(data, 16)
    if data[0] == 1:
        return _uint(data, 20), _uint(data, 24, 8)
    raise _InvalidAudio('Unsupported MP4 timing version.')


def _descriptors(data: bytes) -> Iterator[tuple[int, bytes]]:
    offset = 0
    while offset < len(data):
        kind = data[offset]
        offset += 1
        size = 0
        for _ in range(4):
            if offset >= len(data):
                raise _InvalidAudio('Truncated audio codec descriptor.')
            value = data[offset]
            offset += 1
            size = (size << 7) | (value & 0x7f)
            if not value & 0x80:
                break
        else:
            raise _InvalidAudio('Invalid audio codec descriptor length.')
        if offset + size > len(data):
            raise _InvalidAudio('Truncated audio codec descriptor.')
        yield kind, data[offset:offset + size]
        offset += size


def _aac_config(config: bytes) -> tuple[bool, int]:
    position = 0

    def bits(count: int) -> int:
        nonlocal position
        if position + count > len(config) * 8:
            raise _InvalidAudio('Truncated AAC configuration.')
        value = int.from_bytes(config, 'big') >> (len(config) * 8 - position - count)
        position += count
        return value & ((1 << count) - 1)

    def frequency() -> int:
        index = bits(4)
        rates = (96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350)
        if index == 15:
            return bits(24)
        return rates[index] if index < len(rates) else 0

    audio_type = bits(5)
    if audio_type == 31:
        audio_type = 32 + bits(6)
    rate = frequency()
    bits(4)
    if audio_type in {5, 29}:
        rate = frequency()
        audio_type = bits(5)
    return audio_type in {1, 2, 3, 4, 6, 17, 19, 20, 21, 22, 23, 39}, rate


def _aac_descriptor(esds: bytes) -> tuple[bool, int, int]:
    def decoder(data: bytes, depth: int = 0) -> tuple[bool, int, int]:
        if depth > 3:
            raise _InvalidAudio('Invalid audio codec descriptor nesting.')
        for kind, payload in _descriptors(data):
            if kind == 3:
                if len(payload) < 3:
                    raise _InvalidAudio('Truncated audio stream descriptor.')
                flags = payload[2]
                start = 3 + (2 if flags & 0x80 else 0)
                if flags & 0x40:
                    start += 1 + _uint(payload, start, 1)
                if flags & 0x20:
                    start += 2
                if start > len(payload):
                    raise _InvalidAudio('Truncated audio stream descriptor.')
                return decoder(payload[start:], depth + 1)
            if kind == 4:
                if len(payload) < 13:
                    raise _InvalidAudio('Truncated audio decoder descriptor.')
                object_type = payload[0]
                bit_rate = _uint(payload, 9)
                if object_type in {0x66, 0x67, 0x68}:
                    return True, bit_rate, 0
                if object_type == 0x40:
                    for subkind, config in _descriptors(payload[13:]):
                        if subkind == 5 and config:
                            is_aac, sample_rate = _aac_config(config)
                            return is_aac, bit_rate, sample_rate
                return False, bit_rate, 0
        return False, 0, 0

    if len(esds) < 4:
        raise _InvalidAudio('Missing AAC decoder information.')
    return decoder(esds[4:])


def _mp4_tags(moov: bytes) -> dict[str, Any]:
    tags: dict[str, Any] = {}
    udta = _child(moov, b'udta')
    meta = _child(udta, b'meta') if udta is not None else _child(moov, b'meta')
    if meta is None or len(meta) < 4:
        return tags
    ilst = _child(meta[4:], b'ilst')
    if ilst is None:
        return tags
    names = {b'\xa9nam': 'title', b'\xa9ART': 'artist', b'\xa9alb': 'album', b'aART': 'album_artist', b'\xa9day': 'year'}
    for kind, item in _boxes(ilst):
        if kind not in names and kind not in {b'trkn', b'pgap'}:
            continue
        value = _child(item, b'data')
        if value is None or len(value) < 8:
            continue
        raw = value[8:]
        if kind in names:
            encoding = 'utf-16-be' if _uint(value, 0) & 0xffffff == 2 else 'utf-8'
            tags[names[kind]] = raw.decode(encoding, errors='replace').strip('\x00 ')
        elif kind == b'trkn' and len(raw) >= 6:
            tags['track_number'] = _uint(raw, 2, 2)
            tags['track_count'] = _uint(raw, 4, 2)
        elif kind == b'pgap':
            tags['gapless'] = bool(int.from_bytes(raw, 'big'))
    return tags


def _probe_mp4(source: Path) -> _AudioInfo:
    total = source.stat().st_size
    moov = None
    has_ftyp = False
    media_bytes = 0
    with source.open('rb') as stream:
        offset = 0
        count = 0
        while offset < total:
            count += 1
            if count > 100_000:
                raise _InvalidAudio('Too many MP4 boxes.')
            stream.seek(offset)
            header = stream.read(8)
            if len(header) != 8:
                raise _InvalidAudio('Truncated MP4 header.')
            size, kind = struct.unpack('>I4s', header)
            header_size = 8
            if size == 1:
                extended = stream.read(8)
                if len(extended) != 8:
                    raise _InvalidAudio('Truncated MP4 header.')
                size = int.from_bytes(extended, 'big')
                header_size = 16
            elif size == 0:
                size = total - offset
            if size < header_size or offset + size > total:
                raise _InvalidAudio('Invalid MP4 box size.')
            if kind in {b'pssh', b'sinf'}:
                raise ConfigError('Protected audio is not supported; supply an unprotected local audio file.')
            if kind == b'ftyp':
                has_ftyp = True
            if kind == b'mdat':
                media_bytes += size - header_size
            if kind == b'moov':
                if moov is not None or size - header_size > _MAX_MOOV_SIZE:
                    raise _InvalidAudio('Unsupported MP4 metadata size or structure.')
                moov = stream.read(size - header_size)
                if len(moov) != size - header_size:
                    raise _InvalidAudio('Truncated MP4 metadata.')
            offset += size
    if moov is None or not has_ftyp or media_bytes <= 0:
        raise _InvalidAudio('A valid MP4 audio container is required.')
    movie_header = _child(moov, b'mvhd')
    movie_scale = _clock(movie_header)[0] if movie_header is not None else 0
    tracks = []
    for kind, track in _boxes(moov):
        if kind != b'trak':
            continue
        mdia = _child(track, b'mdia')
        if mdia is None:
            raise _InvalidAudio('Missing MP4 track metadata.')
        handler = _child(mdia, b'hdlr')
        if handler is None or len(handler) < 12:
            raise _InvalidAudio('Missing MP4 track type.')
        if handler[8:12] != b'soun':
            raise ConfigError('Only audio-only files are supported; remove video and other media tracks first.')
        mdhd = _child(mdia, b'mdhd')
        scale, duration = _clock(mdhd or b'')
        if scale <= 0 or duration <= 0 or duration in {0xffffffff, 0xffffffffffffffff}:
            raise _InvalidAudio('Audio duration must be positive.')
        duration_ms = round(duration * 1000 / scale)
        edts = _child(track, b'edts')
        elst = _child(edts, b'elst') if edts is not None else None
        if elst is not None and movie_scale > 0:
            version = _uint(elst, 0, 1)
            if version not in {0, 1}:
                raise _InvalidAudio('Unsupported MP4 edit list version.')
            entry_size = 20 if version else 12
            entries = _uint(elst, 4)
            if 8 + entries * entry_size > len(elst):
                raise _InvalidAudio('Truncated MP4 edit list.')
            edited = sum(_uint(elst, 8 + i * entry_size, 8 if version else 4) for i in range(entries))
            if entries:
                duration_ms = round(edited * 1000 / movie_scale)
        minf = _child(mdia, b'minf')
        stbl = _child(minf, b'stbl') if minf is not None else None
        stsd = _child(stbl, b'stsd') if stbl is not None else None
        if stsd is None or _uint(stsd, 4) != 1:
            raise _InvalidAudio('Exactly one audio sample description is required.')
        descriptions = list(_boxes(stsd[8:]))
        if len(descriptions) != 1:
            raise _InvalidAudio('Invalid audio sample description.')
        sample_type, entry = descriptions[0]
        version = _uint(entry, 8, 2)
        if version not in {0, 1}:
            raise _InvalidAudio('Unsupported MP4 audio sample entry version.')
        sample_rate = _uint(entry, 24) >> 16
        children = entry[44 if version else 28:]
        esds = _child(children, b'esds')
        codec = sample_type.decode('ascii', errors='replace')
        bit_rate = 0
        if sample_type == b'mp4a' and esds is not None:
            is_aac, bit_rate, config_rate = _aac_descriptor(esds)
            codec = 'aac' if is_aac else codec
            if is_aac and config_rate:
                sample_rate = config_rate
        if sample_type == b'alac':
            config = _child(children, b'alac')
            if config is not None:
                sample_rate = _uint(config, 24)
        stsz = _child(stbl, b'stsz') if stbl is not None else None
        if stsz is None:
            raise _InvalidAudio('Non-fragmented audio sample sizes are required.')
        if stsz is not None:
            sample_size, samples = _uint(stsz, 4), _uint(stsz, 8)
            if samples <= 0:
                raise _InvalidAudio('Audio must contain at least one media sample.')
            if sample_size:
                audio_bytes = sample_size * samples
            else:
                if 12 + samples * 4 > len(stsz):
                    raise _InvalidAudio('Truncated audio sample sizes.')
                audio_bytes = sum(value[0] for value in struct.iter_unpack('>I', stsz[12:12 + samples * 4]))
            if audio_bytes <= 0 or audio_bytes > media_bytes:
                raise _InvalidAudio('Audio sample sizes do not match the media data.')
            bit_rate = round(audio_bytes * 8 * scale / duration)
        tracks.append(_AudioInfo(codec, duration_ms, sample_rate, round(bit_rate / 1000), _mp4_tags(moov)))
    if len(tracks) != 1:
        raise ConfigError('Exactly one audio track is required for upload.')
    return tracks[0]


def _positive_number(value: Any) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0
    return result if math.isfinite(result) and result > 0 else 0


def _probe_other(source: Path) -> _AudioInfo:
    executable = shutil.which('ffprobe')
    if executable is None:
        raise ConfigError('ffprobe is required to inspect this audio format; install ffmpeg or supply AAC M4A.')
    try:
        result = subprocess.run(
            [executable, '-v', 'error', '-protocol_whitelist', 'file,pipe', '-show_streams', '-show_format', '-of', 'json', str(source)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False, timeout=60,
        )
        if result.returncode:
            raise _InvalidAudio('Audio inspection failed; verify the source format.')
        data = json.loads(result.stdout)
        streams = data.get('streams', [])
        if not isinstance(streams, list):
            raise _InvalidAudio('Invalid audio inspection result.')
        for stream in streams:
            if stream.get('codec_tag_string') in {'enca', 'encv', bytes([100, 114, 109, 115]).decode('ascii')}:
                raise ConfigError('Protected audio is not supported; supply an unprotected local audio file.')
            if stream.get('codec_type') != 'audio' and not (stream.get('disposition') or {}).get('attached_pic'):
                raise ConfigError('Only audio-only files are supported; remove video and other media tracks first.')
        audio = [stream for stream in streams if stream.get('codec_type') == 'audio']
        if len(audio) != 1:
            raise ConfigError('Exactly one audio track is required for upload.')
        stream = audio[0]
        container = data.get('format') or {}
        raw_tags = {str(k).lower(): v for k, v in {**(container.get('tags') or {}), **(stream.get('tags') or {})}.items()}
        number, _, count = str(raw_tags.get('track', '')).partition('/')
        tags: dict[str, Any] = {key: raw_tags[key] for key in ('title', 'artist', 'album') if key in raw_tags}
        tags.update(album_artist=raw_tags.get('album_artist', raw_tags.get('albumartist', '')), year=raw_tags.get('date', raw_tags.get('year')), track_number=number, track_count=count)
        return _AudioInfo(
            str(stream.get('codec_name', '')),
            round(_positive_number(stream.get('duration') or container.get('duration')) * 1000),
            round(_positive_number(stream.get('sample_rate'))),
            round(_positive_number(stream.get('bit_rate') or container.get('bit_rate')) / 1000), tags,
        )
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
        raise ConfigError('Audio inspection failed; verify the source and ffprobe installation.') from None


def _probe(source: Path) -> _AudioInfo:
    try:
        with source.open('rb') as stream:
            signature = stream.read(8)[4:8]
        is_mp4 = source.suffix.lower() in _MP4_SUFFIXES or signature in {b'ftyp', b'moov', b'mdat', b'free', b'wide', b'skip'}
        info = _probe_mp4(source) if is_mp4 else _probe_other(source)
        if info.duration_ms <= 0 or info.sample_rate <= 0 or source.stat().st_size <= 0:
            raise _InvalidAudio('Audio duration, sample rate, and file size must be positive.')
        return info
    except (OSError, ValueError, OverflowError):
        raise ConfigError('Invalid audio metadata; duration, sample rate, and file size must be positive and readable.') from None


def _track_value(value: Any, *, explicit: bool = False) -> int:
    if value in (None, ''):
        return 0
    if isinstance(value, bool) or not re.fullmatch(r'[0-9]+', str(value)):
        if explicit:
            raise ConfigError('Track number and track count must be non-negative integers.')
        return 0
    return int(value)


def validate_upload_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """Validate final declarations before dry runs or any cloud side effects."""
    result = dict(metadata)
    for key in ('item-name', 'artist-name', 'playlist-name', 'album-artist'):
        value = result.get(key, '')
        if not isinstance(value, str) or any(ord(char) < 32 for char in value):
            raise ConfigError('Upload metadata field must be text without control characters', field=key)
        result[key] = value.strip()
    if not result['item-name']:
        raise ConfigError('Upload title must not be empty', field='item-name')
    for key, width, minimum in (('duration', 4, 1), ('size', 4, 1), ('sample-rate', 4, 1),
                                ('bit-rate', 2, 0), ('track-number', 2, 0), ('track-count', 2, 0),
                                ('audio-codec', 4, 0), ('audio-codec-sub-type', 4, 0)):
        value = result.get(key, 0)
        if type(value) is not int or not minimum <= value < (1 << (width * 8)):
            raise ConfigError('Upload metadata numeric field is out of range', field=key)
        result[key] = value
    if result['track-count'] and result['track-number'] > result['track-count']:
        raise ConfigError('Track number must not exceed track count', field='track-number')
    if 'year' in result and (type(result['year']) is not int or not 1000 <= result['year'] <= 9999):
        raise ConfigError('Year must be a four-digit positive year', field='year')
    return result


def _metadata(source: Path, path: Path, info: _AudioInfo, tags: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    def text(key: str, default: str = '') -> str:
        value = overrides[key] if overrides[key] is not None else tags.get(key)
        if value is None:
            return default
        if not isinstance(value, str):
            raise ConfigError('Title, artist, album, and album artist must be text.')
        return value.strip() if overrides[key] is not None else (value.strip() or default)

    track_number = _track_value(overrides['track_number'] if overrides['track_number'] is not None else tags.get('track_number'), explicit=overrides['track_number'] is not None)
    track_count = _track_value(overrides['track_count'] if overrides['track_count'] is not None else tags.get('track_count'), explicit=overrides['track_count'] is not None)
    if track_count and track_number > track_count:
        raise ConfigError('Track number must not exceed track count.')
    try:
        size = path.stat().st_size
    except OSError:
        raise ConfigError('Audio output is no longer readable.') from None
    metadata: dict[str, Any] = {
        'item-name': text('title', source.stem), 'artist-name': text('artist'),
        'playlist-name': text('album'), 'album-artist': text('album_artist'),
        'filename': source.stem + '.m4a', 'format': 'm4a', 'size': size,
        'duration': info.duration_ms, 'sample-rate': info.sample_rate,
        'bit-rate': info.bit_rate or max(1, round(size * 8 / info.duration_ms)),
        'audio-codec': 0x6d703461, 'audio-codec-sub-type': 0,
        'track-number': track_number, 'track-count': track_count,
        'part-of-gapless-album': bool(tags.get('gapless', False)),
    }
    raw_year = overrides['year'] if overrides['year'] is not None else tags.get('year')
    match = re.match(r'^([0-9]{4})(?:[^0-9]|$)', str(raw_year)) if raw_year is not None else None
    if overrides['year'] is not None and (not re.fullmatch(r'[0-9]{4}', str(raw_year)) or match is None or not 1 <= int(match[1]) <= 9999):
        raise ConfigError('Year must be a four-digit positive year.')
    if match is not None and int(match[1]) > 0:
        metadata['year'] = int(match[1])
    return validate_upload_metadata(metadata)


def _convert(source: Path, destination: Path, bitrate: int) -> None:
    executable = shutil.which('ffmpeg')
    if executable is None:
        raise ConfigError('ffmpeg is required for AAC conversion; install it or supply AAC M4A.')
    try:
        result = subprocess.run(
            [executable, '-nostdin', '-hide_banner', '-loglevel', 'error', '-n',
             '-protocol_whitelist', 'file,pipe', '-i', str(source), '-map', '0:a:0',
             '-vn', '-sn', '-dn', '-c:a', 'aac', '-b:a', f'{bitrate}k',
             '-map_metadata', '-1', '-movflags', '+faststart', '-f', 'mp4', str(destination)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            check=False, timeout=1800,
        )
        if result.returncode or not destination.is_file() or destination.stat().st_size <= 0:
            raise ConfigError('Audio conversion failed; verify that ffmpeg supports the source.')
    except (OSError, subprocess.SubprocessError):
        raise ConfigError('Audio conversion failed; verify the ffmpeg installation and source format.') from None


@contextmanager
def prepare_audio(
    source: Path, *, title: str | None = None, artist: str | None = None,
    album: str | None = None, album_artist: str | None = None,
    track_number: int | None = None, track_count: int | None = None,
    year: int | None = None, transcode: str = 'auto', bitrate: int = 256,
) -> Iterator[PreparedAudio]:
    """Yield validated AAC M4A and upload declarations; remove converted output on exit.

    Duration is in milliseconds and bit rate is in kbps. Album artist uses the
    declaration key ``album-artist``. Overrides affect declarations only, never
    source tags. Non-MP4 inputs need ffprobe; conversion also needs ffmpeg.
    """
    if not isinstance(transcode, str) or transcode not in {'auto', 'always', 'never'}:
        raise ConfigError('Transcode mode must be auto, always, or never.')
    if isinstance(bitrate, bool) or not isinstance(bitrate, int) or not 8 <= bitrate <= 512:
        raise ConfigError('AAC bitrate must be an integer between 8 and 512 kbps.')
    try:
        source = Path(source).expanduser().resolve(strict=True)
        if not source.is_file() or source.stat().st_size <= 0:
            raise OSError
    except (OSError, ValueError, TypeError, RuntimeError):
        raise ConfigError('Source must be an existing, non-empty local audio file.') from None
    suffix = source.suffix.lower()
    if suffix == '.m4p':
        raise ConfigError('Protected M4P audio is not supported; supply an unprotected local audio file.')
    if suffix not in _MP4_SUFFIXES | _OTHER_SUFFIXES:
        raise ConfigError('Unsupported audio format; supply AAC M4A, MP3, FLAC, WAV, ALAC, or AAC.')
    if transcode == 'never' and suffix not in _MP4_SUFFIXES:
        raise ConfigError('This format requires AAC M4A conversion; use transcode=auto or always.')
    info = _probe(source)
    direct = suffix in _MP4_SUFFIXES and info.codec == 'aac'
    if not direct and transcode == 'never':
        raise ConfigError('Only unprotected AAC M4A supports transcode=never; use auto or always.')
    overrides = dict(title=title, artist=artist, album=album, album_artist=album_artist, track_number=track_number, track_count=track_count, year=year)
    if direct and transcode != 'always':
        yield PreparedAudio(source, source, _metadata(source, source, info, info.tags, overrides), False)
        return
    try:
        temporary = tempfile.TemporaryDirectory(prefix='hiro-audio-')
    except OSError:
        raise ConfigError('Temporary audio output could not be created.') from None
    try:
        output = Path(temporary.name) / 'prepared.m4a'
        _convert(source, output, bitrate)
        converted = _probe(output)
        if converted.codec != 'aac':
            raise ConfigError('Audio conversion did not produce valid AAC M4A.')
        metadata = _metadata(source, output, converted, info.tags, overrides)
        yield PreparedAudio(source, output, metadata, True)
    finally:
        try:
            temporary.cleanup()
        except OSError:
            raise ConfigError('Temporary audio output could not be cleaned up.') from None
