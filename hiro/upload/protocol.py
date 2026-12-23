"""Cloud-library wire framing and DAAP metadata helpers."""
from __future__ import annotations

import struct
from typing import Any

from ..errors import HiroError


class LibraryError(HiroError):
    """A cloud-library operation or DAAP field is invalid."""

    stage = "upload"


_CONTAINERS = {b"mlog", b"mupd", b"mebp", b"merr", b"adbs", b"mlcl", b"mlit"}


def parse_dmap(data: bytes, depth: int = 0) -> list:
    """Parse DAAP fields and known containers within size and nesting limits."""
    if depth > 24 or len(data) > 16 * 1024 * 1024:
        raise LibraryError("DAAP response exceeds parsing limits")
    result, pos = [], 0
    while pos < len(data):
        if pos + 8 > len(data):
            raise LibraryError("Truncated DAAP field header")
        tag, size = struct.unpack_from(">4sI", data, pos)
        pos += 8
        if pos + size > len(data):
            raise LibraryError("Truncated DAAP field value")
        value = data[pos:pos + size]
        result.append((tag, parse_dmap(value, depth + 1) if tag in _CONTAINERS else value))
        pos += size
    return result


def field(tree: list, tag: str | bytes, default=None):
    """Return the first depth-first tag match, or the supplied default."""
    tag = tag.encode("ascii") if isinstance(tag, str) else tag
    for name, value in tree:
        if name == tag:
            return value
        if isinstance(value, list):
            found = field(value, tag)
            if found is not None:
                return found
    return default


def number(tree: list, tag: str) -> int:
    """Read a required unsigned DAAP integer of one, two, four, or eight bytes."""
    value = field(tree, tag)
    if not isinstance(value, bytes) or len(value) not in (1, 2, 4, 8):
        raise LibraryError("Missing or invalid DAAP numeric field: " + tag)
    return int.from_bytes(value, "big")


def tlv(tag: str, value: bytes) -> bytes:
    """Encode a four-character DAAP tag, payload length, and payload bytes."""
    if len(tag) != 4 or len(value) > 0xFFFFFFFF:
        raise LibraryError("Invalid DAAP field")
    return struct.pack(">4sI", tag.encode("ascii"), len(value)) + value


def integer(tag: str, value: int, width: int = 4) -> bytes:
    """Encode an unsigned DAAP integer using the requested byte width."""
    if type(value) is not int or not 0 <= value < (1 << (width * 8)):
        raise LibraryError("DAAP numeric field out of range: " + tag)
    return tlv(tag, value.to_bytes(width, "big"))


def metadata_item(track: dict[str, Any], cloud_id: int) -> bytes:
    """Encode track metadata and its cloud ID as a DAAP item container."""
    data = integer("miid", cloud_id)
    for tag, key in (("minm", "item-name"), ("asar", "artist-name"), ("asal", "playlist-name"), ("asaa", "album-artist"), ("asfm", "format")):
        data += tlv(tag, str(track.get(key) or "").encode("utf-8"))
    for tag, key, width in (("astm", "duration", 4), ("assz", "size", 4), ("asbr", "bit-rate", 2), ("assr", "sample-rate", 4), ("astn", "track-number", 2), ("astc", "track-count", 2)):
        data += integer(tag, int(track.get(key) or 0), width)
    return tlv("mlit", data + integer("aeMk", 1) + integer("ashp", 1, 1))


def find_item(tree: list, cloud_id: int):
    """Return the first item matching the cloud ID, or None when absent."""
    for tag, value in tree:
        if tag == b"mlit" and isinstance(value, list):
            ident = field(value, "miid")
            if isinstance(ident, bytes) and int.from_bytes(ident, "big") == cloud_id:
                return value
        if isinstance(value, list):
            found = find_item(value, cloud_id)
            if found is not None:
                return found
    return None
