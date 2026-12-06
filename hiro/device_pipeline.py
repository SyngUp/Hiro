"""Device-side playback: wrapper key service + rinha key export + fragment decryption."""
from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .crypto import cbc_decrypt
from .errors import FpsError, MediaError, PlaylistError
from .media import find_path, iter_boxes, strip_protection

DEFAULT_RINHA_DIR = os.environ.get("HIRO_RINHA_DIR", "rinha-release")
DEFAULT_DISTRO = "Debian"


@dataclass(frozen=True)
class KeyPair:
    """One AES-CBC key/IV pair exported by the white-box key extractor."""

    key: bytes
    iv: bytes
    kind: str = ""
    variant: str = ""
    skd_uri: str = ""

    def decrypt(self, sample: bytes) -> bytes:
        """Decrypt whole 16-byte CBC blocks of ``sample``, leaving any trailing bytes intact."""
        # Samples are one CBC chain from the fixed IV; the tail keeps its plaintext
        # bytes because the cipher only covers whole blocks.
        head = len(sample) // 16 * 16
        if not head:
            return sample
        return cbc_decrypt(self.key, self.iv, sample[:head]) + sample[head:]


def parse_key_document(document: dict) -> KeyPair:
    """Validate and decode a hex ``key``/``iv`` dictionary into a ``KeyPair``."""
    try:
        key = bytes.fromhex(str(document["key"]))
        iv = bytes.fromhex(str(document["iv"]))
    except (KeyError, ValueError) as error:
        raise FpsError("key document has no usable key/iv", error=str(error)) from error
    if len(key) != 16 or len(iv) != 16:
        raise FpsError("key document has wrong sizes", key=len(key), iv=len(iv))
    return KeyPair(key=key, iv=iv, kind=str(document.get("kind") or ""),
                   variant=str(document.get("variant") or ""),
                   skd_uri=str(document.get("skd_uri") or ""))


class RinhaRunner:
    """Runs the white-box key extractor inside its own environment."""

    def __init__(self, directory: str = DEFAULT_RINHA_DIR, *, distro: str = DEFAULT_DISTRO,
                 runner=None, python: str = "python3") -> None:
        self.directory = directory
        self.distro = distro
        self.python = python
        if runner is None:
            from .backends.wsl import WslRunner
            runner = WslRunner(distro=distro)
        self.runner = runner

    def _call(self, arguments, stdin_text: str | None = None) -> dict:
        argv = [self.python, "-m", "rinha"] + list(arguments) + ["--json"]
        completed = self.runner.run(argv, stdin_text=stdin_text, cwd=self.directory)
        if completed.returncode != 0:
            raise FpsError("key extractor failed",
                           stderr=(completed.stderr or "").strip()[:200])
        try:
            return json.loads(completed.stdout)
        except ValueError as error:
            raise FpsError("key extractor returned no JSON") from error

    def prefetch(self) -> KeyPair:
        """Prefetch an initial key pair from the key extractor subprocess."""
        return parse_key_document(self._call(["prefetch"]))

    def extract(self, content_key: bytes, device_id: str) -> KeyPair:
        """Extract a content key pair for ``device_id`` from raw CKC bytes."""
        payload = base64.b64encode(content_key).decode("ascii")
        document = self._call(["extract", "-", "-d", str(device_id)], stdin_text=payload)
        return parse_key_document(document)


@dataclass(frozen=True)
class Fragment:
    """One moof+mdat pair split into its sample list."""

    moof: bytes
    mdat_head: bytes
    mdat: bytes
    sizes: tuple
    key_id: int


def _tfhd(version_flags: int, payload: bytes) -> tuple:
    # track_ID, then an optional sample_description_index that selects the key.
    position = 4
    track_id = int.from_bytes(payload[position:position + 4], "big")
    position += 4
    flags = version_flags & 0xFFFFFF
    key_id = 1
    if flags & 0x01:
        position += 8
    if flags & 0x02:
        key_id = int.from_bytes(payload[position:position + 4], "big")
        position += 4
    return track_id, key_id


def _trun_sizes(version_flags: int, payload: bytes) -> tuple:
    flags = version_flags & 0xFFFFFF
    count = int.from_bytes(payload[4:8], "big")
    position = 8
    if flags & 0x01:
        position += 4
    if flags & 0x04:
        position += 4
    sizes = []
    for _ in range(count):
        if flags & 0x100:
            position += 4
        size = int.from_bytes(payload[position:position + 4], "big")
        position += 4
        if flags & 0x400:
            position += 4
        sizes.append(size)
    return tuple(sizes)


def plan_fragment(segment: bytes) -> Fragment:
    """Reads the moof of one media segment: sample sizes and the key selector."""
    moof = b""
    for box in iter_boxes(segment):
        if box.type == "moof":
            moof = segment[box.start:box.end]
            break
    if not moof:
        raise MediaError("segment has no moof")
    mdat_offset = None
    mdat_head = b""
    for box in iter_boxes(segment):
        if box.type == "mdat":
            mdat_offset = box.payload_start
            mdat_head = segment[box.start:box.payload_start]
            break
    if mdat_offset is None:
        raise MediaError("segment has no mdat")
    trafs = find_path(moof, ["moof", "traf"])
    for start, end in trafs:
        key_id = 1
        sizes = ()
        for box in iter_boxes(moof, start, end):
            payload = moof[box.payload_start:box.end]
            if len(payload) < 8:
                continue
            version_flags = int.from_bytes(payload[:4], "big")
            if box.type == "tfhd":
                _track, key_id = _tfhd(version_flags, payload)
            elif box.type == "trun":
                sizes = _trun_sizes(version_flags, payload)
        if sizes:
            body = segment[mdat_offset:]
            total = sum(sizes)
            return Fragment(moof=moof, mdat_head=mdat_head, mdat=body[:total],
                            sizes=sizes, key_id=key_id)
    raise MediaError("segment has no trun")


def decrypt_fragment(fragment: Fragment, keys) -> bytes:
    """Decrypt all media samples in ``fragment`` using the matching ``KeyPair``."""
    pair = keys.get(fragment.key_id) if isinstance(keys, dict) else None
    if pair is None:
        raise MediaError("no key for sample description index", index=fragment.key_id)
    out = bytearray()
    cursor = 0
    for size in fragment.sizes:
        sample = fragment.mdat[cursor:cursor + size]
        cursor += size
        out += pair.decrypt(sample)
    return bytes(out)


def write_plaintext_fragments(path, init: bytes, segments, keys) -> Path:
    """Writes a playable file: unencrypted init plus decrypted fragments."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("wb") as handle:
        handle.write(strip_protection(init))
        for segment in segments:
            fragment = plan_fragment(segment)
            handle.write(fragment.moof)
            handle.write(fragment.mdat_head)
            handle.write(decrypt_fragment(fragment, keys))
    return target


def key_index_for(uris) -> dict:
    """Maps the SAMPLE-AES key URIs of a playlist to their sample description index."""
    index = {}
    for position, uri in enumerate(uris, 1):
        if uri and uri not in index:
            index[uri] = position
    return index


def keys_by_index(pairs: dict, uris) -> dict:
    """Resolves playlist key URIs to exported pairs, keyed by description index."""
    order = key_index_for(uris)
    resolved = {}
    for uri, pair in pairs.items():
        position = order.get(uri)
        if position is not None:
            resolved[position] = pair
    return resolved
