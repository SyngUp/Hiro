"""Device-local key acquisition: wrapper HTTP endpoints as a key source."""
from __future__ import annotations

import base64
import json
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .errors import FpsError


DEFAULT_BASE = 'http://127.0.0.1:12340'


@dataclass(frozen=True)
class DeviceKeys:
    """Playlist URL and unwrapped FairPlay key material returned by a local key wrapper."""

    adam_id: str
    playlist_url: str
    key_uri: str
    content_key: bytes
    device_id: str


class DeviceKeyClient:
    """Talks to a locally running device wrapper over HTTP."""

    def __init__(self, base_url: str = DEFAULT_BASE, *, timeout: float = 120.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path: str, params: dict) -> dict:
        url = self.base_url + path + "?" + urllib.parse.urlencode(params)
        try:
            with urllib.request.urlopen(url, timeout=self.timeout) as response:
                body = response.read()
        except OSError as exc:
            raise FpsError("device key service is unreachable", url=self.base_url, error=str(exc)) from exc
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise FpsError("device key service returned a non-JSON body", length=len(body)) from exc
        if document.get("code") != 0:
            raise FpsError("device key service rejected the request", reply=document.get("msg"))
        return document.get("data") or {}

    def playlist(self, adam_id: str) -> tuple:
        """Fetch the master playlist URL and asset metadata for ``adam_id``."""
        data = self._get("/m3u8", {"adamId": adam_id})
        url = data.get("m3u8") or ""
        if not url:
            raise FpsError("device key service returned no playlist")
        return url, data.get("assets") or []

    def content_key(self, adam_id: str, key_uri: str) -> bytes:
        """Request and base64-decode the content key for ``adam_id`` and ``key_uri``."""
        data = self._get("/key", {"adamId": adam_id, "uri": key_uri})
        encoded = data.get("contentKey") or ""
        if not encoded:
            raise FpsError("device key service returned no contentKey")
        try:
            return base64.b64decode(encoded)
        except ValueError as exc:
            raise FpsError("contentKey is not valid base64") from exc

    def keys_for(self, adam_id: str, key_uri: str) -> DeviceKeys:
        """Fetch playlist, content key, and device ID into a ``DeviceKeys`` bundle."""
        playlist_url, _assets = self.playlist(adam_id)
        content_key = self.content_key(adam_id, key_uri)
        data = self._get("/key", {"adamId": adam_id, "uri": key_uri})
        return DeviceKeys(
            adam_id=adam_id,
            playlist_url=playlist_url,
            key_uri=key_uri,
            content_key=content_key,
            device_id=str(data.get("device_id") or ""),
        )