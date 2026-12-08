"""Live-radio station discovery, Android-native FPS CKC acquisition, and CMAF stream recording."""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urljoin

from . import ckc as ckc_mod
from . import m3u8 as playlist_mod
from . import spc as spc_mod
from .errors import ConfigError, FpsError, LinkError, MediaError, PlaylistError
from .live import (
    AMP_API_HOST,
    BUNDLE_VERSION,
    DEFAULT_ARTWORK_SIZE,
    KeyMaterial,
    _supports_sign_kwargs,
    format_artwork_url,
    storefront_country_code,
)
from .log import format_bytes, get_logger, sanitize_url
from .media import TrackMetadata, find_path, iter_boxes, parse_tenc_entries, strip_protection
from .media_pipeline import (
    _check_output_target,
    _cleanup_part,
    _commit_part,
    _fetch_range_with_retry,
    decrypt_segment,
    finalize_m4a_file,
    part_path_for,
)
from .urls import parse_link

_log = get_logger("radio")

RADIO_KEY_URI_PREFIX = "skd://linear/"
RADIO_FPS_URL = "https://linear.tv.apple.com/v1/radio/streaming-key-delivery"
AMP_STATION_URL = AMP_API_HOST + "/v1/catalog/%(storefront)s/stations/%(station_id)s"
AMP_PLAY_ASSETS_URL = AMP_API_HOST + "/v1/play/assets"
RADIO_KEY_SYSTEM = "com.apple.fps"
RADIO_DEFAULT_EVENT = "beats1"
# Server returns keyServerUrl + FPS certificate + CMAF playlist only for keyFormat=web;
# all transport headers and license requests still follow the Android native session path.
RADIO_PLAY_KEY_FORMAT = "web"
FPS_KEYFORMAT = "com.apple.streamingkeydelivery"
DEFAULT_RADIO_DURATION = 30.0
MAX_RADIO_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_RADIO_CERT_BYTES = 1024 * 1024


@dataclass(frozen=True)
class StationInfo:
    """Normalized catalog metadata and playback parameters for a live radio station."""

    station_id: str
    name: str
    storefront: str
    is_live: bool
    kind: str
    play_params: dict[str, Any]
    url: str = ""
    provider_name: str = ""
    artwork_url: str = ""
    supported_drms: tuple[str, ...] = ()

    def to_track_metadata(
        self,
        *,
        artwork: bytes | None = None,
        artwork_mime: str = "",
    ) -> TrackMetadata:
        """Convert station metadata into a ``TrackMetadata`` tag payload."""
        return TrackMetadata(
            title=self.name or self.station_id,
            artist=self.provider_name or "Live Radio",
            album=self.name or self.station_id,
            album_artist=self.provider_name or "Live Radio",
            genre="Radio",
            artwork=artwork,
            artwork_mime=artwork_mime,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize station metadata into a JSON-friendly dictionary."""
        return {
            "station_id": self.station_id,
            "name": self.name,
            "storefront": self.storefront,
            "is_live": self.is_live,
            "kind": self.kind,
            "url": self.url,
            "provider_name": self.provider_name,
            "supported_drms": list(self.supported_drms),
        }


@dataclass(frozen=True)
class RadioAsset:
    """Resolved live-radio playback asset containing HLS URL, licence server, and cert URL."""

    hls_url: str
    key_server_url: str
    cert_url: str
    raw: dict[str, Any]


@dataclass(frozen=True)
class RadioMediaSegment:
    """Single CMAF segment entry parsed from a live-radio HLS media playlist."""

    uri: str
    duration: float
    key: playlist_mod.KeyInfo | None
    map_uri: str = ""
    map_range: str = ""
    offset: int = -1
    length: int = -1
    media_sequence: int = 0
    program_date_time: str = ""
    discontinuity: bool = False

    @property
    def ranged(self) -> bool:
        """Return ``True`` if this segment declares an explicit byte range."""
        return self.offset >= 0 and self.length > 0


@dataclass(frozen=True)
class RadioMediaPlaylist:
    """Parsed live-radio HLS media playlist with timing and key-rotation metadata."""

    segments: tuple[RadioMediaSegment, ...]
    target_duration: float
    media_sequence: int
    endlist: bool = False


def is_radio_key_uri(key_uri: str) -> bool:
    """Return ``True`` if ``key_uri`` uses the live-radio ``skd://linear/`` scheme."""
    return isinstance(key_uri, str) and key_uri.startswith(RADIO_KEY_URI_PREFIX)


def normalize_station_id(raw: str) -> tuple[str, str | None]:
    """Normalize a station URL or identifier into ``(station_id, optional_storefront)``."""
    if not isinstance(raw, str) or not raw.strip():
        raise LinkError("station identifier must not be empty")
    text = raw.strip()
    if "://" in text:
        link = parse_link(text)
        if link.kind != "station":
            raise LinkError(
                "expected a station link or station id (e.g. ra.978194965)",
                kind=link.kind,
                id=link.resource_id,
            )
        return link.resource_id, link.storefront
    if text.isdigit():
        return f"ra.{text}", None
    if text.startswith("ra.") and len(text) > 3:
        suffix = text[3:]
        if all(ch.isalnum() or ch in "._-" for ch in suffix):
            return text, None
    raise LinkError("invalid radio station identifier", station=text)


def validate_radio_duration(duration: float) -> float:
    """Validate that a live-radio recording duration in seconds is finite and positive."""
    if isinstance(duration, bool) or not isinstance(duration, (int, float)):
        raise ConfigError("duration must be a positive number of seconds", duration=duration)
    val = float(duration)
    if val <= 0 or val != val or val == float("inf"):
        raise ConfigError("duration must be greater than zero", duration=duration)
    return val


def build_android_amp_headers(
    api_token: str,
    media_user_token: str,
    *,
    user_agent: str = BUNDLE_VERSION,
) -> dict[str, str]:
    """Build Android-native AMP API request headers without browser Origin/Referer headers."""
    if not isinstance(api_token, str) or not api_token.strip():
        raise FpsError("Android AMP apiToken is required for radio requests")
    if not isinstance(media_user_token, str) or not media_user_token.strip():
        raise FpsError("Android Media-User-Token is required for radio requests")
    return {
        "Authorization": "Bearer " + api_token.strip(),
        "Media-User-Token": media_user_token.strip(),
        "User-Agent": (user_agent or BUNDLE_VERSION).strip(),
        "Accept": "application/json",
    }


def _decode_json_body(body: bytes, *, stage_label: str) -> dict[str, Any]:
    if len(body) > MAX_RADIO_RESPONSE_BYTES:
        raise FpsError(
            f"{stage_label} response exceeded size limit",
            bytes=len(body),
            limit=MAX_RADIO_RESPONSE_BYTES,
        )
    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise FpsError(f"{stage_label} returned invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise FpsError(f"{stage_label} returned unexpected JSON root")
    return parsed


def fetch_station_info(
    http,
    station_id: str,
    storefront: str,
    api_token: str,
    media_user_token: str,
    *,
    user_agent: str = BUNDLE_VERSION,
    artwork_size: int = DEFAULT_ARTWORK_SIZE,
) -> StationInfo:
    """Fetch station metadata and ``playParams`` from the AMP catalog API using Android headers."""
    normalized_id, _ = normalize_station_id(station_id)
    sf = storefront_country_code(storefront)
    url = AMP_STATION_URL % {"storefront": sf, "station_id": normalized_id}
    headers = build_android_amp_headers(api_token, media_user_token, user_agent=user_agent)
    response = http(url, b"", headers, "GET")
    if response.status != 200:
        raise PlaylistError(
            f"radio station lookup HTTP {response.status}",
            station_id=normalized_id,
            status=response.status,
        )
    doc = _decode_json_body(response.body, stage_label="radio station")
    data = doc.get("data")
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise PlaylistError("radio station response contained no data", station_id=normalized_id)
    entry = data[0]
    attrs = entry.get("attributes")
    if not isinstance(attrs, dict):
        raise PlaylistError("radio station response missing attributes", station_id=normalized_id)
    play_params = attrs.get("playParams")
    if not isinstance(play_params, dict) or not play_params:
        raise PlaylistError("radio station response missing playParams", station_id=normalized_id)
    raw_art = attrs.get("artwork")
    artwork_obj: dict[str, Any] = raw_art if isinstance(raw_art, dict) else {}
    raw_art_url = str(artwork_obj.get("url") or "")
    art_w = int(artwork_obj.get("width") or 0) if isinstance(artwork_obj.get("width"), int) else 0
    art_h = int(artwork_obj.get("height") or 0) if isinstance(artwork_obj.get("height"), int) else 0
    resolved_art = format_artwork_url(
        raw_art_url,
        size=artwork_size,
        max_width=art_w,
        max_height=art_h,
    ) if raw_art_url else ""
    raw_drms = attrs.get("supportedDrms")
    drms = tuple(str(x) for x in raw_drms if isinstance(x, str)) if isinstance(raw_drms, list) else ()
    return StationInfo(
        station_id=str(entry.get("id") or normalized_id),
        name=str(attrs.get("name") or ""),
        storefront=sf,
        is_live=bool(attrs.get("isLive", False)),
        kind=str(attrs.get("kind") or ""),
        play_params=dict(play_params),
        url=str(attrs.get("url") or ""),
        provider_name=str(attrs.get("stationProviderName") or ""),
        artwork_url=resolved_art,
        supported_drms=drms,
    )


def _encode_play_params(play_params: dict[str, Any], *, key_format: str) -> str:
    items: list[tuple[str, str]] = []
    for key, value in play_params.items():
        if value is None:
            continue
        if isinstance(value, bool):
            items.append((str(key), "true" if value else "false"))
        else:
            items.append((str(key), str(value)))
    if key_format:
        items = [(k, v) for k, v in items if k != "keyFormat"]
        items.append(("keyFormat", key_format))
    return urlencode(items)


def _extract_fps_cert_url(asset: dict[str, Any]) -> str:
    preferred = asset.get("fairPlayKeyCertificateUrl")
    if isinstance(preferred, str) and preferred.strip():
        return preferred.strip()
    for key, value in asset.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        low = key.lower()
        if "cert" in low and ("fairplay" in low or "fps" in low or "skd" in low or low in {"certurl", "certificateurl", "keycertificateurl"}):
            if value.strip().startswith("https://"):
                return value.strip()
    return ""


def fetch_radio_play_asset(
    http,
    play_params: dict[str, Any],
    api_token: str,
    media_user_token: str,
    *,
    user_agent: str = BUNDLE_VERSION,
    key_format: str = RADIO_PLAY_KEY_FORMAT,
    allowed_key_servers: tuple[str, ...] = (RADIO_FPS_URL,),
) -> RadioAsset:
    """Resolve live-radio CMAF HLS URL, validated key server URL, and certificate URL."""
    qs = _encode_play_params(play_params, key_format=key_format)
    url = f"{AMP_PLAY_ASSETS_URL}?{qs}"
    headers = build_android_amp_headers(api_token, media_user_token, user_agent=user_agent)
    response = http(url, b"", headers, "GET")
    if response.status != 200:
        raise PlaylistError(
            f"radio play/assets HTTP {response.status}",
            status=response.status,
        )
    doc = _decode_json_body(response.body, stage_label="radio play/assets")
    results = doc.get("results")
    assets = results.get("assets") if isinstance(results, dict) else doc.get("assets")
    if not isinstance(assets, list) or not assets or not isinstance(assets[0], dict):
        raise PlaylistError("radio play/assets returned no playable assets")
    asset = assets[0]
    hls_url = str(asset.get("url") or asset.get("hlsUrl") or "").strip()
    key_server_url = str(asset.get("keyServerUrl") or "").strip()
    cert_url = _extract_fps_cert_url(asset)
    if not hls_url.startswith("https://"):
        raise PlaylistError("radio play/assets returned no valid HLS URL")
    if not key_server_url or key_server_url not in allowed_key_servers:
        raise FpsError(
            "unsupported radio licence service",
            key_server_url=key_server_url or "-",
        )
    if not cert_url.startswith("https://"):
        raise FpsError("radio play/assets returned no valid FPS certificate URL")
    return RadioAsset(
        hls_url=hls_url,
        key_server_url=key_server_url,
        cert_url=cert_url,
        raw=dict(asset),
    )


def fetch_radio_certificate(
    http,
    cert_url: str,
    *,
    user_agent: str = BUNDLE_VERSION,
) -> bytes:
    """Download and validate the live-radio FPS DER certificate from ``cert_url``."""
    if not isinstance(cert_url, str) or not cert_url.startswith("https://"):
        raise FpsError("radio FPS certificate URL must be https")
    headers = {"User-Agent": (user_agent or BUNDLE_VERSION).strip(), "Accept": "*/*"}
    response = http(cert_url, b"", headers, "GET")
    if response.status != 200:
        raise FpsError(f"radio FPS certificate HTTP {response.status}", status=response.status)
    body = bytes(response.body or b"")
    if not body:
        raise FpsError("radio FPS certificate response was empty")
    if len(body) > MAX_RADIO_CERT_BYTES:
        raise FpsError("radio FPS certificate exceeded size limit", bytes=len(body))
    if body[0] != 0x30:
        raise FpsError("radio FPS certificate is not a valid DER payload")
    return body


def build_radio_fps_payload(
    spc_bytes: bytes,
    key_uri: str,
    *,
    event: str = RADIO_DEFAULT_EVENT,
    key_system: str = RADIO_KEY_SYSTEM,
) -> bytes:
    """Build the JSON request payload for the live-radio ``streaming-key-delivery`` endpoint."""
    if not is_radio_key_uri(key_uri):
        raise FpsError("radio FPS key URI must start with skd://linear/", key_uri=sanitize_url(key_uri))
    if not spc_bytes:
        raise FpsError("SPC payload must not be empty")
    payload = {
        "challenge": base64.b64encode(bytes(spc_bytes)).decode("ascii"),
        "uri": key_uri,
        "key-system": key_system,
        "event": event,
    }
    return json.dumps(payload).encode("utf-8")


def request_radio_ckc(
    store_client,
    session,
    key_uri: str,
    cert_der: bytes,
    *,
    key_server_url: str = RADIO_FPS_URL,
    event: str = RADIO_DEFAULT_EVENT,
    ckc: bytes | str | None = None,
    spc_seed: int | None = None,
    allowed_key_servers: tuple[str, ...] = (RADIO_FPS_URL,),
) -> KeyMaterial:
    """Acquire and unwrap a live-radio FPS content key using Android-native store session headers."""
    if not is_radio_key_uri(key_uri):
        raise FpsError("radio FPS key URI must start with skd://linear/", key_uri=sanitize_url(key_uri))
    if key_server_url not in allowed_key_servers:
        raise FpsError("unsupported radio licence service", key_server_url=key_server_url)
    artifact = spc_mod.build_spc(cert_der, key_uri, 0, seed=spc_seed)
    materials = artifact.materials
    if ckc is not None:
        blob = base64.b64decode(ckc, validate=True) if isinstance(ckc, str) else bytes(ckc)
    else:
        body = build_radio_fps_payload(artifact.data, key_uri, event=event)
        req_headers = {"Content-Type": "application/json", "Accept": "*/*"}
        if _supports_sign_kwargs(store_client):
            response = store_client.request(session, key_server_url, body, "POST", req_headers, sign=False)
        else:
            response = store_client.request(session, key_server_url, body, "POST", req_headers)
        if response.status != 200:
            raise FpsError(f"radio streaming-key-delivery HTTP {response.status}", status=response.status)
        reply = _decode_json_body(response.body, stage_label="radio streaming-key-delivery")
        status_val = reply.get("status")
        if isinstance(status_val, bool) or status_val not in (0, None):
            raise FpsError(
                "radio streaming-key-delivery rejected the SPC",
                status=status_val,
                code=reply.get("errorCode"),
            )
        encoded = reply.get("license") or reply.get("ckc")
        if not isinstance(encoded, str) or not encoded.strip():
            raise FpsError("radio streaming-key-delivery returned no license CKC", keys=sorted(reply.keys()))
        try:
            blob = base64.b64decode(encoded.strip(), validate=True)
        except Exception as exc:
            raise FpsError("radio streaming-key-delivery returned invalid base64 CKC") from exc
    message = ckc_mod.parse_ckc(blob)
    unwrapped = ckc_mod.unwrap_ckc(
        message,
        r1=materials.r1,
        anti_replay_seed=materials.anti_replay_seed,
        sk=materials.sk,
    )
    return KeyMaterial(key=unwrapped.key, iv=unwrapped.iv, key_uri=key_uri, ckc_bytes=blob)


def parse_hex_iv(iv_text: str) -> bytes | None:
    """Parse an HLS ``IV=0x...`` hexadecimal string into a 16-byte IV, or return ``None``."""
    if not isinstance(iv_text, str) or not iv_text.strip():
        return None
    raw = iv_text.strip()
    if raw.lower().startswith("0x"):
        raw = raw[2:]
    if not raw or len(raw) > 32:
        return None
    try:
        padded = raw.zfill(32)
        return bytes.fromhex(padded)
    except ValueError:
        return None


def _is_fps_key_info(info: playlist_mod.KeyInfo) -> bool:
    return (
        info.keyformat.lower() == FPS_KEYFORMAT
        or info.uri.startswith("skd://")
    )


def parse_radio_media_playlist(text: str, base_url: str) -> RadioMediaPlaylist:
    """Parse a live-radio CMAF media playlist with multi-DRM key filtering and segment timing."""
    segments: list[RadioMediaSegment] = []
    target_duration = 10.0
    media_sequence = 0
    endlist = False
    current_key: playlist_mod.KeyInfo | None = None
    key_group_locked_fps = False
    map_uri = ""
    map_range = ""
    pending_duration = 0.0
    pending_range: tuple[int, int] | None = None
    pending_pdt = ""
    pending_discontinuity = False

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#EXT-X-TARGETDURATION:"):
            try:
                target_duration = max(1.0, float(line.split(":", 1)[1].strip()))
            except ValueError:
                pass
            continue
        if line.startswith("#EXT-X-MEDIA-SEQUENCE:"):
            try:
                media_sequence = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
            continue
        if line == "#EXT-X-ENDLIST":
            endlist = True
            continue
        if line == "#EXT-X-DISCONTINUITY":
            pending_discontinuity = True
            continue
        if line.startswith("#EXT-X-PROGRAM-DATE-TIME:"):
            pending_pdt = line.split(":", 1)[1].strip()
            continue
        if line.startswith("#EXTINF:"):
            raw_dur = line.split(":", 1)[1].split(",", 1)[0].strip()
            try:
                pending_duration = max(0.0, float(raw_dur))
            except ValueError:
                pending_duration = 0.0
            continue
        if line.startswith("#EXT-X-KEY:"):
            attrs = playlist_mod._attrs(line, "#EXT-X-KEY")
            method = attrs.get("METHOD", "NONE")
            if method == "NONE":
                current_key = None
                key_group_locked_fps = False
            else:
                candidate = playlist_mod.KeyInfo(
                    method=method,
                    uri=attrs.get("URI", ""),
                    iv=attrs.get("IV", ""),
                    keyformat=attrs.get("KEYFORMAT", ""),
                )
                if _is_fps_key_info(candidate):
                    current_key = candidate
                    key_group_locked_fps = True
                elif not key_group_locked_fps:
                    current_key = candidate
            continue
        if line.startswith("#EXT-X-MAP:"):
            attrs = playlist_mod._attrs(line, "#EXT-X-MAP")
            raw_map = attrs.get("URI", "")
            map_uri = urljoin(base_url, raw_map) if raw_map else ""
            map_range = attrs.get("BYTERANGE", "")
            continue
        if line.startswith("#EXT-X-BYTERANGE:"):
            pending_range = playlist_mod.parse_range(line.split(":", 1)[1])
            continue
        if line.startswith("#"):
            continue
        offset, length = pending_range if pending_range else (-1, -1)
        seg_seq = media_sequence + len(segments)
        segments.append(
            RadioMediaSegment(
                uri=urljoin(base_url, line),
                duration=pending_duration if pending_duration > 0 else target_duration,
                key=current_key,
                map_uri=map_uri,
                map_range=map_range,
                offset=offset,
                length=length,
                media_sequence=seg_seq,
                program_date_time=pending_pdt,
                discontinuity=pending_discontinuity,
            )
        )
        pending_range = None
        pending_duration = 0.0
        pending_pdt = ""
        pending_discontinuity = False
        key_group_locked_fps = False

    if not segments:
        raise PlaylistError("radio media playlist has no segments")
    return RadioMediaPlaylist(
        segments=tuple(segments),
        target_duration=target_duration,
        media_sequence=media_sequence,
        endlist=endlist,
    )


def rebase_fragment_timestamps(
    segment: bytes,
    base_decode_time: int | None,
) -> tuple[bytes, int | None]:
    """Subtract ``base_decode_time`` from ``tfdt`` and ``sidx`` timestamps in one fMP4 segment."""
    buf = bytearray(segment)
    resolved_base = base_decode_time

    for top in iter_boxes(segment):
        if top.type == "moof":
            moof_slice = segment[top.start:top.end]
            for tfdt_start, tfdt_end in find_path(moof_slice, ["moof", "traf", "tfdt"]):
                abs_payload = top.start + tfdt_start
                if tfdt_end - tfdt_start < 8:
                    continue
                version = buf[abs_payload]
                if version == 1 and tfdt_end - tfdt_start >= 12:
                    orig = int.from_bytes(buf[abs_payload + 4:abs_payload + 12], "big")
                    if resolved_base is None:
                        resolved_base = orig
                    rebased = max(0, orig - resolved_base)
                    buf[abs_payload + 4:abs_payload + 12] = rebased.to_bytes(8, "big")
                elif version == 0 and tfdt_end - tfdt_start >= 8:
                    orig = int.from_bytes(buf[abs_payload + 4:abs_payload + 8], "big")
                    if resolved_base is None:
                        resolved_base = orig
                    rebased = max(0, orig - resolved_base)
                    buf[abs_payload + 4:abs_payload + 8] = rebased.to_bytes(4, "big")

    if resolved_base is not None:
        for top in iter_boxes(segment):
            if top.type == "sidx":
                payload_len = top.end - top.payload_start
                if payload_len < 16:
                    continue
                version = buf[top.payload_start]
                ept_off = top.payload_start + 12
                if version == 1 and payload_len >= 20:
                    orig = int.from_bytes(buf[ept_off:ept_off + 8], "big")
                    rebased = max(0, orig - resolved_base)
                    buf[ept_off:ept_off + 8] = rebased.to_bytes(8, "big")
                elif version == 0 and payload_len >= 16:
                    orig = int.from_bytes(buf[ept_off:ept_off + 4], "big")
                    rebased = max(0, orig - resolved_base)
                    buf[ept_off:ept_off + 4] = rebased.to_bytes(4, "big")

    return bytes(buf), resolved_base


def record_radio_stream(
    http,
    store_client,
    session,
    media_playlist_url: str,
    cert_der: bytes,
    out_path: str | Path,
    *,
    duration: float = DEFAULT_RADIO_DURATION,
    key_server_url: str = RADIO_FPS_URL,
    event: str = RADIO_DEFAULT_EVENT,
    headers: dict[str, str] | None = None,
    overwrite: bool = False,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
    rebase_timestamps: bool = True,
    sleep_fn=time.sleep,
    max_polls: int | None = None,
    max_idle_polls: int = 12,
) -> dict[str, Any]:
    """Record and decrypt a live-radio CMAF HLS stream for ``duration`` seconds to ``out_path``."""
    target_duration_req = validate_radio_duration(duration)
    target = Path(out_path)
    _check_output_target(target, overwrite=overwrite)
    target.parent.mkdir(parents=True, exist_ok=True)
    part = part_path_for(target)

    media_headers = dict(headers or {})
    if "Accept" not in media_headers:
        media_headers["Accept"] = "*/*"

    seen_uris: set[str] = set()
    key_cache: dict[str, KeyMaterial] = {}
    used_key_uris: list[str] = []
    init_cache: dict[str, tuple[bytes, dict[int, dict[str, Any]]]] = {}
    key_rotations = 0
    segments_recorded = 0
    recorded_duration = 0.0
    written_bytes = 0
    polls = 0
    idle_polls = 0
    base_decode_time: int | None = None
    init_written = False
    poll_limit = max_polls if max_polls is not None else max(20, int(target_duration_req / 2.0) + 20)

    def _get_init(map_uri: str, map_range: str) -> tuple[bytes, dict[int, dict[str, Any]]]:
        cache_key = f"{map_uri}|{map_range}"
        if cache_key in init_cache:
            return init_cache[cache_key]
        if not map_uri:
            raise MediaError("radio CMAF stream requires an EXT-X-MAP init segment")
        br = playlist_mod.parse_range(map_range) if map_range else None
        raw_init = _fetch_range_with_retry(http, map_uri, media_headers, br, label="radio-init")
        tencs = parse_tenc_entries(raw_init)
        init_cache[cache_key] = (raw_init, tencs)
        return raw_init, tencs

    def _get_key(key_info: playlist_mod.KeyInfo) -> KeyMaterial:
        nonlocal key_rotations
        if not is_radio_key_uri(key_info.uri):
            raise FpsError(
                "radio segment key URI is not an skd://linear/ FPS key",
                key_uri=sanitize_url(key_info.uri),
                keyformat=key_info.keyformat,
            )
        cached = key_cache.get(key_info.uri)
        if cached is not None:
            return cached
        material = request_radio_ckc(
            store_client,
            session,
            key_info.uri,
            cert_der,
            key_server_url=key_server_url,
            event=event,
        )
        key_cache[key_info.uri] = material
        if key_info.uri not in used_key_uris:
            if used_key_uris:
                key_rotations += 1
                _log.info("radio: key rotation #{} acquired new content key", key_rotations)
            else:
                _log.info("radio: acquired initial FPS content key via Android native session")
            used_key_uris.append(key_info.uri)
        return material

    try:
        with part.open("wb") as handle:
            while recorded_duration < target_duration_req and polls < poll_limit:
                polls += 1
                resp = http(media_playlist_url, b"", media_headers, "GET")
                if resp.status != 200:
                    raise PlaylistError(
                        f"radio media playlist HTTP {resp.status}",
                        status=resp.status,
                    )
                playlist = parse_radio_media_playlist(
                    resp.body.decode("utf-8", errors="replace"),
                    media_playlist_url,
                )
                if polls == 1:
                    if playlist.endlist:
                        batch = list(playlist.segments)
                    else:
                        # Start at the live edge (most recent published segment) and follow new segments.
                        batch = [playlist.segments[-1]]
                        for older in playlist.segments[:-1]:
                            seen_uris.add(older.uri)
                else:
                    batch = [seg for seg in playlist.segments if seg.uri not in seen_uris]

                if not batch:
                    idle_polls += 1
                    if playlist.endlist or idle_polls >= max_idle_polls:
                        break
                    sleep_fn(max(1.0, min(playlist.target_duration / 2.0, 4.0)))
                    continue
                idle_polls = 0

                for seg in batch:
                    seen_uris.add(seg.uri)
                    raw_init, tencs = _get_init(seg.map_uri, seg.map_range)
                    if not init_written:
                        plain_init = strip_protection(raw_init) if tencs else raw_init
                        handle.write(plain_init)
                        handle.flush()
                        written_bytes += len(plain_init)
                        init_written = True

                    byte_range = (seg.offset, seg.length) if seg.ranged else None
                    raw_seg = _fetch_range_with_retry(
                        http,
                        seg.uri,
                        media_headers,
                        byte_range,
                        label=f"radio-seg-{segments_recorded + 1}",
                    )
                    if seg.key is not None and seg.key.uri:
                        if not tencs or not any(entry.get("is_protected") for entry in tencs.values()):
                            raise MediaError("radio init segment does not declare protected samples")
                        key_mat = _get_key(seg.key)
                        seg_iv = parse_hex_iv(seg.key.iv) or key_mat.iv
                        plain_seg = decrypt_segment(raw_seg, key_mat.key, tencs, seg_iv)
                    else:
                        plain_seg = raw_seg

                    if rebase_timestamps:
                        plain_seg, base_decode_time = rebase_fragment_timestamps(plain_seg, base_decode_time)

                    handle.write(plain_seg)
                    handle.flush()
                    written_bytes += len(plain_seg)
                    segments_recorded += 1
                    recorded_duration += seg.duration
                    _log.info(
                        "radio: segment {} ({:.1f}s / {:.1f}s, {}, {} key(s))",
                        segments_recorded,
                        recorded_duration,
                        target_duration_req,
                        format_bytes(written_bytes),
                        len(used_key_uris),
                    )
                    if recorded_duration >= target_duration_req:
                        break

                if recorded_duration >= target_duration_req or playlist.endlist:
                    break
                sleep_fn(max(1.0, min(playlist.target_duration / 2.0, 4.0)))

            if segments_recorded == 0:
                raise PlaylistError("radio recording captured zero media segments")
            handle.flush()
            os.fsync(handle.fileno())

        if faststart or (metadata is not None and not metadata.is_empty()):
            finalize_m4a_file(part, metadata=metadata, faststart=faststart)
        _commit_part(part, target, overwrite=overwrite)
    except BaseException:
        _cleanup_part(part)
        raise

    final_size = target.stat().st_size
    return {
        "output": str(target),
        "bytes": final_size,
        "duration_requested": target_duration_req,
        "duration_recorded": round(recorded_duration, 3),
        "segments_recorded": segments_recorded,
        "key_uris": list(used_key_uris),
        "key_rotations": key_rotations,
        "polls": polls,
        "base_decode_time": base_decode_time,
    }
