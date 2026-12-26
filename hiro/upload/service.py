"""Normal cloud-library initialization and user audio upload orchestration."""
from __future__ import annotations

import copy
import datetime as dt
import gzip
import hashlib
import json
import math
import os
import shutil
from pathlib import Path
import plistlib
import ssl
import tempfile
import time
import uuid
from types import SimpleNamespace
from dataclasses import dataclass
from contextlib import contextmanager
from email.utils import formatdate
from typing import Any, Callable, Sequence
from urllib.parse import urlencode, urlsplit

import httpx

from ..backends.port import load_store_session, make_store_client, open_sap, require_store_profile
from ..errors import ConfigError, HiroError, NetError
from ..cancellation import ProgressJournal, RunCancelled, notify_cancel
from ..log import get_logger, redact_text
from ..net import Clock, HttpClient
from .constants import DESKTOP_PLATFORM, DESKTOP_USER_AGENT, DESKTOP_VERSION
from .core import CapabilityError, TrackMedia, WorkLoop, audio_hash
from .media import prepare_audio, validate_upload_metadata
from .protocol import LibraryError, field, find_item, integer, metadata_item, number, parse_dmap, tlv
from .verify import MediaVerificationError

_log = get_logger(__name__)

_VERIFICATION_CODES = frozenset({
    'invalid_asset_url', 'https_required_without_userinfo', 'verified_tls_context_required',
    'tls13_unavailable', 'verification_deadline_exceeded', 'redirect_rejected',
    'tls13_required', 'content_encoding_rejected', 'invalid_content_length',
    'size_limit_exceeded', 'incomplete_response', 'invalid_json_response',
    'invalid_json_document', 'playback_dialog', 'single_song_required',
    'single_asset_required', 'protected_asset_rejected', 'm4a_asset_required',
    'source_file_required', 'source_size_limit_exceeded', 'empty_source',
    'distinct_destination_required', 'invalid_universal_id', 'token_acquisition_failed',
    'tokens_required', 'library_song_required', 'library_song_mismatch',
    'sha256_mismatch', 'source_changed', 'media_verification_failed',
    'temporary_cleanup_failed',
})


def _upload_error(error: Exception, stage: str) -> dict:
    if isinstance(error, MediaVerificationError):
        raw = str(error)
        code = raw if raw in _VERIFICATION_CODES or raw in {f'http_status_{n}' for n in range(100, 600)} else 'media_verification_failed'
        retryable = code in {'verification_deadline_exceeded', 'incomplete_response', 'media_verification_failed', 'library_song_required'} or code.startswith(('http_status_5', 'http_status_429'))
        message = 'Media verification failed: ' + code
    else:
        code = 'invalid_input' if isinstance(error, ConfigError) else ('unsupported_capability' if isinstance(error, CapabilityError) else 'upload_failed')
        retryable = isinstance(error, (NetError, LibraryError))
        message = redact_text(str(error)) if isinstance(error, (HiroError, CapabilityError)) else 'Upload failed: ' + type(error).__name__
    return {'code': code, 'stage': stage, 'retryable': retryable, 'error': message,
            'next_step': 'Retry the same input to check existing library progress.' if retryable else 'Check the input or library item before retrying.'}


@dataclass(frozen=True)
class UploadOptions:
    """Session, network, media preparation, and matching settings for uploads."""

    state: str | Path = "state"
    store_state: str | Path | None = None
    session_file: str | Path | None = None
    proxy: str | None = None
    cafile: str | None = None
    insecure: bool = False
    timeout: float = 30.0
    retries: int = 0
    deadline: float = 300.0
    verify: bool = True
    transcode: str = "auto"
    bitrate: int = 256
    title: str | None = None
    artist: str | None = None
    album: str | None = None
    album_artist: str | None = None
    track_number: int | None = None
    track_count: int | None = None
    year: int | None = None
    mode: str = "auto"
    fingerprint_file: str | Path | None = None


def _validate(options: UploadOptions) -> None:
    if options.insecure:
        raise ConfigError("Uploads require certificate and hostname verification")
    for key in ("timeout", "deadline"):
        value = getattr(options, key)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
            raise ConfigError(key + " must be a finite positive number")
    if type(options.retries) is not int or options.retries < 0:
        raise ConfigError("retries must be a non-negative integer")
    if options.mode not in ("auto", "file", "fingerprint"):
        raise ConfigError("Upload mode must be auto, file, or fingerprint")
    if options.transcode not in ("auto", "always", "never"):
        raise ConfigError("Transcode mode must be auto, always, or never")


def _digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            result.update(block)
    return result.hexdigest()


@contextmanager
def _stable_audio(source: Path):
    """Capture one immutable byte snapshot for hashes, fingerprints and upload."""
    before = source.stat()
    if before.st_size > 512 * 1024 * 1024:
        raise ConfigError("Audio exceeds the current 512 MiB upload limit")
    with tempfile.TemporaryDirectory(prefix="hiro-upload-source-") as temporary:
        target = Path(temporary) / source.name
        shutil.copyfile(source, target)
        after = source.stat()
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns) or _digest(source) != _digest(target):
            raise ConfigError("Audio source changed during preparation; retry after it is stable")
        yield target


def _trusted_url(value: Any, *, blob: bool = False) -> str:
    if not isinstance(value, str) or any(ord(c) <= 32 for c in value) or "\\" in value:
        raise LibraryError("Invalid upload service URL")
    try:
        parsed = urlsplit(value)
        host = parsed.hostname or ""
        suffixes = (".blobstore.apple.com", ".icloud-content.com") if blob else (".itunes.apple.com",)
        valid = parsed.scheme == "https" and any(host.endswith(suffix) for suffix in suffixes) and parsed.port in (None, 443) and parsed.username is None and parsed.password is None and not parsed.fragment
    except ValueError:
        valid = False
    if not valid:
        raise LibraryError("Unexpected upload service origin")
    return value


class _UploadWork(WorkLoop):
    def __init__(self, *args, mode: str, fingerprint_document: dict | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.mode = mode
        self.fingerprint_document = fingerprint_document

    def _action(self, item, action):
        name = action["action"]
        if self.mode == "file" and name in ("get-fingerprint", "prepare-fingerprint", "upload-fingerprint"):
            result = {"action": name, "status": -50, "error": 105}
            for key in ("fingerprint-type", "response-data"):
                if key in action:
                    result[key] = copy.deepcopy(action[key])
            return result
        if self.mode == "fingerprint" and name in ("prepare-track", "upload-track"):
            raise CapabilityError("No catalog match: the service requires audio; fingerprint-only mode never uploads audio")
        if self.mode == "fingerprint" and name == "hash-track" and self.fingerprint_document:
            result = {"action": name, "assets": {}}
            if "response-data" in action:
                result["response-data"] = copy.deepcopy(action["response-data"])
            for asset, request in self._assets(action).items():
                algorithm = request.get("hash-type", "sha256")
                if asset != "audio" or algorithm != "sha256":
                    raise CapabilityError("Fingerprint package lacks the requested media digest")
                result["assets"][asset] = {"hash-type": algorithm, "hash-value": self.fingerprint_document["audio_sha256"].upper(), "status": 0}
            self.match_state = 13
            return result
        return super()._action(item, action)


class CloudLibrary:
    """One account-scoped HTTP and DAAP context, closed after each command."""
    def __init__(self, options: UploadOptions, *, event: Callable[[dict], None] | None = None):
        _validate(options)
        self.options, self.callback = options, event
        self.item_start_bytes = self.item_start_puts = 0
        self.clock = Clock()
        self.http = HttpClient(clock=self.clock, timeout=options.timeout, proxy=options.proxy, cafile=options.cafile, retries=options.retries, http2=False, tls_minimum_version=ssl.TLSVersion.TLSv1_3, tls_maximum_version=ssl.TLSVersion.TLSv1_3)
        self.blobs = None
        self.deadline = time.monotonic() + options.deadline
        self.common: dict[str, Any] = {}
        self.cache: dict[str, Any] = {}
        self.uploaded_bytes = 0
        self.blob_requests = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        try:
            if self.blobs is not None:
                self.blobs.close()
        finally:
            self.http.close()

    def emit(self, phase: str, **fields):
        """Log an upload phase and pass its fields to the optional event callback."""
        _log.info("upload: {}", phase)
        if self.callback:
            self.callback({"phase": phase, **fields})

    def guard(self):
        """Raise LibraryError when the current upload deadline has expired."""
        if time.monotonic() >= self.deadline:
            raise LibraryError("Upload deadline reached before completion")

    def wait(self, milliseconds):
        """Wait for a service retry delay while enforcing the upload deadline."""
        if type(milliseconds) is not int or milliseconds < 0:
            raise LibraryError("Invalid service retry delay")
        remaining = milliseconds / 1000
        while remaining > 0:
            self.guard()
            part = min(remaining, 1.0, self.deadline - time.monotonic())
            if part <= 0:
                self.guard()
            time.sleep(part)
            remaining -= part
        self.guard()

    def raw(self, url, body=b"", headers=None, method="POST"):
        """Send a deadline-bounded request, retrying transient GET and HEAD failures."""
        attempts = self.options.retries if method.upper() in ("GET", "HEAD") else 0
        for attempt in range(attempts + 1):
            self.guard()
            try:
                reply = self.http.request(method, url, headers=headers, body=body, retries=0, timeout=min(self.options.timeout, max(0.001, self.deadline - time.monotonic())), follow_redirects=False)
            except NetError as error:
                retryable = isinstance(error.__cause__, (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout))
                if attempt >= attempts or not retryable:
                    raise LibraryError("Cloud network request failed", reason=type(error.__cause__).__name__) from None
                self.wait(int(500 * (2 ** attempt)))
                continue
            self.guard()
            return reply

    @staticmethod
    def decode(reply):
        """Decode a successful plist or JSON response into a dictionary."""
        if reply.status != 200:
            raise LibraryError("Cloud library HTTP " + str(reply.status))
        body = reply.body
        try:
            if body.startswith(b"\x1f\x8b"):
                body = gzip.decompress(body)
            if len(body) > 16 * 1024 * 1024:
                raise ValueError
            value = json.loads(body) if body.lstrip().startswith((b"{", b"[")) else plistlib.loads(body)
        except Exception:
            raise LibraryError("Invalid cloud library plist response") from None
        if not isinstance(value, dict):
            raise LibraryError("Cloud library response must be a dictionary")
        return value

    def post(self, phase: str, url: str, value: dict, *, sign=True, allowed=(0,)):
        """Post a compressed plist and validate the response status for an upload phase."""
        self.guard()
        _trusted_url(url)
        wire = gzip.compress(plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=False), mtime=0)
        headers = {"Content-Type": "application/x-apple-plist", "Content-Encoding": "gzip", "Accept-Encoding": "gzip", "Date": formatdate(self.clock.now(), usegmt=True), "User-Agent": DESKTOP_USER_AGENT, "X-Apple-Cuid": self.common["cuid"]}
        session = copy.copy(self.session)
        session.storefront = self.session.storefront.split(",", 1)[0] + ",42 t:musicstore1"
        result = self.decode(self.client.request(session, url, wire, "POST", headers, sign=sign))
        status = result.get("status", 0)
        if type(status) is not int or status not in allowed:
            raise LibraryError(phase + " rejected", status=status if isinstance(status, int) else "invalid")
        self.emit(phase, status=status)
        return result

    def _save(self):
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=".upload-", dir=self.cache_path.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(self.cache, stream, sort_keys=True, indent=2)
                stream.write("\n")
            try:
                os.chmod(temporary, 0o600)
            except OSError:
                pass
            os.replace(temporary, self.cache_path)
        finally:
            Path(temporary).unlink(missing_ok=True)

    def initialize(self):
        """Load the saved session and prepare cloud identity, DAAP, and upload state."""
        state = Path(self.options.state).expanduser()
        store = Path(self.options.store_state or state).expanduser()
        profile = require_store_profile(store / "device.json")
        session_path = Path(self.options.session_file).expanduser() if self.options.session_file else state / "store.json"
        self.session = load_store_session(session_path)
        self.client = make_store_client(self.raw, profile, clock=self.clock.now)
        self.client.storefront = self.session.storefront
        bag_reply = self.client.request(self.session, self.client.bag_request_url(), method="GET", sign=False)
        self.bag = self.decode(bag_reply)
        self.bag = self.bag.get("urlBag", self.bag)
        if not isinstance(self.bag, dict):
            raise LibraryError("Invalid Store bag")
        self.client.bag = self.bag
        self.client.sap = open_sap(self.raw, self.client, platform="android")
        enable_url = _trusted_url(self.bag.get("cloud-add-computer"))
        response = self.client.request(self.session, enable_url, plistlib.dumps({"guid": self.session.guid}), "POST", sign=False)
        cloud = self.decode(response)
        cloud = cloud.get("cloud-info", cloud)
        if not isinstance(cloud, dict) or not cloud.get("cuid") or not cloud.get("troveid"):
            raise LibraryError("Cloud enable did not return library identity")
        self.common = {"auto-update": True, "cloud-incremental-update": True, "cloud-manual-update": False, "incremental": False, "cuid": cloud["cuid"], "troveid": cloud["troveid"], "itunes-match-protocol-version": 16, "itunes-platform": DESKTOP_PLATFORM, "itunes-version": DESKTOP_VERSION, "library-name": "Hiro Library", "machine-name": "Hiro", "min-compatible-version": 1, "min-itunes-match-compatible-version": 4, "protocol-version": 1, "signature-generation-capable": self.options.mode != "file", "sims-are-optional": True}
        daap = self.bag.get("library-daap")
        if not isinstance(daap, dict):
            raise LibraryError("Store bag does not advertise DAAP")
        self.daap_base = _trusted_url(daap.get("base-url")).rstrip("/")
        self.mlid = number(self.daap("/login", b"login-reason=1", "application/x-www-form-urlencoded"), "mlid")
        self.musr = number(self.daap("/update", urlencode({"session-id": self.mlid, "revision-number": 1}).encode(), "application/x-www-form-urlencoded"), "musr")
        scope = hashlib.sha256((self.session.dsid + ":" + self.session.guid).encode()).hexdigest()[:24]
        self.cache_path = state / ("upload-" + scope + ".json")
        try:
            self.cache = json.loads(self.cache_path.read_text(encoding="utf-8")) if self.cache_path.exists() else {}
        except (OSError, ValueError):
            raise ConfigError("Upload state is unreadable; preserve it and restore a valid copy") from None
        if not isinstance(self.cache, dict) or self.cache.get("version", 1) != 1 or not isinstance(self.cache.get("tracks", {}), dict):
            raise ConfigError("Unsupported upload state format")
        self.cache.setdefault("version", 1)
        self.cache.setdefault("library-id", uuid.uuid4().hex[:16].upper())
        self.cache.setdefault("tracks", {})
        self._save()
        self.emit("library-ready")
        return {"initialized": True, "daap_ready": True}

    def daap(self, suffix, body=None, content_type=None):
        """Send a library DAAP request and return its validated DMAP tree."""
        url = _trusted_url(self.daap_base + suffix)
        headers = {"Client-DAAP-Version": "3.9", "Client-Cloud-DAAP-Version": "1.4/UnknownAndroid", "Client-Cloud-DAAP-Request-Reason": "7", "X-Apple-Cuid": self.common["cuid"], "Content-Type": content_type or ("application/x-dmap-tagged" if body is not None else "application/x-www-form-urlencoded"), "Date": formatdate(self.clock.now(), usegmt=True)}
        reply = self.client.request(self.session, url, body or b"", "POST" if body is not None else "GET", headers)
        if reply.status != 200:
            raise LibraryError("DAAP HTTP " + str(reply.status))
        raw = gzip.decompress(reply.body) if reply.body.startswith(b"\x1f\x8b") else reply.body
        tree = parse_dmap(raw)
        if number(tree, "mstt") != 200:
            raise LibraryError("DAAP request rejected")
        return tree

    def track(self, metadata, identity):
        """Copy media metadata and add library track defaults and a persistent identity."""
        track = dict(metadata)
        now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
        track.update({"persistent-id": identity, "added-date": now, "modified-date": now, "kind": "song", "item-checked": True, "album-id": 0, "bookmarkable": False, "cddb-fingerprint-not-avail": True, "cddb-track-number": 0, "compilation": False, "gapless-duration": int(track["duration"] * track["sample-rate"] / 1000), "gapless-encoding-delay": 0, "gapless-heuristic": 0, "is-ams-video": False, "is-playlist-only": False, "lacks-cover-art": True, "normalized-volume": 0, "show-composer-as-artist": False, "use-work-name-as-display-name": False, "valid-fields": True})
        track.setdefault("track-number", 0)
        track.setdefault("track-count", 0)
        track.setdefault("part-of-gapless-album", False)
        return track

    def declare(self, track):
        """Declare a track and return its cloud identifier and upload work session."""
        saved = getattr(self, "_checkpoint", None)
        start = saved.get("update-task") if isinstance(saved, dict) else None
        if not start:
            start = self.post("request-update", self.bag.get("cloud-library-update-request"), dict(self.common, **{"num-tracks": 1}))
            if "update-id" not in start or "url" not in start:
                raise LibraryError("Update request did not return a task")
            if isinstance(saved, dict):
                saved["update-task"] = {key: start[key] for key in ("update-id", "url", "cuid", "troveid") if key in start}
                self._save()
        update_id = start["update-id"]
        for key in ("cuid", "troveid"):
            if key in start:
                self.common[key] = start[key]
        if not isinstance(saved, dict) or not saved.get("declaration-submitted"):
            if isinstance(saved, dict):
                saved["declaration-submitted"] = True
                self._save()
            submitted = self.post("update-library", start["url"], dict(self.common, itre=0, tracks=[track], **{"persistent-library-id": self.cache["library-id"]}))
            self.wait(submitted.get("retry-in-ms", 5000))
        cloud_id = saved.get("cloud-id") if isinstance(saved, dict) else None
        metadata_written = bool(saved.get("metadata-written")) if isinstance(saved, dict) else False
        while True:
            info = self.post("check-update", self.bag.get("cloud-library-update-check"), dict(self.common, **{"update-id": update_id}), allowed=(0, 4001))
            if "additional-fields-url" in info and cloud_id is None:
                mapped = self.post("additional-fields", info["additional-fields-url"], dict(self.common), sign=False)
                matches = [t for t in mapped.get("tracks", []) if isinstance(t, dict) and t.get("persistent-id") == track["persistent-id"]]
                if len(matches) > 1:
                    raise LibraryError("Duplicate persistent track mapping")
                if matches:
                    cloud_id = matches[0].get("cloud-id")
                    if type(cloud_id) is not int or cloud_id <= 0:
                        raise LibraryError("Invalid cloud track identifier")
                    if isinstance(saved, dict):
                        saved.update({"cloud-id": cloud_id, "phase": "declared"})
                        self.item_result["cloud_id"] = cloud_id
                        self._save()
            if cloud_id is not None and not metadata_written:
                payload = integer("mstc", int(time.time()) & 0xFFFFFFFF) + integer("mlid", self.mlid) + integer("musr", self.musr) + integer("mikd", 2, 1) + tlv("mlcl", metadata_item(track, cloud_id))
                edited = self.daap("/databases/1/edit", tlv("mebs", payload))
                self.musr = number(edited, "musr")
                metadata_written = True
                if isinstance(saved, dict):
                    saved["metadata-written"] = True
                    self._save()
                self.emit("metadata-written")
            if cloud_id is not None and all(key in info for key in ("download-requests-url", "upload-responses-url", "session-id")):
                for key in ("download-requests-url", "upload-responses-url"):
                    _trusted_url(info[key])
                return cloud_id, info
            self.wait(max(1000, info.get("retry-in-ms", 5000)))

    def blob(self, method, url, headers, data):
        """Send a blob request, record transfer metrics, and return its HTTP status."""
        self.guard()
        _trusted_url(url, blob=True)
        if self.blobs is None:
            self.blobs = httpx.Client(verify=self.http.context, timeout=self.options.timeout, proxy=self.options.proxy, http2=False, follow_redirects=False)
        self.blobs.cookies.clear()
        try:
            reply = self.blobs.request(method, url, headers=headers, content=data, follow_redirects=False, timeout=min(self.options.timeout, max(0.01, self.deadline - time.monotonic())))
        finally:
            self.blobs.cookies.clear()
        self.guard()
        self.blob_requests += 1
        self.uploaded_bytes += len(data)
        stream = reply.extensions.get("network_stream")
        connection = stream.get_extra_info("ssl_object") if stream else None
        self.emit("blob-result", status=reply.status_code, bytes=len(data), tls_version=connection.version() if connection else None)
        return reply.status_code

    def readback(self, cloud_id):
        """Read a track's library availability, match status, and media identifier."""
        tree = self.daap("/databases/1/items?" + urlencode({"session-id": self.mlid, "revision-number": 0, "meta": "all", "type": "music"}))
        item = find_item(tree, cloud_id)
        if item is None:
            return {"found": False, "available": None, "match_status": None, "universal_id": ""}
        def num(tag):
            value = field(item, tag)
            return int.from_bytes(value, "big") if isinstance(value, bytes) else None
        universal = field(item, "ulid", b"")
        return {"found": True, "available": num("mavl"), "match_status": num("aeCM"), "universal_id": universal.decode("utf-8") if isinstance(universal, bytes) else ""}

    def upload_one(self, path, metadata, *, identity_hash, provider=None, document=None):
        """Add or reuse one track and return transfer and verification results."""
        validate_upload_metadata(metadata)
        self.deadline = time.monotonic() + self.options.deadline
        self.item_start_bytes, self.item_start_puts = self.uploaded_bytes, self.blob_requests
        self.item_result = {"stage": "lookup", "work_completed": False, "library_verified": False, "media_verified": False}
        key = hashlib.sha256((identity_hash + json.dumps(metadata, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()
        saved = self.cache["tracks"].setdefault(key, {"persistent-id": uuid.uuid4().hex[:16].upper()})
        self._checkpoint = saved
        self._save()
        track = self.track(metadata, saved["persistent-id"])
        before, before_puts = self.uploaded_bytes, self.blob_requests
        cloud_id = saved.get("cloud-id")
        self.item_result.update({"persistent_id": saved["persistent-id"], "cloud_id": cloud_id})
        readback = self.readback(cloud_id) if type(cloud_id) is int and cloud_id > 0 else {}
        reused = bool(readback.get("found") and readback.get("available") == 1)
        if reused:
            result = SimpleNamespace(all_work_completed=True, actions=0)
            self.emit("library-item-reused")
        elif saved.get("phase") in ("transferred", "pending-verification") or (readback.get("found") and not saved.get("work-info") and not saved.get("update-task")):
            self.item_result.update({"work_completed": True, "stage": "library-verification"})
            raise LibraryError("Upload already transferred; library availability is pending. Retry verification later")
        else:
            self.item_result["stage"] = "declare"
            info = saved.get("work-info")
            if type(cloud_id) is not int or cloud_id <= 0 or not isinstance(info, dict):
                if saved.get("phase") == "completed" and not readback.get("found"):
                    for field_name in ("update-task", "declaration-submitted", "metadata-written", "cloud-id", "work-info"):
                        saved.pop(field_name, None)
                cloud_id, info = self.declare(track)
                saved.update({"cloud-id": cloud_id, "phase": "declared", "work-info": {key: info[key] for key in ("session-id", "download-requests-url", "upload-responses-url", "upload-responses-limit") if key in info}})
                self._save()
            self.item_result.update({"cloud_id": cloud_id, "stage": "transfer"})
            saved["phase"] = "transferring"
            self._save()
            loop = _UploadWork(self.common, info, {cloud_id: TrackMedia(path, int(track["duration"]))}, lambda kind, body: self.post(kind, info["download-requests-url" if kind == "downloadRequests" else "upload-responses-url"], body), self.blob, fingerprint_provider=provider, mode=self.options.mode, fingerprint_document=document)
            result = loop.run(max_requests=250, deadline=self.deadline)
            self.item_result.update({"work_completed": bool(result.all_work_completed), "stage": "library-verification"})
            if result.all_work_completed:
                saved["phase"] = "transferred"
                self._save()
            readback = self.readback(cloud_id)
        if not result.all_work_completed:
            raise LibraryError("Upload work session did not complete")
        library_verified = readback["found"] and readback["available"] == 1
        if not library_verified:
            raise LibraryError("Completed upload is not available in the library")
        output = {"cloud_id": cloud_id, "universal_id": readback["universal_id"], "work_completed": True, "library_verified": True, "media_verified": False, "match_status": readback["match_status"], "uploaded_bytes": self.uploaded_bytes - before, "blob_requests": self.blob_requests - before_puts, "actions": result.actions, "mode": self.options.mode}
        output["matched"] = readback["match_status"] == 2
        output["reused"] = reused
        output["action"] = "reused" if reused else ("matched" if output["matched"] else "uploaded")
        output["source_size"] = metadata.get("size", 0)
        output["transferred_bytes"] = output["uploaded_bytes"]
        output["skip_reason"] = "existing-library-item" if reused else ("catalog-match" if output["matched"] else None)
        self.item_result.update(output)
        saved.update({"cloud-id": cloud_id, "universal-id": readback["universal_id"], "phase": "pending-verification", "library-verified": True})
        self._save()
        if self.options.mode != "fingerprint" and _digest(path).lower() != identity_hash.lower():
            raise LibraryError("Source changed during upload; verify it before retrying")
        if self.options.verify and self.options.mode != "fingerprint" and not output["matched"]:
            from .verify import verify_uploaded_media
            if not readback["universal_id"]:
                raise LibraryError("Library item has no media resource identifier")
            self.item_result["stage"] = "media-verification"
            with tempfile.TemporaryDirectory(prefix="hiro-upload-verify-") as temporary:
                media = verify_uploaded_media(self.http, self.client, self.session, readback["universal_id"], path, Path(temporary) / "verified.m4a", deadline=self.deadline)
            self.guard()
            output["media_verified"] = media["media_verified"]
            output["sha256"] = media["sha256"]
        output["verification"] = "library-only" if self.options.mode == "fingerprint" or output["matched"] else ("media" if output["media_verified"] else "library")
        saved.update({"phase": "completed", "media-verified": output["media_verified"], "verification": output["verification"]})
        saved.pop("work-info", None)
        saved.pop("update-task", None)
        self._save()
        return output


def initialize_library(options: UploadOptions) -> dict:
    """Initialize cloud identity and validate a normal DAAP session."""
    with CloudLibrary(options) as client:
        return client.initialize()


def upload_files(paths: Sequence[Path | str], options: UploadOptions, *, event=None, dry_run: bool = False) -> dict:
    """Prepare audio or fingerprint inputs and return per-item upload results.

    Dry runs perform local preparation without contacting the cloud library.
    """
    _validate(options)
    if not paths:
        raise ConfigError("At least one upload input is required")
    if len(paths) > 1 and (options.title is not None or options.track_number is not None or options.fingerprint_file is not None):
        raise ConfigError("Title, track number, and fingerprint file overrides require one input")
    items: list[dict] = []
    journal = ProgressJournal()
    client = None
    initializing = False
    try:
        for value in paths:
            source = Path(value).expanduser()
            item: dict[str, Any] = {"source": str(source), "ok": False, "mode": options.mode, "stage": "prepare"}
            if client is not None:
                client.item_result = {}
            items.append(item)
            try:
                if options.mode == "fingerprint":
                    from .fingerprint import FingerprintProvider
                    provider = FingerprintProvider(options.fingerprint_file or source, input_type="bundle" if options.fingerprint_file else "auto")
                    document = provider.document
                    metadata = dict(document["metadata"])
                    for option, key in (("title", "item-name"), ("artist", "artist-name"), ("album", "playlist-name"), ("album_artist", "album-artist"), ("track_number", "track-number"), ("track_count", "track-count"), ("year", "year")):
                        if getattr(options, option) is not None:
                            metadata[key] = getattr(options, option)
                    metadata = validate_upload_metadata(metadata)
                    item.update({"title": metadata["item-name"], "transcoded": False, "prepared": metadata, "fingerprint_bytes": document["bytes"]})
                    if not dry_run:
                        if client is None:
                            client = CloudLibrary(options, event=event)
                            initializing = True
                            item["stage"] = "initialize"
                            client.initialize()
                            initializing = False
                        item.update(client.upload_one(Path(document["source"]), metadata, identity_hash=document["source_sha256"], provider=provider, document=document))
                else:
                    with prepare_audio(source, title=options.title, artist=options.artist, album=options.album, album_artist=options.album_artist, track_number=options.track_number, track_count=options.track_count, year=options.year, transcode=options.transcode, bitrate=options.bitrate) as prepared, _stable_audio(prepared.path) as frozen:
                        validate_upload_metadata(prepared.metadata)
                        item.update({"title": prepared.metadata["item-name"], "transcoded": prepared.transcoded, "prepared": prepared.metadata})
                        provider = None
                        if options.mode == "auto":
                            from .fingerprint import FingerprintProvider
                            provider = FingerprintProvider(options.fingerprint_file or frozen, input_type="bundle" if options.fingerprint_file else "audio")
                            document = provider.document
                            if document["source_sha256"].lower() != _digest(frozen).lower():
                                raise ConfigError("Fingerprint package does not describe the prepared audio")
                            item["fingerprint_bytes"] = document["bytes"]
                        if not dry_run:
                            if client is None:
                                client = CloudLibrary(options, event=event)
                                initializing = True
                                item["stage"] = "initialize"
                                client.initialize()
                                initializing = False
                            item.update(client.upload_one(frozen, prepared.metadata, identity_hash=_digest(frozen), provider=provider))
                item["ok"] = True
                item["stage"] = "prepared" if dry_run else "completed"
                item['status'] = 'succeeded'
            except KeyboardInterrupt as error:
                notify_cancel(error)
                progress = getattr(client, 'item_result', None) if client is not None else None
                if isinstance(progress, dict):
                    item.update(progress)
                item.update(ok=False, status='interrupted', error_type='KeyboardInterrupt', error='Cancelled; check completed cloud work before retrying')
                journal.record('interrupted', item)
                succeeded = [entry for entry in items if entry.get('ok')]
                failed = [entry for entry in items if not entry.get('ok')]
                not_started = [{'source': str(Path(value).expanduser()), 'status': 'not_started'} for value in paths[len(items):]]
                summary = {'mode': 'upload-dry-run' if dry_run else 'upload', 'status': 'cancelled',
                           'total': len(paths), 'items': items, 'succeeded': succeeded, 'failed': failed,
                           'not_started': not_started, 'succeeded_count': len(succeeded),
                           'failed_count': len(failed), 'not_started_count': len(not_started)}
                if journal.path:
                    summary['progress_path'] = str(journal.path)
                raise RunCancelled(summary, error) from error
            except Exception as error:
                if isinstance(error, (KeyboardInterrupt, SystemExit)):
                    raise
                progress = getattr(client, "item_result", None) if client is not None else None
                if isinstance(progress, dict) and client is not None:
                    item.update(progress)
                    item["uploaded_bytes"] = client.uploaded_bytes - client.item_start_bytes
                    item["blob_requests"] = client.blob_requests - client.item_start_puts
                item.update(_upload_error(error, item.get("stage", "initialize" if initializing else "prepare")))
                if options.mode == "fingerprint" and isinstance(error, CapabilityError) and "requires audio" in str(error):
                    bytes_sent = client.uploaded_bytes - client.item_start_bytes if client is not None else 0
                    puts = client.blob_requests - client.item_start_puts if client is not None else 0
                    item.update({"matched": False, "needs_audio": True, "uploaded_bytes": bytes_sent, "audio_uploaded_bytes": 0, "fingerprint_uploaded_bytes": bytes_sent, "blob_requests": puts, "media_verified": False})
                if client is not None:
                    client.__exit__(None, None, None)
                    client = None
                if initializing and isinstance(error, ConfigError):
                    raise
                initializing = False
                item["status"] = "failed"
                _log.warning("upload failed: {}", item["error"])
            journal.record("ok" if item["ok"] else "err", item)
    finally:
        if client is not None:
            client.__exit__(None, None, None)
    succeeded_count = sum(bool(item["ok"]) for item in items)
    return {"mode": "upload-dry-run" if dry_run else "upload", "total": len(items), "succeeded_count": succeeded_count, "failed_count": len(items) - succeeded_count, "items": items}
