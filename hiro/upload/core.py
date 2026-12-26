"""纯 Python 上传工单核心；仅通过调用方注入的 transport 执行 I/O。

本模块不处理登录、请求认证、媒体元数据写库或网络客户端。blob_request
必须使用独立无共享 Cookie/Authorization 的客户端并禁用自动重定向；回调
返回一次请求的 HTTP 状态码。deadline 使用 time.monotonic() 的绝对截止值。

调用示例（transport 由集成层提供）：

    media = TrackMedia(Path("song.m4a"), 15000, signature=Path("signature.bin"))
    result = WorkLoop(common, session_info, {cloud_id: media},
                      work_request, blob_request).run(max_requests=100,
                          deadline=time.monotonic() + 120)

prepared 媒体字节会缓存在内存中，使准备时的大小和校验和与 PUT 一致；
此实现未声明超大媒体和多段操作的服务端兼容性。操作数组按原顺序执行，
每段独立检查长度和 Content-MD5，不要求所有分段覆盖整文件。
"""
from __future__ import annotations

import base64
import copy
import hashlib
import math
import struct
import time
from collections import deque
from dataclasses import dataclass, field
from email.utils import formatdate
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit


class UploadError(Exception):
    """工单、媒体或 transport 返回结果不符合约定。"""


class ProtocolError(UploadError):
    """A work request or response violates the upload protocol."""

    pass


class CapabilityError(UploadError):
    """A requested operation needs media or a provider that is unavailable."""

    pass


class WorkLimitError(UploadError):
    """The work loop reaches its request limit or deadline."""

    pass


@dataclass(frozen=True)
class TrackMedia:
    """Local audio, duration in milliseconds, and optional companion files."""

    audio: Path
    duration_ms: int
    signature: Path | None = None
    partial: Path | None = None
    artwork: Path | None = None

    def __post_init__(self):
        if type(self.duration_ms) is not int or self.duration_ms < 0:
            raise ValueError("duration_ms must be a non-negative integer")
        for name in ("audio", "signature", "partial", "artwork"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, Path(value))


class NoFingerprintProvider:
    """缺少指纹时使用原协议失败码；不生成有效声学匹配。"""

    def get_fingerprint(self, media: TrackMedia, fingerprint_type: str):
        """Return None to indicate that no fingerprint is available."""
        return None

    def prepare_fingerprint(self, media: TrackMedia, fingerprint_type: str):
        """Raise CapabilityError because fingerprint preparation is unavailable."""
        raise CapabilityError("No acoustic fingerprint file or provider is configured for this type")


class FileFingerprintProvider(NoFingerprintProvider):
    """按类型读取调用方提供的实际声学指纹字节，不解释或重编码。"""

    def get_fingerprint(self, media: TrackMedia, fingerprint_type: str):
        """Read the supplied fingerprint file, or return None when absent."""
        path = {"partial": media.partial, "signature": media.signature}.get(fingerprint_type)
        if path is None:
            return None
        return _read_nonempty(path)

    def prepare_fingerprint(self, media: TrackMedia, fingerprint_type: str):
        """Read supplied fingerprint bytes or raise CapabilityError when absent."""
        value = self.get_fingerprint(media, fingerprint_type)
        if value is None:
            return super().prepare_fingerprint(media, fingerprint_type)
        return value


def _read_nonempty(path: Path) -> bytes:
    data = path.read_bytes()
    if not data:
        raise CapabilityError("The media or fingerprint file is empty")
    return data


def _hash(data: bytes, algorithm: str) -> str:
    if algorithm not in ("md5", "sha256"):
        raise ProtocolError("Unsupported hash-type; use md5 or sha256")
    return hashlib.new(algorithm, data).hexdigest().upper()


def mdat_hash(path: Path, algorithm: str = "sha256") -> str:
    """流式拼接 MP4 顶层 mdat 净载荷后计算校验和，支持 8/16B 头及 size=0。"""
    if algorithm not in ("md5", "sha256"):
        raise ProtocolError("Unsupported hash-type; use md5 or sha256")
    digest = hashlib.new(algorithm)
    size = path.stat().st_size
    count = 0
    with path.open("rb") as stream:
        offset = 0
        while offset < size:
            header = stream.read(8)
            if len(header) != 8:
                raise ProtocolError("Incomplete MP4 box header")
            box_size, box_type = struct.unpack(">I4s", header)
            header_size = 8
            if box_size == 1:
                extended = stream.read(8)
                if len(extended) != 8:
                    raise ProtocolError("Incomplete extended MP4 box header")
                box_size = struct.unpack(">Q", extended)[0]
                header_size = 16
            elif box_size == 0:
                box_size = size - offset
            if box_size < header_size or offset + box_size > size:
                raise ProtocolError("MP4 box length is out of bounds")
            if box_type == b"mdat":
                count += 1
                remaining = box_size - header_size
                while remaining:
                    block = stream.read(min(remaining, 1024 * 1024))
                    if not block:
                        raise ProtocolError("Incomplete MP4 mdat payload")
                    digest.update(block)
                    remaining -= len(block)
            offset += box_size
            stream.seek(offset)
    if not count:
        raise ProtocolError("MP4 contains no mdat box")
    return digest.hexdigest().upper()


def audio_hash(path: Path, algorithm: str = "sha256") -> str:
    """Return an uppercase digest of MP4 mdat payloads or other file bytes."""
    path = Path(path)
    with path.open("rb") as stream:
        head = stream.read(8)
    is_mp4 = path.suffix.lower() in (".m4a", ".mp4", ".m4b", ".m4p", ".mov")
    is_mp4 = is_mp4 or head[4:8] in (b"ftyp", b"mdat", b"moov", b"free", b"wide", b"skip")
    if is_mp4:
        return mdat_hash(path, algorithm)
    return _hash(_read_nonempty(path), algorithm)


def _check_result(value: Mapping[str, Any]):
    for key in ("status", "error"):
        if key in value:
            code = value[key]
            if type(code) not in (str, int) or code not in (0, "0"):
                raise ProtocolError("Server returned a nonzero or invalid " + key)


def _dict(value, label):
    if not isinstance(value, dict):
        raise ProtocolError(label + " must be a dictionary")
    return value


def _integer(value, label, minimum=0):
    if type(value) is not int or value < minimum:
        raise ProtocolError(label + " must be an integer within the allowed range")
    return value


@dataclass
class WorkResult:
    """Completion status, request and action counts, and completed work items."""

    all_work_completed: bool = False
    requests: int = 0
    blob_requests: int = 0
    actions: int = 0
    completed: list[dict[str, Any]] = field(default_factory=list)


class WorkLoop:
    """处理 SGCourier 工单；所有 transport 均由调用方显式提供。

    work_request(kind, body) -> dict，kind 为 downloadRequests 或 uploadResponses。
    blob_request(method, url, headers, body) -> int，须禁用重定向与共享认证状态。
    transcode_provider(media, asset_name, request) -> Path|bytes 仅在 transcode 时调用。
    回调耗时应由调用方设置底层超时；本类在每次 I/O 前后检查 deadline。
    clock 与 sleeper 可配套注入；sleeper 应等待所给秒数并使 clock 正常推进。
    服务端两种退避字段同时出现时取较长值；内联工单立即处理。
    """

    def __init__(self, common: Mapping[str, Any], session_info: Mapping[str, Any],
                 media: Mapping[Any, TrackMedia], work_request: Callable,
                 blob_request: Callable, *, fingerprint_provider=None,
                 transcode_provider: Callable | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 sleeper: Callable[[float], None] = time.sleep):
        self.common = copy.deepcopy(dict(common))
        self.session_info = copy.deepcopy(dict(session_info))
        if "session-id" not in self.session_info:
            raise ProtocolError("session_info is missing session-id")
        self.media = dict(media)
        self.work_request = work_request
        self.blob_request = blob_request
        self.fingerprints = fingerprint_provider or FileFingerprintProvider()
        self.transcode = transcode_provider
        self.clock = clock
        self.sleeper = sleeper
        self._next_poll_at = 0.0
        self.match_state = self.session_info.get("match-state", 12)
        self.sequence_id = self.session_info.get("sequence-id")
        self.limit = _integer(self.session_info.get("upload-responses-limit", 250), "upload-responses-limit", 1)
        self.pending: deque[dict[str, Any]] = deque()
        self.prepared: dict[tuple[Any, str], bytes] = {}
        self.result = WorkResult()
        self._server_done = False
        self._started = False
        self._max_requests = 0
        self._deadline: float | None = None

    def _guard(self):
        if self._deadline is not None and self.clock() >= self._deadline:
            raise WorkLimitError("Upload work exceeded deadline")

    def _request(self, kind, payload=None):
        self._guard()
        if self.result.requests >= self._max_requests:
            raise WorkLimitError("Upload work exceeded max_requests before all-work-completed")
        if kind == "downloadRequests":
            self._wait_for_poll()
        body = copy.deepcopy(self.common)
        for key in ("sequence-id", "payload", "all-work-completed"):
            body.pop(key, None)
        body.update({"session-id": copy.deepcopy(self.session_info["session-id"]),
                     "match-state": self.match_state, "work-in-progress": False})
        if kind == "downloadRequests" and self.sequence_id is not None:
            body["sequence-id"] = copy.deepcopy(self.sequence_id)
        if payload is not None:
            body["payload"] = payload
        self.result.requests += 1
        response = self.work_request(kind, body)
        self._guard()
        self._ingest(response)

    def _wait_for_poll(self):
        """退避只约束下次轮询；分段等待使 deadline 在等待期间仍有效。"""
        while True:
            self._guard()
            now = self.clock()
            remaining = self._next_poll_at - now
            if remaining <= 0:
                return
            delay = min(remaining, 60.0)
            if self._deadline is not None:
                delay = min(delay, self._deadline - now)
            if delay <= 0:
                raise WorkLimitError("Polling backoff reached deadline")
            self.sleeper(delay)
            self._guard()

    def _ingest(self, response):
        response = _dict(response, "work response")
        _check_result(response)
        delays = [_integer(response[key], key) for key in
                  ("back-off-delay-in-ms", "retry-in-ms") if key in response]
        if delays:
            self._next_poll_at = self.clock() + max(delays) / 1000.0
        if "match-state" in response:
            self.match_state = copy.deepcopy(response["match-state"])
        if "sequence-id" in response:
            self.sequence_id = copy.deepcopy(response["sequence-id"])
        if "all-work-completed" in response:
            if type(response["all-work-completed"]) is not bool:
                raise ProtocolError("all-work-completed must be a boolean")
            self._server_done = response["all-work-completed"]
        payload = response.get("payload", [])
        if not isinstance(payload, list):
            raise ProtocolError("payload must be an array")
        for item in payload:
            _dict(item, "work item")
            _check_result(item)
            actions = item.get("actions")
            if not isinstance(actions, list) or not actions:
                raise ProtocolError("Work item is missing actions")
            for action in actions:
                _dict(action, "action")
                _check_result(action)
                if not isinstance(action.get("action"), str):
                    raise ProtocolError("Action is missing its name")
            self.pending.append(copy.deepcopy(item))
        if self._server_done and any(a["action"] != "complete" for i in self.pending for a in i["actions"]):
            raise ProtocolError("all-work-completed conflicts with pending work items")

    def run(self, max_requests: int = 250, deadline: float | None = None) -> WorkResult:
        """Run once to completion within a request limit and optional monotonic deadline."""
        if self._started:
            raise ProtocolError("A WorkLoop instance may only run once")
        self._started = True
        self._max_requests = _integer(max_requests, "max_requests", 1)
        if deadline is not None and (isinstance(deadline, bool) or not isinstance(deadline, (int, float)) or not math.isfinite(deadline)):
            raise ValueError("deadline must be a finite absolute monotonic time")
        self._deadline = deadline
        while True:
            self._guard()
            replies: list[dict[str, Any]] = []
            while self.pending and len(replies) < self.limit:
                self._guard()
                item = self.pending.popleft()
                replies_item = copy.deepcopy(item)
                replies_item["actions"] = []
                for action in item["actions"]:
                    self._guard()
                    result = self._action(item, action)
                    self.result.actions += 1
                    if result is not None:
                        replies_item["actions"].append(result)
                if replies_item["actions"]:
                    replies.append(replies_item)
            if replies:
                self._request("uploadResponses", replies)
            elif self._server_done:
                self.result.all_work_completed = True
                return copy.deepcopy(self.result)
            else:
                self._request("downloadRequests")

    def _lookup(self, item):
        cloud_id = item.get("cloud-id")
        if type(cloud_id) not in (int, str):
            raise ProtocolError("Work item is missing a valid cloud-id")
        if cloud_id in self.media:
            return cloud_id, self.media[cloud_id]
        candidates = [key for key in self.media if str(key) == str(cloud_id)]
        if len(candidates) != 1:
            raise ProtocolError("cloud-id does not uniquely map to local media")
        key = candidates[0]
        return key, self.media[key]

    def _asset_path(self, media, name):
        if name not in ("audio", "artwork"):
            raise ProtocolError("Unsupported media asset; use audio or artwork")
        path = getattr(media, name)
        if path is None:
            raise CapabilityError("The media asset requested by the work item was not supplied")
        return path

    def _action(self, item, action):
        name = action["action"]
        if name == "complete":
            self.result.completed.append(copy.deepcopy(item))
            return None
        cloud_id, media = self._lookup(item)
        out = {"action": name}
        if "response-data" in action:
            out["response-data"] = copy.deepcopy(action["response-data"])
        if name == "hash-track":
            out["assets"] = {}
            for asset, request in self._assets(action).items():
                path = self._asset_path(media, asset)
                algorithm = request.get("hash-type", "sha256")
                digest = audio_hash(path, algorithm) if asset == "audio" else _hash(_read_nonempty(path), algorithm)
                out["assets"][asset] = {"hash-type": algorithm, "hash-value": digest, "status": 0}
            self.match_state = 13
        elif name in ("get-fingerprint", "prepare-fingerprint", "upload-fingerprint"):
            fingerprint_type = action.get("fingerprint-type")
            if fingerprint_type not in ("genius", "partial", "full-lowres", "full-highres", "signature"):
                raise ProtocolError("Unsupported fingerprint-type")
            out["fingerprint-type"] = fingerprint_type
            cache_key = (cloud_id, "fingerprint:" + fingerprint_type)
            if name == "get-fingerprint":
                data = self.fingerprints.get_fingerprint(media, fingerprint_type)
                if data is None:
                    out.update({"status": -50, "error": 105})
                else:
                    out.update({"fingerprint-value": self._fingerprint_bytes(data), "status": 0})
            elif name == "prepare-fingerprint":
                data = self._fingerprint_bytes(self.fingerprints.prepare_fingerprint(media, fingerprint_type))
                self.prepared[cache_key] = data
                algorithm = action.get("hash-type", "md5")
                out.update({"file-size": len(data), "hash-type": algorithm, "hash-value": _hash(data, algorithm),
                            "upload-type": "clean", "status": 0})
            else:
                if cache_key not in self.prepared:
                    raise ProtocolError("upload-fingerprint requires prepare-fingerprint first")
                out.update(self._upload(action.get("upload-info"), self.prepared[cache_key]))
        elif name == "prepare-track":
            out["assets"] = {}
            for asset, request in self._assets(action).items():
                path = self._asset_path(media, asset)
                upload_type = request.get("upload-type", "clean")
                if upload_type == "transcode":
                    if self.transcode is None:
                        raise CapabilityError("transcode requires a configured transcoding provider")
                    value = self.transcode(media, asset, copy.deepcopy(request))
                    data = value if isinstance(value, bytes) else _read_nonempty(Path(value))
                    if not data:
                        raise CapabilityError("The transcoding provider returned an empty file")
                elif upload_type == "clean":
                    data = _read_nonempty(path)
                else:
                    raise ProtocolError("Unsupported upload-type; use clean or transcode")
                self.prepared[(cloud_id, asset)] = data
                algorithm = request.get("hash-type", "md5")
                out["assets"][asset] = {"file-size": len(data), "hash-type": algorithm,
                    "hash-value": _hash(data, algorithm), "upload-type": upload_type, "status": 0}
            self.match_state = 5
        elif name == "upload-track":
            out["assets"] = {}
            for asset, request in self._assets(action).items():
                self._asset_path(media, asset)
                if (cloud_id, asset) not in self.prepared:
                    raise ProtocolError("upload-track requires prepare-track first")
                out["assets"][asset] = self._upload(request.get("upload-info"), self.prepared[(cloud_id, asset)])
        else:
            raise ProtocolError("Unsupported work item action")
        return out

    @staticmethod
    def _fingerprint_bytes(value):
        if not isinstance(value, bytes) or not value:
            raise CapabilityError("The fingerprint provider must return non-empty bytes")
        return value

    @staticmethod
    def _assets(action):
        assets = _dict(action.get("assets"), "assets")
        if not assets:
            raise ProtocolError("assets must not be empty")
        for asset, request in assets.items():
            if asset not in ("audio", "artwork"):
                raise ProtocolError("Unsupported media asset; use audio or artwork")
            _dict(request, "asset request")
        return assets

    def _upload(self, descriptor, data):
        descriptor = _dict(descriptor, "upload-info")
        if type(descriptor.get("version")) is not int or descriptor["version"] != 1:
            raise ProtocolError("Unsupported upload-info version; expected 1")
        operations = descriptor.get("operations")
        if not isinstance(operations, list) or not operations:
            raise ProtocolError("upload-info is missing operations")
        planned = [self._operation(op, data) for op in operations]
        start = self.clock()
        code = None
        for url, headers, chunk in planned:
            self._guard()
            self.result.blob_requests += 1
            code = self.blob_request("PUT", url, headers, chunk)
            self._guard()
            if type(code) is not int or not 200 <= code < 300:
                raise ProtocolError("Blob PUT did not return a successful status; automatic redirects and retries are prohibited")
        return {"response-code": code, "upload-seconds": max(1, math.ceil(self.clock() - start))}

    @staticmethod
    def _operation(operation, data):
        operation = _dict(operation, "operation")
        if operation.get("method") != "PUT":
            raise ProtocolError("Unsupported descriptor method; expected PUT")
        endpoint = operation.get("endpoint")
        if not isinstance(endpoint, str) or any(ord(c) <= 32 for c in endpoint):
            raise ProtocolError("Invalid descriptor endpoint")
        try:
            url = urlsplit(endpoint)
            valid = url.scheme == "https" and url.hostname and not url.username and not url.password and not url.fragment
            port = url.port
        except ValueError:
            valid = False
        if not valid:
            raise ProtocolError("descriptor endpoint must be an HTTPS URL without user information")
        content = _dict(operation.get("content"), "operation content")
        if content.get("type") != "byterange":
            raise ProtocolError("Unsupported descriptor content type; expected byterange")
        offset = _integer(content.get("offset"), "byterange offset")
        length = _integer(content.get("length"), "byterange length", 1)
        if offset > len(data) or length > len(data) - offset:
            raise ProtocolError("byterange exceeds the media length")
        chunk = data[offset:offset + length]
        expected_md5 = base64.b64encode(hashlib.md5(chunk).digest()).decode("ascii")
        specs = operation.get("requiredHeaders")
        if not isinstance(specs, list):
            raise ProtocolError("requiredHeaders must be an array")
        headers = {}
        lowered = {}
        for spec in specs:
            _dict(spec, "header")
            key = spec.get("key")
            if not isinstance(key, str) or not key or any(c not in "!#$%&''*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" for c in key):
                raise ProtocolError("Invalid descriptor header name")
            lower = key.lower()
            if lower in ("cookie", "cookie2", "authorization", "proxy-authorization", "x-token", "host", "connection", "transfer-encoding") or lower.startswith("x-apple-"):
                raise ProtocolError("descriptor contains a prohibited authentication or connection header")
            if lower in lowered:
                raise ProtocolError("Duplicate descriptor header")
            if spec.get("clientGenerated") is True:
                generated = {"date": lambda: formatdate(usegmt=True),
                             "content-length": lambda: str(length), "content-md5": lambda: expected_md5,
                             "user-agent": lambda: "cloud-upload-core/1"}
                if lower not in generated:
                    raise ProtocolError("Unsupported clientGenerated header")
                value = generated[lower]()
                if "value" in spec and spec["value"] != value:
                    raise ProtocolError("Fixed header value conflicts with clientGenerated")
            else:
                value = spec.get("value")
            if not isinstance(value, str) or any(ord(c) < 32 or ord(c) == 127 for c in value):
                raise ProtocolError("Invalid descriptor header value")
            headers[key] = value
            lowered[lower] = value
        if lowered.get("content-length") != str(length):
            raise ProtocolError("Content-Length is missing or does not match the byterange length")
        if lowered.get("content-md5") != expected_md5:
            raise ProtocolError("Content-MD5 is missing or does not match the byterange content")
        return endpoint, headers, chunk
