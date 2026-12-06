from __future__ import annotations

import gzip
import json
import ssl
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass
from email.utils import parsedate_to_datetime

from .errors import ClockError, NetError

DEFAULT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict
    body: bytes
    url: str
    raw_headers: tuple = ()

    def json(self):
        try:
            return json.loads(self.body.decode('utf-8', 'replace'))
        except json.JSONDecodeError as error:
            raise NetError('response is not JSON', url=self.url) from error

    def text(self) -> str:
        return self.body.decode('utf-8', 'replace')


class Clock:
    def __init__(self, offset: float = 0.0, tolerance: float = 25.0) -> None:
        self.offset = float(offset)
        self.tolerance = float(tolerance)

    def now(self) -> float:
        return time.time() + self.offset

    def update_from_headers(self, headers: dict) -> float:
        raw = None
        for key, value in headers.items():
            if key.lower() == 'date':
                raw = value
                break
        if not raw:
            return self.offset
        try:
            server = parsedate_to_datetime(raw).timestamp()
        except (TypeError, ValueError):
            return self.offset
        self.offset = server - time.time()
        return self.offset

    def require(self) -> float:
        if abs(self.offset) > self.tolerance:
            raise ClockError('local clock is too far from the server clock',
                             offset=round(self.offset, 1))
        return self.now()


class HttpClient:
    def __init__(self, clock: Clock | None = None, timeout: float = 30.0,
                 user_agent: str = DEFAULT_UA, proxy: str | None = None,
                 cafile: str | None = None, insecure: bool = False) -> None:
        self.clock = clock or Clock()
        self.timeout = timeout
        self.user_agent = user_agent
        self.context = ssl.create_default_context(cafile=cafile)
        if insecure:
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE
        self.proxy = proxy
        handlers = [urllib.request.HTTPSHandler(context=self.context)]
        if proxy:
            handlers.append(urllib.request.ProxyHandler({'http': proxy, 'https': proxy}))
        self.opener = urllib.request.build_opener(*handlers)

    def request(self, method: str, url: str, *, headers: dict | None = None,
                body: bytes | None = None) -> Response:
        merged = {
            'User-Agent': self.user_agent,
            'Accept': '*/*',
            'Accept-Encoding': 'gzip, deflate',
        }
        if headers:
            merged.update(headers)
        request = urllib.request.Request(url, data=body, headers=merged, method=method.upper())
        try:
            with self.opener.open(request, timeout=self.timeout) as reply:
                raw = reply.read()
                raw_headers = tuple(reply.headers.items())
                reply_headers = dict(raw_headers)
                status = reply.status
        except urllib.error.HTTPError as error:
            raw = error.read()
            raw_headers = tuple(error.headers.items()) if error.headers else ()
            reply_headers = dict(raw_headers)
            status = error.code
        except urllib.error.URLError as error:
            reason = getattr(error, 'reason', error)
            raise NetError('transport failure', url=url, reason=str(reason)[:160]) from error
        self.clock.update_from_headers(reply_headers)
        encoding = ''
        for key, value in reply_headers.items():
            if key.lower() == 'content-encoding':
                encoding = value.lower()
        if encoding == 'gzip':
            raw = gzip.decompress(raw)
        elif encoding == 'deflate':
            raw = zlib.decompress(raw)
        return Response(status=status, headers=reply_headers, body=raw, url=url, raw_headers=raw_headers)

    def get(self, url: str, **kwargs) -> Response:
        return self.request('GET', url, **kwargs)

    def post(self, url: str, body: bytes, **kwargs) -> Response:
        return self.request('POST', url, body=body, **kwargs)
