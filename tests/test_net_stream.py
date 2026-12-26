"""Unit tests for HttpClient.stream_bytes Range streaming and the idle watchdog."""

from __future__ import annotations

import threading
import time
import unittest
from unittest.mock import MagicMock

import httpx

from hiro.errors import NetError
from hiro.net import (
    HttpClient,
    StreamIdleTimeout,
    StreamRangeError,
    _IdleTimeoutWatchdog,
    stream_bytes,
)


class _FakeResponse:
    def __init__(self, status_code, headers, chunks, stall=None):
        self.status_code = status_code
        self.headers = headers
        self._chunks = list(chunks)
        self._stall = stall
        self.closed = False

    def iter_bytes(self, chunk_size=65536):
        for chunk in self._chunks:
            yield chunk
        if self._stall is not None:
            self._stall.wait(timeout=3.0)

    def close(self):
        self.closed = True
        if self._stall is not None:
            self._stall.set()


class _FakeStream:
    def __init__(self, response):
        self._response = response

    def __enter__(self):
        return self._response

    def __exit__(self, exc_type, exc, tb):
        self._response.close()
        return False


class _FakeClient:
    def __init__(self, response, recorder):
        self._response = response
        self._recorder = recorder

    def stream(self, method, url, *, headers=None, timeout=None, follow_redirects=None):
        self._recorder['method'] = method
        self._recorder['url'] = url
        self._recorder['headers'] = dict(headers or {})
        self._recorder['timeout'] = timeout
        return _FakeStream(self._response)


def _make_client(response, recorder):
    client = HttpClient()
    client._client.close()
    client._client = _FakeClient(response, recorder)  # type: ignore[assignment]
    return client


class StreamBytesTests(unittest.TestCase):
    """Cover Range headers, status handling, chunking, and idle-timeout behaviour."""

    def test_yields_chunks_and_sets_range_header(self) -> None:
        rec = {}
        resp = _FakeResponse(206, {'Content-Range': 'bytes 100-104/200'}, [b'ab', b'cde'])
        client = _make_client(resp, rec)
        chunks = list(client.stream_bytes('https://example.com/a.m4a', start=100, idle_timeout=None))
        self.assertEqual(chunks, [b'ab', b'cde'])
        self.assertEqual(rec['method'], 'GET')
        self.assertEqual(rec['headers']['Range'], 'bytes=100-')
        self.assertEqual(rec['headers']['Accept-Encoding'], 'identity')

    def test_header_timeout_is_finite_and_converted(self) -> None:
        client = _make_client(_FakeResponse(200, {}, []), {})
        stream = MagicMock()
        client._client.stream = stream
        for error in (httpx.ConnectTimeout("connect stalled"), httpx.ReadTimeout("headers stalled"), OSError("disconnected")):
            with self.subTest(error=type(error).__name__):
                stream.return_value.__enter__.side_effect = error
                with self.assertRaises(NetError) as caught:
                    list(client.stream_bytes("https://example.com/text", idle_timeout=None))
                self.assertEqual(caught.exception.detail["phase"], "headers")
                timeout = stream.call_args.kwargs["timeout"]
                self.assertEqual(timeout.read, client.timeout)
                self.assertGreater(timeout.read, 0)

    def test_body_transport_failure_is_converted_and_response_closed(self) -> None:
        response = _FakeResponse(200, {}, [])
        response.iter_bytes = MagicMock(side_effect=httpx.ReadTimeout("body stalled"))
        client = _make_client(response, {})
        with self.assertRaises(NetError) as caught:
            list(client.stream_bytes("https://example.com/text", idle_timeout=None))
        self.assertEqual(caught.exception.detail["phase"], "body")
        self.assertIn("timeout", caught.exception.detail["reason"])
        self.assertTrue(response.closed)

    def test_no_range_header_when_start_zero(self) -> None:
        rec = {}
        resp = _FakeResponse(200, {}, [b'x'])
        client = _make_client(resp, rec)
        self.assertEqual(list(client.stream_bytes('https://e/x', idle_timeout=None)), [b'x'])
        self.assertNotIn('Range', rec['headers'])

    def test_status_200_for_ranged_request_raises_range_error(self) -> None:
        rec = {}
        resp = _FakeResponse(200, {}, [b'x'])
        client = _make_client(resp, rec)
        with self.assertRaises(StreamRangeError):
            list(client.stream_bytes('https://e/x', start=10, idle_timeout=None))

    def test_416_returns_empty(self) -> None:
        rec = {}
        resp = _FakeResponse(416, {}, [b'x'])
        client = _make_client(resp, rec)
        self.assertEqual(list(client.stream_bytes('https://e/x', start=999, idle_timeout=None)), [])

    def test_non_2xx_raises_net_error(self) -> None:
        rec = {}
        resp = _FakeResponse(500, {}, [])
        client = _make_client(resp, rec)
        with self.assertRaises(NetError):
            list(client.stream_bytes('https://e/x', idle_timeout=None))

    def test_module_wrapper_delegates(self) -> None:
        rec = {}
        resp = _FakeResponse(206, {}, [b'z'])
        client = _make_client(resp, rec)
        self.assertEqual(list(stream_bytes(client, 'https://e/x', start=5, idle_timeout=None)), [b'z'])

    def test_idle_timeout_raises_retryable_error(self) -> None:
        rec = {}
        stall = threading.Event()
        resp = _FakeResponse(206, {}, [b'first'], stall=stall)
        client = _make_client(resp, rec)
        started = time.monotonic()
        with self.assertRaises(StreamIdleTimeout) as ctx:
            list(client.stream_bytes('https://e/x', start=0, idle_timeout=0.1))
        elapsed = time.monotonic() - started
        self.assertTrue(getattr(ctx.exception, 'retryable', False))
        self.assertLess(elapsed, 2.5)


class WatchdogTests(unittest.TestCase):
    """Deterministic single-step evaluation of the idle watchdog state machine."""

    def test_check_fires_after_timeout_without_kick(self) -> None:
        now = [0.0]
        fired = []
        wd = _IdleTimeoutWatchdog(5.0, lambda: fired.append(True), clock=lambda: now[0])
        self.assertFalse(wd.check())
        now[0] = 4.999
        self.assertFalse(wd.check())
        now[0] = 5.0
        self.assertTrue(wd.check())
        self.assertEqual(fired, [True])
        now[0] = 100.0
        self.assertTrue(wd.check())
        self.assertEqual(fired, [True])

    def test_kick_resets_idle_window(self) -> None:
        now = [0.0]
        wd = _IdleTimeoutWatchdog(5.0, lambda: None, clock=lambda: now[0])
        now[0] = 4.0
        self.assertFalse(wd.check())
        wd.kick()
        now[0] = 8.0
        self.assertFalse(wd.check())
        now[0] = 9.5
        self.assertTrue(wd.check())

    def test_rejects_non_positive_timeout(self) -> None:
        with self.assertRaises(ValueError):
            _IdleTimeoutWatchdog(0.0, lambda: None)


if __name__ == '__main__':
    unittest.main()
