"""离线工单协议回归：不创建网络连接，不加载认证状态。"""
import base64
import copy
import hashlib
import plistlib
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from tests.upload_test_support import isolate_upload_test

from hiro.upload.core import (CapabilityError, FileFingerprintProvider, NoFingerprintProvider,
    ProtocolError, TrackMedia, WorkLimitError, WorkLoop,
    audio_hash, mdat_hash)


def box(kind, data, extended=False, to_end=False):
    if extended:
        return struct.pack(">I4sQ", 1, kind, len(data) + 16) + data
    return struct.pack(">I4s", 0 if to_end else len(data) + 8, kind) + data


def digest(data, algorithm="md5"):
    return hashlib.new(algorithm, data).hexdigest().upper()


def descriptor(data, offset=0, length=None):
    if length is None:
        length = len(data) - offset
    chunk = data[offset:offset + length]
    return {"version": 1, "operations": [{"method": "PUT",
        "endpoint": "https://blob.invalid/upload",
        "requiredHeaders": [{"key": "Content-Type", "value": "application/octet-stream"},
            {"key": "Content-Length", "value": str(length)},
            {"key": "Content-MD5", "value": base64.b64encode(hashlib.md5(chunk).digest()).decode("ascii")},
            {"key": "Date", "clientGenerated": True}],
        "optionalHeaders": [{"key": "User-Agent", "clientGenerated": True}],
        "content": {"type": "byterange", "offset": offset, "length": length}}]}


def action(name, **values):
    return {"action": name, **values}


def work(*actions, sequence=None, cloud_id=7, response_data=None, **fields):
    result = {"status": 0, "payload": [{"cloud-id": cloud_id, "actions": list(actions)}], **fields}
    if sequence is not None:
        result["sequence-id"] = sequence
    if response_data is not None:
        result["payload"][0]["response-data"] = response_data
    return result


class OfflineTransport:
    def __init__(self, responses, blob_status=200):
        self.responses = list(responses)
        self.requests = []
        self.blobs = []
        self.blob_status = blob_status

    def request(self, kind, body):
        self.requests.append((kind, copy.deepcopy(body)))
        if not self.responses:
            raise AssertionError("出现未预期的额外工单请求")
        result = self.responses.pop(0)
        return result(kind, body) if callable(result) else copy.deepcopy(result)

    def blob(self, method, url, headers, body):
        self.blobs.append((method, url, copy.deepcopy(headers), body))
        return self.blob_status


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class UploadCoreTests(unittest.TestCase):
    def setUp(self):
        isolate_upload_test(self)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.audio_payload = b"aac samples for offline testing"
        self.audio = self.save("song.m4a", box(b"ftyp", b"M4A ") + box(b"mdat", self.audio_payload) + box(b"moov", b"metadata"))
        self.signature = self.save("signature.bin", b"file-supplied acoustic fingerprint")
        self.partial = self.save("partial.bin", b"163 182 240 544 26552")
        self.artwork = self.save("cover.png", b"offline-artwork-bytes")
        self.media = TrackMedia(self.audio, 15000, self.signature, self.partial, self.artwork)

    def save(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def loop(self, transport, media=None, **kwargs):
        return WorkLoop({"num-tracks": 1}, {"session-id": "offline-session"},
            {7: media or self.media}, transport.request, transport.blob, **kwargs)

    def test_full_pipeline_inline_and_polling_preserves_plist_types(self):
        response_data = {"s": "001", "b": True, "i": 42, "data": bytes([0, 255]),
                         "nested": [{"duration": "15000", "flag": False}]}
        def a(name, **fields):
            return action(name, **fields, **{"response-data": response_data})
        audio = self.audio.read_bytes()
        signature = self.signature.read_bytes()
        artwork = self.artwork.read_bytes()
        transport = OfflineTransport([
            work(a("hash-track", assets={"audio": {"hash-type": "sha256"}, "artwork": {"hash-type": "sha256"}}), sequence=1),
            {"status": 0, "sequence-id": 2},
            work(a("get-fingerprint", **{"fingerprint-type": "partial"}), sequence=3),
            work(a("prepare-fingerprint", **{"fingerprint-type": "signature", "hash-type": "md5"})),
            work(a("upload-fingerprint", **{"fingerprint-type": "signature", "upload-info": descriptor(signature)})),
            work(a("prepare-track", assets={"audio": {"hash-type": "md5", "upload-type": "clean"},
                                                   "artwork": {"hash-type": "md5", "upload-type": "clean"}})),
            work(a("upload-track", assets={"audio": {"upload-info": descriptor(audio)},
                                                  "artwork": {"upload-info": descriptor(artwork)}})),
            work(a("complete", **{"token-audio": "offline-audio", "token-artwork": "offline-image"})),
            {"status": 0, "sequence-id": 4, "all-work-completed": True}])
        result = self.loop(transport).run(max_requests=12)
        self.assertTrue(result.all_work_completed)
        self.assertEqual((result.actions, result.requests, result.blob_requests), (7, 9, 3))
        self.assertEqual(len(result.completed), 1)
        self.assertEqual([kind for kind, _ in transport.requests],
            ["downloadRequests", "uploadResponses", "downloadRequests"] + ["uploadResponses"] * 5 + ["downloadRequests"])
        self.assertEqual(transport.requests[2][1]["sequence-id"], 2)
        self.assertEqual(transport.requests[-1][1]["sequence-id"], 3)
        uploads = [body for kind, body in transport.requests if kind == "uploadResponses"]
        self.assertTrue(all("sequence-id" not in body for body in uploads))
        self.assertEqual([body["match-state"] for body in uploads], [13, 13, 13, 13, 5, 5])
        for body in uploads:
            raw = body["payload"][0]["actions"][0]["response-data"]
            self.assertEqual(raw, response_data)
            for key in ("s", "b", "i", "data"):
                self.assertIs(type(raw[key]), type(response_data[key]))
            self.assertEqual(plistlib.loads(plistlib.dumps(raw)), response_data)
        hashed = uploads[0]["payload"][0]["actions"][0]["assets"]
        self.assertEqual(hashed["audio"]["hash-value"], digest(self.audio_payload, "sha256"))
        self.assertEqual(hashed["artwork"]["hash-value"], digest(artwork, "sha256"))
        prepared = uploads[-2]["payload"][0]["actions"][0]["assets"]["audio"]
        self.assertEqual(prepared["file-size"], len(audio))
        self.assertEqual(prepared["hash-value"], digest(audio))
        self.assertEqual([entry[3] for entry in transport.blobs], [signature, audio, artwork])
        for method, url, headers, body in transport.blobs:
            self.assertEqual(method, "PUT")
            self.assertNotIn("Cookie", headers)
            self.assertNotIn("Authorization", headers)
            self.assertIn("GMT", headers["Date"])
            self.assertEqual(int(headers["Content-Length"]), len(body))
        self.assertFalse(transport.responses)
        self.assertTrue(all(body["work-in-progress"] is False for _, body in transport.requests))

    def test_missing_partial_uses_exact_protocol_failure(self):
        transport = OfflineTransport([work(action("get-fingerprint", **{"fingerprint-type": "partial"})),
                                      {"status": "0", "all-work-completed": True}])
        self.loop(transport, media=TrackMedia(self.audio, 15000)).run()
        reply = transport.requests[1][1]["payload"][0]["actions"][0]
        self.assertEqual(reply, {"action": "get-fingerprint", "fingerprint-type": "partial", "status": -50, "error": 105})

    def test_missing_signature_is_explicit_capability_error(self):
        transport = OfflineTransport([work(action("prepare-fingerprint", **{"fingerprint-type": "signature"}))])
        with self.assertRaisesRegex(CapabilityError, "^No acoustic fingerprint file or provider is configured for this type$"):
            self.loop(transport, media=TrackMedia(self.audio, 15000)).run()
        self.assertEqual(len(transport.requests), 1)
        self.assertFalse(transport.blobs)

    def test_no_fingerprint_provider_does_not_invent_data(self):
        provider = NoFingerprintProvider()
        self.assertIsNone(provider.get_fingerprint(self.media, "partial"))
        with self.assertRaises(CapabilityError):
            provider.prepare_fingerprint(self.media, "signature")

    def test_file_provider_returns_exact_bytes(self):
        provider = FileFingerprintProvider()
        self.assertEqual(provider.get_fingerprint(self.media, "partial"), self.partial.read_bytes())
        self.assertEqual(provider.prepare_fingerprint(self.media, "signature"), self.signature.read_bytes())
        self.assertIsNone(provider.get_fingerprint(self.media, "full-highres"))

    def test_mdat_extended_to_end_and_multiple_boxes(self):
        path = self.save("extended.m4a", box(b"ftyp", b"mp42") + box(b"mdat", b"abc", extended=True)
            + box(b"free", b"ignore") + box(b"mdat", b"def", to_end=True))
        self.assertEqual(mdat_hash(path), digest(b"abcdef", "sha256"))
        self.assertEqual(audio_hash(path), digest(b"abcdef", "sha256"))

    def test_non_mp4_hashes_whole_file(self):
        path = self.save("song.flac", b"fLaCoffline")
        self.assertEqual(audio_hash(path), digest(path.read_bytes(), "sha256"))

    def test_malformed_mp4_is_rejected(self):
        fixtures = [b"short", struct.pack(">I4s", 4, b"mdat"),
                    struct.pack(">I4s", 999, b"mdat"), struct.pack(">I4s", 1, b"mdat"),
                    box(b"ftyp", b"M4A "), box(b"mdat", b"ok") + b"x"]
        for index, data in enumerate(fixtures):
            with self.subTest(index=index), self.assertRaises(ProtocolError):
                mdat_hash(self.save("bad.m4a", data))

    def test_complete_does_not_finish_without_all_work_completed(self):
        transport = OfflineTransport([work(action("complete", **{"token-audio": "offline"})),
                                      {"status": 0, "all-work-completed": False}])
        loop = self.loop(transport)
        with self.assertRaises(WorkLimitError):
            loop.run(max_requests=2)
        self.assertFalse(loop.result.all_work_completed)
        self.assertEqual([r[0] for r in transport.requests], ["downloadRequests", "downloadRequests"])

    def test_service_status_error_and_invalid_done_types_abort(self):
        cases = [{"status": 4020, "all-work-completed": True}, {"error": "105"},
                 {"status": True}, {"all-work-completed": "false"}, {"all-work-completed": 1},
                 work(action("complete", status=-1)),
                 work(action("hash-track", assets={"audio": {}}), **{"all-work-completed": True})]
        for response in cases:
            with self.subTest(response=response), self.assertRaises(ProtocolError):
                self.loop(OfflineTransport([response])).run()

    def test_unknown_actions_assets_and_ids_abort(self):
        cases = [work(action("unknown")), work(action("hash-track", assets={"video": {}})),
                 work(action("hash-track", assets={})),
                 work(action("hash-track", assets={"audio": {"hash-type": "sha1"}})),
                 work(action("hash-track", assets={"audio": {}}), cloud_id=9)]
        for response in cases:
            with self.subTest(response=response), self.assertRaises(ProtocolError):
                self.loop(OfflineTransport([response])).run()

    def test_string_cloud_id_and_item_response_data(self):
        data = {"numProcessed": "1", "duration": 15000, "flag": True, "partial": b"raw"}
        transport = OfflineTransport([work(action("get-fingerprint", **{"fingerprint-type": "partial"}),
            cloud_id="7", response_data=data), {"all-work-completed": True}])
        self.loop(transport).run()
        item = transport.requests[1][1]["payload"][0]
        self.assertEqual(item["cloud-id"], "7")
        self.assertEqual(item["response-data"], data)

    def test_transcode_requires_provider_and_uploads_provider_result(self):
        prepare = work(action("prepare-track", assets={"audio": {"hash-type": "md5", "upload-type": "transcode"}}))
        with self.assertRaises(CapabilityError):
            self.loop(OfflineTransport([prepare])).run()
        converted = b"actual provider output fixture"
        calls = []
        def transcode(media, asset, request):
            calls.append((media, asset, request))
            return converted
        transport = OfflineTransport([prepare,
            work(action("upload-track", assets={"audio": {"upload-info": descriptor(converted)}})),
            {"all-work-completed": True}])
        self.loop(transport, transcode_provider=transcode).run()
        prepared = transport.requests[1][1]["payload"][0]["actions"][0]["assets"]["audio"]
        self.assertEqual(prepared["upload-type"], "transcode")
        self.assertEqual(prepared["hash-value"], digest(converted))
        self.assertEqual(transport.blobs[0][3], converted)
        self.assertEqual(len(calls), 1)

    def test_byte_ranges_use_each_exact_slice_and_prevalidate_all_operations(self):
        data = b"0123456789"
        info = descriptor(data, 0, 4)
        info["operations"].extend(descriptor(data, 4, 6)["operations"])
        transport = OfflineTransport([])
        loop = self.loop(transport)
        result = loop._upload(info, data)
        self.assertEqual(result["response-code"], 200)
        self.assertEqual([b[3] for b in transport.blobs], [b"0123", b"456789"])
        bad = copy.deepcopy(info)
        bad["operations"][1]["content"]["length"] = 99
        transport.blobs.clear()
        with self.assertRaises(ProtocolError):
            loop._upload(bad, data)
        self.assertFalse(transport.blobs)

    def test_invalid_descriptors_never_call_blob_transport(self):
        data = b"offline"
        bad = []
        for key, value in [("method", "POST"), ("endpoint", "http://blob.invalid/upload"),
                           ("endpoint", "https://user@blob.invalid/upload"),
                           ("endpoint", "https://blob.invalid/upload#fragment"),
                           ("endpoint", "https://blob.invalid:bad/upload"),
                           ("content", {"type": "unknown", "offset": 0, "length": 7}),
                           ("content", {"type": "byterange", "offset": -1, "length": 7}),
                           ("content", {"type": "byterange", "offset": True, "length": 7}),
                           ("content", {"type": "byterange", "offset": 0, "length": 999})]:
            info = descriptor(data)
            info["operations"][0][key] = value
            bad.append(info)
        for header, value in [("Content-Length", "8"), ("Content-MD5", "invalid")]:
            info = descriptor(data)
            for spec in info["operations"][0]["requiredHeaders"]:
                if spec["key"] == header:
                    spec["value"] = value
            bad.append(info)
        bad.extend([{"version": 2, "operations": []}, {"version": 1, "operations": []}])
        for info in bad:
            transport = OfflineTransport([])
            with self.subTest(info=info), self.assertRaises(ProtocolError):
                self.loop(transport)._upload(info, data)
            self.assertFalse(transport.blobs)

    def test_credential_headers_duplicates_and_injection_rejected(self):
        for header, value in [("Cookie", "offline"), ("Authorization", "offline"),
                              ("Proxy-Authorization", "offline"), ("X-Token", "offline"),
                              ("X-Apple-Cuid", "offline"), ("Host", "blob.invalid"),
                              ("Content-Length", "7"), ("X-Test", "x\r\nInjected: yes"),
                              ("Bad Header", "offline")]:
            info = descriptor(b"offline")
            info["operations"][0]["requiredHeaders"].append({"key": header, "value": value})
            transport = OfflineTransport([])
            with self.subTest(header=header), self.assertRaises(ProtocolError):
                self.loop(transport)._upload(info, b"offline")
            self.assertFalse(transport.blobs)

    def test_generated_headers_and_missing_required_headers(self):
        info = descriptor(b"offline")
        for spec in info["operations"][0]["requiredHeaders"]:
            if spec["key"] in ("Content-Length", "Content-MD5"):
                spec.pop("value")
                spec["clientGenerated"] = True
        transport = OfflineTransport([])
        self.loop(transport)._upload(info, b"offline")
        self.assertEqual(transport.blobs[0][2]["Content-Length"], "7")
        info["operations"][0]["requiredHeaders"] = []
        with self.assertRaises(ProtocolError):
            self.loop(transport)._upload(info, b"offline")

    def test_blob_redirects_fail_without_follow_or_retry(self):
        for code in (302, 307, 401, 500, True):
            transport = OfflineTransport([], blob_status=code)
            with self.subTest(code=code), self.assertRaises(ProtocolError):
                self.loop(transport)._upload(descriptor(b"offline"), b"offline")
            self.assertEqual(len(transport.blobs), 1)

    def test_upload_without_prepare_is_rejected(self):
        cases = [action("upload-track", assets={"audio": {"upload-info": descriptor(b"offline")}}),
                 action("upload-fingerprint", **{"fingerprint-type": "signature", "upload-info": descriptor(b"offline")})]
        for item in cases:
            with self.subTest(item=item), self.assertRaises(ProtocolError):
                self.loop(OfflineTransport([work(item)])).run()

    def test_deadline_before_and_after_transport(self):
        transport = OfflineTransport([])
        with self.assertRaises(WorkLimitError):
            self.loop(transport, clock=lambda: 10).run(deadline=10)
        self.assertFalse(transport.requests)
        now = [0]
        def response(kind, body):
            now[0] = 11
            return {"all-work-completed": True}
        transport = OfflineTransport([response])
        loop = self.loop(transport, clock=lambda: now[0])
        with self.assertRaises(WorkLimitError):
            loop.run(deadline=10)
        self.assertFalse(loop.result.all_work_completed)

    def test_request_limit_and_single_run(self):
        transport = OfflineTransport([{"status": 0}] * 3)
        loop = self.loop(transport)
        with self.assertRaises(WorkLimitError):
            loop.run(max_requests=3)
        self.assertEqual(len(transport.requests), 3)
        with self.assertRaises(ProtocolError):
            loop.run()

    def test_upload_response_limit_and_inline_queue(self):
        fp = action("get-fingerprint", **{"fingerprint-type": "partial"})
        transport = OfflineTransport([{"payload": [{"cloud-id": 7, "actions": [fp]},
                                                  {"cloud-id": "7", "actions": [fp]}]},
                                      {"status": 0}, {"all-work-completed": True}])
        loop = self.loop(transport)
        loop.limit = 1
        loop.run()
        self.assertEqual([kind for kind, _ in transport.requests],
                         ["downloadRequests", "uploadResponses", "uploadResponses"])
        self.assertTrue(all(len(body["payload"]) == 1 for kind, body in transport.requests if kind == "uploadResponses"))

    def test_both_server_backoff_fields_delay_next_poll(self):
        clock = FakeClock()
        transport = OfflineTransport([{"back-off-delay-in-ms": 2000},
            {"retry-in-ms": 3000, "back-off-delay-in-ms": 1000}, {"all-work-completed": True}])
        times = []
        def request(kind, body):
            times.append((kind, clock()))
            return transport.request(kind, body)
        loop = self.loop(transport, clock=clock, sleeper=clock.sleep)
        loop.work_request = request
        loop.run()
        self.assertEqual(times, [("downloadRequests", 0), ("downloadRequests", 2), ("downloadRequests", 5)])
        self.assertEqual(clock.sleeps, [2, 3])

    def test_inline_work_runs_immediately_during_poll_backoff(self):
        clock = FakeClock()
        fp = action("get-fingerprint", **{"fingerprint-type": "partial"})
        transport = OfflineTransport([work(fp, **{"back-off-delay-in-ms": 5000}),
            work(fp, **{"retry-in-ms": 8000}), work(action("complete")), {"all-work-completed": True}])
        times = []
        def request(kind, body):
            times.append((kind, clock()))
            return transport.request(kind, body)
        loop = self.loop(transport, clock=clock, sleeper=clock.sleep)
        loop.work_request = request
        result = loop.run()
        self.assertTrue(result.all_work_completed)
        self.assertEqual(times, [("downloadRequests", 0), ("uploadResponses", 0),
                                 ("uploadResponses", 0), ("downloadRequests", 8)])
        self.assertEqual(clock.sleeps, [8])

    def test_processing_time_counts_towards_poll_backoff(self):
        clock = FakeClock()
        class Provider(NoFingerprintProvider):
            def get_fingerprint(self, media, fingerprint_type):
                clock.now += 2
                return b"partial-fixture"
        transport = OfflineTransport([work(action("get-fingerprint", **{"fingerprint-type": "partial"}),
            **{"back-off-delay-in-ms": 5000}), {"status": 0}, {"all-work-completed": True}])
        self.loop(transport, clock=clock, sleeper=clock.sleep, fingerprint_provider=Provider()).run()
        self.assertEqual(clock.sleeps, [3])
        self.assertEqual(clock.now, 5)

    def test_poll_backoff_obeys_deadline_and_request_limit(self):
        for deadline, requests, expected_wait in [(3, 5, [3]), (None, 1, [])]:
            clock = FakeClock()
            transport = OfflineTransport([{"back-off-delay-in-ms": 10000}])
            loop = self.loop(transport, clock=clock, sleeper=clock.sleep)
            with self.subTest(deadline=deadline, requests=requests), self.assertRaises(WorkLimitError):
                loop.run(max_requests=requests, deadline=deadline)
            self.assertEqual(len(transport.requests), 1)
            self.assertEqual(clock.sleeps, expected_wait)
            self.assertFalse(loop.result.all_work_completed)

    def test_long_backoff_uses_bounded_waits_and_completion_skips_wait(self):
        clock = FakeClock()
        transport = OfflineTransport([{"retry-in-ms": 65000}, {"all-work-completed": True}])
        self.loop(transport, clock=clock, sleeper=clock.sleep).run(deadline=70)
        self.assertEqual(clock.sleeps, [60, 5])
        clock = FakeClock()
        transport = OfflineTransport([work(action("get-fingerprint", **{"fingerprint-type": "partial"}),
            **{"retry-in-ms": 5000}), {"all-work-completed": True}])
        self.loop(transport, clock=clock, sleeper=clock.sleep).run()
        self.assertEqual(clock.sleeps, [])

    def test_invalid_server_backoff_is_rejected(self):
        for key in ("back-off-delay-in-ms", "retry-in-ms"):
            for value in (-1, True, "1000", 1.5):
                clock = FakeClock()
                transport = OfflineTransport([{key: value}])
                with self.subTest(key=key, value=value), self.assertRaises(ProtocolError):
                    self.loop(transport, clock=clock, sleeper=clock.sleep).run()
                self.assertEqual(clock.sleeps, [])

    def test_media_inputs_and_provider_outputs_are_validated(self):
        with self.assertRaises(ValueError):
            TrackMedia(self.audio, True)
        self.signature.write_bytes(b"")
        with self.assertRaises(CapabilityError):
            FileFingerprintProvider().prepare_fingerprint(self.media, "signature")
        with self.assertRaises(CapabilityError):
            WorkLoop._fingerprint_bytes("encoded text")


if __name__ == "__main__":
    unittest.main()
