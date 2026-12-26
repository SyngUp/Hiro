"""Offline integration checks for formal upload orchestration."""
import base64
import gzip
import hashlib
import json
from pathlib import Path
import plistlib
import ssl
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from tests.upload_test_support import isolate_upload_test

from hiro.upload import UploadOptions, upload_files
from hiro.upload import service as module
from hiro.upload.core import CapabilityError, TrackMedia
from hiro.upload.protocol import LibraryError, field, integer, metadata_item, number, parse_dmap, tlv


class UploadServiceTests(unittest.TestCase):
    def setUp(self):
        isolate_upload_test(self)

    def test_decode_accepts_bag_json_and_gzip_plist(self):
        for body in (b'{"urlBag":{"x":1}}', gzip.compress(plistlib.dumps({"urlBag": {"x": 1}}))):
            self.assertEqual(module.CloudLibrary.decode(SimpleNamespace(status=200, body=body)), {"urlBag": {"x": 1}})
        with self.assertRaises(LibraryError):
            module.CloudLibrary.decode(SimpleNamespace(status=200, body=b"not a response"))

    def test_service_origin_rejects_deceptive_hosts(self):
        for url in ("http://upload.example.invalid/x", "https://p1-buy.itunes.apple.com.evil.invalid/x", "https://user@p1-buy.itunes.apple.com/x", "https://p1-buy.itunes.apple.com:444/x"):
            with self.assertRaises(LibraryError): module._trusted_url(url)

    def test_dmap_metadata_round_trip_and_corrupt_rejection(self):
        metadata = {"item-name": "Title", "album-artist": "Album Artist", "duration": 15000, "size": 17, "sample-rate": 44100, "bit-rate": 96}
        parsed = parse_dmap(metadata_item(metadata, 9))
        self.assertEqual(field(parsed, "asaa"), b"Album Artist")
        self.assertEqual(number(parsed, "miid"), 9)
        with self.assertRaises(LibraryError): parse_dmap(b"abcd" + bytes.fromhex("00000010"))

    def test_auto_accepts_uppercase_document_digest_and_direct_does_not_generate(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "song.m4a"
            source.write_bytes(b"sample audio")
            metadata = {"item-name": "Title", "duration": 1000, "sample-rate": 44100, "size": 12}
            from contextlib import contextmanager
            @contextmanager
            def prepare(*args, **kwargs):
                yield SimpleNamespace(source=source, path=source, metadata=metadata, transcoded=False)
            document = {"source_sha256": hashlib.sha256(source.read_bytes()).hexdigest().upper(), "bytes": 400}
            fake_provider = SimpleNamespace(document=document)
            with patch.object(module, "prepare_audio", prepare), patch("hiro.upload.fingerprint.FingerprintProvider", return_value=fake_provider) as provider:
                auto = upload_files([source], UploadOptions(mode="auto"), dry_run=True)
                direct = upload_files([source], UploadOptions(mode="file"), dry_run=True)
            self.assertEqual(auto["succeeded_count"], 1)
            self.assertEqual(direct["succeeded_count"], 1)
            provider.assert_called_once()

    def test_batch_validation_continues_without_initializing_network(self):
        with patch.object(module, "prepare_audio", side_effect=module.ConfigError("invalid source")), patch.object(module, "CloudLibrary") as client:
            result = upload_files(["one.m4a", "two.m4a"], UploadOptions(mode="file"))
        self.assertEqual(result["failed_count"], 2)
        client.assert_not_called()

    def test_only_fingerprint_never_reads_or_uploads_audio(self):
        blob = Mock()
        loop = module._UploadWork({}, {"session-id": "fixture"}, {9: TrackMedia(Path("missing-audio.m4a"), 15000)}, Mock(), blob, mode="fingerprint", fingerprint_document={"audio_sha256": "ab"*32})
        result = loop._action({"cloud-id": 9}, {"action": "hash-track", "assets": {"audio": {"hash-type": "sha256"}}})
        self.assertEqual(result["assets"]["audio"]["hash-value"], "AB"*32)
        for action in ("prepare-track", "upload-track"):
            with self.assertRaises(CapabilityError): loop._action({"cloud-id": 9}, {"action": action})
        blob.assert_not_called()

    def test_direct_mode_declines_all_fingerprint_actions(self):
        provider = Mock()
        loop = module._UploadWork({}, {"session-id": "fixture"}, {}, Mock(), Mock(), mode="file", fingerprint_provider=provider)
        for action in ("get-fingerprint", "prepare-fingerprint", "upload-fingerprint"):
            result = loop._action({"cloud-id": 9}, {"action": action, "fingerprint-type": "signature", "response-data": {"opaque": b"context"}})
            self.assertEqual(result["status"], -50)
            self.assertEqual(result["response-data"], {"opaque": b"context"})
        provider.prepare_fingerprint.assert_not_called()

    def test_duplicate_track_mapping_rejected_before_metadata(self):
        client = object.__new__(module.CloudLibrary)
        client.common = {}
        client.bag = {"cloud-library-update-request": "request", "cloud-library-update-check": "check"}
        client.cache = {"library-id": "id"}
        client.wait = Mock()
        client.daap = Mock()
        client.post = Mock(side_effect=[{"update-id": "id", "url": "update"}, {}, {"additional-fields-url": "more"}, {"tracks": [{"persistent-id": "a", "cloud-id": 1}, {"persistent-id": "a", "cloud-id": 2}]}])
        with self.assertRaisesRegex(LibraryError, "Duplicate"): client.declare({"persistent-id": "a"})
        client.daap.assert_not_called()

    def test_post_scopes_storefront_but_preserves_cookie_jar_and_wire(self):
        client = object.__new__(module.CloudLibrary)
        client.guard = Mock()
        client.emit = Mock()
        client.clock = SimpleNamespace(now=lambda: 0)
        client.common = {"cuid": "fixture"}
        original_jar = object()
        client.session = SimpleNamespace(storefront="143441-1,29", cookies=original_jar)
        client.client = Mock()
        client.client.request.return_value = SimpleNamespace(status=200, body=plistlib.dumps({"status": 0}))
        body = {"payload": [{"data": b"opaque"}]}
        client.post("fixture", "https://p1-buy.itunes.apple.com/work", body)
        args = client.client.request.call_args.args
        self.assertEqual(client.session.storefront, "143441-1,29")
        self.assertEqual(args[0].storefront, "143441-1,42 t:musicstore1")
        self.assertIs(args[0].cookies, original_jar)
        self.assertEqual(plistlib.loads(gzip.decompress(args[2])), body)

    def test_deadline_prevents_post_after_budget_exhaustion(self):
        client = object.__new__(module.CloudLibrary)
        client.deadline = 0
        client.http = Mock()
        with self.assertRaises(LibraryError): client.raw("https://service.invalid/", b"")
        client.http.request.assert_not_called()

    def test_explicit_tls_limits_cover_native_and_wrapped_context(self):
        from hiro.net import _configure_tls_versions, _raw_ssl_context_cls
        context = _raw_ssl_context_cls()(ssl.PROTOCOL_TLS_CLIENT)
        _configure_tls_versions(context, ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(context.maximum_version, ssl.TLSVersion.TLSv1_3)


    def test_network_retry_stops_at_shared_deadline(self):
        from hiro.errors import NetError
        import httpx
        clock = [0.0]
        def fail(*args, **kwargs):
            self.assertEqual(kwargs["retries"], 0)
            try:
                raise httpx.ConnectError("offline")
            except httpx.ConnectError as cause:
                raise NetError("transport failure") from cause
        client = object.__new__(module.CloudLibrary)
        client.deadline = 1.0
        client.options = UploadOptions(retries=5)
        client.http = SimpleNamespace(request=Mock(side_effect=fail))
        with patch.object(module.time, "monotonic", side_effect=lambda: clock[0]), patch.object(module.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)):
            with self.assertRaisesRegex(LibraryError, "deadline"): client.raw("https://fixture.invalid/bag", method="GET")
        self.assertLessEqual(clock[0], 1.0)
        self.assertEqual(client.http.request.call_count, 2)

    def test_snapshot_is_stable_and_removed_after_use(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.m4a"
            source.write_bytes(b"original")
            with module._stable_audio(source) as frozen:
                source.write_bytes(b"changed")
                self.assertEqual(frozen.read_bytes(), b"original")
            self.assertFalse(frozen.exists())

    def test_catalog_match_verifies_library_without_original_byte_comparison(self):
        client = object.__new__(module.CloudLibrary)
        client.options = UploadOptions(mode="auto")
        client.cache = {"tracks": {}}
        client.uploaded_bytes = client.blob_requests = 0
        client.common = {}
        client._save = Mock()
        client.track = Mock(return_value={"duration": 1000})
        client.declare = Mock(return_value=(7, {"session-id": "work"}))
        client.readback = Mock(return_value={"found": True, "available": 1, "match_status": 2, "universal_id": "i.fixture"})
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "audio.m4a"
            source.write_bytes(b"source")
            with patch.object(module, "_UploadWork") as loop, patch("hiro.upload.verify.verify_uploaded_media") as verify:
                loop.return_value.run.return_value = SimpleNamespace(all_work_completed=True, actions=3)
                result = client.upload_one(source, {"item-name": "Title", "duration": 1000, "sample-rate": 44100, "size": 6}, identity_hash=module._digest(source))
            verify.assert_not_called()
            self.assertTrue(result["matched"])
            self.assertEqual(result["verification"], "library-only")
            self.assertFalse(result["media_verified"])

    def test_proxy_media_transfer_uses_proxy_and_no_direct_connection(self):
        from hiro.upload import verify as media
        response = Mock()
        response.status_code = 200
        response.headers = {"Content-Length": "4"}
        tls = SimpleNamespace(version=lambda: "TLSv1.3")
        stream = SimpleNamespace(get_extra_info=lambda key: tls if key == "ssl_object" else None)
        response.extensions = {"network_stream": stream}
        response.iter_raw.return_value = iter([b"data"])
        http = SimpleNamespace(timeout=2, proxy="http://proxy.invalid:9000", deadline=None)
        blocks = []
        with patch.object(media.httpx, "Client") as factory, patch.object(media, "HTTPSConnection") as direct:
            factory.return_value.__enter__.return_value.stream.return_value.__enter__.return_value = response
            result = media._transfer(http, object(), "GET", "https://asset.invalid/audio", {}, None, blocks.append, 10)
        self.assertEqual(result, 4)
        self.assertEqual(b"".join(blocks), b"data")
        self.assertEqual(factory.call_args.kwargs["proxy"], "http://proxy.invalid:9000")
        self.assertFalse(factory.call_args.kwargs["follow_redirects"])
        direct.assert_not_called()

    def test_batch_recreates_failed_initialization_context(self):
        from contextlib import contextmanager
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "audio.m4a"
            source.write_bytes(b"source")
            @contextmanager
            def prepare(*args, **kwargs):
                yield SimpleNamespace(path=source, source=source, metadata={"item-name": "Title", "duration": 1000, "sample-rate": 44100, "size": 6}, transcoded=False)
            made = []
            def construct(*args, **kwargs):
                client = MagicMock()
                client.initialize.side_effect = LibraryError("initialization failed")
                made.append(client)
                return client
            with patch.object(module, "prepare_audio", prepare), patch.object(module, "CloudLibrary", side_effect=construct):
                result = upload_files([source, source], UploadOptions(mode="file"))
        self.assertEqual(result["failed_count"], 2)
        self.assertEqual(len(made), 2)
        for client in made:
            client.__exit__.assert_called_once()
            client.upload_one.assert_not_called()

    def test_completed_identical_input_reuses_current_available_entry(self):
        client = object.__new__(module.CloudLibrary)
        client.options = UploadOptions(mode="file", verify=False)
        metadata = {"item-name": "Title", "duration": 1000, "sample-rate": 44100, "size": 6}
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "audio.m4a"
            source.write_bytes(b"source")
            digest = module._digest(source)
            key = hashlib.sha256((digest + json.dumps(metadata, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()
            client.cache = {"tracks": {key: {"persistent-id": "stable", "cloud-id": 7}}}
            client.uploaded_bytes = client.blob_requests = 0
            client.common = {}
            client._save = Mock()
            client.emit = Mock()
            client.track = Mock(return_value={"duration": 1000})
            client.declare = Mock()
            client.readback = Mock(return_value={"found": True, "available": 1, "match_status": 3, "universal_id": "i.fixture"})
            result = client.upload_one(source, metadata, identity_hash=digest)
        client.declare.assert_not_called()
        self.assertTrue(result["reused"])
        self.assertEqual(result["uploaded_bytes"], 0)
        self.assertEqual(result["actions"], 0)

    def test_missing_global_login_state_is_not_a_per_file_failure(self):
        from contextlib import contextmanager
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "audio.m4a"
            source.write_bytes(b"source")
            @contextmanager
            def prepare(*args, **kwargs):
                yield SimpleNamespace(path=source, source=source, metadata={"item-name": "Title", "duration": 1000, "sample-rate": 44100, "size": 6}, transcoded=False)
            client = MagicMock()
            client.initialize.side_effect = module.ConfigError("missing session")
            with patch.object(module, "prepare_audio", prepare), patch.object(module, "CloudLibrary", return_value=client):
                with self.assertRaises(module.ConfigError): upload_files([source], UploadOptions(mode="file"))
        client.__exit__.assert_called_once()

if __name__ == "__main__":
    unittest.main()
