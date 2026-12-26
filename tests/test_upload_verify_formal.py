"""媒体回读的离线网络边界与原子安装测试。"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import ssl
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tests.upload_test_support import isolate_upload_test

from hiro.upload import verify as media


class Reply:
    def __init__(self, body=b'', status=200, headers=None):
        self.status = status
        self.headers = headers or {}
        self.body = io.BytesIO(body)
        self.closed = False

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read(self, size):
        return self.body.read(size)

    def close(self):
        self.closed = True


class Network:
    def __init__(self, replies, version='TLSv1.3'):
        self.replies = list(replies)
        self.connections = []
        self.version = version

    def connect(self, host, *, port, context, timeout):
        network = self

        class Connection:
            sock = None
            closed = False

            def connect(self):
                self.sock = SimpleNamespace(version=lambda: network.version)

            def request(self, method, target, *, body, headers):
                self.call = {'host': host, 'port': port, 'context': context,
                             'timeout': timeout, 'method': method,
                             'target': target, 'body': body, 'headers': headers}

            def getresponse(self):
                if not network.replies:
                    raise AssertionError('unexpected network request')
                return network.replies.pop(0)

            def close(self):
                self.closed = True

        connection = Connection()
        self.connections.append(connection)
        return connection


class VerifyUploadedMediaTests(unittest.TestCase):
    def setUp(self):
        isolate_upload_test(self)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        self.source = root / 'source.m4a'
        self.destination = root / 'verified.m4a'
        self.payload = b'fixture-only-media-bytes'
        self.source.write_bytes(self.payload)
        self.destination.write_bytes(b'previous-output')
        self.http = SimpleNamespace(context=ssl.create_default_context(), timeout=5)
        self.store = object()
        self.session = SimpleNamespace(user_agent='fixture-user-agent')
        self.asset = {'URL': 'https://media.example.test/fixture.m4a?ticket=fixture-only',
                      'metadata': {'fileExtension': 'm4a'}}
        self.tokens = SimpleNamespace(api_token='fixture-api-value',
                                      media_user_token='fixture-user-value')
        self.events = []
        self.token_api = self.enterContext(patch.object(media.live, 'acquire_amp_tokens',
                                                       return_value=self.tokens))

    def replies(self, asset=None, download=None):
        return [Reply(json.dumps({'data': [{'id': 'fixture-song'}]}).encode()),
                Reply(json.dumps({'songList': [{'assets': [self.asset] if asset is None else ([asset] if isinstance(asset, dict) else asset)}]}).encode()),
                download or Reply(self.payload)]

    def run_verify(self, network):
        with patch.object(media, 'HTTPSConnection', side_effect=network.connect):
            return media.verify_uploaded_media(self.http, self.store, self.session,
                                               'fixture-song', self.source,
                                               self.destination, event=self.events.append)

    def assert_unpublished(self):
        self.assertEqual(self.destination.read_bytes(), b'previous-output')
        self.assertEqual(list(self.destination.parent.glob('.media-*.tmp')), [])

    def test_success_is_atomic_and_credentials_stay_on_fixed_api_requests(self):
        replies = self.replies()
        network = Network(replies)
        real_replace = media.os.replace

        def install(source, destination):
            self.assertEqual(self.destination.read_bytes(), b'previous-output')
            self.assertEqual(Path(source).read_bytes(), self.payload)
            real_replace(source, destination)

        with patch.object(media.os, 'replace', side_effect=install) as replace:
            result = self.run_verify(network)
        replace.assert_called_once()
        self.token_api.assert_called_once_with(self.store, self.session)
        self.assertEqual(result['media_verified'], True)
        self.assertEqual(result['sha256'], hashlib.sha256(self.payload).hexdigest())
        self.assertEqual(result['bytes'], len(self.payload))
        self.assertEqual(result['status'], 'verified')
        self.assertEqual(result['tls']['negotiated'], 'TLSv1.3')
        self.assertEqual(self.destination.read_bytes(), self.payload)
        self.assertEqual(len(network.connections), 3)
        calls = [connection.call for connection in network.connections]
        self.assertEqual([call['method'] for call in calls], ['GET', 'POST', 'GET'])
        self.assertEqual(calls[0]['host'], media._https_parts(media.LIBRARY_BASE).hostname)
        self.assertEqual(calls[1]['host'], media._https_parts(media.PLAYBACK_URL).hostname)
        self.assertTrue(calls[0]['target'].endswith('?include=catalog&extend=extendedAssetUrls'))
        self.assertEqual(json.loads(calls[1]['body']),
                         {'universalLibraryId': 'fixture-song', 'language': 'en-US'})
        for call in calls[:2]:
            self.assertEqual(call['headers']['Authorization'], 'Bearer fixture-api-value')
            self.assertEqual(call['headers']['media-user-token'], 'fixture-user-value')
            self.assertEqual(call['headers']['User-Agent'], 'fixture-user-agent')
            self.assertEqual(call['headers']['Origin'],
                             'https://music.apple.com')
        self.assertEqual(calls[2]['headers'], {'Accept-Encoding': 'identity'})
        for call in calls:
            self.assertFalse(any(key.lower() == 'cookie' for key in call['headers']))
            self.assertIs(call['context'], self.http.context)
        self.assertTrue(all(connection.closed for connection in network.connections))
        self.assertTrue(all(reply.closed for reply in replies))
        self.assertEqual(self.http.context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(self.http.context.maximum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(self.http.context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(self.http.context.check_hostname)
        serialized = json.dumps([result, self.events])
        for secret in ('fixture-api-value', 'fixture-user-value', 'ticket=', 'https://'):
            self.assertNotIn(secret, serialized)

    def test_tls_version_bounds_reach_native_and_wrapped_contexts(self):
        import truststore
        from hiro.net import _configure_tls_versions, _raw_ssl_context_cls
        native = _raw_ssl_context_cls()(ssl.PROTOCOL_TLS_CLIENT)
        wrapped = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with patch.object(ssl, "SSLContext", truststore.SSLContext):
            for context in (native, wrapped):
                with self.subTest(context_type=type(context).__module__):
                    _configure_tls_versions(context, ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3)
                    self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_3)
                    self.assertEqual(context.maximum_version, ssl.TLSVersion.TLSv1_3)
                    self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                    self.assertTrue(context.check_hostname)

    def test_session_without_user_agent_uses_default(self):
        self.session = object()
        network = Network(self.replies())
        self.assertTrue(self.run_verify(network)['media_verified'])
        for connection in network.connections[:2]:
            self.assertEqual(connection.call['headers']['User-Agent'], 'Hiro')

    def test_playback_dialog_stops_before_asset_processing(self):
        replies = self.replies()
        replies[1] = Reply(json.dumps({'dialog': {'message': 'fixture-only'}}).encode())
        network = Network(replies)
        with self.assertRaisesRegex(media.MediaVerificationError, '^playback_dialog$'):
            self.run_verify(network)
        self.assertEqual(len(network.connections), 2)
        self.assert_unpublished()

    def test_song_metadata_does_not_replace_asset_metadata(self):
        asset = {'URL': self.asset['URL']}
        replies = self.replies()
        replies[1] = Reply(json.dumps({'songList': [{'assets': [asset],
            'metadata': {'fileExtension': 'm4a'}}]}).encode())
        with self.assertRaisesRegex(media.MediaVerificationError, '^m4a_asset_required$'):
            self.run_verify(Network(replies))
        self.assert_unpublished()

    def test_direct_asset_object_is_rejected(self):
        replies = self.replies()
        replies[1] = Reply(json.dumps({'songList': [{'assets': self.asset}]}).encode())
        network = Network(replies)
        with self.assertRaisesRegex(media.MediaVerificationError, '^single_asset_required$'):
            self.run_verify(network)
        self.assertEqual(len(network.connections), 2)
        self.assert_unpublished()

    def test_asset_metadata_remains_authoritative(self):
        replies = self.replies()
        replies[1] = Reply(json.dumps({'songList': [{'assets': [self.asset],
            'metadata': {'fileExtension': 'm3u8'}}]}).encode())
        self.assertTrue(self.run_verify(Network(replies))['media_verified'])

    def test_non_https_and_userinfo_assets_stop_before_download(self):
        for url in ('http://media.example.test/file.m4a',
                    'https://user:pass@media.example.test/file.m4a',
                    'https://media.example.test:444/file.m4a',
                    'https://media.example.test/file.m4a#fragment',
                    'https://media.example.test/file.m4a\n'):
            with self.subTest(url=url):
                asset = {**self.asset, 'URL': url}
                network = Network(self.replies(asset=asset))
                with self.assertRaises(media.MediaVerificationError):
                    self.run_verify(network)
                self.assertEqual(len(network.connections), 2)
                self.assert_unpublished()

    def test_media_redirect_is_rejected_without_second_request(self):
        network = Network(self.replies(download=Reply(status=302, headers={
            'Location': 'https://other.example.test/file?private=fixture'})))
        with self.assertRaisesRegex(media.MediaVerificationError, '^redirect_rejected$'):
            self.run_verify(network)
        self.assertEqual(len(network.connections), 3)
        self.assert_unpublished()

    def test_library_redirect_cannot_forward_authorization(self):
        network = Network([Reply(status=307, headers={
            'Location': 'https://other.example.test/file?private=fixture'})])
        with self.assertRaisesRegex(media.MediaVerificationError, '^redirect_rejected$'):
            self.run_verify(network)
        self.assertEqual(len(network.connections), 1)
        self.assert_unpublished()

    def test_multiple_assets_and_empty_lists_are_rejected(self):
        for assets in ([self.asset, self.asset], []):
            with self.subTest(count=len(assets)):
                network = Network(self.replies(asset=assets))
                with self.assertRaisesRegex(media.MediaVerificationError, 'single_asset_required'):
                    self.run_verify(network)
                self.assertEqual(len(network.connections), 2)
                self.assert_unpublished()

    def test_hash_mismatch_preserves_destination(self):
        network = Network(self.replies(download=Reply(b'unrelated-content')))
        with self.assertRaisesRegex(media.MediaVerificationError, '^sha256_mismatch$'):
            self.run_verify(network)
        self.assert_unpublished()

    def test_both_announced_and_streamed_oversize_are_bounded(self):
        self.source.write_bytes(b'1234567')
        for reply in (Reply(b'ignored', headers={'Content-Length': '9'}), Reply(b'123456789')):
            with self.subTest(headers=reply.headers), patch.object(media, 'MAX_MEDIA_BYTES', 8):
                network = Network(self.replies(download=reply))
                with self.assertRaisesRegex(media.MediaVerificationError, '^size_limit_exceeded$'):
                    self.run_verify(network)
                self.assert_unpublished()

    def test_wrong_extension_and_protected_assets_stop(self):
        for asset in ({**self.asset, 'metadata': {'fileExtension': 'm3u8'}},
                      {**self.asset, 'isProtected': True}):
            with self.subTest(asset=asset):
                network = Network(self.replies(asset=asset))
                with self.assertRaises(media.MediaVerificationError):
                    self.run_verify(network)
                self.assertEqual(len(network.connections), 2)
                self.assert_unpublished()

    def test_insecure_context_is_rejected_before_token_api(self):
        self.http.context.check_hostname = False
        self.http.context.verify_mode = ssl.CERT_NONE
        with self.assertRaisesRegex(media.MediaVerificationError, 'verified_tls_context_required'):
            self.run_verify(Network([]))
        self.token_api.assert_not_called()
        self.assert_unpublished()

    def test_tls_downgrade_stops_before_authorized_request(self):
        network = Network(self.replies(), version='TLSv1.2')
        with self.assertRaisesRegex(media.MediaVerificationError, '^tls13_required$'):
            self.run_verify(network)
        self.assertEqual(len(network.connections), 1)
        self.assertFalse(hasattr(network.connections[0], 'call'))
        self.assert_unpublished()

    def test_token_errors_are_sanitized(self):
        self.token_api.side_effect = RuntimeError('fixture-api-value https://example.test/?private=x')
        with self.assertRaisesRegex(media.MediaVerificationError, '^token_acquisition_failed$'):
            self.run_verify(Network([]))
        self.assert_unpublished()

    def test_transport_errors_are_sanitized(self):
        with patch.object(media, 'HTTPSConnection', side_effect=OSError('https://example.test/?private=x')):
            with self.assertRaisesRegex(media.MediaVerificationError, '^media_verification_failed$'):
                media.verify_uploaded_media(self.http, self.store, self.session,
                                            'fixture-song', self.source, self.destination)
        self.assert_unpublished()

    def test_content_length_mismatch_is_not_published(self):
        network = Network(self.replies(download=Reply(self.payload, headers={
            'Content-Length': str(len(self.payload) + 1)})))
        with self.assertRaisesRegex(media.MediaVerificationError, '^incomplete_response$'):
            self.run_verify(network)
        self.assert_unpublished()

    def test_source_change_is_not_published(self):
        real_digest = media._source_digest
        original = real_digest(self.source)
        with patch.object(media, '_source_digest', side_effect=[original, ('changed', 1)]):
            with self.assertRaisesRegex(media.MediaVerificationError, '^source_changed$'):
                self.run_verify(Network(self.replies()))
        self.assert_unpublished()

    def test_observer_failure_after_install_does_not_reverse_success(self):
        def event(data):
            if data['stage'] == 'media':
                raise ValueError('observer failure')
        network = Network(self.replies())
        with patch.object(media, 'HTTPSConnection', side_effect=network.connect):
            result = media.verify_uploaded_media(self.http, self.store, self.session,
                                                  'fixture-song', self.source,
                                                  self.destination, event=event)
        self.assertTrue(result['media_verified'])
        self.assertEqual(self.destination.read_bytes(), self.payload)


if __name__ == '__main__':
    unittest.main()
