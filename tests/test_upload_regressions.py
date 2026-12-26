import copy
import hashlib
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch
from hiro.upload import service as m
from hiro.upload.verify import MediaVerificationError

from tests.upload_test_support import isolate_upload_test

class UploadRegressions(unittest.TestCase):
    def setUp(self):
        isolate_upload_test(self)

    def client(self):
        client = object.__new__(m.CloudLibrary)
        client.options = m.UploadOptions(mode='file')
        client.cache = {'tracks': {}}
        client.common = {}
        client.http, client.client, client.session = Mock(), Mock(), Mock()
        client.uploaded_bytes = client.blob_requests = 0
        client._save = Mock()
        client.initialize = Mock()
        client.blobs = None
        client.track = Mock(return_value={'duration': 1000})
        client.declare = Mock(return_value=(7, {'session-id': 'fixture'}))
        client.readback = Mock(return_value={'found': True, 'available': 1, 'match_status': 3, 'universal_id': 'fixture-id'})
        client.guard = Mock()
        client.emit = Mock()
        client.__exit__ = Mock()
        return client

    def test_verification_failure_keeps_progress_and_code(self):
        client = self.client()
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'sample.m4a'
            source.write_text('synthetic fixture', encoding='utf-8')
            @contextmanager
            def prepare(*args, **kwargs):
                yield SimpleNamespace(path=source, metadata={'item-name': 'Fixture', 'duration': 1000, 'sample-rate': 16000, 'size': 17}, transcoded=False)
            with patch.object(m, 'prepare_audio', prepare), patch.object(m, 'CloudLibrary', return_value=client), patch.object(m, '_UploadWork') as loop, patch('hiro.upload.verify.verify_uploaded_media', side_effect=MediaVerificationError('sha256_mismatch')):
                loop.return_value.run.return_value = SimpleNamespace(all_work_completed=True, actions=1)
                result = m.upload_files([source], m.UploadOptions(mode='file'))
        item = result['items'][0]
        self.assertEqual(item['code'], 'sha256_mismatch')
        self.assertEqual(item['stage'], 'media-verification')
        self.assertEqual(item['cloud_id'], 7)
        self.assertTrue(item['work_completed'])
        self.assertTrue(item['library_verified'])
        self.assertFalse(item['retryable'])
        self.assertFalse(item['ok'])

    def test_retry_verification_does_not_declare_or_transfer_again(self):
        client = self.client()
        snapshots = []
        client._save = Mock(side_effect=lambda: snapshots.append(copy.deepcopy(client.cache)))
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'fixture.m4a'
            source.write_text('synthetic', encoding='utf-8')
            with patch.object(m, '_UploadWork') as loop, patch('hiro.upload.verify.verify_uploaded_media', side_effect=MediaVerificationError('sha256_mismatch')):
                loop.return_value.run.return_value = SimpleNamespace(all_work_completed=True, actions=1)
                for _ in range(2):
                    with self.assertRaises(MediaVerificationError):
                        client.upload_one(source, {'item-name': 'Fixture', 'duration': 1000, 'sample-rate': 16000, 'size': 9}, identity_hash=m._digest(source))
                self.assertEqual(loop.call_count, 1)
        self.assertEqual(client.declare.call_count, 1)
        phases = [next(iter(s['tracks'].values())).get('phase') for s in snapshots]
        self.assertIn('declared', phases)
        self.assertIn('transferring', phases)
        self.assertIn('transferred', phases)
        self.assertEqual(phases[-1], 'pending-verification')

    def test_transferred_pending_library_does_not_redeclare(self):
        client = self.client()
        client.readback.return_value = {'found': False}
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'fixture.m4a'
            source.write_text('synthetic', encoding='utf-8')
            with patch.object(m, '_UploadWork') as loop:
                loop.return_value.run.return_value = SimpleNamespace(all_work_completed=True, actions=1)
                for _ in range(2):
                    with self.assertRaises(m.LibraryError):
                        client.upload_one(source, {'item-name': 'Fixture', 'duration': 1000, 'sample-rate': 16000, 'size': 9}, identity_hash=m._digest(source))
                self.assertEqual(loop.call_count, 1)
        self.assertEqual(client.declare.call_count, 1)
        self.assertEqual(client.readback.call_count, 2)

    def test_interrupted_transfer_resumes_saved_work(self):
        client = self.client()
        client.readback.return_value = {'found': True, 'available': 0}
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'fixture.m4a'
            source.write_text('synthetic', encoding='utf-8')
            with patch.object(m, '_UploadWork') as loop:
                loop.return_value.run.side_effect = KeyboardInterrupt
                for _ in range(2):
                    with self.assertRaises(KeyboardInterrupt):
                        client.upload_one(source, {'item-name': 'Fixture', 'duration': 1000, 'sample-rate': 16000, 'size': 9}, identity_hash=m._digest(source))
                self.assertEqual(loop.call_count, 2)
        self.assertEqual(client.declare.call_count, 1)
        self.assertEqual(next(iter(client.cache['tracks'].values()))['phase'], 'transferring')

    def test_declaration_resume_queries_task_before_repeating_submission(self):
        client = self.client()
        del client.declare
        client.bag = {'cloud-library-update-check': 'check'}
        client.cache['library-id'] = 'fixture'
        client._checkpoint = {'update-task': {'update-id': 'fixture', 'url': 'update'}, 'declaration-submitted': True, 'cloud-id': 7, 'metadata-written': True}
        client.post = Mock(return_value={'session-id': 'fixture', 'download-requests-url': 'https://fixture.invalid/download', 'upload-responses-url': 'https://fixture.invalid/upload'})
        with patch.object(m, '_trusted_url', side_effect=lambda value: value):
            cloud_id, _ = client.declare({'persistent-id': 'fixture'})
        self.assertEqual(cloud_id, 7)
        self.assertEqual(client.post.call_count, 1)
        self.assertEqual(client.post.call_args.args[0], 'check-update')

    def test_completed_checkpoint_saved_atomically(self):
        client = self.client()
        client.options = m.UploadOptions(mode='file', verify=False)
        del client._save
        with tempfile.TemporaryDirectory() as directory:
            client.cache_path = Path(directory) / 'checkpoint.json'
            source = Path(directory) / 'fixture.m4a'
            source.write_text('synthetic', encoding='utf-8')
            with patch.object(m, '_UploadWork') as loop:
                loop.return_value.run.return_value = SimpleNamespace(all_work_completed=True, actions=1)
                client.upload_one(source, {'item-name': 'Fixture', 'duration': 1000, 'sample-rate': 16000, 'size': 9}, identity_hash=m._digest(source))
            import json
            saved = next(iter(json.loads(client.cache_path.read_text())['tracks'].values()))
            self.assertEqual(saved['phase'], 'completed')
            self.assertEqual(saved['cloud-id'], 7)
            self.assertNotIn('work-info', saved)
            self.assertFalse(list(Path(directory).glob('.upload-*')))

    def test_arbitrary_extension_bundle_uses_loader_and_never_audio(self):
        from hiro.upload import fingerprint as fp
        document = {'format': fp.FORMAT, 'fixture': True}
        with tempfile.TemporaryDirectory() as directory:
            for suffix in ('.afp', '.data', '', '.m4p'):
                source = Path(directory) / ('fixture' + suffix)
                source.write_text('{"format":"hiro-upload-fingerprint"}', encoding='utf-8-sig')
                with patch.object(fp, 'load_fingerprint', return_value=document) as loader, patch.object(fp, 'generate_fingerprint', side_effect=AssertionError('audio generation forbidden')):
                    provider = fp.FingerprintProvider(source)
                    self.assertEqual(provider.document, document)
                    loader.assert_called_once_with(source.resolve())

    def test_explicit_bundle_rejects_invalid_content_without_audio_fallback(self):
        from hiro.upload import fingerprint as fp
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'fixture.afp'
            source.write_text('invalid document', encoding='utf-8')
            with patch.object(fp, 'generate_fingerprint', side_effect=AssertionError('audio forbidden')):
                with self.assertRaises(fp.FingerprintError):
                    fp.FingerprintProvider(source, input_type='bundle')

    def test_fingerprint_overrides_fail_before_cloud_in_dry_run_and_upload(self):
        metadata = {'item-name': 'Fixture', 'size': 1, 'duration': 1000, 'sample-rate': 16000}
        document = {'metadata': metadata, 'bytes': 20}
        for field, value in [('title', ''), ('track_number', 65536), ('track_count', 65536), ('year', 1)]:
            for dry_run in (True, False):
                with self.subTest(field=field, dry_run=dry_run), patch('hiro.upload.fingerprint.FingerprintProvider', return_value=SimpleNamespace(document=document)), patch.object(m, 'CloudLibrary') as cloud:
                    result = m.upload_files(['fixture.afp'], m.UploadOptions(mode='fingerprint', **{field: value}), dry_run=dry_run)
                    self.assertEqual(result['failed_count'], 1)
                    self.assertEqual(result['items'][0]['code'], 'invalid_input')
                    self.assertIn('field=', result['items'][0]['error'])
                    cloud.assert_not_called()

    def test_shared_metadata_numeric_boundaries(self):
        from hiro.upload.media import validate_upload_metadata
        metadata = {'item-name': ' Fixture ', 'size': 1, 'duration': 1000, 'sample-rate': 16000}
        valid = validate_upload_metadata(dict(metadata, **{'track-number': 65535, 'track-count': 65535, 'year': 9999}))
        self.assertEqual(valid['item-name'], 'Fixture')
        for field, value in [('size', 2**32), ('duration', 2**32), ('sample-rate', True), ('bit-rate', 65536), ('artist-name', 1), ('item-name', '  ')]:
            with self.subTest(field=field), self.assertRaises(m.ConfigError):
                validate_upload_metadata(dict(metadata, **{field: value}))

    def test_summary_distinguishes_transfer_match_and_reuse(self):
        from hiro.cli_upload import _format_upload_summary
        for flags, expected in [({}, 'uploaded:'), ({'matched': True}, 'matched:'), ({'matched': True, 'reused': True}, 'reused:')]:
            item = {'ok': True, 'source': 'fixture.m4a', 'source_size': 100, 'transferred_bytes': 0, 'work_completed': True, 'library_verified': True, **flags}
            result = {'total': 1, 'succeeded_count': 1, 'failed_count': 0, 'items': [item]}
            text = _format_upload_summary(result, verify=True)
            self.assertIn(expected, text)
            self.assertIn('source_size=100 B', text)
            self.assertIn('transferred=0 B', text)
            self.assertNotIn('| size=', text)

    def test_summary_failure_displays_completed_remote_stage(self):
        from hiro.cli_upload import _format_upload_summary
        item = {'source': 'fixture.m4a', 'ok': False, 'cloud_id': 7, 'work_completed': True, 'library_verified': True, 'code': 'sha256_mismatch', 'stage': 'media-verification', 'error': 'verification failed', 'retryable': False}
        text = _format_upload_summary({'items': [item]}, verify=True)
        for value in ('cloud_id=7', 'work=complete', 'library=verified', 'code=sha256_mismatch', 'stage=media-verification', 'retryable=no'):
            self.assertIn(value, text)

    def test_arbitrary_verification_text_is_not_exposed(self):
        result = m._upload_error(MediaVerificationError('untrusted text'), 'media-verification')
        self.assertEqual(result['code'], 'media_verification_failed')
        self.assertNotIn('untrusted', result['error'])