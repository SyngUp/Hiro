"""指纹包文件事务与生成消费契约；只使用结构字节，不生成音频。"""
import base64
import copy
import hashlib
import json
import os
import struct
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

from hiro.upload import fingerprint as fp
from tests.upload_test_support import isolate_upload_test


def fixture_document(source):
    raw = bytearray(56)
    for band in range(4):
        raw.extend(struct.pack('<II', 0x60030040 + band, 5))
        raw.extend(struct.pack('<BHH', 1, 1, 1) + bytes(3))
    length = len(raw) - 48
    struct.pack_into('<IIII', raw, 0, 0xCAFE2580, 0, length, 0x43006010)
    struct.pack_into('<I', raw, 28, 3 << 27)
    struct.pack_into('<I', raw, 40, 128 + 3840)
    struct.pack_into('<II', raw, 48, 0x40000000, length)
    struct.pack_into('<I', raw, 4, zlib.crc32(raw[8:]) & 0xFFFFFFFF)
    value = struct.pack('<III', 0x25802580, 2, 12) + raw
    data = source.read_bytes()
    digest = hashlib.sha256(data).hexdigest().upper()
    return {'format': fp.FORMAT, 'version': fp.VERSION, 'kind': 'signature',
            'source': source.name, 'duration_ms': 8, 'sample_rate': 16000,
            'bytes': len(value), 'sha256': hashlib.sha256(value).hexdigest().upper(),
            'value': base64.b64encode(value).decode('ascii'), 'peak_count': 4,
            'file_size': len(data), 'source_sha256': digest, 'audio_sha256': digest,
            'metadata': {'filename': source.name, 'size': len(data), 'duration': 1000,
                         'sample-rate': 16000, 'bit-rate': 256, 'audio-codec': 1,
                         'audio-codec-sub-type': 0, 'track-number': 0, 'track-count': 0,
                         'item-name': 'Fixture', 'title': 'Fixture', 'artist-name': '',
                         'playlist-name': '', 'album-artist': '', 'format': 'wav'}}


class FingerprintPackageTests(unittest.TestCase):
    def setUp(self):
        isolate_upload_test(self)
        self.source = Path('fixture.wav').resolve()
        self.source.write_text('synthetic input only', encoding='utf-8')
        self.document = fixture_document(self.source)
        generated = patch.object(fp, 'generate_fingerprint', side_effect=lambda *args, **kwargs: copy.deepcopy(self.document))
        self.generate = generated.start()
        self.addCleanup(generated.stop)

    def output(self, name='fixture.json', document=None):
        target = Path(name)
        target.write_text(json.dumps(self.document if document is None else document), encoding='utf-8')
        return target

    def test_default_output_is_atomic_and_does_not_clobber(self):
        result = fp.compute_fingerprint(self.source)
        target = self.source.with_suffix('.wav.fingerprint.json')
        self.assertEqual(Path(result['output']), target)
        self.assertEqual(fp.load_fingerprint(target), self.document)
        self.assertNotIn('value', result)
        before = target.read_bytes()
        with self.assertRaises(FileExistsError):
            fp.compute_fingerprint(self.source)
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(self.generate.call_count, 1)

    def test_generate_then_consume_arbitrary_extensions_without_source(self):
        targets = []
        for name in ('bundle.afp', 'bundle.data', 'bundle'):
            target = Path(name)
            fp.compute_fingerprint(self.source, target)
            targets.append(target)
        self.source.unlink()
        for target in targets:
            self.assertEqual(fp.FingerprintProvider(target).document, self.document)
            self.assertEqual(fp.FingerprintProvider(target, input_type='bundle').document, self.document)

    def test_provider_mapping_and_unsupported_partial(self):
        provider = fp.FingerprintProvider(self.document)
        self.assertIsNone(provider.get_fingerprint(None, 'partial'))
        with self.assertRaises(fp.CapabilityError):
            provider.prepare_fingerprint(None, 'partial')
        self.assertEqual(provider.get_fingerprint(None, 'signature'), base64.b64decode(self.document['value']))
        copied = provider.document
        copied['metadata']['size'] = 0
        self.assertEqual(provider.document['metadata']['size'], self.document['file_size'])

    def test_lazy_audio_provider_does_not_extract_partial(self):
        provider = fp.FingerprintProvider(self.source, input_type='audio')
        self.assertIsNone(provider.get_fingerprint(None, 'partial'))
        self.generate.assert_not_called()
        self.assertEqual(provider.document, self.document)
        self.assertEqual(provider.document, self.document)
        self.generate.assert_called_once()

    def test_replace_failure_preserves_existing_bundle(self):
        target = self.output()
        before = target.read_bytes()
        with patch.object(fp.os, 'replace', side_effect=OSError('fixture failure')):
            with self.assertRaises(OSError):
                fp.compute_fingerprint(self.source, target, overwrite=True)
        self.assertEqual(target.read_bytes(), before)
        self.assertFalse(list(Path('.').glob('.hiro-fingerprint-*.tmp')))

    def test_no_clobber_race_preserves_other_writer(self):
        target = Path('race.afp')
        link = os.link
        def race(source, destination):
            target.write_text('other writer', encoding='utf-8')
            return link(source, destination)
        with patch.object(fp.os, 'link', side_effect=race):
            with self.assertRaises(FileExistsError):
                fp.compute_fingerprint(self.source, target)
        self.assertEqual(target.read_text(), 'other writer')
        self.assertFalse(list(Path('.').glob('.hiro-fingerprint-*.tmp')))

    def test_bundle_contains_source_name_only(self):
        result = fp.compute_fingerprint(self.source)
        document = fp.load_fingerprint(result['output'])
        self.assertEqual(document['source'], self.source.name)
        self.assertNotIn(str(self.source.parent), json.dumps(document))

    def test_payload_and_metadata_tampering_are_rejected(self):
        for update in ({'format': 'other'}, {'version': True}, {'kind': 'partial'},
                       {'source': '../fixture.wav'}, {'bytes': 1}, {'value': '***'},
                       {'sha256': 'F' * 64}, {'source_sha256': 'bad'}, {'metadata': {}},
                       {'metadata': {**self.document['metadata'], 'size': 0}},
                       {'metadata': {**self.document['metadata'], 'track-number': 65536}}):
            with self.subTest(update=update), self.assertRaises(fp.FingerprintError):
                fp.load_fingerprint(self.output(document={**self.document, **update}))

    def test_crc_rejected_even_with_updated_outer_checksum(self):
        document = copy.deepcopy(self.document)
        value = bytearray(base64.b64decode(document['value']))
        value[-1] ^= 1
        document['value'] = base64.b64encode(value).decode('ascii')
        document['sha256'] = hashlib.sha256(value).hexdigest().upper()
        with self.assertRaisesRegex(fp.FingerprintError, '^Signature CRC verification failed[.]$'):
            fp.FingerprintProvider(document)

    def test_duplicate_json_fields_and_invalid_bundle_do_not_generate(self):
        target = Path('duplicate.afp')
        target.write_text('{"format":1,"format":2}', encoding='utf-8')
        with self.assertRaises(fp.FingerprintError):
            fp.FingerprintProvider(target)
        target.write_text('invalid document', encoding='utf-8')
        with self.assertRaises(fp.FingerprintError):
            fp.FingerprintProvider(target, input_type='bundle')
        self.generate.assert_not_called()

    def test_output_cannot_replace_input(self):
        with self.assertRaises(fp.FingerprintError):
            fp.compute_fingerprint(self.source, self.source, overwrite=True)
        self.generate.assert_not_called()
