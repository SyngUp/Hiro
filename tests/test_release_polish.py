from __future__ import annotations

import contextlib
import importlib.metadata
import io
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import datetime as dt

import hiro
from hiro import cli, doctor, spc as spc_mod
from hiro.errors import SpcError
from tests.helpers import REPO


def _blocked_kotone_modules() -> dict[str, None]:
    blocked: dict[str, None] = {'kotone': None}
    for name in list(sys.modules):
        if name == 'kotone' or name.startswith('kotone.'):
            blocked[name] = None
    return blocked


def _self_signed_cert_and_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hiro test")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.DER)


class SingleSourceVersionTests(unittest.TestCase):
    def test_adjacent_source_version_wins_over_stale_editable_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            module = root / 'hiro' / '__init__.py'
            module.parent.mkdir()
            module.touch()
            project = root / 'pyproject.toml'
            project.write_text('[project]\nname = "hiro"\nversion = "9.8.7"\n', encoding='utf-8')
            with mock.patch.object(hiro, '__file__', str(module)), mock.patch.object(hiro._metadata, 'version', return_value='1.0.0') as metadata:
                self.assertEqual(hiro._resolve_version(), '9.8.7')
                metadata.assert_not_called()

    def test_wheel_without_adjacent_source_keeps_metadata_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module = Path(tmp) / 'hiro' / '__init__.py'
            module.parent.mkdir()
            module.touch()
            with mock.patch.object(hiro, '__file__', str(module)), mock.patch.object(hiro._metadata, 'version', return_value='4.5.6') as metadata:
                self.assertEqual(hiro._resolve_version(), '4.5.6')
                metadata.assert_called_once_with('hiro')

    def test_foreign_or_unrelated_project_does_not_override_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            module = root / 'hiro' / '__init__.py'
            module.parent.mkdir()
            module.touch()
            project = root / 'pyproject.toml'
            for content in ('[project]\nname = "another-project"\nversion = "9.8.7"\n', '[project]\nname = "hiro"\nversion = 123\n', 'invalid toml ['):
                with self.subTest(content=content):
                    project.write_text(content, encoding='utf-8')
                    with mock.patch.object(hiro, '__file__', str(module)), mock.patch.object(hiro._metadata, 'version', return_value='4.5.6'):
                        self.assertEqual(hiro._resolve_version(), '4.5.6')
            unrelated = root / 'unrelated'
            (unrelated / 'hiro').mkdir(parents=True)
            (unrelated / 'hiro' / '__init__.py').touch()
            other_project = unrelated / 'pyproject.toml'
            other_project.write_text('[project]\nname = "hiro"\nversion = "9.8.7"\n', encoding='utf-8')
            with mock.patch.object(hiro, '__file__', str(module)), mock.patch.object(hiro._metadata, 'version', return_value='4.5.6'):
                self.assertEqual(hiro._resolve_version(pyproject_path=other_project), '4.5.6')

    def test_version_matches_pyproject_and_metadata(self) -> None:
        pyproject = tomllib.loads((REPO / 'pyproject.toml').read_text(encoding='utf-8'))
        expected = pyproject['project']['version']
        self.assertEqual(hiro.__version__, expected)
        self.assertEqual(importlib.metadata.version('hiro'), expected)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(['--version'])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(buf.getvalue().strip(), f'hiro {expected}')

    def test_package_version_matches_latest_released_changelog_entry(self) -> None:
        import re

        text = (REPO / 'CHANGELOG.md').read_text(encoding='utf-8')
        self.assertIn('## [Unreleased]', text)
        released = re.search(r'^## \[([0-9]+\.[0-9]+\.[0-9]+)\] - \d{4}-\d{2}-\d{2}$', text, re.MULTILINE)
        self.assertIsNotNone(released)
        self.assertEqual(hiro._read_pyproject_version(REPO / 'pyproject.toml'), released.group(1))

    def test_resolve_version_falls_back_to_pyproject_when_not_installed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pp = Path(tmp) / 'pyproject.toml'
            pp.write_text('[project]\nname = "hiro"\nversion = "9.8.7"\n', encoding='utf-8')
            with mock.patch.object(
                hiro._metadata,
                'version',
                side_effect=importlib.metadata.PackageNotFoundError('hiro'),
            ):
                self.assertEqual(hiro._resolve_version('hiro', pyproject_path=pp), '9.8.7')


class KotoneDiagnosticsTests(unittest.TestCase):
    def test_spc_inspect_roundtrip_and_errors(self) -> None:
        key, cert_der = _self_signed_cert_and_key()
        artifact = spc_mod.build_spc(
            cert_der,
            'skd://example.invalid/p1234/c1',
            1234,
            seed=42,
            now=1_700_000_000,
        )
        inspected = spc_mod.inspect_spc(
            artifact.data,
            expected_cert_der=cert_der,
            spck=artifact.materials.spck,
        )
        self.assertTrue(inspected['valid'])
        self.assertTrue(inspected['decrypted'])
        self.assertEqual(
            sum(1 for block in inspected['blocks'] if block['is_semantic']),
            19,
        )
        inspected_by_key = spc_mod.inspect_spc(
            artifact.data,
            expected_cert_der=cert_der,
            private_key=key,
        )
        self.assertTrue(inspected_by_key['valid'])
        self.assertTrue(inspected_by_key['decrypted'])

        with self.assertRaises(SpcError):
            spc_mod.inspect_spc(artifact.data, spck=b'\x00' * 4)

        with mock.patch.dict(sys.modules, _blocked_kotone_modules()):
            with self.assertRaises(SpcError) as ctx:
                spc_mod.inspect_spc(artifact.data)
            self.assertIn('kotone is required to inspect an SPC', str(ctx.exception))

    def test_doctor_run_kotone_selftest_and_missing_fallback(self) -> None:
        res = doctor.run_kotone_selftest()
        self.assertTrue(res['available'])
        self.assertTrue(res['ok'])
        self.assertEqual(res['exit_code'], 0)
        self.assertTrue(res['checks'].get('container_valid'))
        self.assertTrue(res['checks'].get('guid_length_111'))

        with tempfile.TemporaryDirectory() as tmp:
            default_report = doctor.build_doctor_report(state_dir=tmp)
            self.assertNotIn('kotone_selftest', default_report)
            with_selftest = doctor.build_doctor_report(state_dir=tmp, selftest=True)
            self.assertIn('kotone_selftest', with_selftest)
            self.assertTrue(with_selftest['kotone_selftest']['ok'])

        with mock.patch.dict(sys.modules, _blocked_kotone_modules()):
            missing = doctor.run_kotone_selftest()
            self.assertFalse(missing['available'])
            self.assertFalse(missing['ok'])
            self.assertEqual(missing['checks'], {})
            self.assertIn('error', missing)


class ReleaseArtifactsAndExamplesTests(unittest.TestCase):
    def test_changelog_exists_with_0_1_0(self) -> None:
        changelog = REPO / 'CHANGELOG.md'
        self.assertTrue(changelog.is_file())
        text = changelog.read_text(encoding='utf-8')
        self.assertIn('## [0.1.0]', text)

    def test_examples_compile_help_and_session_check_smoke(self) -> None:
        examples_dir = REPO / 'examples'
        scripts = [
            examples_dir / 'single_track.py',
            examples_dir / 'album_batch.py',
            examples_dir / 'session_check.py',
        ]
        for script in scripts:
            self.assertTrue(script.is_file(), str(script))
            compile(script.read_text(encoding='utf-8'), str(script), 'exec')
            proc = subprocess.run(
                [sys.executable, str(script), '--help'],
                cwd=str(REPO),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            (state_dir / 'session.json').write_text(
                json.dumps({
                    'dsid': '123456',
                    'passwordToken': 'tok-placeholder',
                    'guid': '001122334455',
                    'storefront': '143441-1,29',
                    'cookies': [],
                }),
                encoding='utf-8',
            )
            proc = subprocess.run(
                [sys.executable, str(examples_dir / 'session_check.py'), '--state', str(state_dir)],
                cwd=str(REPO),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertIn('doctor', payload)
            self.assertTrue(payload['session']['exists'])
            self.assertTrue(payload['session']['has_dsid'])

    def test_download_examples_close_http_on_creation_and_run_errors(self) -> None:
        import runpy
        from hiro.errors import ConfigError

        for script, argv in [('single_track.py', ['https://example.invalid/song']),
                             ('album_batch.py', ['--url', 'https://example.invalid/album'])]:
            example = runpy.run_path(str(REPO / 'examples' / script))['main']
            for failure in ('create', 'run', 'success'):
                with self.subTest(script=script, failure=failure):
                    client = mock.MagicMock()
                    runtime = mock.Mock()
                    runtime.run.return_value = {'failed_count': 0}
                    if failure == 'run':
                        runtime.run.side_effect = OSError('output directory is not writable')
                    with mock.patch.dict(example.__globals__, {
                        'HttpClient': client,
                        'Runtime': mock.Mock(create=mock.Mock(
                            side_effect=ConfigError('invalid configuration') if failure == 'create' else None,
                            return_value=runtime,
                        )),
                    }), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(example(argv), 0 if failure == 'success' else 2)
                    client.return_value.__exit__.assert_called_once()

    def test_session_example_report_strict_and_http_context(self) -> None:
        import runpy

        example = runpy.run_path(str(REPO / 'examples' / 'session_check.py'))['main']
        for ready, valid, strict in [(False, False, False), (False, False, True), (True, False, True), (True, True, True)]:
            with self.subTest(ready=ready, valid=valid, strict=strict):
                client = mock.MagicMock()
                with mock.patch.dict(example.__globals__, {
                    'build_doctor_report': mock.Mock(return_value={}),
                    'doctor_report_ok': mock.Mock(return_value=ready),
                    'resolve_session_target': mock.Mock(return_value='synthetic-session.json'),
                    'summarize_session_file': mock.Mock(return_value={'exists': True}),
                    'check_session_online': mock.Mock(return_value={'valid': valid}),
                    'HttpClient': client,
                }), mock.patch.object(Path, 'is_file', return_value=True), contextlib.redirect_stdout(io.StringIO()):
                    code = example(['--online'] + (['--strict'] if strict else []))
                    self.assertEqual(code, 0 if not strict or (ready and valid) else 1)
                client.return_value.__exit__.assert_called_once()

    def test_session_example_closes_http_when_online_check_raises(self) -> None:
        import runpy

        example = runpy.run_path(str(REPO / 'examples' / 'session_check.py'))['main']
        client = mock.MagicMock()
        with mock.patch.dict(example.__globals__, {
            'build_doctor_report': mock.Mock(return_value={}),
            'resolve_session_target': mock.Mock(return_value='synthetic-session.json'),
            'summarize_session_file': mock.Mock(return_value={'exists': True}),
            'check_session_online': mock.Mock(side_effect=OSError('offline')),
            'HttpClient': client,
        }), mock.patch.object(Path, 'is_file', return_value=True), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(example(['--online']), 2)
        client.return_value.__exit__.assert_called_once()
