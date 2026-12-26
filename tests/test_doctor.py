from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

import httpx

from hiro import cli, doctor, runtime
from hiro.errors import NetError
from hiro.net import HttpClient
from hiro.auth.adi_state import PROFILE_STORE
from hiro.backends.port import STORE_BAG_URL, DeviceProfile
from hiro.identity import build_identity
from hiro.live import FPS_CERT_URL, PLAY_HOST
from hiro.urls import STORE_HOST
from tests.test_device_admin import _make_state_body


def _valid_certificate() -> bytes:
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'doctor test')])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(1)
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    )


PROFILE_GRANDSLAM = 0xFFFFFFFFFFFFFFFE
VALID_DER = _valid_certificate()


def _sample_profile(profile_id: int) -> DeviceProfile:
    ident = build_identity('0123456789abcdef')
    return DeviceProfile(
        android_id=ident.android_id,
        guid=ident.guid,
        state=(
            replace(_make_state_body(), profile=profile_id, secondary=b'\x42' * 208)
            if profile_id == PROFILE_GRANDSLAM
            else replace(_make_state_body(), profile=profile_id)
        ),
        storefront='143441-1,29',
    )


class DoctorTruthTests(unittest.TestCase):
    def test_login_capabilities_reflect_direct_only_and_deprecated_gsa_pet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            buf_human = io.StringIO()
            with contextlib.redirect_stdout(buf_human), contextlib.redirect_stderr(io.StringIO()):
                rc_human = cli.main(['doctor', '--state', tmp])
            self.assertEqual(rc_human, 0)
            self.assertFalse(buf_human.getvalue().lstrip().startswith('{'))
            self.assertIn('doctor:', buf_human.getvalue())
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(['doctor', '--state', tmp, '--json'])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload['login']['flows'], ['store-password'])
        self.assertEqual(payload['login']['deprecated_flows'], ['gsa-pet'])
        self.assertEqual(payload['login']['two_factor'], ['trusted-device'])
        self.assertEqual(payload['login']['platforms'], ['android'])
        self.assertNotIn('sms_verification', payload)

    def test_playback_sources_canonical_without_legacy_alias(self) -> None:
        from hiro.errors import ConfigError
        self.assertEqual(doctor.SUBPLAYBACK.name, 'subplayback')
        self.assertIn('subplayback', doctor.PLAYBACK_SOURCES)
        self.assertIn('enhanced-hls', doctor.PLAYBACK_SOURCES)
        self.assertFalse(hasattr(doctor, 'PLAYBACK_SOURCE_ALIASES'))

        self.assertEqual(runtime._normalize_run_source('subplayback'), 'subplayback')
        with self.assertRaises(ConfigError):
            runtime._normalize_run_source('subplayback-dispatch')

        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(['doctor', '--state', tmp, '--json'])
        self.assertEqual(rc, 0)
        sources = json.loads(buf.getvalue())['playback_sources']
        self.assertTrue(sources['subplayback']['available'])
        self.assertEqual(sources['subplayback']['missing'], [])
        self.assertNotIn('aliases', sources['subplayback'])
        self.assertNotIn('subplayback-dispatch', sources)

    def test_key_sources_dynamic_kotone_and_real_classic_fpc_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report_ok = doctor.build_doctor_report(state_dir=tmp)
            self.assertTrue(report_ok['key_sources']['fps']['available'])
            self.assertEqual(report_ok['key_sources']['fps']['missing'], [])
            self.assertTrue(report_ok['key_sources']['fps']['kotone']['available'])
            self.assertEqual(report_ok['key_sources']['fps']['fps_cert']['mode'], 'auto-fetch')
            self.assertTrue(report_ok['key_sources']['fps']['fps_cert']['auto_fetch'])
            self.assertTrue(report_ok['key_sources']['classic-fpc']['available'])
            classic_missing = report_ok['key_sources']['classic-fpc']['missing']
            self.assertNotIn('sbsync', classic_missing)
            self.assertEqual(classic_missing, [])

            with mock.patch.dict(sys.modules, {'kotone': None}):
                report_missing = doctor.build_doctor_report(state_dir=tmp)
            self.assertFalse(report_missing['key_sources']['fps']['available'])
            self.assertIn('kotone', report_missing['key_sources']['fps']['missing'])
            self.assertFalse(report_missing['key_sources']['fps']['kotone']['available'])

    def test_state_and_cert_readiness_branches_without_secret_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)

            # 1) Empty state dir: device/session missing, fps_cert auto-fetchable
            empty_report = doctor.build_doctor_report(state_dir=state_dir)
            self.assertFalse(empty_report['state']['ready'])
            self.assertFalse(empty_report['state']['device']['exists'])
            self.assertFalse(empty_report['state']['device']['store_ready'])
            self.assertFalse(empty_report['state']['session']['exists'])
            self.assertFalse(empty_report['state']['session']['ready'])
            self.assertEqual(empty_report['state']['fps_cert']['mode'], 'auto-fetch')
            self.assertFalse(empty_report['state']['fps_cert']['ready'])
            self.assertTrue(empty_report['state']['fps_cert']['fetch_required'])

            # 2) Valid store device.json, valid session.json, valid cached fps_cert.der
            profile = _sample_profile(PROFILE_STORE)
            (state_dir / 'device.json').write_text(json.dumps(profile.to_dict()), encoding='utf-8')
            (state_dir / 'session.json').write_text(
                json.dumps({
                    'dsid': '9988776655',
                    'passwordToken': 'super-secret-token-value',
                    'storefront': '143441-1,29',
                    'cookies': [{'name': 'mz_at0', 'value': 'cookie-secret', 'domain': '.example.com', 'path': '/'}],
                }),
                encoding='utf-8',
            )
            (state_dir / 'fps_cert.der').write_bytes(VALID_DER)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(['doctor', '--state', str(state_dir), '--json'])
            self.assertEqual(rc, 0)
            raw_out = buf.getvalue()
            ready_report = json.loads(raw_out)
            self.assertTrue(ready_report['state']['ready'])
            self.assertTrue(ready_report['state']['device']['store_ready'])
            self.assertEqual(ready_report['state']['device']['profile_kind'], 'store')
            self.assertTrue(ready_report['state']['session']['ready'])
            self.assertTrue(ready_report['state']['session']['has_dsid'])
            self.assertTrue(ready_report['state']['session']['has_password_token'])
            self.assertTrue(ready_report['state']['session']['has_cookies'])
            self.assertEqual(ready_report['state']['fps_cert']['mode'], 'cache')
            self.assertTrue(ready_report['state']['fps_cert']['valid'])
            self.assertNotIn('super-secret-token-value', raw_out)
            self.assertNotIn('cookie-secret', raw_out)
            self.assertNotIn('9988776655', raw_out)
            self.assertNotIn(profile.guid, raw_out)

            # 3) Explicit valid --cert and missing --cert
            explicit_cert = state_dir / 'explicit.der'
            explicit_cert.write_bytes(VALID_DER)
            explicit_ok = doctor.build_doctor_report(state_dir=state_dir, cert_path=explicit_cert)
            self.assertEqual(explicit_ok['state']['fps_cert']['mode'], 'explicit')
            self.assertTrue(explicit_ok['state']['fps_cert']['ready'])
            self.assertFalse(explicit_ok['state']['fps_cert']['auto_fetch'])

            missing_cert = state_dir / 'missing.der'
            explicit_bad = doctor.build_doctor_report(state_dir=state_dir, cert_path=missing_cert)
            self.assertEqual(explicit_bad['state']['fps_cert']['mode'], 'explicit')
            self.assertFalse(explicit_bad['state']['fps_cert']['ready'])
            self.assertFalse(explicit_bad['state']['ready'])
            self.assertIn('fps_cert', explicit_bad['key_sources']['fps']['missing'])
            self.assertFalse(explicit_bad['key_sources']['fps']['available'])

            # 4) GSA profile in device.json is valid profile JSON but not store_ready
            gsa_profile = _sample_profile(PROFILE_GRANDSLAM)
            (state_dir / 'device.json').write_text(json.dumps(gsa_profile.to_dict()), encoding='utf-8')
            gsa_report = doctor.build_doctor_report(state_dir=state_dir)
            self.assertTrue(gsa_report['state']['device']['valid'])
            self.assertFalse(gsa_report['state']['device']['store_ready'])
            self.assertIn('GSA', gsa_report['state']['device']['profile_kind'])
            self.assertFalse(gsa_report['state']['ready'])

            # 5) Corrupt files report valid=False cleanly
            (state_dir / 'device.json').write_text('{bad-json', encoding='utf-8')
            (state_dir / 'session.json').write_text('[]', encoding='utf-8')
            (state_dir / 'fps_cert.der').write_bytes(b'<html>not-der</html>')
            corrupt_report = doctor.build_doctor_report(state_dir=state_dir)
            self.assertFalse(corrupt_report['state']['device']['valid'])
            self.assertFalse(corrupt_report['state']['session']['valid'])
            self.assertFalse(corrupt_report['state']['fps_cert']['valid'])
            self.assertFalse(corrupt_report['state']['fps_cert']['ready'])

    def test_network_defaults_bound_retry_waits_and_show_progress(self):
        calls, waits = [], []
        def fail(request):
            calls.append(request)
            raise httpx.ConnectTimeout("offline")
        with HttpClient(retries=8) as http, httpx.Client(transport=httpx.MockTransport(fail)) as configured, mock.patch.object(http, "_client_for_url", return_value=configured), mock.patch.object(doctor.time, "sleep", side_effect=waits.append), mock.patch.object(doctor._log, "info") as progress:
            report = doctor.probe_endpoints(http)
        self.assertEqual(len(calls), 10)
        self.assertEqual(sum(waits), 2.5)
        self.assertEqual(len(waits), 5)
        self.assertTrue(all(not entry["reachable"] for entry in report.values()))
        messages = " ".join(str(call) for call in progress.call_args_list)
        self.assertIn("attempt", messages)
        self.assertIn("retry in", messages)
        self.assertIn("Ctrl+C", messages)
        self.assertIn("bag", messages)

    def test_network_caps_explicit_retries_and_rejects_invalid_budget(self):
        calls = []
        def fail(request):
            calls.append(request)
            raise httpx.ConnectTimeout("offline")
        with HttpClient(retries=8, backoff_base=0) as http, httpx.Client(transport=httpx.MockTransport(fail)) as configured, mock.patch.object(http, "_client_for_url", return_value=configured):
            doctor.probe_endpoints(http, retries=100)
        self.assertEqual(len(calls), 15)
        from hiro.errors import ConfigError
        for budget in (0, -1, float("nan"), float("inf")):
            with self.subTest(budget=budget), self.assertRaises(ConfigError):
                doctor.probe_endpoints(object(), budget=budget)

    def test_network_total_budget_bounds_header_stall_and_marks_unstarted(self):
        import threading
        import time
        release = threading.Event()
        started = time.monotonic()
        def stall(*args, **kwargs):
            release.wait(1)
            raise NetError("released")
        try:
            with mock.patch.object(doctor, "_probe_http", side_effect=stall) as probe:
                report = doctor.probe_endpoints(object(), budget=0.02)
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertEqual(probe.call_count, 1)
            self.assertTrue(all("budget exhausted" in entry["error"] for entry in report.values()))
        finally:
            release.set()

    def test_doctor_defaults_are_independent_from_download_retries(self):
        from hiro.cli import build_parser
        parser = build_parser()
        diagnostic = parser.parse_args(["doctor"])
        download = parser.parse_args(["run", "one"])
        self.assertEqual(diagnostic.retries, 1)
        self.assertEqual(download.retries, 8)
        self.assertEqual(diagnostic.deadline, 30.0)

    def test_doctor_net_probes_all_five_endpoints_from_constants(self) -> None:
        class _Resp:
            def __init__(self, status: int, body: bytes) -> None:
                self.status = status
                self.body = body

        class _FakeHttp:
            def __init__(self, **_kwargs) -> None:
                self.urls: list[str] = []

            def get(self, url: str, headers=None, timeout=None):
                self.urls.append(url)
                return _Resp(200, b'ok')

            def close(self):
                pass

        fake_http = _FakeHttp()
        buf = io.StringIO()
        with (
            mock.patch('hiro.net.HttpClient', return_value=fake_http),
            mock.patch.object(doctor, 'tls_report', side_effect=lambda host, _t=15.0: {'host': host, 'verified': True, 'version': 'TLSv1.3'}),
            contextlib.redirect_stdout(buf),
        ):
            rc = cli.main(['doctor', '--net', '--json'])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertIn('state', payload)
        report = payload['network']
        self.assertEqual(set(report.keys()), {'bag', 'gsa_lookup', 'amp_web', 'play', 'fps_cert'})
        self.assertEqual(report['bag']['url'], STORE_BAG_URL)
        self.assertEqual(report['amp_web']['url'], f'https://{STORE_HOST}')
        self.assertEqual(report['play']['url'], PLAY_HOST)
        self.assertEqual(report['fps_cert']['url'], FPS_CERT_URL)
        self.assertTrue(all(entry['ok'] for entry in report.values()))
