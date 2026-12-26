from __future__ import annotations

import json
import shlex
import ssl
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import httpx

from hiro import doctor
from hiro.errors import NetError, service_error_hint
from hiro.net import HttpClient
from hiro.session import (
    PROBE_ERROR_GUIDANCE,
    PROBE_REJECTED_GUIDANCE,
    _evaluate_probe_response,
    build_relogin_command,
    check_session_online,
    summarize_session_file,
)
from tests import test_session_cli
from tests.test_doctor import VALID_DER
from tests.test_session_cli import _write_sample_session


class SessionDiagnosticAuditTests(unittest.TestCase):
    def test_probe_success_normalizes_string_and_numeric_zero_fields(self):
        for zero in (0, 0.0, '0', ' 0 ', '0.0', '-0.0'):
            with self.subTest(zero=zero):
                response = SimpleNamespace(status=200, body=json.dumps({
                    'failureType': zero, 'errorCode': zero, 'status': zero,
                }).encode())
                self.assertEqual(_evaluate_probe_response(response), (True, 'valid', None))

    def test_probe_separates_business_refusals_from_expired_authentication(self):
        for code in ('3058', '-29004', '-22947', '5113', '3077', '3046', '3006', '9999'):
            with self.subTest(code=code):
                response = SimpleNamespace(status=200, body=json.dumps({'errorCode': code}).encode())
                valid, status, reason = _evaluate_probe_response(response)
                self.assertFalse(valid)
                self.assertEqual(status, 'rejected')
                self.assertIn(code, reason)
        for code in ('2034', '5002'):
            response = SimpleNamespace(status=200, body=json.dumps({'status': code}).encode())
            self.assertEqual(_evaluate_probe_response(response)[1], 'expired')

    def test_probe_error_and_rejection_guidance_do_not_claim_expiry(self):
        cases = (
            (200, b'<html>bad gateway</html>', 'error', PROBE_ERROR_GUIDANCE),
            (200, b'', 'error', PROBE_ERROR_GUIDANCE),
            (503, b'overloaded', 'error', PROBE_ERROR_GUIDANCE),
            (429, b'throttled', 'rejected', PROBE_REJECTED_GUIDANCE),
            (200, b'{"errorCode":"3058"}', 'rejected', PROBE_REJECTED_GUIDANCE),
            (401, b'', 'expired', None),
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_sample_session(Path(tmp) / 'session.json')
            relogin_guidance = (
                'Session expired or invalid. Next: run `'
                + build_relogin_command(state='state', store_state=path.parent, session_path=path)
                + f'` to regenerate {path}; this replaces that session file. '
                'Replace YOUR_EMAIL with your account email.'
            )
            for http_status, body, expected_status, guidance in cases:
                with self.subTest(http_status=http_status, body=body):
                    fake_http, _ = test_session_cli.SessionCheckTests()._make_fake_http(http_status, body)
                    result = check_session_online(path, http=fake_http)
                    self.assertEqual(result['status'], expected_status)
                    expected_guidance = relogin_guidance if expected_status == 'expired' else guidance
                    self.assertEqual(result['guidance'], expected_guidance)
                    if expected_status == 'expired':
                        self.assertIn('hiro login --email YOUR_EMAIL', result['guidance'])
                    self.assertNotIn('STATE_DIR', result['guidance'])
                    self.assertNotIn('STORE_STATE_DIR', result['guidance'])
                    for secret in ('PT-SECRET-VALUE-9999', 'MID-SECRET-BASE64', 'COOKIE-SECRET-ALPHA', 'COOKIE-SECRET-BETA', 'COOKIE-SECRET-GAMMA'):
                        self.assertNotIn(secret, result['guidance'])

    def test_network_failure_is_inconclusive_and_does_not_suggest_relogin(self):
        def unavailable(*args, **kwargs):
            raise NetError('transport failure', reason='timeout')

        with tempfile.TemporaryDirectory() as tmp:
            path = _write_sample_session(Path(tmp) / 'session.json')
            result = check_session_online(path, http=unavailable)
        self.assertEqual(result['status'], 'error')
        self.assertEqual(result['requests'], 1)
        self.assertEqual(result['guidance'], PROBE_ERROR_GUIDANCE)

    def test_show_and_doctor_require_token_and_report_usable_cookie_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'session.json'
            for expiry, usable in ((1, False), (4102444800, True), (None, True), ('1', False)):
                with self.subTest(expiry=expiry):
                    _write_sample_session(path, password_token='', cookies=[{
                        'name': 'auth', 'value': 'secret', 'expires': expiry,
                    }])
                    summary = summarize_session_file(path)
                    state = doctor.inspect_session_state(tmp)
                    self.assertFalse(summary['ready'])
                    self.assertFalse(state['ready'])
                    self.assertEqual(summary['has_usable_cookies'], usable)
                    self.assertEqual(state['has_usable_cookies'], usable)
            _write_sample_session(path, cookies=[{'name': 'auth', 'value': 'secret', 'expires': 1}])
            self.assertTrue(summarize_session_file(path)['ready'])
            self.assertTrue(doctor.inspect_session_state(tmp)['ready'])

    def test_relogin_command_quotes_posix_and_powershell_paths(self):
        state = "C:/Users/Alice's files/$state; test"
        store = 'C:/store dir/$(payload)'
        session = 'C:/session dir/out.json'
        posix = build_relogin_command(state=state, store_state=store, session_path=session, shell='posix')
        self.assertEqual(shlex.split(posix), [
            'hiro', 'login', '--email', 'YOUR_EMAIL', '--state', state,
            '--store-state', store, '--session-out', session,
        ])
        powershell = build_relogin_command(state=state, store_state=store, session_path=session, shell='powershell')
        self.assertIn("--state 'C:/Users/Alice''s files/$state; test'", powershell)
        self.assertIn("--store-state 'C:/store dir/$(payload)'", powershell)
        self.assertNotIn('<email>', powershell)

    def test_device_error_hint_targets_actual_verify_option(self):
        hint = service_error_hint('-29004')
        self.assertIn('hiro device verify --state <store-state-dir>', hint)
        self.assertNotIn('under --store-state', hint)


class DoctorDiagnosticAuditTests(unittest.TestCase):
    def test_rejects_empty_or_noncertificate_der_even_when_framing_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'fps_cert.der'
            for data in (b'', b'\x30\x00', b'\x30\x02\x30\x00', b'\x30\x06\x02\x01\x01\x02\x01\x02'):
                with self.subTest(data=data):
                    path.write_bytes(data)
                    cert = doctor.inspect_cert_state(tmp)
                    self.assertFalse(cert['ready'])
                    self.assertFalse(cert['valid'])
                    self.assertIn('error', cert)
            path.write_bytes(VALID_DER)
            cert = doctor.inspect_cert_state(tmp)
            self.assertTrue(cert['ready'])
            self.assertTrue(cert['framing_valid'])
            self.assertFalse(cert['trust_verified'])
            path.write_bytes(VALID_DER + VALID_DER)
            self.assertTrue(doctor.inspect_cert_state(tmp)['ready'])

    def test_missing_auto_fetch_certificate_is_capability_not_local_readiness(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = doctor.inspect_cert_state(tmp)
            self.assertFalse(cert['ready'])
            self.assertTrue(cert['auto_fetch'])
            self.assertTrue(cert['fetch_required'])
            self.assertTrue(doctor.inspect_key_sources(tmp)['fps']['available'])

    def test_network_uses_configured_client_timeout_and_observed_tls(self):
        requests = []
        ssl_object = SimpleNamespace(
            context=SimpleNamespace(verify_mode=ssl.CERT_REQUIRED, check_hostname=True),
            version=lambda: 'TLSv1.3',
        )
        stream = SimpleNamespace(get_extra_info=lambda key: ssl_object if key == 'ssl_object' else None)

        def handler(request):
            requests.append(request)
            status = 403 if request.url.host.startswith(('gsa.', 'play.')) else 200
            return httpx.Response(status, content=b'ok', extensions={'network_stream': stream})

        with HttpClient(retries=0) as http, httpx.Client(transport=httpx.MockTransport(handler)) as configured:
            with (
                mock.patch.object(http, '_client_for_url', return_value=configured) as select,
                mock.patch.object(doctor, 'tls_report', side_effect=AssertionError('unexpected direct socket')),
            ):
                report = doctor.probe_endpoints(http, timeout=7.5)
            self.assertEqual(select.call_count, 5)
        self.assertEqual(len(requests), 5)
        self.assertTrue(all(request.extensions['timeout']['connect'] == 7.5 for request in requests))
        self.assertTrue(all(entry['tls']['verified'] is True for entry in report.values()))
        self.assertTrue(all(entry['ok'] and entry['reachable'] for entry in report.values()))
        self.assertFalse(report['gsa_lookup']['http_success'])
        self.assertTrue(report['gsa_lookup']['expected_refusal'])

    def test_network_honors_transport_retries_without_retrying_tls_failures(self):
        for failure, expected_calls in (
            (httpx.ConnectTimeout('connect timed out'), 3),
            (httpx.ConnectError('certificate verify failed'), 1),
        ):
            with self.subTest(failure=failure):
                calls = []

                def handler(request):
                    calls.append(request)
                    raise failure

                with HttpClient(retries=2, backoff_base=0) as http, httpx.Client(
                    transport=httpx.MockTransport(handler),
                ) as configured, mock.patch.object(http, '_client_for_url', return_value=configured):
                    with self.assertRaises(type(failure)):
                        doctor._probe_http(http, 'https://example.invalid/', 3)
                self.assertEqual(len(calls), expected_calls)

    def test_network_redacts_errors_before_truncation(self):
        fake = SimpleNamespace(get=mock.Mock(side_effect=NetError(
            'transport failure',
            reason='https://alice:proxy-secret@proxy.invalid/?password=token-secret',
        )))
        report = doctor.probe_endpoints(fake)
        output = json.dumps(report)
        self.assertNotIn('proxy-secret', output)
        self.assertNotIn('token-secret', output)
        self.assertTrue(all(not entry['reachable'] for entry in report.values()))

    def test_network_never_claims_verified_tls_when_insecure_or_unobserved(self):
        fake = SimpleNamespace(
            _insecure=True,
            get=lambda *args, **kwargs: SimpleNamespace(status=200, body=b'ok'),
        )
        report = doctor.probe_endpoints(fake)
        self.assertTrue(all(entry['tls']['verified'] is False for entry in report.values()))
        fake._insecure = False
        report = doctor.probe_endpoints(fake)
        self.assertTrue(all(entry['tls']['verified'] is None for entry in report.values()))

    def test_doctor_device_commands_match_current_parser(self):
        from hiro.cli import build_parser
        import argparse

        parser = build_parser()
        root_subs = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        device_parser = root_subs.choices['device']
        commands = next(a for a in device_parser._actions if isinstance(a, argparse._SubParsersAction)).choices
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(set(doctor.build_doctor_report(tmp)['device']['commands']), set(commands))

    def test_strict_helper_accepts_fetch_capability_but_rejects_invalid_selected_checks(self):
        report = {
            'backends': {'port': {'available': True}},
            'state': {
                'device': {'store_ready': True}, 'session': {'ready': True},
                'fps_cert': {'ready': False, 'auto_fetch': True, 'fetch_required': True},
            },
            'key_sources': {'fps': {'available': True}, 'classic-fpc': {'available': False}},
        }
        self.assertTrue(doctor.doctor_report_ok(report))
        report['network'] = {'bag': {'ok': True, 'tls': {'verified': False}}}
        self.assertFalse(doctor.doctor_report_ok(report))
        report['network']['bag']['tls']['verified'] = True
        self.assertTrue(doctor.doctor_report_ok(report))
        report['kotone_selftest'] = {'ok': False}
        self.assertFalse(doctor.doctor_report_ok(report))


if __name__ == '__main__':
    unittest.main()
