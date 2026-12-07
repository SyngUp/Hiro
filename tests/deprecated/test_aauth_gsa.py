import unittest

import hashlib
import hmac
import json
import plistlib

from hiro.crypto import cbc_encrypt
from hiro.deprecated.gsa import (
    SMS,
    GrandSlamClient,
    GrandSlamError,
    authentication_headers,
    client_data,
    decrypt_session_blob,
    identity_token,
    parse_session,
    two_factor_state,
    VerificationOptions,
)
from tests._fixtures_auth import SrpServer

ANISETTE = {
    'X-Apple-I-MD': 'md',
    'X-Apple-I-MD-M': 'mdm',
    'X-Apple-I-MD-LU': 'mdlu',
    'X-Apple-I-MD-RINFO': 'rinfo',
    'X-Mme-Device-Id': 'device',
    'X-MMe-Client-Info': 'info',
    'X-Apple-Locale': 'en_US',
}


class FakeResponse:
    def __init__(self, status, body=b'', headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}


class FakeServer:
    def __init__(self, email='user@example.com', password='hunter2', require_2fa=False,
                 require_sms=False, sms_numbers=None, sms_config_status=200):
        self.email = email
        self.password = password
        self.salt = bytes(range(16))
        self.iterations = 1000
        self.require_2fa = require_2fa
        self.session = None
        self.validated = False
        self.require_sms = require_sms
        self.sms_validated = False
        self.sms_numbers = sms_numbers if sms_numbers is not None else [
            {'id': 7, 'numberWithDialCode': '+1 555 0100'}]
        self.sms_config_status = sms_config_status
        self.sms_requests = []
    def __call__(self, url, body, headers, method):
        if url.endswith('/verify/trusteddevice'):
            self.trusted_triggered = True
            return FakeResponse(200, b'')
        if url.endswith('/auth/verify/phone/securitycode'):
            payload = json.loads(body)
            self.sms_requests.append(payload)
            accepted = payload['securityCode']['code'] == '654321'
            if accepted:
                self.sms_validated = True
            headers = {'X-apple-pe-token': 'pe'} if accepted else {}
            return FakeResponse(200, b'{}', headers)
        if url.endswith('/auth/verify/phone'):
            self.sms_requests.append(json.loads(body))
            return FakeResponse(200, b'{}')
        if url.endswith('/auth'):
            document = {'phoneNumberVerification': {'trustedPhoneNumbers': self.sms_numbers}}
            return FakeResponse(self.sms_config_status, json.dumps(document).encode())
        if url.endswith('/lookup'):
            urls = {
                'gsService': 'https://gsa.example/grandslam/GsService2',
                'validateCode': 'https://gsa.example/grandslam/GsService2/validate',
                'secondaryAuth': 'https://gsa.example/auth',
                'trustedDeviceSecondaryAuth': 'https://gsa.example/auth/verify/trusteddevice',
            }
            return FakeResponse(200, plistlib.dumps({'urls': urls}))
        if url.endswith('/validate'):
            self.validated = headers.get('security-code') == '123456'
            body = plistlib.dumps({'Status': {'ec': 0}}) if self.validated else plistlib.dumps({'Status': {'ec': -1}})
            return FakeResponse(200, body)
        document = plistlib.loads(body)
        fields = document['Request']
        operation = fields.get('o')
        if operation == 'init':
            self.client_public = fields['A2k']
            self.server = SrpServer(self.email, self.password, self.salt, self.iterations)
            reply = {
                'i': self.iterations,
                's': self.salt,
                'B': self.server.public_bytes(),
                'sp': 's2k',
                'c': 'challenge-1',
            }
            return FakeResponse(200, plistlib.dumps({'Response': reply}))
        if operation == 'complete':
            expected, server_proof, key = self.server.finish(self.client_public)
            if fields['M1'] != expected:
                return FakeResponse(200, plistlib.dumps({'Response': {'Status': {'ec': -20101}}}))
            session = {
                'adsid': '{{NUMBER_pgy4kl9t}}',
                'GsIdmsToken': 'token-abc',
                't': {'com.apple.gs.idms.pet': {'token': 'pet-xyz', 'expiry': 9999999999999}},
            }
            if self.require_2fa and not self.validated:
                session['status-code'] = 409
            clear = plistlib.dumps(session, fmt=plistlib.FMT_XML)
            cipher_key = hmac.new(key, b'extra data key:', hashlib.sha256).digest()
            iv = hmac.new(key, b'extra data iv:', hashlib.sha256).digest()[:16]
            pad = 16 - (len(clear) % 16)
            padded = clear + bytes([pad]) * pad
            blob = cbc_encrypt(cipher_key, iv, padded)
            reply = {'M2': server_proof, 'spd': blob}
            if self.require_2fa and not self.validated:
                reply['Status'] = {'au': 'trustedDeviceSecondaryAuth'}
            if self.require_sms and not self.sms_validated:
                reply['Status'] = {'au': 'secondaryAuth'}
            return FakeResponse(200, plistlib.dumps({'Response': reply}))
        return FakeResponse(404)


class HeaderTests(unittest.TestCase):
    def test_missing_anisette_rejected(self) -> None:
        with self.assertRaises(GrandSlamError):
            authentication_headers({'X-Mme-Device-Id': 'x'}, 0)

    def test_headers_and_client_data(self) -> None:
        headers = authentication_headers(ANISETTE, 1700000000)
        self.assertEqual(headers['X-Apple-I-Client-Time'], '2023-11-14T22:13:20Z')
        self.assertEqual(headers['Content-Type'], 'text/x-xml-plist')
        data = client_data(headers)
        self.assertEqual(data['loc'], 'en_US')
        self.assertEqual(data['X-Apple-I-MD'], 'md')
        self.assertTrue(data['bootstrap'])


class SessionTests(unittest.TestCase):
    def test_fragment_is_wrapped(self) -> None:
        fragment = plistlib.dumps({'a': 1}, fmt=plistlib.FMT_XML)
        inner = fragment.split(b'<plist version="1.0">')[1].split(b'</plist>')[0]
        self.assertEqual(parse_session(inner), {'a': 1})

    def test_two_factor_states(self) -> None:
        self.assertEqual(two_factor_state({'Status': {'au': 'secondaryAuth'}}, {}), 'sms')
        self.assertEqual(two_factor_state({'Status': {'au': 'trustedDeviceSecondaryAuth'}}, {}), 'two-factor')
        self.assertEqual(two_factor_state({}, {'status-code': 409}), 'two-factor')
        good = {'t': {'com.apple.gs.idms.pet': {'token': 'x'}}}
        self.assertEqual(two_factor_state({}, good), 'authenticated')
        with self.assertRaises(GrandSlamError):
            two_factor_state({}, {'status-code': 500})

    def test_identity_token_is_base64_pair(self) -> None:
        token = identity_token({'adsid': '1', 'GsIdmsToken': 'x'})
        import base64
        self.assertEqual(base64.b64decode(token), b'1:x')

    def test_decrypt_rejects_bad_padding(self) -> None:
        with self.assertRaises(GrandSlamError):
            decrypt_session_blob(bytes(32), bytes(32))


class LoginTests(unittest.TestCase):
    def _client(self, server) -> GrandSlamClient:
        return GrandSlamClient(server, lambda: ANISETTE, lambda: 1700000000.0)

    def test_successful_login(self) -> None:
        client = self._client(FakeServer())
        result = client.login('user@example.com', 'hunter2')
        self.assertEqual(result.adsid, '{{NUMBER_pgy4kl9t}}')
        self.assertEqual(result.pet, 'pet-xyz')

    def test_wrong_password_fails(self) -> None:
        client = self._client(FakeServer())
        with self.assertRaises(GrandSlamError):
            client.login('user@example.com', 'wrong')

    def test_two_factor_path(self) -> None:
        server = FakeServer(require_2fa=True)
        client = self._client(server)
        result = client.login('user@example.com', 'hunter2', two_factor=lambda: '123456')
        self.assertTrue(server.validated)
        self.assertEqual(result.pet, 'pet-xyz')

    def test_two_factor_without_callback_fails(self) -> None:
        client = self._client(FakeServer(require_2fa=True))
        with self.assertRaises(GrandSlamError):
            client.login('user@example.com', 'hunter2')


class SmsVerificationTests(unittest.TestCase):
    def _client(self, server) -> GrandSlamClient:
        return GrandSlamClient(server, lambda: ANISETTE, lambda: 1700000000.0)

    def test_sms_flow_with_a_single_number(self) -> None:
        server = FakeServer(require_sms=True)
        client = self._client(server)
        result = client.login('user@example.com', 'hunter2', two_factor=lambda: '654321')
        self.assertTrue(server.sms_validated)
        self.assertEqual(result.pet, 'pet-xyz')
        self.assertEqual(server.sms_requests[0], {'phoneNumber': {'id': 7}, 'mode': 'sms'})
        self.assertEqual(server.sms_requests[1]['securityCode']['code'], '654321')
        self.assertEqual(server.sms_requests[1]['phoneNumber']['id'], 7)

    def test_several_numbers_require_a_choice(self) -> None:
        server = FakeServer(require_sms=True, sms_numbers=[
            {'id': 4, 'numberWithDialCode': '+1 555 0101'},
            {'id': 9, 'numberWithDialCode': '+1 555 0102'}])
        client = self._client(server)
        with self.assertRaises(GrandSlamError):
            client.login('user@example.com', 'hunter2', two_factor=lambda: '654321')

    def test_selection_callback_receives_the_numbers(self) -> None:
        server = FakeServer(require_sms=True, sms_numbers=[
            {'id': 4, 'numberWithDialCode': '+1 555 0101'},
            {'id': 9, 'numberWithDialCode': '+1 555 0102'}])
        client = self._client(server)
        seen = []

        def select(choices):
            seen.append([choice.id for choice in choices])
            return 9

        options = VerificationOptions(method=SMS, select_phone=select)
        result = client.login('user@example.com', 'hunter2',
                              two_factor=lambda: '654321', verification=options)
        self.assertEqual(seen, [[4, 9]])
        self.assertEqual(server.sms_requests[0]['phoneNumber']['id'], 9)
        self.assertEqual(result.pet, 'pet-xyz')

    def test_wrong_code_fails(self) -> None:
        server = FakeServer(require_sms=True)
        client = self._client(server)
        with self.assertRaises(GrandSlamError):
            client.login('user@example.com', 'hunter2', two_factor=lambda: '000000')
        self.assertFalse(server.sms_validated)

    def test_code_must_have_six_digits(self) -> None:
        server = FakeServer(require_sms=True)
        client = self._client(server)
        with self.assertRaises(GrandSlamError):
            client.login('user@example.com', 'hunter2', two_factor=lambda: '12345')

    def test_pinned_phone_skips_the_lookup(self) -> None:
        server = FakeServer(require_sms=True, sms_numbers=[
            {'id': 4, 'numberWithDialCode': '+1 555 0101'},
            {'id': 9, 'numberWithDialCode': '+1 555 0102'}])
        client = self._client(server)
        options = VerificationOptions(method=SMS, phone_number_id=9)
        result = client.login('user@example.com', 'hunter2',
                              two_factor=lambda: '654321', verification=options)
        self.assertEqual(server.sms_requests[0]['phoneNumber']['id'], 9)
        self.assertEqual(result.pet, 'pet-xyz')