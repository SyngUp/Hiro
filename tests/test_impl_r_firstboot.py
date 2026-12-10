"""IMPL-R: login-time first-boot AMD provisioning path tests (offline, fake HTTP)."""
from __future__ import annotations

import base64
import json
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import hiro.auth.profile as profile_mod
from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile, provision_store_from_challenge
from hiro.auth.store import (
    AMD_ACTION_HEADER,
    AMD_DATA_HEADER,
    StoreClient,
    _is_sp_challenge,
)
from hiro.backends.port import PortBackend
from hiro.identity import build_identity, store_guid_from_android_id


class _Resp:
    def __init__(self, status, body=b'', headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.raw_headers = None


def _json(d):
    return json.dumps(d).encode()


class _Sap:
    def sign(self, data):
        return b'\x00' * 16


class _FakeHttp:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def __call__(self, url, body, headers, method='POST'):
        self.calls.append({'url': url, 'body': body, 'headers': dict(headers), 'method': method})
        return self.handler(url, body, headers, method)


class _FakeSession:
    def __init__(self, challenge, selector_random, hardware_hash, entropy, nonce, seconds):
        self.challenge = bytes(challenge)
        self.hardware = bytes(hardware_hash)
        self.seconds = seconds

    def request(self):
        return b'P' * 260

    def finish(self, ptm, trust_key):
        return StateBody(profile=PROFILE_STORE, profile_data=bytes(60), secondary=bytes(272),
                         encrypted_seed=bytes(32), extra_data=bytes(8))


def _make_profile(android_id='4b83c5e60a33f2d6'):
    ident = build_identity(android_id)
    return DeviceProfile(
        android_id=android_id, guid=ident.guid,
        state=StateBody(profile=PROFILE_STORE, profile_data=bytes(range(60)),
                        secondary=bytes(272), encrypted_seed=bytes(32), extra_data=bytes(8)),
        store_guid=store_guid_from_android_id(android_id), device_id=ident.device_id,
    )


def _lower(headers):
    return {str(k).lower(): v for k, v in headers.items()}


def _amd_keys():
    lower = _lower(_make_profile_client().base_headers())
    amd_m = next(k for k in lower if k.endswith('-amd-m'))
    amd = next(k for k in lower if k.endswith('-amd') and not k.endswith('-amd-m'))
    return amd, amd_m


def _make_profile_client():
    return StoreClient(lambda *a: None, profile=_make_profile(), clock=lambda: 1700000000.0)


class SpDetectionTests(unittest.TestCase):
    def test_detects_customer_message_and_header(self):
        self.assertTrue(_is_sp_challenge({'customerMessage': 'AMD-Action::SP:plus'}, {}))
        self.assertTrue(_is_sp_challenge({'customerMessage': 'other'}, {AMD_ACTION_HEADER: ' SP '}))
        self.assertFalse(_is_sp_challenge({'customerMessage': 'AMD-Action:subPlaybackDispatch'}, {}))
        self.assertFalse(_is_sp_challenge({}, {}))


class BaseHeaderTests(unittest.TestCase):
    def test_bootstrap_omits_amd_headers(self):
        amd, amd_m = _amd_keys()
        lower = _lower(StoreClient(lambda *a: None, guid='ABCDEF123456',
                                   machine_id_header='', otp_header=lambda: '').base_headers())
        self.assertNotIn(amd, lower)
        self.assertNotIn(amd_m, lower)
        self.assertTrue(any(k.endswith('-store-front') for k in lower))
        self.assertIn('user-agent', lower)

    def test_provisioned_client_keeps_amd_headers(self):
        amd, amd_m = _amd_keys()
        lower = _lower(_make_profile_client().base_headers())
        self.assertIn(amd, lower)
        self.assertIn(amd_m, lower)


class LoginSpRetryTests(unittest.TestCase):
    def test_native_sp_challenge_provisions_and_retries(self):
        bag = {'authenticateAccount': 'https://auth.example/native',
               'amd-finish-provisioning': 'https://auth.example/finish'}
        seen = {'native': 0, 'spim_len': None}

        def handler(url, body, headers, method):
            if 'bag.xml' in url:
                return _Resp(200, _json(bag))
            if url.endswith('/native'):
                seen['native'] += 1
                if seen['native'] == 1:
                    return _Resp(200, _json({'customerMessage': 'AMD-Action::SP'}),
                                 {AMD_DATA_HEADER: base64.b64encode(b'\x05' * 347).decode(),
                                  AMD_ACTION_HEADER: 'SP'})
                return _Resp(200, _json({'m-allowed': True, 'dsPersonId': '42',
                                         'passwordToken': 'tok', 'action': {'kind': 'SetUserAndReset'}}))
            raise AssertionError('unexpected url ' + url)

        def provisioner(spim, result=None, response=None):
            seen['spim_len'] = len(spim)
            return _make_profile()

        ident = build_identity('4b83c5e60a33f2d6')
        http = _FakeHttp(handler)
        client = StoreClient(http, guid=ident.guid, machine_id_header='',
                             otp_header=lambda: '', sap=_Sap(), clock=lambda: 1700000000.0,
                             user_agent='UA/Android', protocol='android_amp', provisioner=provisioner)
        session = client.login('u@example.com', 'pw', None, guid=ident.guid, platform='android')
        self.assertEqual(session.dsid, '42')
        self.assertEqual(seen['native'], 2)
        self.assertEqual(seen['spim_len'], 347)
        amd, amd_m = _amd_keys()
        native_headers = [_lower(c['headers']) for c in http.calls if c['url'].endswith('/native')]
        self.assertNotIn(amd, native_headers[0])
        self.assertIn(amd, native_headers[1])
        self.assertIn(amd_m, native_headers[1])

    def test_normal_login_does_not_invoke_provisioner(self):
        bag = {'authenticateAccount': 'https://auth.example/native'}
        calls = {'prov': 0}

        def handler(url, body, headers, method):
            if 'bag.xml' in url:
                return _Resp(200, _json(bag))
            return _Resp(200, _json({'m-allowed': True, 'dsPersonId': '7',
                                     'passwordToken': 't', 'action': {'kind': 'SetUserAndReset'}}))

        def provisioner(spim, result=None, response=None):
            calls['prov'] += 1
            return _make_profile()

        client = StoreClient(_FakeHttp(handler), profile=_make_profile(), sap=_Sap(),
                             clock=lambda: 1700000000.0, user_agent='UA/Android',
                             provisioner=provisioner)
        session = client.login('u@example.com', 'pw', None, platform='android')
        self.assertEqual(session.dsid, '7')
        self.assertEqual(calls['prov'], 0)


class ProvisionFromChallengeTests(unittest.TestCase):
    def test_finish_body_headers_and_no_control_leak(self):
        captured = {}

        def handler(url, body, headers, method):
            captured['headers'] = dict(headers)
            captured['body'] = body
            return _Resp(200, plistlib.dumps({'transportKey': b'K' * 16, 'settingInfo': b'S' * 96}))

        ident = build_identity('4b83c5e60a33f2d6')
        with mock.patch.object(profile_mod, 'StoreProvisioningSession', _FakeSession):
            http = _FakeHttp(handler)
            prof = provision_store_from_challenge(
                http, ident, b'\x01' * 347, now=1700000000,
                storefront='143462-1,31', finish_url='https://auth.example/finish')
        self.assertIsInstance(prof, DeviceProfile)
        self.assertEqual(prof.store_guid, store_guid_from_android_id('4b83c5e60a33f2d6'))
        self.assertEqual(prof.device_id, ident.device_id)
        self.assertEqual(len(prof.state.secondary), 272)
        lower = _lower(captured['headers'])
        self.assertNotIn('x-mme-device-id', lower)
        self.assertNotIn('x-mme-client-info', lower)
        self.assertFalse([k for k in lower if 'i-md' in k])
        self.assertIn('android', lower['user-agent'].lower())
        self.assertEqual(lower['accept-language'], 'ja-JP')
        body = plistlib.loads(captured['body'])
        self.assertEqual(base64.b64decode(body['clientData']), b'P' * 260)
        self.assertEqual(body['guid'], prof.store_guid)


class PortFirstbootTests(unittest.TestCase):
    def test_fresh_device_dir_bootstraps_and_persists_profile(self):
        bag = {'authenticateAccount': 'https://auth.example/native',
               'amd-finish-provisioning': 'https://auth.example/finish'}
        native = {'n': 0}

        def handler(url, body, headers, method):
            if 'bag.xml' in url:
                return _Resp(200, _json(bag))
            if url.endswith('/native'):
                native['n'] += 1
                if native['n'] == 1:
                    return _Resp(200, _json({'customerMessage': 'AMD-Action::SP'}),
                                 {AMD_DATA_HEADER: base64.b64encode(b'\x05' * 347).decode(),
                                  AMD_ACTION_HEADER: 'SP'})
                return _Resp(200, _json({'m-allowed': True, 'dsPersonId': '99',
                                         'passwordToken': 'tok', 'action': {'kind': 'SetUserAndReset'}}))
            if url.endswith('/finish'):
                return _Resp(200, plistlib.dumps({'transportKey': b'K' * 16, 'settingInfo': b'S' * 96}))
            raise AssertionError('unexpected url ' + url)

        ident = build_identity('4b83c5e60a33f2d6')
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / 'identity.json').write_text(json.dumps({
                'username': 'u', 'android_id': ident.android_id,
                'guid': ident.guid, 'device_id': ident.device_id}), encoding='utf-8')
            backend = PortBackend(http=_FakeHttp(handler), clock=lambda: 1700000000.0,
                                  store_state=base,
                                  sap_opener=lambda client, platform='android': _Sap())
            with mock.patch.object(profile_mod, 'StoreProvisioningSession', _FakeSession):
                info = backend.store_login(state_dir=base, out=base / 'store.json',
                                           email='u@example.com', password='pw')
            self.assertEqual(info.dsid, '99')
            device_path = base / 'device.json'
            self.assertTrue(device_path.exists())
            restored = DeviceProfile.from_dict(json.loads(device_path.read_text(encoding='utf-8')))
            self.assertEqual(restored.state.profile, PROFILE_STORE)
            self.assertEqual(len(restored.state.secondary), 272)


if __name__ == '__main__':
    unittest.main()
