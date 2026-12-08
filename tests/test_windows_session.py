"""Offline golden and mock end-to-end tests for Windows GrandSlam SRP -> PET -> Store auth."""

from __future__ import annotations

import base64
import hashlib
import os
import plistlib
import unittest
from dataclasses import dataclass, field
from unittest import mock

from hiro.auth.adi_core import aes_block_encrypt
from hiro.auth.adi_state import PROFILE_GRANDSLAM, PROFILE_STORE, StateBody
from hiro.auth.adi_windows import windows_machine_guid
from hiro.auth.profile import DeviceProfile, GSA_LOOKUP
from hiro.auth.sap_driver import SAP_CONTENT_TYPES
from hiro.auth.windows_session import (
    ANISETTE_KEYS,
    CPD_KEYS,
    TRUSTED_DEVICE,
    WINDOWS_BAG_URL,
    WINDOWS_CLIENT_APPLICATION,
    WINDOWS_FAST_ANISETTE_KEYS,
    WINDOWS_SAP_DEVICE_TYPE,
    WINDOWS_USER_AGENT,
    WindowsAuthError,
    WindowsGrandSlamClient,
    WindowsPlaybackContext,
    WindowsTwoFactorChallenge,
    _GROUP_PRIME,
    _GENERATOR,
    _encode_number,
    _password_key,
    _sha256,
    build_windows_dispatch_body,
    build_windows_gsa_headers,
    build_windows_store_headers,
    establish_windows_playback_context,
    establish_windows_session,
    fetch_windows_hls_playlist,
    login_windows_store_with_pet,
    open_windows_sap_session,
    request_windows_fps_license,
    request_windows_store,
    request_windows_sub_playback_dispatch,
    validate_windows_profile,
)
from hiro.crypto import cbc_encrypt, hmac_sha256


@dataclass
class FakeResponse:
    status: int
    body: bytes = b''
    headers: dict[str, str] = field(default_factory=dict)
    raw_headers: list[tuple[str, str]] = field(default_factory=list)


class _FakeSap:
    def __init__(self, certificate: bytes = b'', entropy=None, device_type: int = 1) -> None:
        self.certificate = certificate
        self.device_type = device_type
        self.request = b'sap-win-init'
        self.reply: bytes | None = None
        self.signed_bodies: list[bytes] = []

    def finish(self, reply: bytes) -> None:
        self.reply = reply

    def ready(self) -> bool:
        return self.reply is not None

    def sign(self, data: bytes) -> bytes:
        self.signed_bodies.append(data)
        return b'SIG:' + hashlib.sha256(data).digest()[:12]


def _make_store_profile() -> DeviceProfile:
    state = StateBody(
        profile=PROFILE_STORE,
        profile_data=bytes(range(60)),
        secondary=bytes((i * 7) & 0xFF for i in range(272)),
        encrypted_seed=bytes(range(32)),
        extra_data=bytes(8),
    )
    return DeviceProfile(
        android_id='0123456789abcdef',
        guid='A' * 111,
        state=state,
        storefront='143441-1,29',
        store_guid='FEDCBA654321',
        device_id='11111111-2222-3333-4444-555555555555',
        platform_name='store',
    )


def _make_windows_profile() -> DeviceProfile:
    hw = hashlib.sha1(b'win-test-hw').digest()
    state = StateBody(
        profile=PROFILE_GRANDSLAM,
        profile_data=bytes((i + 1) & 0xFF for i in range(60)),
        secondary=bytes((i * 11 + 3) & 0xFF for i in range(208)),
        encrypted_seed=bytes((i * 5) & 0xFF for i in range(32)),
        extra_data=bytes(8),
    )
    return DeviceProfile(
        android_id='',
        guid=windows_machine_guid(hw),
        state=state,
        storefront='143441-1,29',
        store_guid='',
        device_id='AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE',
        local_user_hash=hashlib.sha256(b'win-lu').hexdigest().upper(),
        routing_info='17106176',
        platform_name='windows',
    )


def _srp_server_step(email: str, password: str, salt: bytes, iterations: int, protocol: str, a_pub: bytes, b_priv: bytes):
    b_int = int.from_bytes(b_priv, 'big')
    encoded_modulus = _encode_number(_GROUP_PRIME)
    padded_gen = bytearray(len(encoded_modulus))
    padded_gen[-1] = _GENERATOR
    multiplier = int.from_bytes(_sha256(encoded_modulus, bytes(padded_gen)), 'big')
    derived = _password_key(password, salt, iterations, protocol == 's2k_fo')
    pw_hash = _sha256(b':', derived)
    exp = int.from_bytes(_sha256(salt, pw_hash), 'big')
    verifier = pow(_GENERATOR, exp, _GROUP_PRIME)
    b_pub_int = (multiplier * verifier + pow(_GENERATOR, b_int, _GROUP_PRIME)) % _GROUP_PRIME
    encoded_server = _encode_number(b_pub_int)
    a_int = int.from_bytes(a_pub, 'big')
    encoded_client = _encode_number(a_int)
    scrambling = int.from_bytes(_sha256(encoded_client, encoded_server), 'big')
    premaster = pow((a_int * pow(verifier, scrambling, _GROUP_PRIME)) % _GROUP_PRIME, b_int, _GROUP_PRIME)
    session_key = _sha256(_encode_number(premaster))
    group_hash = _sha256(encoded_modulus)
    gen_hash = _sha256(bytes(padded_gen))
    mixed = bytes(x ^ y for x, y in zip(group_hash, gen_hash))
    user_hash = _sha256(email.encode('utf-8'))
    expected_m1 = _sha256(mixed, user_hash, salt, encoded_client, encoded_server, session_key)
    m2 = _sha256(encoded_client, expected_m1, session_key)
    return encoded_server, expected_m1, m2, session_key


def _encrypt_spd(session_dict: dict, session_key: bytes) -> bytes:
    raw = plistlib.dumps(session_dict, fmt=plistlib.FMT_XML)
    pad = 16 - (len(raw) % 16)
    padded = raw + bytes([pad]) * pad
    ck = hmac_sha256(session_key, b'extra data key:')
    iv = hmac_sha256(session_key, b'extra data iv:')[:16]
    return cbc_encrypt(ck, iv, padded)


class WindowsSessionTests(unittest.TestCase):
    def test_sap_content_type_and_open_windows_sap(self) -> None:
        self.assertEqual(SAP_CONTENT_TYPES['windows'], 'application/x-plist')
        seen: list[tuple[str, str, dict[str, str]]] = []

        def http(url: str, body: bytes, headers: dict[str, str], method: str) -> FakeResponse:
            seen.append((method, url, dict(headers)))
            if method == 'GET':
                return FakeResponse(200, plistlib.dumps({'sign-sap-setup-cert': b'cert'}))
            return FakeResponse(200, plistlib.dumps({'sign-sap-setup-buffer': b'reply'}))

        bag = {
            'sign-sap-setup-cert': 'https://sap.example/cert',
            'sign-sap-setup': 'https://sap.example/setup',
        }
        with mock.patch('hiro.auth.sap_driver.SapSession', _FakeSap):
            sap = open_windows_sap_session(http, bag)
        self.assertTrue(sap.ready())
        self.assertEqual(sap.device_type, WINDOWS_SAP_DEVICE_TYPE)
        self.assertEqual(seen[1][2]['Content-Type'], 'application/x-plist')
        self.assertEqual(seen[1][2]['User-Agent'], WINDOWS_USER_AGENT)

    def test_validate_and_header_alignment(self) -> None:
        win = _make_windows_profile()
        store = _make_store_profile()
        validate_windows_profile(win)
        with self.assertRaises(WindowsAuthError):
            validate_windows_profile(store)
        android_gsa = DeviceProfile(
            android_id='abc',
            guid='g',
            state=StateBody(PROFILE_GRANDSLAM, bytes(60), bytes(384), bytes(32), bytes(8)),
        )
        with self.assertRaises(WindowsAuthError):
            validate_windows_profile(android_gsa)

        hdrs = build_windows_gsa_headers(win, clock=lambda: 1700000000.0)()
        for key in CPD_KEYS:
            self.assertIn(key, hdrs)
            self.assertTrue(hdrs[key], f'empty header {key}')
        self.assertEqual(hdrs['X-Apple-Locale'], 'en_US')
        self.assertEqual(hdrs['X-Apple-I-MD-LU'], win.local_user_hash)
        self.assertEqual(len(hdrs['X-Apple-I-MD-LU']), 64)
        self.assertNotIn('X-Apple-I-Locale', hdrs)

        otp_raw = base64.b64decode(hdrs['X-Apple-I-MD'])
        self.assertEqual(len(otp_raw), 28)
        self.assertEqual(int.from_bytes(otp_raw[-4:], 'big'), 2)

    def test_gsa_srp_login_and_two_factor_challenge_flow(self) -> None:
        win = _make_windows_profile()
        email = 'user@example.invalid'
        password = 'sample-password-123'
        salt = b'\x11' * 16
        b_priv = b'\x22' * 32
        state = {'verified': False, 'm1': b'', 'm2': b'', 'sk': b'', 'calls': []}

        def http(url: str, body: bytes, headers: dict[str, str], method: str) -> FakeResponse:
            state['calls'].append((method, url, dict(headers)))
            if url == GSA_LOOKUP:
                return FakeResponse(200, plistlib.dumps({'urls': {
                    'gsService': 'https://gsa.example/gs',
                    'trustedDeviceSecondaryAuth': 'https://gsa.example/2fa/trigger',
                    'validateCode': 'https://gsa.example/2fa/validate',
                }}))
            if url == 'https://gsa.example/gs':
                req = plistlib.loads(body)['Request']
                for key in CPD_KEYS:
                    self.assertTrue(req['cpd'][key], f'missing cpd key {key}')
                if req['o'] == 'init':
                    b_pub, m1, m2, sk = _srp_server_step(
                        email, password, salt, 2000, 's2k_fo', req['A2k'], b_priv
                    )
                    state['m1'], state['m2'], state['sk'] = m1, m2, sk
                    return FakeResponse(200, plistlib.dumps({'Response': {
                        'Status': {'ec': 0},
                        'B': b_pub,
                        's': salt,
                        'i': 2000,
                        'sp': 's2k_fo',
                        'c': 'chal-1',
                    }}))
                self.assertEqual(req['M1'], state['m1'])
                if not state['verified']:
                    sess = {'adsid': '001234-adsid', 'GsIdmsToken': 'gs-idms-tok', 'status-code': 409}
                    spd = _encrypt_spd(sess, state['sk'])
                    return FakeResponse(200, plistlib.dumps({'Response': {
                        'Status': {'ec': 0, 'au': 'trustedDeviceSecondaryAuth', 'hsc': 409},
                        'M2': state['m2'],
                        'spd': spd,
                    }}))
                sess = {
                    'adsid': '001234-adsid',
                    'DsPrsId': '987654321',
                    't': {'com.apple.gs.idms.pet': {'token': 'PET-TOKEN-TEST'}},
                }
                spd = _encrypt_spd(sess, state['sk'])
                return FakeResponse(200, plistlib.dumps({'Response': {
                    'Status': {'ec': 0},
                    'M2': state['m2'],
                    'spd': spd,
                }}))
            if url == 'https://gsa.example/2fa/trigger':
                return FakeResponse(200, plistlib.dumps({'Status': {'ec': 0}}))
            if url == 'https://gsa.example/2fa/validate':
                self.assertEqual(headers.get('security-code'), '654321')
                state['verified'] = True
                return FakeResponse(200, plistlib.dumps({'Status': {'ec': 0}}))
            raise AssertionError(f'unexpected url {url}')

        client = WindowsGrandSlamClient(http, win, clock=lambda: 1700000000.0)
        with self.assertRaises(WindowsTwoFactorChallenge) as ctx:
            client.login(email, password, two_factor=None)
        self.assertEqual(ctx.exception.channel, TRUSTED_DEVICE)
        self.assertTrue(ctx.exception.already_sent)
        self.assertTrue(any(u == 'https://gsa.example/2fa/trigger' for _, u, _ in state['calls']))

        client.submit_trusted_device_code(ctx.exception.session, '654 321')
        res = client.login(email, password)
        self.assertEqual(res.dsid, '987654321')
        self.assertEqual(res.pet, 'PET-TOKEN-TEST')

    def test_login_windows_store_with_pet_and_dual_header_request(self) -> None:
        win = _make_windows_profile()
        store = _make_store_profile()
        seen: list[tuple[str, str, dict[str, str], bytes]] = []

        def http(url: str, body: bytes, headers: dict[str, str], method: str) -> FakeResponse:
            seen.append((method, url, dict(headers), body))
            if url == WINDOWS_BAG_URL:
                return FakeResponse(200, plistlib.dumps({
                    'storeFrontId': '143462',
                    'storefront-header-suffix': '-9,42',
                    'authenticateAccount': 'https://auth.example/auth/v1/native',
                    'sign-sap-setup-cert': 'https://sap.example/cert',
                    'sign-sap-setup': 'https://sap.example/setup',
                }))
            if url == 'https://sap.example/cert':
                return FakeResponse(200, plistlib.dumps({'sign-sap-setup-cert': b'cert'}))
            if url == 'https://sap.example/setup':
                return FakeResponse(200, plistlib.dumps({'sign-sap-setup-buffer': b'reply'}))
            if url == 'https://auth.example/auth/v1/native/fast':
                return FakeResponse(
                    200,
                    plistlib.dumps({
                        'status': 0,
                        'dsPersonId': '987654321',
                        'passwordToken': 'STORE-TOKEN-WIN',
                    }),
                    headers={'x-set-apple-store-front': '143462-9,42'},
                    raw_headers=[
                        ('x-set-apple-store-front', '143462-9,42'),
                        ('Set-Cookie', 'itspod=42; Domain=.example; Path=/'),
                    ],
                )
            if url == 'https://play.example/fps':
                return FakeResponse(200, b'{"status": 0}')
            raise AssertionError(f'unexpected {method} {url}')

        with mock.patch('hiro.auth.sap_driver.SapSession', _FakeSap):
            client, session = login_windows_store_with_pet(
                http,
                store_profile=store,
                windows_profile=win,
                email='user@example.invalid',
                dsid='987654321',
                pet='PET-TOKEN-TEST',
                clock=lambda: 1700000000.0,
            )
        self.assertEqual(session.dsid, '987654321')
        self.assertEqual(session.password_token, 'STORE-TOKEN-WIN')
        self.assertEqual(session.storefront, '143462-9,42')
        self.assertEqual(session.guid, win.guid)
        self.assertEqual(len(session.guid), 62)

        # Check bag GET carried Windows UA + I-MD headers
        bag_hdrs = seen[0][2]
        self.assertEqual(bag_hdrs['User-Agent'], WINDOWS_USER_AGENT)
        self.assertIn('X-Apple-I-MD', bag_hdrs)
        self.assertIn('X-Apple-I-MD-M', bag_hdrs)
        self.assertIn('X-Apple-I-MD-RINFO', bag_hdrs)

        # Check authenticateAccount carried dual ADI headers, no TestFlight app id
        auth_hdrs = seen[3][2]
        auth_body = plistlib.loads(seen[3][3])
        self.assertEqual(auth_body['password'], 'PET-TOKEN-TEST')
        self.assertEqual(auth_body['guid'], win.guid)
        self.assertEqual(auth_hdrs['X-DSID'], '987654321')
        self.assertIn('X-Apple-AMD', auth_hdrs)
        self.assertIn('X-Apple-AMD-M', auth_hdrs)
        self.assertIn('X-Apple-I-MD', auth_hdrs)
        self.assertIn('X-Apple-I-MD-M', auth_hdrs)
        self.assertIn('X-Apple-ActionSignature', auth_hdrs)
        self.assertEqual(auth_hdrs['X-Apple-Client-Application'], WINDOWS_CLIENT_APPLICATION)
        self.assertNotIn('X-Mme-Device-Id', auth_hdrs)
        self.assertNotIn('X-Apple-Store-Front', auth_hdrs)
        self.assertIs(auth_body['createSession'], True)

        # Check downstream Play/FPS request carries dual AMD + I-MD headers + Cookie + X-Token
        resp = request_windows_store(
            client,
            session,
            win,
            'https://play.example/fps',
            b'{}',
            'POST',
            {'Content-Type': 'application/json; charset=utf-8'},
            clock=lambda: 1700000000.0,
            sign=False,
        )
        self.assertEqual(resp.status, 200)
        fps_hdrs = seen[4][2]
        for expected_key in (
            'X-Apple-AMD',
            'X-Apple-AMD-M',
            'X-Apple-I-MD',
            'X-Apple-I-MD-M',
            'X-Apple-I-MD-RINFO',
            'X-Dsid',
            'X-Token',
            'X-Apple-Store-Front',
            'Cookie',
        ):
            self.assertIn(expected_key, fps_hdrs)
        self.assertEqual(fps_hdrs['User-Agent'], WINDOWS_USER_AGENT)
        self.assertNotIn('X-Apple-ActionSignature', fps_hdrs)

    def test_establish_windows_session_shares_single_lookup(self) -> None:
        win = _make_windows_profile()
        store = _make_store_profile()
        email = 'user@example.invalid'
        password = 'sample-password-123'
        salt = b'\x33' * 16
        b_priv = b'\x44' * 32
        lookup_count = {'n': 0}
        srp_state = {'m1': b'', 'm2': b'', 'sk': b''}

        def http(url: str, body: bytes, headers: dict[str, str], method: str) -> FakeResponse:
            if url == GSA_LOOKUP:
                lookup_count['n'] += 1
                return FakeResponse(200, plistlib.dumps({'urls': {
                    'midStartProvisioning': 'https://gsa.example/start',
                    'midFinishProvisioning': 'https://gsa.example/finish',
                    'gsService': 'https://gsa.example/gs',
                }}))
            if url == 'https://gsa.example/gs':
                req = plistlib.loads(body)['Request']
                if req['o'] == 'init':
                    b_pub, m1, m2, sk = _srp_server_step(
                        email, password, salt, 1000, 's2k', req['A2k'], b_priv
                    )
                    srp_state['m1'], srp_state['m2'], srp_state['sk'] = m1, m2, sk
                    return FakeResponse(200, plistlib.dumps({'Response': {
                        'Status': {'ec': 0}, 'B': b_pub, 's': salt, 'i': 1000, 'sp': 's2k', 'c': 'c1',
                    }}))
                sess = {
                    'adsid': '001234-adsid',
                    'DsPrsId': '555666777',
                    't': {'com.apple.gs.idms.pet': {'token': 'PET-OK'}},
                }
                return FakeResponse(200, plistlib.dumps({'Response': {
                    'Status': {'ec': 0}, 'M2': srp_state['m2'], 'spd': _encrypt_spd(sess, srp_state['sk']),
                }}))
            if url == WINDOWS_BAG_URL:
                return FakeResponse(200, plistlib.dumps({
                    'storeFrontId': '143462',
                    'authenticateAccount': 'https://auth.example/auth/v1/native',
                    'sign-sap-setup-cert': 'https://sap.example/cert',
                    'sign-sap-setup': 'https://sap.example/setup',
                }))
            if url == 'https://sap.example/cert':
                return FakeResponse(200, plistlib.dumps({'sign-sap-setup-cert': b'cert'}))
            if url == 'https://sap.example/setup':
                return FakeResponse(200, plistlib.dumps({'sign-sap-setup-buffer': b'reply'}))
            if url == 'https://auth.example/auth/v1/native/fast':
                return FakeResponse(200, plistlib.dumps({
                    'status': 0, 'dsPersonId': '555666777', 'passwordToken': 'TOK',
                }))
            raise AssertionError(f'unexpected {url}')

        with (
            mock.patch('hiro.auth.windows_session.provision_windows_device', return_value=win) as mock_prov,
            mock.patch('hiro.auth.sap_driver.SapSession', _FakeSap),
        ):
            bundle = establish_windows_session(
                http,
                store_profile=store,
                email=email,
                password=password,
                clock=lambda: 1700000000.0,
            )
        self.assertEqual(lookup_count['n'], 1)
        mock_prov.assert_called_once()
        self.assertEqual(bundle.store_session.dsid, '555666777')
        self.assertEqual(bundle.gsa.pet, 'PET-OK')

    def test_login_windows_store_legacy_native_mode_opt_out(self) -> None:
        win = _make_windows_profile()
        store = _make_store_profile()
        seen: list[tuple[str, str, dict[str, str], bytes]] = []

        def http(url: str, body: bytes, headers: dict[str, str], method: str) -> FakeResponse:
            seen.append((method, url, dict(headers), body))
            if url == 'https://sap.example/cert':
                return FakeResponse(200, plistlib.dumps({'sign-sap-setup-cert': b'cert'}))
            if url == 'https://sap.example/v1/signSapSetup':
                return FakeResponse(200, plistlib.dumps({'sign-sap-setup-buffer': b'reply'}))
            if url == 'https://auth.example/auth/v1/native':
                return FakeResponse(200, plistlib.dumps({'status': 0, 'dsPersonId': '987654321', 'passwordToken': 'TOK-LEG'}))
            raise AssertionError(f'unexpected {method} {url}')

        bag = {
            'storeFrontId': '143462',
            'storefront-header-suffix': '-9,42',
            'sign-sap-setup-cert': 'https://sap.example/cert',
            'sign-sap-setup': 'https://sap.example/v1/signSapSetup',
            'authenticateAccount': 'https://auth.example/auth/v1/native',
        }
        with mock.patch('hiro.auth.sap_driver.SapSession', _FakeSap):
            _, session = login_windows_store_with_pet(
                http,
                store_profile=store,
                windows_profile=win,
                email='user@example.invalid',
                dsid='987654321',
                pet='PET-TOKEN-TEST',
                bag=bag,
                clock=lambda: 1700000000.0,
                fast_native=False,
            )
        self.assertEqual(session.password_token, 'TOK-LEG')
        auth_hdrs = seen[2][2]
        auth_body = plistlib.loads(seen[2][3])
        self.assertNotIn('X-Apple-Client-Application', auth_hdrs)
        self.assertIn('X-Mme-Device-Id', auth_hdrs)
        self.assertEqual(auth_body['why'], 'signIn')

    def test_windows_playback_context_lease_playlist_and_fps(self) -> None:
        from hiro import sbsync as sbsync_mod
        from hiro.auth.store import CookieJar, StoreClient, StoreSession

        win = _make_windows_profile()
        store = _make_store_profile()
        store.guid = '11' * 18 + '.22222222222222.33333333333333.44444444444444.55555555555555.66666666666666'
        jar = CookieJar()
        jar.update_from_headers(
            'https://auth.itunes.apple.com/auth/v1/native/fast',
            [('Set-Cookie', 'amp=1; Domain=.apple.com; Path=/')],
        )
        session = StoreSession(
            guid=win.guid,
            user_agent=WINDOWS_USER_AGENT,
            machine_id=store.machine_id_header(),
            storefront='143462-1,42',
            cookies=jar,
            account={'dsPersonId': '987654321', 'passwordToken': 'STORE-TOKEN-WIN'},
        )
        calls: list[tuple[str, str, dict[str, str], bytes]] = []
        m3u8_text = (
            '#EXTM3U\n'
            '#EXT-X-SESSION-DATA:DATA-ID="com.apple.hls.format",VALUE="UHD"\n'
            '#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,URI="skd://itunes.apple.com/p1503996182/c2"\n'
            '#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,URI="skd://itunes.apple.com/p1503996182/c0"\n'
        )

        def http(url: str, body: bytes, headers: dict[str, str], method: str) -> FakeResponse:
            calls.append((method, url, dict(headers), body))
            if url.endswith('/subPlaybackDispatch'):
                return FakeResponse(
                    200,
                    plistlib.dumps({
                        'status': 0,
                        'leaseDurationInSeconds': 900,
                        'offlineSlotAvailable': True,
                        'songList': [{
                            'hls-playlist-url': 'https://play.itunes.apple.com/WebObjects/MZPlay.woa/hls/playlist.m3u8?a=6798854408&aec=UHD',
                            'hls-key-server-url': 'https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps',
                            'hls-key-cert-url': 'https://s.mzstatic.com/skdtool_2021_certbundle.bin',
                        }],
                    }),
                )
            if '/hls/playlist.m3u8' in url:
                return FakeResponse(200, m3u8_text.encode('utf-8'))
            if url.endswith('/music/fps'):
                return FakeResponse(200, b'{"version": 1, "status": 0, "renew-after": 777, "ckc": "QUJD"}')
            raise AssertionError(f'unexpected {method} {url}')

        client = StoreClient(
            http,
            profile=store,
            guid=win.guid,
            clock=lambda: 1700000000.0,
            user_agent=WINDOWS_USER_AGENT,
            protocol='windows',
        )
        ctx = establish_windows_playback_context(
            client,
            session,
            win,
            store,
            '6798854408',
            clock=lambda: 1700000000.0,
            cuid='TEST-CUID-1',
            lease_format='plist',
            sign=False,
        )
        self.assertIsInstance(ctx, WindowsPlaybackContext)
        self.assertEqual(ctx.guid, store.guid)
        self.assertIsNotNone(ctx.lease)
        assert ctx.lease is not None
        self.assertEqual(ctx.lease.duration_seconds, 900)
        self.assertEqual(ctx.hls_format, 'UHD')
        self.assertEqual(
            ctx.key_uris,
            ('skd://itunes.apple.com/p1503996182/c2', 'skd://itunes.apple.com/p1503996182/c0'),
        )
        # Verify dispatch request used Windows XML plist + sbsync 308 + dual ADI headers
        disp_body = plistlib.loads(calls[0][3])
        self.assertEqual(disp_body['action'], 'lease-start')
        self.assertEqual(disp_body['salableAdamId'], 6798854408)
        self.assertEqual(disp_body['guid'], store.guid)
        pkt = base64.b64decode(disp_body['sbsync'])
        self.assertEqual(len(pkt), 708)
        dec = sbsync_mod.decrypt_sbsync(pkt, dsid=987654321, machine_id18=sbsync_mod.machine_id18_from_guid(store.guid))
        self.assertTrue(dec['mac_ok'])
        self.assertEqual(int.from_bytes(dec['tlvs'][0]['val'], 'big'), 308)
        self.assertEqual(calls[0][2]['X-Apple-Cuid'], 'TEST-CUID-1')
        self.assertIn('X-Apple-AMD', calls[0][2])
        self.assertIn('X-Apple-I-MD', calls[0][2])
        # Verify playlist GET carried X-Playback-Session-Id and Cookie
        self.assertEqual(calls[1][0], 'GET')
        self.assertTrue(calls[1][2]['X-Playback-Session-Id'])
        self.assertIn('amp=1', calls[1][2]['Cookie'])
        # Verify FPS helper sends Windows dual-ADI JSON request
        status, reply, _ = request_windows_fps_license(
            client,
            session,
            win,
            spc_bytes=b'\x00\x00\x00\x02TEST',
            key_uri=ctx.key_uris[0],
            adam_id='6798854408',
            guid=ctx.guid,
            offline=False,
            clock=lambda: 1700000000.0,
            cuid='TEST-CUID-1',
        )
        self.assertEqual(status, 200)
        self.assertEqual(reply['status'], 0)
        fps_payload = base64.b64decode(calls[2][3]) if False else __import__('json').loads(calls[2][3].decode('utf-8'))
        self.assertIs(fps_payload['offline'], False)
        self.assertEqual(fps_payload['adamId'], '6798854408')
        self.assertEqual(fps_payload['guid'], store.guid)
        self.assertEqual(calls[2][2]['X-Apple-Cuid'], 'TEST-CUID-1')

    def test_windows_playback_context_fallback_track_dispatch_when_songlist_absent(self) -> None:
        from hiro.auth.store import CookieJar, StoreClient, StoreSession

        win = _make_windows_profile()
        store = _make_store_profile()
        store.guid = '11' * 18 + '.22222222222222.33333333333333.44444444444444.55555555555555.66666666666666'
        session = StoreSession(
            guid=win.guid,
            user_agent=WINDOWS_USER_AGENT,
            machine_id=store.machine_id_header(),
            storefront='143462-1,42',
            cookies=CookieJar(),
            account={'dsPersonId': '987654321', 'passwordToken': 'STORE-TOKEN-WIN'},
        )
        dispatch_bodies: list[dict] = []

        def http(url: str, body: bytes, headers: dict[str, str], method: str) -> FakeResponse:
            if url.endswith('/subPlaybackDispatch'):
                if headers.get('Content-Type') == 'application/json':
                    parsed = __import__('json').loads(body.decode('utf-8'))
                else:
                    parsed = plistlib.loads(body)
                dispatch_bodies.append({'body': parsed, 'headers': dict(headers)})
                if len(dispatch_bodies) == 1:
                    return FakeResponse(200, plistlib.dumps({'leaseDurationInSeconds': 900}))
                return FakeResponse(200, plistlib.dumps({'status': 0, 'songList': [{'hls-playlist-url': 'https://play.example/p.m3u8'}]}))
            if url == 'https://play.example/p.m3u8':
                return FakeResponse(200, b'#EXTM3U\n')
            raise AssertionError(f'unexpected {url}')

        client = StoreClient(http, profile=store, guid=win.guid, sap=_FakeSap(1), clock=lambda: 1700000000.0, user_agent=WINDOWS_USER_AGENT, protocol='windows')
        ctx = establish_windows_playback_context(client, session, win, store, '6798854408', clock=lambda: 1700000000.0)
        self.assertEqual(len(dispatch_bodies), 2)
        self.assertEqual(dispatch_bodies[0]['body']['action'], 'lease-start')
        self.assertEqual(dispatch_bodies[0]['headers']['Content-Type'], 'application/json')
        self.assertIn('X-Apple-ActionSignature', dispatch_bodies[0]['headers'])
        self.assertEqual(dispatch_bodies[1]['body']['pricingParameters'], 'SUBS')
        self.assertIn('X-Apple-ActionSignature', dispatch_bodies[1]['headers'])
        self.assertEqual(ctx.lease_document['leaseDurationInSeconds'], 900)
        self.assertEqual(ctx.hls_playlist_url, 'https://play.example/p.m3u8')
        self.assertIsNotNone(ctx.lease)


if __name__ == '__main__':
    unittest.main()
