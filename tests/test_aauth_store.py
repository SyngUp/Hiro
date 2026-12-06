import unittest

import json
import plistlib

from hiro.auth.store import (
    Cookie,
    CookieJar,
    StoreClient,
    StoreError,
    StoreSession,
    decode_store_body,
    storefront_from_bag,
)


class FakeSap:
    def __init__(self) -> None:
        self.bodies = []

    def sign(self, body: bytes) -> bytes:
        self.bodies.append(body)
        return b'sig-' + str(len(body)).encode('ascii')


class FakeResponse:
    def __init__(self, status, body=b'', headers=None):
        self.status = status
        self.body = body
        self.headers = headers or []


class FakeStore:
    def __init__(self, *, require_code=False):
        self.require_code = require_code
        self.requests = []
        self.codes = []

    def __call__(self, url, body, headers, method):
        self.requests.append((url, body, headers, method))
        if 'bag.xml' in url:
            bag = {
                'authenticateAccount': 'https://buy.example/WebObjects/MZFinance.woa/wa/authenticate',
                'storeFrontId': '143462-1,31',
                'storefront-header-suffix': ' t:amp31',
                'account-flags': 'https://buy.example/commerce/account/flags',
            }
            return FakeResponse(200, json.dumps(bag).encode())
        if url.endswith('/authenticate'):
            payload = plistlib.loads(body)
            if 'X-Apple-ActionSignature' not in headers:
                return FakeResponse(400)
            if self.require_code and len(payload['password']) == len('hunter2'):
                return FakeResponse(200, plistlib.dumps({'errorCode': -22947}).replace(b'<real>', b'<integer>'))
            if self.require_code:
                self.codes.append(payload['password'][-6:])
            result = {
                'status': 0,
                'm-allowed': True,
                'action': {'kind': 'SetUserAndReset'},
                'dsPersonId': '1234567',
                'passwordToken': 'token-abc',
                'customerMessage': '',
            }
            return FakeResponse(200, plistlib.dumps(result), [
                ('Set-Cookie', 'mz_s=abc; Path=/; Max-Age=3600'),
                ('Set-Cookie', 'mz_t=def; Path=/'),
                ('x-set-apple-store-front', '143462-1,31'),
            ])
        if url.endswith('/account/flags'):
            return FakeResponse(200, json.dumps({'ok': True}).encode())
        return FakeResponse(404)


def make_client(server, sap=None):
    return StoreClient(
        server,
        guid='guid-111',
        machine_id_header='machine',
        otp_header=lambda: 'otp',
        sap=sap or FakeSap(),
        clock=lambda: 1700000000.0,
    )


class CookieTests(unittest.TestCase):
    def test_domain_and_path_matching(self) -> None:
        jar = CookieJar()
        jar.update_from_headers('https://buy.example/a', [('Set-Cookie', 'a=1; Path=/')])
        self.assertIn('a=1', jar.header_for('https://buy.example/x'))
        self.assertNotIn('a=1', jar.header_for('https://other.example/'))

    def test_expiry_drops_cookie(self) -> None:
        jar = CookieJar()
        jar.cookies.append(Cookie(name='a', value='1', domain='buy.example', expires=1000.0))
        self.assertEqual(jar.header_for('https://buy.example/', now=2000.0), '')
        self.assertIn('a=1', jar.header_for('https://buy.example/', now=500.0))

    def test_round_trip(self) -> None:
        jar = CookieJar()
        jar.update_from_headers('https://buy.example/', [('Set-Cookie', 'a=1')])
        self.assertEqual(CookieJar.from_list(jar.to_list()).header_for('https://buy.example/'),
                         jar.header_for('https://buy.example/'))


class BodyTests(unittest.TestCase):
    def test_json_and_plist(self) -> None:
        self.assertEqual(decode_store_body(b'{"a":1}'), {'a': 1})
        self.assertEqual(decode_store_body(plistlib.dumps({'a': 1})), {'a': 1})
        with self.assertRaises(StoreError):
            decode_store_body(b'plain text')

    def test_storefront_composition(self) -> None:
        self.assertEqual(storefront_from_bag({'storeFrontId': '1', 'storefront-header-suffix': ' s'}), '1 s')
        self.assertEqual(storefront_from_bag({}), '143441')


class LoginTests(unittest.TestCase):
    def test_successful_login(self) -> None:
        server = FakeStore()
        sap = FakeSap()
        client = make_client(server, sap)
        session = client.login('user@example.com', 'hunter2')
        self.assertEqual(session.dsid, '1234567')
        self.assertTrue(sap.bodies)
        self.assertEqual(session.storefront, '143462-1,31')
        self.assertIn('mz_s=abc', session.cookies.header_for('https://buy.example/'))
        url, body, headers, method = server.requests[1]
        payload = plistlib.loads(body)
        self.assertEqual(payload['guid'], 'guid-111')
        self.assertEqual(payload['why'], 'signIn')
        self.assertEqual(payload['rmp'], '0')
        self.assertIn('X-Apple-AMD', headers)
        self.assertIn('X-Apple-Store-Front', headers)

    def test_verification_code_retry(self) -> None:
        server = FakeStore(require_code=True)
        client = make_client(server)
        session = client.login('user@example.com', 'hunter2', two_factor=lambda: '123456')
        self.assertEqual(server.codes, ['123456'])
        self.assertEqual(session.dsid, '1234567')

    def test_missing_callback_for_code_fails(self) -> None:
        client = make_client(FakeStore(require_code=True))
        with self.assertRaises(StoreError):
            client.login('user@example.com', 'hunter2')

    def test_rejected_login_raises(self) -> None:
        class Rejecting(FakeStore):
            def __call__(self, url, body, headers, method):
                if url.endswith('/authenticate'):
                    return FakeResponse(200, plistlib.dumps({'failureType': '-5001'}).replace(b'<real>', b'<integer>'))
                return super().__call__(url, body, headers, method)
        client = make_client(Rejecting())
        with self.assertRaises(StoreError):
            client.login('user@example.com', 'wrong')

    def test_signed_request_carries_credentials(self) -> None:
        server = FakeStore()
        client = make_client(server)
        session = client.login('user@example.com', 'hunter2')
        response = client.request(session, 'account-flags')
        self.assertEqual(response.status, 200)
        url, body, headers, method = server.requests[-1]
        self.assertEqual(headers['X-Dsid'], '1234567')
        self.assertEqual(headers['X-Token'], 'token-abc')
        self.assertIn('X-Apple-ActionSignature', headers)
        self.assertIn('mz_s=abc', headers['Cookie'])

    def test_session_round_trip(self) -> None:
        server = FakeStore()
        client = make_client(server)
        session = client.login('user@example.com', 'hunter2')
        restored = StoreSession.from_dict(session.to_dict())
        self.assertEqual(restored.dsid, session.dsid)
        self.assertEqual(restored.password_token, session.password_token)

    def test_login_with_pet_request_and_session(self) -> None:
        from hiro.crypto import b64encode

        server = FakeStore()
        sap = FakeSap()
        client = make_client(server, sap)
        session = client.login_with_pet(
            'user@example.com',
            '1234567',
            'pet-token-xyz',
            extra_headers={'X-Extra-Header': 'extra-value'},
        )
        self.assertEqual(session.dsid, '1234567')
        self.assertEqual(session.password_token, 'token-abc')
        self.assertEqual(session.guid, 'guid-111')
        self.assertEqual(session.storefront, '143462-1,31')
        self.assertIn('mz_s=abc', session.cookies.header_for('https://buy.example/'))

        url, body, headers, method = server.requests[1]
        self.assertEqual(method, 'POST')
        self.assertTrue(url.endswith('/authenticate'))
        payload = plistlib.loads(body)
        self.assertIs(payload['createSession'], True)
        self.assertEqual(payload['credentialSource'], 5)
        self.assertIs(type(payload['credentialSource']), int)
        self.assertEqual(payload['guid'], 'guid-111')
        self.assertIs(payload['isSilentAuthentication'], False)
        self.assertEqual(payload['password'], 'pet-token-xyz')
        self.assertEqual(payload['rmp'], '0')
        self.assertEqual(payload['passwordSettings'], {'free': 'always', 'paid': 'always'})
        self.assertEqual(payload['appleId'], 'user@example.com')
        self.assertEqual(payload['deviceOffersCheck'], 'true')

        self.assertEqual(headers['X-DSID'], '1234567')
        self.assertEqual(headers['X-Apple-Tz'], '0')
        self.assertEqual(headers['Accept'], '*/*')
        self.assertEqual(headers['X-Extra-Header'], 'extra-value')
        self.assertIn('X-Apple-AMD', headers)
        self.assertNotIn('X-Apple-Store-Front', headers)
        self.assertEqual(headers['X-Apple-Client-Application'], 'com.apple.TestFlight')
        expected_sig = b64encode(b'sig-' + str(len(body)).encode('ascii'))
        self.assertEqual(headers['X-Apple-ActionSignature'], expected_sig)
        self.assertEqual(sap.bodies, [body])

        response = client.request(session, 'account-flags')
        self.assertEqual(response.status, 200)

    def test_login_with_pet_guid_override_and_rejection(self) -> None:
        server = FakeStore()
        client = make_client(server)
        session = client.login_with_pet('user@example.com', '1234567', 'pet-token', guid='override-guid')
        payload = plistlib.loads(server.requests[1][1])
        self.assertEqual(payload['guid'], 'override-guid')
        self.assertEqual(session.guid, 'override-guid')

        class Rejecting(FakeStore):
            def __call__(self, url, body, headers, method):
                if url.endswith('/authenticate'):
                    return FakeResponse(200, plistlib.dumps({'failureType': '-5001'}).replace(b'<real>', b'<integer>'))
                return super().__call__(url, body, headers, method)

        rejecting_client = make_client(Rejecting())
        with self.assertRaises(StoreError):
            rejecting_client.login_with_pet('user@example.com', '1234567', 'bad-pet')

    def test_login_with_pet_refreshes_callable_headers_and_accepts_status_zero(self) -> None:
        class RedirectingPetStore(FakeStore):
            def __init__(self):
                super().__init__()
                self.calls = 0
                self.ticks = 0

            def __call__(self, url, body, headers, method):
                if 'bag.xml' in url:
                    return super().__call__(url, body, headers, method)
                self.requests.append((url, body, headers, method))
                if '/authenticate' in url:
                    self.calls += 1
                    if self.calls == 1:
                        self.ticks += 1
                        return FakeResponse(
                            302,
                            b'',
                            [('Location', 'https://p99.example/WebObjects/MZFinance.woa/wa/authenticate')],
                        )
                    return FakeResponse(
                        200,
                        json.dumps({'status': 0, 'dsPersonId': '1234567', 'passwordToken': 'tok'}).encode(),
                    )
                return FakeResponse(404)

        server = RedirectingPetStore()
        client = make_client(server)
        session = client.login_with_pet(
            'user@example.com',
            '1234567',
            'pet-token',
            extra_headers=lambda: {
                'X-Apple-I-MD': f'imd-{server.ticks}',
                'X-Apple-I-Client-Time': f'2026-01-01T00:00:0{server.ticks}Z',
                'X-Apple-I-Locale': 'en_US',
                'X-Apple-Client-App-Name': 'akd',
                'X-Mme-Device-Id': 'dev-id',
            },
        )
        self.assertEqual(session.dsid, '1234567')
        self.assertEqual(session.password_token, 'tok')
        first_headers = server.requests[1][2]
        second_headers = server.requests[2][2]
        self.assertNotEqual(first_headers['X-Apple-I-MD'], second_headers['X-Apple-I-MD'])
        self.assertNotEqual(
            first_headers['X-Apple-I-Client-Time'],
            second_headers['X-Apple-I-Client-Time'],
        )
        for hdrs in (first_headers, second_headers):
            self.assertEqual(hdrs['X-Apple-Locale'], 'en_US')
            self.assertNotIn('X-Apple-I-Locale', hdrs)
            self.assertEqual(hdrs['X-Apple-Client-Application'], 'com.apple.TestFlight')
            self.assertNotIn('X-Apple-Store-Front', hdrs)
            self.assertNotIn('X-Apple-Client-App-Name', hdrs)
            self.assertNotIn('X-Mme-Device-Id', hdrs)

    def test_login_with_pet_android_domain_payload_headers_and_status_neg128(self) -> None:
        class AndroidPetStore(FakeStore):
            def __call__(self, url, body, headers, method):
                if 'bag.xml' in url:
                    return super().__call__(url, body, headers, method)
                self.requests.append((url, body, headers, method))
                return FakeResponse(
                    200,
                    plistlib.dumps({
                        'status': -128,
                        'm-allowed': True,
                        'action': {'kind': 'SetUserAndReset'},
                        'dsPersonId': '1234567',
                        'passwordToken': 'android-pet-pt',
                    }),
                    [
                        ('x-set-apple-store-front', '143462-1,31'),
                        ('Set-Cookie', 'amp=amp-val; Path=/; Domain=.itunes.apple.com'),
                        ('Set-Cookie', 'mz_at0-1234567=t0; Path=/; Domain=.apple.com'),
                    ],
                )

        server = AndroidPetStore()
        client = make_client(server)
        long_guid = 'A' * 36 + '.' + '.'.join(['B' * 14] * 5)
        session = client.login_with_pet(
            'user@example.com', '1234567', 'pet-token-android',
            guid=long_guid, platform='android',
        )
        self.assertEqual(session.dsid, '1234567')
        self.assertEqual(session.password_token, 'android-pet-pt')
        self.assertEqual(session.guid, long_guid)
        self.assertEqual(session.storefront, '143462-1,31')
        self.assertIn('amp=amp-val', session.cookies.header_for('https://play.itunes.apple.com/'))
        _, body, headers, _ = server.requests[1]
        payload = plistlib.loads(body)
        self.assertEqual(payload['attempt'], '1')
        self.assertEqual(payload['createSession'], 'true')
        self.assertEqual(payload['why'], 'signIn')
        self.assertEqual(payload['credentialSource'], 5)
        self.assertEqual(payload['guid'], long_guid)
        self.assertNotIn('passwordSettings', payload)
        self.assertEqual(headers['X-DSID'], '1234567')
        self.assertIn('X-Apple-Store-Front', headers)
        self.assertNotIn('X-Apple-Client-Application', headers)

    def test_login_android_uses_full_111b_profile_guid_by_default_and_override(self) -> None:
        from hiro.auth.adi_state import PROFILE_STORE, StateBody
        from hiro.auth.profile import DeviceProfile
        from hiro.identity import build_identity

        identity = build_identity('4b83c5e60a33f2d6')
        self.assertEqual(len(identity.guid), 111)
        profile = DeviceProfile(
            android_id=identity.android_id,
            guid=identity.guid,
            state=StateBody(
                profile=PROFILE_STORE,
                profile_data=bytes(60),
                secondary=bytes(272),
                encrypted_seed=bytes(32),
                extra_data=bytes(8),
            ),
        )
        server = FakeStore()
        client = StoreClient(server, profile=profile, sap=FakeSap(), clock=lambda: 1700000000.0)
        # Constructor preserves 12B store_id contract on self.guid
        self.assertEqual(client.guid, profile.store_id)
        self.assertEqual(len(client.guid), 12)

        session = client.login('user@example.com', 'hunter2')
        payload = plistlib.loads(server.requests[1][1])
        self.assertEqual(payload['guid'], identity.guid)
        self.assertEqual(len(payload['guid']), 111)
        self.assertEqual(session.guid, identity.guid)

        # Explicit guid override takes precedence
        server2 = FakeStore()
        client2 = StoreClient(server2, profile=profile, sap=FakeSap(), clock=lambda: 1700000000.0)
        session2 = client2.login('user@example.com', 'hunter2', guid='custom-guid-override')
        payload2 = plistlib.loads(server2.requests[1][1])
        self.assertEqual(payload2['guid'], 'custom-guid-override')
        self.assertEqual(session2.guid, 'custom-guid-override')

        # macOS platform falls back to 12B self.guid when guid is not overridden
        server3 = FakeStore()
        client3 = StoreClient(server3, profile=profile, sap=FakeSap(), clock=lambda: 1700000000.0)
        session3 = client3.login('user@example.com', 'hunter2', platform='macos')
        payload3 = plistlib.loads(server3.requests[1][1])
        self.assertEqual(payload3['guid'], profile.store_id)
        self.assertEqual(session3.guid, profile.store_id)

    def test_login_native_2fa_challenge_failure_5000_error_22947_attempt2(self) -> None:
        from hiro.identity import build_identity

        long_guid = build_identity('4b83c5e60a33f2d6').guid
        otp_ticks = [0]

        class Native2FAStore(FakeStore):
            def __call__(self, url, body, headers, method):
                if 'bag.xml' in url:
                    return super().__call__(url, body, headers, method)
                self.requests.append((url, body, dict(headers), method))
                payload = plistlib.loads(body)
                if payload.get('attempt') == '1':
                    return FakeResponse(
                        200,
                        plistlib.dumps({
                            'pings': [],
                            'failureType': '-5000',
                            'errorCode': '-22947',
                            'customerMessage': 'Check the account information you entered and try again.',
                            'm-allowed': False,
                            'cancel-purchase-batch': True,
                        }),
                    )
                self.codes.append(payload['password'][-6:])
                return FakeResponse(
                    200,
                    plistlib.dumps({
                        'status': -128,
                        'm-allowed': True,
                        'action': {'kind': 'SetUserAndReset'},
                        'dsPersonId': '987654321',
                        'passwordToken': 'native-2fa-pt',
                    }),
                    [('x-set-apple-store-front', '143462-1,31')],
                )

        def next_otp():
            otp_ticks[0] += 1
            return f'otp-{otp_ticks[0]}'

        sap = FakeSap()
        server = Native2FAStore()
        client = StoreClient(
            server,
            guid='SHORT12GUID0',
            machine_id_header='machine-80b',
            otp_header=next_otp,
            sap=sap,
            clock=lambda: 1700000000.0,
        )
        prompted = []
        session = client.login(
            'user@example.com',
            'hunter2',
            two_factor=lambda: (prompted.append(True) or ' 654 321 '),
            guid=long_guid,
            platform='android',
        )
        self.assertEqual(len(prompted), 1)
        self.assertEqual(server.codes, ['654321'])
        self.assertEqual(len(server.requests), 3)  # bag + attempt 1 + attempt 2
        p1 = plistlib.loads(server.requests[1][1])
        p2 = plistlib.loads(server.requests[2][1])
        h1 = server.requests[1][2]
        h2 = server.requests[2][2]
        self.assertEqual(p1['attempt'], '1')
        self.assertEqual(p1['password'], 'hunter2')
        self.assertEqual(p1['guid'], long_guid)
        self.assertEqual(p2['attempt'], '2')
        self.assertEqual(p2['password'], 'hunter2654321')
        self.assertEqual(p2['guid'], long_guid)
        self.assertEqual(p2['why'], 'signIn')
        self.assertEqual(p2['createSession'], 'true')
        self.assertEqual(p2['rmp'], '0')
        self.assertNotIn('credentialSource', p2)
        self.assertNotIn('X-DSID', h2)
        self.assertNotEqual(h1['X-Apple-AMD'], h2['X-Apple-AMD'])
        self.assertEqual(len(sap.bodies), 2)
        self.assertEqual(session.guid, long_guid)
        self.assertEqual(session.dsid, '987654321')
        self.assertEqual(session.password_token, 'native-2fa-pt')
        self.assertEqual(session.storefront, '143462-1,31')

    def test_login_native_2fa_errors_and_service_error_hints(self) -> None:
        class AlwaysCodeStore(FakeStore):
            def __call__(self, url, body, headers, method):
                if 'bag.xml' in url:
                    return super().__call__(url, body, headers, method)
                self.requests.append((url, body, dict(headers), method))
                return FakeResponse(
                    200,
                    plistlib.dumps({'failureType': '-5000', 'errorCode': '-22947', 'm-allowed': False}),
                )

        # Missing two_factor callback yields friendly -22947 guidance
        s1 = AlwaysCodeStore()
        with self.assertRaises(StoreError) as ctx_missing:
            make_client(s1).login('user@example.com', 'hunter2', two_factor=None)
        self.assertIn('-22947', str(ctx_missing.exception))
        self.assertIn('--two-factor', str(ctx_missing.exception))

        # Rejected code on attempt=2 fails cleanly without looping
        s2 = AlwaysCodeStore()
        with self.assertRaises(StoreError) as ctx_bad:
            make_client(s2).login('user@example.com', 'hunter2', two_factor=lambda: '111222')
        self.assertEqual(len(s2.requests), 3)  # bag + attempt 1 + attempt 2
        self.assertIn('attempt=2', str(ctx_bad.exception))
        self.assertIn('-22947', str(ctx_bad.exception))

        # Friendly hints for -29004 (invalid device state) and 3058 (device slots full)
        for code, expected in (('-29004', '设备状态无效'), ('3058', '槽位已满')):
            class CodeRejectStore(FakeStore):
                def __call__(self, url, body, headers, method, _code=code):
                    if 'bag.xml' in url:
                        return super().__call__(url, body, headers, method)
                    return FakeResponse(200, plistlib.dumps({'failureType': _code, 'errorCode': _code}))

            with self.assertRaises(StoreError) as ctx_hint:
                make_client(CodeRejectStore()).login('user@example.com', 'hunter2')
            self.assertIn(code, str(ctx_hint.exception))
            self.assertIn(expected, str(ctx_hint.exception))