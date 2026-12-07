"""Regression tests for archived GSA + PET store login helpers under hiro.deprecated."""

from __future__ import annotations

import json
import plistlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from hiro.auth.adi_state import PROFILE_GRANDSLAM, PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.auth.store import Cookie, CookieJar, DEFAULT_AGENT, STORE_BAG_URL, StoreClient, StoreError, StoreSession
from hiro.crypto import b64encode
from hiro.deprecated.gsa import (
    AUTOMATIC,
    SMS,
    TRUSTED_DEVICE,
    GrandSlamClient,
    GrandSlamError,
    LoginResult,
    VerificationOptions,
    trusted_device_code_already_sent,
    two_factor_state,
)
from hiro.deprecated.login_flow import build_store_call, extract_credentials
from hiro.deprecated.pet_login import (
    AccountSession,
    MACOS_BAG_URL,
    MACOS_USER_AGENT,
    PET_CLIENT_APPLICATION,
    build_identity_headers,
    gsa_account_login,
    login_with_pet,
    pet_store_login,
    resolve_store_platform,
)
from hiro.errors import ConfigError
from hiro.identity import build_identity
from tests.test_aauth_store import FakeResponse, FakeSap, FakeStore, make_client


def _make_profile(profile_id: int, *, platform_name: str = "android", secondary_size: int | None = None) -> DeviceProfile:
    ident = build_identity("0123456789abcdef")
    if secondary_size is None:
        secondary_size = 272 if profile_id == PROFILE_STORE else 384
    state = StateBody(
        profile=profile_id,
        profile_data=b'\x01' * 60,
        secondary=b'\x02' * secondary_size,
        encrypted_seed=b'\x03' * 32,
        extra_data=b'\x04' * 8,
        option=None,
    )
    return DeviceProfile(
        android_id=ident.android_id,
        guid=ident.guid,
        state=state,
        storefront="143441-1,29",
        platform_name=platform_name,
    )


class LoginWithPetTests(unittest.TestCase):
    """Tests migrated from test_aauth_store.py and test_cli_integration.py for login_with_pet."""

    def test_login_with_pet_request_and_session(self) -> None:
        server = FakeStore()
        sap = FakeSap()
        client = make_client(server, sap)
        session = login_with_pet(
            client,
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
        self.assertEqual(headers['X-Apple-Client-Application'], PET_CLIENT_APPLICATION)
        expected_sig = b64encode(b'sig-' + str(len(body)).encode('ascii'))
        self.assertEqual(headers['X-Apple-ActionSignature'], expected_sig)
        self.assertEqual(sap.bodies, [body])

        response = client.request(session, 'account-flags')
        self.assertEqual(response.status, 200)

    def test_login_with_pet_guid_override_and_rejection(self) -> None:
        server = FakeStore()
        client = make_client(server)
        session = login_with_pet(client, 'user@example.com', '1234567', 'pet-token', guid='override-guid')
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
            login_with_pet(rejecting_client, 'user@example.com', '1234567', 'bad-pet')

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
                        plistlib.dumps({'status': 0, 'dsPersonId': '1234567', 'passwordToken': 'tok'}),
                        [],
                    )
                return super().__call__(url, body, headers, method)

        server = RedirectingPetStore()
        client = make_client(server)
        session = login_with_pet(
            client,
            'user@example.com',
            '1234567',
            'pet-token',
            extra_headers=lambda: {
                'X-Apple-I-MD': f'imd-{server.ticks}',
                'X-Apple-I-Client-Time': f'2026-01-01T00:00:0{server.ticks}Z',
                'X-Apple-I-Locale': 'en_US',
                'X-Apple-Store-Front': 'should-strip',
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
            self.assertEqual(hdrs['X-Apple-Client-Application'], PET_CLIENT_APPLICATION)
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
        session = login_with_pet(
            client,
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

    def test_store_pet_login_handles_dict_headers_and_multi_set_cookie_raw_headers(self) -> None:
        class _FakeResp:
            def __init__(self, status: int, body: bytes, headers: dict, raw_headers=None) -> None:
                self.status = status
                self.body = body
                self.headers = headers
                self.raw_headers = raw_headers

        def fake_http(url, body, headers, method="POST"):
            if 'bag.xml' in url:
                return _FakeResp(
                    200,
                    plistlib.dumps({'authenticateAccount': 'https://buy.example/authenticate', 'storeFrontId': '143462'}),
                    {},
                )
            return _FakeResp(
                200,
                plistlib.dumps({'status': 0, 'dsPersonId': '555', 'passwordToken': 'pt-555'}),
                {'x-set-apple-store-front': '143462-1,31'},
                raw_headers=[
                    ('x-set-apple-store-front', '143462-1,31'),
                    ('Set-Cookie', 'X-Dsid=555; Path=/; Domain=.apple.com'),
                    ('Set-Cookie', 'mz_at0-555=a0; Path=/; Domain=.apple.com'),
                    ('Set-Cookie', 'mz_at_ssl-555=as; Path=/; Domain=.apple.com'),
                ],
            )

        client = StoreClient(fake_http, guid='AABBCCDDEEFF', machine_id_header='m', otp_header=lambda: 'o', sap=FakeSap())
        sess = login_with_pet(client, 'u@example.com', '555', 'pet-tok')
        self.assertEqual(sess.storefront, '143462-1,31')
        cookie_names = sorted(c.name for c in sess.cookies.cookies)
        self.assertEqual(cookie_names, ['X-Dsid', 'mz_at0-555', 'mz_at_ssl-555'])


class DeprecatedGsaAndPetPipelineTests(unittest.TestCase):
    """Tests migrated from test_login_session.py, test_cli_integration.py, and test_runtime.py."""

    def test_extract_credentials_prefers_pet_key_and_falls_back(self) -> None:
        payload = {
            "DsPrsId": 100200300,
            "t": {
                "com.apple.gs.idms.hb": {"token": "hb-not-pet"},
                "com.apple.gs.idms.pet": {"token": "real-pet-token"},
            },
        }
        self.assertEqual(extract_credentials(payload), ("100200300", "real-pet-token"))
        self.assertEqual(
            build_store_call(payload, "AABBCCDDEEFF"),
            {"dsid": "100200300", "pet": "real-pet-token", "guid": "AABBCCDDEEFF"},
        )
        fallback = {
            "DsPrsId": "555",
            "t": {"com.first.service": {"token": "first-tok"}, "com.second.service": {"token": "second-tok"}},
        }
        self.assertEqual(extract_credentials(fallback), ("555", "first-tok"))

    def test_two_factor_state_and_channel_selection(self) -> None:
        self.assertEqual(two_factor_state({"Status": {"hsc": 409}}, {"status-code": 200}), "two-factor")
        self.assertTrue(trusted_device_code_already_sent({"Status": {"hsc": 409}}, {"status-code": 200}))

        events: list[str] = []
        client = GrandSlamClient(http=None, anisette=lambda: {}, clock=lambda: 0.0)
        client._verify_sms = lambda token, cb, opts: events.append("sms")  # type: ignore[method-assign]
        client._verify_trusted_device = lambda c, s, t, cb: events.append("trusted")  # type: ignore[method-assign]
        session = {"adsid": "a1", "GsIdmsToken": "g1"}
        client.verify_two_factor({}, session, "two-factor", lambda: "123456", VerificationOptions(method=AUTOMATIC))
        client.verify_two_factor({}, session, "sms", lambda: "123456", VerificationOptions(method=AUTOMATIC))
        client.verify_two_factor({}, session, "two-factor", lambda: "123456", VerificationOptions(method=SMS))
        self.assertEqual(events, ["trusted", "sms", "sms"])
        with self.assertRaisesRegex(GrandSlamError, "choose the SMS method"):
            client.verify_two_factor({}, session, "sms", lambda: "123456", VerificationOptions(method=TRUSTED_DEVICE))

    def test_trusted_device_skips_trigger_when_hsc_409_already_sent(self) -> None:
        called_urls: list[str] = []

        def fake_http(url, body, headers, method="GET"):
            called_urls.append(url)
            return SimpleNamespace(status=200, body=plistlib.dumps({"Status": {"ec": 0}}), headers={})

        anisette = {
            "X-Apple-I-MD": "md",
            "X-Apple-I-MD-M": "mdm",
            "X-Apple-I-MD-LU": "lu",
            "X-Apple-I-MD-RINFO": "17106176",
            "X-Mme-Device-Id": "dev-1",
            "X-MMe-Client-Info": "info",
        }
        client = GrandSlamClient(http=fake_http, anisette=lambda: anisette, clock=lambda: 1700000000.0)
        client.urls = {"trustedDeviceSecondaryAuth": "https://example.test/trigger", "validateCode": "https://example.test/validate"}
        session = {"adsid": "a1", "GsIdmsToken": "g1", "status-code": 200}
        client.verify_two_factor({"Status": {"hsc": 409}}, session, "two-factor", lambda: "123 456")
        self.assertEqual(called_urls, ["https://example.test/validate"])

    def test_resolve_store_platform_and_macos_constants(self) -> None:
        self.assertIn("profile=Accounts", MACOS_BAG_URL)
        self.assertIn("MacAppStore/3.0", MACOS_USER_AGENT)
        self.assertEqual(resolve_store_platform(SimpleNamespace(platform_name="store"), use_pet=True, platform="auto"), "android")
        self.assertEqual(resolve_store_platform(SimpleNamespace(platform_name="mac"), use_pet=True, platform="auto"), "macos")
        self.assertEqual(resolve_store_platform(SimpleNamespace(platform_name="mac"), use_pet=False, platform="auto"), "android")
        with self.assertRaises(ConfigError):
            resolve_store_platform(SimpleNamespace(platform_name="store"), use_pet=True, platform="ios")

    def test_build_identity_headers_separates_gsa_and_pet_headers(self) -> None:
        profile = _make_profile(PROFILE_GRANDSLAM, platform_name="mac", secondary_size=400)
        gsa_headers, pet_headers = build_identity_headers(profile, lambda: 1700000000.0)
        with mock.patch.object(profile, "otp_header", return_value="otp-val"):
            g = gsa_headers()
            p = pet_headers()
        self.assertIn("X-Apple-Client-App-Name", g)
        self.assertIn("X-Mme-Device-Id", g)
        self.assertIn("X-Apple-Locale", p)
        self.assertNotIn("X-Apple-I-Locale", p)
        self.assertNotIn("X-Apple-Client-App-Name", p)
        self.assertNotIn("X-Mme-Device-Id", p)

    def test_gsa_account_login_and_pet_store_login_roundtrip_and_missing_creds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            main_dir = Path(tmp) / "main"
            store_dir = Path(tmp) / "store"
            main_dir.mkdir()
            store_dir.mkdir()
            main_profile = _make_profile(PROFILE_GRANDSLAM, platform_name="android", secondary_size=384)
            store_profile = _make_profile(PROFILE_STORE, platform_name="android", secondary_size=272)
            (main_dir / "device.json").write_text(json.dumps(main_profile.to_dict()), encoding="utf-8")
            (store_dir / "device.json").write_text(json.dumps(store_profile.to_dict()), encoding="utf-8")

            fake_result = LoginResult(
                session={"DsPrsId": "12345", "t": {"com.apple.gs.idms.pet": {"token": "pet-tok"}}},
                adsid="adsid-1",
                pet="pet-tok",
            )
            with mock.patch("hiro.deprecated.pet_login.GrandSlamClient") as gsa_cls:
                gsa_cls.return_value.login.return_value = fake_result
                account = gsa_account_login(
                    lambda *_a, **_kw: None,
                    main_dir,
                    "user@example.com",
                    "secret",
                    clock=lambda: 1700000000.0,
                    store_state=store_dir,
                )
            self.assertEqual(account.adsid, "adsid-1")
            self.assertIsNotNone(account.store_credentials)
            self.assertEqual(account.store_credentials["pet"], "pet-tok")  # type: ignore[index]
            on_disk = json.loads((main_dir / "account.json").read_text(encoding="utf-8"))
            self.assertEqual(on_disk["adsid"], "adsid-1")

            # macOS explicit platform hits MACOS_BAG_URL
            seen_urls: list[str] = []
            auth_url = "https://buy.example/WebObjects/MZFinance.woa/wa/authenticate"

            def fake_http(url, body, headers, method="POST"):
                seen_urls.append(url)
                if url == MACOS_BAG_URL:
                    return FakeResponse(
                        200,
                        json.dumps({"urlBag": {"authenticateAccount": auth_url, "storeFrontId": "143462", "storefront-header-suffix": "-1,31"}}).encode("utf-8"),
                        [],
                    )
                if url == auth_url:
                    return FakeResponse(
                        200,
                        plistlib.dumps({"status": 0, "dsPersonId": "12345", "passwordToken": "pt-macos"}),
                        [("x-set-apple-store-front", "143462-1,31")],
                    )
                raise AssertionError(f"unexpected {url}")

            with mock.patch.object(DeviceProfile, "otp_header", return_value="otp-val"):
                info = pet_store_login(
                    fake_http,
                    state_dir=main_dir,
                    store_state=store_dir,
                    out=main_dir / "store.json",
                    account=account,
                    email="user@example.com",
                    platform="macos",
                    clock=lambda: 1700000000.0,
                    sap_opener=lambda _c, _p: FakeSap(),
                )
            self.assertEqual(seen_urls, [MACOS_BAG_URL, auth_url])
            self.assertEqual(info.dsid, "12345")
            self.assertEqual(info.password_token, "pt-macos")
            self.assertTrue((main_dir / "store.json").exists())
            self.assertTrue((main_dir / "session.json").exists())

            # Missing PET credentials raises ConfigError
            with self.assertRaises(ConfigError):
                pet_store_login(
                    fake_http,
                    state_dir=main_dir,
                    store_state=store_dir,
                    out=main_dir / "s2.json",
                    account=AccountSession(email="user@example.com", adsid="a1", store_credentials=None),
                    email="user@example.com",
                )


    def test_imported_device_gsa_login_uses_store_device_id(self) -> None:
        import base64
        from hiro.backends.port import import_state_directory
        from tests.test_aauth_state_import import DEVICE_ID, write_state_directory

        with tempfile.TemporaryDirectory() as folder:
            device = Path(folder) / 'device'
            device.mkdir()
            write_state_directory(device)
            state = Path(folder) / 'state'
            state.mkdir()
            profile, _ = import_state_directory(device)
            (state / 'device.json').write_text(json.dumps(profile.to_dict()), encoding='utf-8')
            seen: list[tuple[str, dict]] = []

            def handler(url, body, headers, method='POST'):
                seen.append((url, dict(headers)))
                return FakeResponse(200, plistlib.dumps({'Response': {}}), [])

            with self.assertRaises(Exception):
                gsa_account_login(handler, state, 'user@example.com', 'hunter2', clock=lambda: 1700000000.0)
            self.assertTrue(seen)
            headers = seen[0][1]
            device_id = headers['X-Mme-Device-Id']
            self.assertEqual(device_id, DEVICE_ID)
            self.assertEqual(len(device_id), 36)
            encoded = headers['X-Apple-I-MD-LU']
            self.assertEqual(base64.b64decode(encoded).decode('ascii'), DEVICE_ID)


if __name__ == "__main__":
    unittest.main()
