from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from hiro.auth.gsa import (
    AUTOMATIC,
    SMS,
    TRUSTED_DEVICE,
    GrandSlamClient,
    GrandSlamError,
    VerificationOptions,
    trusted_device_code_already_sent,
    two_factor_state,
)
from hiro.auth.store import Cookie, CookieJar, DEFAULT_AGENT, StoreSession
from hiro.auth_types import AccountSession, StoreSessionInfo
from hiro.backends.port import MACOS_BAG_URL, MACOS_USER_AGENT, PortBackend, load_store_session
from hiro.errors import ConfigError
from hiro.login_flow import build_store_call, extract_credentials
from hiro.session import (
    build_run_session,
    normalize_cookies,
    read_run_session_dict,
    session_path_for,
    write_run_session,
)


class SessionRoundTripTests(unittest.TestCase):
    def _sample_store_session(self) -> StoreSession:
        jar = CookieJar()
        jar.cookies.append(
            Cookie(
                name="amp",
                value="amp-cookie-val",
                domain=".apple.com",
                path="/",
                expires=None,
            )
        )
        jar.cookies.append(
            Cookie(
                name="X-Dsid",
                value="1234567890",
                domain=".apple.com",
                path="/",
                expires=1893456000.0,
            )
        )
        return StoreSession(
            guid="AABBCCDDEEFF",
            user_agent=DEFAULT_AGENT,
            machine_id="M" * 80,
            storefront="143462-1,31 t:music31",
            cookies=jar,
            account={"dsPersonId": "1234567890", "passwordToken": "ptok-secret-1"},
        )

    def test_write_and_load_flat_session_roundtrip(self) -> None:
        session = self._sample_store_session()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "session.json"
            written = write_run_session(target, session)
            self.assertEqual(written, target)

            raw = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(raw["dsid"], "1234567890")
            self.assertEqual(raw["passwordToken"], "ptok-secret-1")
            self.assertEqual(raw["storefront"], "143462-1,31 t:music31")
            self.assertEqual(raw["userAgent"], DEFAULT_AGENT)
            self.assertEqual(raw["guid"], "AABBCCDDEEFF")
            self.assertEqual(raw["machine_id"], "M" * 80)
            self.assertIsInstance(raw["cookies"], list)
            self.assertEqual(len(raw["cookies"]), 2)
            self.assertNotIn("account", raw)
            self.assertNotIn("password", raw)

            loaded = load_store_session(target)
            self.assertEqual(loaded.dsid, session.dsid)
            self.assertEqual(loaded.password_token, session.password_token)
            self.assertEqual(loaded.storefront, session.storefront)
            self.assertEqual(loaded.user_agent, session.user_agent)
            self.assertEqual(loaded.guid, session.guid)
            self.assertEqual(loaded.machine_id, session.machine_id)
            self.assertEqual(len(loaded.cookies.cookies), 2)
            self.assertEqual(loaded.cookies.cookies[0].name, "amp")

    def test_store_session_info_dict_cookies_roundtrip(self) -> None:
        info = StoreSessionInfo(
            dsid="99887766",
            password_token="tok-info-1",
            storefront="143441-1,29 t:music31",
            cookies={"list": [{"name": "mz_at0-99887766", "value": "v1", "domain": ".mzstatic.com", "path": "/", "expires": None}]},
            user_agent=DEFAULT_AGENT,
        )
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "session.json"
            write_run_session(target, info)
            loaded = load_store_session(target)
            self.assertEqual(loaded.dsid, "99887766")
            self.assertEqual(loaded.password_token, "tok-info-1")
            self.assertEqual(len(loaded.cookies.cookies), 1)
            self.assertEqual(loaded.cookies.cookies[0].name, "mz_at0-99887766")

    def test_load_store_session_accepts_cookie_map_and_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "flat.json"
            target.write_text(
                json.dumps({
                    "dsid": 777,
                    "password_token": "alias-tok",
                    "userAgent": DEFAULT_AGENT,
                    "storefront": "143441",
                    "machineId": "MID-ALIAS",
                    "cookies": {"amp": "v-amp", "X-Dsid": "777"},
                }),
                encoding="utf-8",
            )
            loaded = load_store_session(target)
            self.assertEqual(loaded.dsid, "777")
            self.assertEqual(loaded.password_token, "alias-tok")
            self.assertEqual(loaded.machine_id, "MID-ALIAS")
            names = {c.name for c in loaded.cookies.cookies}
            self.assertEqual(names, {"amp", "X-Dsid"})

    def test_build_run_session_requires_dsid_and_password_token(self) -> None:
        with self.assertRaises(ConfigError):
            build_run_session({"passwordToken": "only-tok"})
        with self.assertRaises(ConfigError):
            build_run_session({"dsid": "123"})

    def test_session_path_for_resolves_sibling_or_self(self) -> None:
        self.assertEqual(session_path_for(Path("state/store.json")), Path("state/session.json"))
        self.assertEqual(session_path_for(Path("state/session.json")), Path("state/session.json"))

    def test_normalize_cookies_handles_empty_and_invalid_entries(self) -> None:
        self.assertEqual(normalize_cookies(None), [])
        self.assertEqual(normalize_cookies(["bad", {"name": "", "value": "x"}, {"name": "ok", "value": 1}]), [{
            "name": "ok",
            "value": "1",
            "domain": ".apple.com",
            "path": "/",
            "expires": None,
        }])


class LoginFlowMappingTests(unittest.TestCase):
    def test_extract_credentials_prefers_pet_key_over_earlier_com_keys(self) -> None:
        payload = {
            "DsPrsId": 100200300,
            "t": {
                "com.apple.gs.idms.hb": {"token": "hb-not-pet"},
                "com.apple.gs.idms.cloudkit": {"token": "ck-not-pet"},
                "com.apple.gs.idms.pet": {"token": "real-pet-token"},
            },
        }
        self.assertEqual(extract_credentials(payload), ("100200300", "real-pet-token"))
        self.assertEqual(
            build_store_call(payload, "AABBCCDDEEFF"),
            {"dsid": "100200300", "pet": "real-pet-token", "guid": "AABBCCDDEEFF"},
        )

    def test_extract_credentials_falls_back_to_first_com_key_when_no_pet_key(self) -> None:
        payload = {
            "DsPrsId": "555",
            "t": {
                "com.first.service": {"token": "first-tok"},
                "com.second.service": {"token": "second-tok"},
            },
        }
        self.assertEqual(extract_credentials(payload), ("555", "first-tok"))


class PortBackendSessionOutputTests(unittest.TestCase):
    def _fake_store_client_factory(self, calls: list):
        class FakeStoreClient:
            def __init__(self, profile):
                self.profile = profile
                self.sap = None

            def login(self, email: str, password: str, two_factor=None) -> StoreSession:
                calls.append(("password", email, self.sap))
                jar = CookieJar()
                jar.cookies.append(Cookie("amp", "amp-pw", ".apple.com", "/", None))
                return StoreSession(
                    guid="112233445566",
                    user_agent=DEFAULT_AGENT,
                    machine_id="MID-PW",
                    storefront="143462-1,31 t:music31",
                    cookies=jar,
                    account={"dsPersonId": "444555", "passwordToken": "ptok-pw"},
                )

            def login_with_pet(self, email: str, dsid: str, pet: str, extra_headers=None, *, guid=None) -> StoreSession:
                calls.append(("pet", email, dsid, pet, guid, self.sap))
                jar = CookieJar()
                jar.cookies.append(Cookie("amp", "amp-pet", ".apple.com", "/", None))
                return StoreSession(
                    guid=guid or "112233445566",
                    user_agent=DEFAULT_AGENT,
                    machine_id="MID-PET",
                    storefront="143462-1,31 t:music31",
                    cookies=jar,
                    account={"dsPersonId": dsid, "passwordToken": "ptok-from-pet"},
                )

        return lambda profile, sap: FakeStoreClient(profile)

    def test_store_login_writes_both_store_json_and_flat_session_json(self) -> None:
        calls: list = []
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir()
            backend = PortBackend(
                sap_opener=lambda _client, platform: f"sap-{platform}",
                client_factory=self._fake_store_client_factory(calls),
            )
            backend._store_profile = lambda _dir: SimpleNamespace(store_id="112233445566")  # type: ignore[method-assign]
            backend._device = lambda _dir: SimpleNamespace()  # type: ignore[method-assign]
            backend._identity_headers = lambda _profile: (lambda: {}, lambda: {"X-Test": "1"})  # type: ignore[method-assign]

            account = AccountSession(
                email="user@example.com",
                adsid="001-adsid",
                store_credentials={"dsid": "999000", "pet": "pet-abc", "guid": "112233445566"},
            )
            out_store = state_dir / "store.json"
            info = backend.store_login(
                state_dir=state_dir,
                out=out_store,
                account=account,
                email="user@example.com",
                mode="pet",
            )
            self.assertEqual(info.dsid, "999000")
            self.assertEqual(calls[0][0], "pet")
            self.assertEqual(calls[0][5], "sap-macos")

            session_file = state_dir / "session.json"
            self.assertTrue(out_store.exists())
            self.assertTrue(session_file.exists())

            flat = json.loads(session_file.read_text(encoding="utf-8"))
            self.assertNotIn("account", flat)
            self.assertNotIn("pet", flat)
            self.assertEqual(flat["dsid"], "999000")
            self.assertEqual(flat["passwordToken"], "ptok-from-pet")

            loaded_from_session = load_store_session(session_file)
            loaded_from_store = load_store_session(out_store)
            self.assertEqual(loaded_from_session.dsid, loaded_from_store.dsid)
            self.assertEqual(loaded_from_session.password_token, loaded_from_store.password_token)
            self.assertEqual(loaded_from_session.storefront, loaded_from_store.storefront)
            self.assertEqual(loaded_from_session.user_agent, loaded_from_store.user_agent)

    def test_store_login_password_mode_does_not_require_state_dir_device(self) -> None:
        calls: list = []
        with tempfile.TemporaryDirectory() as tmp:
            empty_state = Path(tmp) / "empty_state"
            empty_state.mkdir()
            backend = PortBackend(
                sap_opener=lambda _client, platform: f"sap-{platform}",
                client_factory=self._fake_store_client_factory(calls),
            )
            backend._store_profile = lambda _dir: SimpleNamespace(store_id="112233445566")  # type: ignore[method-assign]
            # empty_state has NO device.json; password mode must not call _device(empty_state)
            out_session = empty_state / "session.json"
            info = backend.store_login(
                state_dir=empty_state,
                out=out_session,
                email="user@example.com",
                password="secret-not-saved",
                mode="direct",
            )
            self.assertEqual(info.dsid, "444555")
            self.assertEqual(calls[0], ("password", "user@example.com", "sap-android"))
            raw = json.loads(out_session.read_text(encoding="utf-8"))
            self.assertNotIn("secret-not-saved", json.dumps(raw))
            self.assertEqual(raw["dsid"], "444555")
            self.assertEqual(raw["passwordToken"], "ptok-pw")

    def test_store_login_default_direct_and_pet_missing_credentials_raises(self) -> None:
        from hiro.errors import ConfigError

        account = AccountSession(
            email="user@example.com",
            adsid="001-adsid",
            store_credentials={"dsid": "999000", "pet": "pet-abc", "guid": "112233445566"},
        )
        for label, extra in (
            ("omitted", {}),
            ("direct", {"mode": "direct"}),
        ):
            with self.subTest(mode=label), tempfile.TemporaryDirectory() as tmp:
                calls: list = []
                st = Path(tmp) / "st"
                st.mkdir()
                backend = PortBackend(
                    sap_opener=lambda _client, platform: f"sap-{platform}",
                    client_factory=self._fake_store_client_factory(calls),
                )
                backend._store_profile = lambda _dir: SimpleNamespace(store_id="112233445566")  # type: ignore[method-assign]
                info = backend.store_login(
                    state_dir=st,
                    out=st / "session.json",
                    account=account,
                    email="user@example.com",
                    password="pw",
                    **extra,
                )
                self.assertEqual(info.dsid, "444555")
                self.assertEqual(calls[0][0], "password")

        with tempfile.TemporaryDirectory() as tmp:
            calls_err: list = []
            st = Path(tmp) / "st"
            st.mkdir()
            backend = PortBackend(
                sap_opener=lambda _client, platform: f"sap-{platform}",
                client_factory=self._fake_store_client_factory(calls_err),
            )
            backend._store_profile = lambda _dir: SimpleNamespace(store_id="112233445566")  # type: ignore[method-assign]
            with self.assertRaises(ConfigError) as ctx_none:
                backend.store_login(
                    state_dir=st,
                    out=st / "s1.json",
                    account=None,
                    email="user@example.com",
                    password="pw",
                    mode="pet",
                )
            self.assertIn("PET", str(ctx_none.exception))
            with self.assertRaises(ConfigError) as ctx_empty:
                backend.store_login(
                    state_dir=st,
                    out=st / "s2.json",
                    account=AccountSession(email="user@example.com", adsid="001", store_credentials=None),
                    email="user@example.com",
                    password="pw",
                    mode="pet",
                )
            self.assertIn("PET", str(ctx_empty.exception))
            for bad_mode in ("auto", "password", "invalid-mode"):
                with self.subTest(bad_mode=bad_mode), self.assertRaises(ConfigError):
                    backend.store_login(
                        state_dir=st,
                        out=st / "s3.json",
                        email="user@example.com",
                        mode=bad_mode,
                    )
            self.assertEqual(calls_err, [])

class TwoFactorBranchTests(unittest.TestCase):
    def test_two_factor_state_detects_hsc_409_and_channels(self) -> None:
        self.assertEqual(
            two_factor_state({"Status": {"au": "secondaryAuth"}}, {"status-code": 200}),
            "sms",
        )
        self.assertEqual(
            two_factor_state({"Status": {"au": "trustedDeviceSecondaryAuth"}}, {"status-code": 200}),
            "two-factor",
        )
        self.assertEqual(
            two_factor_state({"Status": {"hsc": 409}}, {"status-code": 0}),
            "two-factor",
        )
        self.assertEqual(
            two_factor_state({"Status": {"hsc": 409}}, {"status-code": 200}),
            "two-factor",
        )
        self.assertTrue(trusted_device_code_already_sent({"Status": {"hsc": 409}}, {"status-code": 200}))

    def test_verify_two_factor_channel_selection(self) -> None:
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
            client.verify_two_factor(
                {}, session, "sms", lambda: "123456", VerificationOptions(method=TRUSTED_DEVICE),
            )

    def test_trusted_device_skips_trigger_when_hsc_409_already_sent(self) -> None:
        called_urls: list[str] = []
        import plistlib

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
        client.urls = {
            "trustedDeviceSecondaryAuth": "https://example.test/trigger",
            "validateCode": "https://example.test/validate",
        }
        session = {"adsid": "a1", "GsIdmsToken": "g1", "status-code": 200}
        client.verify_two_factor({"Status": {"hsc": 409}}, session, "two-factor", lambda: "123 456")
        self.assertEqual(called_urls, ["https://example.test/validate"])

    def test_load_store_bag_unwraps_urlbag_and_updates_storefront(self) -> None:
        class StubClient:
            def __init__(self):
                self.bag = None
                self.storefront = "143441"

            def load_bag(self):
                self.bag = {
                    "urlBag": {
                        "authenticateAccount": "https://buy.example.test/WebObjects/MZFinance.woa/wa/authenticate",
                        "storeFrontId": "143462",
                        "storefront-header-suffix": "-1,31",
                    }
                }
                return self.bag

        backend = PortBackend()
        stub = StubClient()
        unwrapped = backend._load_store_bag(stub)  # type: ignore[arg-type]
        self.assertEqual(
            unwrapped["authenticateAccount"],
            "https://buy.example.test/WebObjects/MZFinance.woa/wa/authenticate",
        )
        self.assertEqual(stub.bag, unwrapped)
        self.assertEqual(stub.storefront, "143462-1,31")
        self.assertIn("profile=Accounts", MACOS_BAG_URL)
        self.assertIn("MacAppStore/3.0", MACOS_USER_AGENT)


if __name__ == "__main__":
    unittest.main()
