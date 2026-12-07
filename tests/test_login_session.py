from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from hiro.auth.store import Cookie, CookieJar, DEFAULT_AGENT, StoreSession
from hiro.auth_types import StoreSessionInfo
from hiro.backends.port import PortBackend, load_store_session
from hiro.errors import ConfigError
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
            out_store = state_dir / "store.json"
            info = backend.store_login(
                state_dir=state_dir,
                out=out_store,
                email="user@example.com",
                password="pw",
            )
            self.assertEqual(info.dsid, "444555")
            self.assertEqual(calls[0], ("password", "user@example.com", "sap-android"))
            self.assertTrue(out_store.exists())
            flat_session = state_dir / "session.json"
            self.assertTrue(flat_session.exists())
            loaded = load_store_session(flat_session)
            self.assertEqual(loaded.dsid, "444555")
            self.assertEqual(loaded.password_token, "ptok-pw")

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
            )
            self.assertEqual(info.dsid, "444555")
            self.assertEqual(calls[0], ("password", "user@example.com", "sap-android"))
            raw = json.loads(out_session.read_text(encoding="utf-8"))
            self.assertNotIn("secret-not-saved", json.dumps(raw))
            self.assertEqual(raw["dsid"], "444555")
            self.assertEqual(raw["passwordToken"], "ptok-pw")

class StoreBagUnwrapTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
