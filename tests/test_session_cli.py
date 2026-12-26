from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hiro import cli
from hiro.auth.store import STORE_BAG_URL
from hiro.errors import ConfigError, NetError
from hiro.identity import build_identity
from hiro.session import (
    RELOGIN_GUIDANCE,
    build_relogin_command,
    check_session_online,
    classify_guid_shape,
    resolve_session_target,
    summarize_session_file,
)
from tests.test_device_admin import _create_hiro_device_dir


def _sample_wrapper_guid() -> str:
    return build_identity("0123456789abcdef").guid


def _write_sample_session(
    path: Path,
    *,
    dsid: str = "9876543210",
    password_token: str = "PT-SECRET-VALUE-9999",
    guid: str | None = None,
    machine_id: str = "MID-SECRET-BASE64",
    storefront: str = "143462-1,31",
    cookies: list[dict] | None = None,
) -> Path:
    if guid is None:
        guid = _sample_wrapper_guid()
    if cookies is None:
        cookies = [
            {
                "name": f"mz_at0-{dsid}",
                "value": "COOKIE-SECRET-ALPHA",
                "domain": ".example.com",
                "path": "/",
                "expires": 4102444800.0,
            },
            {
                "name": "session_expired",
                "value": "COOKIE-SECRET-BETA",
                "domain": ".buy.example.com",
                "path": "/",
                "expires": 1000.0,
            },
            {
                "name": "session_volatile",
                "value": "COOKIE-SECRET-GAMMA",
                "domain": ".example.com",
                "path": "/",
                "expires": None,
            },
        ]
    payload = {
        "dsid": dsid,
        "passwordToken": password_token,
        "storefront": storefront,
        "cookies": cookies,
        "userAgent": "TestAgent/1.0",
        "guid": guid,
        "machine_id": machine_id,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


class SessionShowTests(unittest.TestCase):
    def test_missing_and_corrupt_custom_files_preserve_recovery_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, store = root / "auth state", root / "store device"
            custom = root / "custom's sessions" / "saved.json"
            command = build_relogin_command(state=state, store_state=store, session_path=custom)
            for content in (None, b"{broken", b"[]", bytes([255])):
                with self.subTest(content=content):
                    if content is not None:
                        custom.parent.mkdir(parents=True, exist_ok=True)
                        custom.write_bytes(content)
                    with self.assertRaises(ConfigError) as caught:
                        summarize_session_file(custom, state=state, store_state=store)
                    self.assertIn(command, str(caught.exception))
                    self.assertIn("replaces that session file", str(caught.exception))
                    if content is not None:
                        self.assertIn("Preserve the original file", str(caught.exception))
                        self.assertEqual(custom.read_bytes(), content)
            custom.unlink()
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(["--no-config", "session", "show", "--session", str(custom), "--state", str(state)])
            self.assertEqual(rc, 2)
            self.assertIn(build_relogin_command(state=state, store_state=custom.parent, session_path=custom), err.getvalue())

    def test_classify_guid_shape_variants(self) -> None:
        self.assertEqual(classify_guid_shape(""), "absent")
        self.assertEqual(classify_guid_shape(None), "absent")
        self.assertEqual(classify_guid_shape(_sample_wrapper_guid()), "wrapper-111")
        self.assertEqual(classify_guid_shape("001122aabbcc"), "store-12hex")
        self.assertEqual(
            classify_guid_shape("12345678-1234-1234-1234-1234567890ab"),
            "device-id-36",
        )
        self.assertEqual(classify_guid_shape("short-id"), "unknown(len=8)")

    def test_session_show_redacts_all_credentials_and_cookie_names(self) -> None:
        guid = _sample_wrapper_guid()
        with tempfile.TemporaryDirectory() as tmp:
            session_file = Path(tmp) / "session.json"
            _write_sample_session(session_file, guid=guid)
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(["session", "show", "--session", str(session_file), "--json"])

        self.assertEqual(rc, 0)
        self.assertEqual(err.getvalue(), "")
        raw_out = out.getvalue()
        for forbidden in (
            "9876543210",
            "PT-SECRET-VALUE-9999",
            "MID-SECRET-BASE64",
            "COOKIE-SECRET-ALPHA",
            "COOKIE-SECRET-BETA",
            "COOKIE-SECRET-GAMMA",
            "mz_at0-",
            "session_expired",
            "session_volatile",
            guid,
        ):
            self.assertNotIn(forbidden, raw_out)

        summary = json.loads(raw_out)
        self.assertTrue(summary["exists"])
        self.assertTrue(summary["ready"])
        self.assertEqual(summary["format"], "flat")
        self.assertEqual(summary["storefront"], "143462-1,31")
        self.assertEqual(summary["guid"], {"present": True, "length": 111, "shape": "wrapper-111"})
        self.assertTrue(summary["has_dsid"])
        self.assertTrue(summary["has_password_token"])
        self.assertTrue(summary["has_machine_id"])
        self.assertEqual(
            summary["cookies"],
            {"count": 3, "domains": [".buy.example.com", ".example.com"], "expired_count": 1},
        )

    def test_session_show_accepts_store_format_and_directory_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir()
            (state_dir / "session.json").write_text(
                json.dumps(
                    {
                        "guid": "aabbccddeeff",
                        "storefront": "143441-1,29",
                        "user_agent": "CustomAgent/2.0",
                        "account": {
                            "dsPersonId": "555666777",
                            "passwordToken": "STORE-SECRET-TOK",
                        },
                        "cookies": {"hsacc": "VAL1"},
                    }
                ),
                encoding="utf-8",
            )
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["session", "show", str(state_dir), "--json"])
        self.assertEqual(rc, 0)
        raw_out = out.getvalue()
        self.assertNotIn("555666777", raw_out)
        self.assertNotIn("STORE-SECRET-TOK", raw_out)
        self.assertNotIn("VAL1", raw_out)
        self.assertNotIn("aabbccddeeff", raw_out)
        summary = json.loads(raw_out)
        self.assertEqual(summary["format"], "store")
        self.assertEqual(summary["guid"], {"present": True, "length": 12, "shape": "store-12hex"})
        self.assertEqual(summary["cookies"]["count"], 1)

    def test_resolve_session_target_and_missing_file_errors(self) -> None:
        with self.assertRaises(ConfigError):
            resolve_session_target("a.json", session="b.json")
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            with self.assertRaises(ConfigError):
                summarize_session_file(missing)
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ConfigError):
                summarize_session_file(bad)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(["session", "show", "--session", str(missing)])
            self.assertEqual(rc, 2)
            self.assertIn("hiro login", err.getvalue())


class SessionCheckTests(unittest.TestCase):
    def _make_fake_http(self, probe_status: int, probe_body: bytes, *, bag_status: int = 200):
        calls: list[tuple[str, str, dict]] = []
        bag_xml = plistlib.dumps(
            {"urlBag": {"account-flags": "https://buy.example.invalid/commerce/account/flags"}},
            fmt=plistlib.FMT_XML,
        )

        def fake_http(url: str, body: bytes = b"", headers: dict | None = None, method: str = "GET"):
            calls.append((method, url, dict(headers or {})))
            if url.startswith(STORE_BAG_URL):
                return SimpleNamespace(status=bag_status, body=bag_xml, headers={})
            return SimpleNamespace(status=probe_status, body=probe_body, headers={})

        return fake_http, calls

    def test_check_valid_session_without_device_profile_uses_at_most_two_requests(self) -> None:
        fake_http, calls = self._make_fake_http(200, json.dumps({"status": 0, "flags": {}}).encode("utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            session_file = _write_sample_session(Path(tmp) / "session.json")
            result = check_session_online(session_file, http=fake_http, clock=lambda: 1700000000.0)

        self.assertTrue(result["valid"])
        self.assertEqual(result["status"], "valid")
        self.assertEqual(result["requests"], 2)
        self.assertEqual(result["http_status"], 200)
        self.assertFalse(result["used_device_profile"])
        self.assertIsNone(result["guidance"])
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0][1].startswith(STORE_BAG_URL))
        self.assertEqual(calls[1][1], "https://buy.example.invalid/commerce/account/flags")
        self.assertEqual(calls[1][2]["X-Dsid"], "9876543210")
        self.assertEqual(calls[1][2]["X-Token"], "PT-SECRET-VALUE-9999")

    def test_check_valid_session_auto_uses_sibling_store_device_profile(self) -> None:
        fake_http, calls = self._make_fake_http(200, json.dumps({"status": 0}).encode("utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            store_dir = Path(tmp) / "store_dev"
            _create_hiro_device_dir(store_dir, "alice@example.invalid")
            session_file = _write_sample_session(store_dir / "session.json")
            result = check_session_online(session_file, http=fake_http, clock=lambda: 1700000000.0)

        self.assertTrue(result["valid"])
        self.assertTrue(result["used_device_profile"])
        self.assertEqual(result["device_profile_source"], str((store_dir / "device.json").resolve()))
        self.assertEqual(result["device_profile_selection"]["candidates"][0]["status"], "selected")
        self.assertEqual(result["requests"], 2)
        self.assertTrue(bool(calls[1][2].get("X-Apple-AMD")))
        self.assertTrue(bool(calls[1][2].get("X-Apple-AMD-M")))

    def test_explicit_session_never_borrows_cwd_device_and_can_select_it_explicitly(self):
        fake_http, _ = self._make_fake_http(200, b'{"status": 0}')
        previous_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            custom = _write_sample_session(root / "sessions" / "saved.json")
            observations = []
            try:
                for name in ("first cwd", "second cwd"):
                    cwd = root / name
                    other = cwd / "state"
                    _create_hiro_device_dir(other)
                    os.chdir(cwd)
                    result = check_session_online(custom, http=fake_http)
                    observations.append(result["device_profile_source"])
                    self.assertFalse(result["used_device_profile"])
                    selection = result["device_profile_selection"]
                    self.assertEqual([item["status"] for item in selection["candidates"]], ["missing", "not_selected"])
                    self.assertIn("--store-state", selection["guidance"])
                    explicit = check_session_online(custom, store_state=other, http=fake_http)
                    self.assertTrue(explicit["used_device_profile"])
                    self.assertEqual(explicit["device_profile_source"], str((other / "device.json").resolve()))
                    self.assertEqual(explicit["device_profile_selection"]["reason"], "explicit --store-state")
            finally:
                os.chdir(previous_cwd)
            self.assertEqual(observations, [None, None])

    def test_invalid_companion_is_visible_without_fallback_or_credential_echo(self):
        fake_http, _ = self._make_fake_http(200, b'{"status": 0}')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            custom = _write_sample_session(root / "sessions" / "saved.json")
            (custom.parent / "device.json").write_text("synthetic profile", encoding="utf-8")
            other = root / "other"
            _create_hiro_device_dir(other)
            with patch("hiro.backends.port.load_profile", side_effect=ValueError("synthetic-sensitive-value")) as load:
                result = check_session_online(custom, state=other, http=fake_http)
                self.assertFalse(result["used_device_profile"])
                self.assertEqual(load.call_count, 1)
                candidates = result["device_profile_selection"]["candidates"]
                self.assertEqual(candidates[0]["status"], "invalid")
                self.assertIn("ValueError", candidates[0]["reason"])
                self.assertEqual(candidates[1]["status"], "not_selected")
                self.assertNotIn("synthetic-sensitive-value", json.dumps(result))
                with self.assertRaises(ConfigError) as caught:
                    check_session_online(custom, store_state=custom.parent, http=fake_http)
                self.assertIn("Invalid store device profile", str(caught.exception))
                self.assertNotIn("synthetic-sensitive-value", str(caught.exception))

    def test_check_expired_http_401_and_store_rejection_return_guidance(self) -> None:
        fake_401, _ = self._make_fake_http(401, b"unauthorized")
        fake_rej, _ = self._make_fake_http(
            200,
            json.dumps({"failureType": "2034", "errorCode": "-2034", "status": 2034}).encode("utf-8"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            session_file = _write_sample_session(Path(tmp) / "session.json")
            res_401 = check_session_online(session_file, http=fake_401, clock=lambda: 1700000000.0)
            res_rej = check_session_online(session_file, http=fake_rej, clock=lambda: 1700000000.0)

        for res in (res_401, res_rej):
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "expired")
            self.assertEqual(res["requests"], 2)
            self.assertIn("--session-out", res["guidance"])
            self.assertIn(str(session_file), res["guidance"])
            self.assertIn("hiro login", res["guidance"])
            serialized = json.dumps(res, ensure_ascii=False)
            self.assertNotIn("PT-SECRET-VALUE-9999", serialized)
            self.assertNotIn("9876543210", serialized)

    def test_check_incomplete_session_makes_zero_network_requests(self) -> None:
        fake_http, calls = self._make_fake_http(200, b"{}")
        with tempfile.TemporaryDirectory() as tmp:
            session_file = _write_sample_session(Path(tmp) / "session.json", password_token="")
            result = check_session_online(session_file, http=fake_http)

        self.assertFalse(result["valid"])
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["requests"], 0)
        self.assertIn("--session-out", result["guidance"])
        self.assertIn(str(session_file), result["guidance"])
        self.assertEqual(calls, [])

    def test_custom_expired_incomplete_and_failed_checks_keep_all_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, store = root / "auth state", root / "store device"
            custom = _write_sample_session(root / "custom sessions" / "saved.json")
            command = build_relogin_command(state=state, store_state=store, session_path=custom)
            expired_http, _ = self._make_fake_http(401, b"unauthorized")
            def failed_http(*args, **kwargs):
                raise NetError("HTTP 401")
            with patch("hiro.session._resolve_optional_store_profile", return_value=None):
                for http in (expired_http, failed_http):
                    before = custom.read_bytes()
                    result = check_session_online(custom, state=state, store_state=store, http=http)
                    self.assertEqual(result["status"], "expired")
                    self.assertIn(command, result["guidance"])
                    self.assertEqual(custom.read_bytes(), before)
            _write_sample_session(custom, password_token="")
            result = check_session_online(custom, state=state, store_state=store, http=expired_http)
            self.assertEqual(result["status"], "incomplete")
            self.assertEqual(result["requests"], 0)
            self.assertIn(command, result["guidance"])

    def test_check_explicit_store_state_missing_device_fails_fast(self) -> None:
        fake_http, calls = self._make_fake_http(200, b"{}")
        with tempfile.TemporaryDirectory() as tmp:
            session_file = _write_sample_session(Path(tmp) / "session.json")
            missing_store = Path(tmp) / "no_store"
            missing_store.mkdir()
            with self.assertRaises(ConfigError):
                check_session_online(session_file, store_state=missing_store, http=fake_http)
        self.assertEqual(calls, [])

    def test_check_budget_guard_prevents_more_than_two_requests(self) -> None:
        def multi_http(url: str, body: bytes = b"", headers: dict | None = None, method: str = "GET"):
            return SimpleNamespace(status=200, body=b"{}", headers={})

        with tempfile.TemporaryDirectory() as tmp:
            session_file = _write_sample_session(Path(tmp) / "session.json")
            with self.assertRaises(NetError):
                check_session_online(session_file, http=multi_http, max_requests=0)

    def test_cli_session_check_valid_and_expired_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            session_file = _write_sample_session(Path(tmp) / "session.json")

            out_ok = io.StringIO()
            err_ok = io.StringIO()
            with patch(
                "hiro.cli.check_session_online",
                return_value={
                    "path": str(session_file),
                    "valid": True,
                    "status": "valid",
                    "endpoint": "account-flags",
                    "requests": 2,
                    "http_status": 200,
                    "guidance": None,
                },
            ) as mock_check, contextlib.redirect_stdout(out_ok), contextlib.redirect_stderr(err_ok):
                rc_ok = cli.main([
                    "session", "check", "--json",
                    "--session", str(session_file),
                    "--insecure",
                    "--timeout", "9",
                    "--retries", "1",
                ])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(out_ok.getvalue())["valid"])
            self.assertEqual(mock_check.call_args.kwargs["insecure"], True)
            self.assertEqual(mock_check.call_args.kwargs["timeout"], 9.0)
            self.assertEqual(mock_check.call_args.kwargs["retries"], 1)

            out_bad = io.StringIO()
            err_bad = io.StringIO()
            with patch(
                "hiro.cli.check_session_online",
                return_value={
                    "path": str(session_file),
                    "valid": False,
                    "status": "expired",
                    "endpoint": "account-flags",
                    "requests": 2,
                    "http_status": 401,
                    "reason": "HTTP 401",
                    "guidance": RELOGIN_GUIDANCE,
                },
            ), contextlib.redirect_stdout(out_bad), contextlib.redirect_stderr(err_bad):
                rc_bad = cli.main(["session", "check", "--session", str(session_file), "--json"])
            self.assertEqual(rc_bad, 1)
            self.assertFalse(json.loads(out_bad.getvalue())["valid"])
            self.assertIn("hiro login", err_bad.getvalue())


if __name__ == "__main__":
    unittest.main()
