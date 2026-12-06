"""Unit tests for C1a tools: tools/session_refresh.py and prov_then_dispatch extra options."""
from __future__ import annotations

import importlib.util
import io
import json
import sys
import plistlib
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.net import Response

REPO_ROOT = Path(__file__).resolve().parents[1]

# These tests exercise local dev-only helper scripts that are not part of the
# published source tree; skip the whole module when the helpers are absent.
if not (REPO_ROOT / "dev" / "tools" / "session_refresh.py").exists() or not (
    REPO_ROOT / "dev" / "tools" / "prov_then_dispatch.py"
).exists():
    raise unittest.SkipTest("dev-only helper scripts are not present in this checkout")


def _load_tool(name: str):
    path = REPO_ROOT / "dev" / "tools" / f"{name}.py"
    mod_name = f"hiro_tool_{name}"
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_store_profile() -> DeviceProfile:
    state = StateBody(
        profile=PROFILE_STORE,
        profile_data=b'\x01' * 60,
        secondary=b'\x02' * 272,
        encrypted_seed=b'\x03' * 32,
        extra_data=b'\x04' * 8,
        option=None,
    )
    return DeviceProfile(
        android_id="0123456789abcdef",
        device_id="00000000-0000-0000-0000-000000000001",
        store_guid="AABBCCDDEEFF",
        guid="AABBCCDDEEFF",
        storefront="143441-1,29",
        platform_name="store",
        state=state,
    )


class _FakeSap:
    def sign(self, data: bytes) -> bytes:
        return b"sig-" + str(len(data)).encode("ascii")


class _FakeHttpClient:
    def __init__(self, auth_status: int, auth_body: bytes, auth_headers: dict | None = None) -> None:
        self.auth_status = auth_status
        self.auth_body = auth_body
        self.auth_headers = auth_headers or {}
        self.calls: list[tuple[str, str, dict, bytes | None]] = []

    def request(self, method: str, url: str, *, headers: dict | None = None, body: bytes | None = None) -> Response:
        self.calls.append((method, url, dict(headers or {}), body))
        if "bag.xml" in url:
            bag = {
                "authenticateAccount": "https://buy.example/authenticate",
                "storeFrontId": "143441",
            }
            return Response(status=200, headers={}, body=plistlib.dumps(bag), url=url)
        if url.endswith("/authenticate"):
            return Response(status=self.auth_status, headers=self.auth_headers, body=self.auth_body, url=url)
        return Response(status=404, headers={}, body=b"", url=url)


class SessionRefreshTests(unittest.TestCase):
    def test_redact_value_replaces_with_len_and_head8(self) -> None:
        mod = _load_tool("session_refresh")
        self.assertEqual(mod.redact_value("ABCDEFGHIJKL"), {"len": 12, "head8": "ABCDEFGH"})
        self.assertEqual(mod.redact_value("user@example.com"), {"len": 16, "head8": "<email>"})

    def test_refresh_session_success_and_redaction(self) -> None:
        mod = _load_tool("session_refresh")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            (state_dir / "device.json").write_text(
                json.dumps(_make_store_profile().to_dict()), encoding="utf-8"
            )
            session_path = root / "session.json"
            session_path.write_text(
                json.dumps({
                    "dsid": "9988776655",
                    "passwordToken": "SECRET_TOKEN_VALUE_1234567890",
                    "storefront": "143462-1,31",
                    "cookies": [],
                    "userAgent": "TestAgent/1.0",
                }),
                encoding="utf-8",
            )
            auth_payload = {
                "status": 0,
                "dsPersonId": "9988776655",
                "passwordToken": "NEW_SUPER_SECRET_TOKEN_XYZ",
                "m-allowed": True,
            }
            fake_http = _FakeHttpClient(
                200,
                plistlib.dumps(auth_payload),
                {"x-set-apple-store-front": "143462-1,31"},
            )
            summary = mod.refresh_session(
                session_path,
                state_dir=state_dir,
                email="tester@example.com",
                http_client=fake_http,
                sap_opener=lambda *args: _FakeSap(),
            )
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["status"], 200)
            self.assertIn("passwordToken", summary["fields_returned"])
            self.assertEqual(summary["value_lengths"]["passwordToken"], {"len": 26, "head8": "NEW_SUPE"})
            self.assertNotIn("NEW_SUPER_SECRET_TOKEN_XYZ", json.dumps(summary))

    def test_refresh_session_rejected_returns_fields_and_redacted_lengths(self) -> None:
        mod = _load_tool("session_refresh")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            (state_dir / "device.json").write_text(
                json.dumps(_make_store_profile().to_dict()), encoding="utf-8"
            )
            session_path = root / "session.json"
            session_path.write_text(
                json.dumps({
                    "dsid": "9988776655",
                    "passwordToken": "OLD_TOKEN_VALUE_12345",
                    "storefront": "143462-1,31",
                    "cookies": [],
                }),
                encoding="utf-8",
            )
            reject_payload = {
                "failureType": "-5000",
                "errorCode": "-20101",
                "customerMessage": "Rejected login attempt message",
                "m-allowed": False,
            }
            fake_http = _FakeHttpClient(200, plistlib.dumps(reject_payload))
            summary = mod.refresh_session(
                session_path,
                state_dir=state_dir,
                email="tester@example.com",
                http_client=fake_http,
                sap_opener=lambda *args: _FakeSap(),
            )
            self.assertFalse(summary["ok"])
            self.assertEqual(summary["status"], 200)
            self.assertEqual(summary["fields_returned"], ["customerMessage", "errorCode", "failureType", "m-allowed"])
            self.assertEqual(summary["value_lengths"]["failureType"], {"len": 5, "head8": "-5000"})


class ProvThenDispatchExtraOptionsTests(unittest.TestCase):
    def test_extra_field_and_extra_header_passthrough_and_json_output(self) -> None:
        mod = _load_tool("prov_then_dispatch")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            (state_dir / "device.json").write_text(
                json.dumps(_make_store_profile().to_dict()), encoding="utf-8"
            )
            session_path = root / "session.json"
            session_path.write_text(
                json.dumps({
                    "dsid": "1234567890",
                    "passwordToken": "SECRET_SESSION_TOKEN_ABC",
                    "storefront": "143462-1,31",
                    "cookies": [],
                    "userAgent": "TestAgent/1.0",
                }),
                encoding="utf-8",
            )
            body = b'{"guid":"OLDGUID","salableAdamId":"1"}'
            tls_flat = root / 'tls-flat.bin'
            tls_flat.write_bytes(
                b"POST /WebObjects/MZPlay.woa/wa/subPlaybackDispatch HTTP/1.1\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
            captured: dict = {}

            def fake_send(url: str, body_bytes: bytes, headers: dict, timeout: float):
                captured["url"] = url
                captured["body"] = json.loads(body_bytes.decode("utf-8"))
                captured["headers"] = dict(headers)
                return 200, {"Content-Type": "application/json"}, b'{"m-allowed":false}', None

            buf = io.StringIO()
            with mock.patch.object(mod, "_send_once", side_effect=fake_send), redirect_stdout(buf):
                rc = mod.main([
                    "--state-dir", str(state_dir),
                    "--session", str(session_path),
                    "--tls-flat", str(tls_flat),
                    "--out-dir", str(root / "out"),
                    "--extra-field", "alpha=one",
                    "--extra-field", "beta=two=three",
                    "--extra-header", "X-Custom-A=valA",
                    "--extra-header", "x-token=OVERRIDE_VAL",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(captured["body"]["alpha"], "one")
            self.assertEqual(captured["body"]["beta"], "two=three")
            self.assertEqual(captured["headers"]["X-Custom-A"], "valA")
            self.assertEqual(captured["headers"]["x-token"], "OVERRIDE_VAL")
            self.assertNotIn("X-Token", captured["headers"])

            out_lines = buf.getvalue().splitlines()
            json_start = next(i for i, line in enumerate(out_lines) if line.startswith("{"))
            printed = json.loads("\n".join(out_lines[json_start:]))
            self.assertEqual(printed["extra_fields"], ["alpha", "beta"])
            self.assertEqual(printed["extra_headers"], ["X-Custom-A", "x-token"])
            self.assertNotIn("OVERRIDE_VAL", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
