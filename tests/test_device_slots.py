from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hiro.auth.store import Cookie, CookieJar, StoreSession
from hiro.cli import main as hiro_cli_main
from hiro.device_admin import (
    MAX_DEVICE_SLOTS,
    RemoteDeviceSlot,
    format_remove_slot_url,
    list_remote_device_slots,
    parse_device_slots_response,
    parse_remove_slot_response,
    remove_remote_device_slot,
    resolve_device_slot_urls,
    resolve_store_pod,
)
from hiro.cli import main as device_cli_main
from hiro.errors import ConfigError, NetError
from hiro.net import Response


# Intentionally unsorted registerDate order to verify deterministic sorting (newest first, tie-broken by guid).
SAMPLE_SLOTS_JSON = {
    "devicesSlotInfo": [
        {
            "productName": "Android",
            "deviceName": "Pixel-Old",
            "registerDate": "2025-11-09 13:41:18 Etc/GMT",
            "isUnlinkDisabled": False,
            "guid": "68195a3af07a6a9c2d87936a395baee19123.3488e27be4bbcf.00000000000000.104289c7f66f1a.00000000000000.00000000000000",
        },
        {
            "productName": "Android",
            "deviceName": "Pixel-Current",
            "registerDate": "2026-12-06 04:39:43 Etc/GMT",
            "isUnlinkDisabled": True,
            "daysRemaining": "30 days remaining",
            "guid": "AABBCCDDEEFF",
        },
        {
            "productName": "Android",
            "deviceName": "Pixel-Old-2",
            "registerDate": "2026-08-31 13:39:58 Etc/GMT",
            "isUnlinkDisabled": False,
            "guid": "68195a999999999999999999999999999999.00000000000000.00000000000000.104289c7f66f1a.00000000000000.00000000000000",
        },
    ]
}


class _FakeStoreClient:
    def __init__(self, handler, *, bag: dict | None = None) -> None:
        self._handler = handler
        self.bag = bag or {}
        self.calls: list[tuple[str, str, bytes, dict | None]] = []

    def request(self, session, url: str, body: bytes = b"", method: str = "GET", headers=None):
        self.calls.append((method, url, body, headers))
        return self._handler(method, url, body, headers)


def _make_session(pod: str = "55") -> StoreSession:
    jar = CookieJar()
    if pod:
        jar.cookies.append(Cookie(name="itspod", value=pod, domain=".apple.com", path="/"))
    return StoreSession(
        guid="AABBCCDDEEFF",
        user_agent="Music/6.0 Android/14",
        machine_id="mid-demo",
        storefront="143462-1,31",
        cookies=jar,
        account={"dsPersonId": "1000000001", "passwordToken": "tok-demo"},
    )


class RemoteDeviceSlotsUnitTest(unittest.TestCase):
    def test_resolve_store_pod_from_session_and_dict(self) -> None:
        self.assertEqual(resolve_store_pod(_make_session("55")), "55")
        self.assertIsNone(resolve_store_pod(_make_session("")))
        self.assertEqual(
            resolve_store_pod({"cookies": [{"name": "pod", "value": "72"}]}),
            "72",
        )

    def test_resolve_device_slot_urls_routes_pod_and_bag(self) -> None:
        list_url, remove_tpl = resolve_device_slot_urls(pod="55")
        self.assertEqual(
            list_url,
            "https://p55-buy.itunes.apple.com/account/v1/devices/manageDevicesSlotInfo",
        )
        self.assertEqual(
            remove_tpl,
            "https://p55-buy.itunes.apple.com/account/v1/devices/removeDeviceSlot/{guid}",
        )
        bag = {
            "removeDeviceSlot": "https://buy.itunes.apple.com/account/v1/devices/removeDeviceSlot/{guid}",
        }
        list_url2, remove_tpl2 = resolve_device_slot_urls(pod="55", bag=bag)
        self.assertIn("p55-buy.itunes.apple.com", list_url2)
        self.assertIn("p55-buy.itunes.apple.com", remove_tpl2)

    def test_resolve_device_slot_urls_rejects_bad_pod(self) -> None:
        with self.assertRaises(ConfigError):
            resolve_device_slot_urls(pod="abc")

    def test_format_remove_slot_url_validation(self) -> None:
        tpl = "https://p55-buy.itunes.apple.com/account/v1/devices/removeDeviceSlot/{guid}"
        guid = "68195a3af07a.3488e27b.0000"
        self.assertEqual(format_remove_slot_url(tpl, guid), tpl.replace("{guid}", guid))
        for bad in ("", "   ", "abc/def", "abc?x=1", "abc def", "abc#frag", "abc%2fdef"):
            with self.assertRaises(ConfigError):
                format_remove_slot_url(tpl, bad)

    def test_parse_device_slots_response_sorts_deterministically(self) -> None:
        raw = json.dumps(SAMPLE_SLOTS_JSON).encode("utf-8")
        slots = parse_device_slots_response(200, raw)
        self.assertEqual(len(slots), 3)
        # Deterministic order: newest registerDate first -> Pixel-Current (2026-12-06), Pixel-Old-2 (2026-08-31), Pixel-Old (2025-11-09)
        self.assertEqual([s.device_name for s in slots], ["Pixel-Current", "Pixel-Old-2", "Pixel-Old"])
        self.assertIsInstance(slots[0], RemoteDeviceSlot)
        self.assertTrue(slots[0].unlink_disabled)
        self.assertFalse(slots[0].removable)
        self.assertEqual(slots[0].days_remaining, "30 days remaining")
        self.assertFalse(slots[2].unlink_disabled)
        self.assertTrue(slots[2].removable)
        self.assertIsNone(slots[2].days_remaining)

    def test_parse_device_slots_response_reauth_401_and_5008(self) -> None:
        auth_dialog = json.dumps({
            "dialog": {
                "kind": "authorization",
                "explanationKey": "AuthDialogAdaptor.AuthRequired_explanation",
                "message": "Sign-In Required",
            }
        }).encode("utf-8")
        with self.assertRaises(NetError) as ctx:
            parse_device_slots_response(401, auth_dialog)
        self.assertIn("fresh authentication", str(ctx.exception))

        plist_5008 = (
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            b"<plist version=\"1.0\"><dict><key>failureType</key><string>5008</string></dict></plist>"
        )
        with self.assertRaises(NetError) as ctx2:
            parse_device_slots_response(200, plist_5008)
        self.assertIn("fresh authentication", str(ctx2.exception))

    def test_list_remote_device_slots_masks_guid_and_marks_current_device(self) -> None:
        def handler(method, url, body, headers):
            return Response(200, {"content-type": "application/json"}, json.dumps(SAMPLE_SLOTS_JSON).encode(), url)

        client = _FakeStoreClient(handler)
        session = _make_session("55")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "device.json").write_text(
                json.dumps({"store_guid": "AABBCCDDEEFF", "guid": "AABBCCDDEEFF"}),
                encoding="utf-8",
            )
            res = list_remote_device_slots(client=client, session=session, store_state=tmp)
        self.assertEqual(res["pod"], "55")
        self.assertEqual(res["total"], 3)
        self.assertEqual(res["limit"], MAX_DEVICE_SLOTS)
        self.assertEqual(res["removable_count"], 2)
        self.assertEqual(res["locked_count"], 1)
        self.assertFalse(res["at_limit"])
        self.assertTrue(res["slots"][0]["is_current_device"])
        self.assertNotIn("guid", res["slots"][0])
        self.assertEqual(res["slots"][0]["guid_shape"], "store-12hex")

        res_full = list_remote_device_slots(client=client, session=session, full_guid=True)
        self.assertEqual(res_full["slots"][0]["guid"], "AABBCCDDEEFF")

    def test_list_remote_device_slots_follows_apple_redirect(self) -> None:
        def handler(method, url, body, headers):
            if "p55-buy" in url:
                return Response(
                    302,
                    {"Location": "https://p56-buy.itunes.apple.com/account/v1/devices/manageDevicesSlotInfo"},
                    b"",
                    url,
                )
            return Response(200, {"content-type": "application/json"}, json.dumps(SAMPLE_SLOTS_JSON).encode(), url)

        client = _FakeStoreClient(handler)
        res = list_remote_device_slots(client=client, session=_make_session("55"))
        self.assertEqual(res["total"], 3)
        self.assertIn("p56-buy", res["endpoint"])
        self.assertEqual(len(client.calls), 2)

    def test_remove_remote_device_slot_safety_guards(self) -> None:
        client = _FakeStoreClient(lambda *a: Response(200, {}, b"{}", ""))
        session = _make_session("55")
        with self.assertRaises(ConfigError):
            remove_remote_device_slot(guid="AABBCCDDEEFF", remote=False, yes=True, client=client, session=session)
        with self.assertRaises(ConfigError):
            remove_remote_device_slot(guid="AABBCCDDEEFF", remote=True, yes=False, client=client, session=session)
        with self.assertRaises(ConfigError):
            remove_remote_device_slot(remote=True, yes=True, client=client, session=session)
        with self.assertRaises(ConfigError):
            remove_remote_device_slot(guid="AABBCCDDEEFF", slot_index=1, remote=True, yes=True, client=client, session=session)
        self.assertEqual(len(client.calls), 0)

    def test_remove_remote_device_slot_dry_run_and_cooldown_block(self) -> None:
        def handler(method, url, body, headers):
            if "manageDevicesSlotInfo" in url:
                return Response(200, {"content-type": "application/json"}, json.dumps(SAMPLE_SLOTS_JSON).encode(), url)
            raise AssertionError("dry-run/cooldown must not call removeDeviceSlot")

        client = _FakeStoreClient(handler)
        session = _make_session("55")
        preview = remove_remote_device_slot(slot_index=1, remote=True, dry_run=True, client=client, session=session)
        self.assertTrue(preview["dry_run"])
        self.assertFalse(preview["removed"])
        self.assertTrue(preview["blocked_by_cooldown"])
        self.assertEqual(preview["target"]["device_name"], "Pixel-Current")

        with self.assertRaises(ConfigError) as ctx:
            remove_remote_device_slot(slot_index=1, remote=True, yes=True, client=client, session=session)
        self.assertIn("30 days remaining", str(ctx.exception))

    def test_remove_remote_device_slot_prefix_validation_and_range_errors(self) -> None:
        def handler(method, url, body, headers):
            return Response(200, {"content-type": "application/json"}, json.dumps(SAMPLE_SLOTS_JSON).encode(), url)

        client = _FakeStoreClient(handler)
        session = _make_session("55")
        with self.assertRaises(ConfigError) as ctx:
            remove_remote_device_slot(guid="68195a", remote=True, yes=True, client=client, session=session)
        self.assertIn("matched 2 slots", str(ctx.exception))

        with self.assertRaises(ConfigError):
            remove_remote_device_slot(guid="6819", remote=True, yes=True, client=client, session=session)

        with self.assertRaises(ConfigError):
            remove_remote_device_slot(slot_index=99, remote=True, yes=True, client=client, session=session)

    def test_remove_remote_device_slot_post_success_and_405_delete_fallback(self) -> None:
        # Direct POST 200 success by index (index 3 is Pixel-Old after deterministic sort)
        def post_ok_handler(method, url, body, headers):
            if "manageDevicesSlotInfo" in url:
                return Response(200, {"content-type": "application/json"}, json.dumps(SAMPLE_SLOTS_JSON).encode(), url)
            if "removeDeviceSlot/" in url and method == "POST":
                return Response(200, {"content-type": "application/json"}, b"{\"status\": 0}", url)
            raise AssertionError(f"unexpected {method} {url}")

        c1 = _FakeStoreClient(post_ok_handler)
        r1 = remove_remote_device_slot(slot_index=3, remote=True, yes=True, client=c1, session=_make_session("55"))
        self.assertTrue(r1["removed"])
        self.assertEqual(r1["method"], "POST")
        self.assertEqual(r1["target"]["device_name"], "Pixel-Old")
        self.assertEqual([c[0] for c in c1.calls], ["GET", "POST"])

        # 405 on POST automatically falls back to DELETE (204 No Content)
        def fallback_handler(method, url, body, headers):
            if "manageDevicesSlotInfo" in url:
                return Response(200, {"content-type": "application/json"}, json.dumps(SAMPLE_SLOTS_JSON).encode(), url)
            if "removeDeviceSlot/" in url:
                if method == "POST":
                    return Response(405, {}, b"", url)
                if method == "DELETE":
                    return Response(204, {}, b"", url)
            raise AssertionError(f"unexpected {method} {url}")

        c2 = _FakeStoreClient(fallback_handler)
        r2 = remove_remote_device_slot(guid="68195a3af0", remote=True, yes=True, client=c2, session=_make_session("55"))
        self.assertTrue(r2["removed"])
        self.assertEqual(r2["method"], "DELETE")
        self.assertEqual(r2["http_status"], 204)
        self.assertEqual(r2["target"]["device_name"], "Pixel-Old")
        self.assertEqual([c[0] for c in c2.calls], ["GET", "POST", "DELETE"])

    def test_parse_remove_slot_response_rejects_business_error(self) -> None:
        with self.assertRaises(NetError) as ctx:
            parse_remove_slot_response(200, b"{\"status\": 3058, \"errorMessage\": \"denied\"}", guid="AABBCCDDEEFF")
        self.assertIn("3058", str(ctx.exception))
        with self.assertRaises(NetError):
            parse_remove_slot_response(401, b"{}", guid="AABBCCDDEEFF")

    def test_cli_device_slots_and_unbind_via_device_cli_and_hiro_cli(self) -> None:
        fake_slots = {"total": 2, "limit": 10, "removable_count": 1, "locked_count": 1, "at_limit": False, "slots": []}
        buf_human = io.StringIO()
        with patch("hiro.device_cli.list_remote_device_slots", return_value=fake_slots):
            with redirect_stdout(buf_human):
                rc_human = hiro_cli_main(["device", "slots", "--state", "s1", "--pod", "55", "--full-guid"])
        self.assertEqual(rc_human, 0)
        self.assertFalse(buf_human.getvalue().lstrip().startswith("{"))
        self.assertIn("device slots:", buf_human.getvalue())
        buf = io.StringIO()
        with patch("hiro.device_cli.list_remote_device_slots", return_value=fake_slots) as mock_list:
            with redirect_stdout(buf):
                rc = hiro_cli_main(["device", "slots", "--state", "s1", "--pod", "55", "--full-guid", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["total"], 2)
        self.assertTrue(mock_list.call_args.kwargs["full_guid"])
        self.assertEqual(mock_list.call_args.kwargs["pod"], "55")

        # Missing --remote returns exit code 2
        rc_no_remote = device_cli_main(["device", "unbind", "--index", "2", "--yes"])
        self.assertEqual(rc_no_remote, 2)

        # --password-file without --email returns exit code 2
        rc_bad_pw = device_cli_main(["device", "slots", "--password-file", "nonexistent.txt"])
        self.assertEqual(rc_bad_pw, 2)

        fake_unbind = {"dry_run": True, "removed": False, "target": {"device_name": "Pixel-Old"}}
        buf2_human = io.StringIO()
        with patch("hiro.device_cli.remove_remote_device_slot", return_value=fake_unbind):
            with redirect_stdout(buf2_human):
                rc2_human = hiro_cli_main(["device", "unbind", "--remote", "--index", "3", "--dry-run"])
        self.assertEqual(rc2_human, 0)
        self.assertFalse(buf2_human.getvalue().lstrip().startswith("{"))
        self.assertIn("device unbind:", buf2_human.getvalue())
        buf2 = io.StringIO()
        with patch("hiro.device_cli.remove_remote_device_slot", return_value=fake_unbind) as mock_unbind:
            with redirect_stdout(buf2):
                rc2 = hiro_cli_main(["device", "unbind", "--remote", "--index", "3", "--dry-run", "--json"])
        self.assertEqual(rc2, 0)
        self.assertTrue(json.loads(buf2.getvalue())["dry_run"])
        self.assertTrue(mock_unbind.call_args.kwargs["remote"])
        self.assertTrue(mock_unbind.call_args.kwargs["dry_run"])
        self.assertEqual(mock_unbind.call_args.kwargs["slot_index"], 3)


if __name__ == "__main__":
    unittest.main()