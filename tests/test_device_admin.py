from __future__ import annotations

from contextlib import redirect_stdout
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.file_key import derive_file_key_digest
from hiro.auth.profile import DeviceProfile, hardware_hash as profile_hardware_hash
from tests._fixtures_auth import encode_bound_state_file, serialize_state_body
from hiro.auth.state_file import (
    state_file_profile_hash,
)
from hiro.device_admin import (
    export_device,
    import_device_dir,
    list_devices,
    remove_device,
    show_device,
    verify_device,
)
from hiro.cli import main as device_cli_main
from hiro.errors import ConfigError
from hiro.identity import (
    DeviceIdentity,
    ZERO_SEGMENT,
    android_id_from_username,
    device_id_from_android_id,
    f4_from_android_id,
    hardware_hash_from_android_id,
    store_guid_from_android_id,
)


def _make_state_body(seed_byte: int = 0x42) -> StateBody:
    body = StateBody(
        profile=PROFILE_STORE,
        profile_data=bytes((i + 1) & 0xFF for i in range(60)),
        secondary=bytes((i * 3 + 5) & 0xFF for i in range(272)),
        encrypted_seed=bytes((seed_byte + i) & 0xFF for i in range(32)),
        extra_data=bytes((0xA0 + i) & 0xFF for i in range(8)),
        option=None,
    )
    body.validate()
    return body


def _make_wrapper_guid(android_id: str) -> str:
    f1 = "a" * 36
    f4 = f4_from_android_id(android_id)
    return ".".join([f1, ZERO_SEGMENT, ZERO_SEGMENT, f4, ZERO_SEGMENT, ZERO_SEGMENT])


def _create_hiro_device_dir(target: Path, username: str = "demo-user@example.invalid") -> dict:
    target.mkdir(parents=True, exist_ok=True)
    android_id = android_id_from_username(username)
    guid = _make_wrapper_guid(android_id)
    device_id = device_id_from_android_id(android_id)
    store_guid = store_guid_from_android_id(android_id)
    state = _make_state_body()
    profile = DeviceProfile(
        android_id=android_id,
        guid=guid,
        state=state,
        storefront="143441-1,29",
        store_guid=store_guid,
        device_id=device_id,
        platform_name="store",
    )
    (target / "device.json").write_text(json.dumps(profile.to_dict(), indent=2), encoding="utf-8")
    (target / "identity.json").write_text(
        json.dumps(
            {
                "username": username,
                "android_id": android_id,
                "guid": guid,
                "device_id": device_id,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return {
        "username": username,
        "android_id": android_id,
        "guid": guid,
        "device_id": device_id,
        "store_guid": store_guid,
        "state": state,
    }


def _create_reference_adi_dir(
    target: Path,
    *,
    adi_name: str = "adi.pb",
    version: int = 3,
    seed_byte: int = 0x55,
) -> dict:
    target.mkdir(parents=True, exist_ok=True)
    hw = bytes((i * 7 + 13) & 0xFF for i in range(20))
    device_id = "11223344-5566-7788-99aa-bbccddeeff00"
    guid = "AABBCCDDEEFF"
    state = _make_state_body(seed_byte=seed_byte)
    # Compute required padding to 16-byte boundary
    area_size = 8 + 60 + len(state.secondary) + 32 + 8 + 5 * 8
    unpadded = 12 + area_size
    pad_len = (16 - unpadded % 16) % 16
    serialized = serialize_state_body(state, bytes(range(pad_len)))
    prefix = bytes((i * 11 + 2) & 0xFF for i in range(24))
    iv = bytes((i + 16) & 0xFF for i in range(16))
    profile_hash = state_file_profile_hash(adi_name)
    digest = derive_file_key_digest(hw, prefix, profile_hash)
    blob = encode_bound_state_file(digest, serialized, version=version, prefix=prefix, iv=iv)
    (target / adi_name).write_bytes(blob)
    (target / "identity.json").write_text(
        json.dumps(
            {
                "version": 1,
                "guid": guid,
                "device_id": device_id,
                "hardware_hash": hw.hex(),
                "platform": "store",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return {
        "hardware_hash": hw,
        "device_id": device_id,
        "guid": guid,
        "state": state,
        "adi_name": adi_name,
        "blob": blob,
    }


class IdentityHardwareHashTests(unittest.TestCase):
    def test_hardware_hash_matches_aauth_profile(self) -> None:
        aid = android_id_from_username("unit-test@example.invalid")
        ident = DeviceIdentity(
            android_id=aid,
            guid=_make_wrapper_guid(aid),
            device_id=device_id_from_android_id(aid),
        )
        self.assertEqual(len(ident.hardware_hash), 20)
        self.assertEqual(ident.hardware_hash, hardware_hash_from_android_id(aid))
        self.assertEqual(ident.hardware_hash, profile_hardware_hash(aid))


class DeviceAdminListAndShowTests(unittest.TestCase):
    def test_list_devices_scans_multi_device_and_skips_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(list_devices(root / "missing"), [])
            _create_hiro_device_dir(root / "dev-hiro", "alice@example.invalid")
            _create_reference_adi_dir(root / "dev-ref")
            _create_hiro_device_dir(root / "dev-old.removed-20261206_000000", "old@example.invalid")
            (root / "empty-dir").mkdir()

            items = list_devices(root)
            names = [item["name"] for item in items]
            self.assertEqual(names, ["dev-hiro", "dev-ref"])
            by_name = {item["name"]: item for item in items}
            self.assertEqual(by_name["dev-hiro"]["layout"], "hiro")
            self.assertEqual(by_name["dev-hiro"]["guid_shape"], "wrapper-111")
            self.assertEqual(by_name["dev-ref"]["layout"], "reference")
            self.assertEqual(by_name["dev-ref"]["guid_shape"], "store-12hex")
            self.assertTrue(by_name["dev-ref"]["has_adi_pb"])

    def test_show_device_sanitizes_all_secret_materials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "dev"
            hiro_info = _create_hiro_device_dir(d, "secret-owner@example.invalid")
            hw_hex = "fe" * 20
            (d / "store-identity.json").write_text(
                json.dumps({
                    "guid": hiro_info["store_guid"],
                    "device_id": hiro_info["device_id"],
                    "hardware_hash": hw_hex,
                }),
                encoding="utf-8",
            )
            (d / "store.json").write_text(
                json.dumps({"passwordToken": "SUPER_SECRET_TOKEN_XYZ"}),
                encoding="utf-8",
            )

            summary = show_device(d)
            rendered = json.dumps(summary, ensure_ascii=False)

            self.assertEqual(summary["storefront"], "143441-1,29")
            self.assertEqual(summary["android_id"], hiro_info["android_id"])
            self.assertEqual(summary["guids"]["guid_shape"], "wrapper-111")
            self.assertEqual(summary["guids"]["store_guid_shape"], "store-12hex")
            self.assertEqual(summary["guids"]["device_id_shape"], "device-id-36")
            self.assertTrue(summary["has_hardware_hash"])
            self.assertTrue(summary["has_state_body"])
            self.assertEqual(summary["session_files"], ["store.json"])
            for file_entry in summary["files"]:
                self.assertEqual(len(file_entry["sha256_prefix"]), 8)

            # Secret material must never appear in show output
            state: StateBody = hiro_info["state"]
            for secret in (
                state.encrypted_seed.hex(),
                state.secondary.hex(),
                state.profile_data.hex(),
                state.extra_data.hex(),
                hw_hex,
                "secret-owner@example.invalid",
                "SUPER_SECRET_TOKEN_XYZ",
                hiro_info["guid"],
            ):
                self.assertNotIn(secret, rendered)


class DeviceAdminVerifyTests(unittest.TestCase):
    def test_verify_accepts_valid_reference_and_bound_adi_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d1 = Path(tmp) / "ref1"
            _create_reference_adi_dir(d1, adi_name="adi.pb", version=3)
            r1 = verify_device(d1)
            self.assertTrue(r1["ok"], r1)

            d2 = Path(tmp) / "ref2"
            _create_reference_adi_dir(d2, adi_name="adi-12345678.pb", version=1)
            r2 = verify_device(d2)
            self.assertTrue(r2["ok"], r2)

    def test_verify_rejects_bad_adi_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "bad-tag"
            _create_reference_adi_dir(d)
            adi_path = d / "adi.pb"
            corrupted = bytearray(adi_path.read_bytes())
            corrupted[-1] ^= 0x01
            adi_path.write_bytes(bytes(corrupted))

            result = verify_device(d)
            self.assertFalse(result["ok"])
            self.assertTrue(any("tag" in err.lower() for err in result["errors"]), result["errors"])

    def test_verify_rejects_bad_adi_version_and_truncated_length(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d_ver = Path(tmp) / "bad-ver"
            _create_reference_adi_dir(d_ver)
            raw = bytearray((d_ver / "adi.pb").read_bytes())
            raw[0:4] = (99).to_bytes(4, "big")
            (d_ver / "adi.pb").write_bytes(bytes(raw))
            r_ver = verify_device(d_ver)
            self.assertFalse(r_ver["ok"])
            self.assertTrue(any("version" in e.lower() for e in r_ver["errors"]), r_ver["errors"])

            d_trunc = Path(tmp) / "trunc"
            _create_reference_adi_dir(d_trunc)
            (d_trunc / "adi.pb").write_bytes(b"\x00\x00\x00\x03" + b"\x00" * 10)
            r_trunc = verify_device(d_trunc)
            self.assertFalse(r_trunc["ok"])
            self.assertTrue(any("truncated" in e.lower() for e in r_trunc["errors"]), r_trunc["errors"])

    def test_verify_rejects_identity_mismatch_and_missing_hardware_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d_hiro = Path(tmp) / "mismatch"
            _create_hiro_device_dir(d_hiro)
            ident_path = d_hiro / "identity.json"
            ident = json.loads(ident_path.read_text(encoding="utf-8"))
            ident["device_id"] = "00000000-0000-0000-0000-000000000000"
            ident_path.write_text(json.dumps(ident), encoding="utf-8")
            r_hiro = verify_device(d_hiro)
            self.assertFalse(r_hiro["ok"])
            self.assertTrue(any("device_id" in e for e in r_hiro["errors"]), r_hiro["errors"])

            d_orphan = Path(tmp) / "orphan-adi"
            _create_reference_adi_dir(d_orphan)
            (d_orphan / "identity.json").unlink()
            r_orphan = verify_device(d_orphan)
            self.assertFalse(r_orphan["ok"])
            self.assertTrue(any("hardware_hash" in e for e in r_orphan["errors"]), r_orphan["errors"])


class DeviceAdminRemoveAndRoundtripTests(unittest.TestCase):
    def test_remove_requires_yes_and_backs_up_before_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dev = root / "phone1"
            _create_hiro_device_dir(dev)
            orig_device_bytes = (dev / "device.json").read_bytes()
            orig_identity_bytes = (dev / "identity.json").read_bytes()

            with self.assertRaises(ConfigError):
                remove_device(dev, yes=False)
            self.assertTrue(dev.exists())
            self.assertEqual([p.name for p in root.iterdir()], ["phone1"])

            fixed_now = datetime(2026, 12, 6, 8, 30, 0, tzinfo=timezone.utc)
            res = remove_device(dev, yes=True, now=fixed_now)
            backup = Path(res["backup"])
            self.assertFalse(dev.exists())
            self.assertTrue(backup.is_dir())
            self.assertEqual(backup.name, "phone1.removed-20261206_083000")
            self.assertEqual(res["files_backed_up"], 2)
            self.assertEqual((backup / "device.json").read_bytes(), orig_device_bytes)
            self.assertEqual((backup / "identity.json").read_bytes(), orig_identity_bytes)

            # Removing again at the exact same timestamp uses a collision-safe suffix
            _create_hiro_device_dir(dev)
            res2 = remove_device(dev, yes=True, now=fixed_now)
            self.assertEqual(Path(res2["backup"]).name, "phone1.removed-20261206_083000-1")
            self.assertTrue(backup.exists())

    def test_export_import_roundtrip_hiro_and_reference(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) Hiro directory with session file excluded by default
            src_hiro = root / "src-hiro"
            _create_hiro_device_dir(src_hiro)
            (src_hiro / "store.json").write_text('{"dsid": "1"}', encoding="utf-8")
            exported = root / "exp-hiro"
            exp_res = export_device(src_hiro, exported)
            self.assertTrue(exp_res["verified"])
            self.assertFalse((exported / "store.json").exists())

            imported = root / "imp-hiro"
            imp_res = import_device_dir(exported, imported)
            self.assertTrue(imp_res["verified"])
            self.assertEqual((src_hiro / "device.json").read_bytes(), (imported / "device.json").read_bytes())
            self.assertEqual((src_hiro / "identity.json").read_bytes(), (imported / "identity.json").read_bytes())

            # Refuses overwriting existing device.json unless overwrite=True
            with self.assertRaises(ConfigError):
                import_device_dir(exported, imported, overwrite=False)
            imp_res2 = import_device_dir(exported, imported, overwrite=True)
            self.assertTrue(imp_res2["verified"])

            # 2) Reference ADI directory -> import -> export -> re-import -> verify
            src_ref = root / "src-ref"
            _create_reference_adi_dir(src_ref)
            ref_state = root / "ref-state"
            ref_imp = import_device_dir(src_ref, ref_state)
            self.assertEqual(ref_imp["source_layout"], "reference")
            self.assertTrue(verify_device(ref_state)["ok"])

            ref_exp = root / "ref-exported"
            self.assertTrue(export_device(ref_state, ref_exp)["verified"])
            ref_reimp = root / "ref-reimported"
            self.assertTrue(import_device_dir(ref_exp, ref_reimp)["verified"])
            self.assertTrue(verify_device(ref_reimp)["ok"])


class DeviceCliTests(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = device_cli_main(argv)
        return rc, buf.getvalue()

    def test_cli_roundtrip_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_ref = root / "src-ref"
            _create_reference_adi_dir(src_ref)
            state_root = root / "states"
            dev_a = state_root / "a"

            # Reference directories use the same validated import path as Hiro directories.
            rc, out = self._run_cli(["device", "import", str(src_ref), "--state", str(dev_a), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["profile"], hex(PROFILE_STORE))

            # list / show / verify / export / remove
            rc, out = self._run_cli(["device", "list", str(state_root), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["count"], 1)

            rc, out = self._run_cli(["device", "show", "--state", str(dev_a), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["guids"]["store_guid_shape"], "store-12hex")

            rc, out = self._run_cli(["device", "verify", "--state", str(dev_a), "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])

            exp_dir = root / "exp"
            rc, out = self._run_cli(["device", "export", str(exp_dir), "--state", str(dev_a), "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["verified"])

            # Tamper reference adi.pb and verify returns exit code 1
            adi = src_ref / "adi.pb"
            bad = bytearray(adi.read_bytes())
            bad[-1] ^= 0xFF
            adi.write_bytes(bytes(bad))
            rc, out = self._run_cli(["device", "verify", str(src_ref), "--json"])
            self.assertEqual(rc, 1)
            self.assertFalse(json.loads(out)["ok"])

            # Remove without --yes returns 2; with --yes returns 0
            rc_no = device_cli_main(["device", "remove", "--state", str(dev_a)])
            self.assertEqual(rc_no, 2)
            self.assertTrue(dev_a.exists())

            rc_yes, out = self._run_cli(["device", "remove", "--state", str(dev_a), "--yes", "--json"])
            self.assertEqual(rc_yes, 0)
            self.assertFalse(dev_a.exists())
            self.assertTrue(Path(json.loads(out)["backup"]).is_dir())

    def test_cli_device_new_delegates_to_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_profile = DeviceProfile(
                android_id="0123456789abcdef",
                guid=_make_wrapper_guid("0123456789abcdef"),
                state=_make_state_body(),
                storefront="143441-1,29",
            )
            class _FakeRuntime:
                def __init__(self, state_dir):
                    self.state_dir = Path(state_dir)
                def provision_device(self, username, start_url=None):
                    self.seen = (username, start_url)
                    (self.state_dir / "device.json").write_text(json.dumps(fake_profile.to_dict()), encoding="utf-8")
                    return fake_profile
            with patch("hiro.device_cli.Runtime.create", side_effect=lambda state_dir, **kw: _FakeRuntime(state_dir)) as mock_create:
                rc, out = self._run_cli(["device", "new", "--username", "bob", "--state", tmp, "--json"])
            self.assertEqual(rc, 0)
            mock_create.assert_called_once()
            payload = json.loads(out)
            self.assertEqual(payload["android_id"], "0123456789abcdef")
            self.assertEqual(payload["storefront"], "143441-1,29")


if __name__ == "__main__":
    unittest.main()
