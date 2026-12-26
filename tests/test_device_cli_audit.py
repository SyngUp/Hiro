from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hiro.cli import main
from hiro.device_admin import (
    ACCOUNT_MATERIAL_FILES,
    SESSION_FILES,
    _open_remote_slot_context,
    export_device,
    import_device_dir,
    list_device_backups,
    list_devices,
    parse_remove_slot_response,
    remove_remote_device_slot,
    remove_device,
    restore_device_backup,
    show_device,
    verify_device,
)
from hiro.device_cli import _read_password_argument
from hiro.errors import ConfigError, NetError
from hiro.net import Response
from tests.test_device_admin import _create_hiro_device_dir, _create_reference_adi_dir
from tests.test_device_slots import SAMPLE_SLOTS_JSON, _FakeStoreClient, _make_session


def _snapshot(directory: Path) -> dict[str, bytes]:
    return {str(p.relative_to(directory)): p.read_bytes() for p in directory.rglob("*") if p.is_file()}


def _run(*args: str) -> tuple[int, str]:
    output = io.StringIO()
    with redirect_stdout(output), redirect_stderr(io.StringIO()):
        try:
            rc = main(["--no-config", *args])
        except SystemExit as exc:
            rc = exc.code
    return rc, output.getvalue()


class DeviceTransferAuditTests(unittest.TestCase):
    def test_both_cli_import_layouts_require_overwrite_and_clear_stale_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = [root / "hiro", root / "reference"]
            _create_hiro_device_dir(sources[0], "new@example.invalid")
            _create_reference_adi_dir(sources[1])
            for source in sources:
                with self.subTest(layout=source.name):
                    target = root / (source.name + "-target")
                    _create_hiro_device_dir(target, "old@example.invalid")
                    (target / "notes.txt").write_text("keep", encoding="utf-8")
                    (target / "adi-12345678.pb").write_bytes(b"old state")
                    for name in SESSION_FILES | ACCOUNT_MATERIAL_FILES:
                        (target / name).write_text("old account", encoding="utf-8")
                    before = _snapshot(target)
                    self.assertEqual(_run("device", "import", str(source), "--state", str(target))[0], 2)
                    self.assertEqual(_snapshot(target), before)
                    rc, _ = _run("device", "import", str(source), "--state", str(target), "--overwrite")
                    self.assertEqual(rc, 0)
                    self.assertTrue(verify_device(target)["ok"])
                    self.assertEqual((target / "notes.txt").read_text(), "keep")
                    self.assertFalse((target / "adi-12345678.pb").exists())
                    self.assertTrue(all(not (target / name).exists() for name in SESSION_FILES | ACCOUNT_MATERIAL_FILES))
                    if source.name == "reference":
                        self.assertFalse((target / "identity.json").exists())

    def test_account_material_transfer_is_validated_and_export_requires_include_sessions(self):
        from tests.helpers import make_sids_blob
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, imported, exported = root / "source", root / "imported", root / "exported"
            _create_hiro_device_dir(source)
            (source / "IC-Info.sids").write_bytes(make_sids_blob())
            (source / "media_d80.bin").write_bytes(bytes(range(256)) + bytes(128))
            import_device_dir(source, imported)
            for name in ACCOUNT_MATERIAL_FILES:
                self.assertEqual((imported / name).read_bytes(), (source / name).read_bytes())
            export_device(source, exported)
            self.assertTrue(all(not (exported / name).exists() for name in ACCOUNT_MATERIAL_FILES))
            export_device(source, exported, overwrite=True, include_sessions=True)
            for name in ACCOUNT_MATERIAL_FILES:
                self.assertEqual((exported / name).read_bytes(), (source / name).read_bytes())
            before = _snapshot(imported)
            (source / "media_d80.bin").write_bytes(b"bad")
            with self.assertRaises(ConfigError):
                import_device_dir(source, imported, overwrite=True)
            self.assertEqual(_snapshot(imported), before)
            (source / "media_d80.bin").unlink()
            (source / "IC-Info.sids").write_bytes(b"bad")
            with self.assertRaises(ConfigError):
                import_device_dir(source, imported, overwrite=True)
            self.assertEqual(_snapshot(imported), before)

    def test_reference_identity_without_device_json_is_protected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / "source", root / "target"
            _create_hiro_device_dir(source)
            _create_reference_adi_dir(target)
            before = _snapshot(target)
            with self.assertRaises(ConfigError):
                import_device_dir(source, target)
            self.assertEqual(_snapshot(target), before)

    def test_bad_source_does_not_create_target_or_change_existing_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            _create_hiro_device_dir(source)
            (source / "device.json").write_text("{}", encoding="utf-8")
            new_target = root / "new"
            with self.assertRaises(ConfigError):
                import_device_dir(source, new_target)
            self.assertFalse(new_target.exists())
            existing = root / "existing"
            _create_hiro_device_dir(existing)
            before = _snapshot(existing)
            with self.assertRaises(ConfigError):
                import_device_dir(source, existing, overwrite=True)
            self.assertEqual(_snapshot(existing), before)

    def test_stage_validation_and_swap_failure_preserve_original_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / "source", root / "target"
            _create_hiro_device_dir(source, "new@example.invalid")
            _create_hiro_device_dir(target, "old@example.invalid")
            before = _snapshot(target)
            real_verify = verify_device
            def fail_stage(directory, **kwargs):
                if ".stage-" in str(directory):
                    return {"ok": False, "errors": ["injected stage validation failure"]}
                return real_verify(directory, **kwargs)
            with patch("hiro.device_admin.verify_device", side_effect=fail_stage):
                with self.assertRaises(ConfigError):
                    import_device_dir(source, target, overwrite=True)
            self.assertEqual(_snapshot(target), before)
            real_rename = Path.rename
            def fail_swap(path, destination):
                if path.name == "state" and ".stage-" in str(path.parent):
                    raise OSError("injected swap failure")
                return real_rename(path, destination)
            with patch.object(Path, "rename", fail_swap):
                with self.assertRaises(OSError):
                    import_device_dir(source, target, overwrite=True)
            self.assertEqual(_snapshot(target), before)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["source", "target"])

    def test_failed_rollback_retains_original_directory_outside_temporary_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / "source", root / "target"
            _create_hiro_device_dir(source, "new@example.invalid")
            _create_hiro_device_dir(target, "old@example.invalid")
            before = _snapshot(target)
            real_rename = Path.rename
            def fail_swap_and_rollback(path, destination):
                if path.name == "state" or ".replaced-" in path.name:
                    raise OSError("injected rename failure")
                return real_rename(path, destination)
            with patch.object(Path, "rename", fail_swap_and_rollback):
                with self.assertRaises(ConfigError) as caught:
                    import_device_dir(source, target, overwrite=True)
            retained = list(root.glob("target.replaced-*"))
            self.assertEqual(len(retained), 1)
            self.assertEqual(_snapshot(retained[0]), before)
            self.assertIn(str(retained[0]), str(caught.exception))

    def test_export_overwrite_clears_old_identity_and_session_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / "source", root / "target"
            _create_hiro_device_dir(source, "new@example.invalid")
            _create_reference_adi_dir(target)
            (source / "session.json").write_text('{"token":"new"}', encoding="utf-8")
            self.assertEqual(show_device(source)["session_files"], ["session.json"])
            for name in SESSION_FILES | ACCOUNT_MATERIAL_FILES:
                (target / name).write_text("old", encoding="utf-8")
            (target / "notes.txt").write_text("keep", encoding="utf-8")
            export_device(source, target, overwrite=True)
            self.assertTrue(verify_device(target)["ok"])
            self.assertFalse((target / "adi.pb").exists())
            self.assertTrue(all(not (target / name).exists() for name in SESSION_FILES | ACCOUNT_MATERIAL_FILES))
            self.assertEqual((target / "notes.txt").read_text(), "keep")
            export_device(source, target, overwrite=True, include_sessions=True)
            self.assertEqual((target / "session.json").read_bytes(), (source / "session.json").read_bytes())


class DeviceVerifyAuditTests(unittest.TestCase):
    def test_missing_and_malformed_profile_identifiers_are_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            _create_hiro_device_dir(target)
            path = target / "device.json"
            valid = json.loads(path.read_text())
            for changes in (
                {"android_id": "", "guid": "", "store_guid": "", "device_id": ""},
                {"guid": ""}, {"guid": "x" * 111}, {"guid": []},
                {"android_id": None}, {"device_id": 42}, {"store_guid": []},
            ):
                with self.subTest(changes=changes):
                    path.write_text(json.dumps({**valid, **changes}), encoding="utf-8")
                    self.assertFalse(verify_device(target)["ok"])

    def test_reference_versions_without_guid_remain_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            _create_reference_adi_dir(target)
            path = target / "identity.json"
            identity = json.loads(path.read_text())
            identity.pop("guid")
            for version in (1, 3, 4):
                with self.subTest(version=version):
                    identity["version"] = version
                    path.write_text(json.dumps(identity), encoding="utf-8")
                    self.assertTrue(verify_device(target)["ok"])

    def test_reference_device_id_must_be_uuid(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            _create_reference_adi_dir(target)
            path = target / "identity.json"
            identity = json.loads(path.read_text())
            identity["device_id"] = "x" * 36
            path.write_text(json.dumps(identity), encoding="utf-8")
            self.assertFalse(verify_device(target)["ok"])


class DeviceRestoreAndNewAuditTests(unittest.TestCase):
    def test_directory_backup_remove_list_restore_and_undo(self):
        with tempfile.TemporaryDirectory() as tmp, patch("hiro.device_admin.verify_device", return_value={"ok": True}):
            target = Path(tmp) / "device with spaces"
            target.mkdir()
            (target / "device.json").write_text("synthetic profile", encoding="utf-8")
            (target / "notes.txt").write_text("original", encoding="utf-8")
            (target / "session.json").write_text("synthetic session", encoding="utf-8")
            for name in ACCOUNT_MATERIAL_FILES:
                (target / name).write_text("synthetic account material", encoding="utf-8")
            removed = remove_device(target, yes=True)
            backup = Path(removed["backup"])
            before = _snapshot(backup)
            rc, output = _run("device", "restore-backup", str(target), "--list", "--json")
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(output)["backup_details"][0]["type"], "directory")
            restored = restore_device_backup(target)
            self.assertEqual(restored["backup_type"], "directory")
            self.assertEqual(restored["cleared_files"], sorted({"session.json"} | ACCOUNT_MATERIAL_FILES))
            self.assertEqual((target / "notes.txt").read_text(), "original")
            self.assertFalse((target / "session.json").exists())
            self.assertEqual(_snapshot(backup), before)
            (target / "notes.txt").write_text("current", encoding="utf-8")
            (target / "current-only.txt").write_text("keep in backup", encoding="utf-8")
            current = _snapshot(target)
            restored = restore_device_backup(target, source=backup.name)
            self.assertEqual(_snapshot(Path(restored["directory_backup"])), current)
            self.assertFalse((target / "current-only.txt").exists())
            undo = restore_device_backup(target, source=restored["directory_backup"])
            self.assertEqual(_snapshot(target), current)
            self.assertTrue(Path(undo["directory_backup"]).is_dir())

    def test_directory_restore_swap_failure_preserves_target_and_source(self):
        with tempfile.TemporaryDirectory() as tmp, patch("hiro.device_admin.verify_device", return_value={"ok": True}):
            target, source = Path(tmp) / "target", Path(tmp) / "target.removed-20260101-000000"
            for directory in (target, source):
                directory.mkdir()
                (directory / "device.json").write_text(directory.name, encoding="utf-8")
            before, snapshot = _snapshot(target), _snapshot(source)
            real_rename = Path.rename
            def fail_swap(path, destination):
                if path.name == "state" and ".stage-" in str(path.parent):
                    raise OSError("injected swap failure")
                return real_rename(path, destination)
            with patch.object(Path, "rename", fail_swap), self.assertRaises(OSError):
                restore_device_backup(target, source=str(source))
            self.assertEqual(_snapshot(target), before)
            self.assertEqual(_snapshot(source), snapshot)

    def test_invalid_directory_backup_is_reported_without_changing_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, source = Path(tmp) / "target", Path(tmp) / "target.removed-20260101-000000"
            target.mkdir()
            (target / "notes.txt").write_text("preserve", encoding="utf-8")
            source.mkdir()
            before = _snapshot(target)
            with self.assertRaisesRegex(ConfigError, "directory backup is invalid"):
                restore_device_backup(target, source=str(source))
            self.assertEqual(_snapshot(target), before)

    def test_restore_text_names_full_backup_cleared_files_and_next_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            _create_hiro_device_dir(target)
            profile = (target / "device.json").read_bytes()
            (target / "device.json.bak-20260101-000000").write_bytes(profile)
            (target / "session.json").write_text("synthetic session", encoding="utf-8")
            rc, output = _run("device", "restore-backup", str(target))
            self.assertEqual(rc, 0)
            self.assertIn(".replaced-", output)
            self.assertIn("sessions/account materials cleared: session.json", output)
            self.assertIn("hiro login", output)
            self.assertIn("--session-out", output)
            self.assertIn("--store-state", output)
            self.assertIn("type=profile", output)

    def test_restore_sorts_numeric_suffixes_lists_and_selects_explicit_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            _create_hiro_device_dir(target)
            profile = json.loads((target / "device.json").read_text())
            for suffix in ("", "-1", "-9", "-10"):
                candidate = {**profile, "storefront": "143462-1,31" if suffix == "-10" else "143441-1,29"}
                (target / ("device.json.bak-20260101-000000" + suffix)).write_text(json.dumps(candidate), encoding="utf-8")
            self.assertTrue(list_device_backups(target)[-1].name.endswith("-10"))
            rc, output = _run("device", "restore-backup", "--state", str(target), "--list", "--json")
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(output)["backups"][0].endswith("-10"))
            (target / "session.json").write_text("old session", encoding="utf-8")
            before = (target / "device.json").read_bytes()
            result = restore_device_backup(target)
            self.assertTrue(result["from"].endswith("-10"))
            self.assertEqual(Path(result["backup"]).read_bytes(), before)
            self.assertFalse((target / "session.json").exists())
            self.assertEqual(json.loads((target / "device.json").read_text())["storefront"], "143462-1,31")
            rc, _ = _run("device", "restore-backup", "--state", str(target), "--from", "device.json.bak-20260101-000000", "--json")
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads((target / "device.json").read_text())["storefront"], "143441-1,29")

    def test_invalid_or_conflicting_restore_does_not_change_any_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, other = root / "target", root / "other"
            _create_hiro_device_dir(target, "one@example.invalid")
            _create_hiro_device_dir(other, "two@example.invalid")
            backup = target / "device.json.bak-20260101-000000"
            for data in (b"{}", (other / "device.json").read_bytes()):
                backup.write_bytes(data)
                before = _snapshot(target)
                with self.assertRaises(ConfigError):
                    restore_device_backup(target)
                self.assertEqual(_snapshot(target), before)

    def test_new_refuses_existing_identity_and_keeps_target_on_provision_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            _create_hiro_device_dir(target)
            (target / "session.json").write_text("old", encoding="utf-8")
            before = _snapshot(target)
            with patch("hiro.device_cli.Runtime.create") as create:
                self.assertEqual(_run("device", "new", "--username", "new", "--state", str(target))[0], 2)
                create.assert_not_called()
            with patch("hiro.device_cli.Runtime.create") as create:
                create.return_value.provision_device.side_effect = ConfigError("provision failed")
                self.assertEqual(_run("device", "new", "--username", "new", "--state", str(target), "--overwrite")[0], 2)
            self.assertEqual(_snapshot(target), before)
            self.assertEqual(list(target.parent.iterdir()), [target])

    def test_new_replacement_backs_up_all_previous_files_and_clears_sessions(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            _create_hiro_device_dir(target, "old@example.invalid")
            (target / "session.json").write_text("old account", encoding="utf-8")
            (target / "notes.txt").write_text("keep", encoding="utf-8")
            before = _snapshot(target)
            def create(stage, **kwargs):
                class FakeRuntime:
                    def provision_device(self, username, **kwargs):
                        _create_hiro_device_dir(Path(stage), username)
                        from hiro.auth.profile import DeviceProfile
                        return DeviceProfile.from_dict(json.loads((Path(stage) / "device.json").read_text()))
                return FakeRuntime()
            with patch("hiro.device_cli.Runtime.create", side_effect=create):
                rc, output = _run("device", "new", "--username", "new@example.invalid", "--state", str(target), "--overwrite", "--json")
            self.assertEqual(rc, 0)
            backup = Path(json.loads(output)["backup"])
            self.assertEqual(_snapshot(backup), before)
            self.assertEqual([device["name"] for device in list_devices(target.parent)], ["target"])
            self.assertFalse((target / "session.json").exists())
            self.assertEqual((target / "notes.txt").read_text(), "keep")
            self.assertTrue(verify_device(target)["ok"])


class DeviceRemoteAuditTests(unittest.TestCase):
    def test_empty_password_cannot_fall_back_to_cached_account(self):
        with patch("hiro.device_cli.getpass.getpass", return_value=""):
            with self.assertRaises(ConfigError):
                _read_password_argument("account@example.invalid", None)
        for password in (None, ""):
            with self.subTest(password=password), patch("hiro.session.resolve_session_target") as cached:
                with self.assertRaises(ConfigError):
                    _open_remote_slot_context(email="account@example.invalid", password=password)
                cached.assert_not_called()

    def test_password_file_preserves_spaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            password = Path(tmp) / "password"
            password.write_bytes(b"  secret  \r\n")
            self.assertEqual(_read_password_argument("account@example.invalid", str(password)), "  secret  ")

    def test_invalid_options_fail_before_password_prompt(self):
        invalid = [
            ["device", "unbind", "--index", "1", "--yes"],
            ["device", "unbind", "--index", "1", "--remote"],
            ["device", "unbind", "--remote", "--yes"],
            ["device", "unbind", "--index", "0", "--remote", "--yes"],
            ["device", "unbind", "--index", "1", "--guid", "AABBCCDDEEFF", "--remote", "--yes"],
            ["device", "unbind", "--guid", "AABBCCDDEEFF", "--expect-guid", "AABBCCDDEEFF", "--remote", "--yes"],
            ["device", "slots", "--timeout", "nan"],
            ["device", "slots", "--timeout", "inf"],
            ["device", "slots", "--timeout", "0"],
            ["device", "slots", "--retries", "-1"],
            ["device", "slots", "--no-sap"],
            ["device", "slots", "--session", "saved.json"],
            ["device", "slots", "--pod", "bad"],
            ["device", "slots", "--two-factor", "bad"],
        ]
        for args in invalid:
            with self.subTest(args=args), patch("hiro.device_cli.getpass.getpass") as prompt:
                self.assertEqual(_run(*args, "--email", "account@example.invalid")[0], 2)
                prompt.assert_not_called()
        for args in (["device", "slots", "--two-factor", "123456"], ["device", "slots", "--password-file", "missing"]):
            self.assertEqual(_run(*args)[0], 2)

    def test_remove_response_rejects_nonempty_malformed_bodies_and_accepts_success_message(self):
        for body in (b"<html>sign in</html>", b"garbage", b"{bad", b"[]", b"null"):
            with self.subTest(body=body), self.assertRaises(NetError):
                parse_remove_slot_response(200, body, guid="AABBCCDDEEFF")
        for body in (b'{"success":true,"message":"Device removed"}', b'{"status":0,"message":"Done"}', b"{}"):
            self.assertTrue(parse_remove_slot_response(200, body, guid="AABBCCDDEEFF")["removed"])
        self.assertTrue(parse_remove_slot_response(204, b"", guid="AABBCCDDEEFF")["removed"])
        for doc in ({"success": True, "errorCode": 3058, "message": "denied"}, {"success": False, "message": "denied"}, {"message": "denied"}, {"status": "3058"}, {"failureType": "5008"}):
            with self.subTest(doc=doc), self.assertRaises(NetError):
                parse_remove_slot_response(200, doc, guid="AABBCCDDEEFF")

    def test_expected_guid_blocks_changed_index_before_remove_request(self):
        client = _FakeStoreClient(lambda method, url, body, headers: Response(200, {}, json.dumps(SAMPLE_SLOTS_JSON).encode(), url))
        with self.assertRaises(ConfigError):
            remove_remote_device_slot(slot_index=3, expect_guid="AABBCCDDEEFF", remote=True, yes=True, client=client, session=_make_session())
        self.assertEqual([call[0] for call in client.calls], ["GET"])
        result = remove_remote_device_slot(slot_index=3, expect_guid=SAMPLE_SLOTS_JSON["devicesSlotInfo"][0]["guid"], remote=True, dry_run=True, client=client, session=_make_session())
        self.assertTrue(result["dry_run"])


if __name__ == "__main__":
    unittest.main()
