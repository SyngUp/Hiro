"""Synthetic wrapper migration coverage; no real account material is stored here."""
from __future__ import annotations

import base64
from contextlib import closing, redirect_stdout
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from hiro.cli import main
from hiro.device_admin import verify_device
from hiro.errors import ConfigError
from hiro.backends.port import load_store_session
from hiro.session import precheck_subscription, resolve_session_target
from hiro.wrapper_migrate import migrate_wrapper, read_wrapper
from hiro.wrapper_migrate.container import run_flow
from hiro.wrapper_migrate.v_semantic import v_from_aid
from tests.helpers import make_sids_blob


def _jwt(*, dsid="12345", exp=4102444800):
    payload = base64.urlsafe_b64encode(json.dumps({"dsid": dsid, "iat": 1, "exp": exp}).encode()).decode().rstrip("=")
    return "e30." + payload + ".synthetic"


def _fixture(root: Path):
    root.mkdir()
    (root / "mpl_db").mkdir()
    for name, value in {"ANDROID_ID": "0123456789abcdef", "STOREFRONT_ID": "143462",
                        "DEV_TOKEN": _jwt(), "MEDIA_TOKEN": "synthetic-media-token"}.items():
        (root / name).write_text(value, encoding="utf-8")
    (root / "adi.pb").write_bytes(b"synthetic-container")
    (root / "IC-Info.sids").write_bytes(make_sids_blob())
    with closing(sqlite3.connect(root / "mpl_db/accounts.sqlitedb")) as db:
        db.execute("CREATE TABLE account (dsid INTEGER, storeFront TEXT, accountFlags TEXT, id TEXT, active INTEGER)")
        db.execute("INSERT INTO account VALUES (12345, ?, ?, ?, 1)", ("143462", "{}", "synthetic@example.invalid"))
        db.commit()
    with closing(sqlite3.connect(root / "mpl_db/kvs.sqlitedb")) as db:
        db.execute("CREATE TABLE value (key TEXT, value TEXT)")
        db.execute("INSERT INTO value VALUES (?, ?)", ("Account.XToken:12345", "x" * 52))
        db.commit()
    with closing(sqlite3.connect(root / "mpl_db/cookies.sqlitedb")) as db:
        db.execute("CREATE TABLE cookies (name TEXT, value TEXT, domain TEXT, path TEXT, expire_time REAL)")
        db.executemany("INSERT INTO cookies VALUES (?, ?, ?, ?, ?)",
                       [("cookie" + str(i), "synthetic", ".example.invalid", "/", t)
                        for i, t in enumerate((0, -1, 100, 1e11))])
        db.commit()


def _decoded():
    return {"f1": 0xFFFFFFFFFFFFFFFF, "f2": bytes(60), "f3": bytes(272), "f4": bytes(32), "f5": bytes(8)}


class WrapperMigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.source = self.base / "source"
        self.dest = self.base / "state"
        _fixture(self.source)

    def _migrate(self, **kwargs):
        with patch("hiro.wrapper_migrate.run_flow", return_value=_decoded()):
            return migrate_wrapper(self.source, self.dest, **kwargs)

    def test_reads_cookies_claims_and_closes_databases(self):
        data = read_wrapper(self.source, now=2)
        self.assertEqual(data["dsid"], "12345")
        self.assertEqual([x["expires"] for x in data["cookies"]], [None, None, 978307300.0, 1e11])
        self.assertFalse(data["warnings"])
        # Windows refuses removal if the SQLite connection remains open.
        for path in (self.source / "mpl_db").iterdir():
            path.unlink()

    def test_requires_every_file_and_media_token(self):
        names = ["ANDROID_ID", "STOREFRONT_ID", "DEV_TOKEN", "MEDIA_TOKEN", "adi.pb", "IC-Info.sids",
                 "mpl_db/accounts.sqlitedb", "mpl_db/cookies.sqlitedb", "mpl_db/kvs.sqlitedb"]
        for name in names:
            with self.subTest(name=name):
                path = self.source / name
                saved = path.read_bytes()
                path.unlink()
                with self.assertRaises(ConfigError):
                    read_wrapper(self.source)
                path.write_bytes(saved)

    def test_rejects_mismatched_dsid_without_leaking_it(self):
        (self.source / "DEV_TOKEN").write_text(_jwt(dsid="67890"), encoding="utf-8")
        with self.assertRaisesRegex(ConfigError, "dsid does not match") as caught:
            self._migrate()
        self.assertNotIn("67890", str(caught.exception))
        self.assertFalse(self.dest.exists())

    def test_expired_developer_token_warns_and_migrates(self):
        (self.source / "DEV_TOKEN").write_text(_jwt(exp=1), encoding="utf-8")
        result = self._migrate()
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn("expired", result["warnings"][0])
        self.assertTrue(result["verified"])

    def test_complete_state_and_default_session_precheck(self):
        result = self._migrate()
        self.assertEqual(set(result["files"]), {"device.json", "identity.json", "session.json", "store.json", "IC-Info.sids"})
        self.assertEqual(set(p.name for p in self.dest.iterdir()), set(result["files"]))
        self.assertTrue(verify_device(self.dest)["ok"])
        profile = json.loads((self.dest / "device.json").read_text())
        self.assertEqual(profile["guid"].split(".")[1], "0" * 14)
        self.assertEqual(profile["platform_name"], "store")
        identity = json.loads((self.dest / "identity.json").read_text())
        self.assertEqual(identity["username"], "")
        doc = json.loads((self.dest / "session.json").read_text())
        self.assertTrue(doc["migration"]["subscriptionStatusInferred"])
        self.assertTrue(result["subscription_status_inferred"])
        default = resolve_session_target(state=self.dest)
        self.assertEqual(default, self.dest / "session.json")
        session = load_store_session(default)
        check = precheck_subscription(None, session)
        self.assertTrue(check["ok"])
        self.assertEqual((check["state"], check["source"], check["requests"]), ("active", "session", 0))
        for secret in (_jwt(), "synthetic-media-token", "x" * 52):
            self.assertNotIn(secret, json.dumps(result))
        if os.name == "posix":
            self.assertEqual((self.dest / "session.json").stat().st_mode & 0o777, 0o600)

    def test_existing_directory_protection_and_overwrite(self):
        self.dest.mkdir()
        marker = self.dest / "keep.txt"
        marker.write_text("original")
        with patch("hiro.wrapper_migrate.run_flow") as decoder:
            with self.assertRaisesRegex(ConfigError, "already exists"):
                migrate_wrapper(self.source, self.dest)
            decoder.assert_not_called()
        self.assertEqual(marker.read_text(), "original")
        self._migrate(overwrite=True)
        self.assertFalse(marker.exists())
        self.assertTrue(verify_device(self.dest)["ok"])

    def test_failed_decoding_preserves_existing_directory(self):
        self.dest.mkdir()
        marker = self.dest / "keep.txt"
        marker.write_text("original")
        with self.assertRaisesRegex(ConfigError, "authentication or state decoding failed"):
            migrate_wrapper(self.source, self.dest, overwrite=True)
        self.assertEqual(marker.read_text(), "original")
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ["source", "state"])

    def test_failed_publish_rolls_back_existing_directory(self):
        self.dest.mkdir()
        (self.dest / "keep.txt").write_text("original")
        rename = Path.rename
        def fail_staging(path, target):
            if path.name.startswith(".hiro-migrate-") and not path.name.startswith(".hiro-migrate-old-"):
                raise OSError("synthetic publish error")
            return rename(path, target)
        with patch.object(Path, "rename", fail_staging):
            with self.assertRaisesRegex(ConfigError, "could not publish"):
                self._migrate(overwrite=True)
        self.assertEqual((self.dest / "keep.txt").read_text(), "original")
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ["source", "state"])

    def test_source_target_overlap_rejected(self):
        for target in (self.source, self.source / "state", self.base):
            with self.subTest(target=target):
                with self.assertRaisesRegex(ConfigError, "must not overlap"):
                    migrate_wrapper(self.source, target, overwrite=True)

    def test_cli_json_output_and_overwrite_flag(self):
        out = io.StringIO()
        with patch("hiro.wrapper_migrate.run_flow", return_value=_decoded()), redirect_stdout(out):
            result = main(["device", "migrate-wrapper", str(self.source), "--state", str(self.dest), "--json"])
        self.assertEqual(result, 0)
        self.assertTrue(json.loads(out.getvalue())["verified"])

    def test_pure_v_vectors_and_invalid_container(self):
        for aid, expected in (("0" * 16, "4b2cdedf4dd1aaf0a7de2a37804eb023959e4383"),
                              ("f" * 16, "502262745d11a05db8717d5328e215b44af2bd33"),
                              ("1" * 16, "8690b253574b06c5546bcedc5d77628cd4451bcf")):
            self.assertEqual(v_from_aid(aid).hex(), expected)
        with self.assertRaises(ValueError):
            run_flow(b"invalid", "0" * 16)
