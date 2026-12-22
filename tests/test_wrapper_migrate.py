"""Synthetic wrapper migration coverage; no real account material is stored here."""
from __future__ import annotations

import base64
from contextlib import closing, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest
from unittest.mock import patch

from hiro.cli import main
from hiro.device_admin import verify_device
from hiro.errors import ConfigError
from hiro.backends.port import load_store_session
from hiro.session import precheck_subscription, resolve_session_target
from hiro.wrapper_migrate import migrate_wrapper, read_wrapper
from hiro.wrapper_migrate import container as wm_container
from hiro.wrapper_migrate.container import run_flow
from hiro.wrapper_migrate.derive_pure import derive_ca60
from hiro.wrapper_migrate.mutate_b import mutate
from hiro.wrapper_migrate.stages import diffuse_byte, diffuse_state, fold_state_plus83, fold_tables, init_state
from hiro.wrapper_migrate.v_semantic import v_from_aid
from hiro.wrapper_migrate.vhelper_unroll import mix_first, mix_second
from hiro.wrapper_migrate.xform_pure import xform_ct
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

    def test_lifted_primitives_match_reference_vectors(self):
        cb1 = bytes.fromhex("00112233445566778899aabbccddeeff")
        cb2 = bytes.fromhex("fedcba98765432100123456789abcdef")
        ca60 = derive_ca60(cb1)
        self.assertEqual(ca60.hex(), "b4ad5564ca4283b8bbfbd0d26e977941")
        self.assertEqual(derive_ca60(cb2).hex(), "f1df411b5b3755161e4556f3dae2a836")
        with self.assertRaises(ValueError):
            derive_ca60(b"short")

        iv = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
        ct = bytes(range(48))
        self.assertEqual(
            xform_ct(ca60, iv, ct).hex(),
            "dfbdfd9a60222db91a04ef00b7094bbb8308346ed95d4e406d4bf736a6ef5cf6afd5ce5f2d02683e25559fc967cd42ea",
        )
        for bad in ((b"short", iv, ct), (ca60, b"short", ct), (ca60, iv, b""), (ca60, iv, b"123")):
            with self.assertRaises(ValueError):
                xform_ct(*bad)

        st = bytearray((i * 37 + 11) & 0xFF for i in range(319))
        tb = bytearray(wm_container.TABLES_INIT)
        bft = mutate(st, tb)
        self.assertEqual(bft.hex(), "cb2af7c8d63dfe218d8fa4e1d8652aa5")
        self.assertEqual(hashlib.sha256(st).hexdigest(), "3052b01c784c3f66eb2e337880f992416a70ed0a1d5202de063d53f35a77e356")
        self.assertEqual(hashlib.sha256(tb).hexdigest(), "1998c580b0bdc5443f1672965d308874ae114b6a9d6f963484343be9a77f332c")
        self.assertEqual(wm_container._mix_stage_c(bft).hex(), "a7aeab0d155d707b2650962cd0b5db15")
        self.assertEqual(
            [diffuse_byte(a, b, c, d) for a, b, c, d in ((0, 0, 0, 0), (255, 255, 255, 255), (0x12, 0x34, 0x56, 0x78), (0x83, 0x7D, 0x01, 0xFE))],
            [203, 34, 227, 83],
        )

        vst = bytes((i * 53 + 17) & 0xFF for i in range(328))
        r1 = mix_first(vst)
        r2 = mix_second(vst)
        self.assertEqual([hashlib.sha256(x).hexdigest()[:16] for x in r1], ["512a84a7bd6dcb97", "fec6b4651e0137af", "df7aae478e8c6302", "9ec9a7baacf1ab72"])
        self.assertEqual(bytes(r1[3]).hex(), "6c1e9500576ff21c712aa24d8aa80310f63b811050c2d3e0d050")
        self.assertEqual([hashlib.sha256(x).hexdigest()[:16] for x in r2], ["11a716a3caa8f68a", "8551c3b60682d9ca", "88bd3aed58e5ba76", "7b3a5449f96e2242"])
        self.assertEqual(bytes(r2[3]).hex(), "29000000000000000000000000000000fb0c4a5642dc1932e682")

    def test_synthetic_container_round_trip(self):
        aid = "0123456789abcdef"
        prefix = bytes(range(33))
        iv = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
        v = v_from_aid(aid)
        buf = bytearray(wm_container.T_PRE)
        for i in range(18):
            buf[i] ^= v[i]
        for i, byte in enumerate(prefix):
            buf[18 + i] ^= byte
        for i in range(26):
            buf[i] ^= wm_container.MASK26[i]
        state = diffuse_state(init_state(buf, 26 + len(prefix), wm_container.A2, wm_container.B2, wm_container.C2), 1276)
        tables = bytearray(wm_container.TABLES_INIT)
        before_ft = mutate(state, tables)
        folded = fold_state_plus83(fold_tables(before_ft, tables), state)
        buf[:16] = wm_container._mix_stage_c(folded)
        md5_1 = hashlib.md5(wm_container._xcyc(bytes(buf[:255]), wm_container.M_CA80)).digest()
        cb80_2 = wm_container._xcyc(wm_container._xcyc(md5_1, wm_container.M_CA80), wm_container.M_5FCF0)
        cb80_3 = wm_container._xcyc(cb80_2, wm_container.M_5FFD8)
        ca50 = hashlib.md5(wm_container.P1 + wm_container._xcyc(cb80_3, wm_container.M_CA80) + wm_container.P2).digest()
        ca60 = derive_ca60(cb80_2)

        body = b"".join([
            struct.pack(">IIQ", 0x34203837, 8, 0xFFFFFFFFFFFFFFFF),
            struct.pack(">II", 0x20356520, 60) + bytes(range(60)),
            struct.pack(">II", 0x63332035, 272) + bytes(i & 0xFF for i in range(272)),
            struct.pack(">II", 0x320A3030, 32) + bytes(range(32)),
            struct.pack(">II", 0x8F72B01C, 8) + bytes(range(8)),
        ])
        plain = struct.pack(">III", 1, 0x30392033, len(body)) + body
        plain_padded = plain + bytes((-len(plain)) % 16)

        from hiro.wrapper_migrate.xform_pure import _derive_aes_key
        k_true = _derive_aes_key(ca60)
        ct = bytearray()
        prev = iv
        for off in range(0, len(plain_padded), 16):
            blk = wm_container._aes128_ecb_encrypt(k_true, bytes(plain_padded[off + j] ^ prev[j] for j in range(16)))
            ct.extend(blk)
            prev = blk

        header_body = struct.pack(">II", 1, len(prefix)) + prefix + iv + bytes(ct)
        s1 = hashlib.sha1(header_body[4:]).digest()
        packet = header_body + wm_container._aes128_ecb_encrypt(ca50, s1[:16]) + s1[16:20]
        self.assertEqual(hashlib.sha256(packet).hexdigest(), "dee4e07dd40165d15d93fc815a0c0cd09f6933b5d5b7e4841ddb1525a8152b3d")

        decoded = run_flow(packet, aid)
        self.assertEqual(decoded, {
            "f1": 0xFFFFFFFFFFFFFFFF,
            "f2": bytes(range(60)),
            "f3": bytes(i & 0xFF for i in range(272)),
            "f4": bytes(range(32)),
            "f5": bytes(range(8)),
        })
        tampered = packet[:-1] + bytes([packet[-1] ^ 1])
        with self.assertRaisesRegex(ValueError, "tail verification failed"):
            run_flow(tampered, aid)
