import dataclasses
import json
import tempfile
import unittest
from pathlib import Path

from hiro.auth.file_key import derive_file_key_digest
from hiro.auth.state_file import parse_state_body
from tests._fixtures_auth import encode_bound_state_file, import_store_profile, serialize_state_body
from hiro.auth.state_import import (
    StoreIdentity,
    load_state_directory,
    parse_store_identity,
)
from tests.test_aauth_state_file import (
    ORACLE_HARDWARE,
    ORACLE_IV,
    ORACLE_PREFIX,
    ORACLE_STATE_BODY,
)

GUID = "5A3E1C9B77D2"
DEVICE_ID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
STORE_PROFILE = 0xFFFFFFFFFFFFFFFF


def identity_document(**overrides) -> dict:
    document = {
        "version": 1,
        "guid": GUID,
        "device_id": DEVICE_ID,
        "hardware_hash": ORACLE_HARDWARE.hex(),
    }
    document.update(overrides)
    return document


def bound_state_file() -> bytes:
    # adi.pb carries no binding word, so the digest uses no binding either.
    digest = derive_file_key_digest(ORACLE_HARDWARE, ORACLE_PREFIX, None)
    return encode_bound_state_file(digest, ORACLE_STATE_BODY, 1, ORACLE_PREFIX, ORACLE_IV)


def write_state_directory(root: Path) -> None:
    (root / "identity.json").write_text(json.dumps(identity_document()), encoding="utf-8")
    (root / "adi.pb").write_bytes(bound_state_file())


class IdentityParseTest(unittest.TestCase):
    def test_parses_document(self) -> None:
        identity = parse_store_identity(identity_document())
        self.assertEqual(identity, StoreIdentity(1, GUID, DEVICE_ID, ORACLE_HARDWARE))

    def test_accepts_bytes_and_text(self) -> None:
        text = json.dumps(identity_document())
        self.assertEqual(parse_store_identity(text), parse_store_identity(text.encode()))

    def test_rejects_wrong_version(self) -> None:
        with self.assertRaises(ValueError):
            parse_store_identity(identity_document(version=2))

    def test_rejects_short_guid(self) -> None:
        with self.assertRaises(ValueError):
            parse_store_identity(identity_document(guid="5A3E1C9B77"))

    def test_rejects_non_hex_guid(self) -> None:
        with self.assertRaises(ValueError):
            parse_store_identity(identity_document(guid="ZZZZZZZZZZZZ"))

    def test_rejects_missing_hardware_hash(self) -> None:
        document = identity_document()
        del document["hardware_hash"]
        with self.assertRaises(ValueError):
            parse_store_identity(document)

    def test_rejects_short_hardware_hash(self) -> None:
        with self.assertRaises(ValueError):
            parse_store_identity(identity_document(hardware_hash="00" * 19))


class StateDirectoryTest(unittest.TestCase):
    def test_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            write_state_directory(root)
            identity, state = load_state_directory(root)
            self.assertEqual(identity.hardware_hash, ORACLE_HARDWARE)
            self.assertEqual(state.profile, STORE_PROFILE)
            self.assertEqual(state.secondary, bytes((index * 7 + 3) & 0xFF for index in range(272)))
            self.assertEqual(state.encrypted_seed, bytes((index * 5 + 1) & 0xFF for index in range(32)))

    def test_profile_is_usable(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            write_state_directory(root)
            profile = import_store_profile(root)
            self.assertEqual(profile.guid, GUID)
            self.assertEqual(len(profile.device_key()), 16)
            self.assertTrue(profile.machine_id_header())
            self.assertTrue(profile.otp_header(seconds=1700000000.0))

    def test_wrong_hardware_hash_fails_authentication(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "identity.json").write_text(
                json.dumps(identity_document(hardware_hash="00" * 20)), encoding="utf-8")
            (root / "adi.pb").write_bytes(bound_state_file())
            with self.assertRaises(ValueError):
                load_state_directory(root)

    def test_missing_state_file_reports_error(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "identity.json").write_text(json.dumps(identity_document()), encoding="utf-8")
            with self.assertRaises(OSError):
                load_state_directory(root)

    def test_non_store_profile_rejected(self) -> None:
        import dataclasses
        from hiro.auth.file_key import derive_file_key_digest as derive
        from tests._fixtures_auth import encode_bound_state_file as encode
        from hiro.auth.state_file import parse_state_body
        from tests._fixtures_auth import serialize_state_body
        # The vector body is a store profile; switch to a GSA profile so
        # serialize_state_body can frame it, then require the loader to refuse it.
        body = dataclasses.replace(
            parse_state_body(ORACLE_STATE_BODY),
            profile=0xFFFFFFFFFFFFFFFE,
            secondary=bytes(208),
        )
        encoded = serialize_state_body(body, b"")
        digest = derive(ORACLE_HARDWARE, ORACLE_PREFIX, None)
        file = encode(digest, encoded, 1, ORACLE_PREFIX, ORACLE_IV)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "identity.json").write_text(json.dumps(identity_document()), encoding="utf-8")
            (root / "adi.pb").write_bytes(file)
            with self.assertRaises(ValueError):
                load_state_directory(root, require_store=True)


class ImportCommandTest(unittest.TestCase):
    def test_imports_directory(self) -> None:
        import contextlib
        import io

        from hiro.cli import main

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "device"
            root.mkdir()
            write_state_directory(root)
            state = Path(folder) / "state"
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = main(["device", "import", str(root), "--state", str(state), "--json"])
            self.assertEqual(code, 0)
            summary = json.loads(buffer.getvalue())
            self.assertEqual(summary["guid"], GUID)
            self.assertEqual(summary["profile"], hex(STORE_PROFILE))
            device = json.loads((state / "device.json").read_text(encoding="utf-8"))
            self.assertEqual(device["guid"], GUID)
            self.assertEqual(device["android_id"], "")
            self.assertEqual(device["storefront"], "143441-1,29")
            identity = json.loads((state / "store-identity.json").read_text(encoding="utf-8"))
            self.assertEqual(identity["hardware_hash"], ORACLE_HARDWARE.hex())

    def test_missing_directory_reports_error(self) -> None:
        import contextlib
        import io

        from hiro.cli import main

        with tempfile.TemporaryDirectory() as folder:
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main(["device", "import", str(Path(folder) / "missing"), "--state", str(Path(folder) / "s")])
            self.assertEqual(code, 2)
            self.assertIn("source device directory does not exist", stderr.getvalue())


class ReferenceIdentityTest(unittest.TestCase):
    def test_version_three_without_guid(self) -> None:
        document = identity_document(version=3, platform="mac")
        document.pop("guid")
        parsed = parse_store_identity(document)
        self.assertEqual(parsed.version, 3)
        self.assertEqual(parsed.platform, "mac")
        self.assertEqual(len(parsed.guid), 12)
        self.assertEqual(parsed.guid, parsed.guid.upper())

    def test_version_four_without_guid(self) -> None:
        document = identity_document(version=4, platform="android")
        document.pop("guid")
        parsed = parse_store_identity(document)
        self.assertEqual(parsed.version, 4)
        self.assertEqual(parsed.platform, "android")
        self.assertEqual(len(parsed.guid), 12)
        self.assertEqual(parsed.guid, parsed.guid.upper())

    def test_derived_guid_is_stable(self) -> None:
        document = identity_document(version=4)
        document.pop("guid")
        self.assertEqual(parse_store_identity(document).guid,
                         parse_store_identity(document).guid)

    def test_unsupported_version_rejected(self) -> None:
        with self.assertRaises(ValueError):
            parse_store_identity(identity_document(version=2))


GSA_PROFILE = 0xFFFFFFFFFFFFFFFE


class GsaStateDirectoryTest(unittest.TestCase):
    def test_gsa_profile_loads_without_store_requirement(self) -> None:
        body = dataclasses.replace(parse_state_body(ORACLE_STATE_BODY), profile=GSA_PROFILE,
                                   secondary=bytes(384))
        digest = derive_file_key_digest(ORACLE_HARDWARE, ORACLE_PREFIX, None)
        encoded = encode_bound_state_file(digest, serialize_state_body(body, b""), 1,
                                          ORACLE_PREFIX, ORACLE_IV)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "identity.json").write_text(json.dumps(identity_document(version=4)),
                                                encoding="utf-8")
            (root / "adi.pb").write_bytes(encoded)
            identity, state = load_state_directory(root)
            self.assertEqual(identity.version, 4)
            self.assertEqual(state.profile, GSA_PROFILE)
            with self.assertRaises(ValueError):
                load_state_directory(root, require_store=True)
