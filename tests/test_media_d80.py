"""Per-account Classic media VM seed (d80): binding, slot fill, state file, CLI."""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hiro import classic, cli
from hiro.errors import MediaError
from tests.helpers import make_device_state_doc, make_sids_blob


def _seed(fill: int = 0x5A) -> bytes:
    return bytes((fill + i) & 0xFF for i in range(384))


class _MediaD80TestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_seed = classic._MEDIA_D80
        classic._MEDIA_D80 = None
        self._env = mock.patch.dict(
            os.environ, {"HIRO_MEDIA_D80": "", "HIRO_MEDIA_D80_FILE": ""}
        )
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        classic._MEDIA_D80 = self._saved_seed


class MediaD80BindingTests(_MediaD80TestBase):
    def test_default_is_unset_without_account_material(self) -> None:
        self.assertIsNone(classic.media_d80())
        self.assertIsNone(classic._MEDIA_D80)
        with self.assertRaises(MediaError):
            classic._fill_audio_d80_slot(bytearray(512))

    def test_set_expects_384_bytes(self) -> None:
        seed = _seed()
        classic.set_media_d80(seed)
        self.assertEqual(classic.media_d80(), seed)
        # The slot image is the seed padded with zeros to 512 bytes.
        self.assertEqual(classic._MEDIA_D80, seed + bytes(128))
        with self.assertRaises(ValueError):
            classic.set_media_d80(b"\x00" * 10)
        with self.assertRaises(ValueError):
            classic.set_media_d80(b"\x00" * 383)

    def test_slot_fill_uses_explicit_or_bound_seed(self) -> None:
        sd = classic._AUD_SLOTS["d80"]
        custom = _seed(0x10)
        classic.set_media_d80(custom)
        custom_slot = bytearray(512)
        classic._fill_audio_d80_slot(custom_slot)
        expected = bytearray(512)
        for i in range(512):
            expected[i] = classic._MEDIA_D80[i] ^ (((-31 * (sd + i)) & 0xFF) ^ 0xBB)
        self.assertEqual(custom_slot, expected)

        explicit = _seed(0x70)
        explicit_slot = bytearray(512)
        classic._fill_audio_d80_slot(explicit_slot, explicit)
        self.assertNotEqual(explicit_slot, custom_slot)
        explicit_padded = explicit + bytes(128)
        for i in range(512):
            self.assertEqual(
                explicit_slot[i], explicit_padded[i] ^ (((-31 * (sd + i)) & 0xFF) ^ 0xBB)
            )

    def test_load_file_binds_and_rejects_wrong_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "seed.bin"
            path.write_bytes(_seed(0x80))
            classic.load_media_d80_file(path)
            self.assertEqual(classic.media_d80(), _seed(0x80))

            bad = Path(tmp) / "bad.bin"
            bad.write_bytes(b"\x01\x02\x03")
            with self.assertRaises(ValueError):
                classic.load_media_d80_file(bad)


class MediaD80StateFileTests(_MediaD80TestBase):
    def test_runtime_binds_state_seed_to_instance_only(self) -> None:
        from hiro.runtime import Runtime

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            seed = _seed(0x33)
            (state / "media_d80.bin").write_bytes(seed)
            rt = Runtime.create(state, clock=lambda: 1_700_000_000.0)
            self.assertEqual(rt.classic_seed_ctx.fallback_seed, seed)
            self.assertFalse(rt.classic_seed_ctx.has_account_material)
            # Instance-scoped binding must not leak into process globals.
            self.assertIsNone(classic.media_d80())

    def test_runtime_ignores_corrupt_state_seed(self) -> None:
        from hiro.runtime import Runtime

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "media_d80.bin").write_bytes(b"\x00" * 17)
            rt = Runtime.create(state, clock=lambda: 1_700_000_000.0)
            self.assertIsNone(rt.classic_seed_ctx.fallback_seed)
            self.assertIsNone(classic.media_d80())

    def test_runtime_reads_env_fallback(self) -> None:
        from hiro.runtime import Runtime

        seed = _seed(0x20)
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"HIRO_MEDIA_D80": seed.hex()}):
                rt = Runtime.create(Path(tmp), clock=lambda: 1_700_000_000.0)
            self.assertEqual(rt.classic_seed_ctx.fallback_seed, seed)


class MediaD80CliTests(_MediaD80TestBase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(argv)
        return rc, out.getvalue()

    def test_set_then_show_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            seed_file = Path(tmp) / "seed.bin"
            seed = _seed(0x70)
            seed_file.write_bytes(seed)
            rc, _out = self._run_cli(
                ["classic", "media-d80", "--state", str(state), "--set", str(seed_file)]
            )
            self.assertEqual(rc, 0)
            self.assertEqual((state / "media_d80.bin").read_bytes(), seed)

            rc, out = self._run_cli(
                ["classic", "media-d80", "--state", str(state), "--show", "--json"]
            )
            self.assertEqual(rc, 0)
            payload = json.loads(out)
            self.assertEqual(payload["source"], "account file")
            self.assertEqual(payload["seed"], seed.hex())
            self.assertEqual(payload["bytes"], 384)
            self.assertEqual(payload["stored"], str(state / "media_d80.bin"))
            # `--show` must not mutate process-level bindings either.
            self.assertIsNone(classic.media_d80())

    def test_show_reports_actual_fallback_and_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_seed = _seed(0x40)
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "media_d80.bin").write_bytes(b"bad")
            (state / "IC-Info.sids").write_bytes(b"x")
            (state / "device.json").write_text("{}", encoding="utf-8")
            with mock.patch.dict(os.environ, {"HIRO_MEDIA_D80": env_seed.hex()}):
                rc, out = self._run_cli(
                    ["classic", "media-d80", "--state", str(state), "--show", "--json"]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(out)
            self.assertEqual(payload["source"], "env:HIRO_MEDIA_D80")
            self.assertEqual(payload["seed"], env_seed.hex())
            self.assertEqual(payload["stored"], str(state / "media_d80.bin"))
            self.assertTrue(payload["stored_error"])
            self.assertTrue(payload["account_sids_error"])
            self.assertEqual(payload["fallback_source"], "env:HIRO_MEDIA_D80")
            self.assertEqual(payload["fallback_seed"], env_seed.hex())

            # Invalid dynamic inputs with a valid static file must not be labelled dynamic.
            state2 = Path(tmp) / "state2"
            state2.mkdir()
            static_seed = _seed(0x50)
            (state2 / "media_d80.bin").write_bytes(static_seed)
            (state2 / "IC-Info.sids").write_bytes(b"x")
            (state2 / "device.json").write_text("{}", encoding="utf-8")
            rc, out = self._run_cli(
                ["classic", "media-d80", "--state", str(state2), "--show", "--json"]
            )
            self.assertEqual(rc, 0)
            payload = json.loads(out)
            self.assertEqual(payload["source"], "account file")
            self.assertEqual(payload["seed"], static_seed.hex())
            self.assertTrue(payload["account_sids_error"])
            self.assertEqual(payload["account_sids"], None)

            # Valid dynamic inputs take precedence and do not display a static seed as effective.
            state3 = Path(tmp) / "state3"
            state3.mkdir()
            (state3 / "media_d80.bin").write_bytes(static_seed)
            (state3 / "IC-Info.sids").write_bytes(make_sids_blob(b"valid-sids"))
            (state3 / "device.json").write_text(
                json.dumps(make_device_state_doc(bytes(range(60)))), encoding="utf-8"
            )
            rc, out = self._run_cli(
                ["classic", "media-d80", "--state", str(state3), "--show", "--json"]
            )
            self.assertEqual(rc, 0)
            payload = json.loads(out)
            self.assertEqual(payload["source"], "dynamic (IC-Info.sids)")
            self.assertIsNone(payload["seed"])
            self.assertEqual(payload["bytes"], 0)
            self.assertEqual(payload["fallback_source"], "account file")
            self.assertEqual(payload["fallback_seed"], static_seed.hex())
            self.assertFalse(payload["account_sids_error"])
            self.assertFalse(payload["stored_error"])

    def test_set_rejects_wrong_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            bad = Path(tmp) / "bad.bin"
            bad.write_bytes(b"\x00" * 64)
            with contextlib.redirect_stderr(io.StringIO()):
                rc, _out = self._run_cli(
                    ["classic", "media-d80", "--state", str(state), "--set", str(bad)]
                )
            self.assertNotEqual(rc, 0)
            self.assertFalse((state / "media_d80.bin").exists())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
