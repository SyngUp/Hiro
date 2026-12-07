from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.file_key import derive_file_key_digest
from tests._fixtures_auth import encode_bound_state_file, serialize_state_body
from hiro.auth.state_file import (
    state_file_profile_hash,
)
from hiro.auth.state_probe import LAYOUT_MISMATCH_ERROR, probe


def _build_bound_state(hardware_hash: bytes, *, filename: str = "adi.pb",
                       prefix: bytes = bytes(range(16)),
                       iv: bytes = bytes(range(16, 32)),
                       version: int = 1) -> tuple[bytes, bytes]:
    state = StateBody(
        profile=PROFILE_STORE,
        profile_data=bytes(range(60)),
        secondary=bytes(index & 0xFF for index in range(272)),
        encrypted_seed=bytes(range(32)),
        extra_data=bytes(range(8)),
        option=None,
    )
    area_size = 8 + len(state.profile_data) + len(state.secondary) + len(state.encrypted_seed) + len(state.extra_data) + 5 * 8
    unpadded = 12 + area_size
    padding = bytes((16 - unpadded % 16) % 16)
    body = serialize_state_body(state, padding)
    digest = derive_file_key_digest(hardware_hash, prefix, state_file_profile_hash(filename))
    encoded = encode_bound_state_file(digest, body, version=version, prefix=prefix, iv=iv)
    return encoded, body


class StateProbeTests(unittest.TestCase):
    def test_valid_candidate_passes_and_reports_headers(self) -> None:
        good_candidate = bytes(range(20))
        prefix = bytes(range(12))
        encoded, body = _build_bound_state(good_candidate, prefix=prefix, version=3)

        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = Path(tmpdir) / "adi.pb"
            state_path.write_bytes(encoded)

            results = probe(state_path, [good_candidate])

        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertTrue(result.ok)
        self.assertEqual(result.error, "")
        self.assertEqual(result.candidate_hex, good_candidate.hex())
        self.assertEqual(result.prefix_len, len(prefix))
        self.assertEqual(result.ciphertext_len, len(body))
        self.assertEqual(result.body_len, len(body))
        self.assertEqual(result.profile, PROFILE_STORE)
        self.assertEqual(result.version, 3)

    def test_wrong_candidate_reports_auth_failure_without_raising(self) -> None:
        good_candidate = bytes(range(20))
        wrong_candidate = bytes([0xAA] * 20)
        encoded, _ = _build_bound_state(good_candidate)

        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = Path(tmpdir) / "adi.pb"
            state_path.write_bytes(encoded)

            results = probe(state_path, [wrong_candidate, good_candidate])

        self.assertEqual(len(results), 2)
        failed, passed = results
        self.assertFalse(failed.ok)
        self.assertEqual(failed.candidate_hex, wrong_candidate.hex())
        self.assertIn("authentication failed", failed.error.lower())
        self.assertNotEqual(failed.error, LAYOUT_MISMATCH_ERROR)
        self.assertIsNone(failed.prefix_len)
        self.assertIsNone(failed.ciphertext_len)
        self.assertIsNone(failed.body_len)
        self.assertIsNone(failed.profile)

        self.assertTrue(passed.ok)
        self.assertEqual(passed.candidate_hex, good_candidate.hex())
        self.assertEqual(passed.profile, PROFILE_STORE)

    def test_layout_assertion_failures_return_layout_mismatch(self) -> None:
        candidate_a = bytes(range(20))
        candidate_b = bytes([0x55] * 20)
        valid_encoded, _ = _build_bound_state(candidate_a)

        # 1) Non-block-aligned ciphertext (+1 trailing byte)
        misaligned = valid_encoded + b"\x00"
        # 2) Truncated below minimum header+iv+1block+tag (60 bytes)
        truncated = valid_encoded[:32]
        # 3) Zero ciphertext blocks (n == 0): version(4)+prefix_len(4)+prefix(16)+iv(16)+tag(20)
        zero_blocks = (1).to_bytes(4, "big") + (16).to_bytes(4, "big") + bytes(16 + 16 + 20)

        with tempfile.TemporaryDirectory() as tmpdir:
            for name, payload in (
                ("misaligned.pb", misaligned),
                ("truncated.pb", truncated),
                ("zero_blocks.pb", zero_blocks),
            ):
                with self.subTest(case=name):
                    path = Path(tmpdir) / name
                    path.write_bytes(payload)
                    results = probe(path, [candidate_a, candidate_b])
                    self.assertEqual(len(results), 2)
                    for item in results:
                        self.assertFalse(item.ok)
                        self.assertEqual(item.error, LAYOUT_MISMATCH_ERROR)

    def test_cli_invocation_prints_per_candidate_lines_and_ok_count(self) -> None:
        good_candidate = bytes(range(20))
        wrong_candidate = bytes([0xBB] * 20)
        encoded, body = _build_bound_state(good_candidate)

        repo_root = Path(__file__).resolve().parents[1]
        src_dir = str(repo_root)
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = src_dir if not existing_pp else f"{src_dir}{os.pathsep}{existing_pp}"

        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = Path(tmpdir) / "adi.pb"
            state_path.write_bytes(encoded)
            cand_path = Path(tmpdir) / "candidates.txt"
            cand_path.write_text(
                f"# test candidates\n{wrong_candidate.hex()}\n\n{good_candidate.hex()}\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "hiro.auth.state_probe",
                    "--state",
                    str(state_path),
                    "--candidates",
                    str(cand_path),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        lines = proc.stdout.strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith(f"FAIL {wrong_candidate.hex()} error="))
        self.assertTrue(lines[1].startswith(f"OK {good_candidate.hex()} "))
        self.assertIn(f"body_len={len(body)}", lines[1])
        self.assertIn(f"profile=0x{PROFILE_STORE:016x}", lines[1])
        self.assertEqual(lines[2], "OK=1")


if __name__ == "__main__":
    unittest.main()
