import unittest

from hiro import ckc as ckc_mod
from hiro import spc as spc_mod
from tests._fixtures_ckc import build_ckc_for_test
from tests.helpers import fixture


class SpcToCkcIntegrationTests(unittest.TestCase):
    def test_real_spc_materials_open_a_ckc(self) -> None:
        # Uses the session material of a real, device-accepted SPC and a CKC
        # built with the reference server semantics, so the two modules are
        # checked against each other on real material rather than on paper.
        spc_path = fixture('spc_gen', '6833400794.spc')
        spck_path = fixture('spc_gen', 'spck.txt')
        if spc_path is None or spck_path is None:
            self.skipTest('SPC fixture not configured (HIRO_FIXTURES)')
        materials = spc_mod._parse_with_materials(
            spc_path.read_bytes(), bytes.fromhex(spck_path.read_text().strip())
        )
        content_key = bytes(range(16))
        content_iv = bytes(range(16, 32))
        blob = build_ckc_for_test(
            r1=materials.r1,
            anti_replay_seed=materials.anti_replay_seed,
            sk=materials.sk,
            content_key=content_key,
            content_iv=content_iv,
        )
        message = ckc_mod.parse_ckc(blob)
        result = ckc_mod.unwrap_ckc(
            message,
            r1=materials.r1,
            anti_replay_seed=materials.anti_replay_seed,
            sk=materials.sk,
        )
        self.assertEqual(result.key, content_key)
        self.assertEqual(result.iv, content_iv)
        self.assertEqual(result.r1, materials.r1)

    def test_ckc_from_other_session_fails_closed(self) -> None:
        spc_path = fixture('spc_gen', '6833400794.spc')
        spck_path = fixture('spc_gen', 'spck.txt')
        if spc_path is None or spck_path is None:
            self.skipTest('SPC fixture not configured (HIRO_FIXTURES)')
        materials = spc_mod._parse_with_materials(
            spc_path.read_bytes(), bytes.fromhex(spck_path.read_text().strip())
        )
        foreign = build_ckc_for_test(
            r1=bytes(44),
            anti_replay_seed=bytes(16),
            sk=bytes(16),
            content_key=bytes(16),
            content_iv=bytes(16),
        )
        with self.assertRaises(ckc_mod.CkcError):
            ckc_mod.unwrap_ckc(
                ckc_mod.parse_ckc(foreign),
                r1=materials.r1,
                anti_replay_seed=materials.anti_replay_seed,
                sk=materials.sk,
            )
