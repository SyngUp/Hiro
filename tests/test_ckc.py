import unittest

from hiro import ckc as ckc_mod
from hiro.errors import CkcError
from tests._fixtures_ckc import build_ckc_for_test
from tests.helpers import fixture


class CkcRoundTripTests(unittest.TestCase):
    def setUp(self) -> None:
        self.r1 = bytes(range(44))
        self.seed = bytes(range(16))
        self.sk = bytes(range(16, 32))
        self.content_key = bytes(range(32, 48))
        self.content_iv = bytes(range(48, 64))

    def test_round_trip_recovers_key_and_iv(self) -> None:
        blob = build_ckc_for_test(
            r1=self.r1, anti_replay_seed=self.seed, sk=self.sk,
            content_key=self.content_key, content_iv=self.content_iv,
        )
        message = ckc_mod.parse_ckc(blob)
        self.assertEqual(message.version, 1)
        result = ckc_mod.unwrap_ckc(message, r1=self.r1, anti_replay_seed=self.seed, sk=self.sk)
        self.assertEqual(result.key, self.content_key)
        self.assertEqual(result.iv, self.content_iv)

    def test_wrong_session_key_yields_garbage_not_exception(self) -> None:
        blob = build_ckc_for_test(
            r1=self.r1, anti_replay_seed=self.seed, sk=self.sk,
            content_key=self.content_key, content_iv=self.content_iv,
        )
        message = ckc_mod.parse_ckc(blob)
        wrong = ckc_mod.unwrap_ckc(message, r1=self.r1, anti_replay_seed=self.seed, sk=b'\x00' * 16)
        self.assertNotEqual(wrong.key, self.content_key)
        self.assertEqual(wrong.iv, self.content_iv)

    def test_wrong_r1_is_detected(self) -> None:
        blob = build_ckc_for_test(
            r1=self.r1, anti_replay_seed=self.seed, sk=self.sk,
            content_key=self.content_key, content_iv=self.content_iv,
        )
        message = ckc_mod.parse_ckc(blob)
        with self.assertRaises(CkcError):
            ckc_mod.unwrap_ckc(message, r1=bytes(44), anti_replay_seed=self.seed, sk=self.sk)

    def test_truncated_container_rejected(self) -> None:
        blob = build_ckc_for_test(
            r1=self.r1, anti_replay_seed=self.seed, sk=self.sk,
            content_key=self.content_key, content_iv=self.content_iv,
        )
        with self.assertRaises(CkcError):
            ckc_mod.parse_ckc(blob[:-1])


class RealFixtureTests(unittest.TestCase):
    def test_real_ckc_parses(self) -> None:
        path = fixture('ckc', 'fps_ckc.bin')
        if path is None:
            self.skipTest('real CKC fixture not configured (HIRO_FIXTURES)')
        message = ckc_mod.parse_ckc(path.read_bytes())
        self.assertEqual(message.version, 1)
        self.assertEqual(message.payload_len % 16, 0)

    def test_real_spc_materials(self) -> None:
        spc_path = fixture('spc_gen', '6833400794.spc')
        spck_path = fixture('spc_gen', 'spck.txt')
        if spc_path is None or spck_path is None:
            self.skipTest('SPC fixture not configured (HIRO_FIXTURES)')
        from hiro.spc import _parse_with_materials
        materials = _parse_with_materials(spc_path.read_bytes(), bytes.fromhex(spck_path.read_text().strip()))
        self.assertEqual(materials.dask.hex(), '3694d028bb477bffdf56e94d9dcf2bc2')
        self.assertEqual(materials.r2.hex(), '7b25de7aa6d71e7583dc1b90b3de6c642c0e4a7b74')
        self.assertEqual(materials.r1_integrity.hex(), 'ef174732cf46c9a1a1d2cc8c8eb670c1')
        self.assertEqual(len(materials.r1), 44)
        self.assertTrue(materials.asset_id.startswith('skd://'))
