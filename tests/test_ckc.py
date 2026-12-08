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


def _pack_slab_for_test(tag: int, value: bytes) -> bytes:
    import struct
    total = ((len(value) + 15) // 16) * 16 if value else 16
    pad = bytes(total - len(value))
    return struct.pack('>QII', tag, total, len(value)) + value + pad


def _build_extended_ckc_for_test(
    *,
    r1: bytes,
    anti_replay_seed: bytes,
    content_iv: bytes,
    wrapped_key: bytes,
    hdcp_val: int,
    sec_level: int = ckc_mod.SECURITY_LEVEL_BASELINE,
    session_key_ver: int = ckc_mod.SESSION_KEY_GENERIC,
    extended_blob: bytes | None = None,
) -> bytes:
    import struct
    from hiro.crypto import be32, cbc_encrypt

    ext_blob = extended_blob if extended_blob is not None else bytes(range(256)) + bytes(range(192))
    ext_header = struct.pack('>II', 1, 0xEEAF6EA4) + b'\x00' * 4 + bytes(range(20))
    ext_ck_val = struct.pack('>II', 0x20, len(ext_blob)) + content_iv + wrapped_key + ext_header + ext_blob
    sk_ver_val = struct.pack('>IIQ', 1, 0, session_key_ver)
    hdcp_bytes = struct.pack('>QQ', hdcp_val, 0)
    sec_bytes = struct.pack('>IIQ', 1, 0, sec_level)
    plain = (
        _pack_slab_for_test(ckc_mod.TAG_R1, r1)
        + _pack_slab_for_test(ckc_mod.TAG_EXTENDED_CK, ext_ck_val)
        + _pack_slab_for_test(ckc_mod.TAG_SESSION_KEY_VERSION_USED, sk_ver_val)
        + _pack_slab_for_test(ckc_mod.TAG_HDCP, hdcp_bytes)
        + _pack_slab_for_test(ckc_mod.TAG_SECURITY_LEVEL_REQUIRED, sec_bytes)
    )
    iv = bytes(range(16, 32))
    wrap_key = ckc_mod.ckc_wrap_key(r1, anti_replay_seed)
    ciphertext = cbc_encrypt(wrap_key, iv, plain)
    return be32(1) + be32(0x00003611) + iv + be32(len(ciphertext)) + ciphertext


class ExtendedCkcTests(unittest.TestCase):
    def setUp(self) -> None:
        self.r1 = bytes(range(44))
        self.seed = bytes(range(16))
        self.sk = bytes(range(16, 32))

    def test_parse_session_key_version_generic_and_video(self) -> None:
        import struct
        gen = ckc_mod.parse_session_key_version(struct.pack('>IIQ', 1, 0, ckc_mod.SESSION_KEY_GENERIC))
        self.assertEqual(gen.version, 1)
        self.assertEqual(gen.kind, 'generic')
        vid = ckc_mod.parse_session_key_version(struct.pack('>IIQ', 1, 0, ckc_mod.SESSION_KEY_VIDEO))
        self.assertEqual(vid.kind, 'video')
        with self.assertRaises(CkcError):
            ckc_mod.parse_session_key_version(b'short')

    def test_parse_c0_and_c1_extended_ckc_samples_offline(self) -> None:
        # Structural samples matching live c0 (480p, HDCP none) and c1 (1080p, HDCP type-0) responses
        c0_iv = bytes.fromhex('3ae4f55995491e7afed41100600534a6')
        c1_iv = bytes.fromhex('2cbb75542c8edb8dd4fb64a198394825')
        for label, iv, hdcp_val, hdcp_name in (
            ('c0', c0_iv, ckc_mod.HDCP_NOT_REQUIRED, 'none'),
            ('c1', c1_iv, ckc_mod.HDCP_TYPE_0, 'type-0'),
        ):
            with self.subTest(variant=label):
                blob = _build_extended_ckc_for_test(
                    r1=self.r1,
                    anti_replay_seed=self.seed,
                    content_iv=iv,
                    wrapped_key=bytes(range(16)),
                    hdcp_val=hdcp_val,
                )
                msg = ckc_mod.parse_ckc(blob)
                ext, meta, slabs = ckc_mod.unwrap_ckc_extended(
                    msg, r1=self.r1, anti_replay_seed=self.seed
                )
                self.assertEqual(ext.primary_len, 0x20)
                self.assertEqual(ext.extended_len, 0x1C0)
                self.assertEqual(ext.content_iv, iv)
                self.assertEqual(ext.header_version, 1)
                self.assertEqual(ext.header_magic, 0xEEAF6EA4)
                self.assertEqual(len(ext.extended_blob), 448)
                self.assertEqual(meta.key_format_tag, ckc_mod.TAG_EXTENDED_CK)
                self.assertIsNotNone(meta.session_key_version)
                assert meta.session_key_version is not None
                self.assertEqual(meta.session_key_version.kind, 'generic')
                self.assertEqual(meta.hdcp_level, hdcp_name)
                self.assertEqual(meta.security_level_required, 'baseline')
                self.assertEqual(len(slabs), 5)

                with self.assertRaises(CkcError) as ctx:
                    ckc_mod.unwrap_ckc(msg, r1=self.r1, anti_replay_seed=self.seed, sk=self.sk)
                self.assertIn('0x657f8b8da628ef83', str(ctx.exception))
                self.assertEqual(ctx.exception.detail.get('hdcp_level'), hdcp_name)
                self.assertEqual(ctx.exception.detail.get('content_iv_hex'), iv.hex())

    def test_parse_extended_ck_rejects_malformed_lengths(self) -> None:
        import struct
        with self.assertRaises(CkcError):
            ckc_mod.parse_extended_ck(b'\x00' * 16)
        bad_primary = struct.pack('>II', 0x10, 0x1C0) + b'\x00' * 512
        with self.assertRaises(CkcError):
            ckc_mod.parse_extended_ck(bad_primary)
        bad_len = struct.pack('>II', 0x20, 0x1C0) + b'\x00' * 100
        with self.assertRaises(CkcError):
            ckc_mod.parse_extended_ck(bad_len)
