"""Unit tests for Classic account seed metadata parsing and binding."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from hiro import classic, classic_seed
from hiro.errors import MediaError
from tests.helpers import make_device_state_doc, make_sids_blob

_UID_VIDEO = 0x1122334455
_UID_AUDIO = 0x0A0B0C0D0E
_KEY_ID = 0x01020304


def _der_tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = bytes([0x81, n])
    else:
        ln = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + ln + body


def _make_pkcs7_sinf2(
    *,
    fourcc: bytes = b"avc1",
    user_id_bytes: bytes = _UID_VIDEO.to_bytes(5, "big"),
    iv16: bytes = bytes(range(16)),
    track_type: int = 0x25,
    key_id: int = _KEY_ID,
    sinf_iv: bytes = bytes(16),
    sinf_body: bytes = bytes(320),
    trailing_extra: bytes = b"",
) -> bytes:
    meta_seq = _der_tlv(
        0x30,
        _der_tlv(0x02, fourcc)
        + _der_tlv(0x02, user_id_bytes)
        + _der_tlv(0x0C, b"user@example.com")
        + _der_tlv(0x31, b"")
        + _der_tlv(0x04, iv16),
    )
    meta_entry = _der_tlv(0x30, _der_tlv(0x02, b"\x01") + _der_tlv(0x02, b"\x01") + _der_tlv(0x04, meta_seq))
    key_block = (
        track_type.to_bytes(4, "big")
        + b"\x00\x00\x00\x00"
        + key_id.to_bytes(4, "big")
        + sinf_iv
        + sinf_body
    )
    key_entry = _der_tlv(0x30, _der_tlv(0x02, b"\x0a") + _der_tlv(0x02, b"\x01") + _der_tlv(0x04, key_block))
    inner_set = _der_tlv(0x31, meta_entry + key_entry)
    encap = _der_tlv(
        0x30,
        _der_tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01")
        + _der_tlv(0xA0, _der_tlv(0x04, inner_set)),
    )
    signed_data = _der_tlv(0x30, _der_tlv(0x02, b"\x01") + encap + trailing_extra)
    content_info = _der_tlv(
        0x30,
        _der_tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02")
        + _der_tlv(0xA0, signed_data),
    )
    uuid_hdr = (len(content_info) + 24).to_bytes(4, "big") + b"UUID" + bytes(16)
    return uuid_hdr + content_info


def _sinf2_with_metadata(key_id: int, user_id: int, fourcc: bytes = b"avc1") -> bytes:
    block = (
        b"\x04\x82\x01\x5c"
        + b"\x00\x00\x00\x25\x00\x00\x00\x00"
        + key_id.to_bytes(4, "big")
        + bytes(32)
        + fourcc + b"\x02\x05" + user_id.to_bytes(5, "big")
    )
    return b"\x00" * 16 + block + bytes(400)


def _write_state(
    state_dir: Path,
    *,
    sids: bytes | None = None,
    device: dict | None = None,
    seed: bytes | None = None,
) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    if sids is not None:
        (state_dir / "IC-Info.sids").write_bytes(sids)
    if device is not None:
        (state_dir / "device.json").write_text(json.dumps(device), encoding="utf-8")
    if seed is not None:
        (state_dir / "media_d80.bin").write_bytes(seed)
    return state_dir


class Sinf2MetadataTests(unittest.TestCase):
    def test_extracts_key_id_and_user_id_across_codecs_and_pkcs7(self) -> None:
        mask = classic_seed._DESCRIPTOR_META_MASK
        for fourcc, tt, uid_bytes, uid_int in (
            (b"avc1", 0x25, _UID_VIDEO.to_bytes(5, "big"), _UID_VIDEO),
            (b"mp4a", 0x24, _UID_AUDIO.to_bytes(5, "big"), _UID_AUDIO),
            (b"c608", 0x23, _UID_VIDEO.to_bytes(5, "big"), _UID_VIDEO),
            (b"tx3g", 0x23, b"\x00\x85\x12\x34\x56\x78", 0x8512345678),
        ):
            with self.subTest(fourcc=fourcc):
                blob = _make_pkcs7_sinf2(
                    fourcc=fourcc,
                    user_id_bytes=uid_bytes,
                    track_type=tt,
                    key_id=0x05000006,
                )
                meta10, meta18 = classic_seed.parse_sinf2_metadata(blob)
                self.assertEqual(meta10, 0x05000006 ^ mask)
                self.assertEqual(meta18, uid_int ^ mask)

    def test_fallback_extracts_c608_and_rejects_missing_or_ambiguous(self) -> None:
        mask = classic_seed._DESCRIPTOR_META_MASK
        blob_cc = _sinf2_with_metadata(_KEY_ID, _UID_VIDEO, fourcc=b"c608")
        meta10, meta18 = classic_seed.parse_sinf2_metadata(blob_cc)
        self.assertEqual(meta10, _KEY_ID ^ mask)
        self.assertEqual(meta18, _UID_VIDEO ^ mask)
        with self.assertRaises(ValueError):
            classic_seed.parse_sinf2_metadata(b"\x04\x82\x01\x5c" + bytes(20))
        blob = _sinf2_with_metadata(_KEY_ID, _UID_VIDEO)
        duplicate = blob + b"mp4a\x02\x05" + _UID_AUDIO.to_bytes(5, "big")
        with self.assertRaises(ValueError):
            classic_seed.parse_sinf2_metadata(duplicate)

    def test_pkcs7_missing_iv_does_not_fall_back_to_raw_marker_scan(self) -> None:
        blob = _make_pkcs7_sinf2(
            iv16=b"",
            sinf_body=b"\x04\x10" + b"X" * 318,
        )
        is_pkcs7, _fourcc, _uid, der_iv = classic._parse_sinf2_der_metadata(blob)
        self.assertTrue(is_pkcs7)
        self.assertIsNone(der_iv)
        with self.assertRaises(MediaError):
            classic.iv_from_sinf2(blob)


class AccountMaterialTests(unittest.TestCase):
    def tearDown(self) -> None:
        classic_seed.clear_account_material()
        classic.reset_media_d80()

    def test_binding_validation_and_resolution_cache(self) -> None:
        sids = make_sids_blob(b"sids-material")
        aid = "0123456789abcdef"
        mid = bytes(range(60))
        sinf2 = _sinf2_with_metadata(_KEY_ID, _UID_VIDEO)
        classic_seed.set_account_material(sids, aid, mid)
        self.assertTrue(classic_seed.account_material_bound())
        with mock.patch.object(classic_seed, "derive_seed_for_sinf2", return_value=b"S" * 384) as derive:
            self.assertEqual(classic_seed.resolve_seed_for_sinf2(sinf2), b"S" * 384)
            self.assertEqual(classic_seed.resolve_seed_for_sinf2(sinf2), b"S" * 384)
            self.assertEqual(derive.call_count, 1)
        with self.assertRaises(ValueError):
            classic_seed.set_account_material(sids, aid, bytes(59))
        with self.assertRaises(ValueError):
            classic_seed.set_account_material(b"invalid-sids", aid, mid)
        classic_seed.clear_account_material()
        self.assertIsNone(classic_seed.resolve_seed_for_sinf2(sinf2))

    def test_classic_uses_bound_account_seed_for_video_and_subtitle_vms(self) -> None:
        sinf2 = _sinf2_with_metadata(_KEY_ID, _UID_VIDEO)
        classic_seed.set_account_material(make_sids_blob(b"account-seed"), "0123456789abcdef", bytes(60))
        captured: dict[str, object] = {}

        def _fake_run(sinf_iv, sinf_body, *, max_steps=2_000_000, seed=None):
            captured["seed"] = seed
            return bytes(320), 1

        with mock.patch.object(classic, "_run_video_vm", side_effect=_fake_run), \
             mock.patch.object(classic, "iv_from_sinf2", return_value=bytes(16)), \
             mock.patch.object(classic, "parse_video_sinf2", return_value=(bytes(16), bytes(320))), \
             mock.patch.object(classic, "_d98_to_k0", return_value=b"K" * 16), \
             mock.patch.object(classic_seed, "resolve_seed_for_sinf2", return_value=b"\x5a" * 384):
            key, iv, _steps = classic.derive_video_key_iv(sinf2)
            self.assertEqual(captured.get("seed"), b"\x5a" * 384)
            self.assertEqual(key, b"K" * 16)
            self.assertEqual(iv, bytes(16))

        sub_sinf2 = _make_pkcs7_sinf2(fourcc=b"c608", track_type=0x23, key_id=_KEY_ID)
        seen_slot: list[bytes] = []

        def _fake_text_vm(machine, *, entry, max_steps):
            seen_slot.append(bytes(machine.slots["d80"][:512]))
            for i in range(88):
                machine.rk[i] = i
            return entry, 1

        with mock.patch.object(classic, "_get_text_runtime", return_value=((0,) * classic._TEXT_VREG_LEN, (), _fake_text_vm)), \
             mock.patch.object(classic, "_decode_text_rk88", return_value=b"T" * 16), \
             mock.patch.object(classic_seed, "resolve_seed_for_sinf2", return_value=b"\x7c" * 384):
            tkey, tiv, _tsteps = classic.derive_text_key_iv(sub_sinf2)
            self.assertEqual(tkey, b"T" * 16)
            self.assertEqual(tiv, bytes(range(16)))
            expected = bytearray(512)
            classic._fill_audio_d80_slot(expected, b"\x7c" * 384)
            self.assertEqual(seen_slot[0], bytes(expected))

    def test_seed_context_isolation_and_concurrent_cache(self) -> None:
        sinf2 = _sinf2_with_metadata(_KEY_ID, _UID_VIDEO)
        mid_a = bytes(range(60))
        mid_b = bytes((i * 3) & 0xFF for i in range(60))
        ctx_a = classic_seed.ClassicSeedContext(
            account_material=(make_sids_blob(b"account-a"), "aid-a", mid_a)
        )
        ctx_b = classic_seed.ClassicSeedContext(
            account_material=(make_sids_blob(b"account-b"), "aid-b", mid_b)
        )
        barrier = threading.Barrier(2)
        derived_args: list[tuple[bytes, str, bytes]] = []

        def fake_derive(sids, aid, mid, sinf2_bytes):
            derived_args.append((sids, aid, mid))
            barrier.wait(timeout=5)
            return aid.encode()[-1:] * 384

        outputs: dict[str, bytes | None] = {}
        with mock.patch.object(classic_seed, "derive_seed_for_sinf2", side_effect=fake_derive) as derive:
            def _run(name: str, ctx: classic_seed.ClassicSeedContext) -> None:
                outputs[name] = ctx.resolve_seed(sinf2)

            t_a = threading.Thread(target=_run, args=("a", ctx_a))
            t_b = threading.Thread(target=_run, args=("b", ctx_b))
            t_a.start()
            t_b.start()
            t_a.join(timeout=10)
            t_b.join(timeout=10)
            self.assertFalse(t_a.is_alive())
            self.assertFalse(t_b.is_alive())
            self.assertEqual(outputs, {"a": b"a" * 384, "b": b"b" * 384})
            # Each context caches independently and never shares another account's seed.
            self.assertEqual(ctx_a.resolve_seed(sinf2), b"a" * 384)
            self.assertEqual(ctx_b.resolve_seed(sinf2), b"b" * 384)
            self.assertEqual(derive.call_count, 2)

            fallback_ctx = classic_seed.ClassicSeedContext(fallback_seed=b"\x55" * 384)
            self.assertEqual(fallback_ctx.resolve_seed(sinf2), b"\x55" * 384)
            self.assertEqual(derive.call_count, 2)
            with self.assertRaises(MediaError):
                classic._resolve_media_seed(sinf2, seed_context=classic_seed.ClassicSeedContext())

    def test_runtime_instances_keep_independent_account_state(self) -> None:
        from hiro.runtime import Runtime

        with tempfile.TemporaryDirectory() as tmp:
            mid_a = bytes(range(60))
            mid_b = bytes((255 - i) for i in range(60))
            sids_a = make_sids_blob(b"account-a")
            sids_b = make_sids_blob(b"account-b")
            seed_a = b"\x33" * 384
            seed_b = b"\x44" * 384
            state_a = _write_state(
                Path(tmp) / "a", sids=sids_a,
                device=make_device_state_doc(mid_a, android_id="aaaaaaaaaaaaaaaa"),
                seed=seed_a,
            )
            state_b = _write_state(
                Path(tmp) / "b", sids=sids_b,
                device=make_device_state_doc(mid_b, android_id="bbbbbbbbbbbbbbbb"),
                seed=seed_b,
            )
            state_c = Path(tmp) / "c"
            state_c.mkdir()

            rt_a = Runtime.create(state_a, clock=lambda: 1_700_000_000.0)
            ctx_a = rt_a.classic_seed_ctx
            self.assertTrue(ctx_a.has_account_material)
            self.assertEqual(ctx_a.account_material, (sids_a, "aaaaaaaaaaaaaaaa", mid_a))
            self.assertEqual(ctx_a.fallback_seed, seed_a)
            self.assertFalse(classic_seed.account_material_bound())
            self.assertIsNone(classic.media_d80())

            rt_b = Runtime.create(state_b, clock=lambda: 1_700_000_000.0)
            rt_c = Runtime.create(state_c, clock=lambda: 1_700_000_000.0)
            ctx_b = rt_b.classic_seed_ctx
            ctx_c = rt_c.classic_seed_ctx
            self.assertEqual(ctx_b.account_material, (sids_b, "bbbbbbbbbbbbbbbb", mid_b))
            self.assertEqual(ctx_b.fallback_seed, seed_b)
            self.assertFalse(ctx_c.has_account_material)
            self.assertIsNone(ctx_c.fallback_seed)
            # Earlier instances remain intact after B and C are created (A -> B -> A).
            self.assertEqual(ctx_a.account_material, (sids_a, "aaaaaaaaaaaaaaaa", mid_a))
            self.assertEqual(ctx_a.fallback_seed, seed_a)
            sinf2 = _sinf2_with_metadata(_KEY_ID, _UID_VIDEO)
            with mock.patch.object(
                classic_seed, "derive_seed_for_sinf2",
                side_effect=lambda _sids, aid, _mid, _sinf2: aid.encode()[-1:] * 384,
            ) as derive:
                self.assertEqual(ctx_a.resolve_seed(sinf2), b"a" * 384)
                self.assertEqual(ctx_b.resolve_seed(sinf2), b"b" * 384)
                self.assertIsNone(ctx_c.resolve_seed(sinf2))
                self.assertEqual(derive.call_count, 2)

    def test_runtime_ignores_corrupt_account_inputs(self) -> None:
        from hiro.runtime import Runtime

        mid = bytes(range(60))
        cases = (
            (b"x", "{}"),
            (b"x", json.dumps(make_device_state_doc(mid))),
            (make_sids_blob(), "{not json"),
            (make_sids_blob(), json.dumps({"android_id": "0123456789abcdef"})),
        )
        with tempfile.TemporaryDirectory() as tmp:
            for index, (sids, device_text) in enumerate(cases):
                with self.subTest(case=index):
                    state = Path(tmp) / f"state-{index}"
                    state.mkdir()
                    (state / "IC-Info.sids").write_bytes(sids)
                    (state / "device.json").write_text(device_text, encoding="utf-8")
                    rt = Runtime.create(state, clock=lambda: 1_700_000_000.0)
                    self.assertFalse(rt.classic_seed_ctx.has_account_material)
                    self.assertIsNone(rt.classic_seed_ctx.fallback_seed)

    def test_classic_sids_has_no_ir_and_cli_state_binds_sids(self) -> None:
        from hiro import classic_sids, cli

        ir_path = (
            Path(classic_sids.__file__).resolve().parent
            / "data"
            / "classic_sids_ir.xz"
        )
        self.assertFalse(ir_path.exists())
        with tempfile.TemporaryDirectory() as tmp:
            mid = bytes(range(60))
            state = _write_state(
                Path(tmp) / "state",
                sids=make_sids_blob(b"cli-sids"),
                device=make_device_state_doc(mid),
            )
            sinf_file = Path(tmp) / "sub.der"
            sinf_file.write_bytes(_make_pkcs7_sinf2(fourcc=b"c608", track_type=0x23))
            captured: list[object] = []

            def fake_derive(sinf2, track="audio", *, seed_context=None):
                captured.append(seed_context)
                return (b"K" * 16, b"I" * 16, 1)

            with mock.patch.object(classic, "derive_track_key_iv", side_effect=fake_derive):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = cli.main([
                        "classic", "derive", "--sinf2", str(sinf_file),
                        "--track", "subtitle", "--state", str(state),
                    ])
            self.assertEqual(rc, 0)
            self.assertEqual(len(captured), 1)
            ctx = captured[0]
            self.assertIsInstance(ctx, classic_seed.ClassicSeedContext)
            self.assertTrue(ctx.has_account_material)
            self.assertEqual(ctx.account_material[1], "0123456789abcdef")
            self.assertEqual(ctx.account_material[2], mid)
            self.assertFalse(classic_seed.account_material_bound())

            # Corrupt dynamic account inputs in --state must be a visible error, not ignored.
            bad_state = Path(tmp) / "bad-state"
            bad_state.mkdir()
            (bad_state / "IC-Info.sids").write_bytes(b"x")
            (bad_state / "device.json").write_text("{}", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                bad_rc = cli.main([
                    "classic", "derive", "--sinf2", str(sinf_file),
                    "--track", "subtitle", "--state", str(bad_state),
                ])
            self.assertNotEqual(bad_rc, 0)


class ClassicSeedExpandTests(unittest.TestCase):
    def test_lifted_derive_seed_matches_golden_vectors_and_removes_ir(self) -> None:
        import hashlib
        from hiro import classic_seed_expand

        ir_path = Path(classic_seed_expand.__file__).resolve().parent / "data" / "classic_expand_ir.xz"
        self.assertFalse(ir_path.exists())

        out_zeros = classic_seed_expand.derive_seed(bytes(16), bytes(384), bytes(60), 0, 0)
        self.assertEqual(len(out_zeros), 384)
        self.assertEqual(
            hashlib.sha256(out_zeros).hexdigest(),
            "6eac89a7502a3217cbf0ab16c4219f1e298eb86b064040c405f50756817dbde7",
        )
        # Timestamp does not affect the deterministic 384-byte seed output.
        self.assertEqual(
            classic_seed_expand.derive_seed(
                bytes(16), bytes(384), bytes(60), 0, 0, timestamp=0x123456789ABCDEF0
            ),
            out_zeros,
        )

        mask = classic_seed._DESCRIPTOR_META_MASK
        out_ramp = classic_seed_expand.derive_seed(
            bytes(range(16)),
            bytes(i & 0xFF for i in range(384)),
            bytes(range(60)),
            0x01020304 ^ mask,
            0x1122334455 ^ mask,
        )
        self.assertEqual(
            hashlib.sha256(out_ramp).hexdigest(),
            "c461ed1ccd5d6f87fb73c15149d7b1b907f5df25443f7304a1ef666d057a680e",
        )

    def test_lifted_derive_seed_validates_input_types_and_lengths(self) -> None:
        from hiro import classic_seed_expand

        with self.assertRaises(ValueError):
            classic_seed_expand.derive_seed(bytes(15), bytes(384), bytes(60), 0, 0)
        with self.assertRaises(ValueError):
            classic_seed_expand.derive_seed(bytes(16), bytes(383), bytes(60), 0, 0)
        with self.assertRaises(ValueError):
            classic_seed_expand.derive_seed(bytes(16), bytes(384), bytes(59), 0, 0)
        with self.assertRaises(TypeError):
            classic_seed_expand.derive_seed("bad", bytes(384), bytes(60), 0, 0)  # type: ignore[arg-type]


class ClassicSidsLiftedStagesTests(unittest.TestCase):
    def test_lifted_device_source_and_kdf_match_golden_vectors(self) -> None:
        import hashlib
        from hiro import classic_sids

        s1_16 = classic_sids._device_source("0123456789abcdef")
        s1_16_up = classic_sids._device_source("0123456789ABCDEF")
        s1_40 = classic_sids._device_source("0123456789abcdef0123456789abcdef01234567")
        self.assertEqual(s1_16.hex(), "7fbe646bcd4d162291e240cfa89313660770")
        self.assertEqual(s1_16_up.hex(), "ba69c18be26274b3482cb3009b401b781627")
        self.assertEqual(s1_40.hex(), "11637e2f552955e633224703a4258b20ae8a")
        for bad in ("", "0123456789abcde", "0123456789abcdeg"):
            with self.assertRaises(ValueError):
                classic_sids._device_source(bad)

        salt = bytes(range(1, 9))
        h1 = classic_sids._compute_h1(salt, s1_16)
        self.assertEqual(
            classic_sids._derive_hmac_key_from_h1(h1).hex(),
            "797e6892525a2496274912fdd4c66ffc",
        )
        self.assertEqual(
            classic_sids._derive_hmac_key(salt, s1_16).hex(),
            "797e6892525a2496274912fdd4c66ffc",
        )
        pt = classic_sids._decrypt_sids_plaintext(bytes(range(32)), h1)
        self.assertEqual(
            hashlib.sha256(pt).hexdigest(),
            "6302eb0237f47299afd93de480726ff66ebe8cde43b2e981824a7c3aa126afbd",
        )

    def test_pure_python_sids_end_to_end_records_and_h3(self) -> None:
        import hmac as hmac_mod
        from hiro import classic_sids, crypto

        android_id = "0123456789abcdef"
        salt = b"\x11\x22\x33\x44"
        stride = 18
        src18 = classic_sids._device_source(android_id)
        ks = classic_sids._derive_parser_keystream(src18, salt, stride)
        ks_len = len(ks)
        div_ks = ks_len - 5
        m32 = 0xFFFFFFFF

        def ks_u32(offset: int) -> int:
            p = offset % div_ks
            return int.from_bytes(ks[p : p + 4], "big")

        def hdr_size(pos: int) -> int:
            return (
                (4 + (ks[pos % ks_len] % 5))
                + (ks[(0x137 * pos) % ks_len] % 13)
                + 8
                + ((ks[(0xD3 * pos) % ks_len] ^ 0x77) % 13)
            )

        def enc_tlv(pos: int, tag_id: int, body: bytes) -> bytes:
            tag_len = 4 + (ks[pos % ks_len] % 5)
            pad2 = ks[(0x137 * pos) % ks_len] % 13
            pad3 = (ks[(0xD3 * pos) % ks_len] ^ 0x77) % 13
            toff = tag_id + stride * (pos % (10 * stride))
            mul_k = ks_u32(0x14) | 1
            raw_len = (((len(body) ^ ks_u32(0x1BBC)) * mul_k) + ks_u32(0x226)) & m32
            hdr8 = bytearray(b"\x00\x00\x00\x00" + raw_len.to_bytes(4, "big"))
            for k in range(16):
                a = ks[(k + 17) % ks_len] & 7
                b = ks[(2 * k + 15) % ks_len] & 7
                if a != b:
                    hdr8[a], hdr8[b] = hdr8[b], hdr8[a]
            return ks[toff : toff + tag_len] + bytes(pad2) + bytes(hdr8) + bytes(pad3) + body

        def enc_affine(plain: bytes) -> bytes:
            return bytes(((plain[i] * (2 * i + 1)) + i) & 0xFF for i in range(len(plain)))

        def enc_rec_id(pos_body: int, rec_id: int) -> bytes:
            mul_id = ks_u32(0x11E3) | 1
            add_id = (ks_u32(0x2746) * ((2 * pos_body + 1) & m32)) & m32
            xor_id = ks_u32(0x193D)
            hi, lo = (rec_id >> 32) & m32, rec_id & m32
            hi_in = (((hi ^ add_id) * mul_id) + xor_id) & m32
            lo_in = (((lo ^ xor_id) * mul_id) + add_id) & m32
            return hi_in.to_bytes(4, "big") + lo_in.to_bytes(4, "big")

        def build_snapshot(spec: list[tuple[int | None, tuple[bytes, bytes] | None]]) -> bytes:
            pt_base = 4 + len(salt) + 1
            pad0 = ks[0] % 35
            pos = pt_base + 12 + pad0
            mul_c = ks_u32(0x0C) | 1
            add_c = ks_u32(0x14A)
            xor_c = ks_u32(0x9FC)
            tlvs = bytearray()
            for rid, fields in spec:
                p = pos + hdr_size(pos)
                rparts = bytearray()
                if rid is not None:
                    t1 = enc_tlv(p, 1, enc_rec_id(p + hdr_size(p), rid))
                    rparts += t1
                    p += len(t1)
                if fields is not None:
                    x16_raw, c384_raw = fields
                    dp = p + hdr_size(p)
                    clen_raw = (((384 ^ xor_c) * mul_c) + add_c) & m32
                    t12 = enc_tlv(dp, 12, clen_raw.to_bytes(4, "big") + enc_affine(c384_raw))
                    dp += len(t12)
                    t13 = enc_tlv(dp, 13, enc_affine(x16_raw))
                    td = enc_tlv(p, 2, t12 + t13)
                    rparts += td
                    p += len(td)
                rec = enc_tlv(pos, 0, bytes(rparts))
                tlvs += rec
                pos += len(rec)
            raw = bytearray(
                bytes.fromhex("8a817f1c831a2b65")
                + stride.to_bytes(4, "big")
                + bytes(pad0)
                + tlvs
            )
            pad_byte = 16 - (len(raw) % 16)
            raw += bytes(pad_byte)
            h1 = classic_sids._compute_h1(salt, src18)
            h1_pre = bytes(a ^ b for a, b in zip(h1, classic_sids.PRE_CIPHER_XOR))
            k_aes = crypto.ecb_encrypt(classic_sids._S3_K_ENC1, h1_pre)
            ct = crypto.cbc_encrypt(k_aes, classic_sids._S3_CBC_IV, bytes(raw))
            body = b"\x00\x0a\x00\x02" + bytes([len(salt) + 1]) + salt + ct + bytes([pad_byte])
            mac = hmac_mod.digest(classic_sids._derive_hmac_key_from_h1(h1), body, "sha1")
            return body + mac

        x16_a = bytes(range(16))
        c384_a = bytes((i * 7 + 3) & 0xFF for i in range(384))
        x16_b = bytes(range(16, 32))
        c384_b = bytes((i * 11 + 5) & 0xFF for i in range(384))

        # Single-record snapshot round-trip.
        sids_1 = build_snapshot([(101, (x16_a, c384_a))])
        self.assertEqual(
            classic_sids.derive_account_fields(sids_1, android_id),
            (classic_sids.encode(x16_a), c384_a),
        )
        self.assertEqual(
            classic_sids.derive_x16(sids_1, b"", android_id),
            classic_sids.encode(x16_a),
        )

        # Two-record full h3: prepended in reverse wire order; record2 is index 1.
        h3_full = build_snapshot([(101, (x16_a, c384_a)), (202, (x16_b, c384_b))])
        self.assertEqual(
            classic_sids.derive_account_records(h3_full, android_id),
            [[(classic_sids.encode(x16_b), c384_b)], [(classic_sids.encode(x16_a), c384_a)]],
        )
        self.assertEqual(
            classic_sids.derive_h3_account_fields(h3_full, android_id),
            (classic_sids.encode(x16_a), c384_a),
        )

        # Two-record partial h3 where record2 (index 1, first on wire) is empty -> None.
        h3_partial = build_snapshot([(101, None), (202, (x16_b, c384_b))])
        self.assertIsNone(classic_sids.derive_h3_account_fields(h3_partial, android_id))

        # Duplicate record ID across different offsets is deduplicated.
        sids_dup = build_snapshot([(101, (x16_a, c384_a)), (101, (x16_b, c384_b))])
        self.assertEqual(
            classic_sids.derive_account_records(sids_dup, android_id),
            [[(classic_sids.encode(x16_a), c384_a)]],
        )

    def test_sids_auth_failure_rejected(self) -> None:
        from hiro import classic_sids

        sids = (
            b"\x00\x0a\x00\x02"
            + bytes([5])
            + b"\x11\x22\x33\x44"
            + bytes(32)
            + bytes([1])
            + bytes(20)
        )
        with self.assertRaisesRegex(ValueError, "authentication failed"):
            classic_sids.derive_account_records(sids, "0123456789abcdef")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
