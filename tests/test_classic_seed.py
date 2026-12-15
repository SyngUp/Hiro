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


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
