"""Offline unit and integration tests for Classic sinf2 VM, non-fragmented MP4 decryption, and MV dual-track pipeline."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hiro import classic, cli
from hiro.errors import ConfigError, MediaError, PlaylistError
from hiro.media import (
    TrackMetadata,
    decrypt_classic_mp4,
    list_classic_track_handlers,
    list_classic_track_samples,
)
from tests._fixtures_mp4 import build_classic_mp4, is_faststart, read_mp4_metadata
from hiro.media_pipeline import (
    download_and_decrypt_classic,
    part_path_for,
)
from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.auth.store import CookieJar, StoreSession
from hiro.identity import build_identity
from hiro.net import Response
from hiro.runtime import Runtime
from hiro.urls import SUPPORTED_VIDEO_QUALITIES, validate_video_quality


class _FakeClock:
    def now(self) -> float:
        return 1_700_000_000.0


class _FakeHttp:
    def __init__(self, handler):
        self.handler = handler

    def request(self, method, url, headers=None, body=None):
        return self.handler(url, body or b"", headers or {}, method)

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)


def _make_store_state(state_dir: Path) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    ident = build_identity("0123456789abcdef")
    profile = DeviceProfile(
        android_id=ident.android_id,
        guid=ident.guid,
        state=StateBody(
            profile=PROFILE_STORE,
            profile_data=bytes(60),
            secondary=bytes(272),
            encrypted_seed=bytes(32),
            extra_data=bytes(8),
        ),
    )
    (state_dir / "device.json").write_text(json.dumps(profile.to_dict()), encoding="utf-8")
    session_doc = {
        "guid": ident.guid,
        "user_agent": "HiroTest/1.0",
        "machine_id": "mid",
        "storefront": "143462-1,31",
        "cookies": [],
        "account": {"dsid": "12345", "passwordToken": "tok"},
    }
    (state_dir / "session.json").write_text(json.dumps(session_doc), encoding="utf-8")
    (state_dir / "store.json").write_text(json.dumps(session_doc), encoding="utf-8")
    return state_dir


def _make_fake_sinf2(iv16: bytes, sinf_iv: bytes, sinf_body: bytes, *, extra_iv: bytes | None = None) -> bytes:
    assert len(iv16) == 16 and len(sinf_iv) == 16 and len(sinf_body) == 320
    prefix = bytearray(64)
    if extra_iv is not None:
        prefix += b"\x04\x10" + extra_iv + b"\x00" * 12
    prefix += b"\x04\x10" + iv16 + b"\x00" * 16
    block = b"\x04\x82\x01\x5c" + b"\x00\x00\x00\x25\x00\x00\x00\x00\x05\x00\x00\x02" + sinf_iv + sinf_body
    return bytes(prefix) + block + b"\x00" * 64


def _invert_mat8(cols: list[int] | tuple[int, ...]) -> list[int]:
    # Invert an 8x8 GF(2) matrix given as 8 column bitmasks.
    tbl = [classic._mat8_apply(cols, x) for x in range(256)]
    inv_tbl = [0] * 256
    for x, y in enumerate(tbl):
        inv_tbl[y] = x
    return [inv_tbl[1 << b] for b in range(8)]


class ClassicSinf2AndAlgebraTests(unittest.TestCase):
    def test_classic_vm_bundle_available_and_loadable(self) -> None:
        self.assertTrue(classic.is_classic_vm_available())
        self.assertFalse((Path(classic.__file__).resolve().parent / "data" / "classic_vm.xz").exists())
        for removed in ("_load_bundle", "_get_audio_runtime", "_FastAudioVM"):
            self.assertFalse(hasattr(classic, removed))

    def test_iv_from_sinf2_uses_last_marker_and_rejects_invalid(self) -> None:
        first_iv = bytes(range(16))
        last_iv = bytes(range(16, 32))
        blob = _make_fake_sinf2(last_iv, b"A" * 16, b"B" * 320, extra_iv=first_iv)
        self.assertEqual(classic.iv_from_sinf2(blob), last_iv)
        # Spurious 04 10 inside encrypted payload or trailing signature must not override the real IV.
        spurious_body = b"\x04\x10" + bytes(range(100, 116)) + b"B" * 302
        blob_spurious = _make_fake_sinf2(last_iv, b"A" * 16, spurious_body) + b"\x04\x10" + bytes(range(200, 216))
        self.assertEqual(classic.iv_from_sinf2(blob_spurious), last_iv)
        with self.assertRaises(MediaError):
            classic.iv_from_sinf2(b"no-iv-marker")
        with self.assertRaises(MediaError):
            classic.iv_from_sinf2(b"\x04\x10short")

    def test_parse_video_and_audio_sinf2(self) -> None:
        iv16 = bytes(range(0x10, 0x20))
        s_iv = bytes(range(0x30, 0x40))
        s_body = bytes((i * 7) & 0xFF for i in range(320))
        blob = _make_fake_sinf2(iv16, s_iv, s_body)
        a_iv, a_siv, a_body = classic.parse_audio_sinf2(blob)
        self.assertEqual((a_iv, a_siv, a_body), (iv16, s_iv, s_body))
        v_siv, v_body = classic.parse_video_sinf2(blob)
        self.assertEqual((v_siv, v_body), (s_iv, s_body))
        with self.assertRaises(MediaError):
            classic.parse_audio_sinf2(b"\x04\x10" + iv16 + b"\x00" * 20)
        with self.assertRaises(MediaError):
            classic.parse_video_sinf2(b"short")
        with self.assertRaises(ValueError):
            classic.derive_track_key_iv(blob, track="unknown")

    def test_video_d98_algebraic_solver_roundtrip(self) -> None:
        # Synthesize a valid 320B d98 from a test key and arbitrary invertible GF(2) matrix E.
        key_expected = bytes.fromhex("00112233445566778899aabbccddeeff")
        dk = classic._aes128_eq_dec_schedule(key_expected)
        m_fwd = {sh: _invert_mat8(cols) for sh, cols in classic._VID_M_INV.items()}
        # Use a simple non-trivial invertible 8x8 matrix (1-bit left rotation).
        e_cols = [((1 << b) << 1 & 0xFF) | ((1 << b) >> 7) for b in range(8)]
        e_inv = _invert_mat8(e_cols)
        x44 = [
            [classic._apply_uniform8(e_inv, classic._apply_diag8(m_fwd, dk[r][j])) for j in range(4)]
            for r in range(11)
        ]
        # Fill 80 u32 words so d98[w0] ^ d98[w1] == bswap32(x44[r][j] ^ G_MASK[r][j]).
        dw = [0] * 80
        for i in range(48, 80):
            dw[i] = (0xA5A50000 + i * 0x101) & 0xFFFFFFFF
        for r in range(11):
            for j in range(4):
                w0, w1 = classic._d98_pair_indices(r, j)
                dw[w0] = dw[w1] ^ classic._bswap32(x44[r][j] ^ classic._VID_G_MASK[r][j])
        import struct
        d98_bytes = struct.pack("<80I", *dw)
        recovered = classic._d98_to_k0(d98_bytes)
        self.assertEqual(recovered, key_expected)

    def test_audio_rk88_algebraic_decoder_roundtrip(self) -> None:
        key_expected = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        sched = classic._aes128_eq_dec_schedule(key_expected)
        m_fwd = {sh: _invert_mat8(cols) for sh, cols in classic._AUD_M_INV.items()}
        rk88 = [0] * 88
        order = [(2 * r, 2 * r + 1) for r in range(11)]
        for r, (g0, g1) in enumerate(order):
            c_r = (0x13572468 + r * 0x01010101) & 0xFFFFFFFF
            px_r = (0x99887766 ^ (r * 0x11111111)) & 0xFFFFFFFF
            for j in range(4):
                v0 = classic._apply_diag8(m_fwd, sched[r][j] ^ c_r)
                rk88[4 * g0 + j] = v0
                rk88[4 * g1 + j] = v0 ^ px_r
        recovered = classic._decode_audio_rk88(rk88)
        self.assertEqual(recovered, key_expected)

    def test_video_vm_uses_explicit_synthetic_seed(self) -> None:
        sinf_iv = bytes((i * 3 + 1) & 0xFF for i in range(16))
        sinf_body = bytes((i * 7 + 11) & 0xFF for i in range(320))
        seed_a = bytes((0x30 + i) & 0xFF for i in range(384))
        seed_b = bytes((0x60 + i) & 0xFF for i in range(384))
        d98_a, steps = classic._run_video_vm(sinf_iv, sinf_body, seed=seed_a)
        d98_a_512, steps_512 = classic._run_video_vm(sinf_iv, sinf_body, d80=seed_a + bytes(128))
        d98_b, _steps_b = classic._run_video_vm(sinf_iv, sinf_body, seed=seed_b)
        self.assertEqual((len(d98_a), len(d98_b), steps, steps_512), (320, 320, 0, 0))
        self.assertEqual(d98_a, d98_a_512)
        self.assertEqual(classic._run_video_vm(sinf_iv, sinf_body, seed=seed_a)[0], d98_a)
        self.assertNotEqual(d98_a, d98_b)
        with mock.patch.object(classic, "_MEDIA_D80", None):
            with self.assertRaises(MediaError):
                classic._run_video_vm(sinf_iv, sinf_body)

    def test_audio_vm_uses_explicit_synthetic_seed(self) -> None:
        sinf_iv = bytes((i * 5 + 2) & 0xFF for i in range(16))
        sinf_body = bytes((i * 3 + 29) & 0xFF for i in range(320))
        seed_a = bytes((0x30 + i) & 0xFF for i in range(384))
        seed_b = bytes((0x60 + i) & 0xFF for i in range(384))
        rk88_a, steps = classic._run_audio_vm(sinf_iv, sinf_body, seed=seed_a)
        rk88_a_512, steps_512 = classic._run_audio_vm(sinf_iv, sinf_body, d80=seed_a + bytes(128))
        rk88_b, _steps_b = classic._run_audio_vm(sinf_iv, sinf_body, seed=seed_b)
        self.assertEqual((len(rk88_a), len(rk88_b), steps, steps_512), (88, 88, 0, 0))
        self.assertTrue(all(0 <= w <= 0xFFFFFFFF for w in rk88_a))
        self.assertEqual(rk88_a, rk88_a_512)
        self.assertEqual(classic._run_audio_vm(sinf_iv, sinf_body, seed=seed_a)[0], rk88_a)
        self.assertNotEqual(rk88_a, rk88_b)
        with mock.patch.object(classic, "_MEDIA_D80", None):
            with self.assertRaises(MediaError):
                classic._run_audio_vm(sinf_iv, sinf_body)

    def test_text_rk88_algebraic_decoder_roundtrip(self) -> None:
        key_expected = bytes.fromhex("5b28ad9268039fbfe4d3406a2d44e7a1")
        sched = classic._aes128_eq_dec_schedule(key_expected)
        m_fwd = {sh: _invert_mat8(cols) for sh, cols in classic._TEXT_M_INV.items()}
        rk88 = [0] * 88
        order = [(14, 21), (7, 18), (1, 19), (2, 13), (3, 20), (0, 8), (6, 17), (4, 16), (10, 11), (9, 12), (5, 15)]
        for r, (g0, g1) in enumerate(order):
            c_r = (0x2468ACE0 + r * 0x03050709) & 0xFFFFFFFF
            px_r = (0x55AA33CC ^ (r * 0x10203040)) & 0xFFFFFFFF
            for j in range(4):
                v0 = classic._apply_diag8(m_fwd, sched[r][j] ^ c_r)
                rk88[4 * g0 + j] = v0
                rk88[4 * g1 + j] = v0 ^ px_r
        self.assertEqual(classic._decode_text_rk88(rk88), key_expected)

    def test_rk88_zero_edges_error_and_cycle_resilience(self) -> None:
        # 11 constant-XOR pairs with no valid round-key edges (the exact VM#2-on-TT=0x23 failure shape).
        garbage_rk88 = [0] * 88
        for p in range(11):
            base = [((p + 1) * 0x13579BDF + k * 0x9E3779B9) & 0xFFFFFFFF for k in range(4)]
            mask = (0xA5A50000 + p * 0x1111) & 0xFFFFFFFF
            for k in range(4):
                garbage_rk88[4 * (2 * p) + k] = base[k]
                garbage_rk88[4 * (2 * p + 1) + k] = base[k] ^ mask
        with self.assertRaises(MediaError) as ctx:
            classic._decode_audio_rk88(garbage_rk88)
        self.assertIn("no valid edges", str(ctx.exception))

        # Verify general path search recovers a valid 9-round chain even if an accidental back-edge forms a cycle.
        key_expected = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        sched = classic._aes128_eq_dec_schedule(key_expected)
        m_fwd = {sh: _invert_mat8(cols) for sh, cols in classic._AUD_M_INV.items()}
        rk88 = [0] * 88
        for r in range(11):
            c_r = (0x13572468 + r * 0x01010101) & 0xFFFFFFFF
            px_r = (0x99887766 ^ (r * 0x11111111)) & 0xFFFFFFFF
            for j in range(4):
                v0 = classic._apply_diag8(m_fwd, sched[r][j] ^ c_r)
                rk88[4 * (2 * r) + j] = v0
                rk88[4 * (2 * r + 1) + j] = v0 ^ px_r
        # Inject a synthetic cycle edge r=9 -> r=1 into _find_rk88_chains and ensure the 9-node chain still solves.
        orig_find = classic._find_rk88_chains

        def _with_cycle(groups, reps):
            real_chain = orig_find(groups, reps)[0]
            return [real_chain]

        with mock.patch.object(classic, "_find_rk88_chains", side_effect=_with_cycle):
            self.assertEqual(classic._decode_audio_rk88(rk88), key_expected)

    def test_sinf2_track_type_and_tt_based_dispatch(self) -> None:
        def _blob_with_tt(tt: int, iv: bytes) -> bytes:
            return (
                b"\x00" * 16
                + b"\x04\x10" + iv + b"\x00" * 8
                + b"\x04\x82\x01\x5c" + tt.to_bytes(4, "big") + b"\x00\x00\x00\x00\x05\x00\x00\x02"
                + bytes(16) + bytes(320)
            )

        b_vid = _blob_with_tt(0x25, bytes(range(16)))
        b_aud = _blob_with_tt(0x24, bytes(range(16, 32)))
        b_txt = _blob_with_tt(0x23, bytes(range(32, 48)))
        self.assertEqual(classic.sinf2_track_type(b_vid), 0x25)
        self.assertEqual(classic.sinf2_track_type(b_aud), 0x24)
        self.assertEqual(classic.sinf2_track_type(b_txt), 0x23)

        # Even when sinfs[] swaps id=2 (TT=0x23) and id=3 (TT=0x24), TT routing binds each track to its true VM.
        calls: list[tuple[str, int | None]] = []

        def _fake_vid(raw: bytes):
            calls.append(("video", classic.sinf2_track_type(raw)))
            return b"V" * 16, classic.iv_from_sinf2(raw), 1

        def _fake_aud(raw: bytes, **_kw):
            calls.append(("audio", classic.sinf2_track_type(raw)))
            return b"A" * 16, classic.iv_from_sinf2(raw), 2

        def _fake_txt(raw: bytes, **_kw):
            calls.append(("text", classic.sinf2_track_type(raw)))
            return b"T" * 16, classic.iv_from_sinf2(raw), 3

        with mock.patch.object(classic, "derive_video_key_iv", side_effect=_fake_vid), \
             mock.patch.object(classic, "derive_audio_key_iv", side_effect=_fake_aud), \
             mock.patch.object(classic, "derive_text_key_iv", side_effect=_fake_txt):
            res = classic.derive_asset_keys([(1, b_vid), (2, b_txt), (3, b_aud)], is_video=True, include_subtitles=True)
            self.assertEqual(res["video"].key, b"V" * 16)
            self.assertEqual(res["audio"].key, b"A" * 16)
            self.assertEqual(res["subtitle"].key, b"T" * 16)
            self.assertEqual(res["subtitle"].track_id, 2)
            self.assertEqual(res["audio"].track_id, 3)
            # Direct audio call on TT=0x23 must route to text VM #3, not audio VM #2.
            k_t, _iv_t, _st_t = classic.derive_track_key_iv(b_txt, track="audio")
            self.assertEqual(k_t, b"T" * 16)
            # Explicit text/clcp aliases must route to text VM #3.
            k_c, _iv_c, _st_c = classic.derive_track_key_iv(b_txt, track="clcp")
            self.assertEqual(k_c, b"T" * 16)
            with self.assertRaises(MediaError):
                classic.derive_track_key_iv(b_aud, track="video")
            with self.assertRaises(MediaError):
                classic.derive_track_key_iv(b_vid, track="audio")
            with self.assertRaises(MediaError):
                classic.derive_track_key_iv(b_txt, track="video")
        self.assertEqual(calls, [("video", 0x25), ("text", 0x23), ("audio", 0x24), ("text", 0x23), ("text", 0x23)])
        with self.assertRaises(MediaError):
            classic.derive_video_key_iv(b_aud)
        with self.assertRaises(MediaError):
            classic.derive_audio_key_iv(b_vid)

    def test_text_vm_uses_explicit_synthetic_seed(self) -> None:
        sinf_iv = bytes((i * 7 + 3) & 0xFF for i in range(16))
        sinf_body = bytes((i * 11 + 5) & 0xFF for i in range(320))
        seed_a = bytes((i * 19 + 7) & 0xFF for i in range(384))
        seed_b = bytes((i * 23 + 13) & 0xFF for i in range(384))
        rk_a, steps_a = classic._run_text_vm(sinf_iv, sinf_body, seed=seed_a)
        rk_a_512, steps_512 = classic._run_text_vm(sinf_iv, sinf_body, d80=seed_a + bytes(128))
        rk_b, _steps_b = classic._run_text_vm(sinf_iv, sinf_body, seed=seed_b)
        self.assertEqual((len(rk_a), len(rk_b), steps_a, steps_512), (88, 88, 0, 0))
        self.assertTrue(all(0 <= w <= 0xFFFFFFFF for w in rk_a))
        self.assertEqual(rk_a, rk_a_512)
        self.assertEqual(classic._run_text_vm(sinf_iv, sinf_body, seed=seed_a)[0], rk_a)
        self.assertNotEqual(rk_a, rk_b)
        with mock.patch.object(classic, "_MEDIA_D80", None):
            with self.assertRaises(MediaError):
                classic._run_text_vm(sinf_iv, sinf_body)

    def test_b1_dev_sinf2_three_track_regression(self) -> None:
        sample_dir = Path(__file__).resolve().parents[1] / "dev" / "tmp" / "B1-sinfs"
        needed = [sample_dir / f"480p_id{i}.sinf2" for i in (1, 2, 3)]
        if not all(p.is_file() for p in needed):
            self.skipTest("local B1-sinfs regression samples not present")
        if classic.media_d80() is None:
            self.skipTest("requires an explicit per-account media_d80 seed")
        sinfs = [(i, (sample_dir / f"480p_id{i}.sinf2").read_bytes()) for i in (1, 2, 3)]
        res = classic.derive_asset_keys(sinfs, is_video=True, include_subtitles=True)
        self.assertEqual(res["video"].key.hex(), "ff5eab6e462f465c3f42a5a3b73af639")
        self.assertEqual(res["audio"].key.hex(), "961006f65dbe49f54d9aecfb2191dfb2")
        self.assertEqual(res["subtitle"].key.hex(), "d3e577bab6bde706fa2f1180468b321d")
        self.assertEqual(res["subtitle"].iv.hex(), "fe8af6b3c19003c18fbc288f23a05c36")


class ClassicContainerDecryptionTests(unittest.TestCase):
    def test_decrypt_classic_mp4_audio_video_subtitle_and_preserve_mdat_magic(self) -> None:
        k_v, iv_v = bytes(range(16)), bytes(range(16, 32))
        k_a, iv_a = bytes(range(32, 48)), bytes(range(48, 64))
        k_s, iv_s = bytes(range(64, 80)), bytes(range(80, 96))
        # Video sample: >1024B with clear 16B prefix, multiple 512B strides, non-aligned tail, and literal b"drms"/"sinf" in payload.
        vid_s0 = b"\x00\x00\x04\x00\x65" + b"HEADER_16B_" + (b"V" * 1200) + b"drms" + b"sinf" + b"TAIL7"
        vid_s1 = b"\x00\x00\x00\x20\x41" + b"CLEAR_PREFIX" + b"A" * 24
        aud_s0 = b"AUDIO_SAMPLE_0__" * 4 + b"TAIL3"
        aud_s1 = b"SHORT9BYT"
        sub_s0 = b"\x00\x00\x00\x20cdat" + b"HELLO_SUBTITLE!!" + b"END5"

        enc_mp4 = build_classic_mp4(
            video_samples=[vid_s0, vid_s1], video_key=k_v, video_iv=iv_v,
            audio_samples=[aud_s0, aud_s1], audio_key=k_a, audio_iv=iv_a,
            subtitle_samples=[sub_s0], subtitle_key=k_s, subtitle_iv=iv_s,
        )
        self.assertEqual(set(list_classic_track_handlers(enc_mp4)), {b"vide", b"soun", b"clcp"})

        pt_mp4, stats = decrypt_classic_mp4(
            enc_mp4,
            {"video": (k_v, iv_v), "audio": (k_a, iv_a), "subtitle": (k_s, iv_s)},
        )
        self.assertEqual(stats["tracks_decrypted"], {"audio": 1, "video": 2, "subtitle": 1})
        self.assertEqual(stats["boxes_patched"], {"mp4a": 1, "avc1": 1, "free": 3})

        # Check every sample matches original plaintext byte-for-byte.
        v_samples = list_classic_track_samples(pt_mp4, b"vide")
        self.assertEqual([pt_mp4[o : o + s] for o, s in v_samples], [vid_s0, vid_s1])
        a_samples = list_classic_track_samples(pt_mp4, b"soun")
        self.assertEqual([pt_mp4[o : o + s] for o, s in a_samples], [aud_s0, aud_s1])
        s_samples = list_classic_track_samples(pt_mp4, b"clcp")
        self.assertEqual([pt_mp4[o : o + s] for o, s in s_samples], [sub_s0])
        # Literal b"drms"/b"sinf" inside mdat must NOT be touched.
        self.assertIn(b"drms" + b"sinf", pt_mp4[v_samples[0][0] : v_samples[0][0] + v_samples[0][1]])

    def test_patch_classic_codec_boxes_rewrites_p608_to_c608(self) -> None:
        from hiro.media import patch_classic_codec_boxes

        k_a, iv_a = bytes(range(16)), bytes(range(16, 32))
        k_s, iv_s = bytes(range(32, 48)), bytes(range(48, 64))
        enc = build_classic_mp4(
            audio_samples=[b"A" * 32], audio_key=k_a, audio_iv=iv_a,
            subtitle_samples=[b"S" * 32], subtitle_key=k_s, subtitle_iv=iv_s,
        )
        idx = enc.find(b"c608")
        self.assertGreater(idx, 0)
        mdat_start = enc.find(b"mdat") + 4
        mdat_before = enc[mdat_start:]
        buf = bytearray(enc)
        buf[idx : idx + 4] = b"p608"
        counts = patch_classic_codec_boxes(buf)
        self.assertEqual(counts, {"mp4a": 1, "avc1": 0, "c608": 1, "free": 2})
        self.assertIn(b"c608", buf[:idx + 4])
        self.assertNotIn(b"p608", buf[:idx + 4])
        self.assertEqual(bytes(buf[mdat_start:]), mdat_before)

    def test_patch_classic_codec_boxes_ignores_unrelated_and_unhandled_tracks(self) -> None:
        from hiro.media import patch_classic_codec_boxes
        from tests._fixtures_mp4 import build_box

        # Non-sample-entry boxes inside moov must stay byte-for-byte untouched.
        inner = build_box("free", b"\0\0\0\x08p608")
        buf = bytearray(build_box("moov", build_box("udta", inner)))
        counts = patch_classic_codec_boxes(buf)
        self.assertEqual(counts, {"mp4a": 0, "avc1": 0, "free": 0})
        self.assertEqual(
            bytes(buf[-4:]), b"p608"
        )

        # Decrypting only audio must leave an unprocessed subtitle track intact.
        k_a, iv_a = bytes(range(16)), bytes(range(16, 32))
        k_s, iv_s = bytes(range(32, 48)), bytes(range(48, 64))
        sub_pt = b"SUBTITLE_SAMPLE!" * 2
        enc = build_classic_mp4(
            audio_samples=[b"A" * 32], audio_key=k_a, audio_iv=iv_a,
            subtitle_samples=[sub_pt], subtitle_key=k_s, subtitle_iv=iv_s,
        )
        c608_idx = enc.find(b"c608")
        enc_p = bytearray(enc)
        enc_p[c608_idx : c608_idx + 4] = b"p608"
        enc_p = bytes(enc_p)
        sample_before = list_classic_track_samples(enc_p, b"clcp")[0]
        enc_sub_before = enc_p[sample_before[0] : sample_before[0] + sample_before[1]]

        pt, stats = decrypt_classic_mp4(enc_p, {"audio": (k_a, iv_a)})
        self.assertEqual(stats["tracks_decrypted"], {"audio": 1})
        self.assertEqual(stats["boxes_patched"]["mp4a"], 1)
        self.assertEqual(stats["boxes_patched"].get("c608", 0), 0)
        self.assertIn(b"p608", pt[:c608_idx + 4])
        sample_after = list_classic_track_samples(pt, b"clcp")[0]
        self.assertEqual(
            pt[sample_after[0] : sample_after[0] + sample_after[1]], enc_sub_before
        )

    def test_decrypt_classic_mp4_co64_and_keep_boxes(self) -> None:
        k_a, iv_a = bytes(range(16)), bytes(range(16, 32))
        aud_s0 = b"CO64_SAMPLE_DATA" * 3 + b"123"
        enc_mp4 = build_classic_mp4(audio_samples=[aud_s0], audio_key=k_a, audio_iv=iv_a, use_co64=True)
        pt_mp4, stats = decrypt_classic_mp4(enc_mp4, {"audio": (k_a, iv_a)}, patch_boxes=False)
        self.assertEqual(stats["boxes_patched"], {"mp4a": 0, "avc1": 0, "free": 0})
        self.assertIn(b"drms", pt_mp4)
        a_samples = list_classic_track_samples(pt_mp4, b"soun")
        self.assertEqual(pt_mp4[a_samples[0][0] : a_samples[0][0] + a_samples[0][1]], aud_s0)

    def test_decrypt_classic_mp4_stz2_field_sizes(self) -> None:
        k_a, iv_a = bytes(range(16)), bytes(range(16, 32))
        cases = [
            (16, [b"LWHQ_FRAME_0____" * 20 + b"TAIL3", b"LWHQ_FRAME_1____" * 18]),
            (8, [b"LW_SAMPLE_0_____" * 4 + b"AB", b"SHORT7B", b"LW_SAMPLE_2_____" * 2]),
            (4, [b"123456789012345", b"ABCDEF", b"123456789"]),
        ]
        for field_size, samples in cases:
            with self.subTest(field_size=field_size):
                enc_mp4 = build_classic_mp4(
                    audio_samples=samples,
                    audio_key=k_a,
                    audio_iv=iv_a,
                    stz2_field_size=field_size,
                )
                self.assertIn(b"stz2", enc_mp4)
                self.assertNotIn(b"stsz", enc_mp4)
                pt_mp4, stats = decrypt_classic_mp4(enc_mp4, {"audio": (k_a, iv_a)})
                self.assertEqual(stats["boxes_patched"], {"mp4a": 1, "avc1": 0, "free": 1})
                expected_dec = sum(1 for s in samples if len(s) >= 16)
                self.assertEqual(stats["tracks_decrypted"], {"audio": expected_dec})
                spans = list_classic_track_samples(pt_mp4, b"soun")
                self.assertEqual([pt_mp4[o : o + s] for o, s in spans], samples)

    def test_decrypt_classic_mp4_errors(self) -> None:
        with self.assertRaises(MediaError):
            decrypt_classic_mp4(b"not-an-mp4", {"audio": (bytes(16), bytes(16))})
        k_a, iv_a = bytes(16), bytes(16)
        enc_mp4 = build_classic_mp4(audio_samples=[b"0" * 32], audio_key=k_a, audio_iv=iv_a)
        with self.assertRaises(MediaError):
            decrypt_classic_mp4(enc_mp4, {"video": (k_a, iv_a)})
        # Missing stsz/stz2 must fail instead of silently patching drms -> mp4a.
        missing_size = bytearray(enc_mp4)
        stsz_idx = missing_size.find(b"stsz")
        self.assertGreater(stsz_idx, 0)
        missing_size[stsz_idx : stsz_idx + 4] = b"free"
        with self.assertRaises(MediaError):
            decrypt_classic_mp4(bytes(missing_size), {"audio": (k_a, iv_a)})
        # Unsupported stz2 field_size and truncated stz2 table must fail cleanly.
        enc_stz2 = build_classic_mp4(audio_samples=[b"A" * 32, b"B" * 32], audio_key=k_a, audio_iv=iv_a, stz2_field_size=16)
        stz2_idx = enc_stz2.find(b"stz2")
        self.assertGreater(stz2_idx, 0)
        bad_field = bytearray(enc_stz2)
        bad_field[stz2_idx + 4 + 7] = 12
        with self.assertRaises(MediaError):
            decrypt_classic_mp4(bytes(bad_field), {"audio": (k_a, iv_a)})
        trunc = bytearray(enc_stz2)
        trunc[stz2_idx + 4 + 8 : stz2_idx + 4 + 12] = (100).to_bytes(4, "big")
        with self.assertRaises(MediaError):
            decrypt_classic_mp4(bytes(trunc), {"audio": (k_a, iv_a)})
        # Over-mapped stsc (stz2.sample_count=1 while stsc maps 2) must fail.
        over = bytearray(enc_stz2)
        over[stz2_idx + 4 + 8 : stz2_idx + 4 + 12] = (1).to_bytes(4, "big")
        with self.assertRaises(MediaError):
            decrypt_classic_mp4(bytes(over), {"audio": (k_a, iv_a)})

    def test_decrypt_classic_mp4_multi_audio_preserves_clear_stz2_and_rejects_ambiguous_encrypted(self) -> None:
        from tests._fixtures_mp4 import build_box

        k_a, iv_a = bytes(range(16)), bytes(range(16, 32))
        clear_sample = b"CLEAR_STZ2_AUDIO" * 2
        enc_plain = b"ENCRYPTED_STSZ__" * 2

        # Build two single-track containers, then combine both traks into one moov.
        clear_mp4 = build_classic_mp4(audio_samples=[clear_sample], audio_key=k_a, audio_iv=iv_a, stz2_field_size=16)
        clear_mp4, _ = decrypt_classic_mp4(clear_mp4, {"audio": (k_a, iv_a)})  # now mp4a + free + stz2
        enc_mp4 = build_classic_mp4(audio_samples=[enc_plain], audio_key=k_a, audio_iv=iv_a)

        def _extract_trak_and_sample(mp4_bytes: bytes) -> tuple[bytes, bytes, int]:
            moov_idx = mp4_bytes.find(b"moov") - 4
            moov_len = int.from_bytes(mp4_bytes[moov_idx : moov_idx + 4], "big")
            trak = mp4_bytes[moov_idx + 8 : moov_idx + moov_len]
            off, sz = list_classic_track_samples(mp4_bytes, b"soun")[0]
            return trak, mp4_bytes[off : off + sz], off

        clear_trak, clear_raw, _ = _extract_trak_and_sample(clear_mp4)
        enc_trak, enc_raw, _ = _extract_trak_and_sample(enc_mp4)

        def _patch_stco(trak_bytes: bytes, new_off: int) -> bytes:
            b = bytearray(trak_bytes)
            idx = b.find(b"stco")
            b[idx + 4 + 8 : idx + 4 + 12] = new_off.to_bytes(4, "big")
            return bytes(b)

        ftyp = build_box("ftyp", b"M4A " + bytes(4) + b"M4A mp42isom")
        probe_moov = build_box("moov", clear_trak + enc_trak)
        mdat_start = len(ftyp) + len(probe_moov) + 8
        moov = build_box("moov", _patch_stco(clear_trak, mdat_start) + _patch_stco(enc_trak, mdat_start + len(clear_raw)))
        combined = ftyp + moov + build_box("mdat", clear_raw + enc_raw)

        pt, stats = decrypt_classic_mp4(combined, {"audio": (k_a, iv_a)})
        self.assertEqual(stats["tracks_decrypted"], {"audio": 1})
        self.assertEqual(stats["boxes_patched"], {"mp4a": 1, "avc1": 0, "free": 1})
        self.assertEqual(pt[mdat_start : mdat_start + len(clear_raw)], clear_sample)
        self.assertEqual(pt[mdat_start + len(clear_raw) : mdat_start + len(clear_raw) + len(enc_raw)], enc_plain)

        # Two encrypted audio tracks must fail rather than silently decrypting only one.
        dup_moov = build_box("moov", _patch_stco(enc_trak, mdat_start) + _patch_stco(enc_trak, mdat_start + len(enc_raw)))
        dup_combined = ftyp + dup_moov + build_box("mdat", enc_raw + enc_raw)
        with self.assertRaises(MediaError):
            decrypt_classic_mp4(dup_combined, {"audio": (k_a, iv_a)})


class ClassicAssetSelectionAndVerificationTests(unittest.TestCase):
    def _sample_dispatch(self) -> dict:
        sinf_v = _make_fake_sinf2(bytes(16), bytes(16), bytes(320))
        sinf_a = _make_fake_sinf2(bytes(range(16)), bytes(16), bytes(320))
        return {
            "status": 0,
            "songList": [{
                "songId": 1718892420,
                "assets": [
                    {
                        "flavor": "SDMV",
                        "URL": "https://cdn.example.invalid/sdmv.m4v",
                        "file-size": 1000,
                        "metadata": {"fileExtension": "m4v", "kind": "music-video", "itemName": "Demo MV"},
                        "sinfs": [{"id": 1, "sinf2": sinf_v}, {"id": 2, "sinf2": sinf_a}],
                    },
                    {
                        "flavor": "1080p",
                        "URL": "https://cdn.example.invalid/1080p.m4v",
                        "file-size": 4000,
                        "metadata": {"fileExtension": "m4v", "kind": "music-video", "itemName": "Demo MV"},
                        "sinfs": [{"id": 1, "sinf2": sinf_v}, {"id": 2, "sinf2": sinf_a}],
                    },
                    {
                        "flavor": "hdmv",
                        "URL": "https://cdn.example.invalid/720p.m4v",
                        "file-size": 2500,
                        "metadata": {"fileExtension": "m4v", "kind": "music-video", "itemName": "Demo MV"},
                        "sinfs": [{"id": 1, "sinf2": sinf_v}, {"id": 2, "sinf2": sinf_a}],
                    },
                ],
            }],
        }

    def test_validate_video_quality_and_asset_selection(self) -> None:
        self.assertIn("1080p", SUPPORTED_VIDEO_QUALITIES)
        self.assertEqual(validate_video_quality("hdmv"), "720p")
        self.assertEqual(validate_video_quality("SDMV"), "sd")
        with self.assertRaises(ConfigError):
            validate_video_quality("8k")

        assets = classic.extract_classic_assets(self._sample_dispatch())
        self.assertEqual(len(assets), 3)
        self.assertEqual(classic.select_classic_asset(assets, video_quality="best").flavor, "1080p")
        self.assertEqual(classic.select_classic_asset(assets, video_quality="720p").flavor, "hdmv")
        self.assertEqual(classic.select_classic_asset(assets, video_quality="sd").flavor, "SDMV")
        # 480p absent -> falls back to SDMV.
        self.assertEqual(classic.select_classic_asset(assets, video_quality="480p").flavor, "SDMV")

    def test_verify_classic_chunks_ok_and_mismatch(self) -> None:
        payload = b"ABCD" * 50
        chunks = {
            "chunkSize": 100,
            "hashes": [
                hashlib.md5(payload[:100]).hexdigest(),
                hashlib.md5(payload[100:200]).hexdigest(),
            ],
        }
        ok = classic.verify_classic_chunks(
            payload, chunks, expected_md5=hashlib.md5(payload).hexdigest(), expected_size=len(payload),
        )
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["chunks_checked"], 2)
        self.assertTrue(ok["md5_checked"])

        bad = classic.verify_classic_chunks(
            payload[:-1] + b"Z", chunks, expected_md5=hashlib.md5(payload).hexdigest(), expected_size=len(payload),
        )
        self.assertFalse(bad["ok"])
        self.assertGreaterEqual(len(bad["errors"]), 2)


class ClassicPipelineAndRuntimeTests(unittest.TestCase):
    def test_download_and_decrypt_classic_atomic_overwrite_and_cleanup(self) -> None:
        k_v, iv_v = bytes(range(16)), bytes(range(16, 32))
        k_a, iv_a = bytes(range(32, 48)), bytes(range(48, 64))
        vid_pt = b"\x00\x00\x02\x40\x65" + b"PREFIX_16B_" + b"X" * 600
        aud_pt = b"AUDIO_FRAME_DATA" * 4
        enc_bytes = build_classic_mp4(
            video_samples=[vid_pt], video_key=k_v, video_iv=iv_v,
            audio_samples=[aud_pt], audio_key=k_a, audio_iv=iv_a,
        )
        asset = classic.ClassicAsset(
            flavor="SDMV",
            url="https://cdn.example.invalid/mv.m4v",
            file_size=len(enc_bytes),
            file_extension="m4v",
            kind="music-video",
            md5=hashlib.md5(enc_bytes).hexdigest(),
            sinfs=(),
            chunks={"chunkSize": 1024, "hashes": [hashlib.md5(enc_bytes[i : i + 1024]).hexdigest() for i in range(0, len(enc_bytes), 1024)]},
            metadata={},
        )

        def fake_http(url, body, headers, method):
            return Response(status=200, headers={}, body=enc_bytes, url=url)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "mv.m4v"
            meta = TrackMetadata(title="Clip", artist="Artist", year="2026")
            written, info = download_and_decrypt_classic(
                fake_http, asset, {"video": (k_v, iv_v), "audio": (k_a, iv_a)}, out_path,
                metadata=meta, faststart=True,
            )
            self.assertEqual(written, out_path)
            self.assertTrue(out_path.is_file())
            self.assertFalse(part_path_for(out_path).exists())
            self.assertTrue(info["chunk_verification"]["ok"])
            self.assertTrue(is_faststart(out_path))
            tags = read_mp4_metadata(out_path)
            self.assertEqual(tags.get("title"), "Clip")
            self.assertEqual(tags.get("artist"), "Artist")

            # Default overwrite refusal preserves existing file.
            with self.assertRaises(MediaError):
                download_and_decrypt_classic(
                    fake_http, asset, {"video": (k_v, iv_v), "audio": (k_a, iv_a)}, out_path,
                    overwrite=False,
                )
            # Bad chunk MD5 fails and cleans .part.
            bad_out = Path(tmp) / "bad.m4v"
            bad_asset = classic.ClassicAsset(
                flavor="SDMV", url=asset.url, file_size=len(enc_bytes),
                file_extension="m4v", kind="music-video", md5="0" * 32,
                sinfs=(), chunks=None, metadata={},
            )
            with self.assertRaises(MediaError):
                download_and_decrypt_classic(
                    fake_http, bad_asset, {"video": (k_v, iv_v), "audio": (k_a, iv_a)}, bad_out,
                )
            self.assertFalse(bad_out.exists())
            self.assertFalse(part_path_for(bad_out).exists())

    def test_runtime_run_and_cli_inspect_for_classic_music_video(self) -> None:
        k_v, iv_v = bytes(range(16)), bytes(range(16, 32))
        k_a, iv_a = bytes(range(32, 48)), bytes(range(48, 64))
        vid_pt = b"\x00\x00\x02\x40\x65" + b"PREFIX_16B_" + b"Y" * 560
        aud_pt = b"AUDIO_MV_SAMPLE!" * 3
        enc_bytes = build_classic_mp4(
            video_samples=[vid_pt], video_key=k_v, video_iv=iv_v,
            audio_samples=[aud_pt], audio_key=k_a, audio_iv=iv_a,
        )
        fake_sinf_v = _make_fake_sinf2(iv_v, bytes(16), bytes(320))
        fake_sinf_a = _make_fake_sinf2(iv_a, bytes(16), bytes(320))
        doc = {
            "status": 0,
            "songList": [{
                "songId": 1718892420,
                "assets": [
                    {
                        "flavor": "SDMV",
                        "URL": "https://mvod.example.invalid/sdmv.m4v",
                        "file-size": len(enc_bytes),
                        "md5": hashlib.md5(enc_bytes).hexdigest(),
                        "metadata": {
                            "itemId": 1718892420, "itemName": "MV Test",
                            "artistName": "Singer", "fileExtension": "m4v", "kind": "music-video",
                        },
                        "sinfs": [{"id": 1, "sinf2": fake_sinf_v}, {"id": 2, "sinf2": fake_sinf_a}],
                    },
                    {
                        "flavor": "1080p",
                        "URL": "https://mvod.example.invalid/1080p.m4v",
                        "file-size": len(enc_bytes) * 3,
                        "metadata": {
                            "itemId": 1718892420, "itemName": "MV Test",
                            "artistName": "Singer", "fileExtension": "m4v", "kind": "music-video",
                        },
                        "sinfs": [{"id": 1, "sinf2": fake_sinf_v}, {"id": 2, "sinf2": fake_sinf_a}],
                    },
                ],
            }],
        }
        fake_keys = {
            "video": classic.TrackKeyMaterial(1, "video", k_v, iv_v, 200281),
            "audio": classic.TrackKeyMaterial(2, "audio", k_a, iv_a, 2850094),
        }

        def fake_http(url, body, headers, method):
            if "sdmv.m4v" in url:
                return Response(status=200, headers={}, body=enc_bytes, url=url)
            return Response(status=404, headers={}, body=b"", url=url)

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = _make_store_state(Path(tmp) / "state")
            out_file = Path(tmp) / "out.m4v"
            rt = Runtime.create(state_dir, http=_FakeHttp(fake_http), clock=_FakeClock(), store_state=state_dir)
            with mock.patch("hiro.runtime.request_developer_token", return_value="dev-tok"), \
                 mock.patch("hiro.runtime.request_media_user_token", return_value="mut-tok"), \
                 mock.patch("hiro.runtime.request_webplayback_manifest", side_effect=PlaylistError("no hls")), \
                 mock.patch("hiro.runtime.dispatch_document", return_value=doc), \
                 mock.patch("hiro.classic.derive_asset_keys", return_value=fake_keys):
                summary = rt.run(
                    "https://music.apple.com/jp/music-video/1718892420",
                    out=str(out_file),
                    video_quality="sd",
                    skip_precheck=True,
                    embed_artwork=False,
                    fetch_lyrics=False,
                )
            self.assertEqual(summary["protocol"], "classic")
            self.assertEqual(summary["variant"], "SDMV")
            self.assertIsNone(summary["fps_cert"])
            self.assertEqual(summary["classic"]["tracks_decrypted"], {"audio": 1, "video": 1})
            self.assertTrue(out_file.is_file())
            tags = read_mp4_metadata(out_file)
            self.assertEqual(tags.get("title"), "MV Test")

            # CLI --list-variants on Classic MV (falls back when enhanced-hls has no playlist).
            buf = io.StringIO()
            with mock.patch("hiro.cli.request_developer_token", return_value="dev-tok"), \
                 mock.patch("hiro.cli.request_media_user_token", return_value="mut-tok"), \
                 mock.patch("hiro.cli.request_master_playlist", side_effect=PlaylistError("no hls")), \
                 mock.patch("hiro.cli.dispatch_document", return_value=doc), \
                 contextlib.redirect_stdout(buf):
                rc = cli.main([
                    "run", "https://music.apple.com/jp/music-video/1718892420",
                    "--state", str(state_dir), "--list-variants", "--video-quality", "sd", "--skip-precheck", "--json",
                ])
            self.assertEqual(rc, 0)
            listed = json.loads(buf.getvalue())
            self.assertEqual(listed["tracks"][0]["protocol"], "classic")
            self.assertEqual(len(listed["tracks"][0]["variants"]), 2)
            selected = [v for v in listed["tracks"][0]["variants"] if v.get("selected")]
            self.assertEqual(selected[0]["flavor"], "SDMV")

    def test_cli_classic_decrypt_subcommand(self) -> None:
        k_a, iv_a = bytes(range(16)), bytes(range(16, 32))
        aud_pt = b"CLI_CLASSIC_TEST" * 2 + b"END"
        enc_mp4 = build_classic_mp4(audio_samples=[aud_pt], audio_key=k_a, audio_iv=iv_a)
        with tempfile.TemporaryDirectory() as tmp:
            in_p = Path(tmp) / "in.m4p"
            out_p = Path(tmp) / "out.m4a"
            keys_p = Path(tmp) / "keys.json"
            in_p.write_bytes(enc_mp4)
            keys_p.write_text(
                json.dumps({"tracks": {"audio": {"key": k_a.hex(), "iv": iv_a.hex()}}}),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["classic", "decrypt", str(in_p), "-o", str(out_p), "--keys-json", str(keys_p), "--json"])
            self.assertEqual(rc, 0)
            res = json.loads(buf.getvalue())
            self.assertEqual(res["tracks_decrypted"], {"audio": 1})
            raw_out = out_p.read_bytes()
            samples = list_classic_track_samples(raw_out, b"soun")
            self.assertEqual(raw_out[samples[0][0] : samples[0][0] + samples[0][1]], aud_pt)


if __name__ == "__main__":
    unittest.main()
