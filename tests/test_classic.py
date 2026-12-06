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
    is_faststart,
    list_classic_track_handlers,
    list_classic_track_samples,
    read_mp4_metadata,
)
from hiro.media_pipeline import (
    build_classic_mp4,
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
        bundle = classic._load_bundle()
        for name in (
            "r54_vm_insns.bin",
            "r54_vm_vreginit.bin",
            "r54_vm_ro_14a630.bin",
            "r54_vm_ro_277890.bin",
            "r2_audio_vm_vreginit.bin",
            "r5_dataimg.bin",
            "r5_dataimg.json",
            "r2_vm_gen.py",
        ):
            self.assertIn(name, bundle)
            self.assertGreater(len(bundle[name]), 0)

    def test_iv_from_sinf2_uses_last_marker_and_rejects_invalid(self) -> None:
        first_iv = bytes(range(16))
        last_iv = bytes(range(16, 32))
        blob = _make_fake_sinf2(last_iv, b"A" * 16, b"B" * 320, extra_iv=first_iv)
        self.assertEqual(classic.iv_from_sinf2(blob), last_iv)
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

    def test_video_vm_executes_from_bundled_tables(self) -> None:
        # Smoke-check that the bundled video VM executes cleanly on synthetic 16B/320B buffers.
        d98, steps = classic._run_video_vm(bytes(range(16)), bytes(320))
        self.assertEqual(len(d98), 320)
        self.assertGreater(steps, 100_000)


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

    def test_decrypt_classic_mp4_co64_and_keep_boxes(self) -> None:
        k_a, iv_a = bytes(range(16)), bytes(range(16, 32))
        aud_s0 = b"CO64_SAMPLE_DATA" * 3 + b"123"
        enc_mp4 = build_classic_mp4(audio_samples=[aud_s0], audio_key=k_a, audio_iv=iv_a, use_co64=True)
        pt_mp4, stats = decrypt_classic_mp4(enc_mp4, {"audio": (k_a, iv_a)}, patch_boxes=False)
        self.assertEqual(stats["boxes_patched"], {"mp4a": 0, "avc1": 0, "free": 0})
        self.assertIn(b"drms", pt_mp4)
        a_samples = list_classic_track_samples(pt_mp4, b"soun")
        self.assertEqual(pt_mp4[a_samples[0][0] : a_samples[0][0] + a_samples[0][1]], aud_s0)

    def test_decrypt_classic_mp4_errors(self) -> None:
        with self.assertRaises(MediaError):
            decrypt_classic_mp4(b"not-an-mp4", {"audio": (bytes(16), bytes(16))})
        k_a, iv_a = bytes(16), bytes(16)
        enc_mp4 = build_classic_mp4(audio_samples=[b"0" * 32], audio_key=k_a, audio_iv=iv_a)
        with self.assertRaises(MediaError):
            decrypt_classic_mp4(enc_mp4, {"video": (k_a, iv_a)})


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
            with mock.patch("hiro.runtime.dispatch_document", return_value=doc), \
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

            # CLI --list-variants on Classic MV.
            buf = io.StringIO()
            with mock.patch("hiro.cli.dispatch_document", return_value=doc), \
                 contextlib.redirect_stdout(buf):
                rc = cli.main([
                    "run", "https://music.apple.com/jp/music-video/1718892420",
                    "--state", str(state_dir), "--list-variants", "--video-quality", "sd", "--skip-precheck",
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
                rc = cli.main(["classic", "decrypt", str(in_p), "-o", str(out_p), "--keys-json", str(keys_p)])
            self.assertEqual(rc, 0)
            res = json.loads(buf.getvalue())
            self.assertEqual(res["tracks_decrypted"], {"audio": 1})
            raw_out = out_p.read_bytes()
            samples = list_classic_track_samples(raw_out, b"soun")
            self.assertEqual(raw_out[samples[0][0] : samples[0][0] + samples[0][1]], aud_pt)


if __name__ == "__main__":
    unittest.main()
