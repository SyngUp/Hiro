"""Unit tests for pure-Python subKeyBag import and h3 account-field selection."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from hiro import classic_keybag, classic_sids, classic_seed, sbsync, subplayback
from hiro.auth.adi_state import PROFILE_STORE, StateBody
from hiro.auth.profile import DeviceProfile
from hiro.runtime import Runtime


def _profile() -> DeviceProfile:
    return DeviceProfile(
        android_id="4b83c5e60a33f2d6",
        guid="A" * 36 + "." + ".".join(["B" * 14] * 5),
        state=StateBody(
            profile=PROFILE_STORE,
            profile_data=bytes(range(60)),
            secondary=bytes(272),
            encrypted_seed=bytes(32),
            extra_data=bytes(8),
        ),
    )


def _bootstrap_plain(*, tlv8: bytes | None = None) -> bytes:
    return sbsync.build_bootstrap_plaintext_592(
        dsid=0x1122334455667788,
        sync_type=302,
        in60=bytes(range(60)),
        timestamp=1796534400,
        nonce4=bytes.fromhex("01020304"),
        tlv8=bytes(range(48)) if tlv8 is None else tlv8,
    )


class ClassicKeybagModuleTests(unittest.TestCase):
    def test_classic_sids_ir_archive_is_removed(self) -> None:
        ir_path = (
            Path(classic_sids.__file__).resolve().parent
            / "data"
            / "classic_sids_ir.xz"
        )
        self.assertFalse(ir_path.exists())

    def test_h3_record2_selection_and_partial_bag(self) -> None:
        field1 = (b"A" * 16, b"C" * 384)
        field2 = (b"B" * 16, b"D" * 384)
        with mock.patch.object(
            classic_sids, "derive_account_records", return_value=[[field1], [field2]]
        ):
            self.assertEqual(
                classic_sids.derive_h3_account_fields(b"h3", "0123456789abcdef"),
                field2,
            )
        with mock.patch.object(
            classic_sids, "derive_account_records", return_value=[[field1], []]
        ):
            self.assertIsNone(
                classic_sids.derive_h3_account_fields(b"h3", "0123456789abcdef")
            )
        with mock.patch.object(
            classic_sids, "derive_account_records", return_value=[[field1]]
        ):
            self.assertEqual(
                classic_sids.derive_h3_account_fields(b"h3", "0123456789abcdef"),
                field1,
            )
        with mock.patch.object(
            classic_sids, "derive_account_records", return_value=[[]]
        ):
            self.assertIsNone(
                classic_sids.derive_h3_account_fields(b"h3", "0123456789abcdef")
            )
        with mock.patch.object(
            classic_sids, "derive_account_records",
            return_value=[[field1, field2]],
        ):
            with self.assertRaises(ValueError):
                classic_sids.derive_h3_account_fields(b"h3", "0123456789abcdef")

    def test_traw_and_sbsync_plaintext_helpers(self) -> None:
        plain = _bootstrap_plain()
        tlvs = classic_keybag.parse_sbsync_tlvs(plain)
        self.assertEqual(len(tlvs), 14)
        self.assertEqual(tlvs[8], bytes(range(48)))
        self.assertEqual(tlvs[10], sbsync.BOOTSTRAP_TLV10)
        mid18 = bytes(range(18))
        traw1 = classic_keybag.traw_from_sbsync(plain, mid18)
        traw2 = classic_keybag.traw_from_sbsync(plain, mid18)
        traw3 = classic_keybag.traw_from_sbsync(plain, bytes(18))
        self.assertEqual(len(traw1), 256)
        self.assertEqual(traw1, traw2)
        self.assertNotEqual(traw1, traw3)
        with self.assertRaises(ValueError):
            classic_keybag.parse_sbsync_tlvs(b"short")
        with self.assertRaises(ValueError):
            classic_keybag.traw_from_sbsync(plain, bytes(17))

    def test_decrypt_subkeybag_validates_framing_padding_and_hmac(self) -> None:
        ct_len = 64
        bag = b"\x00\x08\x00\x09" + bytes(4) + bytes(ct_len)
        plain = _bootstrap_plain()
        mid18 = bytes(range(18))
        h3 = b"\x00\x0a\x00\x02" + bytes(8)
        header_h3 = b"\x00\x08\x00\x09" + h3
        h2 = header_h3 + hmac.new(
            classic_keybag._H2_MAC_KEY, header_h3, "sha1"
        ).digest()
        pad = ct_len - 1 - len(h2)
        self.assertGreater(pad, 0)
        good = bytes([pad]) + h2 + bytes(pad)
        with mock.patch.object(classic_keybag, "traw_from_sbsync", return_value=bytes(256)), \
             mock.patch.object(classic_keybag, "x16_from_traw", return_value=bytes(16)), \
             mock.patch.object(classic_keybag, "run439", return_value=bytes(16)), \
             mock.patch.object(classic_keybag, "decrypt_408", return_value=good):
            result = classic_keybag.decrypt_subkeybag(bag, plain, 7, mid18)
        self.assertEqual(result["h2"], h2)
        self.assertEqual(result["h3"], h3)

        bad = bytearray(good)
        bad[len(h2)] ^= 0x01
        with mock.patch.object(classic_keybag, "traw_from_sbsync", return_value=bytes(256)), \
             mock.patch.object(classic_keybag, "x16_from_traw", return_value=bytes(16)), \
             mock.patch.object(classic_keybag, "run439", return_value=bytes(16)), \
             mock.patch.object(classic_keybag, "decrypt_408", return_value=bytes(bad)):
            with self.assertRaises(ValueError):
                classic_keybag.decrypt_subkeybag(bag, plain, 7, mid18)
        with self.assertRaises(ValueError):
            classic_keybag.decrypt_subkeybag(b"bad", plain, 7, mid18)
        with self.assertRaises(ValueError):
            classic_keybag.decrypt_408(b"x", bytes(15))
        with self.assertRaises(ValueError):
            classic_keybag.decrypt_408(b"x", bytes(16))
        with self.assertRaises(ValueError):
            classic_keybag.x16_from_traw(b"short")
        with self.assertRaises(ValueError):
            classic_keybag.run439(b"short")

    def test_lifted_primitives_vectors_and_no_ir_bundle(self) -> None:
        self.assertFalse(
            (Path(classic_keybag.__file__).resolve().parent / "data" / "classic_keybag_ir.xz").exists()
        )
        for traw, expected in (
            (bytes(256), "7a09f76935add1e6a5862d91bf08457b"),
            (bytes(range(256)), "942483d99ab68bc8b553d5069360471c"),
        ):
            self.assertEqual(classic_keybag.x16_from_traw(traw).hex(), expected)

        for inr, expected in (
            (bytes(16), "2d5a3410949976d1ef8e06ed0c900fdf"),
            (bytes(range(16)), "0da2ca3cf0e885e1b33f4d073018d3b6"),
        ):
            self.assertEqual(classic_keybag.run439(inr).hex(), expected)

        key_seq = bytes(range(16))
        for ct, expected in (
            (b"", ""),
            (bytes(range(16)), "4f916b90c6fb8d8acce9a84b1d3625c1"),
            (
                bytes(range(64)),
                "4f916b90c6fb8d8acce9a84b1d3625c1"
                "0ad18201e100e0996da679f827d399c1"
                "017c128044d2d1a7974f94583addcddc"
                "d2fa0c9469743996e1885b09bb16d43f",
            ),
        ):
            self.assertEqual(classic_keybag.decrypt_408(ct, key_seq).hex(), expected)

        for fn, args in (
            (classic_keybag.x16_from_traw, ("not-bytes",)),
            (classic_keybag.run439, ("not-bytes",)),
            (classic_keybag.decrypt_408, ("not-bytes", key_seq)),
            (classic_keybag.decrypt_408, (bytes(16), "not-bytes")),
        ):
            with self.assertRaises(TypeError):
                fn(*args)

    def test_run439_decrypt408_algebraic_consistency_and_unmocked_subkeybag(self) -> None:
        inr = bytes(range(16))
        key_y = classic_keybag.run439(inr)
        ct = bytes(range(64))
        pt = classic_keybag.decrypt_408(ct, key_y)
        self.assertEqual(
            pt.hex(),
            "6ed2999e71d38fb30825e428d681b117"
            "73bd6a0e8da1a23366597a3eef014b38"
            "2c8e74386c28352ee08047c2bc6e1a71"
            "6162d727c6ca5b7951a0a9863d0e42d7",
        )
        # x408's key derivation inverts x439's outer cascade, recovering AES_Enc(inr, _X439_KEY1)
        ecb = Cipher(algorithms.AES(classic_keybag._X439_KEY1), modes.ECB()).encryptor()
        eff_key = ecb.update(inr) + ecb.finalize()
        cbc_dec = Cipher(algorithms.AES(eff_key), modes.CBC(classic_keybag._X_IV)).decryptor()
        self.assertEqual(pt, cbc_dec.update(ct) + cbc_dec.finalize())

        # Full unmocked decrypt_subkeybag round-trip
        plain = _bootstrap_plain()
        mid18 = bytes(range(18))
        dsid = 0x1122334455667788
        traw = classic_keybag.traw_from_sbsync(plain, mid18)
        xraw = classic_keybag.x16_from_traw(traw)
        s_plain = bytes([*classic_keybag._D(xraw), *classic_keybag._D(traw)[16:255]])
        digest = hashlib.md5(struct.pack(">Q", dsid) + s_plain).digest()
        bag_inr = bytes(a ^ b for a, b in zip(digest, classic_keybag._INR_MASK))
        ecb_bag = Cipher(algorithms.AES(classic_keybag._X439_KEY1), modes.ECB()).encryptor()
        bag_eff_key = ecb_bag.update(bag_inr) + ecb_bag.finalize()

        h3 = b"\x00\x0a\x00\x02" + bytes(range(12))
        header_h3 = b"\x00\x08\x00\x09" + h3
        h2 = header_h3 + hmac.new(classic_keybag._H2_MAC_KEY, header_h3, "sha1").digest()
        pad = 64 - 1 - len(h2)
        plaintext = bytes([pad]) + h2 + bytes(pad)
        cbc_enc = Cipher(algorithms.AES(bag_eff_key), modes.CBC(classic_keybag._X_IV)).encryptor()
        bag = b"\x00\x08\x00\x09" + bytes(4) + cbc_enc.update(plaintext) + cbc_enc.finalize()

        result = classic_keybag.decrypt_subkeybag(bag, plain, dsid, mid18)
        self.assertEqual(result["h2"], h2)
        self.assertEqual(result["h3"], h3)
        self.assertEqual(result["inr"], bag_inr)
        self.assertEqual(result["Xraw"], xraw)
        self.assertEqual(result["Y"], classic_keybag.run439(bag_inr))


class ClassicKeybagIntegrationTests(unittest.TestCase):
    def test_account_fields_context_and_subkeybag_binding(self) -> None:
        from tests.test_classic_seed import _sinf2_with_metadata
        x16 = bytes(range(16))
        c384 = bytes((i * 5) & 0xFF for i in range(384))
        mid = bytes(range(60))
        sinf2 = _sinf2_with_metadata(0x01020304, 0x1122334455)
        ctx = classic_seed.ClassicSeedContext(account_fields=(x16, c384, mid))
        self.assertTrue(ctx.has_account_material)
        with mock.patch.object(
            classic_seed, "derive_seed_for_account_fields", return_value=b"F" * 384
        ) as derive:
            self.assertEqual(ctx.resolve_seed(sinf2), b"F" * 384)
            self.assertEqual(ctx.resolve_seed(sinf2), b"F" * 384)
            self.assertEqual(derive.call_count, 1)
        with self.assertRaises(ValueError):
            classic_seed.ClassicSeedContext(account_fields=(b"short", c384, mid))
        with self.assertRaises(ValueError):
            classic_seed.ClassicSeedContext(account_fields=(x16, bytes(383), mid))
        with self.assertRaises(ValueError):
            classic_seed.ClassicSeedContext(account_fields=(x16, c384, bytes(59)))

        ctx2 = classic_seed.ClassicSeedContext()
        with mock.patch.object(
            classic_keybag, "decrypt_subkeybag", return_value={"h3": b"h3"}
        ), mock.patch.object(
            classic_keybag, "derive_h3_account_fields", return_value=(x16, c384)
        ):
            self.assertTrue(ctx2.bind_subkeybag(
                b"bag", b"plain", dsid=1, mid18=bytes(18),
                android_id="0123456789abcdef", mid60=mid,
            ))
        self.assertEqual(ctx2.account_fields, (x16, c384, mid))
        with mock.patch.object(
            classic_keybag, "decrypt_subkeybag", return_value={"h3": b"h3"}
        ), mock.patch.object(
            classic_keybag, "derive_h3_account_fields", return_value=None
        ):
            self.assertFalse(ctx2.bind_subkeybag(
                b"bag", b"plain", dsid=1, mid18=bytes(18),
                android_id="0123456789abcdef", mid60=mid,
            ))
        self.assertEqual(ctx2.account_fields, (x16, c384, mid))

    def test_dispatch_document_thread_local_bootstrap_packet(self) -> None:
        profile = _profile()
        session = SimpleNamespace(dsid=12345, guid=profile.guid)
        captured: dict[str, bytes] = {}

        def fake_dispatch(client, session, adam_id, *, kbsync=b"", sbsync="",
                          guid=None, require_items=True):
            captured["packet"] = base64.b64decode(sbsync)
            return {"songList": [{"hls-playlist-url": "https://example.invalid/master.m3u8"}]}

        with mock.patch.object(
            subplayback, "request_sub_playback_dispatch", side_effect=fake_dispatch
        ):
            subplayback.prepare_dispatch_sbsync(bootstrap=True)
            doc = subplayback.dispatch_document(object(), session, profile, 12345)
            packet = subplayback.consume_dispatch_sbsync()
            self.assertEqual(len(packet), 628)
            self.assertEqual(packet, captured["packet"])
            self.assertIsNotNone(doc)
            doc2 = subplayback.dispatch_document(object(), session, profile, 12345)
            packet2 = subplayback.consume_dispatch_sbsync()
            self.assertIsNotNone(doc2)
            self.assertEqual(len(packet2), 708)
            self.assertEqual(packet2, captured["packet"])

    def test_runtime_reads_account_material_from_store_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            store = Path(tmp) / "store"
            state.mkdir()
            store.mkdir()
            mid = bytes(range(60))
            from tests.helpers import make_device_state_doc, make_sids_blob
            (store / "device.json").write_text(
                json.dumps(make_device_state_doc(mid)), encoding="utf-8"
            )
            (store / "IC-Info.sids").write_bytes(make_sids_blob(b"store-sids"))
            rt = Runtime.create(
                state, http=object(), clock=lambda: 1_700_000_000.0,
                store_state=store,
            )
            self.assertTrue(rt.classic_seed_ctx.has_account_material)
            self.assertEqual(
                rt.classic_seed_ctx.account_material[0],
                make_sids_blob(b"store-sids"),
            )

    def test_runtime_binds_subkeybag_fields_from_bootstrap_dispatch(self) -> None:
        profile = _profile()
        session = SimpleNamespace(dsid=12345, guid=profile.guid)
        bag = b"\x00\x08\x00\x09" + bytes(16)
        doc = {"subKeyBag": base64.b64encode(bag).decode("ascii")}
        mid18 = sbsync.machine_id18_from_guid(profile.guid)
        packet = sbsync.generate_sbsync(
            dsid=12345, sync_type=302, in60=bytes(profile.state.profile_data),
            machine_id18=mid18, context=bytes(12), timestamp=1796534400,
            nonce4=bytes(4), tlv8=bytes(48), bootstrap=True,
        )
        with tempfile.TemporaryDirectory() as tmp:
            rt = Runtime.create(Path(tmp), http=object(), clock=lambda: 1_700_000_000.0)
            with mock.patch.object(
                rt.classic_seed_ctx, "bind_subkeybag", return_value=True
            ) as bind:
                self.assertTrue(rt._bind_classic_subkeybag(
                    doc, packet, session=session, store_profile=profile,
                ))
                bind.assert_called_once()
                args, kwargs = bind.call_args
                self.assertEqual(args, (bag, sbsync.decrypt_sbsync(
                    packet, dsid=12345, machine_id18=mid18,
                )["plaintext"]))
                self.assertEqual(kwargs["dsid"], 12345)
                self.assertEqual(kwargs["mid18"], mid18)
                self.assertEqual(kwargs["android_id"], profile.android_id)
                self.assertEqual(kwargs["mid60"], bytes(profile.state.profile_data))
                self.assertFalse(rt._bind_classic_subkeybag(
                    doc, None, session=session, store_profile=profile,
                ))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
