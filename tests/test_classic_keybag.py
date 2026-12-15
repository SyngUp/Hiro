"""Unit tests for pure-Python subKeyBag import and h3 account-field selection."""
from __future__ import annotations

import base64
import hmac
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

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
    def test_patched_sids_ir_contains_h3_blocks(self) -> None:
        image = classic_sids._load_image()
        for address in (0x641334, 0x64133A, 0x641F26, 0x641F2A, 0x641F3C):
            self.assertIn(address, image.records)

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
            classic_keybag.x16_from_traw(b"short")
        with self.assertRaises(ValueError):
            classic_keybag.run439(b"short")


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
