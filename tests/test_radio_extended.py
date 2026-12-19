"""Tests for ExtendedCK handling in request_radio_ckc."""

from __future__ import annotations

import base64
import unittest
from types import SimpleNamespace
from unittest import mock

from hiro import ckc as ckc_mod
from hiro import media_pipeline, radio, spc as spc_mod
from hiro.errors import CkcError, FpsError
from tests.test_radio import _make_test_cert


class ExtendedCkcTests(unittest.TestCase):
    def test_request_radio_ckc_accepts_extended_video_format(self) -> None:
        cert_der, _ = _make_test_cert()
        blend = base64.b64encode(b"extended-ckc").decode("ascii")
        key_uri = "skd://itunes.apple.com/p828454411/c0"
        content_iv = bytes(range(16))
        artifact = spc_mod.build_spc(cert_der, key_uri, 0, seed=1234)
        fake_ext = SimpleNamespace(content_iv=content_iv)
        fake_meta = SimpleNamespace(extended_ck=fake_ext)
        with mock.patch.object(spc_mod, "build_spc", return_value=artifact), \
             mock.patch.object(ckc_mod, "parse_ckc", return_value=object()), \
             mock.patch.object(ckc_mod, "unwrap_ckc", side_effect=CkcError("extended")), \
             mock.patch.object(ckc_mod, "decrypt_ckc_slabs", return_value=()), \
             mock.patch.object(ckc_mod, "inspect_ckc_slabs", return_value=fake_meta), \
             mock.patch.object(ckc_mod, "decrypt_extended_blob_payload", return_value=b"payload") as decrypt_ext:
            material = radio.request_radio_ckc(
                object(), object(), key_uri, cert_der,
                key_server_url="https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/acquireWebPlaybackLicense",
                ckc=blend, spc_seed=1234,
            )
        decrypt_ext.assert_called_once_with(fake_ext, artifact.materials.sk)
        self.assertTrue(material.extended)
        self.assertEqual(material.key, b"")
        self.assertEqual(material.iv, content_iv)
        self.assertEqual(material.ckc_bytes, b"extended-ckc")
        self.assertEqual(material.extended_payload, b"payload")

    def test_request_radio_ckc_preserves_unwrap_error_when_slab_fallback_fails(self) -> None:
        cert_der, _ = _make_test_cert()
        blend = base64.b64encode(b"bad-ckc").decode("ascii")
        key_uri = "skd://itunes.apple.com/p828454411/c0"
        with mock.patch.object(ckc_mod, "parse_ckc", return_value=object()), \
             mock.patch.object(ckc_mod, "unwrap_ckc", side_effect=CkcError("original unwrap error")), \
             mock.patch.object(ckc_mod, "decrypt_ckc_slabs", side_effect=CkcError("secondary slab error")):
            with self.assertRaisesRegex(CkcError, "original unwrap error"):
                radio.request_radio_ckc(
                    object(), object(), key_uri, cert_der,
                    key_server_url="https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/acquireWebPlaybackLicense",
                    ckc=blend, spc_seed=1234,
                )

    def test_extract_radio_license_ckc_reports_failure_type_and_message(self) -> None:
        reply = {
            "status": -1002,
            "errorCode": 0,
            "failureType": "3062",
            "customerMessage": "You've Reached Your Device Limit",
        }
        with self.assertRaises(FpsError) as ctx:
            radio._extract_radio_license_ckc(reply, "webplayback")
        self.assertIn("failureType=3062", str(ctx.exception))
        self.assertIn("You've Reached Your Device Limit", str(ctx.exception))
        self.assertEqual(ctx.exception.detail.get("failure_type"), "3062")

    def test_join_media_url_preserves_query_before_fragment(self) -> None:
        joined = media_pipeline._join_media_url(
            "https://cdn.example/dir/index.m3u8?accessKey=abc",
            "seg0.m4s#part",
        )
        self.assertEqual(joined, "https://cdn.example/dir/seg0.m4s?accessKey=abc#part")


if __name__ == "__main__":
    unittest.main()
