"""Tests for ExtendedCK handling in request_radio_ckc."""

from __future__ import annotations

import base64
import unittest
from types import SimpleNamespace
from unittest import mock

from hiro import ckc as ckc_mod
from hiro import radio, spc as spc_mod
from hiro.errors import CkcError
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


if __name__ == "__main__":
    unittest.main()
