"""Unit tests for pure-Python kbsync (00040004, 164B) generation."""
from __future__ import annotations

import base64
import glob
import plistlib
import re
import unittest
from pathlib import Path

from hiro import kbsync


class KbsyncUnitTests(unittest.TestCase):
    def test_hardware_from_guid_variants_and_errors(self) -> None:
        self.assertEqual(kbsync.hardware_from_guid('604D45F6536A'), bytes.fromhex('604d45f6536a'))
        mid18 = bytes(range(1, 19))
        dotted = mid18.hex() + '.00000000000000.00000000000000'
        self.assertEqual(kbsync.hardware_from_guid(dotted), mid18)
        hw20 = bytes(range(1, 21))
        self.assertEqual(kbsync.hardware_from_guid(hw20.hex()), hw20)

        for bad in ('', '   ', 'zzzz', '01020304', '00' * 10):
            with self.assertRaises(ValueError):
                kbsync.hardware_from_guid(bad)

    def test_padded_integer_roundtrip_and_bounds(self) -> None:
        for val in (0, 1, 52, 0x12345, (1 << 27) - 1):
            r = 0x5A3C91E7
            enc = kbsync.padded_integer(val, r)
            dec_val, dec_rand = kbsync.decode_padded_integer(enc)
            self.assertEqual(dec_val, val)
            w = 1 if val == 0 else val.bit_length()
            self.assertEqual(dec_rand, (r & ((1 << (27 - w)) - 1)))
        with self.assertRaises(ValueError):
            kbsync.padded_integer(-1, 0)
        with self.assertRaises(ValueError):
            kbsync.padded_integer(1 << 27, 0)

    def test_generate_verify_decrypt_roundtrip_all_hw_lengths(self) -> None:
        dsid = 0x0123456789ABCDEF
        for hlen in (6, 18, 20):
            hw = bytes((i * 13 + 7) & 0xFF for i in range(hlen))
            pkt = kbsync.generate_kbsync(dsid, hw, tx_type=1)
            self.assertEqual(len(pkt), 164)
            self.assertEqual(pkt[:4], b'\x00\x04\x00\x04')
            self.assertTrue(kbsync.verify_kbsync(pkt, dsid, hw))
            self.assertNotIn(0, pkt[4:16])

            parsed = kbsync.decrypt_kbsync(pkt, dsid, hw)
            self.assertEqual(parsed["record_length"], 0x69)
            self.assertEqual(parsed["magic_hi"], 0x0149)
            self.assertEqual(parsed["field_42"], 0x0042)
            self.assertEqual(parsed["tlv_tag"], 0x0006)
            self.assertEqual(parsed["tlv_len"], 0x0004)
            self.assertEqual(parsed["tx_type"], 1)
            self.assertEqual(parsed["sub_len"], 0x41)
            self.assertEqual(parsed["sub_version"], 1)
            self.assertEqual(parsed["padded_1_val"], 1)
            self.assertEqual(parsed["fixed_magic"], 0x92DA105C)
            self.assertEqual(parsed["padded_52_val"], 52)
            self.assertLess(parsed["nonce31"], 0x80000000)
            self.assertEqual(len(parsed["payload48"]), 48)
            self.assertEqual(len(parsed["trailer16"]), 16)
            self.assertNotIn(0, parsed["payload48"])
            self.assertNotIn(0, parsed["trailer16"])
            self.assertEqual(parsed["padding19"], bytes(19))

            # Tamper checks
            bad_mac = bytearray(pkt)
            bad_mac[-1] ^= 0x01
            self.assertFalse(kbsync.verify_kbsync(bytes(bad_mac), dsid, hw))
            self.assertFalse(kbsync.verify_kbsync(pkt, dsid + 1, hw))
            bad_hw = bytearray(hw)
            bad_hw[0] ^= 0x01
            self.assertFalse(kbsync.verify_kbsync(pkt, dsid, bytes(bad_hw)))

    def test_deterministic_replay_and_invalid_inputs(self) -> None:
        dsid = 0x1122334455
        guid = '112233445566'
        ctx = bytes(range(1, 13))
        p48 = bytes(range(1, 49))
        t16 = bytes(range(101, 117))
        pkt1 = kbsync.generate_kbsync_for_guid(
            dsid, guid, context=ctx, rand1=0x12345, rand52=0x6789, nonce31=0x13579BDF,
            payload48=p48, trailer16=t16,
        )
        pkt2 = kbsync.generate_kbsync(
            dsid, bytes.fromhex(guid), context=ctx, rand1=0x12345, rand52=0x6789,
            nonce31=0x13579BDF, payload48=p48, trailer16=t16,
        )
        self.assertEqual(pkt1, pkt2)
        with self.assertRaises(ValueError):
            kbsync.derive_inner_key(0, bytes(6), ctx)
        with self.assertRaises(ValueError):
            kbsync.derive_inner_key(dsid, bytes(7), ctx)
        with self.assertRaises(ValueError):
            kbsync.derive_inner_key(dsid, bytes(6), bytes(11))

    def test_historical_16_samples_exact_replay_when_present(self) -> None:
        repo = Path(__file__).resolve().parents[1]
        req_files = glob.glob(str(repo / 'dev' / 'play-reqs' / '*63016*'))
        tls_path = repo / 'dev' / 'tmp' / 'tls22.bin'
        if not req_files or not tls_path.exists():
            self.skipTest('local historical kbsync samples not present')

        txt = Path(req_files[0]).read_bytes()
        m_dsid = re.search(rb'X-Dsid:\s*(\d+)', txt, re.IGNORECASE)
        self.assertIsNotNone(m_dsid)
        dsid = int(m_dsid.group(1))
        idx = txt.find(b'<?xml')
        pl = plistlib.loads(txt[idx : txt.find(b'</plist>', idx) + 8])
        samples = [('63016', pl['guid'], pl['kbsync'])]

        tls_data = tls_path.read_bytes()
        for i, m in enumerate(re.finditer(rb'<key>kbsync</key>\s*<data>([^<]+)</data>', tls_data)):
            win = tls_data[max(0, m.start() - 1500) : m.end() + 600]
            g = re.search(rb'<key>guid</key>\s*<string>([^<]+)</string>', win)
            self.assertIsNotNone(g)
            samples.append((f'tls22_{i:02d}', g.group(1).decode(), base64.b64decode(m.group(1))))

        self.assertGreaterEqual(len(samples), 16)
        for name, guid, raw_pkt in samples:
            hw = kbsync.hardware_from_guid(guid)
            self.assertTrue(kbsync.verify_kbsync(raw_pkt, dsid, hw), f"MAC mismatch on {name}")
            parsed = kbsync.decrypt_kbsync(raw_pkt, dsid, hw)
            rebuilt = kbsync.generate_kbsync(
                dsid,
                hw,
                context=parsed["context"],
                tx_type=parsed["tx_type"],
                rand1=parsed["padded_1_rand"],
                rand52=parsed["padded_52_rand"],
                nonce31=parsed["nonce31"],
                payload48=parsed["payload48"],
                trailer16=parsed["trailer16"],
            )
            self.assertEqual(rebuilt, raw_pkt, f"exact 164B replay mismatch on {name}")


if __name__ == '__main__':
    unittest.main()
