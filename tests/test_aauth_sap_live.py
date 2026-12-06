import json
import unittest
from pathlib import Path

from hiro.auth.sap import SapEntropy, SapSession

FIXTURE = Path(__file__).resolve().parent.parent / 'dev' / 'tools' / 'oracle' / 'fixture'


class LiveSapReplayTests(unittest.TestCase):
    """Replays a 1428-byte setup reply captured from the real SAP endpoint."""

    def setUp(self) -> None:
        reply_path = FIXTURE / 'sap_reply.bin'
        entropy_path = FIXTURE / 'sap_entropy.json'
        if not reply_path.exists() or not entropy_path.exists():
            self.skipTest('no captured SAP reply')
        self.reply = reply_path.read_bytes()
        data = json.loads(entropy_path.read_text(encoding='utf-8'))
        self.container = bytes.fromhex(data['certificate_container'])
        self.entropy = SapEntropy(
            initial=bytes.fromhex(data['initial']),
            profile=bytes.fromhex(data['profile']),
            certificate=bytes.fromhex(data['certificate']),
        )

    def test_finish_accepts_real_reply(self) -> None:
        session = SapSession(self.container, self.entropy)
        self.assertEqual(len(session.request), 354)
        session.finish(self.reply)
        self.assertTrue(session.ready())
        self.assertIn(len(session.blob), (448, 464))

    def test_signature_layout_from_real_session(self) -> None:
        session = SapSession(self.container, self.entropy)
        session.finish(self.reply)
        signature = session.sign(b'{"probe":1}', nonce=bytes(range(16)))
        self.assertEqual(signature[0], 2)
        self.assertEqual(signature[1:17], bytes(range(16)))
        self.assertEqual(int.from_bytes(signature[33:37], 'big'), len(session.blob))
        self.assertEqual(len(signature), 37 + len(session.blob))

    def test_tampered_reply_is_rejected(self) -> None:
        session = SapSession(self.container, self.entropy)
        tampered = bytearray(self.reply)
        tampered[1] ^= 0xFF
        with self.assertRaises(Exception):
            session.finish(bytes(tampered))
