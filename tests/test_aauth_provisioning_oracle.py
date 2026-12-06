import unittest
from pathlib import Path

from hiro.auth.provisioning_messages import BodyEntropy
from hiro.auth.provisioning_session import StoreProvisioningSession
from hiro.auth.provisioning import transform_end_digest

ORACLE = Path(__file__).resolve().parent.parent / 'dev' / 'tools' / 'oracle'


class ProvisioningOracleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.vectors_file = ORACLE / 'vectors' / 'sap.txt'
        self.challenge_file = ORACLE / 'fixture' / 'challenge.bin'
        if not self.vectors_file.exists() or not self.challenge_file.exists():
            self.skipTest('oracle vectors not generated')
        self.vectors = {}
        for line in self.vectors_file.read_text(encoding='utf-8').splitlines():
            parts = line.split()
            if len(parts) == 3:
                self.vectors[parts[0]] = bytes.fromhex(parts[2])

    def _session(self) -> StoreProvisioningSession:
        body = bytes((index * 2 + 1) & 0xFF for index in range(84))
        entropy = BodyEntropy(
            session_random=body[0:32], first_nonce=body[32:52],
            second_nonce=body[52:72], padding=body[72:84],
        )
        selector = bytes((index + 1) & 0xFF for index in range(64))
        hardware = bytes((index * 13 + 4) & 0xFF for index in range(20))
        nonce = bytes((index * 11 + 5) & 0xFF for index in range(16))
        return StoreProvisioningSession(
            self.challenge_file.read_bytes(), selector, hardware, entropy, nonce, 1700000000,
        )

    def test_packet_matches_reference(self) -> None:
        if 'prov_packet' not in self.vectors:
            self.skipTest('provisioning vector missing')
        packet = self._session().request()
        self.assertEqual(len(packet), 260)
        self.assertEqual(packet, self.vectors['prov_packet'])

    def test_digest_transform_keeps_tail(self) -> None:
        import hashlib
        digest = hashlib.sha1(b'abc').digest()
        transformed = transform_end_digest(digest, bytes(16))
        self.assertEqual(len(transformed), 20)
        self.assertEqual(transformed[16:], digest[16:])
