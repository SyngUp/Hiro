import unittest
from pathlib import Path

from hiro.auth.sap import SapEntropy, SapSession, make_session_blob

VECTORS = Path(__file__).resolve().parent.parent / 'dev' / 'tools' / 'oracle' / 'vectors' / 'sap.txt'


def load_vectors() -> dict:
    if not VECTORS.exists():
        return {}
    data = {}
    for line in VECTORS.read_text(encoding='utf-8').splitlines():
        parts = line.split()
        if len(parts) == 3:
            data[parts[0]] = bytes.fromhex(parts[2])
        elif len(parts) == 2 and parts[1].isdigit():
            data[parts[0]] = b''
    return data


class SapOracleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.vectors = load_vectors()
        if 'sap_request' not in self.vectors:
            self.skipTest('oracle vectors not generated')
        self.der = (VECTORS.parent.parent / 'fixture' / 'fps_test.der').read_bytes()
        self.container = bytes([1, 1]) + len(self.der).to_bytes(4, 'big') + self.der

    def _entropy(self) -> SapEntropy:
        return SapEntropy(
            initial=bytes((index * 3 + 5) & 0xFF for index in range(104)),
            profile=bytes((index * 7 + 1) & 0xFF for index in range(33)),
            certificate=bytes((index + 1) & 0xFF for index in range(16)),
        )

    def test_initial_request_matches_reference(self) -> None:
        session = SapSession(self.container, self._entropy())
        self.assertEqual(session.request, self.vectors['sap_request'])

    def test_session_blob_matches_reference(self) -> None:
        blob = make_session_blob(
            bytes(range(256)),
            bytes((index * 2 + 1) & 0xFF for index in range(16)),
            bytes((index * 3 + 2) & 0xFF for index in range(16)),
            bytes((index * 5 + 3) & 0xFF for index in range(159)),
            66,
        )
        self.assertEqual(blob, self.vectors['session_blob'])

    def test_request_is_not_trivially_reproducible_across_entropy(self) -> None:
        other = SapSession(self.container, SapEntropy(
            initial=bytes(104), profile=bytes(33), certificate=bytes([1] * 16)))
        self.assertNotEqual(other.request, self.vectors['sap_request'])
