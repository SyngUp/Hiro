import unittest

from hiro.deprecated.srp import GROUP_PRIME, SrpClient, encode_number, password_key
from tests._fixtures_auth import SrpServer


class NumberTests(unittest.TestCase):
    def test_group_prime_is_2048_bit(self) -> None:
        self.assertEqual(GROUP_PRIME.bit_length(), 2048)

    def test_encode_number_is_minimal(self) -> None:
        self.assertEqual(encode_number(0), b'\x00')
        self.assertEqual(encode_number(1), b'\x01')
        self.assertEqual(encode_number(256), b'\x01\x00')


class HandshakeTests(unittest.TestCase):
    def test_client_and_server_agree(self) -> None:
        salt = bytes(range(16))
        server = SrpServer('user@example.com', 'hunter2', salt, 1000, secret=bytes(range(32)))
        client = SrpClient(secret=bytes(range(32, 64)))
        client_proof, server_proof, client_key = client.compute_proof(
            server.public_bytes(), salt, 1000, 'user@example.com', 'hunter2',
        )
        expected_proof, expected_server, server_key = server.finish(client.public_bytes())
        self.assertEqual(client_key, server_key)
        self.assertEqual(client_proof, expected_proof)
        self.assertEqual(server_proof, expected_server)

    def test_wrong_password_fails_proof(self) -> None:
        salt = bytes(range(16))
        server = SrpServer('user@example.com', 'hunter2', salt, 1000, secret=bytes(range(32)))
        client = SrpClient(secret=bytes(range(32, 64)))
        client_proof, _, _ = client.compute_proof(server.public_bytes(), salt, 1000, 'user@example.com', 'wrong')
        expected_proof, _, _ = server.finish(client.public_bytes())
        self.assertNotEqual(client_proof, expected_proof)

    def test_s2k_fo_changes_password_hashing(self) -> None:
        salt = bytes(range(16))
        self.assertNotEqual(password_key('pw', salt, 10), password_key('pw', salt, 10, hex_password=True))

    def test_rejects_bad_iterations(self) -> None:
        with self.assertRaises(ValueError):
            password_key('pw', bytes(16), 0)

    def test_rejects_zero_server_public(self) -> None:
        client = SrpClient(secret=bytes(range(32)))
        with self.assertRaises(ValueError):
            client.compute_proof(bytes(256), bytes(16), 10, 'u', 'p')
