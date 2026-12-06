import datetime
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from hiro.auth.sap_certificate import certificate_parameters, split_chain


def make_certificate() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'FPS test')])
    now = datetime.datetime(2024, 1, 1)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(0x0102030405060708)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


class CertificateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.der = make_certificate()

    def test_container_round_trip(self) -> None:
        container = bytes([1, 1]) + len(self.der).to_bytes(4, 'big') + self.der
        chain, tail = split_chain(container)
        self.assertEqual(chain, [self.der])
        self.assertEqual(tail, b'')

    def test_parameters_extracted(self) -> None:
        container = bytes([1, 1]) + len(self.der).to_bytes(4, 'big') + self.der
        parsed = certificate_parameters(container)
        certificate = x509.load_der_x509_certificate(self.der)
        modulus = certificate.public_key().public_numbers().n
        self.assertEqual(parsed.modulus, modulus.to_bytes(256, 'big'))
        self.assertEqual(parsed.identifier, bytes.fromhex('0102030405060708'))

    def test_rejects_wrong_version(self) -> None:
        with self.assertRaises(ValueError):
            split_chain(bytes([2, 1]) + len(self.der).to_bytes(4, 'big') + self.der)

    def test_rejects_truncated_certificate(self) -> None:
        container = bytes([1, 1]) + (len(self.der) + 10).to_bytes(4, 'big') + self.der
        with self.assertRaises(ValueError):
            split_chain(container)
