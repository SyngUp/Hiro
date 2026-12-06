import unittest

from hiro.auth.sap import (
    PAYLOAD_PADDING,
    PROFILE_PATTERN,
    SapEntropy,
    SapSession,
    make_profile_certificate,
    make_profile_info,
    make_session_blob,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import datetime


def certificate_container() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'FPS test')])
    now = datetime.datetime(2024, 1, 1)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x1122334455667788)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    der = certificate.public_bytes(serialization.Encoding.DER)
    return bytes([1, 1]) + len(der).to_bytes(4, 'big') + der


class ProfileTests(unittest.TestCase):
    def test_padding_and_pattern_lengths(self) -> None:
        self.assertEqual(len(PAYLOAD_PADDING), 11)
        self.assertEqual(len(PROFILE_PATTERN), 3)
        self.assertEqual(len(make_profile_certificate()), 256)

    def test_profile_info_length_range(self) -> None:
        for tail in (0, 8, 16):
            entropy = bytes(32) + bytes([tail])
            info = make_profile_info(entropy)
            self.assertEqual(len(info), 16 + tail % 17)

    def test_blob_length_depends_on_profile(self) -> None:
        certificate = make_profile_certificate()
        ticket = bytes(159)
        self.assertEqual(len(make_session_blob(certificate, bytes(16), bytes(16), ticket)), 448)
        self.assertEqual(len(make_session_blob(certificate, bytes(17), bytes(16), ticket)), 464)
        self.assertEqual(len(make_session_blob(certificate, bytes(32), bytes(16), ticket)), 464)

    def test_blob_rejects_bad_inputs(self) -> None:
        certificate = make_profile_certificate()
        with self.assertRaises(ValueError):
            make_session_blob(bytes(255), bytes(16), bytes(16), bytes(159))
        with self.assertRaises(ValueError):
            make_session_blob(certificate, bytes(15), bytes(16), bytes(159))
        with self.assertRaises(ValueError):
            make_session_blob(certificate, bytes(16), bytes(16), bytes(158))


class SessionTests(unittest.TestCase):
    def test_initial_request_layout(self) -> None:
        session = SapSession(certificate_container())
        self.assertEqual(len(session.request), 354)
        self.assertEqual(session.request[0], 1)
        self.assertEqual(session.request[1], 8)
        self.assertEqual(session.request[2:10], bytes.fromhex('1122334455667788'))
        self.assertFalse(session.ready())

    def test_finish_rejects_bad_reply(self) -> None:
        session = SapSession(certificate_container())
        with self.assertRaises(ValueError):
            session.finish(bytes(1428))
        with self.assertRaises(ValueError):
            session.finish(bytes(1427))

    def test_random_entropy_is_nonzero(self) -> None:
        entropy = SapEntropy.random()
        self.assertEqual(len(entropy.initial), 104)
        self.assertEqual(len(entropy.profile), 33)
        self.assertNotIn(0, entropy.certificate)

    def test_sign_requires_established_session(self) -> None:
        session = SapSession(certificate_container())
        with self.assertRaises(ValueError):
            session.sign(b'x')
