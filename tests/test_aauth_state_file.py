import hashlib
import unittest

from hiro.auth.adi_state import StateBody
from hiro.auth.file_key import derive_file_key_digest
from tests._fixtures_auth import (
    encode_bound_state_file,
    encode_state_file_body,
    native_state_binding,
    serialize_state_body,
)
from hiro.auth.state_file import (
    compute_state_file_tag,
    decode_bound_state_file,
    decode_state_file_body,
    derive_state_file_body_key,
    derive_state_file_tag_key,
    parse_state_body,
    parse_state_file,
    state_file_profile_hash,
    state_parameters,
    verify_state_file_tag,
)

from hiro.auth.adi_core import aes_block_encrypt

PROFILE_STORE = 0xFFFFFFFFFFFFFFFF


def make_body() -> StateBody:
    return StateBody(
        profile=PROFILE_STORE,
        profile_data=bytes(range(60)),
        secondary=bytes((index * 7 + 3) & 0xFF for index in range(272)),
        encrypted_seed=bytes((index * 5 + 1) & 0xFF for index in range(32)),
        extra_data=bytes(range(8)),
    )


class ParameterTests(unittest.TestCase):
    def test_layout_is_consistent(self) -> None:
        parameters = state_parameters()
        self.assertEqual(len(parameters.program_key), 16)
        self.assertEqual(len(parameters.field_mask), 16)
        self.assertEqual(len(parameters.record_tags), 6)
        self.assertNotEqual(parameters.outer_tag, 0)
        self.assertEqual(len(set(parameters.record_tags)), 6)


class BodyTests(unittest.TestCase):
    def test_round_trip(self) -> None:
        body = make_body()
        parameters = state_parameters()
        area = 8 + 60 + 272 + 32 + 8 + 40
        unpadded = 12 + area
        padding = bytes((16 - unpadded % 16) % 16)
        encoded = serialize_state_body(body, padding)
        self.assertEqual(len(encoded) % 16, 0)
        restored = parse_state_body(encoded)
        self.assertEqual(restored.profile, body.profile)
        self.assertEqual(restored.profile_data, body.profile_data)
        self.assertEqual(restored.secondary, body.secondary)
        self.assertEqual(restored.encrypted_seed, body.encrypted_seed)
        self.assertEqual(restored.extra_data, body.extra_data)

    def test_bad_padding_rejected(self) -> None:
        with self.assertRaises(ValueError):
            serialize_state_body(make_body(), bytes(3))


class CipherTests(unittest.TestCase):
    def test_body_cipher_round_trip(self) -> None:
        key = bytes(range(16))
        iv = bytes(range(16, 32))
        body = bytes((index * 11) & 0xFF for index in range(96))
        cipher = encode_state_file_body(body, key, iv)
        self.assertEqual(len(cipher), len(body))
        self.assertNotEqual(cipher, body)
        self.assertEqual(decode_state_file_body(cipher, key, iv), body)

    def test_body_cipher_rejects_partial_blocks(self) -> None:
        with self.assertRaises(ValueError):
            encode_state_file_body(bytes(17), bytes(16), bytes(16))


class BoundFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.digest = bytes(range(16))
        self.body = bytes((index * 13 + 5) & 0xFF for index in range(64))
        self.prefix = bytes(range(24))
        self.iv = bytes(range(32, 48))

    def test_round_trip(self) -> None:
        file = encode_bound_state_file(self.digest, self.body, 1, self.prefix, self.iv)
        view = parse_state_file(file)
        self.assertEqual(view.version, 1)
        self.assertEqual(view.prefix, self.prefix)
        self.assertEqual(view.iv, self.iv)
        self.assertTrue(verify_state_file_tag(file, derive_state_file_tag_key(self.digest)))
        self.assertEqual(decode_bound_state_file(self.digest, file), self.body)

    def test_wrong_digest_fails_authentication(self) -> None:
        file = encode_bound_state_file(self.digest, self.body, 1, self.prefix, self.iv)
        with self.assertRaises(ValueError):
            decode_bound_state_file(bytes(16), file)

    def test_tampered_ciphertext_fails(self) -> None:
        file = bytearray(encode_bound_state_file(self.digest, self.body, 1, self.prefix, self.iv))
        file[8 + len(self.prefix) + 16] ^= 0xFF
        with self.assertRaises(ValueError):
            decode_bound_state_file(self.digest, bytes(file))


class NameTests(unittest.TestCase):
    def test_profile_hash_parsing(self) -> None:
        self.assertIsNone(state_file_profile_hash('adi.pb'))
        self.assertEqual(state_file_profile_hash('adi-1a2b3c4d.pb'), 0x1A2B3C4D)
        with self.assertRaises(ValueError):
            state_file_profile_hash('wrong.pb')

    def test_native_binding_offset(self) -> None:
        self.assertEqual(native_state_binding(0), 0x6D50370C)
        self.assertEqual(native_state_binding(0xFFFFFFFF), 0x6D50370B)

    def test_body_key_is_deterministic(self) -> None:
        first = derive_state_file_body_key(bytes(16))
        self.assertEqual(len(first), 16)
        self.assertEqual(first, derive_state_file_body_key(bytes(16)))
        self.assertNotEqual(first, derive_state_file_body_key(bytes([1] * 16)))


# Oracle vectors from tools/oracle/harness.cpp (WSL Ubuntu-25.04 build).
# Inputs: hardware[i] = i*3+7, prefix[i] = i*11+2, iv[i] = i+16, binding 0x12345678.
ORACLE_HARDWARE = bytes((index * 3 + 7) & 0xFF for index in range(20))
ORACLE_PREFIX = bytes((index * 11 + 2) & 0xFF for index in range(24))
ORACLE_IV = bytes(range(16, 32))
ORACLE_BINDING = 0x12345678
ORACLE_FILE_KEY_DIGEST = "5556913f4216d0b838ee3788b0aba569"
ORACLE_STATE_BODY = bytes.fromhex(
    "008a443e8b30b495e5b6807febe0895f008a443744f66b591a497e24fff5d448008a4403bb0896a5e1b387dcd7c9bb63"
    "0c874a30ab1886b5f1a397ccc7d9ab731c975a209b28b685c193a7fcf7e99b432ca76a108b38a695d183b7ece7f98b53"
    "63b9640abb0995b6e6bc90c3c0e69c5c3bc80d6fec57f1ca96cc005350562cccab38fdff7cc7417a065c702320c6bc7c"
    "1ba86d0f8c37d1eab6ece0b3b0b6ccec8b18dd9f1ca7211a267c500300265c9cfb884d2fac17b18ad68cc0939096ec0c"
    "6bf83dbf3c87013a461c306360067cbcdb68adcf4cf791aaf6aca0f3f0f68c2c4bd81d5fdc67e1da663c104340661cdc"
    "bb488def6cd7714a164c80d3d0d6ac4c2bb87d7ffc47c1fa86dcf0a3a0463cfc9b28ed8f0cb7516a366c603330364c6c"
    "0b985d1f9c27a19aa6fcd08380a6dc1c7b08cdaf2c97310a560c401310166c8ceb78bd3fbc0781bac69cb0e3e086fc3c"
    "5be82d4fcc77112a762c207370760caccb589ddf5ce7615ae6bc90c3c0e69c5c3bc80d6fec57f1cad7bcb1ebdfc0b148"
    "018c4f2fae138b82cc98b2e3e282f62451dc1f5fde63fbd29cc80253525226f48ff8f423bb0994aee5b783d8dbc5b76f"
)
ORACLE_STATE_BOUND = bytes.fromhex(
    "0000000100000018020d18232e39444f5a65707b86919ca7b2bdc8d3dee9f4ff101112131415161718191a1b1c1d1e1f"
    "1073893dfeca035bc10305e6f741cb7d73ce1cc014a6df999ec117fa83e3d3f25dfbab324056a55a29a1740abc07ad5c"
    "d284d60923f5a09b96c6890549d1876e07b69f80b02d3d332ae6f3bd6ba4b44cdd372eb28ab2da1e1f2c1552c78ac873"
    "bd7ef6f7f0e4f43294e5bf43e878c7426c4b9e1ee6434f736c8e0ac676c294d2b2c642778545b248692948f629904536"
    "9f0d403b543e515860d874bb8968414f1678443da7dc3a8f6df9e6a3b318f894d8ab2729b037c1dca6600dafc160be33"
    "1b476a56e659ab75d370fdc2b307535e478a95b2f1e50cc51687fa0128cfebf64563cca160c564b133658c6ae7e7f7d6"
    "38fd27c327a854db5f46cd570e36c8a075ff864bc3ad9bd863f9d3a22dad5f7be307849da1dfa9eb71958133cfc92cf5"
    "cfc8ee89dd3b4cddbcf1fa2a7513eb7d13a9c584db2c26dac2ff95b77996c9343da023da77856882807127fea2bf8198"
    "57b8676f89f10003d71a3e34c369d928c5c09de87fe36ba28309a1af9802e90564333a48d45f16ef602b90c1ec1ae947"
    "56bc92d16a64b8f9e7876fef470a25fefada52d1febfb43ca330e9e3ff7a80a2d32e32dd93b628a116bca2a08edf32ed"
    "d8b73557bd47f108f84c714d3e1648c062af317c"
)


class BoundStateFileOracleTest(unittest.TestCase):
    def test_derived_digest_matches_oracle(self):
        digest = derive_file_key_digest(ORACLE_HARDWARE, ORACLE_PREFIX, ORACLE_BINDING)
        self.assertEqual(digest.hex(), ORACLE_FILE_KEY_DIGEST)

    def test_encode_bound_state_file_matches_oracle(self):
        digest = derive_file_key_digest(ORACLE_HARDWARE, ORACLE_PREFIX, ORACLE_BINDING)
        bound = encode_bound_state_file(digest, ORACLE_STATE_BODY, 1, ORACLE_PREFIX, ORACLE_IV)
        self.assertEqual(len(ORACLE_STATE_BOUND), 4 + 4 + 24 + 16 + len(ORACLE_STATE_BODY) + 20)
        self.assertEqual(bound, ORACLE_STATE_BOUND)

    def test_decode_bound_state_file_roundtrip(self):
        digest = derive_file_key_digest(ORACLE_HARDWARE, ORACLE_PREFIX, ORACLE_BINDING)
        self.assertEqual(decode_bound_state_file(digest, ORACLE_STATE_BOUND), ORACLE_STATE_BODY)

    def test_tag_covers_file_after_version_word(self):
        digest = derive_file_key_digest(ORACLE_HARDWARE, ORACLE_PREFIX, ORACLE_BINDING)
        key = derive_state_file_tag_key(digest)
        self.assertTrue(verify_state_file_tag(ORACLE_STATE_BOUND, key))
        tampered = bytearray(ORACLE_STATE_BOUND)
        tampered[8] ^= 0x01
        self.assertFalse(verify_state_file_tag(bytes(tampered), key))
        manual = hashlib.sha1(ORACLE_STATE_BOUND[4:-20]).digest()
        self.assertEqual(ORACLE_STATE_BOUND[-20:], aes_block_encrypt(key, manual[:16]) + manual[16:20])
        broken_version = bytearray(ORACLE_STATE_BOUND)
        broken_version[0] ^= 0xFF
        with self.assertRaises(ValueError):
            verify_state_file_tag(bytes(broken_version), key)
