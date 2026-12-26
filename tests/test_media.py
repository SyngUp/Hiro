import unittest

from hiro.crypto import cbc_encrypt, ecb_decrypt
from hiro.media import decrypt_fragment, decrypt_subsamples, iter_boxes, parse_trex_default_sizes
from hiro.errors import MediaError
from tests.helpers import fixture


def encrypt_blocks(key: bytes, iv: bytes, data: bytes) -> bytes:
    aligned = len(data) // 16 * 16
    return (cbc_encrypt(key, iv, data[:aligned]) if aligned else b'') + data[aligned:]


class SubsampleTests(unittest.TestCase):
    def test_full_sample_round_trip(self) -> None:
        key = bytes(range(16))
        iv = bytes(range(16))
        plain = bytes(range(64))
        encrypted = encrypt_blocks(key, iv, plain)
        self.assertEqual(decrypt_subsamples(encrypted, iv, key, ()), plain)

    def test_subsample_layout_keeps_clear_bytes(self) -> None:
        key = bytes(range(16))
        iv = bytes(range(16))
        clear_a = b'A' * 5
        plain_b = bytes(range(32))
        sample = clear_a + encrypt_blocks(key, iv, plain_b)
        self.assertEqual(decrypt_subsamples(sample, iv, key, ((5, 32),)), clear_a + plain_b)

    def test_cbcs_pattern_skips_clear_blocks(self) -> None:
        key = bytes(range(16))
        iv = bytes(range(16))
        protected = bytes(range(16))
        clear = b'Z' * 16
        region = encrypt_blocks(key, iv, protected) + clear
        out = decrypt_subsamples(region, iv, key, (), crypt_blocks=1, skip_blocks=1)
        self.assertEqual(out[:16], protected)
        self.assertEqual(out[16:32], clear)

    def test_default_aes_key_schedule_known_vector(self) -> None:
        # AES-128 ECB NIST FIPS-197 vector guards the primitive wiring.
        key = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        ciphertext = bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')
        plain = bytes.fromhex('00112233445566778899aabbccddeeff')
        self.assertEqual(ecb_decrypt(key, ciphertext), plain)

    def test_bad_iv_length_rejected(self) -> None:
        with self.assertRaises(MediaError):
            decrypt_subsamples(b'x' * 16, b'123', bytes(16), ())


class BoxTests(unittest.TestCase):
    def test_parses_real_mp4(self) -> None:
        path = fixture('amdec', 'sample.mp4')
        if path is None:
            self.skipTest('sample.mp4 fixture not configured')
        data = path.read_bytes()
        top = [box.type for box in iter_boxes(data)]
        self.assertIn('ftyp', top)
        self.assertTrue(set(top) & {'moov', 'moof'})

    def test_truncated_box_raises(self) -> None:
        with self.assertRaises(MediaError):
            list(iter_boxes(b'\x00\x00\x00\x10moov'))

def _box(kind: str, payload: bytes) -> bytes:
    return (8 + len(payload)).to_bytes(4, 'big') + kind.encode('ascii') + payload


def build_fragment(sizes, ivs, key):
    # One traf with a single trun and a matching senc, laid out the way
    # decrypt_fragment expects: data_offset points at the mdat payload.
    trun_body = (0).to_bytes(4, 'big') + len(sizes).to_bytes(4, 'big')
    trun_body += b'\x00\x00\x00\x00' + b''.join(size.to_bytes(4, 'big') for size in sizes)
    senc_body = (0).to_bytes(4, 'big') + len(ivs).to_bytes(4, 'big') + b''.join(ivs)
    trun = _box('trun', trun_body)
    senc = _box('senc', senc_body)
    traf = _box('traf', trun + senc)
    moof = _box('moof', traf)
    offset = (len(moof) + 8).to_bytes(4, 'big')
    flags = b'\x00' + (0x000001 | 0x000200).to_bytes(3, 'big')
    trun_body = flags + len(sizes).to_bytes(4, 'big') + offset
    trun_body += b''.join(size.to_bytes(4, 'big') for size in sizes)
    trun = _box('trun', trun_body)
    traf = _box('traf', trun + senc)
    moof = _box('moof', traf)
    assert len(moof) + 8 == int.from_bytes(offset, 'big')
    cipher = b''.join(encrypt_blocks(key, iv, bytes(size)) for size, iv in zip(sizes, ivs))
    return moof, cipher


def build_trex_default_fragment(sizes, ivs, key, *, track_id=1):
    """Build a fragment whose trun omits sizes and whose tfhd omits a default size."""
    tfhd = _box('tfhd', b'\x00' + (0x020000).to_bytes(3, 'big') + track_id.to_bytes(4, 'big'))
    trun_flags = b'\x00\x00\x00\x01'
    placeholder = _box('trun', trun_flags + len(sizes).to_bytes(4, 'big') + bytes(4))
    senc = _box('senc', (0).to_bytes(4, 'big') + len(ivs).to_bytes(4, 'big') + b''.join(ivs))
    provisional = _box('moof', _box('traf', tfhd + placeholder + senc))
    offset = (len(provisional) + 8).to_bytes(4, 'big', signed=True)
    trun = _box('trun', trun_flags + len(sizes).to_bytes(4, 'big') + offset)
    moof = _box('moof', _box('traf', tfhd + trun + senc))
    assert len(moof) == len(provisional)
    cipher = b''.join(encrypt_blocks(key, iv, bytes(size)) for size, iv in zip(sizes, ivs))
    return moof, cipher


class FragmentTests(unittest.TestCase):
    def test_two_sample_fragment_round_trip(self) -> None:
        key = bytes(range(16))
        ivs = [bytes([1]) * 16, bytes([2]) * 16]
        plain = bytes(index for index in range(32))
        moof, cipher = build_fragment([16, 16], ivs, key)
        tenc = {'iv_size': 16, 'crypt_byte_block': 0, 'skip_byte_block': 0}
        out = decrypt_fragment(moof, cipher, key=key, tenc=tenc)
        self.assertEqual(out, bytes(16) * 2)

    def test_per_sample_iv_differs(self) -> None:
        key = bytes(range(16))
        first, second = bytes([1]) * 16, bytes([2]) * 16
        moof, cipher = build_fragment([16, 16], [first, second], key)
        tenc = {'iv_size': 16, 'crypt_byte_block': 1, 'skip_byte_block': 0}
        out = decrypt_fragment(moof, cipher, key=key, tenc=tenc)
        self.assertEqual(out, bytes(32))

    def test_trun_without_sizes_is_rejected(self) -> None:
        flagless = _box('trun', (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big'))
        moof = _box('moof', _box('traf', flagless))
        with self.assertRaises(MediaError):
            decrypt_fragment(moof, bytes(16), key=bytes(16),
                             tenc={'iv_size': 16, 'crypt_byte_block': 0, 'skip_byte_block': 0})


class TrexDefaultSizeTests(unittest.TestCase):
    def test_parse_trex_default_sizes(self) -> None:
        trex = _box('trex', (0).to_bytes(4, 'big') + (7).to_bytes(4, 'big')
                    + (1).to_bytes(4, 'big') + (1024).to_bytes(4, 'big')
                    + (8224).to_bytes(4, 'big') + (0).to_bytes(4, 'big'))
        init = _box('moov', _box('mvex', trex))
        self.assertEqual(parse_trex_default_sizes(init), {7: 8224})

    def test_trun_inherits_trex_default_size(self) -> None:
        key = bytes(range(16))
        ivs = [bytes([1]) * 16, bytes([2]) * 16]
        moof, cipher = build_trex_default_fragment([16, 16], ivs, key, track_id=7)
        tenc = {'iv_size': 16, 'crypt_byte_block': 0, 'skip_byte_block': 0}
        out = decrypt_fragment(moof, cipher, key=key, tenc=tenc, trex_sizes={7: 16})
        self.assertEqual(out, bytes(32))

    def test_missing_trex_track_is_rejected(self) -> None:
        key = bytes(range(16))
        ivs = [bytes([1]) * 16, bytes([2]) * 16]
        moof, cipher = build_trex_default_fragment([16, 16], ivs, key, track_id=7)
        tenc = {'iv_size': 16, 'crypt_byte_block': 0, 'skip_byte_block': 0}
        with self.assertRaises(MediaError):
            decrypt_fragment(moof, cipher, key=key, tenc=tenc, trex_sizes={1: 16})

def build_subsample_fragment(size, iv, subsamples):
    # One sample whose senc carries a subsample table, so decryption must touch only
    # the protected ranges instead of the whole sample.
    senc_payload = b'\x00\x00\x00\x02' + (1).to_bytes(4, 'big') + iv
    senc_payload += len(subsamples).to_bytes(2, 'big')
    for clear, protected in subsamples:
        senc_payload += clear.to_bytes(2, 'big') + protected.to_bytes(4, 'big')
    senc = _box('senc', senc_payload)
    flags = b'\x00' + (0x000001 | 0x000200).to_bytes(3, 'big')
    placeholder = b'\x00\x00\x00\x00'
    trun_body = flags + (1).to_bytes(4, 'big') + placeholder + size.to_bytes(4, 'big')
    moof = _box('moof', _box('traf', _box('trun', trun_body) + senc))
    offset = (len(moof) + 8).to_bytes(4, 'big')
    trun_body = flags + (1).to_bytes(4, 'big') + offset + size.to_bytes(4, 'big')
    return _box('moof', _box('traf', _box('trun', trun_body) + senc))


class SencSubsampleTests(unittest.TestCase):
    def test_subsample_table_limits_decryption(self) -> None:
        key = bytes(range(16))
        iv = bytes([9]) * 16
        plain = bytes(index for index in range(32))
        cipher = plain[:16] + encrypt_blocks(key, iv, plain[16:])
        moof = build_subsample_fragment(32, iv, [(16, 16)])
        tenc = {'iv_size': 16, 'crypt_byte_block': 0, 'skip_byte_block': 0}
        out = decrypt_fragment(moof, cipher, key=key, tenc=tenc)
        self.assertEqual(out[:16], cipher[:16])
        self.assertEqual(out, decrypt_subsamples(cipher, iv, key, [(16, 16)], 0, 0))

    def test_subsample_output_differs_from_whole_sample(self) -> None:
        key = bytes(range(16))
        iv = bytes([9]) * 16
        cipher = b'\xaa' * 16 + encrypt_blocks(key, iv, bytes(16))
        tenc = {'iv_size': 16, 'crypt_byte_block': 0, 'skip_byte_block': 0}
        partial = decrypt_fragment(build_subsample_fragment(32, iv, [(16, 16)]), cipher, key=key, tenc=tenc)
        whole = decrypt_fragment(build_subsample_fragment(32, iv, [(0, 32)]), cipher, key=key, tenc=tenc)
        self.assertNotEqual(partial, whole)
