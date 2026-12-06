import unittest

from hiro.media_pipeline import (
    build_init,
    build_segment,
    decrypt_media,
    decrypt_segment,
    parse_segment,
)
from hiro.errors import MediaError
from hiro.media import parse_tenc, strip_protection


class SyntheticTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = bytes(range(16))
        self.samples = [bytes((index * 7) & 0xFF for index in range(64)),
                        bytes((index * 11) & 0xFF for index in range(32))]
        self.init = build_init()
        self.segment = build_segment(self.samples, self.key)

    def test_init_declares_protection(self) -> None:
        tenc = parse_tenc(self.init)
        self.assertTrue(tenc['is_protected'])
        self.assertEqual(tenc['iv_size'], 16)

    def test_segment_splits(self) -> None:
        moof, offset, mdat = parse_segment(self.segment)
        self.assertEqual(moof[4:8], b'moof')
        self.assertEqual(len(mdat), 96)

    def test_decrypt_segment_round_trip(self) -> None:
        tenc = parse_tenc(self.init)
        plain = decrypt_segment(self.segment, self.key, tenc)
        _, offset, mdat = parse_segment(plain)
        self.assertEqual(mdat, b''.join(self.samples))

    def test_decrypt_media_returns_init_then_plain(self) -> None:
        data = decrypt_media(self.init, [self.segment], self.key)
        self.assertTrue(data.startswith(strip_protection(self.init)))
        self.assertTrue(data.endswith(b''.join(self.samples)))

    def test_wrong_key_changes_output(self) -> None:
        tenc = parse_tenc(self.init)
        plain = decrypt_segment(self.segment, bytes(16), tenc)
        _, offset, mdat = parse_segment(plain)
        self.assertNotEqual(mdat, b''.join(self.samples))
    def test_write_plaintext_creates_file(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import write_plaintext, write_plaintext_stream
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 'nested' / 'out.m4a'
            written = write_plaintext(target, self.init, [self.segment], self.key)
            self.assertEqual(written, target)
            data = target.read_bytes()
        self.assertTrue(data.startswith(strip_protection(self.init)))
        self.assertTrue(data.endswith(b''.join(self.samples)))

    def test_stream_writer_matches_buffer_writer(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import write_plaintext, write_plaintext_stream
        with tempfile.TemporaryDirectory() as root:
            buffered = write_plaintext(Path(root) / 'a.m4a', self.init, [self.segment], self.key)
            streamed = write_plaintext_stream(
                Path(root) / 'b.m4a', self.init, iter([self.segment]), self.key,
            )
            self.assertEqual(buffered.read_bytes(), streamed.read_bytes())

    def test_strip_protection_rewrites_sample_entry(self) -> None:
        plain = strip_protection(self.init)
        self.assertNotIn(b'sinf', plain)
        self.assertNotIn(b'enca', plain)
        self.assertIn(b'mp4a', plain)
        with self.assertRaises(MediaError):
            parse_tenc(plain)

    def test_decrypt_media_can_keep_init(self) -> None:
        data = decrypt_media(self.init, [self.segment], self.key, strip=False)
        self.assertTrue(data.startswith(self.init))
