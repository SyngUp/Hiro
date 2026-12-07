import unittest

from tests._fixtures_mp4 import build_init, build_segment, decrypt_media
from hiro.media_pipeline import (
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
        from hiro.media_pipeline import write_plaintext_stream
        from tests._fixtures_mp4 import write_plaintext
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
        from hiro.media_pipeline import write_plaintext_stream
        from tests._fixtures_mp4 import write_plaintext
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


class AtomicWriteAndOverwriteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = bytes(range(16))
        self.samples = [
            bytes((index * 7) & 0xFF for index in range(64)),
            bytes((index * 11) & 0xFF for index in range(32)),
        ]
        self.init = build_init()
        self.seg1 = build_segment(self.samples, self.key)
        self.seg2 = build_segment(self.samples, self.key)

    def test_write_plaintext_stream_writes_part_then_commits_atomically(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import part_path_for
        from hiro.media_pipeline import write_plaintext_stream

        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 'out.m4a'
            part = part_path_for(target)
            observed: list[tuple[bool, bool, int]] = []

            def seg_gen():
                yield self.seg1
                observed.append((target.exists(), part.exists(), part.stat().st_size if part.exists() else 0))
                yield self.seg2

            written = write_plaintext_stream(target, self.init, seg_gen(), self.key)
            self.assertEqual(written, target)
            self.assertEqual(len(observed), 1)
            self.assertFalse(observed[0][0], 'target must not exist mid-stream')
            self.assertTrue(observed[0][1], '.part must exist mid-stream')
            self.assertGreater(observed[0][2], 0)
            self.assertTrue(target.exists())
            self.assertFalse(part.exists(), '.part must not remain after commit')
            self.assertEqual(target.read_bytes(), decrypt_media(self.init, [self.seg1, self.seg2], self.key))

    def test_write_plaintext_commits_cleanly_without_part_residue(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import part_path_for
        from tests._fixtures_mp4 import write_plaintext

        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 'track.m4a'
            part = part_path_for(target)
            write_plaintext(target, self.init, [self.seg1], self.key)
            self.assertTrue(target.exists())
            self.assertFalse(part.exists())
            self.assertEqual(target.read_bytes(), decrypt_media(self.init, [self.seg1], self.key))

    def test_refuse_overwrite_by_default_without_consuming_segments(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import part_path_for
        from hiro.media_pipeline import write_plaintext_stream
        from tests._fixtures_mp4 import write_plaintext

        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 'existing.m4a'
            target.write_bytes(b'original-audio')
            part = part_path_for(target)

            with self.assertRaises(MediaError) as ctx_buf:
                write_plaintext(target, self.init, [self.seg1], self.key)
            self.assertIn('already exists', str(ctx_buf.exception))
            self.assertIn('refusing to overwrite', str(ctx_buf.exception))
            self.assertEqual(target.read_bytes(), b'original-audio')
            self.assertFalse(part.exists())

            consumed = 0

            def seg_gen():
                nonlocal consumed
                consumed += 1
                yield self.seg1

            with self.assertRaises(MediaError) as ctx_stream:
                write_plaintext_stream(target, self.init, seg_gen(), self.key)
            self.assertIn('already exists', str(ctx_stream.exception))
            self.assertEqual(consumed, 0, 'must refuse before pulling segments')
            self.assertEqual(target.read_bytes(), b'original-audio')
            self.assertFalse(part.exists())

    def test_overwrite_true_replaces_existing_target(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import part_path_for
        from hiro.media_pipeline import write_plaintext_stream
        from tests._fixtures_mp4 import write_plaintext

        expected = decrypt_media(self.init, [self.seg1], self.key)
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 'replace.m4a'
            target.write_bytes(b'stale')
            write_plaintext(target, self.init, [self.seg1], self.key, overwrite=True)
            self.assertEqual(target.read_bytes(), expected)
            self.assertFalse(part_path_for(target).exists())

            target.write_bytes(b'stale-2')
            write_plaintext_stream(target, self.init, iter([self.seg1]), self.key, overwrite=True)
            self.assertEqual(target.read_bytes(), expected)
            self.assertFalse(part_path_for(target).exists())

    def test_interrupted_stream_cleans_part_and_never_pollutes_target(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import part_path_for
        from hiro.media_pipeline import write_plaintext_stream

        for exc in (RuntimeError('network dropped'), KeyboardInterrupt(), MediaError('bad segment')):
            with self.subTest(exc=type(exc).__name__):
                with tempfile.TemporaryDirectory() as root:
                    target = Path(root) / 'abort.m4a'
                    part = part_path_for(target)

                    def failing_gen():
                        yield self.seg1
                        raise exc

                    with self.assertRaises(type(exc)):
                        write_plaintext_stream(target, self.init, failing_gen(), self.key)
                    self.assertFalse(target.exists(), 'failed write must never create target')
                    self.assertFalse(part.exists(), 'default error path must clean .part residue')

    def test_keep_part_on_error_and_stale_part_recovery(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import part_path_for
        from hiro.media_pipeline import write_plaintext_stream

        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 'recover.m4a'
            part = part_path_for(target)

            def failing_gen():
                yield self.seg1
                raise RuntimeError('interrupted')

            with self.assertRaises(RuntimeError):
                write_plaintext_stream(
                    target, self.init, failing_gen(), self.key, keep_part_on_error=True
                )
            self.assertFalse(target.exists())
            self.assertTrue(part.exists())
            self.assertGreater(part.stat().st_size, 0)

            # A subsequent run against the same target overwrites the stale .part cleanly.
            write_plaintext_stream(target, self.init, [self.seg1, self.seg2], self.key)
            self.assertTrue(target.exists())
            self.assertFalse(part.exists())
            self.assertEqual(target.read_bytes(), decrypt_media(self.init, [self.seg1, self.seg2], self.key))

    def test_concurrent_target_creation_mid_stream_refuses_overwrite(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import part_path_for
        from hiro.media_pipeline import write_plaintext_stream

        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 'race.m4a'
            part = part_path_for(target)

            def racing_gen():
                yield self.seg1
                target.write_bytes(b'external-winner')
                yield self.seg2

            with self.assertRaises(MediaError) as ctx:
                write_plaintext_stream(target, self.init, racing_gen(), self.key)
            self.assertIn('already exists', str(ctx.exception))
            self.assertEqual(target.read_bytes(), b'external-winner')
            self.assertFalse(part.exists())

    def test_target_is_directory_raises_media_error(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import write_plaintext_stream
        from tests._fixtures_mp4 import write_plaintext

        with tempfile.TemporaryDirectory() as root:
            dir_target = Path(root) / 'subdir'
            dir_target.mkdir()
            for overwrite in (False, True):
                with self.assertRaises(MediaError):
                    write_plaintext(dir_target, self.init, [self.seg1], self.key, overwrite=overwrite)
                with self.assertRaises(MediaError):
                    write_plaintext_stream(dir_target, self.init, [self.seg1], self.key, overwrite=overwrite)
