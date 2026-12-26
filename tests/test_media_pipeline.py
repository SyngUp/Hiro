import struct
import unittest

from tests._fixtures_mp4 import build_box, build_init, build_segment, decrypt_media
from hiro.crypto import BLOCK, cbc_encrypt
from hiro.media_pipeline import (
    decrypt_segment,
    parse_segment,
    parse_segment_fragments,
)
from hiro.errors import MediaError
from hiro.media import find_path, parse_tenc, strip_protection


def build_trex_default_segment(samples, key: bytes, iv: bytes = bytes(16), track_id: int = 1) -> bytes:
    """Build an encrypted segment whose trun relies on the init trex default size."""
    encrypted = bytearray()
    sizes = []
    for sample in samples:
        aligned = len(sample) // BLOCK * BLOCK
        cipher = (cbc_encrypt(key, iv, sample[:aligned]) if aligned else b'') + sample[aligned:]
        encrypted += cipher
        sizes.append(len(cipher))
    tfhd = build_box('tfhd', b'\x00' + (0x020000).to_bytes(3, 'big') + track_id.to_bytes(4, 'big'))
    senc = build_box('senc', bytes(4) + len(sizes).to_bytes(4, 'big') + iv * len(sizes))
    trun_flags = b'\x00\x00\x00\x01'
    placeholder = build_box('trun', trun_flags + len(sizes).to_bytes(4, 'big') + bytes(4))
    provisional = build_box('moof', build_box('traf', tfhd + placeholder + senc))
    offset = (len(provisional) + 8).to_bytes(4, 'big', signed=True)
    trun = build_box('trun', trun_flags + len(sizes).to_bytes(4, 'big') + offset)
    moof = build_box('moof', build_box('traf', tfhd + trun + senc))
    assert len(moof) == len(provisional)
    return moof + build_box('mdat', bytes(encrypted))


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

    def test_stream_writer_uses_init_trex_default_sample_size(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import write_plaintext_stream
        samples = [bytes(16), bytes(range(16))]
        init = bytearray(self.init)
        start, _end = find_path(init, ['moov', 'mvex', 'trex'])[0]
        init[start + 16:start + 20] = (16).to_bytes(4, 'big')
        segment = build_trex_default_segment(samples, self.key)
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 'trex-default.m4a'
            written = write_plaintext_stream(target, bytes(init), [segment], self.key)
            data = written.read_bytes()
        self.assertTrue(data.endswith(b''.join(samples)))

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
                part = next(target.parent.glob('.hiro-*.part'))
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
            part = next(target.parent.glob('.hiro-*.part'))
            self.assertTrue(part.exists())
            self.assertGreater(part.stat().st_size, 0)

            # A retry must not consume the incomplete file retained by an earlier operation.
            incomplete = part.read_bytes()
            write_plaintext_stream(target, self.init, [self.seg1, self.seg2], self.key)
            self.assertTrue(target.exists())
            self.assertEqual(part.read_bytes(), incomplete)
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


class DualTrackHlsPipelineTests(unittest.TestCase):
    def test_download_and_decrypt_dual_hls_and_mux_verifies_with_ffprobe(self) -> None:
        import shutil
        import struct
        import subprocess
        import tempfile
        from pathlib import Path
        from hiro import m3u8 as playlist_mod
        from hiro.crypto import BLOCK, cbc_encrypt
        from hiro.media import CONTAINERS, iter_boxes, _parse_tfhd
        from hiro.media_pipeline import download_and_decrypt_dual_hls

        if not shutil.which('ffmpeg') or not shutil.which('ffprobe'):
            self.skipTest('ffmpeg/ffprobe not installed')

        def _box(kind: bytes, payload: bytes) -> bytes:
            return struct.pack('>I', 8 + len(payload)) + kind + payload

        def _make_sinf(orig_fourcc: bytes, iv: bytes, *, crypt: int = 0, skip: int = 0) -> bytes:
            frma = _box(b'frma', orig_fourcc)
            schm = _box(b'schm', struct.pack('>I4sI', 0, b'cbcs', 0x00010000))
            pattern = ((crypt & 0x0F) << 4) | (skip & 0x0F)
            tenc_body = bytes([1, 0, 0, 0, 0, pattern, 1, 0]) + (b'\x00' * 16) + bytes([len(iv)]) + iv
            tenc = _box(b'tenc', tenc_body)
            schi = _box(b'schi', tenc)
            return _box(b'sinf', frma + schm + schi)

        def _protect_init(init_raw: bytes, orig_fourcc: bytes, enc_fourcc: bytes, iv: bytes, *, crypt: int = 0, skip: int = 0) -> bytes:
            sinf = _make_sinf(orig_fourcc, iv, crypt=crypt, skip=skip)
            def rewrite(buf: bytes) -> bytes:
                out = bytearray()
                for b in iter_boxes(buf):
                    body = buf[b.payload_start:b.end]
                    if b.type == 'stsd':
                        header = body[:8]
                        entries = bytearray()
                        for ent in iter_boxes(body, 8, len(body)):
                            ent_body = body[ent.payload_start:ent.end]
                            if ent.type.encode('latin-1') == orig_fourcc:
                                entries += _box(enc_fourcc, ent_body + sinf)
                            else:
                                entries += body[ent.start:ent.end]
                        out += _box(b'stsd', header + bytes(entries))
                    elif b.type in CONTAINERS:
                        out += _box(b.type.encode('latin-1'), rewrite(body))
                    else:
                        out += buf[b.start:b.end]
                return bytes(out)
            return rewrite(init_raw)

        def _encrypt_cbcs_sample(sample: bytes, key: bytes, iv: bytes, *, crypt: int = 0, skip: int = 0) -> bytes:
            if crypt == 0 or skip == 0:
                aligned = (len(sample) // BLOCK) * BLOCK
                return (cbc_encrypt(key, iv, sample[:aligned]) if aligned else b'') + sample[aligned:]
            out = bytearray()
            idx = 0
            chain_iv = iv
            pattern = (crypt + skip) * BLOCK
            while idx < len(sample):
                cend = min(idx + crypt * BLOCK, len(sample))
                chunk = sample[idx:cend]
                aligned = (len(chunk) // BLOCK) * BLOCK
                if aligned:
                    enc = cbc_encrypt(key, chain_iv, chunk[:aligned])
                    out += enc
                    chain_iv = enc[aligned - BLOCK:aligned]
                out += chunk[aligned:]
                out += sample[cend:min(idx + pattern, len(sample))]
                idx += pattern
            return bytes(out)

        def _encrypt_segment(seg_raw: bytes, key: bytes, iv: bytes, *, crypt: int = 0, skip: int = 0) -> bytes:
            boxes = list(iter_boxes(seg_raw))
            moof_box = next(b for b in boxes if b.type == 'moof')
            mdat_box = next(b for b in boxes if b.type == 'mdat')
            moof = seg_raw[moof_box.start:moof_box.end]
            mdat = bytearray(seg_raw[mdat_box.payload_start:mdat_box.end])
            for tb in iter_boxes(moof, 8, len(moof)):
                if tb.type != 'traf':
                    continue
                ch = list(iter_boxes(moof, tb.payload_start, tb.end))
                tfhds = [c for c in ch if c.type == 'tfhd']
                _, default_size = _parse_tfhd(moof, tfhds[0]) if tfhds else (1, 0)
                cursor = None
                for trun in (c for c in ch if c.type == 'trun'):
                    pl = moof[trun.payload_start:trun.end]
                    flags = int.from_bytes(pl[1:4], 'big')
                    cnt = int.from_bytes(pl[4:8], 'big')
                    pos = 8
                    off = 0
                    if flags & 0x000001:
                        off = int.from_bytes(pl[pos:pos + 4], 'big', signed=True)
                        pos += 4
                    if flags & 0x000004:
                        pos += 4
                    if (flags & 0x000001) or cursor is None:
                        cursor = off - (len(moof) + 8)
                    for _ in range(cnt):
                        if flags & 0x000100:
                            pos += 4
                        if flags & 0x000200:
                            sz = int.from_bytes(pl[pos:pos + 4], 'big')
                            pos += 4
                        else:
                            sz = default_size
                        if flags & 0x000400:
                            pos += 4
                        if flags & 0x000800:
                            pos += 4
                        mdat[cursor:cursor + sz] = _encrypt_cbcs_sample(
                            bytes(mdat[cursor:cursor + sz]), key, iv, crypt=crypt, skip=skip
                        )
                        cursor += sz
            return seg_raw[:mdat_box.payload_start] + bytes(mdat) + seg_raw[mdat_box.end:]

        def _split_fmp4(path: Path) -> tuple[bytes, list[bytes]]:
            raw = path.read_bytes()
            boxes = list(iter_boxes(raw))
            moov_end = next(b.end for b in boxes if b.type == 'moov')
            init_b = raw[:moov_end]
            segs = []
            i = 0
            while i < len(boxes):
                if boxes[i].type == 'moof' and i + 1 < len(boxes) and boxes[i + 1].type == 'mdat':
                    segs.append(raw[boxes[i].start:boxes[i + 1].end])
                    i += 2
                else:
                    i += 1
            return init_b, segs

        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            v_clear = root_p / 'v_clear.mp4'
            a_clear = root_p / 'a_clear.m4a'
            subprocess.run([
                'ffmpeg', '-y', '-v', 'error',
                '-f', 'lavfi', '-i', 'testsrc=duration=1:size=320x180:rate=24',
                '-c:v', 'libx264', '-pix_fmt', 'yuv420p',
                '-movflags', 'frag_keyframe+empty_moov+default_base_moof',
                str(v_clear),
            ], check=True)
            subprocess.run([
                'ffmpeg', '-y', '-v', 'error',
                '-f', 'lavfi', '-i', 'sine=frequency=440:duration=1',
                '-c:a', 'aac', '-b:a', '128k',
                '-movflags', 'frag_keyframe+empty_moov+default_base_moof',
                str(a_clear),
            ], check=True)

            v_key = bytes(range(1, 17))
            v_iv = bytes(range(17, 33))
            a_key = bytes(range(33, 49))
            a_iv = bytes(range(49, 65))

            v_init_raw, v_segs_raw = _split_fmp4(v_clear)
            a_init_raw, a_segs_raw = _split_fmp4(a_clear)
            v_init = _protect_init(v_init_raw, b'avc1', b'encv', v_iv, crypt=1, skip=9)
            v_segs = [_encrypt_segment(s, v_key, v_iv, crypt=1, skip=9) for s in v_segs_raw]
            a_init = _protect_init(a_init_raw, b'mp4a', b'enca', a_iv, crypt=0, skip=0)
            a_segs = [_encrypt_segment(s, a_key, a_iv, crypt=0, skip=0) for s in a_segs_raw]
            self.assertGreaterEqual(len(v_segs), 1)
            self.assertGreaterEqual(len(a_segs), 1)

            url_map: dict[str, bytes] = {
                'https://cdn.example/v/init.mp4': v_init,
                'https://cdn.example/a/init.mp4': a_init,
            }
            v_names = []
            for idx, seg in enumerate(v_segs):
                name = f'v_{idx}.m4s'
                v_names.append(name)
                url_map[f'https://cdn.example/v/{name}'] = seg
            a_names = []
            for idx, seg in enumerate(a_segs):
                name = f'a_{idx}.m4s'
                a_names.append(name)
                url_map[f'https://cdn.example/a/{name}'] = seg

            class _Resp:
                def __init__(self, body: bytes):
                    self.status = 200
                    self.body = body
                    self.headers: dict[str, str] = {}

            class _Http:
                def __call__(self, url: str, body: bytes = b'', headers=None, method: str = 'GET'):
                    return _Resp(url_map[url])

            v_media = playlist_mod.parse_media('\n'.join(['#EXTM3U', '#EXT-X-MAP:URI="init.mp4"', *v_names]))
            a_media = playlist_mod.parse_media('\n'.join(['#EXTM3U', '#EXT-X-MAP:URI="init.mp4"', *a_names]))
            out_mp4 = root_p / 'muxed.mp4'
            written, info = download_and_decrypt_dual_hls(
                _Http(),
                v_media,
                'https://cdn.example/v/media.m3u8',
                v_key,
                a_media,
                'https://cdn.example/a/media.m3u8',
                a_key,
                out_mp4,
                video_iv=v_iv,
                audio_iv=a_iv,
                concurrency=2,
            )
            self.assertEqual(written, out_mp4)
            self.assertTrue(out_mp4.exists())
            self.assertEqual(info['video_segments'], len(v_segs))
            self.assertEqual(info['audio_segments'], len(a_segs))

            dec_check = subprocess.run(
                ['ffmpeg', '-v', 'error', '-i', str(out_mp4), '-f', 'null', '-'],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dec_check.returncode, 0, dec_check.stderr)
            self.assertEqual(dec_check.stderr.strip(), '')
            probe = subprocess.run(
                ['ffprobe', '-v', 'error', '-show_entries', 'stream=codec_name,codec_type,width,height:format=duration', '-of', 'compact', str(out_mp4)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn('codec_name=h264|codec_type=video|width=320|height=180', probe.stdout)
            self.assertIn('codec_name=aac|codec_type=audio', probe.stdout)
            self.assertIn('format|duration=', probe.stdout)

    def test_mux_av_tracks_missing_ffmpeg_raises_media_error(self) -> None:
        import tempfile
        from pathlib import Path
        from hiro.media_pipeline import mux_av_tracks

        with tempfile.TemporaryDirectory() as root:
            root_p = Path(root)
            v = root_p / 'v.mp4'
            a = root_p / 'a.m4a'
            v.write_bytes(b'x')
            a.write_bytes(b'y')
            with self.assertRaises(MediaError):
                mux_av_tracks(v, a, root_p / 'out.mp4', ffmpeg_bin='nonexistent_ffmpeg_binary_xyz')


def _make_box(box_type: bytes, payload: bytes) -> bytes:
    return struct.pack('>I', 8 + len(payload)) + box_type + payload


def _make_moof_mdat(sample_plain: bytes, *, key: bytes, iv: bytes) -> tuple[bytes, bytes]:
    encrypted = cbc_encrypt(key, iv, sample_plain)
    tfhd = _make_box(b'tfhd', struct.pack('>II', 0, 1))
    trun_flags = 0x000201  # data_offset + sample_size
    senc = _make_box(b'senc', struct.pack('>II', 0, 1) + iv)
    trun_placeholder = _make_box(b'trun', struct.pack('>IIiI', trun_flags, 1, 0, len(encrypted)))
    traf_placeholder = _make_box(b'traf', tfhd + senc + trun_placeholder)
    moof_size = 8 + len(traf_placeholder)
    data_offset = moof_size + 8
    trun = _make_box(b'trun', struct.pack('>IIiI', trun_flags, 1, data_offset, len(encrypted)))
    moof = _make_box(b'moof', _make_box(b'traf', tfhd + senc + trun))
    mdat = _make_box(b'mdat', encrypted)
    return moof, mdat


class MultiMoofSegmentTests(unittest.TestCase):
    def test_parse_and_decrypt_multi_moof_segment(self) -> None:
        key = bytes(range(16))
        iv1 = bytes(range(16, 32))
        iv2 = bytes(range(32, 48))
        plain1 = b'A' * 32
        plain2 = b'B' * 48
        moof1, mdat1 = _make_moof_mdat(plain1, key=key, iv=iv1)
        moof2, mdat2 = _make_moof_mdat(plain2, key=key, iv=iv2)
        segment = moof1 + mdat1 + moof2 + mdat2

        frags = parse_segment_fragments(segment)
        self.assertEqual(len(frags), 2)
        self.assertEqual(parse_segment(segment), frags[-1])

        tenc = {'is_protected': True, 'iv_size': 16, 'crypt_byte_block': 0, 'skip_byte_block': 0}
        decrypted = decrypt_segment(segment, key, tenc)
        dec_frags = parse_segment_fragments(decrypted)
        self.assertEqual(dec_frags[0][2], plain1)
        self.assertEqual(dec_frags[1][2], plain2)

    def test_parse_segment_fragments_missing_mdat_raises(self) -> None:
        with self.assertRaises(MediaError):
            parse_segment_fragments(_make_box(b'moof', b''))
