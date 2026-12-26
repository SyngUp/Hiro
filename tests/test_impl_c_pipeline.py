"""Regression tests for the CMP pipeline integration (ALAC repair, bounded tags, atomic commit)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import struct
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

from hiro import cli
from hiro.alac_repair import MAC_EPOCH_UNIX_OFFSET, repair_alac_file, scan_alac_file
from hiro.config import load_config
from hiro.defrag import defragment_bytes
from hiro.errors import ConfigError, MediaError
from hiro.media import MP4_ALAC_BROKEN_KEY, TrackMetadata, list_top_level_boxes, read_mp4_freeform_tag
from hiro.media_pipeline import _commit_part, finalize_m4a_file, part_path_for, write_mp4_freeform_tag
from hiro.runtime import (
    _enrich_track_metadata,
    _finalize_alac_output,
    _write_lyrics_sidecar,
)
from tests.test_alac_repair import (
    _box,
    _build_alac_stsd,
    _build_classic_mp4,
    _build_fmp4,
    _make_escape_packet,
)


def _sine(n: int, scale: int) -> tuple[list[int], list[int]]:
    left = [int(scale * ((i % 23) - 11) / 11) for i in range(n)]
    right = [int(scale * ((i % 17) - 8) / 8) for i in range(n)]
    return left, right


def _damaged_mp4(bits: int = 16) -> bytes:
    left, right = _sine(512, 9000)
    clean = _make_escape_packet(left, right, bits, frame_len=512)
    damaged = bytearray(clean)
    damaged[-4:] = bytes.fromhex("50800000")
    return _build_classic_mp4([bytes(damaged)], frame_len=512, bits=bits)


class StreamingAlacTests(unittest.TestCase):
    def test_scan_alac_file_never_reads_whole_file(self) -> None:
        data = _damaged_mp4()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "in.m4a"
            path.write_bytes(data)
            with mock.patch.object(Path, 'read_bytes', side_effect=AssertionError('full read')):
                scan = scan_alac_file(path)
        self.assertEqual(scan.total_frames, 1)
        self.assertEqual(len(scan.damaged_frames), 1)

    def test_scan_alac_file_matches_in_memory_scan_for_fmp4(self) -> None:
        left, right = _sine(512, 7000)
        packet = bytearray(_make_escape_packet(left, right, 16, frame_len=512))
        packet[-4:] = bytes.fromhex("10600000")
        data = _build_fmp4([bytes(packet)], frame_len=512, bits=16)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "in.m4a"
            path.write_bytes(data)
            scan = scan_alac_file(path)
        self.assertEqual(scan.container_kind, 'fmp4')
        self.assertEqual(len(scan.damaged_frames), 1)

    def test_repair_alac_file_patches_only_damaged_tail(self) -> None:
        data = _damaged_mp4()
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "in.m4a"
            dst = Path(td) / "out.m4a"
            src.write_bytes(data)
            report = repair_alac_file(src, dst, order=6, half_window=100)
            repaired = dst.read_bytes()
        self.assertEqual(report.repaired_count, 1)
        changed = sum(1 for a, b in zip(data, repaired) if a != b)
        self.assertGreaterEqual(changed, 1)
        self.assertLessEqual(changed, 4)

    def test_repair_alac_file_in_place(self) -> None:
        data = _damaged_mp4()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "in.m4a"
            path.write_bytes(data)
            report = repair_alac_file(path, order=6, half_window=100)
            self.assertEqual(report.repaired_count, 1)
            self.assertEqual(len(scan_alac_file(path).damaged_frames), 0)


class BoundedTagWriteTests(unittest.TestCase):
    def _build_taggable(self, payload_size: int) -> bytes:
        ftyp = _box('ftyp', b'M4A \x00\x00\x00\x00M4A isom')
        stsd = _build_alac_stsd(4096, 16, 2, 44100)
        stsz = _box('stsz', b'\x00' * 8 + struct.pack('>I', 1) + struct.pack('>I', payload_size))
        stsc = _box('stsc', b'\x00' * 4 + struct.pack('>IIII', 1, 1, 1, 1))

        def build_moov(offset: int) -> bytes:
            stco = _box('stco', b'\x00' * 4 + struct.pack('>II', 1, offset))
            stbl = _box('stbl', stsd + stsz + stsc + stco)
            trak = _box('trak', _box('mdia', _box('minf', stbl)))
            return _box('moov', trak)

        probe = build_moov(0)
        offset = len(ftyp) + len(probe) + 8
        return ftyp + build_moov(offset) + _box('mdat', b'\x00' * payload_size)

    def test_finalize_streams_large_mdat_with_bounded_memory(self) -> None:
        payload = 4 * 1024 * 1024
        data = self._build_taggable(payload)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "in.m4a"
            path.write_bytes(data)
            tracemalloc.start()
            try:
                finalize_m4a_file(path, metadata=TrackMetadata(title='T', artist='A'))
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            out = path.read_bytes()
        self.assertLess(peak, 1024 * 1024)
        self.assertEqual(out[:8], data[:8])
        self.assertIn(b'ilst', out)
        self.assertGreaterEqual(len(out), len(data))


class AtomicCommitTests(unittest.TestCase):
    def test_commit_refuses_existing_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "out.m4a"
            target.write_bytes(b'existing')
            part = part_path_for(target)
            part.write_bytes(b'new')
            with self.assertRaises(MediaError):
                _commit_part(part, target, overwrite=False)
            self.assertEqual(target.read_bytes(), b'existing')

    def test_commit_moves_part_when_target_absent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "out.m4a"
            part = part_path_for(target)
            part.write_bytes(b'new')
            _commit_part(part, target, overwrite=False)
            self.assertEqual(target.read_bytes(), b'new')
            self.assertFalse(part.exists())

    def test_commit_overwrite_replaces_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "out.m4a"
            target.write_bytes(b'old')
            part = part_path_for(target)
            part.write_bytes(b'new')
            _commit_part(part, target, overwrite=True)
            self.assertEqual(target.read_bytes(), b'new')


    def test_private_staging_never_consumes_another_writer(self):
        from hiro.media_pipeline import _new_part_path, _cleanup_part
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'output.bin'
            first, second = _new_part_path(target), _new_part_path(target)
            self.assertNotEqual(first, second)
            first.write_bytes(b'writer one')
            second.write_bytes(b'writer two')
            _commit_part(first, target, overwrite=False)
            self.assertEqual(target.read_bytes(), b'writer one')
            self.assertEqual(second.read_bytes(), b'writer two')
            _cleanup_part(second)

    def test_same_target_process_is_rejected_and_lock_recovers(self):
        import subprocess
        import sys
        from hiro.media_pipeline import _output_lock
        code = chr(10).join([
            'import socket,sys; sys.path.insert(0,sys.argv[1])',
            'socket.socket.connect=lambda *a,**k: (_ for _ in ()).throw(AssertionError("network"))',
            'from hiro.media_pipeline import _output_lock',
            'try:',
            ' with _output_lock(sys.argv[2]): pass',
            'except Exception as exc:',
            ' sys.exit(23 if "another operation" in str(exc) else 24)',
        ])
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'output.bin'
            with _output_lock(target):
                result = subprocess.run([sys.executable, '-c', code, str(Path(__file__).resolve().parents[1]), str(target)], cwd=td, capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 23, result.stderr.decode(errors='replace'))
            with _output_lock(target):
                pass

    def test_mux_cancel_rejects_competitor_then_allows_retry(self):
        import threading
        from hiro.media_pipeline import mux_av_tracks
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'output.bin'
            target.write_bytes(b'original')
            entered, release = threading.Event(), threading.Event()
            failures = []
            def cancelled(_video, _audio, part):
                part.write_bytes(b'first writer')
                entered.set()
                if not release.wait(5):
                    raise AssertionError('owner was not released')
                raise KeyboardInterrupt()
            def owner():
                try:
                    mux_av_tracks('video', 'audio', target, overwrite=True)
                except BaseException as exc:
                    failures.append(exc)
            with mock.patch('hiro.mux.mux_av_fmp4_files', side_effect=cancelled):
                thread = threading.Thread(target=owner)
                thread.start()
                try:
                    self.assertTrue(entered.wait(5))
                    with self.assertRaisesRegex(MediaError, 'another operation'):
                        mux_av_tracks('other', 'other', target, overwrite=True)
                finally:
                    release.set()
                    thread.join(5)
            self.assertFalse(thread.is_alive())
            self.assertIsInstance(failures[0], KeyboardInterrupt)
            self.assertEqual(target.read_bytes(), b'original')
            self.assertEqual(list(Path(td).glob('.hiro-*.part')), [])
            with mock.patch('hiro.mux.mux_av_fmp4_files', side_effect=lambda _v, _a, p: p.write_bytes(b'second writer')):
                mux_av_tracks('video', 'audio', target, overwrite=True)
            self.assertEqual(target.read_bytes(), b'second writer')

    def test_defrag_late_target_creation_does_not_replace_winner(self):
        from hiro.defrag import defragment_file
        with tempfile.TemporaryDirectory() as td:
            source, target = Path(td) / 'input.bin', Path(td) / 'output.bin'
            source.write_bytes(b'synthetic input')
            def emit(_mapped, write, **_kwargs):
                write(b'converted text')
                target.write_bytes(b'external winner')
                return 1
            with mock.patch('hiro.defrag._defragment', side_effect=emit):
                with self.assertRaises(MediaError):
                    defragment_file(source, target, fsync=False)
            self.assertEqual(target.read_bytes(), b'external winner')
            self.assertEqual(list(Path(td).glob('.hiro-*.part')), [])

    def test_classic_cancel_retains_raw_checkpoint_separate_from_output(self):
        from types import SimpleNamespace
        from hiro.media_pipeline import download_and_decrypt_classic
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'output.bin'
            target.write_bytes(b'original')
            checkpoint = target.with_name(target.name + '.resume.part')
            legacy = part_path_for(target)
            legacy.write_bytes(b'raw prefix')
            def interrupted(**kwargs):
                self.assertEqual(kwargs['part'], checkpoint)
                self.assertEqual(checkpoint.read_bytes(), b'raw prefix')
                checkpoint.write_bytes(b'raw prefix continued')
                raise KeyboardInterrupt()
            options = dict(overwrite=True, resume=True, stream_client=SimpleNamespace(stream_bytes=True), verify_chunks=False, faststart=False, fsync=False)
            with mock.patch('hiro.media_pipeline._download_classic_bytes_resumable', side_effect=interrupted), mock.patch('hiro.media_pipeline._download_classic_bytes') as fallback:
                with self.assertRaises(KeyboardInterrupt):
                    download_and_decrypt_classic(None, SimpleNamespace(url='https://example.test/asset'), {}, target, **options)
                fallback.assert_not_called()
            self.assertEqual(target.read_bytes(), b'original')
            self.assertEqual(checkpoint.read_bytes(), b'raw prefix continued')
            self.assertEqual(list(Path(td).glob('.hiro-*.part')), [])
            def resumed(**kwargs):
                self.assertEqual(kwargs['part'].read_bytes(), b'raw prefix continued')
                return b'raw complete'
            with mock.patch('hiro.media_pipeline._download_classic_bytes_resumable', side_effect=resumed), mock.patch('hiro.media_pipeline.decrypt_classic_mp4', return_value=(b'finished text', {'tracks_decrypted': {}, 'boxes_patched': 0})):
                download_and_decrypt_classic(None, SimpleNamespace(url='https://example.test/asset'), {}, target, **options)
            self.assertEqual(target.read_bytes(), b'finished text')
            self.assertFalse(checkpoint.exists())


class RuntimeIntegrationTests(unittest.TestCase):
    def test_finalize_alac_output_repairs_damaged_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "track.m4a"
            path.write_bytes(_damaged_mp4())
            report = _finalize_alac_output(path, 'alac', {})
            self.assertIsNotNone(report)
            assert report is not None
            self.assertEqual(report['damaged'], 1)
            self.assertEqual(report['repaired'], 1)
            self.assertIn('alac_broken', report)
            self.assertIn('endTagRepair=on; conceal=on;', report['alac_broken'])
            self.assertTrue(report['alac_broken'].endswith('; by=hiro'))
            self.assertEqual(read_mp4_freeform_tag(path, MP4_ALAC_BROKEN_KEY), report['alac_broken'])
            self.assertEqual(len(scan_alac_file(path).damaged_frames), 0)

    def test_finalize_alac_output_clean_and_padded_and_hires_variants(self) -> None:
        left, right = _sine(512, 9000)
        clean_pkt = _make_escape_packet(left, right, 16, frame_len=512)
        bad_pkt = bytearray(clean_pkt)
        bad_pkt[-4:] = bytes.fromhex("50800000")

        with tempfile.TemporaryDirectory() as td:
            # 1. Clean ALAC writes no AlacBroken tag.
            clean_path = Path(td) / "clean.m4a"
            clean_path.write_bytes(_build_classic_mp4([clean_pkt], frame_len=512, bits=16))
            clean_report = _finalize_alac_output(clean_path, 'alac', {})
            assert clean_report is not None
            self.assertEqual(clean_report['damaged'], 0)
            self.assertNotIn('alac_broken', clean_report)
            self.assertIsNone(read_mp4_freeform_tag(clean_path, MP4_ALAC_BROKEN_KEY))

            # 2. Defragmented progressive M4A with meta/free padding writes AlacBroken in-place (0 mdat shift)
            #    and covers hi-res / auto+variant.is_alac.
            fmp4 = _build_fmp4([bytes(bad_pkt)], frame_len=512, bits=16)
            # Inject mvhd creation time + udta/swre so packaged/packager survive defrag.
            mac_2024 = int(datetime(2024, 1, 1, tzinfo=timezone.utc).timestamp()) + MAC_EPOCH_UNIX_OFFSET
            mvhd = _box("mvhd", b"\x00\x00\x00\x00" + struct.pack(">I", mac_2024) + b"\x00" * 92)
            swre = _box("udta", _box("swre", b"\x00\x00\x00\x00\x55\xc4Apple Core Media 1.25\x00"))
            # Splice mvhd + swre into fmp4 moov for realistic progressive defrag.
            top = list_top_level_boxes(fmp4)
            moov_start, moov_size = next((s, sz) for t, s, sz in top if t == 'moov')
            orig_moov = fmp4[moov_start:moov_start + moov_size]
            new_moov = _box("moov", mvhd + orig_moov[8:] + swre)
            prog = defragment_bytes(
                fmp4[:moov_start] + new_moov + fmp4[moov_start + moov_size:],
                metadata=TrackMetadata(title='My Song', artist='My Artist', isrc='USRC17607839'),
                faststart=True,
            )
            padded_path = Path(td) / "padded.m4a"
            padded_path.write_bytes(prog)
            mdat_before = next(s for t, s, _sz in list_top_level_boxes(padded_path) if t == 'mdat')

            class _FakeAlacVariant:
                is_alac = True

            rep = _finalize_alac_output(padded_path, 'auto', {}, variant=_FakeAlacVariant())
            assert rep is not None
            mdat_after = next(s for t, s, _sz in list_top_level_boxes(padded_path) if t == 'mdat')
            self.assertEqual(mdat_after, mdat_before)
            tag_val = read_mp4_freeform_tag(padded_path, MP4_ALAC_BROKEN_KEY)
            self.assertIsNotNone(tag_val)
            assert tag_val is not None
            self.assertIn('packaged=2024-01-01T00:00:00Z', tag_val)
            self.assertIn('packager=Apple Core Media 1.25', tag_val)
            self.assertIn('endTagRepair=on; conceal=on;', tag_val)
            self.assertEqual(read_mp4_freeform_tag(padded_path, 'ISRC'), 'USRC17607839')

            # 3. embed_metadata=False repairs audio and reports tag without embedding into file.
            nometa_path = Path(td) / "nometa.m4a"
            nometa_path.write_bytes(_damaged_mp4())
            nometa_rep = _finalize_alac_output(nometa_path, 'hi-res', {}, embed_metadata=False)
            assert nometa_rep is not None
            self.assertEqual(nometa_rep['repaired'], 1)
            self.assertIn('alac_broken', nometa_rep)
            self.assertIsNone(read_mp4_freeform_tag(nometa_path, MP4_ALAC_BROKEN_KEY))

    def test_write_mp4_freeform_tag_top_level_free_and_fmp4_remux(self) -> None:
        left, right = _sine(512, 7000)
        pkt = _make_escape_packet(left, right, 16, frame_len=512)
        tag = 'result=damaged; noEnd=1; hidden=0; oversize=0; bad=#0@0.000:noEnd; endTagRepair=on; by=hiro'
        with tempfile.TemporaryDirectory() as td:
            # Top-level free immediately after moov absorbs tag with 0 mdat shift.
            raw = _build_classic_mp4([pkt], frame_len=512, bits=16, leading_free=False)
            top = list_top_level_boxes(raw)
            moov_start, moov_size = next((s, sz) for t, s, sz in top if t == 'moov')
            free_box = _box('free', b'\x00' * 1024)
            # Re-finalize with leading/trailing free via defragment_bytes without metadata (places free after moov).
            fmp4 = _build_fmp4([pkt], frame_len=512, bits=16)
            mvhd = _box("mvhd", b"\x00\x00\x00\x00" + b"\x00" * 96)
            t_fmp4 = list_top_level_boxes(fmp4)
            ms, msz = next((s, sz) for t, s, sz in t_fmp4 if t == 'moov')
            fmp4_mvhd = fmp4[:ms] + _box("moov", mvhd + fmp4[ms + 8:ms + msz]) + fmp4[ms + msz:]
            defragged_nometa = defragment_bytes(fmp4_mvhd, metadata=None, faststart=True)
            top_free_path = Path(td) / "topfree.m4a"
            top_free_path.write_bytes(defragged_nometa)
            mdat_before = next(s for t, s, _sz in list_top_level_boxes(top_free_path) if t == 'mdat')
            write_mp4_freeform_tag(top_free_path, MP4_ALAC_BROKEN_KEY, tag)
            mdat_after = next(s for t, s, _sz in list_top_level_boxes(top_free_path) if t == 'mdat')
            self.assertEqual(mdat_after, mdat_before)
            self.assertEqual(read_mp4_freeform_tag(top_free_path, MP4_ALAC_BROKEN_KEY), tag)
            self.assertEqual(scan_alac_file(top_free_path).total_frames, 1)

            # Unpadded fMP4 falls back to atomic remux and remains scannable.
            fmp4_path = Path(td) / "unpadded.m4a"
            fmp4_path.write_bytes(fmp4)
            write_mp4_freeform_tag(fmp4_path, MP4_ALAC_BROKEN_KEY, tag)
            self.assertEqual(read_mp4_freeform_tag(fmp4_path, MP4_ALAC_BROKEN_KEY), tag)
            self.assertEqual(scan_alac_file(fmp4_path).total_frames, 1)

    def test_write_mp4_freeform_tag_fixed_point_64bit_and_bounded_free(self) -> None:
        from hiro.media import _pack_box, upsert_moov_freeform_tag
        from hiro.media_pipeline import _patch_moov_to_fixed_point

        # 1. stco -> co64 upgrade must not double-shift offsets.
        old_off = 0xFFFFFFF0
        orig_moov = _pack_box(b'moov', _pack_box(b'stco', b'\x00\x00\x00\x00' + struct.pack('>II', 1, old_off)))
        grown_moov = upsert_moov_freeform_tag(orig_moov, MP4_ALAC_BROKEN_KEY, 'new')
        patched, _omap = _patch_moov_to_fixed_point(
            grown_moov,
            lambda mlen: [(0, len(orig_moov), 0), (len(orig_moov), (1 << 32) + 8192, mlen)],
        )
        co64_idx = patched.index(b'co64')
        actual_off = struct.unpack_from('>Q', patched, co64_idx + 12)[0]
        self.assertEqual(actual_off, old_off + len(patched) - len(orig_moov))

        left, right = _sine(512, 7000)
        pkt = _make_escape_packet(left, right, 16, frame_len=512)
        with tempfile.TemporaryDirectory() as td:
            # 2. 64-bit trak box header inside moov keeps stco aligned with mdat payload.
            raw = bytearray(_build_classic_mp4([pkt], frame_len=512, bits=16, leading_free=False))
            moov_idx = raw.index(b'moov') - 4
            stco_off = raw.index(b'stco') + 12
            trak_idx = raw.index(b'trak') - 4
            trak_size = struct.unpack_from('>I', raw, trak_idx)[0]
            struct.pack_into('>I', raw, stco_off, struct.unpack_from('>I', raw, stco_off)[0] + 8)
            struct.pack_into('>I', raw, moov_idx, struct.unpack_from('>I', raw, moov_idx)[0] + 8)
            raw[trak_idx:trak_idx + 8] = struct.pack('>I4sQ', 1, b'trak', trak_size + 8)
            p64 = Path(td) / "trak64.m4a"
            p64.write_bytes(bytes(raw))
            write_mp4_freeform_tag(p64, MP4_ALAC_BROKEN_KEY, 'result=damaged; by=hiro')
            after = p64.read_bytes()
            got_stco = struct.unpack_from('>I', after, after.index(b'stco') + 12)[0]
            got_mdat_data = after.index(b'mdat') + 4
            self.assertEqual(got_stco, got_mdat_data)
            self.assertEqual(scan_alac_file(p64).total_frames, 1)

            # 3. Large sparse top-level free box updates in-place with bounded memory.
            big_free = Path(td) / "bigfree.m4a"
            free_sz = 256 * 1024 * 1024
            moov_min = _pack_box(b'moov', b'')
            with big_free.open('wb') as fp:
                fp.write(moov_min + struct.pack('>I4s', free_sz, b'free'))
                fp.truncate(len(moov_min) + free_sz)
            tracemalloc.start()
            try:
                write_mp4_freeform_tag(big_free, MP4_ALAC_BROKEN_KEY, 'result=damaged; by=hiro', fsync=False)
                _cur, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertLess(peak, 2 * 1024 * 1024)
            self.assertEqual(read_mp4_freeform_tag(big_free, MP4_ALAC_BROKEN_KEY), 'result=damaged; by=hiro')

            # 4. Unique temp file does not clobber an input named <out>.tag.part.
            out_path = Path(td) / "output.m4a"
            src_path = Path(str(out_path) + ".tag.part")
            src_path.write_bytes(_damaged_mp4())
            self.assertEqual(cli.main(['repair-alac', str(src_path), '-o', str(out_path)]), 0)
            self.assertTrue(src_path.exists())
            self.assertTrue(out_path.exists())

    def test_finalize_alac_output_respects_disable_switch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "track.m4a"
            path.write_bytes(_damaged_mp4())
            self.assertIsNone(_finalize_alac_output(path, 'alac', {'alac_repair': False}))
            self.assertEqual(len(scan_alac_file(path).damaged_frames), 1)

    def test_finalize_alac_output_skips_non_alac_quality(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "track.m4a"
            path.write_bytes(_damaged_mp4())
            self.assertIsNone(_finalize_alac_output(path, 'aac', {}))

    def test_enrich_track_metadata_fills_extended_fields(self) -> None:
        from hiro.live import CatalogTrack

        meta = TrackMetadata(title='Song', artist='Artist', album='Album', release_date='2026-07-29')
        track = CatalogTrack(
            adam_id='1440833098',
            title='Song',
            isrc='USRC17607839',
            copyright='℗ 2026 Demo Label',
            record_label='Demo Label',
            upc='0123456789012',
            content_rating='explicit',
            album_id='9001',
            artist_id='555',
            release_date='2026-07-01',
        )
        enriched = _enrich_track_metadata(meta, track, '1440833098')
        assert enriched is not None
        self.assertEqual(enriched.isrc, 'USRC17607839')
        self.assertEqual(enriched.copyright, '℗ 2026 Demo Label')
        self.assertEqual(enriched.publisher, 'Demo Label')
        self.assertEqual(enriched.upc, '0123456789012')
        self.assertEqual(enriched.rating, 1)
        self.assertEqual(enriched.playlist_id, 9001)
        self.assertEqual(enriched.artist_id, 555)
        self.assertEqual(enriched.performer, 'Artist')
        self.assertEqual(enriched.release_time, '2026-07-01')
        self.assertEqual(enriched.sort_title, 'Song')
        self.assertEqual(enriched.sort_artist, 'Artist')
        # AMDL parity: do not auto-populate non-standard ©trk atom.
        self.assertEqual(enriched.track_title, '')
        self.assertEqual(enriched.catalog_id, 1440833098)

    def test_write_lyrics_sidecar_writes_lrc(self) -> None:
        ttml = (
            '<tt xmlns="http://www.w3.org/ns/ttml"><body><div>'
            '<p begin="00:00:01.00" end="00:00:03.00">hello</p>'
            '</div></body></tt>'
        )
        with tempfile.TemporaryDirectory() as td:
            audio = Path(td) / "track.m4a"
            audio.write_bytes(b'')
            meta_info = {'lyrics_ttml': ttml, 'lyrics_format': 'lrc'}
            written = _write_lyrics_sidecar(audio, meta_info, {'save_sidecars': True})
            assert written is not None
            sidecar = Path(written)
            self.assertEqual(sidecar.suffix, '.lrc')
            self.assertIn('[00:01.00]', sidecar.read_text(encoding='utf-8'))
            self.assertIsNone(_write_lyrics_sidecar(audio, meta_info, {}))


class CliAndConfigTests(unittest.TestCase):
    def test_repair_alac_dry_run_then_repair(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "track.m4a"
            path.write_bytes(_damaged_mp4())
            self.assertEqual(cli.main(['repair-alac', str(path), '--dry-run']), 0)
            self.assertEqual(len(scan_alac_file(path).damaged_frames), 1)
            self.assertIsNone(read_mp4_freeform_tag(path, MP4_ALAC_BROKEN_KEY))
            self.assertEqual(cli.main(['repair-alac', str(path)]), 0)
            repaired = path.with_name('track.repaired.m4a')
            self.assertEqual(len(scan_alac_file(path).damaged_frames), 1)
            self.assertEqual(len(scan_alac_file(repaired).damaged_frames), 0)
            tag_val = read_mp4_freeform_tag(repaired, MP4_ALAC_BROKEN_KEY)
            self.assertIsNotNone(tag_val)
            assert tag_val is not None
            self.assertIn('endTagRepair=on; conceal=on;', tag_val)
            self.assertTrue(tag_val.endswith('; by=hiro'))

    def test_repair_alac_no_tag_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "track.m4a"
            path.write_bytes(_damaged_mp4())
            self.assertEqual(cli.main(['repair-alac', str(path), '--no-tag']), 0)
            repaired = path.with_name('track.repaired.m4a')
            self.assertEqual(len(scan_alac_file(path).damaged_frames), 1)
            self.assertEqual(len(scan_alac_file(repaired).damaged_frames), 0)
            self.assertIsNone(read_mp4_freeform_tag(repaired, MP4_ALAC_BROKEN_KEY))

    def test_repair_alac_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "track.m4a"
            path.write_bytes(_damaged_mp4())
            out = Path(td) / "fixed.m4a"
            self.assertEqual(cli.main(['--json', 'repair-alac', str(path), '-o', str(out)]), 0)
            self.assertTrue(out.exists())
            self.assertEqual(len(scan_alac_file(out).damaged_frames), 0)

    def test_repair_alac_rejects_missing_file(self) -> None:
        self.assertEqual(cli.main(['repair-alac', 'does-not-exist.m4a']), 2)

    def test_run_parser_exposes_new_flags(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(['run', 'https://example.invalid/song/1'])
        self.assertFalse(args.no_alac_repair)
        self.assertFalse(args.ffmpeg_verify)
        self.assertTrue(args.save_sidecars)
        self.assertEqual(args.lyrics_format, 'lrc')
        self.assertEqual(args.artwork_size, 5000)
        self.assertTrue(args.resume)
        self.assertTrue(args.fsync)
        self.assertEqual(args.song_concurrency, 4)
        args2 = parser.parse_args([
            'run', 'https://example.invalid/song/1', '--no-alac-repair', '--ffmpeg-verify',
            '--lyrics-format', 'karaoke', '--no-sidecars', '--no-resume', '--no-fsync',
            '--song-concurrency', '1', '--artwork-size', '600',
        ])
        self.assertTrue(args2.no_alac_repair)
        self.assertTrue(args2.ffmpeg_verify)
        self.assertEqual(args2.lyrics_format, 'karaoke')
        self.assertFalse(args2.save_sidecars)
        self.assertFalse(args2.resume)
        self.assertFalse(args2.fsync)
        self.assertEqual(args2.song_concurrency, 1)
        self.assertEqual(args2.artwork_size, 600)
        args3 = parser.parse_args(['run', 'https://example.invalid/song/1', '--save-sidecars'])
        self.assertTrue(args3.save_sidecars)

    def test_config_maps_alac_and_lyrics_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "hiro.toml"
            cfg_path.write_text(
                'alac_repair = false\nlyrics_format = "lrc"\nsave_sidecars = true\nffmpeg_verify = true\n',
                encoding='utf-8',
            )
            config = load_config(cfg_path)
        self.assertTrue(config.global_values['no_alac_repair'])
        self.assertEqual(config.global_values['lyrics_format'], 'lrc')
        self.assertTrue(config.global_values['save_sidecars'])
        self.assertTrue(config.global_values['ffmpeg_verify'])

    def test_config_rejects_bad_lyrics_format(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "hiro.toml"
            cfg_path.write_text('lyrics_format = "vtt"\n', encoding='utf-8')
            with self.assertRaises(ConfigError):
                load_config(cfg_path)


if __name__ == "__main__":
    unittest.main()
