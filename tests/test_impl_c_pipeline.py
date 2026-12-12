"""Regression tests for the CMP pipeline integration (ALAC repair, bounded tags, atomic commit)."""

from __future__ import annotations

import json
import struct
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

from hiro import cli
from hiro.alac_repair import repair_alac_file, scan_alac_file
from hiro.config import load_config
from hiro.errors import ConfigError, MediaError
from hiro.media import TrackMetadata
from hiro.media_pipeline import _commit_part, finalize_m4a_file, part_path_for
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
            self.assertEqual(len(scan_alac_file(path).damaged_frames), 0)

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
            self.assertEqual(cli.main(['repair-alac', str(path)]), 0)
            self.assertEqual(len(scan_alac_file(path).damaged_frames), 0)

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
