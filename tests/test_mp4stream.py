"""Unit tests for the incremental ISO-BMFF box parser and .part resume helper."""

from __future__ import annotations

import random
import struct
import tempfile
import unittest
from pathlib import Path

from hiro.mp4stream import (
    BoxEvent,
    MP4StreamError,
    StreamingMP4Parser,
    parse_boxes,
    resume_offset,
)


def _box(box_type: bytes, payload: bytes, *, largesize: bool = False) -> bytes:
    if largesize:
        total = 16 + len(payload)
        return struct.pack('>I', 1) + box_type + struct.pack('>Q', total) + payload
    total = 8 + len(payload)
    return struct.pack('>I', total) + box_type + payload


def _uuid_box(usertype: bytes, payload: bytes) -> bytes:
    total = 8 + 16 + len(payload)
    return struct.pack('>I', total) + b'uuid' + usertype + payload


class ParserTests(unittest.TestCase):
    """Cover offsets, payloads, chunked equivalence, and header variants."""

    def test_whole_parse_offsets_and_payloads(self) -> None:
        ftyp = _box(b'ftyp', b'M4A ' + b'\x00' * 4 + b'M4A mp42isom')
        moov = _box(b'moov', b'moov-payload')
        moof = _box(b'moof', b'moof-payload')
        mdat = _box(b'mdat', b'media-data' * 10)
        data = ftyp + moov + moof + mdat
        events = parse_boxes(data)
        self.assertEqual([e.type for e in events], ['ftyp', 'moov', 'moof', 'mdat'])
        self.assertEqual(events[0].offset, 0)
        self.assertEqual(events[1].offset, len(ftyp))
        self.assertEqual(events[3].offset, len(ftyp) + len(moov) + len(moof))
        self.assertEqual(events[1].payload, b'moov-payload')
        self.assertEqual(events[3].size, len(mdat))
        self.assertEqual(sum(e.size for e in events), len(data))
        self.assertEqual(events[3].payload, b'media-data' * 10)

    def test_chunked_feeding_matches_whole(self) -> None:
        data = (
            _box(b'ftyp', b'12345678')
            + _box(b'moov', bytes(range(64)))
            + _uuid_box(bytes(range(16)), b'uuiddata')
            + _box(b'moof', b'm' * 33, largesize=True)
            + _box(b'mdat', b'x' * 1000)
        )
        whole = parse_boxes(data)
        for seed in (0, 1, 7, 1234):
            parser = StreamingMP4Parser()
            got: list[BoxEvent] = []
            rng = random.Random(seed)
            idx = 0
            while idx < len(data):
                step = rng.randint(1, 37)
                got.extend(parser.feed(data[idx:idx + step]))
                idx += step
            got.extend(parser.finish())
            self.assertEqual(got, whole, 'seed=%d' % seed)

    def test_byte_by_byte_matches_whole(self) -> None:
        data = _box(b'ftyp', b'12345678') + _box(b'moov', b'a' * 50) + _box(b'mdat', b'b' * 97)
        whole = parse_boxes(data)
        parser = StreamingMP4Parser()
        got: list[BoxEvent] = []
        for i in range(len(data)):
            got.extend(parser.feed(data[i:i + 1]))
        got.extend(parser.finish())
        self.assertEqual(got, whole)

    def test_64bit_largesize_header(self) -> None:
        payload = b'L' * 50000
        data = _box(b'mdat', payload, largesize=True)
        (event,) = parse_boxes(data)
        self.assertEqual(event.type, 'mdat')
        self.assertEqual(event.header_size, 16)
        self.assertEqual(event.size, 16 + len(payload))
        self.assertEqual(event.payload, payload)

    def test_uuid_box_captures_usertype(self) -> None:
        usertype = bytes(range(16))
        data = _uuid_box(usertype, b'payload')
        (event,) = parse_boxes(data)
        self.assertEqual(event.type, 'uuid')
        self.assertEqual(event.header_size, 24)
        self.assertEqual(event.usertype, usertype)
        self.assertEqual(event.payload, b'payload')

    def test_size_zero_extends_to_end_of_stream(self) -> None:
        ftyp = _box(b'ftyp', b'head1234')
        mdat = struct.pack('>I', 0) + b'mdat' + b'tail-data'
        data = ftyp + mdat
        parser = StreamingMP4Parser()
        events = parser.feed(data)
        self.assertEqual([e.type for e in events], ['ftyp'])
        events2 = parser.finish()
        self.assertEqual([e.type for e in events2], ['mdat'])
        self.assertEqual(events2[0].size, len(mdat))
        self.assertEqual(events2[0].payload, b'tail-data')
        self.assertTrue(parser.complete)

    def test_next_box_offset_tracks_boundary_mid_feed(self) -> None:
        first = _box(b'ftyp', b'12345678')
        second = _box(b'moov', b'a' * 40)
        parser = StreamingMP4Parser()
        parser.feed(first)
        self.assertEqual(parser.next_box_offset, len(first))
        parser.feed(second[:5])
        self.assertEqual(parser.next_box_offset, len(first))
        parser.feed(second[5:])
        self.assertEqual(parser.next_box_offset, len(first) + len(second))
        parser.feed(b'\x00\x00\x00\x10')
        self.assertEqual(parser.next_box_offset, len(first) + len(second))

    def test_next_box_offset_zero_until_first_header_complete(self) -> None:
        parser = StreamingMP4Parser()
        parser.feed(b'\x00\x00')
        self.assertEqual(parser.next_box_offset, 0)

    def test_rejects_declared_size_smaller_than_header(self) -> None:
        with self.assertRaises(MP4StreamError):
            parse_boxes(struct.pack('>I', 4) + b'mdat')

    def test_feed_after_finish_raises(self) -> None:
        parser = StreamingMP4Parser()
        parser.finish()
        with self.assertRaises(MP4StreamError):
            parser.feed(b'x')

    def test_retain_payload_false_emits_metadata_only(self) -> None:
        ftyp = _box(b'ftyp', b'12345678')
        mdat = _box(b'mdat', b'z' * 100)
        events = parse_boxes(ftyp + mdat, retain_payload=False)
        self.assertEqual([e.payload for e in events], [b'', b''])
        self.assertEqual([e.size for e in events], [len(ftyp), len(mdat)])


class ResumeOffsetTests(unittest.TestCase):
    """Cover rolling back to the last complete top-level box boundary."""

    def test_returns_size_at_complete_boundary(self) -> None:
        data = _box(b'ftyp', b'12345678') + _box(b'moov', b'a' * 30) + _box(b'mdat', b'b' * 64)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'x.part'
            path.write_bytes(data)
            self.assertEqual(resume_offset(path), len(data))

    def test_rolls_back_partial_trailing_box(self) -> None:
        complete = _box(b'ftyp', b'12345678') + _box(b'moov', b'a' * 30)
        partial = _box(b'mdat', b'b' * 64)[:20]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'x.part'
            path.write_bytes(complete + partial)
            self.assertEqual(resume_offset(path), len(complete))

    def test_rolls_back_partial_header(self) -> None:
        complete = _box(b'ftyp', b'12345678')
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'x.part'
            path.write_bytes(complete + b'\x00\x00\x00')
            self.assertEqual(resume_offset(path), len(complete))

    def test_largesize_box_boundary(self) -> None:
        first = _box(b'ftyp', b'12345678')
        second = _box(b'mdat', b'L' * 100, largesize=True)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'x.part'
            path.write_bytes(first + second + second[:30])
            self.assertEqual(resume_offset(path), len(first) + len(second))

    def test_size_zero_box_treated_as_complete_to_eof(self) -> None:
        data = _box(b'ftyp', b'12345678') + struct.pack('>I', 0) + b'mdat' + b'tail'
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'x.part'
            path.write_bytes(data)
            self.assertEqual(resume_offset(path), len(data))

    def test_empty_file_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'x.part'
            path.write_bytes(b'')
            self.assertEqual(resume_offset(path), 0)


if __name__ == '__main__':
    unittest.main()
