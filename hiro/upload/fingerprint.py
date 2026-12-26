"""本地声学指纹提取、上传容器与可独立携带的 JSON 指纹包。

峰值提取适配自 ShazamIO 0.4.0.1 的 algorithm.py（SignatureGenerator），
https://github.com/shazamio/ShazamIO/tree/0.4.0.1/shazamio 。
仅使用本地 PCM；不调用识曲服务。JSON 的 SHA-256 仅用于文件完整性。
上传容器兼容性与曲库匹配结果由服务端决定。

MIT License
Copyright (c) 2021 dotX12

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import wave
import zlib
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Mapping, Optional, List

from .core import CapabilityError, audio_hash
from .media import validate_upload_metadata
from ..errors import ConfigError

FORMAT = "hiro-upload-fingerprint"
VERSION = 1
SAMPLE_RATE = 16000
_MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
_MAX_DURATION = 120.0


class FingerprintError(CapabilityError, ValueError):
    """源音频、指纹包或提取能力不符合约定。"""


def _numpy():
    try:
        import numpy
    except ImportError:
        raise FingerprintError("Acoustic extraction requires numpy>=1.26; install the project dependencies.") from None
    return numpy


def _duration(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FingerprintError("Fingerprint duration must be a number of seconds.")
    if not math.isfinite(value) or not 1 <= value <= _MAX_DURATION:
        raise FingerprintError("Fingerprint duration must be between 1 and 120 seconds.")
    return float(value)


def _source_path(source: Path | str) -> Path:
    try:
        path = Path(source).expanduser().resolve(strict=True)
        if not path.is_file() or path.stat().st_size <= 0:
            raise OSError
    except (OSError, TypeError, ValueError, RuntimeError):
        raise FingerprintError("Source audio must be an existing, non-empty local file.") from None
    if path.suffix.lower() == ".m4p":
        raise FingerprintError("Provide an unprotected local audio file.")
    return path


def _wave_info(path: Path) -> dict[str, Any]:
    try:
        with wave.open(str(path), "rb") as stream:
            rate, count = stream.getframerate(), stream.getnframes()
            channels, width = stream.getnchannels(), stream.getsampwidth()
            if not rate or not count or not channels or stream.getcomptype() != "NONE":
                raise ValueError
            return {"codec": "pcm", "duration_ms": round(count * 1000 / rate),
                    "sample_rate": rate, "bit_rate": round(rate * channels * width * 8 / 1000),
                    "tags": {}}
    except (OSError, EOFError, wave.Error, ValueError):
        raise FingerprintError("The WAV header is invalid or the PCM data is empty.") from None


def _probe_audio(path: Path) -> dict[str, Any]:
    if path.suffix.lower() in {".wav", ".wave"}:
        return _wave_info(path)
    from .media import _probe
    try:
        info = _probe(path)
        return {"codec": info.codec, "duration_ms": info.duration_ms,
                "sample_rate": info.sample_rate, "bit_rate": info.bit_rate, "tags": info.tags}
    except Exception as error:
        raise FingerprintError("Audio metadata probing failed; check the audio file and ffprobe installation.") from error


def _decode_audio(path: Path, duration: float):
    np = _numpy()
    if path.suffix.lower() in {".wav", ".wave"}:
        try:
            with wave.open(str(path), "rb") as stream:
                rate, width, channels = stream.getframerate(), stream.getsampwidth(), stream.getnchannels()
                if rate == SAMPLE_RATE and width in (1, 2, 3, 4) and stream.getcomptype() == "NONE":
                    count = min(stream.getnframes(), math.floor(duration * rate))
                    raw = stream.readframes(count)
                    if len(raw) != count * channels * width:
                        raise FingerprintError("WAV PCM data is truncated.")
                    if width == 1:
                        samples = (np.frombuffer(raw, dtype=np.uint8).astype(np.float64) - 128) * 256
                    elif width == 3:
                        octets = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 3).astype(np.int32)
                        samples = octets[:, 0] | (octets[:, 1] << 8) | (octets[:, 2] << 16)
                        samples = ((samples ^ 0x800000) - 0x800000).astype(np.float64) / 256
                    else:
                        samples = np.frombuffer(raw, dtype="<i2" if width == 2 else "<i4").astype(np.float64)
                        if width == 4:
                            samples /= 65536
                    samples = samples.reshape(-1, channels).mean(axis=1)
                    return np.clip(np.rint(samples), -32768, 32767).astype(np.int16)
        except (OSError, EOFError, wave.Error, ValueError):
            raise FingerprintError("WAV PCM decoding failed.") from None
    executable = shutil.which("ffmpeg")
    if executable is None:
        raise FingerprintError("This format requires ffmpeg for decoding; alternatively, provide a 16 kHz PCM WAV file.")
    try:
        result = subprocess.run(
            [executable, "-nostdin", "-hide_banner", "-loglevel", "error",
             "-protocol_whitelist", "file,pipe", "-i", str(path), "-map", "0:a:0",
             "-t", str(duration), "-vn", "-sn", "-dn", "-ac", "1", "-ar", str(SAMPLE_RATE),
             "-c:a", "pcm_s16le", "-f", "s16le", "pipe:1"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False, timeout=180,
        )
    except (OSError, subprocess.SubprocessError):
        raise FingerprintError("Audio decoding failed; check the ffmpeg installation.") from None
    if result.returncode or len(result.stdout) % 2:
        raise FingerprintError("Audio decoding failed; check the audio file contents.")
    return np.frombuffer(result.stdout, dtype="<i2")[:math.floor(duration * SAMPLE_RATE)]


def _metadata(path: Path, info: dict[str, Any], size: int) -> dict[str, Any]:
    tags = info["tags"]
    codec = {"aac": b"mp4a", "mp3": b".mp3", "alac": b"alac", "flac": b"fLaC", "pcm": b"lpcm"}.get(info["codec"], b"lpcm")
    return {
        "item-name": str(tags.get("title") or path.stem),
        "title": str(tags.get("title") or path.stem),
        "artist-name": str(tags.get("artist") or ""),
        "playlist-name": str(tags.get("album") or ""),
        "album-artist": str(tags.get("album_artist") or ""),
        "filename": path.name, "format": path.suffix.lower().lstrip("."), "size": size,
        "duration": info["duration_ms"], "sample-rate": info["sample_rate"],
        "bit-rate": info["bit_rate"] or max(1, round(size * 8 / info["duration_ms"])),
        "audio-codec": int.from_bytes(codec, "big"), "audio-codec-sub-type": 0,
        "track-number": _tag_integer(tags.get("track_number")),
        "track-count": _tag_integer(tags.get("track_count")),
    }


def _tag_integer(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _signature(samples) -> tuple[bytes, int, int]:
    generator = _SignatureGenerator()
    generator.MAX_TIME_SECONDS = _MAX_DURATION
    generator.MAX_PEAKS = float("inf")
    generator.feed_input(samples.tolist())
    message = generator.get_next_signature()
    if message is None:
        raise FingerprintError("Audio is too short to contain a complete acoustic frame.")
    peak_count = sum(len(peaks) for peaks in message.frequency_band_to_sound_peaks.values())
    if peak_count == 0:
        raise FingerprintError("No valid spectral peaks were extracted; silent or very short audio does not yield a matching fingerprint.")
    chunks = bytearray()
    for band in range(4):
        payload = bytearray()
        previous = 0
        for peak in message.frequency_band_to_sound_peaks.get(band, []):
            current = peak.fft_pass_number
            if current - previous >= 255:
                payload.extend(struct.pack("<BI", 255, current))
                previous = current
            payload.extend(struct.pack("<BHH", current - previous, peak.peak_magnitude, peak.corrected_peak_frequency_bin))
            previous = current
        chunks.extend(struct.pack("<II", 0x60030040 + band, len(payload)))
        chunks.extend(payload)
        chunks.extend(bytes(-len(payload) % 4))
    header = bytearray(48)
    struct.pack_into("<IIII", header, 0, 0xCAFE2580, 0, len(chunks) + 8, 0x43006010)
    struct.pack_into("<I", header, 28, 3 << 27)
    struct.pack_into("<II", header, 40, message.number_samples + int(SAMPLE_RATE * 0.24), 0x007C0000)
    raw = header + struct.pack("<II", 0x40000000, len(chunks) + 8) + chunks
    struct.pack_into("<I", raw, 4, zlib.crc32(raw[8:]) & 0xFFFFFFFF)
    return struct.pack("<III", 0x25802580, 2, 12) + raw, peak_count, message.number_samples


def generate_fingerprint(source: Path | str, *, duration: float = 120.0, kind: str = "signature") -> dict[str, Any]:
    """在内存中生成完整包；duration 是提取上限（秒），metadata 保留原曲全长。"""
    duration = _duration(duration)
    if kind != "signature":
        raise FingerprintError("Only signature acoustic fingerprints are supported; partial is not available.")
    path = _source_path(source)
    before = path.stat()
    info = _probe_audio(path)
    samples = _decode_audio(path, duration)
    value, peak_count, count = _signature(samples)
    with path.open("rb") as stream:
        source_sha = hashlib.file_digest(stream, "sha256").hexdigest().upper()
    audio_sha = audio_hash(path, "sha256")
    after = path.stat()
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise FingerprintError("Source audio changed during extraction; retry.")
    document = {
        "format": FORMAT, "version": VERSION, "kind": kind, "source": path.name,
        "duration_ms": round(count * 1000 / SAMPLE_RATE), "sample_rate": SAMPLE_RATE,
        "bytes": len(value), "sha256": hashlib.sha256(value).hexdigest().upper(),
        "value": base64.b64encode(value).decode("ascii"),
        "file_size": before.st_size, "source_sha256": source_sha, "audio_sha256": audio_sha,
        "metadata": _metadata(path, info, before.st_size), "peak_count": peak_count,
        "algorithm": "shazamio-0.4.0.1-spectral-peaks",
    }
    return _validate_document(document)


def compute_fingerprint(source: Path | str, output: Path | str | None = None, *,
                        duration: float = 120.0, kind: str = "signature",
                        overwrite: bool = False) -> dict[str, Any]:
    """原子写入 JSON 包并返回不含 base64 的摘要；默认路径为音频名加 .fingerprint.json。"""
    source = _source_path(source)
    target = Path(output).expanduser() if output is not None else source.with_suffix(source.suffix + ".fingerprint.json")
    target = target.resolve()
    if target == source:
        raise FingerprintError("Fingerprint output must not overwrite the source audio.")
    if target.exists() and not overwrite:
        raise FileExistsError("Fingerprint output already exists; explicitly enable overwrite to replace it.")
    document = generate_fingerprint(source, duration=duration, kind=kind)
    encoded = (json.dumps(document, ensure_ascii=False, indent=2) + chr(10)).encode("utf-8")
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".hiro-fingerprint-", suffix=".tmp", dir=target.parent, delete=False) as stream:
            temporary = stream.name
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, target)
        else:
            # 同文件系统 hard link 是原子的且不会替换并发创建的目标。
            os.link(temporary, target)
        return {**{key: value for key, value in document.items() if key != "value"}, "output": str(target)}
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def _integer(value: Any, label: str, minimum: int = 1) -> int:
    if type(value) is not int or value < minimum:
        raise FingerprintError(label + " must be a valid integer.")
    return value


def _checksum(value: Any, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[a-fA-F0-9]{64}", value) is None:
        raise FingerprintError(label + " must be a SHA-256 hexadecimal digest.")
    return value.upper()


def _filename(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or any(char in value for char in ("/", chr(92), ":", chr(0))) or value in {".", ".."}:
        raise FingerprintError(label + " must contain a filename only.")
    return value


def _validate_signature(value: bytes) -> tuple[int, int]:
    if len(value) < 100 or struct.unpack_from("<III", value) != (0x25802580, 2, 12):
        raise FingerprintError("Invalid signature upload container header.")
    raw = value[12:]
    magic, checksum, length, variant = struct.unpack_from("<IIII", raw)
    if magic != 0xCAFE2580 or variant != 0x43006010 or length != len(raw) - 48:
        raise FingerprintError("Invalid signature acoustic container type or length.")
    if checksum != zlib.crc32(raw[8:]) & 0xFFFFFFFF:
        raise FingerprintError("Signature CRC verification failed.")
    if struct.unpack_from("<I", raw, 28)[0] != 3 << 27:
        raise FingerprintError("Signature sample rate must be 16 kHz.")
    count = struct.unpack_from("<I", raw, 40)[0] - int(SAMPLE_RATE * 0.24)
    if not 128 <= count <= SAMPLE_RATE * _MAX_DURATION or count % 128:
        raise FingerprintError("Invalid signature audio sample count.")
    if struct.unpack_from("<II", raw, 48) != (0x40000000, length):
        raise FingerprintError("Invalid signature payload length.")
    offset, peak_count, bands = 56, 0, set()
    while offset < len(raw):
        if offset + 8 > len(raw):
            raise FingerprintError("Signature frequency band header is truncated.")
        tag, size = struct.unpack_from("<II", raw, offset)
        band = tag - 0x60030040
        offset += 8
        end = offset + size
        if band not in range(4) or band in bands or end + (-size % 4) > len(raw):
            raise FingerprintError("Invalid signature frequency band range or length.")
        bands.add(band)
        frame, absolute_pending = 0, False
        while offset < end:
            delta = raw[offset]
            if offset + 5 > end:
                raise FingerprintError("Signature spectral peak record is truncated.")
            if delta == 255:
                absolute = struct.unpack_from("<I", raw, offset + 1)[0]
                if absolute < frame or absolute_pending:
                    raise FingerprintError("Invalid signature spectral peak frame order.")
                frame, absolute_pending = absolute, True
            else:
                frame += delta
                _, magnitude, frequency = struct.unpack_from("<BHH", raw, offset)
                if frame > count // 128 or not magnitude or not 1 <= frequency < 65535:
                    raise FingerprintError("Invalid signature spectral peak fields.")
                peak_count += 1
                absolute_pending = False
            offset += 5
        if absolute_pending or any(raw[end:end + (-size % 4)]):
            raise FingerprintError("Invalid signature spectral peak ending or padding.")
        offset = end + (-size % 4)
    if bands != set(range(4)) or not peak_count:
        raise FingerprintError("Signature is missing valid acoustic frequency bands or spectral peaks.")
    return count, peak_count


def _validate_document(document: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(document, Mapping):
        raise FingerprintError("Fingerprint bundle must be a JSON object.")
    result = copy.deepcopy(dict(document))
    if result.get("format") != FORMAT or type(result.get("version")) is not int or result["version"] != VERSION:
        raise FingerprintError("Unsupported fingerprint bundle format or version.")
    if result.get("kind") != "signature":
        raise FingerprintError("Fingerprint bundle kind must be signature.")
    source = _filename(result.get("source"), "source")
    duration_ms = _integer(result.get("duration_ms"), "duration_ms")
    if result.get("sample_rate") != SAMPLE_RATE or type(result.get("sample_rate")) is not int:
        raise FingerprintError("Fingerprint bundle sample_rate must be 16000.")
    byte_count = _integer(result.get("bytes"), "bytes")
    if not isinstance(result.get("value"), str) or len(result["value"]) > _MAX_DOCUMENT_BYTES:
        raise FingerprintError("Fingerprint bundle is missing a valid base64 value.")
    try:
        value = base64.b64decode(result["value"], validate=True)
    except (ValueError, binascii.Error):
        raise FingerprintError("Fingerprint bundle value is not valid base64.") from None
    if len(value) != byte_count or hashlib.sha256(value).hexdigest().upper() != _checksum(result.get("sha256"), "sha256"):
        raise FingerprintError("Fingerprint bundle byte length or SHA-256 does not match.")
    count, peak_count = _validate_signature(value)
    if duration_ms != round(count * 1000 / SAMPLE_RATE):
        raise FingerprintError("Fingerprint bundle duration_ms does not match the acoustic container.")
    if "peak_count" in result and (type(result["peak_count"]) is not int or result["peak_count"] != peak_count):
        raise FingerprintError("Fingerprint bundle peak_count does not match the acoustic container.")
    size = _integer(result.get("file_size"), "file_size")
    _checksum(result.get("source_sha256"), "source_sha256")
    _checksum(result.get("audio_sha256"), "audio_sha256")
    metadata = result.get("metadata")
    if not isinstance(metadata, dict):
        raise FingerprintError("Fingerprint bundle is missing metadata.")
    if metadata.get("filename") != source:
        raise FingerprintError("metadata.filename does not match source.")
    if type(metadata.get("size")) is not int or metadata["size"] != size:
        raise FingerprintError("metadata.size does not match file_size.")
    full_duration = _integer(metadata.get("duration"), "metadata.duration")
    if duration_ms > full_duration + 1:
        raise FingerprintError("Fingerprint extraction duration exceeds the source audio duration.")
    for key in ("sample-rate", "bit-rate", "audio-codec"):
        _integer(metadata.get(key), "metadata." + key)
    for key in ("audio-codec-sub-type", "track-number", "track-count"):
        _integer(metadata.get(key), "metadata." + key, 0)
    if metadata["track-count"] and metadata["track-number"] > metadata["track-count"]:
        raise FingerprintError("metadata track number exceeds the track count.")
    for key in ("item-name", "title", "artist-name", "playlist-name", "album-artist", "format"):
        if not isinstance(metadata.get(key), str):
            raise FingerprintError("metadata." + key + " must be text.")
    if not metadata["item-name"].strip() or not re.fullmatch(r"[a-z0-9]{1,12}", metadata["format"]):
        raise FingerprintError("Invalid metadata track title or audio format.")
    try:
        result["metadata"] = validate_upload_metadata(metadata)
    except ConfigError as error:
        raise FingerprintError(str(error)) from None
    return result


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise FingerprintError("JSON fingerprint bundle contains duplicate fields.")
        result[key] = value
    return result


def load_fingerprint(path: Path | str) -> dict[str, Any]:
    """校验独立 JSON 指纹包，不读取或要求原始音频。"""
    try:
        source = Path(path)
        with source.open("rb") as stream:
            raw = stream.read(_MAX_DOCUMENT_BYTES + 1)
        if len(raw) > _MAX_DOCUMENT_BYTES:
            raise FingerprintError("JSON fingerprint bundle exceeds 16 MiB.")
        document = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise FingerprintError("JSON fingerprint bundle is unreadable or malformed.") from error
    return _validate_document(document)


class FingerprintProvider:
    """从源音频惰性提取，或直接使用已校验的指纹包。每个实例对应一首曲目。"""

    def __init__(self, source: Path | str | Mapping[str, Any], *, duration: float = 120.0, input_type: str = "auto"):
        self.duration = _duration(duration)
        if input_type not in ("auto", "audio", "bundle"):
            raise FingerprintError("Fingerprint input type must be auto, audio, or bundle.")
        self.source: Path | None = None
        self._document: dict[str, Any] | None = None
        if isinstance(source, Mapping):
            self._document = _validate_document(source)
        else:
            try:
                path = Path(source).expanduser().resolve(strict=True)
                with path.open("rb") as stream:
                    prefix = stream.read(4096).lstrip(b"\xef\xbb\xbf \t\r\n")
            except (OSError, ValueError, TypeError, RuntimeError):
                raise FingerprintError("Fingerprint input must be a readable local file.") from None
            if input_type == "bundle" or (input_type == "auto" and (path.suffix.lower() == ".json" or prefix.startswith((b"{", b"[")))):
                self._document = load_fingerprint(path)
            else:
                self.source = _source_path(path)

    @property
    def document(self) -> dict[str, Any]:
        """Return a copy of the fingerprint bundle, generating it on first access."""
        if self._document is None:
            if self.source is None:
                raise FingerprintError("Fingerprint provider is missing an audio source.")
            self._document = generate_fingerprint(self.source, duration=self.duration)
        return copy.deepcopy(self._document)

    def get_fingerprint(self, media, fingerprint_type: str) -> bytes | None:
        """Return signature bytes, or None for an unsupported fingerprint type."""
        if fingerprint_type != "signature":
            return None
        return base64.b64decode(self.document["value"], validate=True)

    def prepare_fingerprint(self, media, fingerprint_type: str) -> bytes:
        """Return fingerprint bytes or raise CapabilityError for an unsupported type."""
        value = self.get_fingerprint(media, fingerprint_type)
        if value is None:
            raise CapabilityError("partial/Cantametrix acoustic fingerprints are not available.")
        return value


class _FrequencyBand(IntEnum):
    hz_250_520 = 0
    hz_520_1450 = 1
    hz_1450_3500 = 2
    hz_3500_5500 = 3


@dataclass
class _FrequencyPeak:
    fft_pass_number: int
    peak_magnitude: int
    corrected_peak_frequency_bin: int
    sample_rate_hz: int


@dataclass
class _DecodedMessage:
    sample_rate_hz: int = SAMPLE_RATE
    number_samples: int = 0
    frequency_band_to_sound_peaks: dict = field(default_factory=dict)
class _RingBuffer(list[Any]):
    def __init__(self, buffer_size: int, default_value: Any = None):
        if default_value is not None:
            list.__init__(self, [copy.copy(default_value) for _ in range(buffer_size)])
        else:
            list.__init__(self, [None] * buffer_size)

        self.position: int = 0
        self.buffer_size: int = buffer_size
        self.num_written: int = 0

    def append(self, value: Any):
        self[self.position] = value

        self.position += 1
        self.position %= self.buffer_size
        self.num_written += 1


class _SignatureGenerator:
    def __init__(self):
        self.np = _numpy()
        self.hanning_matrix = self.np.hanning(2050)[1:-1]
        # Used when storing input that will be processed when requiring to
        # generate a signature:

        self.input_pending_processing: List[int] = []
        # Signed 16-bits, 16 KHz mono samples to be processed

        self.samples_processed: int = 0
        # Number of samples processed out of "self.input_pending_processing"

        # Used when processing input:

        self.ring_buffer_of_samples: _RingBuffer = _RingBuffer(buffer_size=2048, default_value=0)

        self.fft_outputs: _RingBuffer = _RingBuffer(
            buffer_size=256, default_value=[0.0] * 1025
        )
        # Lists of 1025 floats, premultiplied with a Hanning function before being
        # passed through FFT, computed from
        # the ring buffer every new 128 samples

        self.spread_fft_output: _RingBuffer = _RingBuffer(
            buffer_size=256, default_value=[0] * 1025
        )

        # How much data to send to Shazam at once?

        self.MAX_TIME_SECONDS = 3.1
        self.MAX_PEAKS = 255

        # The object that will hold information about the next fingerpring
        # to be produced

        self.next_signature = _DecodedMessage()
        self.next_signature.sample_rate_hz = 16000
        self.next_signature.number_samples = 0
        self.next_signature.frequency_band_to_sound_peaks = {}

    """
        Add data to be generated a signature for, which will be
        processed when self.get_next_signature() is called. This
        function expects signed 16-bit 16 KHz mono PCM samples.
    """

    def feed_input(self, s16le_mono_samples: List[int]):
        self.input_pending_processing += s16le_mono_samples

    """
        Consume some of the samples fed to self.feed_input(), and return
        a Shazam signature (_DecodedMessage object) to be sent to servers
        once "enough data has been gathered".

        Except if there are no more samples to be consumed, in this case
        we will return None.
    """

    def get_next_signature(self) -> Optional[_DecodedMessage]:
        if len(self.input_pending_processing) - self.samples_processed < 128:
            return None
        while len(self.input_pending_processing) - self.samples_processed >= 128 and (
            self.next_signature.number_samples / self.next_signature.sample_rate_hz
            < self.MAX_TIME_SECONDS
            or sum(
                len(peaks) for peaks in self.next_signature.frequency_band_to_sound_peaks.values()
            )
            < self.MAX_PEAKS
        ):
            self.process_input(
                self.input_pending_processing[self.samples_processed : self.samples_processed + 128]
            )
            self.samples_processed += 128

        returned_signature = self.next_signature

        self.next_signature = _DecodedMessage()
        self.next_signature.sample_rate_hz = 16000
        self.next_signature.number_samples = 0
        self.next_signature.frequency_band_to_sound_peaks = {}

        self.ring_buffer_of_samples = _RingBuffer(buffer_size=2048, default_value=0)
        self.fft_outputs = _RingBuffer(
            buffer_size=256, default_value=[0.0] * 1025
        )
        self.spread_fft_output = _RingBuffer(
            buffer_size=256, default_value=[0] * 1025
        )

        return returned_signature

    def process_input(self, s16le_mono_samples: List[int]):
        self.next_signature.number_samples += len(s16le_mono_samples)
        for position_of_chunk in range(0, len(s16le_mono_samples), 128):
            self.do_fft(s16le_mono_samples[position_of_chunk : position_of_chunk + 128])
            self.do_peak_spreading_and_recognition()

    def do_fft(self, batch_of_128_s16le_mono_samples):
        type_ring = self.ring_buffer_of_samples.position + len(batch_of_128_s16le_mono_samples)
        self.ring_buffer_of_samples[
            self.ring_buffer_of_samples.position : type_ring
        ] = batch_of_128_s16le_mono_samples
        self.ring_buffer_of_samples.position += len(batch_of_128_s16le_mono_samples)
        self.ring_buffer_of_samples.position %= 2048
        self.ring_buffer_of_samples.num_written += len(batch_of_128_s16le_mono_samples)

        excerpt_from_ring_buffer: list = (
            self.ring_buffer_of_samples[self.ring_buffer_of_samples.position :]
            + self.ring_buffer_of_samples[: self.ring_buffer_of_samples.position]
        )

        # The pre multiplication of the array is for applying a windowing function before the DFT
        # (slight rounded Hanning without zeros at edges)

        fft_results: self.np.array = self.np.fft.rfft(self.hanning_matrix * excerpt_from_ring_buffer)

        fft_results = (fft_results.real**2 + fft_results.imag**2) / (1 << 17)
        fft_results = self.np.maximum(fft_results, 0.0000000001)

        self.fft_outputs.append(fft_results)

    def do_peak_spreading_and_recognition(self):
        self.do_peak_spreading()
        if self.spread_fft_output.num_written >= 46:
            self.do_peak_recognition()

    def do_peak_spreading(self):
        origin_last_fft: List[float] = self.fft_outputs[self.fft_outputs.position - 1]

        temporary_array_1 = self.np.tile(origin_last_fft, 3).reshape((3, -1))
        temporary_array_1[1] = self.np.roll(temporary_array_1[1], -1)
        temporary_array_1[2] = self.np.roll(temporary_array_1[2], -2)

        origin_last_fft_np = self.np.hstack([temporary_array_1.max(axis=0)[:-3], origin_last_fft[-3:]])

        i1, i2, i3 = [
            (self.spread_fft_output.position + former_fft_num) % self.spread_fft_output.buffer_size
            for former_fft_num in [-1, -3, -6]
        ]

        temporary_array_2 = self.np.vstack(
            [
                origin_last_fft_np,
                self.spread_fft_output[i1],
                self.spread_fft_output[i2],
                self.spread_fft_output[i3],
            ]
        )

        temporary_array_2[1] = self.np.max(temporary_array_2[:2, :], axis=0)
        temporary_array_2[2] = self.np.max(temporary_array_2[:3, :], axis=0)
        temporary_array_2[3] = self.np.max(temporary_array_2[:4, :], axis=0)

        self.spread_fft_output[i1] = temporary_array_2[1].tolist()
        self.spread_fft_output[i2] = temporary_array_2[2].tolist()
        self.spread_fft_output[i3] = temporary_array_2[3].tolist()

        self.spread_fft_output.append(list(origin_last_fft_np))

    def do_peak_recognition(self):
        fft_minus_46 = self.fft_outputs[
            (self.fft_outputs.position - 46) % self.fft_outputs.buffer_size
        ]
        fft_minus_49 = self.spread_fft_output[
            (self.spread_fft_output.position - 49) % self.spread_fft_output.buffer_size
        ]

        for bin_position in range(10, 1015):
            # Ensure that the bin is large enough to be a peak

            if fft_minus_46[bin_position] >= 1 / 64 and (
                fft_minus_46[bin_position] >= fft_minus_49[bin_position - 1]
            ):
                # Ensure that it is frequency-domain local minimum

                max_neighbor_in_fft_minus_49 = 0

                for neighbor_offset in [*range(-10, -3, 3), -3, 1, *range(2, 9, 3)]:
                    max_neighbor_in_fft_minus_49 = max(
                        fft_minus_49[bin_position + neighbor_offset],
                        max_neighbor_in_fft_minus_49,
                    )

                if fft_minus_46[bin_position] > max_neighbor_in_fft_minus_49:
                    # Ensure that it is a time-domain local minimum

                    max_neighbor_in_other_adjacent_ffts = max_neighbor_in_fft_minus_49

                    for other_offset in [
                        -53,
                        -45,
                        *range(165, 201, 7),
                        *range(214, 250, 7),
                    ]:
                        max_neighbor_in_other_adjacent_ffts = max(
                            self.spread_fft_output[
                                (self.spread_fft_output.position + other_offset)
                                % self.spread_fft_output.buffer_size
                            ][bin_position - 1],
                            max_neighbor_in_other_adjacent_ffts,
                        )

                    if fft_minus_46[bin_position] > max_neighbor_in_other_adjacent_ffts:
                        # This is a peak, store the peak

                        fft_number = self.spread_fft_output.num_written - 46

                        peak_magnitude = (
                            self.np.log(max(1 / 64, fft_minus_46[bin_position])) * 1477.3 + 6144
                        )
                        peak_magnitude_before = (
                            self.np.log(max(1 / 64, fft_minus_46[bin_position - 1])) * 1477.3 + 6144
                        )
                        peak_magnitude_after = (
                            self.np.log(max(1 / 64, fft_minus_46[bin_position + 1])) * 1477.3 + 6144
                        )

                        peak_variation_1 = (
                            peak_magnitude * 2 - peak_magnitude_before - peak_magnitude_after
                        )
                        peak_variation_2 = (
                            (peak_magnitude_after - peak_magnitude_before) * 32 / peak_variation_1
                        )

                        corrected_peak_frequency_bin = bin_position * 64 + peak_variation_2

                        assert peak_variation_1 > 0

                        frequency_hz = corrected_peak_frequency_bin * (16000 / 2 / 1024 / 64)

                        if 250 < frequency_hz < 520:
                            band = _FrequencyBand.hz_250_520
                        elif 520 < frequency_hz < 1450:
                            band = _FrequencyBand.hz_520_1450
                        elif 1450 < frequency_hz < 3500:
                            band = _FrequencyBand.hz_1450_3500
                        # 修正上游 5500 < f <= 5500 笔误，恢复公开的第四频段。
                        elif 3500 < frequency_hz <= 5500:
                            band = _FrequencyBand.hz_3500_5500
                        else:
                            continue

                        if band not in self.next_signature.frequency_band_to_sound_peaks:
                            self.next_signature.frequency_band_to_sound_peaks[band] = []

                        self.next_signature.frequency_band_to_sound_peaks[band].append(
                            _FrequencyPeak(
                                fft_number,
                                int(peak_magnitude),
                                int(corrected_peak_frequency_bin),
                                16000,
                            )
                        )
