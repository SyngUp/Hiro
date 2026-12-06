"""Read-only compatibility probe for bound ADI state files."""
from __future__ import annotations

import argparse
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .file_key import derive_file_key_digest
from .state_file import (
    StateFileView,
    decode_bound_state_file,
    parse_state_body,
    parse_state_file,
    state_file_profile_hash,
)

HEADER_SIZE = 8
IV_SIZE = 16
AES_BLOCK_SIZE = 16
TAG_SIZE = 20
CANDIDATE_BYTE_LENGTH = 20
CANDIDATE_HEX_LENGTH = CANDIDATE_BYTE_LENGTH * 2
LAYOUT_MISMATCH_ERROR = "layout_mismatch"


@dataclass(frozen=True)
class ProbeResult:
    """Outcome of probing a state file with a single 20-byte hardware candidate."""

    candidate_hex: str
    ok: bool
    error: str = ""
    prefix_len: int | None = None
    ciphertext_len: int | None = None
    body_len: int | None = None
    profile: int | None = None
    version: int | None = None


def check_state_layout(data: bytes) -> tuple[bool, int | None, int | None]:
    """Validate the raw envelope layout before attempting key derivation.

    Requires ``4 + 4 + prefix_len + 16 + n * 16 + 20 == len(data)`` with ``n >= 1``.
    """
    min_size = HEADER_SIZE + IV_SIZE + AES_BLOCK_SIZE + TAG_SIZE
    if len(data) < min_size:
        return False, None, None
    prefix_len = int.from_bytes(data[4:8], "big")
    ciphertext_len = len(data) - (4 + 4 + prefix_len + IV_SIZE + TAG_SIZE)
    if ciphertext_len < AES_BLOCK_SIZE or ciphertext_len % AES_BLOCK_SIZE != 0:
        return False, prefix_len, None
    blocks = ciphertext_len // AES_BLOCK_SIZE
    expected_len = 4 + 4 + prefix_len + IV_SIZE + blocks * AES_BLOCK_SIZE + TAG_SIZE
    if blocks < 1 or expected_len != len(data):
        return False, prefix_len, None
    return True, prefix_len, ciphertext_len


def _parse_validated_envelope(data: bytes) -> StateFileView | None:
    layout_ok, prefix_len, ciphertext_len = check_state_layout(data)
    if not layout_ok:
        return None
    try:
        envelope = parse_state_file(data)
    except ValueError:
        return None
    if len(envelope.prefix) != prefix_len or len(envelope.ciphertext) != ciphertext_len:
        return None
    return envelope


def probe(state_path: Path, candidates: Iterable[bytes]) -> list[ProbeResult]:
    """Probe ``state_path`` against each 20-byte hardware hash candidate.

    Every candidate is verified once; failures are recorded per candidate without
    aborting the batch. Layout validation runs before any key derivation.
    """
    path = Path(state_path)
    data = path.read_bytes()
    envelope = _parse_validated_envelope(data)
    results: list[ProbeResult] = []

    for candidate in candidates:
        raw_candidate: bytes | None
        if isinstance(candidate, (bytes, bytearray)):
            raw_bytes = bytes(candidate)
            raw_candidate = raw_bytes
            candidate_hex = raw_bytes.hex()
        else:
            raw_candidate = None
            candidate_hex = repr(candidate)

        if envelope is None:
            results.append(
                ProbeResult(
                    candidate_hex=candidate_hex,
                    ok=False,
                    error=LAYOUT_MISMATCH_ERROR,
                )
            )
            continue

        try:
            if raw_candidate is None:
                raise TypeError("candidate must be bytes")
            profile_hash = state_file_profile_hash(path.name)
            digest = derive_file_key_digest(raw_candidate, envelope.prefix, profile_hash)
            body = decode_bound_state_file(digest, data)
            state = parse_state_body(body)
        except Exception as exc:
            results.append(
                ProbeResult(
                    candidate_hex=candidate_hex,
                    ok=False,
                    error=str(exc) or exc.__class__.__name__,
                )
            )
            continue

        results.append(
            ProbeResult(
                candidate_hex=candidate_hex,
                ok=True,
                error="",
                prefix_len=len(envelope.prefix),
                ciphertext_len=len(envelope.ciphertext),
                body_len=len(body),
                profile=state.profile,
                version=envelope.version,
            )
        )

    return results


def load_candidates_file(candidates_path: Path) -> list[bytes]:
    """Load one 40-char hex candidate per non-empty line from ``candidates_path``."""
    path = Path(candidates_path)
    candidates: list[bytes] = []
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if len(line) != CANDIDATE_HEX_LENGTH:
            raise ValueError(
                f"line {lineno}: expected {CANDIDATE_HEX_LENGTH} hex chars, got {len(line)}"
            )
        try:
            value = bytes.fromhex(line)
        except ValueError as exc:
            raise ValueError(f"line {lineno}: invalid hex candidate") from exc
        if len(value) != CANDIDATE_BYTE_LENGTH:
            raise ValueError(f"line {lineno}: candidate must decode to {CANDIDATE_BYTE_LENGTH} bytes")
        candidates.append(value)
    return candidates


def format_probe_result(result: ProbeResult) -> str:
    """Format one ``ProbeResult`` as a single CLI output line."""
    if result.ok:
        profile_text = f"0x{result.profile:016x}" if result.profile is not None else "none"
        return (
            f"OK {result.candidate_hex} "
            f"version={result.version} "
            f"prefix_len={result.prefix_len} "
            f"ciphertext_len={result.ciphertext_len} "
            f"body_len={result.body_len} "
            f"profile={profile_text}"
        )
    return f"FAIL {result.candidate_hex} error={result.error}"


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for ``python -m hiro.auth.state_probe``."""
    parser = argparse.ArgumentParser(
        prog="python -m hiro.auth.state_probe",
        description="Probe a bound ADI state file against 20-byte hardware hash candidates.",
    )
    parser.add_argument("--state", required=True, type=Path, help="Path to the state file (e.g. adi.pb).")
    parser.add_argument(
        "--candidates",
        required=True,
        type=Path,
        help="Path to a text file with one 40-character hex candidate per line.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Probe a state file against candidate hardware hashes and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        candidates = load_candidates_file(args.candidates)
        results = probe(args.state, candidates)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    ok_count = 0
    for result in results:
        if result.ok:
            ok_count += 1
        print(format_probe_result(result))
    print(f"OK={ok_count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
