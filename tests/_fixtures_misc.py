"""Small test-only helpers moved out of hiro.m3u8 and hiro.subplayback (R1-018, R1-020, R1-021)."""
from __future__ import annotations

import contextlib
import time
from unittest import mock

from hiro import sbsync as sbsync_mod
from hiro.m3u8 import KeyInfo
from hiro.subplayback import LeaseState


def is_skd_key(key: KeyInfo) -> bool:
    return key.uri.lower().startswith("skd://")


def is_master(text: str) -> bool:
    return "#EXT-X-STREAM-INF" in text


def lease_is_expired(state: LeaseState, now: float | None = None) -> bool:
    if not state.active or state.expires_at <= 0.0:
        return True
    current = time.time() if now is None else float(now)
    return current >= state.expires_at


@contextlib.contextmanager
def fixed_sbsync_params(**overrides):
    real_gen = sbsync_mod.generate_sbsync

    def _wrapped(*args, **kwargs):
        for k, v in overrides.items():
            kwargs.setdefault(k, v)
        return real_gen(*args, **kwargs)

    with mock.patch.object(sbsync_mod, "generate_sbsync", side_effect=_wrapped):
        yield
