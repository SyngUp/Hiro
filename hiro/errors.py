from __future__ import annotations


class HiroError(Exception):
    stage = 'unknown'

    def __init__(self, message: str, **detail: object) -> None:
        super().__init__(message)
        self.detail = detail

    def __str__(self) -> str:
        base = super().__str__()
        if not self.detail:
            return '[' + self.stage + '] ' + base
        extra = ' '.join(str(k) + '=' + str(v) for k, v in self.detail.items())
        return '[' + self.stage + '] ' + base + ' (' + extra + ')'


class ConfigError(HiroError):
    stage = 'config'


class IdentityError(HiroError):
    stage = 'identity'


class LinkError(HiroError):
    stage = 'link'


class NetError(HiroError):
    stage = 'net'


class ClockError(HiroError):
    stage = 'clock'


class SpcError(HiroError):
    stage = 'spc'


class FpsError(HiroError):
    stage = 'fps'


class CkcError(HiroError):
    stage = 'ckc'


class PlaylistError(HiroError):
    stage = 'playlist'


class MediaError(HiroError):
    stage = 'media'


class UnsupportedPath(HiroError):
    # A deliberately unimplemented branch. Never a silent fallback.
    stage = 'unsupported'
