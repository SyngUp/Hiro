"""Structured exception hierarchy and user-facing error hints for Hiro."""

from __future__ import annotations


class HiroError(Exception):
    """Base exception raised across Hiro pipeline stages with optional structured context."""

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
    """Raised when configuration, CLI arguments, or input state are invalid."""

    stage = 'config'


class IdentityError(HiroError):
    """Raised when account authentication, provisioning, or device identity fails."""

    stage = 'identity'


class LinkError(HiroError):
    """Raised when input URL parsing, storefront lookup, or catalog resolution fails."""

    stage = 'link'


class NetError(HiroError):
    """Raised on HTTP transport, TLS, timeout, or upstream response failures."""

    stage = 'net'


class ClockError(HiroError):
    """Raised when trusted server clock synchronization is required but unavailable."""

    stage = 'clock'


class SpcError(HiroError):
    """Raised when FairPlay SPC construction, validation, or parsing fails."""

    stage = 'spc'


class FpsError(HiroError):
    """Raised when FairPlay certificate or FPS key-session setup fails."""

    stage = 'fps'


class CkcError(HiroError):
    """Raised when FairPlay CKC acquisition or key extraction fails."""

    stage = 'ckc'


class PlaylistError(HiroError):
    """Raised when HLS master or media playlist parsing or selection fails."""

    stage = 'playlist'


class MediaError(HiroError):
    """Raised when MP4 container parsing, sample decryption, or muxing fails."""

    stage = 'media'


class UnsupportedPath(HiroError):
    """Raised when encountering an explicitly unsupported media or protocol variant."""

    # A deliberately unimplemented branch. Never a silent fallback.
    stage = 'unsupported'


SERVICE_ERROR_HINTS: dict[str, tuple[str, str]] = {
    '-22947': (
        '需要双重认证（2FA）验证码',
        '请在受信设备上查看 6 位验证码，通过 --two-factor file:<path> 或交互式输入提供；若已登记设备意外触发，请确认使用了完整 111B guid 的 store 档案。',
    ),
    '-29004': (
        '设备状态无效',
        '请检查 --store-state 目录下的 store 设备档案是否有效（可运行 hiro device verify），必要时重新置备或导入有效档案。',
    ),
    '3058': (
        '账号已授权设备槽位已满',
        '请在账号设备管理中移除不再使用的旧设备释放槽位，或改用已登记的 store 设备档案重试。',
    ),
}


def service_error_hint(*codes: object) -> str:
    """Return a user-facing diagnosis and recovery guidance for known service error codes."""
    for raw in codes:
        if raw is None or isinstance(raw, bool):
            continue
        key = str(raw).strip()
        if key in SERVICE_ERROR_HINTS:
            summary, guidance = SERVICE_ERROR_HINTS[key]
            return f'[{key}] {summary}：{guidance}'
    return ''


def ssl_error_hint(*, truststore_available: bool = False) -> str:
    """Return actionable recovery guidance for TLS/SSL verification failures."""
    if truststore_available:
        return (
            'TLS certificate verification failed (truststore is active); '
            'ensure your proxy/root CA is trusted by the OS store, '
            'pass --cacert <ca.pem>, or use --insecure for debugging'
        )
    return (
        'TLS certificate verification failed; '
        'install truststore (pip install truststore or hiro[system-ca]) to use the OS trust store, '
        'pass --cacert <ca.pem>, or use --insecure for debugging'
    )
