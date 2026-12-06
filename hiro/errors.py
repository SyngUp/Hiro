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
