"""Environment, TLS, dependency, and state diagnostics for `hiro doctor`."""

from __future__ import annotations

import contextlib
import io
import json
import math
import threading
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .backends.port import (
    STORE_BAG_URL,
    DeviceProfile,
    describe_profile_kind,
    load_store_session,
    validate_store_profile,
)
from .errors import ConfigError, NetError
from .live import FPS_CERT_URL, PLAY_HOST
from .log import get_logger, redact_text
from .urls import STORE_HOST

GSA_LOOKUP = 'https://gsa.apple.com/grandslam/GsService2/lookup'
AMP_WEB = f'https://{STORE_HOST}'
DEFAULT_DOCTOR_TIMEOUT = 3.0
DEFAULT_DOCTOR_RETRIES = 1
DEFAULT_DOCTOR_BUDGET = 30.0
MAX_DOCTOR_RETRIES = 2
_log = get_logger("doctor")


@dataclass(frozen=True)
class PlaybackSource:
    """Descriptor for a named playback dispatch source and its availability."""

    name: str
    available: bool
    missing: tuple[str, ...] = ()


ENHANCED_HLS = PlaybackSource(name='enhanced-hls', available=True)
SUBPLAYBACK = PlaybackSource(name='subplayback', available=True)
PLAYBACK_SOURCES = {source.name: source for source in (ENHANCED_HLS, SUBPLAYBACK)}

def tls_report(host: str, timeout: float = 10.0) -> dict:
    """Perform a TLS handshake against *host* on port 443 and return verification status."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                return {'host': host, 'verified': True, 'version': tls.version()}
    except ssl.SSLCertVerificationError as error:
        return {'host': host, 'verified': False, 'error': 'certificate: ' + str(getattr(error, 'reason', None) or error)}
    except OSError as error:
        return {'host': host, 'verified': False, 'error': type(error).__name__ + ': ' + str(error)[:80]}


def _response_tls(response, *, host: str, insecure: bool) -> dict:
    """Describe TLS observed on the configured HTTP transport, without a second socket."""
    result: dict[str, Any] = {'host': host, 'verified': False if insecure else None}
    if insecure:
        result['verification'] = 'disabled'
    extensions = getattr(response, 'extensions', {}) or {}
    stream = extensions.get('network_stream')
    tls = stream.get_extra_info('ssl_object') if stream is not None else None
    if tls is None:
        result['observed'] = False
        return result
    result['observed'] = True
    result['version'] = tls.version()
    context = getattr(tls, 'context', None)
    if context is not None and not insecure:
        verified = context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
        result['verified'] = bool(verified)
        result['verification'] = 'enabled' if verified else 'disabled'
    return result


def _probe_http(http, url: str, timeout: float, *, deadline: float | None = None,
                retries: int | None = None, progress=None) -> tuple[int, int, dict]:
    """Use Hiro's selected client so GSA trust, proxies and CA options are preserved."""
    host = urlparse(url).hostname or ''
    insecure = getattr(http, '_insecure', False) is True
    select_client = getattr(http, '_client_for_url', None)
    client = select_client(url) if callable(select_client) else None
    if isinstance(client, httpx.Client):
        from .net import _is_retryable_error

        retries = min(MAX_DOCTOR_RETRIES, int(getattr(http, 'retries', DEFAULT_DOCTOR_RETRIES)) if retries is None else retries)
        backoff_base = min(0.5, float(getattr(http, 'backoff_base', 0.5)))
        attempt = 0
        while True:
            remaining = timeout if deadline is None else deadline - time.monotonic()
            if remaining <= 0:
                raise NetError("diagnostic budget exhausted")
            if progress is not None:
                progress(attempt + 1, retries + 1, None)
            try:
                # Inspect TLS before a nonpersistent connection is closed. Use
                # the transport's GET retry policy, including its TLS exclusion.
                with client.stream(
                    'GET', url, headers={'User-Agent': 'akd/1.0'},
                    timeout=min(timeout, remaining), follow_redirects=True,
                ) as response:
                    tls = _response_tls(response, host=response.url.host, insecure=insecure)
                    size = 0
                    for chunk in response.iter_bytes():
                        if deadline is not None and time.monotonic() >= deadline:
                            raise NetError("diagnostic budget exhausted")
                        size += len(chunk)
                    return response.status_code, size, tls
            except (httpx.HTTPError, ssl.SSLError, OSError) as error:
                if attempt >= retries or not _is_retryable_error(error):
                    raise
                delay = min(1.0, backoff_base * (2 ** attempt))
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= delay:
                        raise NetError("diagnostic budget exhausted") from None
                attempt += 1
                if progress is not None:
                    progress(attempt, retries + 1, delay)
                if delay > 0:
                    time.sleep(delay)
    response = http.get(url, headers={'User-Agent': 'akd/1.0'}, timeout=timeout)
    tls = _response_tls(response, host=host, insecure=insecure)
    return response.status, len(response.body), tls


def _bounded_probe(http, url, timeout, deadline, retries, progress):
    """Bound the caller even if a transport stalls before returning response headers."""
    done = threading.Event()
    outcome = []

    def probe():
        try:
            outcome.append(_probe_http(http, url, timeout, deadline=deadline, retries=retries, progress=progress))
        except BaseException as error:
            outcome.append(error)
        finally:
            done.set()

    worker = threading.Thread(target=probe, name="hiro-doctor-probe", daemon=True)
    worker.start()
    if not done.wait(max(0.0, deadline - time.monotonic())):
        raise NetError("diagnostic total budget exhausted; press Ctrl+C to stop")
    result = outcome[0]
    if isinstance(result, BaseException):
        raise result
    return result


def probe_endpoints(http, timeout: float = DEFAULT_DOCTOR_TIMEOUT, *,
                    retries: int = DEFAULT_DOCTOR_RETRIES,
                    budget: float = DEFAULT_DOCTOR_BUDGET) -> dict:
    """Probe endpoints over the configured HTTP/proxy/CA/insecure transport.

    ``reachable`` means an HTTP response arrived; ``http_success`` means 2xx.
    ``ok`` also accepts expected anonymous refusals from auth/play endpoints.
    TLS verification is reported separately and is unknown without transport evidence.
    """
    if not math.isfinite(budget) or budget <= 0:
        raise ConfigError("doctor deadline must be finite and > 0")
    deadline = time.monotonic() + budget
    retries = min(MAX_DOCTOR_RETRIES, max(0, retries))
    report = {}
    checks = {
        'bag': STORE_BAG_URL,
        'gsa_lookup': GSA_LOOKUP,
        'amp_web': AMP_WEB,
        'play': PLAY_HOST,
        'fps_cert': FPS_CERT_URL,
    }
    for name, url in checks.items():
        host = urlparse(url).hostname or ''
        entry: dict[str, Any] = {
            'url': url, 'reachable': False, 'http_success': False, 'ok': False,
            'tls': {'host': host, 'verified': None, 'observed': False},
        }
        try:
            if time.monotonic() >= deadline:
                raise NetError("diagnostic total budget exhausted; endpoint not started")

            def progress(attempt, total, delay, endpoint=name):
                if delay is None:
                    _log.info("doctor {}: attempt {}/{}; Ctrl+C to stop", endpoint, attempt, total)
                else:
                    _log.info("doctor {}: retry in {:.1f}s after attempt {}/{}; Ctrl+C to stop", endpoint, delay, attempt, total)

            status, size, tls = _bounded_probe(http, url, timeout, deadline, retries, progress)
            entry.update(status=status, bytes=size, tls=tls, reachable=True)
            entry['http_success'] = 200 <= status < 300
            entry['expected_refusal'] = name in ('gsa_lookup', 'play') and status in (400, 401, 403, 404, 405)
            entry['ok'] = entry['http_success'] or entry['expected_refusal']
        except (NetError, httpx.HTTPError, OSError) as error:
            entry['status'] = None
            entry['error'] = redact_text(str(error))[:160]
            if getattr(http, '_insecure', False) is True:
                entry['tls'].update(verified=False, verification='disabled')
            elif 'certificate' in str(error).lower() or isinstance(error, ssl.SSLError):
                entry['tls']['verified'] = False
        _log.info("doctor {}: {}; Ctrl+C to stop", name, "response received" if entry["reachable"] else entry.get("error", "failed"))
        report[name] = entry
    return report


def check_kotone() -> tuple[bool, str | None]:
    """Return whether the optional/external kotone module can be imported."""
    try:
        import kotone  # noqa: F401
        return True, None
    except Exception as exc:  # noqa: BLE001
        return False, f'{type(exc).__name__}: {exc}'


def run_kotone_selftest() -> dict:
    """Run kotone's offline SPC/GUID self-test and return a structured summary."""
    try:
        from kotone import cli as kotone_cli
    except Exception as exc:  # noqa: BLE001
        return {
            'available': False,
            'ok': False,
            'checks': {},
            'error': f'{type(exc).__name__}: {exc}',
        }

    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            exit_code = int(kotone_cli.main(['selftest', '--json']))
        payload = json.loads(buf.getvalue())
    except Exception as exc:  # noqa: BLE001
        return {
            'available': True,
            'ok': False,
            'checks': {},
            'error': f'{type(exc).__name__}: {exc}',
        }
    checks = dict(payload.get('checks') or {})
    return {
        'available': True,
        'ok': bool(payload.get('ok')) and exit_code == 0,
        'exit_code': exit_code,
        'checks': checks,
    }

def _validate_der_framing(data: bytes) -> str | None:
    if not data:
        return 'certificate payload is empty'
    offset = 0
    total = len(data)
    count = 0
    while offset < total:
        if offset + 2 > total or data[offset] != 0x30:
            return f'missing ASN.1 DER SEQUENCE tag (0x30) at offset {offset}'
        length_byte = data[offset + 1]
        if length_byte < 0x80:
            header_len = 2
            content_len = length_byte
        elif length_byte == 0x80:
            return f'indefinite-length BER encoding is not allowed at offset {offset}'
        else:
            len_octets = length_byte & 0x7F
            if len_octets > 4 or offset + 2 + len_octets > total:
                return f'truncated DER length header at offset {offset}'
            header_len = 2 + len_octets
            length_data = data[offset + 2 : offset + header_len]
            content_len = int.from_bytes(length_data, 'big')
            if length_data[0] == 0 or content_len < 0x80:
                return f'noncanonical DER length at offset {offset}'
        if content_len <= 0:
            return f'empty DER SEQUENCE at offset {offset}'
        if offset + header_len + content_len > total:
            return (
                f'DER length mismatch at offset {offset} '
                f'(needs {offset + header_len + content_len} bytes, got {total})'
            )
        offset += header_len + content_len
        count += 1
    if count == 0:
        return 'certificate payload contained no DER structures'
    return None


def _validate_der_bytes(data: bytes) -> str | None:
    """Validate the certificate bundle with the same parser used for SPC generation.

    This checks X.509 structure and an RSA-2048 leaf, not trust or entitlement.
    """
    framing_error = _validate_der_framing(data)
    if framing_error is not None:
        return framing_error
    try:
        from kotone.container import select_leaf_cert
        select_leaf_cert(data)
    except ImportError:
        return 'FPS certificate usability cannot be checked: kotone certificate parser is unavailable'
    except Exception as exc:  # noqa: BLE001 - malformed certificates must remain diagnostic data
        return f'FPS certificate is not usable for SPC generation: {type(exc).__name__}: {str(exc)[:160]}'
    return None


def inspect_cert_state(state_dir: Path | str, cert_path: Path | str | None = None) -> dict:
    """Inspect local FPS certificate structure and SPC usability; never imply CDN fetch succeeded."""
    explicit = cert_path is not None
    target = Path(cert_path).expanduser() if cert_path is not None else Path(state_dir).expanduser() / 'fps_cert.der'
    exists = target.is_file()
    result: dict[str, Any] = {
        'mode': 'explicit' if explicit else 'cache' if exists else 'auto-fetch',
        'path': str(target),
        'exists': exists,
        'valid': False,
        'ready': False,
        'framing_valid': False,
        'validation': 'x509-rsa2048-for-spc',
        'trust_verified': False,
        'auto_fetch': not explicit,
    }
    if not explicit:
        result['url'] = FPS_CERT_URL
    if not exists:
        if explicit:
            result['error'] = f'certificate file not found: {target}'
        else:
            result['fetch_required'] = True
        return result
    try:
        data = target.read_bytes()
    except OSError as exc:
        result['error'] = f'{type(exc).__name__}: {str(exc)[:160]}'
        return result
    result['bytes'] = len(data)
    result['framing_valid'] = _validate_der_framing(data) is None
    error = _validate_der_bytes(data)
    result['valid'] = result['ready'] = error is None
    if error is not None:
        result['error'] = error
    return result


def inspect_device_state(state_dir: Path | str) -> dict:
    """Check <state>/device.json existence, schema validity, and store-profile readiness."""
    device_path = Path(state_dir).expanduser() / 'device.json'
    if not device_path.is_file():
        return {
            'path': str(device_path),
            'exists': False,
            'valid': False,
            'store_ready': False,
        }
    try:
        data = json.loads(device_path.read_text(encoding='utf-8'))
        if not isinstance(data, dict):
            raise ValueError('device.json must contain a JSON object')
        profile = DeviceProfile.from_dict(data)
    except Exception as exc:  # noqa: BLE001
        return {
            'path': str(device_path),
            'exists': True,
            'valid': False,
            'store_ready': False,
            'error': f'{type(exc).__name__}: {str(exc)[:160]}',
        }

    kind = describe_profile_kind(profile)
    try:
        validate_store_profile(profile)
        store_ready = True
        error = None
    except Exception as exc:  # noqa: BLE001
        store_ready = False
        error = str(exc)[:160]
    result = {
        'path': str(device_path),
        'exists': True,
        'valid': True,
        'store_ready': store_ready,
        'profile_kind': kind,
    }
    if error is not None:
        result['error'] = error
    return result


def inspect_session_state(state_dir: Path | str) -> dict:
    """Check <state>/session.json existence and consumable session readiness without leaking secrets."""
    session_path = Path(state_dir).expanduser() / 'session.json'
    if not session_path.is_file():
        return {
            'path': str(session_path),
            'exists': False,
            'valid': False,
            'ready': False,
            'has_dsid': False,
            'has_password_token': False,
            'has_cookies': False,
        }
    try:
        from .session import summarize_session_file
        load_store_session(session_path)
        summary = summarize_session_file(session_path)
    except (ConfigError, KeyError, TypeError, ValueError, OSError) as exc:
        return {
            'path': str(session_path),
            'exists': True,
            'valid': False,
            'ready': False,
            'has_dsid': False,
            'has_password_token': False,
            'has_cookies': False,
            'error': f'{type(exc).__name__}: {str(exc)[:160]}',
        }
    return {
        'path': str(session_path),
        'exists': True,
        'valid': True,
        'ready': summary['ready'],
        'readiness_scope': 'local-credentials',
        'has_dsid': summary['has_dsid'],
        'has_password_token': summary['has_password_token'],
        'has_cookies': summary['cookies']['count'] > 0,
        'has_usable_cookies': summary['has_usable_cookies'],
        'expired_cookie_count': summary['cookies']['expired_count'],
    }


def inspect_state_readiness(state_dir: Path | str, cert_path: Path | str | None = None) -> dict:
    """Inspect device.json, session.json, and fps_cert.der readiness in a state directory."""
    base = Path(state_dir).expanduser()
    device = inspect_device_state(base)
    session = inspect_session_state(base)
    cert = inspect_cert_state(base, cert_path=cert_path)
    return {
        'state_dir': str(base),
        'device': device,
        'session': session,
        'fps_cert': cert,
        'ready': bool(device['store_ready'] and session['ready'] and cert['ready']),
    }


def inspect_key_sources(
    state_dir: Path | str = 'state',
    cert_path: Path | str | None = None,
    *,
    cert_info: dict | None = None,
) -> dict:
    """Check dynamic key-source capabilities (kotone importability, FPS cert, classic-fpc gaps)."""
    def _classic_available() -> bool:
        try:
            from .classic import is_classic_vm_available
            return bool(is_classic_vm_available())
        except Exception:
            return False
    kotone_ok, kotone_error = check_kotone()
    resolved_cert = cert_info if cert_info is not None else inspect_cert_state(state_dir, cert_path=cert_path)
    fps_missing: list[str] = []
    if not kotone_ok:
        fps_missing.append('kotone')
    cert_available = bool(resolved_cert.get('ready')) or bool(
        resolved_cert.get('auto_fetch') and resolved_cert.get('fetch_required')
    )
    if not cert_available:
        fps_missing.append('fps_cert')
    classic_ok = _classic_available()
    kotone_entry: dict = {'available': kotone_ok}
    if kotone_error is not None:
        kotone_entry['error'] = kotone_error
    return {
        'fps': {
            'available': kotone_ok and cert_available,
            'missing': fps_missing,
            'kotone': kotone_entry,
            'fps_cert': resolved_cert,
        },
        'classic-fpc': {
            'available': classic_ok,
            'missing': [] if classic_ok else ['classic'],
        },
    }


def doctor_report_ok(report: dict) -> bool:
    """Return strict diagnostic success, allowing a not-yet-fetched default FPS cert.

    Optional alternative key sources need not all be installed. A present invalid
    certificate, missing login/device state, failed self-test, or unverified TLS
    on a selected network probe is a failure.
    """
    if not report.get('backends', {}).get('port', {}).get('available'):
        return False
    state = report.get('state', {})
    if not state.get('device', {}).get('store_ready') or not state.get('session', {}).get('ready'):
        return False
    cert = state.get('fps_cert', {})
    if not (cert.get('ready') or (cert.get('auto_fetch') and cert.get('fetch_required'))):
        return False
    if not any(source.get('available') for source in report.get('key_sources', {}).values()):
        return False
    if 'kotone_selftest' in report and not report['kotone_selftest'].get('ok'):
        return False
    return all(
        entry.get('ok') and entry.get('tls', {}).get('verified') is True
        for entry in report.get('network', {}).values()
    )


def build_doctor_report(
    state_dir: Path | str = 'state',
    cert_path: Path | str | None = None,
    *,
    selftest: bool = False,
) -> dict:
    """Build the complete local capability and state-readiness report for `hiro doctor`."""
    from .backends import available_backends

    sources: dict[str, dict] = {}
    for name, source in PLAYBACK_SOURCES.items():
        sources[name] = {'available': source.available, 'missing': list(source.missing)}

    backends: dict[str, dict[str, Any]] = {
        name: {'available': ok, 'missing': list(missing)}
        for name, (ok, missing) in available_backends().items()
    }
    port_backend = backends.get('port', {'available': False, 'missing': ['port']})
    port_ok = bool(port_backend.get('available', False))
    port_missing = list(port_backend.get('missing', []))

    state = inspect_state_readiness(state_dir, cert_path=cert_path)
    key_sources = inspect_key_sources(state_dir, cert_path=cert_path, cert_info=state['fps_cert'])

    return {
        'playback_sources': sources,
        'backends': backends,
        'key_sources': key_sources,
        'login': {
            'available': port_ok,
            'missing': port_missing,
            'session_output': 'session.json',
            'flows': ['store-password'],
            'deprecated_flows': ['gsa-pet'],
            'two_factor': ['trusted-device'],
            'platforms': ['android'],
        },
        'device': {
            'available': True,
            'missing': [],
            'commands': [
                'new', 'import', 'list', 'show', 'verify', 'export', 'remove',
                'slots', 'unbind', 'restore-backup', 'migrate-wrapper',
            ],
            'formats': ['hiro', 'reference'],
        },
        'state': state,
        **({'kotone_selftest': run_kotone_selftest()} if selftest else {}),
    }
