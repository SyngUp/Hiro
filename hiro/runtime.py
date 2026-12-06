"""High-level session runtime orchestrating auth, catalog lookup, and media decryption."""

from __future__ import annotations

import base64
import binascii
import datetime
import json
import os
import plistlib
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, cast
from urllib.parse import urlparse

from .backends import get_backend
from .backends.port import (
    DeviceProfile,
    MACOS_BAG_URL,
    MACOS_USER_AGENT,
    import_state_directory,
    load_profile,
    load_store_session,
    make_store_client,
    open_sap as open_sap_via_port,
    require_store_profile,
)
from .auth_types import SessionProfile
from .errors import ConfigError, FpsError, LinkError, PlaylistError, service_error_hint
from .identity import DeviceIdentity, identity_from_username
from .log import format_bytes, get_logger, mask_dsid, sanitize_url
from .media import TrackMetadata
from .media_pipeline import (
    DEFAULT_CONCURRENCY,
    download_and_decrypt_classic,
    download_and_decrypt_segments,
    segment_progress_context,
    validate_concurrency,
)
from .live import (
    CatalogTrack,
    acquire_amp_tokens,
    is_api_token_fresh,
    DEFAULT_ARTWORK_SIZE,
    FPS_CERT_URL,
    dispatch_classic_assets,
    dispatch_hls_playlist_url,
    download_and_decrypt,
    extract_dispatch_metadata,
    extract_dispatch_verification_meta,
    fetch_amp_lyrics,
    fetch_artwork,
    fetch_fps_certificate,
    fetch_media_playlist,
    fetch_media_playlist_with_info,
    verify_downloaded_artifact,
    request_ckc,
    request_developer_token,
    request_master_playlist,
    request_media_user_token,
    resolve_catalog_tracks,
    resolve_song_metadata,
    select_variant,
    storefront_country_code,
)
from .net import DEFAULT_RETRIES, Clock, HttpClient, Response
from .session import (
    classify_session_failure,
    format_session_expired_guidance,
    format_subscription_error,
    inspect_relogin_readiness,
    precheck_subscription,
    read_session_amp_tokens,
    session_path_for,
    update_session_amp_tokens,
    write_run_session,
)
from .subplayback import (
    DEFAULT_LEASE_RENEW_BUFFER_SECONDS,
    LeaseState,
    content_key as dispatch_content_key,
    dispatch_document,
    lease_renew,
    lease_start,
    lease_stop,
    playlist_url as dispatch_playlist_url,
)
from .tokens import scrape_developer_token
from .urls import (
    DEFAULT_NAME_TEMPLATE,
    StoreLink,
    format_track_filename,
    parse_link,
    parse_track_selection,
    select_tracks,
    validate_name_template,
    validate_quality,
    validate_video_quality,
)


_DEFAULT_FETCH_MEDIA_PLAYLIST = fetch_media_playlist


def _fetch_media_with_info(http, variant_url: str, headers: dict | None = None):
    if fetch_media_playlist is _DEFAULT_FETCH_MEDIA_PLAYLIST:
        return fetch_media_playlist_with_info(http, variant_url, headers=headers)
    if headers is not None:
        media = fetch_media_playlist(http, variant_url, headers=headers)
    else:
        media = fetch_media_playlist(http, variant_url)
    return media, {}


class _CallableClock:
    # Adapts a plain callable to the Clock surface used by the runtime.

    def __init__(self, fn) -> None:
        self._fn = fn

    def now(self) -> float:
        return float(self._fn())

    def update_from_headers(self, headers) -> float:
        return 0.0


_log = get_logger('runtime')
_http_log = get_logger('http')


def _log_fps_cert(cert_info: dict | None) -> None:
    if not isinstance(cert_info, dict):
        return
    cert_source = cert_info.get('source')
    cert_loc = cert_info.get('path', '')
    if cert_source == 'fetched':
        _log.info('FPS certificate fetched and cached at %s', cert_loc)
    elif cert_source == 'cache':
        _log.info('FPS certificate loaded from cache: %s', cert_loc)
    elif cert_source == 'explicit':
        _log.info('FPS certificate loaded from --cert: %s', cert_loc)


def _extract_track_title(doc: dict | None) -> str:
    if not isinstance(doc, dict):
        return ''
    items = doc.get('songList')
    item = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else doc
    raw_meta = item.get('metadata')
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    for container in (meta, item, doc):
        for key in ('itemName', 'songName', 'name', 'title'):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ''


class _LoggingHttpProxy:
    """Thin wrapper around Runtime.http for request-level DEBUG logging without modifying net.py."""

    def __init__(self, inner) -> None:
        self._inner = inner

    def request(self, method: str, url: str, *, headers: dict | None = None, body: bytes | None = None):
        method_upper = str(method).upper()
        t0 = time.monotonic()
        try:
            response = self._inner.request(method, url, headers=headers, body=body)
        except Exception as exc:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            _http_log.debug(
                'HTTP %s %s -> error (%s) in %.0fms',
                method_upper,
                sanitize_url(str(url)),
                type(exc).__name__,
                elapsed_ms,
            )
            raise
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        status = getattr(response, 'status', None)
        resp_body = getattr(response, 'body', b'') or b''
        _http_log.debug(
            'HTTP %s %s -> %s (%d B, %.0fms)',
            method_upper,
            sanitize_url(str(url)),
            status,
            len(resp_body),
            elapsed_ms,
        )
        return response

    def get(self, url: str, **kwargs):
        return self.request('GET', url, **kwargs)

    def post(self, url: str, body: bytes, **kwargs):
        return self.request('POST', url, body=body, **kwargs)

    def __getattr__(self, name: str):
        return getattr(self._inner, name)

class _ClockLike(Protocol):
    def now(self) -> float: ...


@dataclass
class Runtime:
    """Stateful facade for provisioning devices, signing in, and downloading media."""

    state_dir: Path
    http: object
    clock: _ClockLike
    user_agent: str
    store_state_dir: Path | None = None
    backend_name: str = 'port'
    _backend: object = field(default=None, repr=False, compare=False)

    @classmethod
    def create(cls, state_dir, http=None, clock=None, user_agent=None, proxy=None,
               cafile=None, insecure=False, store_state=None,
               backend: str = 'port', timeout: float = 30.0,
               retries: int = DEFAULT_RETRIES) -> 'Runtime':
        """Construct a ``Runtime`` bound to ``state_dir`` with default HTTP and clock helpers."""
        path = Path(state_dir).expanduser()
        path.mkdir(parents=True, exist_ok=True)
        if clock is None:
            clock = Clock()
        elif not hasattr(clock, 'now'):
            clock = _CallableClock(clock)
        http = http or HttpClient(
            clock, timeout=timeout, proxy=proxy, cafile=cafile,
            insecure=insecure, retries=retries,
        )
        store_path = Path(store_state).expanduser() if store_state is not None else None
        from .backends.port import DEFAULT_AGENT
        return cls(state_dir=path, http=http, clock=clock,
                   user_agent=user_agent or DEFAULT_AGENT, store_state_dir=store_path,
                   backend_name=backend)

    # ---- backend ----
    def backend(self):
        """Return the cached auth backend for ``self.store_state_dir``."""
        if self._backend is None:
            self._backend = get_backend(
                self.backend_name,
                http=self._http_callable(),
                clock=self.clock.now,
                user_agent=self.user_agent,
                store_state=self.store_state_dir,
                **self._backend_hooks(),
            )
        return self._backend

    def backend_for(self, store_state):
        """Return the auth backend configured for ``store_state``, reusing ``backend()`` when unchanged."""
        # A different store state directory needs its own backend instance.
        path = Path(store_state).expanduser() if store_state is not None else self.store_state_dir
        if path is None or path == self.store_state_dir:
            return self.backend()
        return get_backend(
            self.backend_name,
            http=self._http_callable(),
            clock=self.clock.now,
            user_agent=self.user_agent,
            store_state=path,
            **self._backend_hooks(),
        )

    def _backend_hooks(self) -> dict:
        # Lets tests and integrations substitute the SAP opener and the store
        # client without reaching into the backend.
        return {
            'sap_opener': lambda client, platform='android': self.open_sap(client, platform),
            'client_factory': lambda profile, sap=None, platform='android': self.store_client(profile, sap, platform=platform),
        }

    # ---- persistence ----
    def _path(self, name: str) -> Path:
        return self.state_dir / name

    def save_json(self, name: str, data: dict) -> Path:
        """Serialize ``data`` as indented JSON into ``state_dir / name`` and return the path."""
        target = self._path(name)
        target.write_text(json.dumps(data, indent=2), encoding='utf-8')
        return target

    def load_json(self, name: str) -> dict:
        """Load a JSON state file from ``state_dir``, raising ``ConfigError`` if absent."""
        target = self._path(name)
        if not target.exists():
            raise ConfigError('missing state file: ' + name)
        data = json.loads(target.read_text(encoding='utf-8'))
        if Path(name).name == 'account.json' and isinstance(data, dict):
            session = data.get('session')
            if isinstance(session, str):
                data['session'] = _parse_legacy_session(session)
        return data

    # ---- device ----
    def identity(self) -> DeviceIdentity:
        """Return the ``DeviceIdentity`` from ``identity.json`` or ``store-identity.json``."""
        # Devices provisioned here keep a username; devices imported from a
        # reference state directory keep only the store identity.
        legacy = self._path('identity.json')
        if legacy.exists():
            data = self.load_json('identity.json')
            # A reference-client identity.json carries device material but no
            # account name; only Hiro's own file can name the account.
            if isinstance(data, dict) and 'username' in data:
                return identity_from_username(data['username'])
        data = self.load_json('store-identity.json')
        return DeviceIdentity(android_id=data.get('android_id', ''), guid=data['guid'],
                              device_id=data.get('device_id', ''), origin='store')

    def device(self) -> DeviceProfile | None:
        """Load ``device.json`` as a ``DeviceProfile``, or return ``None`` if not provisioned."""
        target = self._path('device.json')
        if not target.exists():
            return None
        return load_profile(target)

    def provision_device(self, username: str, start_url: str | None = None,
                         start_headers: dict | None = None) -> DeviceProfile:
        """Provision a new device profile in ``state_dir`` and return the loaded ``DeviceProfile``."""
        _log.info('device: provisioning new profile (state=%s, backend=%s)', self.state_dir, self.backend_name)
        self.backend().provision(self.state_dir, device='mac', username=username,
                                 start_url=start_url, start_headers=start_headers)
        profile = self.device()
        if profile is None:
            raise ConfigError('provisioning produced no device.json')
        _log.info('device: profile ready (storefront=%s, state=%s)', profile.storefront, self.state_dir)
        return profile

    def import_device(self, directory, name: str = 'adi.pb', *,
                      storefront: str = '143441-1,29') -> DeviceProfile:
        """Import an existing device state directory into ``state_dir`` and return its profile."""
        from .device_admin import DEVICE_FILE, detect_directory_layout, import_device_dir

        src = Path(directory).expanduser()
        if src.is_dir() and (src / DEVICE_FILE).is_file() and detect_directory_layout(src) != 'reference':
            import_device_dir(src, self.state_dir, adi_name=name, storefront=storefront, overwrite=True)
            profile = self.device()
            if profile is None:
                raise ConfigError('import produced no device.json')
            return profile
        # A directory written by the reference client: identity.json holds the
        # GUID and the random hardware hash, adi.pb is the bound state file.
        try:
            profile, identity = import_state_directory(directory, name, storefront)
        except OSError as error:
            raise ConfigError('cannot read state directory: ' + str(error)) from error
        except ValueError as error:
            raise ConfigError('state directory rejected: ' + str(error)) from error
        self.save_json('device.json', profile.to_dict())
        self.save_json('store-identity.json', {
            'guid': identity.guid,
            'device_id': identity.device_id,
            'hardware_hash': identity.hardware_hash.hex(),
        })
        return profile

    def store_profile(self, store_state=None) -> DeviceProfile | None:
        """Load the optional store-leg ``DeviceProfile`` from ``store_state`` or ``store_state_dir``."""
        # Second state directory, used by the store leg only.
        store_dir = Path(store_state).expanduser() if store_state is not None else self.store_state_dir
        if store_dir is None:
            return None
        target = store_dir / 'device.json'
        if not target.exists():
            raise ConfigError(
                'store 状态目录缺少 device.json，请先置备 store 档案或指定正确的 store 状态目录: '
                + str(target)
            )
        return require_store_profile(target)

    def _require_store_profile(self, store_state=None):
        # The native backend owns the device proofs: its store session carries
        # the machine id, so no separate store profile is needed.
        if not self._backend_requires_store_profile(store_state):
            return self._session_profile()
        profile = self.store_profile(store_state=store_state)
        if profile is None:
            raise ConfigError(
                '缺少独立的 store 档案：禁止复用主设备档案，请先置备 store 档案或显式指定 store 状态目录（store_state）'
            )
        return profile

    def _backend_requires_store_profile(self, store_state=None) -> bool:
        try:
            backend = self.backend_for(store_state)
        except Exception:  # noqa: BLE001 - an unavailable backend states no rule
            return True
        return bool(getattr(backend, 'store_profile_required', True))

    def _session_profile(self) -> SessionProfile:
        session = self.store_session()
        if not session.guid and not session.machine_id:
            raise ConfigError('缺少 store 会话：请先完成登录（login）')
        return SessionProfile(guid=session.guid,
                              machine_id=str(session.machine_id or ''),
                              storefront=session.storefront,
                              user_agent=session.user_agent or self.user_agent)

    # ---- sap + store ----
    def _http_callable(self):
        proxy = _LoggingHttpProxy(self.http)
        def call(url, body, headers, method='POST'):
            return proxy.request(method, url, headers=headers, body=body or None)
        return call

    def store_client(self, profile: DeviceProfile, sap, *, platform: str = 'android'):
        """Build a ``StoreClient`` for ``profile`` and ``sap`` targeting the requested ``platform``."""
        if platform == 'macos':
            return make_store_client(self._http_callable(), profile, sap=sap,
                                     clock=self.clock.now, user_agent=MACOS_USER_AGENT,
                                     protocol='macos-accounts', bag_url=MACOS_BAG_URL)
        return make_store_client(self._http_callable(), profile, sap=sap,
                                 clock=self.clock.now, user_agent=self.user_agent)

    def open_sap(self, client, platform: str = 'android'):
        """Open a SAP session for ``client`` on ``platform``."""
        return open_sap_via_port(self._http_callable(), client, platform)

    def login(self, email: str, password: str, two_factor=None, verification=None, *,
              store_state=None, use_pet: bool | None = None,
              session_out: Path | str | None = None,
              platform: str | None = None) -> dict:
        """Sign in to the account and store, persist the run session, and return a summary dict."""
        # Fail fast on a missing or wrong store profile: no network traffic may
        # happen before the store leg is known to be usable.
        if self._backend_requires_store_profile(store_state):
            self._require_store_profile(store_state=store_state)
        backend = self.backend_for(store_state)
        # 默认密码直连 Android native（use_pet 为 None 或 False）；
        # 仅在显式 use_pet=True（--use-pet）时启用 GSA + PET，缺少主设备档案或 PET 凭据时明确报错而非静默回落。
        enable_pet = use_pet is True
        requires_profile = self._backend_requires_store_profile(store_state)
        _log.info(
            'login: starting %s sign-in (platform=%s, backend=%s)',
            'gsa-pet' if enable_pet else 'direct',
            platform or 'auto',
            self.backend_name,
        )
        account = None
        if enable_pet:
            if requires_profile and not (self.state_dir / 'device.json').exists():
                raise ConfigError(
                    '显式 PET 登录（--use-pet）需要主设备 GSA 档案（未找到 '
                    + str(self.state_dir / 'device.json')
                    + '）；请先通过 `hiro device new/import` 准备主设备档案，'
                    '或省略 --use-pet 直接使用默认密码直连登录'
                )
            _log.info('login: authenticating GSA account for PET')
            account = backend.account_login(self.state_dir, email, password, two_factor,
                                            verification=verification)
            credentials = account.store_credentials if account else None
            if requires_profile and credentials is None:
                raise ConfigError(
                    '显式 PET 登录（--use-pet）未能从 GSA 获取 store 凭据（PET）；'
                    '请确认主设备档案与商店设备档案有效，或省略 --use-pet 直接使用默认密码直连登录'
                )
            _log.info('login: GSA authentication complete')
            mode = 'pet'
        else:
            mode = 'direct'
        store_out = self._path('store.json')
        store_kwargs = {
            'state_dir': self.state_dir,
            'out': store_out,
            'account': account,
            'email': email,
            'password': password,
            'two_factor': two_factor,
            'mode': mode,
        }
        if platform is not None:
            store_kwargs['platform'] = platform
        _log.info('login: signing in to store (mode=%s)', mode)
        session = backend.store_login(**store_kwargs)
        session_file = (
            Path(session_out).expanduser()
            if session_out is not None
            else session_path_for(store_out)
        )
        raw_session = getattr(session, 'raw', None)
        session_source = raw_session if isinstance(raw_session, dict) and raw_session else session
        if session_out is not None:
            write_run_session(
                session_file,
                session_source,
                storefront=session.storefront,
                user_agent=session.user_agent,
            )
        elif not session_file.exists() and session.dsid and session.password_token:
            write_run_session(
                session_file,
                session_source,
                storefront=session.storefront,
                user_agent=session.user_agent,
            )
        _log.info(
            'login: session saved to %s (storefront=%s, dsid=%s)',
            session_file,
            session.storefront,
            mask_dsid(session.dsid) or 'n/a',
        )
        return {'adsid': account.adsid if account else '',
                'dsid': session.dsid,
                'storefront': session.storefront,
                'session': str(session_file)}

    def store_session(self, client=None):
        """Load the persisted store session from ``state_dir / store.json``."""
        return load_store_session(self._path('store.json'))

    # ---- chain ----
    def _prepare_run_context(self, *, store_state=None, source: str = 'subplayback',
                             session_path=None, cert_path=None,
                             relogin: bool = False, email: str | None = None,
                             password_file=None, password_provider=None,
                             two_factor=None, verification=None,
                             use_pet: bool | None = None,
                             login_platform: str | None = None,
                             skip_precheck: bool = False,
                             lease: bool = False) -> dict:
        normalized_source = _normalize_run_source(source)
        store_profile = self._require_store_profile(store_state=store_state)
        control_requests: list[dict] = []
        stats = {'media_request_count': 0}
        trace_lock = threading.Lock()
        base_http = self._http_callable()

        def traced_http(req_url, body, headers, method='POST'):
            response = base_http(req_url, body, headers, method)
            parsed = urlparse(str(req_url))
            req_headers = headers or {}
            has_range = any(k.lower() == 'range' for k in req_headers)
            is_media = has_range or parsed.path.lower().endswith(('.m4s', '.mp4', '.m4a', '.ts'))
            with trace_lock:
                if is_media:
                    stats['media_request_count'] += 1
                else:
                    control_requests.append({
                        'method': str(method).upper(),
                        'host': parsed.hostname or '',
                        'path': parsed.path or '/',
                        'status': getattr(response, 'status', None),
                    })
            return response

        client = self.store_client(store_profile, sap=None)
        if hasattr(client, 'http') and callable(getattr(client, 'http', None)):
            client.http = traced_http

        if normalized_source == 'enhanced-hls':
            sap = self.open_sap(client)
            client.sap = sap

        ctx = {
            'normalized_source': normalized_source,
            'store_profile': store_profile,
            'store_state': store_state,
            'session_path': session_path,
            'control_requests': control_requests,
            'stats': stats,
            'traced_http': traced_http,
            'client': client,
            'session': None,
            'cert_path': cert_path,
            'certificate': None,
            'cert_info': None,
            'developer_token': None,
            'api_token': None,
            'artwork_cache': {},
            'media_user_token': None,
            'media_user_token_source': None,
            'amp_token_attempted': False,
            'amp_token_error': None,
            'session_file_path': None,
            'relogin_options': {
                'enabled': bool(relogin),
                'email': email,
                'password_file': password_file,
                'password_provider': password_provider,
                'two_factor': two_factor,
                'verification': verification,
                'use_pet': use_pet,
                'platform': login_platform,
            },
            'relogin_attempted': False,
            'relogged_in': False,
            'skip_precheck': bool(skip_precheck),
            'precheck': None,
            'lease_enabled': bool(lease),
            'lease_state': None,
            'lease_summary': None,
            'lease_renew_buffer': DEFAULT_LEASE_RENEW_BUFFER_SECONDS,
        }

        try:
            session = (
                load_store_session(Path(session_path).expanduser())
                if session_path is not None
                else self.store_session(client)
            )
        except ConfigError as exc:
            if not relogin:
                raise
            self._handle_session_expired(
                ctx,
                {'expired': True, 'reason': 'missing or incomplete session'},
                source_error=exc,
            )
            session = ctx['session']

        if not session.guid and getattr(store_profile, 'guid', None):
            session.guid = store_profile.guid
        ctx['session'] = session
        candidate_session_file = (
            Path(session_path).expanduser()
            if session_path is not None
            else session_path_for(self._path('store.json'))
        )
        if candidate_session_file.is_file():
            ctx['session_file_path'] = candidate_session_file
            cached_amp = read_session_amp_tokens(candidate_session_file)
            if cached_amp.get('media_user_token'):
                ctx['media_user_token'] = cached_amp['media_user_token']
                ctx['media_user_token_source'] = 'cache'
                if is_api_token_fresh(
                    cached_amp.get('api_token'),
                    cached_amp.get('api_token_expires_at'),
                    now=self.clock.now(),
                ):
                    ctx['api_token'] = cached_amp['api_token']
                    ctx['developer_token'] = cached_amp['api_token']

        self._fps_cert_logged = False
        return ctx

    def _run_subscription_precheck(self, ctx: dict) -> dict:
        cached = ctx.get('precheck')
        if isinstance(cached, dict):
            return cached
        if ctx.get('skip_precheck'):
            summary = {'skipped': True, 'ok': True, 'state': 'skipped', 'source': 'none', 'requests': 0}
            ctx['precheck'] = summary
            _log.info('precheck: skipped (--skip-precheck)')
            return summary
        while True:
            result = precheck_subscription(ctx['client'], ctx['session'], now=self.clock.now())
            if result.get('session_expired'):
                failure_info = result.get('failure_info') or {'expired': True, 'reason': result.get('reason') or 'session expired'}
                if self._handle_session_expired(ctx, failure_info):
                    continue
            if not result.get('ok', True):
                message = format_subscription_error(result)
                _log.error('%s', message)
                raise ConfigError(
                    message,
                    code=f"subscription_{result.get('state') or 'invalid'}",
                    subscription_state=result.get('state'),
                    source=result.get('source'),
                )
            summary = {
                'skipped': False,
                'ok': True,
                'state': result.get('state'),
                'source': result.get('source'),
                'raw_status': result.get('raw_status'),
                'expires_at': result.get('expires_at'),
                'requests': int(result.get('requests') or 0),
            }
            ctx['precheck'] = summary
            if summary['state'] in ('active', 'account_ok'):
                _log.info('precheck: ok (state=%s, source=%s)', summary['state'], summary['source'])
            else:
                _log.debug('precheck: %s (source=%s)', summary['state'], summary['source'])
            return summary

    def _start_lease(self, ctx: dict) -> LeaseState | None:
        """Start a subscription playback lease when enabled for a subplayback run."""
        if not ctx.get('lease_enabled'):
            return None
        if ctx.get('normalized_source') != 'subplayback':
            _log.warning('lease: skipped (requires source=subplayback, got %s)', ctx.get('normalized_source'))
            ctx['lease_summary'] = {
                'enabled': True,
                'skipped': True,
                'active': False,
                'reason': 'lease requires subplayback source',
            }
            return None
        while True:
            try:
                state = lease_start(
                    ctx['client'],
                    ctx['session'],
                    ctx['store_profile'],
                    now=self.clock.now(),
                )
            except (PlaylistError, FpsError) as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None:
                    if self._handle_session_expired(ctx, failure_info, source_error=exc):
                        continue
                raise
            ctx['lease_state'] = state
            ctx['lease_summary'] = state.to_summary()
            _log.info(
                'lease: started (duration=%ds, offline_slot=%s)',
                state.duration_seconds,
                state.offline_slot_available,
            )
            return state

    def _renew_lease_if_needed(self, ctx: dict, *, adam_id: str | int | None = None) -> LeaseState | None:
        """Renew an active subscription lease when approaching expiration."""
        state = ctx.get('lease_state')
        if not isinstance(state, LeaseState) or not state.active:
            return state
        buf = ctx.get('lease_renew_buffer', DEFAULT_LEASE_RENEW_BUFFER_SECONDS)
        if not state.needs_renew(self.clock.now(), buffer_seconds=buf):
            return state
        while True:
            try:
                state = lease_renew(
                    ctx['client'],
                    ctx['session'],
                    ctx['store_profile'],
                    state,
                    adam_id=adam_id,
                    now=self.clock.now(),
                )
            except (PlaylistError, FpsError) as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None:
                    if self._handle_session_expired(ctx, failure_info, source_error=exc):
                        continue
                raise
            ctx['lease_state'] = state
            ctx['lease_summary'] = state.to_summary()
            _log.info(
                'lease: renewed (#%d, duration=%ds)',
                state.renew_count,
                state.duration_seconds,
            )
            return state

    def _stop_lease(self, ctx: dict) -> dict | None:
        """Stop and clear any tracked subscription lease state on exit."""
        state = ctx.get('lease_state')
        if isinstance(state, LeaseState):
            lease_stop(state, now=self.clock.now())
            summary = state.to_summary()
            ctx['lease_summary'] = summary
            _log.info(
                'lease: stopped (mode=%s, renews=%d)',
                state.stop_mode,
                state.renew_count,
            )
            return summary
        return ctx.get('lease_summary')

    def _handle_session_expired(
        self,
        ctx: dict,
        failure_info: dict,
        *,
        source_error: Exception | None = None,
    ) -> bool:
        opts = ctx.get('relogin_options') or {}
        relogin_enabled = bool(opts.get('enabled'))
        readiness = inspect_relogin_readiness(
            state=self.state_dir,
            store_state=ctx.get('store_state'),
            session_path=ctx.get('session_path'),
            email=opts.get('email'),
            password_file=opts.get('password_file'),
            has_password_provider=callable(opts.get('password_provider')),
        )
        err_cls = type(source_error) if isinstance(source_error, (PlaylistError, FpsError)) else PlaylistError
        if not relogin_enabled:
            guidance = format_session_expired_guidance(
                failure_info, readiness, relogin_requested=False,
            )
            _log.error('%s', guidance)
            detail = dict(getattr(source_error, 'detail', None) or {})
            detail['session_expired'] = True
            raise err_cls(guidance, **detail) from source_error

        if ctx.get('relogin_attempted'):
            reason = str(failure_info.get('reason') or 'session expired')
            msg = (
                f'自动重登后会话仍被服务端拒绝（{reason}）；'
                f'请检查账号或设备状态后手工运行 `{readiness["command"]}`。'
            )
            _log.error('%s', msg)
            raise err_cls(msg, session_expired=True, relogin_exhausted=True) from source_error

        if not readiness.get('can_auto_relogin'):
            guidance = format_session_expired_guidance(
                failure_info, readiness, relogin_requested=True,
            )
            _log.error('%s', guidance)
            raise ConfigError(
                guidance,
                session_expired=True,
                missing=readiness.get('missing', []),
            ) from source_error

        _log.warning(
            'session expired (%s); attempting automatic relogin',
            failure_info.get('reason') or 'expired',
        )
        provider = opts.get('password_provider')
        pw_file = opts.get('password_file')
        password = ''
        try:
            if callable(provider):
                password = str(provider()).strip()
            elif pw_file is not None:
                password = Path(pw_file).expanduser().read_text(encoding='utf-8').strip()
            if not password:
                raise ConfigError(
                    '自动重登所需密码为空，请检查 --password-file 或重新输入密码',
                    session_expired=True,
                )
            target_session = (
                Path(ctx['session_path']).expanduser()
                if ctx.get('session_path') is not None
                else session_path_for(self._path('store.json'))
            )
            self.login(
                str(opts['email']).strip(),
                password,
                two_factor=opts.get('two_factor'),
                verification=opts.get('verification'),
                store_state=ctx.get('store_state'),
                use_pet=opts.get('use_pet'),
                session_out=target_session,
                platform=opts.get('platform'),
            )
        finally:
            password = ''

        new_session = (
            load_store_session(Path(ctx['session_path']).expanduser())
            if ctx.get('session_path') is not None
            else self.store_session(ctx['client'])
        )
        store_profile = ctx['store_profile']
        if not new_session.guid and getattr(store_profile, 'guid', None):
            new_session.guid = store_profile.guid
        ctx['session'] = new_session
        ctx['developer_token'] = None
        ctx['api_token'] = None
        ctx['media_user_token'] = None
        ctx['media_user_token_source'] = None
        ctx['amp_token_attempted'] = False
        ctx['amp_token_error'] = None
        if target_session.is_file():
            ctx['session_file_path'] = target_session
        ctx['relogin_attempted'] = True
        ctx['relogged_in'] = True
        _log.info('relogin: session refreshed; retrying playback request')
        return True

    def _ensure_run_certificate(self, ctx: dict) -> tuple[bytes, dict]:
        if ctx['certificate'] is None:
            certificate, cert_info = _resolve_fps_certificate(
                self, cert_path=ctx['cert_path'], http=ctx['traced_http'],
            )
            _log_fps_cert(cert_info)
            self._fps_cert_logged = True
            ctx['certificate'] = certificate
            ctx['cert_info'] = cert_info
        return ctx['certificate'], ctx['cert_info']

    def _resolve_catalog(self, ctx: dict, link: StoreLink):
        session = ctx['session']
        storefront = link.storefront or storefront_country_code(getattr(session, 'storefront', None))
        clock = getattr(self, 'clock', None)
        saved_offset = getattr(clock, 'offset', None)

        def _get_dev_token() -> str:
            return scrape_developer_token(cast(HttpClient, _LoggingHttpProxy(self.http)))

        try:
            collection, token = resolve_catalog_tracks(
                ctx['traced_http'],
                link.kind,
                link.resource_id,
                storefront,
                developer_token=ctx.get('developer_token'),
                get_developer_token=_get_dev_token,
            )
            if token:
                ctx['developer_token'] = token
            return collection
        finally:
            if clock is not None and saved_offset is not None and hasattr(clock, 'offset'):
                clock.offset = saved_offset

    def _resolve_song_meta(self, ctx: dict, link: StoreLink, adam_id: str) -> CatalogTrack | None:
        session = ctx['session']
        storefront = link.storefront or storefront_country_code(getattr(session, 'storefront', None))
        clock = getattr(self, 'clock', None)
        saved_offset = getattr(clock, 'offset', None)

        def _get_dev_token() -> str:
            return scrape_developer_token(cast(HttpClient, _LoggingHttpProxy(self.http)))

        try:
            track, token = resolve_song_metadata(
                ctx['traced_http'],
                adam_id,
                storefront,
                developer_token=ctx.get('developer_token'),
                get_developer_token=_get_dev_token,
            )
            if token:
                ctx['developer_token'] = token
            return track
        except Exception as exc:  # noqa: BLE001
            _log.debug('song metadata lookup skipped (id=%s): %s', adam_id, exc)
            return None
        finally:
            if clock is not None and saved_offset is not None and hasattr(clock, 'offset'):
                clock.offset = saved_offset

    def _prepare_media_metadata(
        self,
        ctx: dict,
        track: CatalogTrack | None,
        *,
        link: StoreLink,
        adam_id: str,
        embed_metadata: bool = True,
        embed_artwork: bool = True,
        artwork_size: int = DEFAULT_ARTWORK_SIZE,
        fetch_lyrics: bool = True,
    ) -> tuple[TrackMetadata | None, dict]:
        if not embed_metadata and not embed_artwork and not fetch_lyrics:
            return None, {
                'metadata_applied': False,
                'artwork_embedded': False,
                'lyrics_status': 'disabled',
            }
        artwork_bytes: bytes | None = None
        artwork_mime = ''
        if embed_artwork and track is not None and track.artwork_url:
            cache_key = (track.artwork_url, int(artwork_size or DEFAULT_ARTWORK_SIZE))
            cache = ctx.setdefault('artwork_cache', {})
            if cache_key in cache:
                cached = cache[cache_key]
            else:
                try:
                    cached = fetch_artwork(
                        ctx['traced_http'],
                        track.artwork_url,
                        size=artwork_size,
                        max_width=track.artwork_width,
                        max_height=track.artwork_height,
                    )
                except Exception as exc:  # noqa: BLE001
                    _log.warning('artwork fetch failed (id=%s): %s', adam_id, exc)
                    cached = None
                cache[cache_key] = cached
            if cached is not None:
                artwork_bytes, artwork_mime = cached

        lyrics_text = ''
        lyrics_status = 'disabled'
        if fetch_lyrics:
            dev_tok, mut, skip_reason = self._ensure_amp_lyrics_tokens(ctx)
            if not mut:
                lyrics_status = skip_reason or 'skipped: requires Media-User-Token'
                _log.debug('lyrics skipped (id=%s): %s', adam_id, lyrics_status)
            elif not dev_tok:
                lyrics_status = 'skipped: missing developer token'
            else:
                session = ctx['session']
                storefront = link.storefront or storefront_country_code(getattr(session, 'storefront', None))
                try:
                    lyric_doc = fetch_amp_lyrics(ctx['traced_http'], adam_id, storefront, dev_tok, mut)
                except FpsError as exc:
                    if ctx.get('media_user_token_source') == 'cache':
                        dev_tok2, mut2, skip_reason2 = self._ensure_amp_lyrics_tokens(ctx, force_refresh=True)
                        if mut2 and dev_tok2:
                            try:
                                lyric_doc = fetch_amp_lyrics(ctx['traced_http'], adam_id, storefront, dev_tok2, mut2)
                            except Exception as retry_exc:  # noqa: BLE001
                                lyric_doc = None
                                lyrics_status = f'skipped: {retry_exc}'
                                _log.warning('lyrics fetch skipped after refresh (id=%s): %s', adam_id, retry_exc)
                        else:
                            lyric_doc = None
                            lyrics_status = skip_reason2 or f'skipped: {exc}'
                            _log.warning('lyrics token refresh failed (id=%s): %s', adam_id, lyrics_status)
                    else:
                        lyric_doc = None
                        lyrics_status = f'skipped: {exc}'
                        _log.warning('lyrics fetch skipped (id=%s): %s', adam_id, exc)
                except Exception as exc:  # noqa: BLE001
                    lyric_doc = None
                    lyrics_status = f'skipped: {exc}'
                    _log.warning('lyrics fetch skipped (id=%s): %s', adam_id, exc)
                if lyrics_status == 'disabled':
                    if lyric_doc and lyric_doc.get('plain'):
                        lyrics_text = lyric_doc['plain']
                        lyrics_status = 'embedded'
                    else:
                        lyrics_status = 'unavailable'

        media_meta: TrackMetadata | None = None
        if embed_metadata and track is not None:
            media_meta = track.to_track_metadata(
                artwork=artwork_bytes,
                artwork_mime=artwork_mime,
                lyrics=lyrics_text,
            )
        elif artwork_bytes or lyrics_text:
            media_meta = TrackMetadata(
                artwork=artwork_bytes,
                artwork_mime=artwork_mime,
                lyrics=lyrics_text,
            )
        if media_meta is not None and media_meta.is_empty():
            media_meta = None
        return media_meta, {
            'metadata_applied': bool(media_meta is not None and embed_metadata and track is not None),
            'artwork_embedded': bool(artwork_bytes),
            'lyrics_status': lyrics_status,
        }

    def _ensure_amp_lyrics_tokens(
        self,
        ctx: dict,
        *,
        force_refresh: bool = False,
    ) -> tuple[str | None, str | None, str | None]:
        if not force_refresh:
            existing_mut = ctx.get('media_user_token')
            if existing_mut:
                dev_tok = ctx.get('api_token') or ctx.get('developer_token')
                if not dev_tok:
                    try:
                        dev_tok = scrape_developer_token(cast(HttpClient, _LoggingHttpProxy(self.http)))
                        if dev_tok:
                            ctx['developer_token'] = dev_tok
                    except Exception:  # noqa: BLE001
                        dev_tok = None
                return dev_tok, existing_mut, None
            if ctx.get('amp_token_attempted'):
                reason = ctx.get('amp_token_error') or 'unavailable'
                return ctx.get('developer_token'), None, f'skipped: requires Media-User-Token ({reason})'

        ctx['amp_token_attempted'] = True
        client = ctx['client']
        session = ctx['session']
        try:
            tokens = acquire_amp_tokens(
                client,
                session,
                seconds=self.clock.now(),
                open_sap=lambda c: self.open_sap(c, platform='android'),
            )
        except Exception as exc:  # noqa: BLE001
            reason = str(exc) or type(exc).__name__
            ctx['amp_token_error'] = reason
            if force_refresh:
                ctx['media_user_token'] = None
                ctx['media_user_token_source'] = None
            _log.debug('lyrics token chain unavailable: %s', reason)
            return ctx.get('developer_token'), None, f'skipped: requires Media-User-Token ({reason})'

        ctx['api_token'] = tokens.api_token
        ctx['developer_token'] = tokens.api_token
        ctx['media_user_token'] = tokens.media_user_token
        ctx['media_user_token_source'] = 'live'
        ctx['amp_token_error'] = None
        session_file = ctx.get('session_file_path')
        if isinstance(session_file, Path) and session_file.is_file():
            try:
                update_session_amp_tokens(
                    session_file,
                    media_user_token=tokens.media_user_token,
                    api_token=tokens.api_token,
                    api_token_expires_at=tokens.api_token_expires_at,
                    acquired_at=tokens.acquired_at,
                )
            except Exception as exc:  # noqa: BLE001
                _log.debug('failed to cache AMP tokens to session file: %s', exc)
        _log.info('lyrics: acquired Media-User-Token via apiToken -> createAmpToken')
        return tokens.api_token, tokens.media_user_token, None

    def _execute_classic_track(
        self,
        ctx: dict,
        *,
        link: StoreLink,
        adam_id: str,
        doc: dict,
        classic_assets: list,
        quality: str,
        video_quality: str,
        target: Path,
        cdn_headers: dict,
        overwrite: bool = False,
        track_meta: CatalogTrack | None = None,
        embed_metadata: bool = True,
        embed_artwork: bool = True,
        artwork_size: int = DEFAULT_ARTWORK_SIZE,
        fetch_lyrics: bool = True,
        faststart: bool = True,
        concurrency: int = DEFAULT_CONCURRENCY,
    ) -> dict:
        from .classic import derive_asset_keys, describe_classic_asset, select_classic_asset
        traced_http = ctx['traced_http']
        prefer_video = link.kind in ('music-video', 'music-videos') or any(a.is_video for a in classic_assets)
        asset = select_classic_asset(classic_assets, video_quality=video_quality, prefer_video=prefer_video)
        asset_desc = describe_classic_asset(asset)
        track_title = _extract_track_title(doc) or str(asset.metadata.get('itemName') or '')
        _log.info(
            'dispatch: id=%s%s (classic %s, %s, tracks=%s)',
            adam_id,
            f' track={track_title!r}' if track_title else '',
            asset.flavor or 'classic',
            format_bytes(asset.file_size) if asset.file_size else '-',
            ','.join(asset_desc['tracks']) or '-',
        )
        keys_by_track = derive_asset_keys(asset.sinfs, is_video=asset.is_video, include_subtitles=True)
        _log.info(
            'classic: derived %d track key(s) (%s)',
            len(keys_by_track),
            ', '.join(sorted(keys_by_track.keys())),
        )
        dispatch_meta = extract_dispatch_metadata(doc, adam_id)
        if dispatch_meta is None and asset.metadata:
            meta = asset.metadata
            dur = meta.get('duration')
            sr = meta.get('sampleRate')
            rel = str(meta.get('releaseDate') or '')
            dispatch_meta = CatalogTrack(
                adam_id=str(meta.get('itemId') or adam_id),
                title=str(meta.get('itemName') or ''),
                artist=str(meta.get('artistName') or ''),
                album=str(meta.get('playlistName') or ''),
                album_artist=str(meta.get('artistName') or ''),
                genre=str(meta.get('genre') or ''),
                release_date=rel,
                duration_ms=int(dur) if isinstance(dur, int) and dur > 0 else None,
                sample_rate=int(sr) if isinstance(sr, int) and sr > 0 else None,
                artwork_url=asset.artwork_url,
                kind=asset.kind or link.kind,
            )
        resolved_track = track_meta
        if resolved_track is None and (embed_metadata or embed_artwork):
            resolved_track = self._resolve_song_meta(ctx, link, adam_id)
        merged_track = _merge_catalog_tracks(resolved_track, dispatch_meta)
        media_meta, meta_info = self._prepare_media_metadata(
            ctx,
            merged_track,
            link=link,
            adam_id=adam_id,
            embed_metadata=embed_metadata,
            embed_artwork=embed_artwork,
            artwork_size=artwork_size,
            fetch_lyrics=fetch_lyrics and not asset.is_video,
        )
        path, classic_info = download_and_decrypt_classic(
            traced_http,
            asset,
            keys_by_track,
            target,
            headers=cdn_headers,
            overwrite=overwrite,
            metadata=media_meta,
            faststart=faststart,
        )
        out_bytes = path.stat().st_size
        _log.info('done: wrote %s (%s, %d bytes)', path, format_bytes(out_bytes), out_bytes)
        return {
            'source': ctx['normalized_source'],
            'protocol': 'classic',
            'link': link.to_dict(),
            'quality': quality,
            'video_quality': video_quality,
            'variant': asset.flavor or 'classic',
            'key_uri': 'classic:sinf2',
            'key_uris': [f'classic:sinf2:{name}' for name in sorted(keys_by_track.keys())],
            'classic': {
                'asset': asset_desc,
                'tracks_decrypted': classic_info['tracks_decrypted'],
                'boxes_patched': classic_info['boxes_patched'],
                'chunk_verification': classic_info['chunk_verification'],
            },
            'output': str(path),
            'bytes': out_bytes,
            'metadata_applied': bool(meta_info['metadata_applied'] or classic_info['metadata_applied']),
            'artwork_embedded': meta_info['artwork_embedded'],
            'lyrics_status': meta_info['lyrics_status'],
            'faststart': bool(classic_info['faststart']),
            'concurrency': concurrency,
            'relogged_in': bool(ctx.get('relogged_in', False)),
            'precheck': ctx.get('precheck'),
            'verification': {
                'ok': bool(classic_info['chunk_verification']['ok']) if classic_info['chunk_verification'] else True,
                'warnings': list((classic_info['chunk_verification'] or {}).get('warnings', ())),
                'actual': {'bytes': out_bytes, 'tracks_decrypted': classic_info['tracks_decrypted']},
            },
            'control_requests': ctx['control_requests'],
            'media_request_count': ctx['stats']['media_request_count'],
            'fps_cert': ctx.get('fps_cert_info'),
        }

    def _execute_single_track(
        self,
        ctx: dict,
        *,
        link: StoreLink,
        adam_id: str,
        quality: str,
        target: Path,
        spck: bytes | None = None,
        seed: int | None = None,
        overwrite: bool = False,
        track_meta: CatalogTrack | None = None,
        embed_metadata: bool = True,
        embed_artwork: bool = True,
        artwork_size: int = DEFAULT_ARTWORK_SIZE,
        fetch_lyrics: bool = True,
        faststart: bool = True,
        concurrency: int = DEFAULT_CONCURRENCY,
        video_quality: str = 'best',
    ) -> dict:
        normalized_source = ctx['normalized_source']
        store_profile = ctx['store_profile']
        traced_http = ctx['traced_http']
        client = ctx['client']
        target.parent.mkdir(parents=True, exist_ok=True)

        while True:
            session = ctx['session']
            if normalized_source == 'subplayback':
                cdn_headers = {'User-Agent': session.user_agent or self.user_agent}
                cookies_list = getattr(getattr(session, 'cookies', None), 'cookies', ()) or ()
                cookie_hdr = '; '.join(f'{c.name}={c.value}' for c in cookies_list)
                if cookie_hdr:
                    cdn_headers['Cookie'] = cookie_hdr

                try:
                    doc = dispatch_document(client, session, store_profile, adam_id)
                except (PlaylistError, FpsError) as exc:
                    failure_info = classify_session_failure(error=exc)
                    if failure_info is not None:
                        if self._handle_session_expired(ctx, failure_info, source_error=exc):
                            continue
                    raise
                hls_url = dispatch_hls_playlist_url(doc)
                classic_assets = dispatch_classic_assets(doc)
                if classic_assets and (link.kind in ('music-video', 'music-videos') or not hls_url):
                    return self._execute_classic_track(
                        ctx,
                        link=link,
                        adam_id=adam_id,
                        doc=doc,
                        classic_assets=classic_assets,
                        quality=quality,
                        video_quality=video_quality,
                        target=target,
                        cdn_headers=cdn_headers,
                        overwrite=overwrite,
                        track_meta=track_meta,
                        embed_metadata=embed_metadata,
                        embed_artwork=embed_artwork,
                        artwork_size=artwork_size,
                        fetch_lyrics=fetch_lyrics,
                        faststart=faststart,
                        concurrency=concurrency,
                    )
                certificate, cert_info = self._ensure_run_certificate(ctx)
                try:
                    master_url = dispatch_playlist_url(doc)
                except PlaylistError as error:
                    failure_info = classify_session_failure(doc=doc)
                    if failure_info is not None:
                        if self._handle_session_expired(ctx, failure_info, source_error=error):
                            continue
                    hint = service_error_hint(doc.get('errorCode'), doc.get('failureType'), doc.get('status'))
                    if hint:
                        raise PlaylistError(f'{error.args[0]} — {hint}', **error.detail) from error
                    raise
                disp_ckc = dispatch_content_key(doc)
                track_title = _extract_track_title(doc)
                _log.info(
                    'dispatch: id=%s%s%s',
                    adam_id,
                    f' track={track_title!r}' if track_title else '',
                    ' (inline CKC)' if disp_ckc else '',
                )
                variant, variant_url = select_variant(traced_http, master_url, quality, headers=cdn_headers)
                _log.info(
                    'master: selected %s (%s, %d kbps)',
                    quality,
                    variant.audio or variant.codecs,
                    int(variant.bandwidth // 1000),
                )
                media, media_info = _fetch_media_with_info(traced_http, variant_url, headers=cdn_headers)

                unique_uris: list[str] = []
                for part in (getattr(media, 'parts', ()) or ()):
                    if part.key and part.key.uri and part.key.uri not in unique_uris:
                        unique_uris.append(part.key.uri)
                if not unique_uris and media.key and media.key.uri:
                    unique_uris.append(media.key.uri)
                if not unique_uris:
                    raise ConfigError('media playlist has no key URI')
                part_count = len(getattr(media, 'parts', ()) or media.segments)
                _log.info(
                    'media: %d segments%s, %d key(s)',
                    part_count,
                    ' (+init)' if media.map_uri else '',
                    len(unique_uris),
                )

                effective_guid = getattr(store_profile, 'guid', None) or session.guid or store_profile.store_id
                keys_by_uri = {}
                relogin_retry = False
                for uri in unique_uris:
                    try:
                        keys_by_uri[uri] = request_ckc(
                            client, session, uri, adam_id, certificate, effective_guid,
                            spck=spck, seed=seed,
                            ckc=disp_ckc if (disp_ckc and len(unique_uris) == 1) else None,
                        )
                    except FpsError as exc:
                        failure_info = classify_session_failure(error=exc)
                        if failure_info is not None:
                            if self._handle_session_expired(ctx, failure_info, source_error=exc):
                                relogin_retry = True
                                break
                        raise
                if relogin_retry:
                    continue
                _log.info(
                    'ckc: acquired %d content key(s)%s',
                    len(keys_by_uri),
                    ' (inline)' if (disp_ckc and len(unique_uris) == 1) else '',
                )
                primary = keys_by_uri[unique_uris[-1]]
                dispatch_meta = extract_dispatch_metadata(doc, adam_id)
                resolved_track = track_meta
                if resolved_track is None and (embed_metadata or embed_artwork):
                    resolved_track = self._resolve_song_meta(ctx, link, adam_id)
                merged_track = _merge_catalog_tracks(resolved_track, dispatch_meta)
                media_meta, meta_info = self._prepare_media_metadata(
                    ctx,
                    merged_track,
                    link=link,
                    adam_id=adam_id,
                    embed_metadata=embed_metadata,
                    embed_artwork=embed_artwork,
                    artwork_size=artwork_size,
                    fetch_lyrics=fetch_lyrics,
                )
                with segment_progress_context(part_count):
                    path = download_and_decrypt_segments(
                        traced_http, media, primary.key, primary.iv, variant_url, target,
                        headers=cdn_headers, keys_by_uri=keys_by_uri, overwrite=overwrite,
                        metadata=media_meta, faststart=faststart, concurrency=concurrency,
                    )
                out_bytes = path.stat().st_size
                dispatch_vmeta = extract_dispatch_verification_meta(doc)
                declared_dur = (merged_track.duration_ms if merged_track else None) or dispatch_vmeta.get('duration_ms')
                declared_sr = (merged_track.sample_rate if merged_track else None) or dispatch_vmeta.get('sample_rate')
                variant_sr = getattr(variant, 'sample_rate', 0) or None
                verification = verify_downloaded_artifact(
                    path,
                    declared_duration_ms=declared_dur,
                    playlist_duration_ms=media_info.get('playlist_duration_ms'),
                    declared_sample_rate=declared_sr,
                    variant_sample_rate=variant_sr,
                    declared_file_size=dispatch_vmeta.get('asset_file_size'),
                    expected_stream_bytes=media_info.get('expected_ranged_bytes'),
                    chunks_info=dispatch_vmeta.get('chunks'),
                    is_hls_stream=True,
                )
                for warn in verification['warnings']:
                    _log.warning('verify: %s', warn)
                if verification['ok'] and (verification['actual'].get('duration_ms') or verification['actual'].get('sample_rate')):
                    _log.info(
                        'verify: ok (duration=%s, sample_rate=%s, bytes=%d)',
                        f"{verification['actual']['duration_ms'] / 1000.0:.2f}s" if verification['actual'].get('duration_ms') else '-',
                        verification['actual'].get('sample_rate') or '-',
                        out_bytes,
                    )
                _log.info('done: wrote %s (%s, %d bytes)', path, format_bytes(out_bytes), out_bytes)
                return {
                    'source': normalized_source,
                    'link': link.to_dict(),
                    'quality': quality,
                    'variant': variant.uri,
                    'key_uri': primary.key_uri,
                    'key_uris': list(keys_by_uri.keys()),
                    'output': str(path),
                    'bytes': out_bytes,
                    'metadata_applied': meta_info['metadata_applied'],
                    'artwork_embedded': meta_info['artwork_embedded'],
                    'lyrics_status': meta_info['lyrics_status'],
                    'faststart': bool(faststart),
                    'concurrency': concurrency,
                    'relogged_in': bool(ctx.get('relogged_in', False)),
                    'precheck': ctx.get('precheck'),
                    'verification': verification,
                    'control_requests': ctx['control_requests'],
                    'media_request_count': ctx['stats']['media_request_count'],
                    'fps_cert': cert_info,
                }

            certificate, cert_info = self._ensure_run_certificate(ctx)
            try:
                developer_token = ctx.get('developer_token') or request_developer_token(
                    client, session, _LoggingHttpProxy(self.http),
                )
                ctx['developer_token'] = developer_token
                media_token = request_media_user_token(client, session, developer_token, self.clock.now())
                ctx['media_user_token'] = media_token
                _log.info('dispatch: developer/media tokens acquired (id=%s)', adam_id)
                master_url = request_master_playlist(
                    traced_http, developer_token, media_token, adam_id, self.user_agent,
                )
            except (FpsError, PlaylistError) as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None:
                    if self._handle_session_expired(ctx, failure_info, source_error=exc):
                        continue
                raise
            variant, variant_url = select_variant(traced_http, master_url, quality)
            _log.info(
                'master: selected %s (%s, %d kbps)',
                quality,
                variant.audio or variant.codecs,
                int(variant.bandwidth // 1000),
            )
            media, media_info = _fetch_media_with_info(traced_http, variant_url)
            if media.key is None:
                raise ConfigError('media playlist has no key URI')
            part_count = len(getattr(media, 'parts', ()) or media.segments)
            _log.info(
                'media: %d segments%s, 1 key(s)',
                part_count,
                ' (+init)' if media.map_uri else '',
            )
            try:
                material = request_ckc(
                    client, session, media.key.uri, adam_id, certificate, store_profile.store_id,
                    spck=spck, seed=seed,
                )
            except FpsError as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None:
                    if self._handle_session_expired(ctx, failure_info, source_error=exc):
                        continue
                raise
            _log.info('ckc: acquired 1 content key(s)')
            resolved_track = track_meta
            if resolved_track is None and (embed_metadata or embed_artwork):
                resolved_track = self._resolve_song_meta(ctx, link, adam_id)
            media_meta, meta_info = self._prepare_media_metadata(
                ctx,
                resolved_track,
                link=link,
                adam_id=adam_id,
                embed_metadata=embed_metadata,
                embed_artwork=embed_artwork,
                artwork_size=artwork_size,
                fetch_lyrics=fetch_lyrics,
            )
            with segment_progress_context(part_count):
                path = download_and_decrypt_segments(
                    traced_http, media, material.key, material.iv,
                    variant_url, target, overwrite=overwrite,
                    metadata=media_meta, faststart=faststart, concurrency=concurrency,
                )
            out_bytes = path.stat().st_size
            declared_dur = resolved_track.duration_ms if resolved_track else None
            declared_sr = resolved_track.sample_rate if resolved_track else None
            variant_sr = getattr(variant, 'sample_rate', 0) or None
            verification = verify_downloaded_artifact(
                path,
                declared_duration_ms=declared_dur,
                playlist_duration_ms=media_info.get('playlist_duration_ms'),
                declared_sample_rate=declared_sr,
                variant_sample_rate=variant_sr,
                expected_stream_bytes=media_info.get('expected_ranged_bytes'),
                is_hls_stream=True,
            )
            for warn in verification['warnings']:
                _log.warning('verify: %s', warn)
            if verification['ok'] and (verification['actual'].get('duration_ms') or verification['actual'].get('sample_rate')):
                _log.info(
                    'verify: ok (duration=%s, sample_rate=%s, bytes=%d)',
                    f"{verification['actual']['duration_ms'] / 1000.0:.2f}s" if verification['actual'].get('duration_ms') else '-',
                    verification['actual'].get('sample_rate') or '-',
                    out_bytes,
                )
            _log.info('done: wrote %s (%s, %d bytes)', path, format_bytes(out_bytes), out_bytes)
            return {
                'source': normalized_source,
                'link': link.to_dict(),
                'quality': quality,
                'variant': variant.uri,
                'key_uri': material.key_uri,
                'key_uris': [material.key_uri],
                'output': str(path),
                'bytes': out_bytes,
                'metadata_applied': meta_info['metadata_applied'],
                'artwork_embedded': meta_info['artwork_embedded'],
                'lyrics_status': meta_info['lyrics_status'],
                'faststart': bool(faststart),
                'concurrency': concurrency,
                'relogged_in': bool(ctx.get('relogged_in', False)),
                'precheck': ctx.get('precheck'),
                'verification': verification,
                'control_requests': ctx['control_requests'],
                'media_request_count': ctx['stats']['media_request_count'],
                'fps_cert': cert_info,
            }

    def run(self, url: str, quality: str = 'alac', out: str | None = None, *,
            spck: bytes | None = None, seed: int | None = None,
            store_state=None, source: str = 'subplayback',
            session_path=None, cert_path=None,
            tracks: str | None = None, overwrite: bool = False,
            name_template: str | None = None,
            embed_metadata: bool = True, embed_artwork: bool = True,
            artwork_size: int = DEFAULT_ARTWORK_SIZE,
            fetch_lyrics: bool = True, media_user_token: str | None = None,
            faststart: bool = True,
            concurrency: int = DEFAULT_CONCURRENCY,
            relogin: bool = False, email: str | None = None,
            password_file=None, password_provider=None,
            two_factor=None, verification=None,
            use_pet: bool | None = None, login_platform: str | None = None,
            skip_precheck: bool = False,
            lease: bool = False,
            video_quality: str = 'best') -> dict:
        """Resolve, download, decrypt, and tag a single track or collection URL."""
        quality = validate_quality(quality)
        video_quality = validate_video_quality(video_quality)
        concurrency = validate_concurrency(concurrency)
        if name_template is not None:
            validate_name_template(name_template)
        effective_template = DEFAULT_NAME_TEMPLATE if name_template is None else name_template
        ctx = self._prepare_run_context(
            store_state=store_state, source=source,
            session_path=session_path, cert_path=cert_path,
            relogin=relogin, email=email,
            password_file=password_file, password_provider=password_provider,
            two_factor=two_factor, verification=verification,
            use_pet=use_pet, login_platform=login_platform,
            skip_precheck=skip_precheck,
            lease=lease,
        )
        self._run_subscription_precheck(ctx)
        if media_user_token:
            ctx['media_user_token'] = media_user_token
            ctx['media_user_token_source'] = 'explicit'
        link = parse_link(url)
        if link.kind == 'artist':
            raise LinkError(
                'artist links are not directly downloadable; provide an album, playlist, or song link',
                kind=link.kind,
                id=link.resource_id,
            )

        if _is_collection_link(link):
            if tracks is not None:
                parse_track_selection(tracks)
            out_dir = _resolve_batch_output_dir(out)
            _log.info(
                'link: kind=%s id=%s quality=%s source=%s (collection)',
                link.kind,
                link.resource_id,
                quality,
                ctx['normalized_source'],
            )
            _, cert_info = self._ensure_run_certificate(ctx)
            collection = self._resolve_catalog(ctx, link)
            selected = select_tracks(collection.tracks, tracks)
            _log.info(
                'catalog: %s %s (%s) -> %d/%d tracks via %s',
                collection.kind,
                collection.resource_id,
                collection.title or 'untitled',
                len(selected),
                len(collection.tracks),
                collection.source,
            )
            succeeded: list[dict] = []
            failed: list[dict] = []
            used_names: set[str] = set()
            lease_summary = None
            try:
                if selected:
                    self._start_lease(ctx)
                for pos, track in enumerate(selected, 1):
                    self._renew_lease_if_needed(ctx)
                    target = _unique_batch_target(out_dir, track, effective_template, used_names)
                    _log.info(
                        'track %d/%d: id=%s%s -> %s',
                        pos,
                        len(selected),
                        track.adam_id,
                        f' title={track.title!r}' if track.title else '',
                        target,
                    )
                    track_link = StoreLink(
                        kind='music-video' if track.kind in ('music-video', 'music-videos') else 'song',
                        resource_id=track.adam_id,
                        storefront=collection.storefront,
                        url=link.url,
                        track_id=track.adam_id,
                    )
                    try:
                        result = self._execute_single_track(
                            ctx, link=track_link, adam_id=track.adam_id,
                            quality=quality, target=target, spck=spck, seed=seed,
                            overwrite=overwrite, track_meta=track,
                            embed_metadata=embed_metadata, embed_artwork=embed_artwork,
                            artwork_size=artwork_size, fetch_lyrics=fetch_lyrics,
                            faststart=faststart,
                            concurrency=concurrency,
                            video_quality=video_quality,
                        )
                        succeeded.append({
                            'index': pos,
                            'adam_id': track.adam_id,
                            'title': track.title,
                            'output': result['output'],
                            'bytes': result['bytes'],
                            'variant': result['variant'],
                            'key_uri': result['key_uri'],
                            'metadata_applied': result['metadata_applied'],
                            'artwork_embedded': result['artwork_embedded'],
                            'lyrics_status': result['lyrics_status'],
                            'faststart': result['faststart'],
                        })
                    except Exception as exc:
                        _log.error(
                            'track %d/%d failed (id=%s): %s',
                            pos,
                            len(selected),
                            track.adam_id,
                            exc,
                        )
                        failed.append({
                            'index': pos,
                            'adam_id': track.adam_id,
                            'title': track.title,
                            'output': str(target),
                            'error_type': type(exc).__name__,
                            'error': str(exc),
                        })
            finally:
                lease_summary = self._stop_lease(ctx)
            _log.info(
                'batch done: %d/%d succeeded, %d failed (dir=%s)',
                len(succeeded),
                len(selected),
                len(failed),
                out_dir,
            )
            return {
                'mode': 'batch',
                'source': ctx['normalized_source'],
                'link': link.to_dict(),
                'collection': {
                    **collection.to_dict(),
                    'selected_tracks': len(selected),
                },
                'quality': quality,
                'name_template': effective_template,
                'output_dir': str(out_dir),
                'total': len(selected),
                'succeeded_count': len(succeeded),
                'failed_count': len(failed),
                'succeeded': succeeded,
                'failed': failed,
                'concurrency': concurrency,
                'relogged_in': bool(ctx.get('relogged_in', False)),
                'precheck': ctx.get('precheck'),
                'lease': lease_summary,
                'control_requests': ctx['control_requests'],
                'media_request_count': ctx['stats']['media_request_count'],
                'fps_cert': cert_info,
            }

        adam_id = link.track_id or link.resource_id
        if tracks is not None:
            select_tracks([adam_id], tracks)
        _log.info(
            'link: kind=%s id=%s quality=%s source=%s',
            link.kind,
            adam_id,
            quality,
            ctx['normalized_source'],
        )
        single_meta: CatalogTrack | None = None
        out_is_dir = _is_directory_output(out)
        if out_is_dir or (out is None and name_template is not None):
            single_meta = self._resolve_song_meta(ctx, link, adam_id)
        target = _resolve_single_output(
            out, adam_id, link.kind,
            track=single_meta,
            name_template=effective_template if (out_is_dir or name_template is not None) else None,
        )
        lease_summary = None
        try:
            self._start_lease(ctx)
            result = self._execute_single_track(
                ctx, link=link, adam_id=adam_id, quality=quality,
                target=target, spck=spck, seed=seed, overwrite=overwrite,
                track_meta=single_meta,
                embed_metadata=embed_metadata, embed_artwork=embed_artwork,
                artwork_size=artwork_size, fetch_lyrics=fetch_lyrics,
                faststart=faststart,
                concurrency=concurrency,
                video_quality=video_quality,
            )
        finally:
            lease_summary = self._stop_lease(ctx)
        if isinstance(result, dict):
            result['lease'] = lease_summary
        return result

    def run_batch(self, urls: list[str] | tuple[str, ...], quality: str = 'alac',
                  out: str | None = None, *, spck: bytes | None = None,
                  seed: int | None = None, store_state=None,
                  source: str = 'subplayback', session_path=None,
                  cert_path=None, tracks: str | None = None,
                  overwrite: bool = False, name_template: str | None = None,
                  embed_metadata: bool = True, embed_artwork: bool = True,
                  artwork_size: int = DEFAULT_ARTWORK_SIZE,
                  fetch_lyrics: bool = True, media_user_token: str | None = None,
                  faststart: bool = True,
                  concurrency: int = DEFAULT_CONCURRENCY,
                  relogin: bool = False, email: str | None = None,
                  password_file=None, password_provider=None,
                  two_factor=None, verification=None,
                  use_pet: bool | None = None, login_platform: str | None = None,
                  skip_precheck: bool = False,
                  lease: bool = False,
                  video_quality: str = 'best') -> dict:
        """Process multiple media URLs sequentially under shared session/lease state and return a summary."""
        quality = validate_quality(quality)
        video_quality = validate_video_quality(video_quality)
        concurrency = validate_concurrency(concurrency)
        if name_template is not None:
            validate_name_template(name_template)
        effective_template = DEFAULT_NAME_TEMPLATE if name_template is None else name_template
        url_list = [u.strip() for u in (urls or ()) if isinstance(u, str) and u.strip()]
        if not url_list:
            raise ConfigError('at least one URL is required for batch run')
        if tracks is not None:
            parse_track_selection(tracks)
        out_dir = _resolve_batch_output_dir(out)
        ctx = self._prepare_run_context(
            store_state=store_state, source=source,
            session_path=session_path, cert_path=cert_path,
            relogin=relogin, email=email,
            password_file=password_file, password_provider=password_provider,
            two_factor=two_factor, verification=verification,
            use_pet=use_pet, login_platform=login_platform,
            skip_precheck=skip_precheck,
            lease=lease,
        )
        self._run_subscription_precheck(ctx)
        if media_user_token:
            ctx['media_user_token'] = media_user_token
            ctx['media_user_token_source'] = 'explicit'
        _, cert_info = self._ensure_run_certificate(ctx)

        succeeded: list[dict] = []
        failed: list[dict] = []
        collections: list[dict] = []
        queue: list[tuple[StoreLink, str, CatalogTrack | None, str]] = []

        for raw_url in url_list:
            try:
                link = parse_link(raw_url)
            except Exception as exc:
                _log.error('batch input invalid (%s): %s', sanitize_url(raw_url), exc)
                failed.append({
                    'url': raw_url,
                    'adam_id': None,
                    'title': '',
                    'error_type': type(exc).__name__,
                    'error': str(exc),
                })
                continue
            if link.kind == 'artist':
                err_msg = 'artist links are not directly downloadable; provide an album, playlist, or song link'
                _log.error('batch input unsupported (%s): %s', link.resource_id, err_msg)
                failed.append({
                    'url': link.url,
                    'adam_id': link.resource_id,
                    'title': '',
                    'error_type': 'LinkError',
                    'error': err_msg,
                })
                continue
            if _is_collection_link(link):
                try:
                    collection = self._resolve_catalog(ctx, link)
                    selected = select_tracks(collection.tracks, tracks)
                except Exception as exc:
                    _log.error('catalog resolution failed (%s %s): %s', link.kind, link.resource_id, exc)
                    failed.append({
                        'url': link.url,
                        'adam_id': link.resource_id,
                        'title': '',
                        'error_type': type(exc).__name__,
                        'error': str(exc),
                    })
                    continue
                collections.append({
                    **collection.to_dict(),
                    'selected_tracks': len(selected),
                })
                _log.info(
                    'catalog: %s %s (%s) -> %d/%d tracks via %s',
                    collection.kind,
                    collection.resource_id,
                    collection.title or 'untitled',
                    len(selected),
                    len(collection.tracks),
                    collection.source,
                )
                for track in selected:
                    track_link = StoreLink(
                        kind='music-video' if track.kind in ('music-video', 'music-videos') else 'song',
                        resource_id=track.adam_id,
                        storefront=collection.storefront,
                        url=link.url,
                        track_id=track.adam_id,
                    )
                    queue.append((track_link, track.adam_id, track, track.kind))
            else:
                adam_id = link.track_id or link.resource_id
                single_meta = self._resolve_song_meta(ctx, link, adam_id)
                queue.append((link, adam_id, single_meta, link.kind))

        total_items = len(queue) + len(failed)
        used_names: set[str] = set()
        lease_summary = None
        try:
            if queue:
                self._start_lease(ctx)
            for pos, (track_link, adam_id, track_meta, kind) in enumerate(queue, 1):
                self._renew_lease_if_needed(ctx)
                title = track_meta.title if track_meta is not None else ''
                naming_track = track_meta if track_meta is not None else CatalogTrack(adam_id=adam_id, kind=kind)
                target = _unique_batch_target(out_dir, naming_track, effective_template, used_names)
                _log.info(
                    'track %d/%d: id=%s%s -> %s',
                    pos,
                    len(queue),
                    adam_id,
                    f' title={title!r}' if title else '',
                    target,
                )
                try:
                    result = self._execute_single_track(
                        ctx, link=track_link, adam_id=adam_id,
                        quality=quality, target=target, spck=spck, seed=seed,
                        overwrite=overwrite, track_meta=track_meta,
                        embed_metadata=embed_metadata, embed_artwork=embed_artwork,
                        artwork_size=artwork_size, fetch_lyrics=fetch_lyrics,
                        faststart=faststart,
                        concurrency=concurrency,
                        video_quality=video_quality,
                    )
                    succeeded.append({
                        'index': pos,
                        'url': track_link.url,
                        'adam_id': adam_id,
                        'title': title,
                        'output': result['output'],
                        'bytes': result['bytes'],
                        'variant': result['variant'],
                        'key_uri': result['key_uri'],
                        'metadata_applied': result['metadata_applied'],
                        'artwork_embedded': result['artwork_embedded'],
                        'lyrics_status': result['lyrics_status'],
                        'faststart': result['faststart'],
                    })
                except Exception as exc:
                    _log.error('track %d/%d failed (id=%s): %s', pos, len(queue), adam_id, exc)
                    failed.append({
                        'index': pos,
                        'url': track_link.url,
                        'adam_id': adam_id,
                        'title': title,
                        'output': str(target),
                        'error_type': type(exc).__name__,
                        'error': str(exc),
                    })
        finally:
            lease_summary = self._stop_lease(ctx)

        _log.info(
            'batch done: %d/%d succeeded, %d failed (dir=%s)',
            len(succeeded),
            total_items,
            len(failed),
            out_dir,
        )
        return {
            'mode': 'batch',
            'source': ctx['normalized_source'],
            'inputs': url_list,
            'collections': collections,
            'quality': quality,
            'name_template': effective_template,
            'output_dir': str(out_dir),
            'total': total_items,
            'succeeded_count': len(succeeded),
            'failed_count': len(failed),
            'succeeded': succeeded,
            'failed': failed,
            'concurrency': concurrency,
            'relogged_in': bool(ctx.get('relogged_in', False)),
            'precheck': ctx.get('precheck'),
            'lease': lease_summary,
            'control_requests': ctx['control_requests'],
            'media_request_count': ctx['stats']['media_request_count'],
            'fps_cert': cert_info,
        }


def _is_collection_link(link: StoreLink) -> bool:
    return (link.kind == 'album' and link.track_id is None) or link.kind == 'playlist'


def _merge_catalog_tracks(primary: CatalogTrack | None, fallback: CatalogTrack | None) -> CatalogTrack | None:
    if primary is None:
        return fallback
    if fallback is None:
        return primary
    return CatalogTrack(
        adam_id=primary.adam_id or fallback.adam_id,
        title=primary.title or fallback.title,
        track_number=primary.track_number if primary.track_number is not None else fallback.track_number,
        disc_number=primary.disc_number if primary.disc_number is not None else fallback.disc_number,
        kind=primary.kind or fallback.kind,
        artist=primary.artist or fallback.artist,
        album=primary.album or fallback.album,
        album_artist=primary.album_artist or fallback.album_artist,
        release_date=primary.release_date or fallback.release_date,
        genre=primary.genre or fallback.genre,
        composer=primary.composer or fallback.composer,
        track_total=primary.track_total if primary.track_total is not None else fallback.track_total,
        disc_total=primary.disc_total if primary.disc_total is not None else fallback.disc_total,
        artwork_url=primary.artwork_url or fallback.artwork_url,
        artwork_width=primary.artwork_width or fallback.artwork_width,
        artwork_height=primary.artwork_height or fallback.artwork_height,
        has_lyrics=primary.has_lyrics or fallback.has_lyrics,
        isrc=primary.isrc or fallback.isrc,
        duration_ms=primary.duration_ms if primary.duration_ms is not None else fallback.duration_ms,
        sample_rate=primary.sample_rate if primary.sample_rate is not None else fallback.sample_rate,
        bit_rate=primary.bit_rate if primary.bit_rate is not None else fallback.bit_rate,
    )


def _is_directory_output(out: str | None) -> bool:
    if out is None:
        return False
    raw = str(out)
    path = Path(raw).expanduser()
    return raw.endswith(('/', '\\')) or path.is_dir()


def _track_filename(
    adam_id: str,
    kind: str = 'songs',
    *,
    track: CatalogTrack | None = None,
    name_template: str | None = None,
) -> str:
    ext = '.mp4' if kind in ('music-video', 'music-videos') else '.m4a'
    if name_template is not None:
        target_track = track if track is not None else CatalogTrack(adam_id=adam_id, kind=kind)
        return format_track_filename(target_track, template=name_template, ext=ext)
    return f'{adam_id}{ext}'


def _unique_batch_target(
    out_dir: Path,
    track: CatalogTrack,
    name_template: str,
    used_names: set[str],
) -> Path:
    name = _track_filename(track.adam_id, track.kind, track=track, name_template=name_template)
    key = name.lower()
    if key in used_names:
        stem, dot, ext = name.rpartition('.')
        if dot:
            name = f'{stem} ({track.adam_id}).{ext}'
        else:
            name = f'{name} ({track.adam_id})'
        key = name.lower()
    used_names.add(key)
    return out_dir / name


def _resolve_single_output(
    out: str | None,
    adam_id: str,
    kind: str,
    *,
    track: CatalogTrack | None = None,
    name_template: str | None = None,
) -> Path:
    if out is None:
        if name_template is not None:
            return Path(_track_filename(adam_id, kind, track=track, name_template=name_template))
        return Path('out.mp4')
    raw = str(out)
    path = Path(raw).expanduser()
    if raw.endswith(('/', '\\')) or path.is_dir():
        path.mkdir(parents=True, exist_ok=True)
        return path / _track_filename(adam_id, kind, track=track, name_template=name_template)
    return path


def _resolve_batch_output_dir(out: str | None) -> Path:
    target = Path('out') if out is None else Path(out).expanduser()
    if target.exists() and not target.is_dir():
        raise ConfigError(
            'output path for album/playlist/batch download must be a directory',
            path=str(target),
        )
    target.mkdir(parents=True, exist_ok=True)
    return target

def _json_safe(value):
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode('ascii')
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    return value


def _parse_legacy_session(value: str):
    stripped = value.lstrip('\ufeff').strip()
    if not stripped:
        return value
    candidates: list[bytes] = []
    if stripped.startswith('<?xml') or stripped.startswith('<plist'):
        candidates.append(stripped.encode('utf-8'))
    if value.startswith('bplist'):
        try:
            candidates.append(value.encode('latin-1'))
        except UnicodeEncodeError:
            pass
    compact = ''.join(stripped.split())
    try:
        decoded = base64.b64decode(compact, validate=True)
        if decoded:
            candidates.append(decoded)
    except (ValueError, binascii.Error):
        pass
    for raw in candidates:
        try:
            parsed = plistlib.loads(raw)
        except Exception:
            continue
        return _json_safe(parsed)
    return value


def _normalize_run_source(source: str) -> str:
    if source in ('subplayback', 'subplayback-dispatch'):
        return 'subplayback'
    if source == 'enhanced-hls':
        return 'enhanced-hls'
    raise ConfigError('unknown playback source: ' + str(source))


def _validate_der_certificate(data: bytes) -> None:
    if not data:
        raise ValueError('certificate payload is empty')
    offset = 0
    total = len(data)
    count = 0
    while offset < total:
        if offset + 2 > total or data[offset] != 0x30:
            raise ValueError(f'missing ASN.1 DER SEQUENCE tag (0x30) at offset {offset}')
        length_byte = data[offset + 1]
        if length_byte < 0x80:
            header_len = 2
            content_len = length_byte
        elif length_byte == 0x80:
            raise ValueError(f'indefinite-length BER encoding is not valid DER at offset {offset}')
        else:
            num_len_bytes = length_byte & 0x7F
            if num_len_bytes > 4 or offset + 2 + num_len_bytes > total:
                raise ValueError(f'truncated DER length header at offset {offset}')
            content_len = int.from_bytes(data[offset + 2:offset + 2 + num_len_bytes], 'big')
            header_len = 2 + num_len_bytes
        if content_len <= 0 or offset + header_len + content_len > total:
            raise ValueError(
                f'DER length mismatch at offset {offset} (needs {offset + header_len + content_len} bytes, got {total})'
            )
        offset += header_len + content_len
        count += 1
    if count == 0:
        raise ValueError('certificate payload contained no DER structures')


def _write_bytes_atomic(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f'.{target.name}.',
        suffix='.part',
        dir=str(target.parent),
    )
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _resolve_fps_certificate(
    runtime: 'Runtime',
    cert_path=None,
    *,
    http=None,
) -> tuple[bytes, dict]:
    if cert_path is not None:
        path = Path(cert_path).expanduser()
        if not path.exists():
            raise ConfigError(
                f'FPS certificate file not found at {path}. '
                'Pass a valid DER file via --cert <path>, or omit --cert to auto-fetch and cache it.'
            )
        return path.read_bytes(), {'source': 'explicit', 'path': str(path)}

    cache_path = runtime.state_dir / 'fps_cert.der'
    if cache_path.is_file():
        cached = cache_path.read_bytes()
        if cached:
            return cached, {'source': 'cache', 'path': str(cache_path)}

    http_call = http or runtime._http_callable()
    headers = {'User-Agent': runtime.user_agent} if getattr(runtime, 'user_agent', None) else None
    # Static CDN responses (e.g. s.mzstatic.com) may carry a cached Date header
    # that lags real time by hours; never let it skew the auth/OTP clock.
    clock = getattr(runtime, 'clock', None)
    saved_offset = getattr(clock, 'offset', None)
    try:
        fetched = fetch_fps_certificate(http_call, headers=headers)
    except Exception as error:
        raise FpsError(
            f'failed to auto-fetch FPS certificate from {FPS_CERT_URL}: {error}. '
            f'Place a valid DER certificate manually at {cache_path} or pass --cert <path>.'
        ) from error
    finally:
        if clock is not None and saved_offset is not None and hasattr(clock, 'offset'):
            clock.offset = saved_offset

    try:
        _validate_der_certificate(fetched)
    except ValueError as error:
        raise FpsError(
            f'auto-fetched FPS certificate from {FPS_CERT_URL} is invalid ({error}). '
            f'Place a valid DER certificate manually at {cache_path} or pass --cert <path>.'
        ) from error

    _write_bytes_atomic(cache_path, fetched)
    return fetched, {'source': 'fetched', 'path': str(cache_path)}


def _fps_certificate(runtime: 'Runtime', cert_path=None, *, http=None) -> bytes:
    data, _meta = _resolve_fps_certificate(runtime, cert_path=cert_path, http=http)
    return data