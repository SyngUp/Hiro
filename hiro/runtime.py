from __future__ import annotations

import base64
import binascii
import datetime
import json
import os
import plistlib
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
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
from .media_pipeline import segment_progress_context
from .live import (
    FPS_CERT_URL,
    download_and_decrypt,
    fetch_fps_certificate,
    fetch_media_playlist,
    request_ckc,
    request_developer_token,
    request_master_playlist,
    request_media_user_token,
    resolve_catalog_tracks,
    select_variant,
    storefront_country_code,
)
from .net import DEFAULT_RETRIES, Clock, HttpClient, Response
from .session import session_path_for, write_run_session
from .subplayback import (
    content_key as dispatch_content_key,
    dispatch_document,
    playlist_url as dispatch_playlist_url,
)
from .tokens import scrape_developer_token
from .urls import StoreLink, parse_link, parse_track_selection, select_tracks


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
    meta = item.get('metadata') if isinstance(item.get('metadata'), dict) else {}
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

@dataclass
class Runtime:
    state_dir: Path
    http: object
    clock: object
    user_agent: str
    store_state_dir: Path | None = None
    backend_name: str = 'port'
    _backend: object = field(default=None, repr=False, compare=False)

    @classmethod
    def create(cls, state_dir, http=None, clock=None, user_agent=None, proxy=None,
               cafile=None, insecure=False, store_state=None,
               backend: str = 'port', timeout: float = 30.0,
               retries: int = DEFAULT_RETRIES) -> 'Runtime':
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
        target = self._path(name)
        target.write_text(json.dumps(data, indent=2), encoding='utf-8')
        return target

    def load_json(self, name: str) -> dict:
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
        target = self._path('device.json')
        if not target.exists():
            return None
        return load_profile(target)

    def provision_device(self, username: str, start_url: str | None = None,
                         start_headers: dict | None = None) -> DeviceProfile:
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
        if platform == 'macos':
            return make_store_client(self._http_callable(), profile, sap=sap,
                                     clock=self.clock.now, user_agent=MACOS_USER_AGENT,
                                     protocol='macos-accounts', bag_url=MACOS_BAG_URL)
        return make_store_client(self._http_callable(), profile, sap=sap,
                                 clock=self.clock.now, user_agent=self.user_agent)

    def open_sap(self, client, platform: str = 'android'):
        return open_sap_via_port(self._http_callable(), client, platform)

    def login(self, email: str, password: str, two_factor=None, verification=None, *,
              store_state=None, use_pet: bool | None = None,
              session_out: Path | str | None = None,
              platform: str | None = None) -> dict:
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
        return load_store_session(self._path('store.json'))

    # ---- chain ----
    def _prepare_run_context(self, *, store_state=None, source: str = 'subplayback',
                             session_path=None, cert_path=None) -> dict:
        normalized_source = _normalize_run_source(source)
        store_profile = self._require_store_profile(store_state=store_state)
        control_requests: list[dict] = []
        stats = {'media_request_count': 0}
        base_http = self._http_callable()

        def traced_http(req_url, body, headers, method='POST'):
            response = base_http(req_url, body, headers, method)
            parsed = urlparse(str(req_url))
            req_headers = headers or {}
            has_range = any(k.lower() == 'range' for k in req_headers)
            is_media = has_range or parsed.path.lower().endswith(('.m4s', '.mp4', '.m4a', '.ts'))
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

        session = (
            load_store_session(Path(session_path).expanduser())
            if session_path is not None
            else self.store_session(client)
        )
        if not session.guid and getattr(store_profile, 'guid', None):
            session.guid = store_profile.guid

        self._fps_cert_logged = False
        return {
            'normalized_source': normalized_source,
            'store_profile': store_profile,
            'control_requests': control_requests,
            'stats': stats,
            'traced_http': traced_http,
            'client': client,
            'session': session,
            'cert_path': cert_path,
            'certificate': None,
            'cert_info': None,
            'developer_token': None,
        }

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
            return scrape_developer_token(_LoggingHttpProxy(self.http))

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
            if saved_offset is not None and hasattr(clock, 'offset'):
                clock.offset = saved_offset

    def _execute_single_track(self, ctx: dict, *, link: StoreLink, adam_id: str,
                              quality: str, target: Path, spck: bytes | None = None,
                              seed: int | None = None, overwrite: bool = False) -> dict:
        normalized_source = ctx['normalized_source']
        store_profile = ctx['store_profile']
        traced_http = ctx['traced_http']
        client = ctx['client']
        session = ctx['session']
        certificate, cert_info = self._ensure_run_certificate(ctx)
        target.parent.mkdir(parents=True, exist_ok=True)

        if normalized_source == 'subplayback':
            cdn_headers = {'User-Agent': session.user_agent or self.user_agent}
            cookies_list = getattr(getattr(session, 'cookies', None), 'cookies', ()) or ()
            cookie_hdr = '; '.join(f'{c.name}={c.value}' for c in cookies_list)
            if cookie_hdr:
                cdn_headers['Cookie'] = cookie_hdr

            doc = dispatch_document(client, session, store_profile, adam_id)
            try:
                master_url = dispatch_playlist_url(doc)
            except PlaylistError as error:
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
            media = fetch_media_playlist(traced_http, variant_url, headers=cdn_headers)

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
            for uri in unique_uris:
                keys_by_uri[uri] = request_ckc(
                    client, session, uri, adam_id, certificate, effective_guid,
                    spck=spck, seed=seed,
                    ckc=disp_ckc if (disp_ckc and len(unique_uris) == 1) else None,
                )
            _log.info(
                'ckc: acquired %d content key(s)%s',
                len(keys_by_uri),
                ' (inline)' if (disp_ckc and len(unique_uris) == 1) else '',
            )
            primary = keys_by_uri[unique_uris[-1]]
            with segment_progress_context(part_count):
                path = download_and_decrypt(
                    traced_http, media, primary.key, primary.iv, variant_url, target,
                    headers=cdn_headers, keys_by_uri=keys_by_uri, overwrite=overwrite,
                )
            out_bytes = path.stat().st_size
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
                'control_requests': ctx['control_requests'],
                'media_request_count': ctx['stats']['media_request_count'],
                'fps_cert': cert_info,
            }

        developer_token = ctx.get('developer_token') or request_developer_token(
            client, session, _LoggingHttpProxy(self.http),
        )
        ctx['developer_token'] = developer_token
        media_token = request_media_user_token(client, session, developer_token, self.clock.now())
        _log.info('dispatch: developer/media tokens acquired (id=%s)', adam_id)
        master_url = request_master_playlist(
            traced_http, developer_token, media_token, adam_id, self.user_agent,
        )
        variant, variant_url = select_variant(traced_http, master_url, quality)
        _log.info(
            'master: selected %s (%s, %d kbps)',
            quality,
            variant.audio or variant.codecs,
            int(variant.bandwidth // 1000),
        )
        media = fetch_media_playlist(traced_http, variant_url)
        if media.key is None:
            raise ConfigError('media playlist has no key URI')
        part_count = len(getattr(media, 'parts', ()) or media.segments)
        _log.info(
            'media: %d segments%s, 1 key(s)',
            part_count,
            ' (+init)' if media.map_uri else '',
        )
        material = request_ckc(
            client, session, media.key.uri, adam_id, certificate, store_profile.store_id,
            spck=spck, seed=seed,
        )
        _log.info('ckc: acquired 1 content key(s)')
        with segment_progress_context(part_count):
            path = download_and_decrypt(traced_http, media, material.key, material.iv,
                                        variant_url, target, overwrite=overwrite)
        out_bytes = path.stat().st_size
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
            'control_requests': ctx['control_requests'],
            'media_request_count': ctx['stats']['media_request_count'],
            'fps_cert': cert_info,
        }

    def run(self, url: str, quality: str = 'alac', out: str | None = None, *,
            spck: bytes | None = None, seed: int | None = None,
            store_state=None, source: str = 'subplayback',
            session_path=None, cert_path=None,
            tracks: str | None = None, overwrite: bool = False) -> dict:
        ctx = self._prepare_run_context(
            store_state=store_state, source=source,
            session_path=session_path, cert_path=cert_path,
        )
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
            for pos, track in enumerate(selected, 1):
                target = out_dir / _track_filename(track.adam_id, track.kind)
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
                        overwrite=overwrite,
                    )
                    succeeded.append({
                        'index': pos,
                        'adam_id': track.adam_id,
                        'title': track.title,
                        'output': result['output'],
                        'bytes': result['bytes'],
                        'variant': result['variant'],
                        'key_uri': result['key_uri'],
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
                'output_dir': str(out_dir),
                'total': len(selected),
                'succeeded_count': len(succeeded),
                'failed_count': len(failed),
                'succeeded': succeeded,
                'failed': failed,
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
        target = _resolve_single_output(out, adam_id, link.kind)
        return self._execute_single_track(
            ctx, link=link, adam_id=adam_id, quality=quality,
            target=target, spck=spck, seed=seed, overwrite=overwrite,
        )

    def run_batch(self, urls: list[str] | tuple[str, ...], quality: str = 'alac',
                  out: str | None = None, *, spck: bytes | None = None,
                  seed: int | None = None, store_state=None,
                  source: str = 'subplayback', session_path=None,
                  cert_path=None, tracks: str | None = None,
                  overwrite: bool = False) -> dict:
        url_list = [u.strip() for u in (urls or ()) if isinstance(u, str) and u.strip()]
        if not url_list:
            raise ConfigError('at least one URL is required for batch run')
        if tracks is not None:
            parse_track_selection(tracks)
        out_dir = _resolve_batch_output_dir(out)
        ctx = self._prepare_run_context(
            store_state=store_state, source=source,
            session_path=session_path, cert_path=cert_path,
        )
        _, cert_info = self._ensure_run_certificate(ctx)

        succeeded: list[dict] = []
        failed: list[dict] = []
        collections: list[dict] = []
        queue: list[tuple[StoreLink, str, str, str]] = []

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
                    queue.append((track_link, track.adam_id, track.title, track.kind))
            else:
                adam_id = link.track_id or link.resource_id
                queue.append((link, adam_id, '', link.kind))

        total_items = len(queue) + len(failed)
        for pos, (track_link, adam_id, title, kind) in enumerate(queue, 1):
            target = out_dir / _track_filename(adam_id, kind)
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
                    overwrite=overwrite,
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
            'output_dir': str(out_dir),
            'total': total_items,
            'succeeded_count': len(succeeded),
            'failed_count': len(failed),
            'succeeded': succeeded,
            'failed': failed,
            'control_requests': ctx['control_requests'],
            'media_request_count': ctx['stats']['media_request_count'],
            'fps_cert': cert_info,
        }


def _is_collection_link(link: StoreLink) -> bool:
    return (link.kind == 'album' and link.track_id is None) or link.kind == 'playlist'


def _track_filename(adam_id: str, kind: str = 'songs') -> str:
    ext = '.mp4' if kind in ('music-video', 'music-videos') else '.m4a'
    return f'{adam_id}{ext}'


def _resolve_single_output(out: str | None, adam_id: str, kind: str) -> Path:
    if out is None:
        return Path('out.mp4')
    raw = str(out)
    path = Path(raw).expanduser()
    if raw.endswith(('/', '\\')) or path.is_dir():
        path.mkdir(parents=True, exist_ok=True)
        return path / _track_filename(adam_id, kind)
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
        if saved_offset is not None and hasattr(clock, 'offset'):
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