"""Port backend: the pure-Python re-implementation, wrapped as a backend."""

from __future__ import annotations

import base64
import datetime
import json
from pathlib import Path

from .. import login_flow
from .. import session as session_mod
from ..auth.gsa import AUTOMATIC, SMS, TRUSTED_DEVICE, GrandSlamClient, VerificationOptions  # re-exported
from ..auth.profile import DeviceProfile, provision_store
from ..auth.sap_driver import open_sap_session
from ..auth.store import (  # noqa: F401 - re-exported for the app layer
    DEFAULT_AGENT,
    DEFAULT_STOREFRONT,
    STORE_BAG_URL,
    StoreClient,
    StoreSession,
    describe_profile_kind,
    storefront_from_bag,
    validate_store_profile,
)

MACOS_BAG_URL = (
    'https://bag.itunes.apple.com/'
    'bag.xml?os=OS%20X&osVersion=13.1&deviceClass=Macintosh&product=TestFlight&'
    'productVersion=4.4.0&profile=Accounts&profileVersion=1&format=json'
)
MACOS_USER_AGENT = (
    'MacAppStore/3.0 TestFlight/4.4.0 (Macintosh; OS X 13.1; 22C65) '
    'AppleWebKit/8614.3.7.1.5 AMS/1 (dt:1)'
)
from ..auth_types import AccountSession, DeviceState, StoreSessionInfo
from ..errors import ConfigError
from ..identity import DeviceIdentity, identity_from_username


def _json_safe(value):
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode('ascii')
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _read_json(path: Path) -> dict | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding='utf-8'))


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding='utf-8')


class PortBackend:
    """Implements AuthBackend on top of the hiro.auth port."""

    name = 'port'

    def __init__(self, http=None, clock=None, user_agent: str | None = None,
                 store_state: Path | str | None = None,
                 storefront: str = '143441-1,29',
                 sap_opener=None, client_factory=None) -> None:
        self.http = http
        self.clock = clock or (lambda: 0.0)
        self.user_agent = user_agent or DEFAULT_AGENT
        self.store_state = Path(store_state).expanduser() if store_state else None
        self.storefront = storefront
        self.sap_opener = sap_opener
        self.client_factory = client_factory

    # ---- helpers ----
    def _require_http(self):
        if self.http is None:
            raise ConfigError('PortBackend 缺少 http 通道，无法发起请求')
        return self.http

    def _now(self) -> float:
        return float(self.clock())

    def _device(self, state_dir: Path) -> DeviceProfile:
        data = _read_json(Path(state_dir) / 'device.json')
        if data is None:
            raise ConfigError('missing device.json in ' + str(state_dir))
        return DeviceProfile.from_dict(data)

    def _store_profile(self, state_dir: Path) -> DeviceProfile:
        base = self.store_state or Path(state_dir)
        data = _read_json(Path(base) / 'device.json')
        if data is None:
            raise ConfigError(
                'store 状态目录缺少 device.json，请先置备 store 档案: ' + str(Path(base) / 'device.json')
            )
        profile = DeviceProfile.from_dict(data)
        validate_store_profile(profile)
        return profile

    def _load_store_bag(self, client: StoreClient) -> dict:
        bag = client.load_bag()
        if isinstance(bag, dict) and isinstance(bag.get('urlBag'), dict):
            bag = bag['urlBag']
            client.bag = bag
            if 'storeFrontId' in bag:
                client.storefront = storefront_from_bag(bag)
        return bag

    def _sap(self, client: StoreClient, platform: str):
        bag = self._load_store_bag(client)
        headers = {
            key: value for key, value in client.base_headers().items()
            if key not in ('X-Apple-AMD', 'X-Apple-AMD-M', 'X-Apple-Store-Front')
        }
        if platform == 'macos':
            headers.setdefault('X-Apple-Client-Application', 'com.apple.TestFlight')
        return open_sap_session(self._require_http(), bag, headers, platform=platform)

    def _identity_headers(self, profile: DeviceProfile):
        user_agent, client_info, app_name = profile.client_environment()
        local_user_hash = profile.local_user_hash or base64.b64encode(
            profile.store_device_id.encode()).decode('ascii')
        routing_info = profile.routing_info or '17106176'

        def identity_headers() -> dict:
            now = self._now()
            return {
                'X-Apple-I-MD': profile.otp_header(now),
                'X-Apple-I-MD-M': profile.machine_id_header(),
                'X-Apple-I-MD-LU': local_user_hash,
                'X-Apple-I-MD-RINFO': routing_info,
                'X-Apple-I-Client-Time': datetime.datetime.fromtimestamp(
                    now, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                'X-Apple-I-TimeZone': 'UTC',
                'X-Apple-I-Locale': 'en_US',
            }

        def gsa_headers() -> dict:
            headers = identity_headers()
            headers.update({
                'X-Apple-Client-App-Name': app_name,
                'X-Mme-Device-Id': profile.store_device_id,
                'User-Agent': user_agent,
                'X-MMe-Client-Info': client_info,
            })
            return headers

        def pet_headers() -> dict:
            headers = identity_headers()
            headers['X-Apple-Locale'] = headers.pop('X-Apple-I-Locale')
            return headers

        return gsa_headers, pet_headers

    # ---- AuthBackend ----
    def availability(self) -> tuple[bool, tuple[str, ...]]:
        """Return ``(True, ())`` since the pure-Python port backend is always available."""
        return True, ()

    def provision(self, state_dir: Path, *, device: str = 'mac',
                  username: str = '', start_url: str | None = None,
                  start_headers: dict | None = None) -> DeviceState:
        """Provision a store device profile and persist identity/device JSON files."""
        target = Path(state_dir).expanduser()
        target.mkdir(parents=True, exist_ok=True)
        stored = _read_json(target / 'identity.json')
        if username:
            identity = identity_from_username(username)
        elif stored:
            identity = identity_from_username(stored['username'])
        else:
            raise ConfigError('provision needs a username when identity.json is absent')
        profile = provision_store(self._require_http(), identity, now=self._now(),
                                  storefront=self.storefront, start_url=start_url,
                                  start_headers=start_headers)
        _write_json(target / 'identity.json', {
            'username': username or (stored or {}).get('username', ''),
            'android_id': identity.android_id,
            'guid': identity.guid,
            'device_id': identity.device_id,
        })
        _write_json(target / 'device.json', profile.to_dict())
        return DeviceState(
            state_dir=target,
            guid=identity.guid,
            device_id=identity.device_id,
            hardware_hash=identity.hardware_hash.hex(),
            profile_kind=describe_profile_kind(profile),
        )

    def account_login(self, state_dir: Path, email: str, password: str,
                      two_factor=None, verification=None) -> AccountSession:
        """Sign in via GrandSlam and persist ``account.json`` in ``state_dir``."""
        profile = self._device(Path(state_dir))
        gsa_headers, _ = self._identity_headers(profile)
        client = GrandSlamClient(self._require_http(), anisette=gsa_headers, clock=self._now)
        account = client.login(email, password, two_factor, verification)
        store_profile = None
        try:
            store_profile = self._store_profile(Path(state_dir))
        except ConfigError:
            store_profile = None
        credentials = None
        if store_profile is not None:
            credentials = login_flow.build_store_call(account.session, store_profile.store_id)
        raw = {'session': _json_safe(getattr(account, 'session', {}))}
        _write_json(Path(state_dir) / 'account.json', {
            'email': email,
            'adsid': account.adsid,
            'session': raw['session'],
        })
        return AccountSession(email=email, adsid=account.adsid,
                              store_credentials=credentials, raw=raw)

    def store_login(self, *, state_dir: Path, out: Path,
                    account: AccountSession | None = None,
                    email: str = '', password: str = '',
                    two_factor=None, mode: str = 'direct',
                    platform: str = 'auto') -> StoreSessionInfo:
        """商店登录：默认密码直连 Android native，PET 仅在 mode='pet' 时显式启用。

        - 'direct'（默认）/'auto'（兼容旧默认，语义等同 'direct'）/'password'（兼容别名）：密码直连。
        - 'pet'：显式启用 GSA+PET；缺少 GSA 凭据时抛出 ConfigError，绝不静默回落。
        """
        profile = self._store_profile(Path(state_dir))
        credentials = account.store_credentials if account else None
        if mode == 'pet':
            if credentials is None:
                raise ConfigError(
                    '显式 PET 登录（--use-pet）缺少 GSA 凭据（PET）；'
                    '请确认主设备档案有效并已完成 GSA 登录，或省略 --use-pet 直接使用默认密码直连登录'
                )
            use_pet = True
        elif mode in ('direct', 'auto', 'password'):
            use_pet = False
        else:
            raise ConfigError('unsupported store login mode: ' + repr(mode))
        resolved_platform = _resolve_store_platform(profile, use_pet=use_pet, platform=platform)
        use_macos_pet = use_pet and resolved_platform == 'macos'
        if self.client_factory is not None:
            try:
                client = self.client_factory(profile, None, platform=resolved_platform)
            except TypeError:
                client = self.client_factory(profile, None)
            if use_macos_pet and isinstance(client, StoreClient) and client.bag_url == STORE_BAG_URL:
                client.bag_url = MACOS_BAG_URL
                client.protocol = 'macos-accounts'
                client.user_agent = MACOS_USER_AGENT
        elif use_macos_pet:
            client = StoreClient(self._require_http(), profile=profile, sap=None,
                                 clock=self._now, user_agent=MACOS_USER_AGENT,
                                 protocol='macos-accounts', bag_url=MACOS_BAG_URL)
        else:
            client = StoreClient(self._require_http(), profile=profile, sap=None,
                                 clock=self._now, user_agent=self.user_agent)
        if self.sap_opener is not None:
            client.sap = self.sap_opener(client, resolved_platform)
        else:
            client.sap = self._sap(client, resolved_platform)
        if use_pet and credentials is not None:
            login_email = email or (account.email if account else '')
            if resolved_platform == 'android':
                android_guid = getattr(profile, 'guid', '') or credentials['guid']
                try:
                    session = client.login_with_pet(login_email,
                                                    credentials['dsid'], credentials['pet'],
                                                    guid=android_guid,
                                                    platform='android')
                except TypeError:
                    session = client.login_with_pet(login_email,
                                                    credentials['dsid'], credentials['pet'],
                                                    guid=android_guid)
            else:
                _, pet_headers = self._identity_headers(self._device(Path(state_dir)))
                session = client.login_with_pet(login_email,
                                                credentials['dsid'], credentials['pet'],
                                                extra_headers=pet_headers,
                                                guid=credentials['guid'])
        else:
            login_guid = (
                getattr(profile, 'guid', '') or profile.store_id
                if resolved_platform == 'android'
                else profile.store_id
            )
            try:
                session = client.login(email, password, two_factor,
                                       guid=login_guid, platform=resolved_platform)
            except TypeError:
                session = client.login(email, password, two_factor)
        data = session.to_dict()
        out_path = Path(out)
        if out_path.name == session_mod.DEFAULT_SESSION_FILENAME:
            session_mod.write_run_session(out_path, session)
        else:
            _write_json(out_path, data)
            session_mod.write_run_session(session_mod.session_path_for(out_path), session)
        return StoreSessionInfo(
            dsid=session.dsid,
            password_token=session.password_token,
            storefront=session.storefront,
            cookies={'list': data.get('cookies', [])},
            user_agent=session.user_agent,
            raw=data,
        )


# ---- façade helpers ----
# Everything the runtime needs from the port lives behind this module, so the
# auth package has exactly one importer.


def _resolve_store_platform(profile, *, use_pet: bool, platform: str | None) -> str:
    if platform in ('android', 'macos'):
        return platform
    if platform not in (None, 'auto'):
        raise ConfigError('unsupported store login platform: ' + repr(platform))
    if not use_pet:
        return 'android'
    profile_platform = str(getattr(profile, 'platform_name', '') or '').lower()
    if profile_platform in ('android', 'store'):
        return 'android'
    return 'macos'


def load_profile(path: Path) -> DeviceProfile:
    """Load a ``DeviceProfile`` from a JSON state file, raising ``ConfigError`` if missing."""
    data = _read_json(Path(path))
    if data is None:
        raise ConfigError('missing device state: ' + str(path))
    return DeviceProfile.from_dict(data)


def require_store_profile(path: Path) -> DeviceProfile:
    """Load and validate that ``path`` holds a store-capable ``DeviceProfile``."""
    profile = load_profile(path)
    validate_store_profile(profile)
    return profile


def make_store_client(http, profile, *,
                      sap=None, clock=None, user_agent: str | None = None,
                      protocol: str = 'android_amp', bag_url: str | None = None):
    """Construct a ``StoreClient`` bound to ``profile`` and optional SAP/clock settings."""
    if profile is None:
        raise ConfigError('store client needs a device profile')
    resolved_bag = bag_url or STORE_BAG_URL
    if getattr(profile, 'state', None) is not None:
        return StoreClient(http, profile=profile, sap=sap, clock=clock,
                           user_agent=user_agent or DEFAULT_AGENT,
                           protocol=protocol, bag_url=resolved_bag)
    # A reference-session profile: the device proofs live in the session file.
    return StoreClient(http, guid=profile.store_id,
                       machine_id_header=profile.machine_id_header(),
                       otp_header=profile.otp_header, sap=sap, clock=clock,
                       user_agent=user_agent or DEFAULT_AGENT,
                       protocol=protocol, bag_url=resolved_bag)


def open_sap(http, client, platform: str = 'android'):
    """Open an authenticated SAP signing session using the store bag and client headers."""
    bag = client.load_bag()
    headers = {
        key: value for key, value in client.base_headers().items()
        if key not in ('X-Apple-AMD', 'X-Apple-AMD-M', 'X-Apple-Store-Front')
    }
    if platform == 'macos':
        headers.setdefault('X-Apple-Client-Application', 'com.apple.TestFlight')
    return open_sap_session(http, bag, headers, platform=platform)


def load_store_session(path: Path):
    """Load a persisted ``StoreSession`` from ``path`` with default agent/storefront fallbacks."""
    data = session_mod.read_run_session_dict(
        path,
        default_agent=DEFAULT_AGENT,
        default_storefront=DEFAULT_STOREFRONT,
    )
    return StoreSession.from_dict(data)

def import_state_directory(directory, name: str = 'adi.pb',
                           storefront: str = '143441-1,29'):
    """Read a state directory written by the native client."""
    from ..auth.state_import import load_state_directory, profile_from
    identity, state = load_state_directory(Path(directory).expanduser(), name)
    return profile_from(identity, state, storefront), identity