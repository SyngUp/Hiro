"""Native backend: drives the reference client binaries instead of the port."""

from __future__ import annotations

import json
import os
import plistlib
import re
from pathlib import Path

from ..auth_types import AccountSession, DeviceState, StoreSessionInfo
from ..errors import ConfigError
from ..identity import identity_from_username
from .port import import_state_directory
from .wsl import WslRunner

DEFAULT_DISTRO = 'Ubuntu-25.04'
CREDENTIALS_NAME = 'credentials.txt'
SESSION_NAME = 'session.plist'


def default_binary_dir() -> Path:
    """Return the configured or default directory containing native auth helper binaries."""
    override = os.environ.get('HIRO_AUTH_BIN')
    if override:
        return Path(override)
    root = Path(__file__).resolve().parents[2]
    return root.parent / 'AM-REV' / 'work' / 'aauth' / 'build' / 'release'


def _jsonable(value):
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _parse_session(document: dict) -> StoreSessionInfo:
    # The session plist keeps the account block either at the top level or
    # under an account key; accept both so a schema tweak does not break us.
    raw_account = document.get('account')
    account = raw_account if isinstance(raw_account, dict) else document
    dsid = str(account.get('dsPersonId', document.get('dsPersonId', '')))
    token = str(account.get('passwordToken', document.get('passwordToken', '')))
    storefront = str(document.get('storefront') or document.get('storeFront') or '')
    cookies = document.get('cookies')
    if isinstance(cookies, list):
        cookies = {'list': cookies}
    elif not isinstance(cookies, dict):
        cookies = {}
    return StoreSessionInfo(dsid=dsid, password_token=token, storefront=storefront,
                            cookies=cookies, user_agent=str(document.get('userAgent', '')),
                            raw=document)


class NativeBackend:
    """AuthBackend implemented by shelling out to the reference CLI."""

    name = 'native'
    # The reference session carries the device proofs; no store profile is needed.
    store_profile_required = False

    def __init__(self, binary_dir=None, runner=None, distro: str = DEFAULT_DISTRO,
                 http=None, clock=None, user_agent=None, store_state=None,
                 **options) -> None:
        self.binary_dir = Path(binary_dir) if binary_dir else default_binary_dir()
        self.runner = runner or WslRunner(distro=distro)
        self.http = http
        self.clock = clock
        self.user_agent = user_agent
        self.store_state = Path(store_state).expanduser() if store_state else None
        self.options = options

    # ---- helpers ----
    def _binary(self, name: str) -> str:
        return self.runner.to_wsl_path(self.binary_dir / name)

    def _run(self, argv, *, stdin_text: str | None = None, stdin_supplier=None):
        result = self.runner.run(argv, stdin_text=stdin_text,
                                 stdin_supplier=stdin_supplier)
        if getattr(result, 'returncode', 1) != 0:
            detail = (getattr(result, 'stderr', '') or getattr(result, 'stdout', '') or '').strip()
            raise ConfigError('native auth command failed: ' + ' '.join(str(a) for a in argv)
                              + (': ' + detail if detail else ''))
        return result

    def _write_credentials(self, state_dir: Path, email: str, password: str) -> Path:
        target = Path(state_dir) / CREDENTIALS_NAME
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text((email or '') + '\n' + (password or '') + '\n', encoding='utf-8')
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target

    # ---- AuthBackend ----
    def availability(self) -> tuple[bool, tuple[str, ...]]:
        """Check whether WSL and the required native helper binaries are executable."""
        missing: list[str] = []
        try:
            if not self.runner.exists():
                return False, ('WSL distro unreachable',)
        except Exception as error:  # noqa: BLE001 - availability must never raise
            return False, (type(error).__name__ + ': ' + str(error),)
        for name in ('apple-auth', 'apple-auth-store'):
            try:
                probe = self.runner.run(['test', '-x', self._binary(name)])
            except Exception as error:  # noqa: BLE001
                missing.append(name + ': ' + type(error).__name__)
                continue
            if getattr(probe, 'returncode', 1) != 0:
                missing.append(name + ' not executable')
        return (not missing), tuple(missing)

    def provision(self, state_dir: Path, *, device: str = 'mac',
                  username: str = '', start_url: str | None = None,
                  start_headers: dict | None = None) -> DeviceState:
        """Provision device state via the native helper and export runtime identity files."""
        target = Path(state_dir).expanduser().resolve()
        target.mkdir(parents=True, exist_ok=True)
        wsl_state = self.runner.to_wsl_path(target)
        self.runner.run(['rm', '-rf', wsl_state])
        self.runner.run(['mkdir', '-p', wsl_state])
        self._run([self._binary('apple-auth'), 'provision', wsl_state, '--device', device])
        identity = {}
        identity_path = target / 'identity.json'
        if identity_path.exists():
            identity = json.loads(identity_path.read_text(encoding='utf-8'))
        hardware = identity.get('hardware_hash') or identity.get('hardwareHash') or ''
        # The reference identity file carries no GUID: the GUID is derived from
        # the account name, exactly as the port does.
        guid = identity.get('guid', '')
        if not guid and username:
            guid = identity_from_username(username).guid
        state = DeviceState(
            state_dir=target,
            guid=str(guid),
            device_id=str(identity.get('device_id') or identity.get('deviceId') or ''),
            hardware_hash=str(hardware),
            profile_kind='store',
        )
        self._export_runtime_files(target, guid=str(guid),
                                   device_id=state.device_id,
                                   hardware_hash=str(hardware))
        return state

    def _export_runtime_files(self, target: Path, *, guid: str = '',
                              device_id: str = '', hardware_hash: str = '') -> None:
        """Write the device.json / store-identity.json the runtime loads."""
        (target / 'store-identity.json').write_text(json.dumps({
            'guid': guid,
            'device_id': device_id,
            'hardware_hash': hardware_hash,
        }, indent=2), encoding='utf-8')
        try:
            profile, _identity = import_state_directory(target)
        except (OSError, ValueError):
            # A directory without a decodable bound state file still carries an
            # identity; the caller reports the missing profile when it needs one.
            stale = target / 'device.json'
            if stale.exists():
                stale.unlink()
            return
        (target / 'device.json').write_text(json.dumps(profile.to_dict(), indent=2),
                                            encoding='utf-8')

    def _sync_storefront(self, target: Path, storefront: str) -> None:
        """Keep device.json's storefront in step with the account's storefront."""
        if not storefront:
            return
        path = target / 'device.json'
        if not path.exists():
            return
        data = json.loads(path.read_text(encoding='utf-8'))
        if data.get('storefront') == storefront:
            return
        data['storefront'] = storefront
        path.write_text(json.dumps(data, indent=2), encoding='utf-8')

    def account_login(self, state_dir: Path, email: str, password: str,
                      two_factor=None, verification=None) -> AccountSession:
        """Run native account sign-in in WSL and return the resulting account session."""
        target = Path(state_dir).expanduser().resolve()
        credentials = self._write_credentials(target, email, password)
        supplier = (lambda: str(two_factor())) if callable(two_factor) else None
        try:
            result = self._run([self._binary('apple-auth'), 'login',
                                self.runner.to_wsl_path(target),
                                self.runner.to_wsl_path(credentials)],
                               stdin_supplier=supplier)
        finally:
            try:
                credentials.unlink()
            except OSError:
                pass
        stdout = getattr(result, 'stdout', '') or ''
        match = re.search(r'adsid[^0-9]{0,8}([0-9]{4,})', stdout, re.IGNORECASE)
        adsid = match.group(1) if match else ''
        return AccountSession(email=email, adsid=adsid,
                              store_credentials=None,
                              raw={'stdout': stdout,
                                   'stderr': getattr(result, 'stderr', '') or ''})

    def store_login(self, *, state_dir: Path, out: Path,
                    account: AccountSession | None = None,
                    email: str = '', password: str = '',
                    two_factor=None, mode: str = 'auto') -> StoreSessionInfo:
        """Run native store sign-in in WSL, persist the store session JSON, and return session info."""
        target = Path(state_dir).expanduser().resolve()
        wsl_state = self.runner.to_wsl_path(target)
        session_path = target / SESSION_NAME
        command = 'mac-login' if mode == 'password' else 'configurator-login'
        credentials = self._write_credentials(target, email, password)
        supplier = (lambda: str(two_factor())) if callable(two_factor) else None
        try:
            self._run([self._binary('apple-auth-store'), command, wsl_state,
                       self.runner.to_wsl_path(credentials),
                       self.runner.to_wsl_path(session_path)],
                      stdin_supplier=supplier)
        finally:
            try:
                credentials.unlink()
            except OSError:
                pass
        if not session_path.exists():
            raise ConfigError('native store login produced no ' + SESSION_NAME)
        document = plistlib.loads(session_path.read_bytes())
        info = _parse_session(document)
        target_out = Path(out)
        target_out.parent.mkdir(parents=True, exist_ok=True)
        # The reference session plist already carries the exact shape the
        # runtime persists (guid / user_agent / machine_id / storefront /
        # cookies / account), so write it through verbatim.
        target_out.write_text(json.dumps(_jsonable(document), indent=2), encoding='utf-8')
        self._sync_storefront(target, info.storefront)
        return info