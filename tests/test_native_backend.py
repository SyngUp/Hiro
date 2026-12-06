import json
import plistlib
import tempfile
import unittest
from pathlib import Path

from hiro.backends.native import NativeBackend


class Completed:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeRunner:
    def __init__(self, alive=True, executable=True, state_dir=None,
                 session=None, import_error=None):
        self.alive = alive
        self.executable = executable
        self.state_dir = Path(state_dir) if state_dir else None
        self.session = session or {}
        self.import_error = import_error
        self.calls = []

    def exists(self) -> bool:
        if self.import_error:
            raise self.import_error
        return self.alive

    def to_wsl_path(self, path) -> str:
        text = str(path).replace('\\', '/')
        if len(text) > 1 and text[1] == ':':
            return '/mnt/' + text[0].lower() + text[2:]
        return text

    def run(self, argv, *, stdin_text=None, stdin_supplier=None, timeout=180.0):
        self.calls.append(list(argv))
        if stdin_supplier is not None:
            self.supplied = stdin_supplier()
        if argv[:1] == ['test']:
            return Completed(0 if self.executable else 1)
        if argv[:1] == ['provision'] or 'provision' in argv:
            if self.state_dir is not None:
                (self.state_dir / 'identity.json').write_text(json.dumps({
                    'guid': 'ABCDEF123456',
                    'deviceId': '3f2504e0-4f89-11d3-9a0c-0305e82c3301',
                    'hardwareHash': '00ff',
                }), encoding='utf-8')
            return Completed(0, 'Device profile is ready.')
        if 'login' in ' '.join(argv) and self.session:
            for item in argv:
                if item.endswith('.plist'):
                    target = Path(str(item).replace('/mnt/c/', 'C:/'))
                    target = self.state_dir / 'session.plist' if self.state_dir else target
                    target.write_bytes(plistlib.dumps(self.session))
            return Completed(0)
        return Completed(0, 'adsid=99001')


class NativeBackendTests(unittest.TestCase):
    def test_availability_reports_missing_distro(self) -> None:
        backend = NativeBackend(binary_dir=Path('x'), runner=FakeRunner(alive=False))
        self.assertEqual(backend.availability(), (False, ('WSL distro unreachable',)))

    def test_availability_reports_missing_binaries(self) -> None:
        backend = NativeBackend(binary_dir=Path('x'), runner=FakeRunner(executable=False))
        ok, missing = backend.availability()
        self.assertFalse(ok)
        self.assertEqual(len(missing), 2)

    def test_provision_parses_identity(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            backend = NativeBackend(binary_dir=Path('x'), runner=FakeRunner(state_dir=state))
            device = backend.provision(state)
        self.assertEqual(device.guid, 'ABCDEF123456')
        self.assertEqual(device.device_id, '3f2504e0-4f89-11d3-9a0c-0305e82c3301')
        self.assertEqual(device.hardware_hash, '00ff')
        self.assertEqual(device.profile_kind, 'store')

    def test_store_login_maps_session_plist(self) -> None:
        session = {'dsPersonId': '42', 'passwordToken': 'pt',
                   'storefront': '143441-1,29', 'userAgent': 'ua'}
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            runner = FakeRunner(state_dir=state, session=session)
            backend = NativeBackend(binary_dir=Path('x'), runner=runner)
            out = state / 'store.json'
            info = backend.store_login(state_dir=state, out=out,
                                       email='user@example.com', password='secret')
            self.assertTrue(out.exists())
            self.assertFalse((state / 'credentials.txt').exists())
        self.assertEqual(info.dsid, '42')
        self.assertEqual(info.password_token, 'pt')
        self.assertEqual(info.storefront, '143441-1,29')
        self.assertEqual(info.user_agent, 'ua')

    def test_account_login_streams_the_code_through_the_supplier(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            runner = FakeRunner(state_dir=state)
            backend = NativeBackend(binary_dir=Path('x'), runner=runner)
            account = backend.account_login(state, 'user@example.com', 'secret',
                                             two_factor=lambda: '123456')
        self.assertEqual(runner.supplied, '123456')
        self.assertEqual(account.email, 'user@example.com')
        self.assertFalse((Path(folder) / 'credentials.txt').exists())

    def test_wsl_path_translation(self) -> None:
        runner = FakeRunner()
        self.assertEqual(runner.to_wsl_path('C:/a/b'), '/mnt/c/a/b')
        self.assertEqual(runner.to_wsl_path('/tmp/x'), '/tmp/x')