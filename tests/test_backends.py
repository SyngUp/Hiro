import ast
import unittest
from pathlib import Path

from hiro.backends import available_backends, get_backend

SRC = Path(__file__).resolve().parents[1] / 'hiro'


def _imports_auth(tree) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ''
            if node.level and module.split('.')[0] == 'auth':
                return True
            if not node.level and module.split('.')[0] == 'auth':
                return True
            if module.startswith('hiro.auth'):
                return True
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith('hiro.auth'):
                    return True
    return False


class BackendRegistryTests(unittest.TestCase):
    def test_port_backend_exposes_the_protocol_surface(self) -> None:
        backend = get_backend('port')
        for attribute in ('provision', 'store_login', 'availability'):
            self.assertTrue(callable(getattr(backend, attribute)), attribute)
        self.assertEqual(backend.availability(), (True, ()))

    def test_available_backends_never_raises(self) -> None:
        report = available_backends()
        self.assertIn('port', report)
        self.assertTrue(report['port'][0])
        self.assertEqual(list(report.keys()), ['port'])
        self.assertNotIn('native', report)

    def test_unknown_or_removed_backend_raises(self) -> None:
        for name in ('native', 'nope'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                get_backend(name)

class IsolationBoundaryTests(unittest.TestCase):
    def test_only_the_port_backend_imports_auth(self) -> None:
        offenders = []
        for path in sorted(SRC.rglob('*.py')):
            if path.parts[-2] in ('auth', 'deprecated'):
                continue
            tree = ast.parse(path.read_text(encoding='utf-8'))
            if _imports_auth(tree):
                offenders.append(str(path.relative_to(SRC)))
        self.assertEqual(offenders, ['backends\\port.py'] if '\\' in str(SRC) else ['backends/port.py'])

    def test_contract_module_has_no_auth_dependency(self) -> None:
        tree = ast.parse((SRC / 'auth_types.py').read_text(encoding='utf-8'))
        self.assertFalse(_imports_auth(tree))

    def test_active_code_never_imports_deprecated(self) -> None:
        offenders = []
        for path in sorted(SRC.rglob('*.py')):
            if path.parts[-2] == 'deprecated':
                continue
            tree = ast.parse(path.read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    mod = node.module or ''
                    if mod.split('.')[0] == 'deprecated' or mod.startswith('hiro.deprecated'):
                        offenders.append(str(path.relative_to(SRC)))
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith('hiro.deprecated'):
                            offenders.append(str(path.relative_to(SRC)))
        self.assertEqual(offenders, [])