import sys
import tomllib
import unittest
from unittest.mock import patch

from hiro import spc as spc_mod
from hiro.errors import SpcError
from tests.helpers import REPO


def _blocked_kotone_modules() -> dict[str, None]:
    blocked = {'kotone': None}
    for name in list(sys.modules):
        if name == 'kotone' or name.startswith('kotone.'):
            blocked[name] = None
    return blocked


class SpcMissingKotoneTests(unittest.TestCase):
    def test_build_spc_raises_clear_hint_when_kotone_missing(self) -> None:
        with patch.dict(sys.modules, _blocked_kotone_modules()):
            with self.assertRaises(SpcError) as ctx:
                spc_mod.build_spc(
                    b'\x00' * 16,
                    'skd://amp-api.example/p1/c1',
                    1234,
                    spck=b'\x11' * 16,
                )
        message = str(ctx.exception)
        self.assertIn('kotone is required to build an SPC', message)
        self.assertIn('pip install git+https://github.com/SyngUp/Kotone.git', message)

    def test_parse_with_materials_raises_clear_hint_when_kotone_missing(self) -> None:
        with patch.dict(sys.modules, _blocked_kotone_modules()):
            with self.assertRaises(SpcError) as ctx:
                spc_mod._parse_with_materials(b'\x00' * 16, b'\x11' * 16)
        message = str(ctx.exception)
        self.assertIn('kotone is required to parse an SPC', message)
        self.assertIn('pip install git+https://github.com/SyngUp/Kotone.git', message)


class PackagingMetadataTests(unittest.TestCase):
    def test_pyproject_declares_kotone_git_direct_dependency_and_metadata(self) -> None:
        data = tomllib.loads((REPO / 'pyproject.toml').read_text(encoding='utf-8'))
        project = data['project']
        deps = project['dependencies']
        self.assertIn('kotone @ git+https://github.com/SyngUp/Kotone.git', deps)
        self.assertNotIn('kotone>=0.1.0', deps)
        self.assertTrue(project.get('keywords'))
        self.assertTrue(project.get('classifiers'))
        urls = project.get('urls', {})
        self.assertEqual(urls.get('Homepage'), 'https://github.com/SyngUp/Hiro')
        self.assertEqual(urls.get('Repository'), 'https://github.com/SyngUp/Hiro.git')
        self.assertEqual(urls.get('Issues'), 'https://github.com/SyngUp/Hiro/issues')
