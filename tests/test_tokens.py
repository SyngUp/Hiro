import unittest

from hiro.tokens import parse_developer_token, parse_js_asset
from hiro.errors import NetError

HTML = '<html><script src="/assets/index~abcdef12.js"></script></html>'
JS = 'var t="eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJhbXAtYXBpIn0.c2lnbmF0dXJlX2hlcmU";'


class TokenTests(unittest.TestCase):
    def test_asset_extracted(self) -> None:
        self.assertEqual(parse_js_asset(HTML), '/assets/index~abcdef12.js')

    def test_jwt_extracted(self) -> None:
        token = parse_developer_token(JS)
        self.assertTrue(token.startswith('eyJ'))
        self.assertEqual(token.count('.'), 2)

    def test_missing_asset_raises(self) -> None:
        with self.assertRaises(NetError):
            parse_js_asset('<html></html>')

    def test_missing_token_raises(self) -> None:
        with self.assertRaises(NetError):
            parse_developer_token('var x = 1;')
