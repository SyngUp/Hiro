from __future__ import annotations

import re

from .errors import NetError
from .net import HttpClient

AMP_WEB = 'https://music.apple.com'
JS_ASSET_RE = re.compile(r'/assets/index~[^\"\' ]+\.js')
JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')


def parse_js_asset(html: str) -> str:
    match = JS_ASSET_RE.search(html)
    if not match:
        raise NetError('no player asset found in the amp page')
    return match.group(0)


def parse_developer_token(js: str) -> str:
    match = JWT_RE.search(js)
    if not match:
        raise NetError('no developer token found in the player asset')
    return match.group(0)


def scrape_developer_token(client: HttpClient | None = None) -> str:
    # The developer token is public: it is embedded in the web player bundle.
    client = client or HttpClient()
    page = client.get(AMP_WEB)
    if page.status != 200:
        raise NetError('amp page request failed', status=page.status)
    asset = parse_js_asset(page.text())
    bundle = client.get(AMP_WEB + asset)
    if bundle.status != 200:
        raise NetError('player asset request failed', status=bundle.status, asset=asset)
    return parse_developer_token(bundle.text())
