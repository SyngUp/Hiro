from __future__ import annotations

import ssl
import socket
from urllib.parse import urlparse

from .backends.port import STORE_BAG_URL
from .errors import NetError

GSA_LOOKUP = 'https://gsa.apple.com/grandslam/GsService2/lookup'
AMP_WEB = 'https://music.apple.com'


def tls_report(host: str, timeout: float = 10.0) -> dict:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                return {'host': host, 'verified': True, 'version': tls.version()}
    except ssl.SSLCertVerificationError as error:
        return {'host': host, 'verified': False, 'error': 'certificate: ' + str(getattr(error, 'reason', None) or error)}
    except OSError as error:
        return {'host': host, 'verified': False, 'error': type(error).__name__ + ': ' + str(error)[:80]}


def probe_endpoints(http, timeout: float = 15.0) -> dict:
    report = {}
    checks = {
        'bag': STORE_BAG_URL,
        'gsa_lookup': GSA_LOOKUP,
        'amp_web': AMP_WEB,
    }
    for name, url in checks.items():
        host = urlparse(url).hostname or ''
        entry = {'url': url, 'tls': tls_report(host, timeout)}
        try:
            response = http.get(url, headers={'User-Agent': 'akd/1.0'})
            entry['status'] = response.status
            entry['bytes'] = len(response.body)
            entry['ok'] = 200 <= response.status < 300
        except NetError as error:
            entry['status'] = None
            entry['ok'] = False
            entry['error'] = str(error)[:160]
        report[name] = entry
    return report