"""Persistent, sanitized reports and retry inputs for completed or interrupted batches."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .log import redact_text, sanitize_url
from .urls import STORE_HOST

_ITEM_FIELDS = ('index', 'adam_id', 'title', 'url', 'output', 'status', 'error_type', 'error', 'stage', 'code', 'retryable', 'source', 'cloud_id', 'universal_id', 'work_completed', 'library_verified', 'media_verified', 'uploaded_bytes', 'checkpoint')


def _safe_item(item: dict[str, Any]) -> dict[str, Any]:
    return {key: redact_text(str(value)) if isinstance(value, str) else value for key in _ITEM_FIELDS if (value := item.get(key)) is not None and isinstance(value, (str, int, float, bool))}


def _retry_input(item: dict[str, Any], *, storefront: str | None = None) -> str | None:
    url = str(item.get('url') or '')
    resource = str(item.get('adam_id') or '')
    if not url and resource.isascii() and resource.isdigit() and storefront:
        url = 'https://' + STORE_HOST + '/' + storefront + '/song/' + resource
    if not url or '\n' in url or '\r' in url or sanitize_url(url) != url:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ('http', 'https') or not parts.netloc:
        return None
    if resource and '/album/' in parts.path:
        query = [(key, value) for key, value in parse_qsl(parts.query, keep_blank_values=True) if key != 'i']
        query.append(('i', resource))
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ''))
    if resource and any(kind in parts.path for kind in ('/playlist/', '/artist/')):
        country = next((part for part in parts.path.split('/') if len(part) == 2), 'us')
        return urlunsplit((parts.scheme, parts.netloc, '/' + country + '/song/' + resource, '', ''))
    return url


def save_batch_report(summary: dict[str, Any], *, directory: str | Path | None = None) -> dict[str, str]:
    """Write a unique report bundle without embedding session or media key material."""
    base = Path(directory) if directory is not None else Path(summary.get('output_dir') or 'downloads') / '.hiro-reports'
    base = base.expanduser()
    base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-')
    folder = Path(tempfile.mkdtemp(prefix=stamp, dir=base))
    payload: dict[str, Any] = {key: summary[key] for key in ('mode', 'total', 'succeeded_count', 'failed_count', 'not_started_count', 'status') if key in summary}
    for key in ('succeeded', 'failed', 'not_started'):
        payload[key] = [_safe_item(item) for item in summary.get(key, ()) if isinstance(item, dict)]
    payload['recovery_notes'] = [redact_text(str(note)) for note in summary.get('recovery_notes', ())]
    if summary.get('progress_path'):
        payload['progress_path'] = redact_text(str(summary['progress_path']))
    if summary.get('items'):
        payload['items'] = [_safe_item(item) for item in summary['items'] if isinstance(item, dict)]
    retry: list[str] = []
    unavailable = 0
    collection = summary.get('collection') or {}
    link = summary.get('link') or {}
    storefront = (collection.get('storefront') if isinstance(collection, dict) else None) or (link.get('storefront') if isinstance(link, dict) else None) or summary.get('storefront')
    if not isinstance(storefront, str) or len(storefront) != 2 or not storefront.isascii() or not storefront.isalpha():
        storefront = None
    for item in [*summary.get('failed', ()), *summary.get('not_started', ())]:
        if not isinstance(item, dict):
            continue
        source = _retry_input(item, storefront=storefront)
        if summary.get('mode') in ('upload', 'upload-dry-run'):
            source = str(item.get('source') or '')
            source = source if source and '\n' not in source and '\r' not in source and redact_text(source) == source else None
        if source is None:
            unavailable += 1
        elif source not in retry:
            retry.append(source)
    payload['retry_unavailable_count'] = unavailable
    report = folder / 'result.json'
    retry_file = folder / 'retry.txt'
    header = '# Upload sources to review before retrying with hiro upload; check existing cloud work first.\n' if summary.get('mode') in ('upload', 'upload-dry-run') else '# Failed and not-started items only; existing outputs are preserved unless --overwrite is selected.\n'
    for target, text in ((report, json.dumps(payload, ensure_ascii=True, indent=2) + '\n'), (retry_file, header + (f'# {unavailable} item(s) need manual input; see result.json.\n' if unavailable else '') + ''.join(url + '\n' for url in retry))):
        with target.open('x', encoding='utf-8', newline='\n') as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
    return {'report_path': str(report), 'retry_file': str(retry_file)}
