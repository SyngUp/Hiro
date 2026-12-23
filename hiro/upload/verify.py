"""上传媒体的严格回读校验；只支持未经保护的单一 M4A 资产。"""
from __future__ import annotations

import hashlib
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import ssl
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import quote, urlsplit

import httpx

from hiro import live
from hiro.net import HttpClient, _configure_tls_versions

MAX_MEDIA_BYTES = 512 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
LIBRARY_BASE = 'https://api.music.apple.com/v1/me/library/songs/'
PLAYBACK_URL = 'https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/webPlayback'


class MediaVerificationError(RuntimeError):
    """只包含固定诊断，不包含账号、令牌或资产地址。"""


def _https_parts(url: str):
    if not isinstance(url, str) or any(ord(c) <= 32 for c in url) or chr(92) in url:
        raise MediaVerificationError('invalid_asset_url')
    try:
        parts = urlsplit(url)
        port = parts.port
        valid = (parts.scheme == 'https' and parts.hostname and
                 parts.username is None and parts.password is None and
                 not parts.fragment and port in (None, 443))
    except ValueError:
        valid = False
    if not valid:
        raise MediaVerificationError('https_required_without_userinfo')
    return parts


def _tls_context(http: HttpClient):
    context = http.context
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise MediaVerificationError('verified_tls_context_required')
    if not ssl.HAS_TLSv1_3:
        raise MediaVerificationError('tls13_unavailable')
    _configure_tls_versions(context, ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3)
    context.options &= ~getattr(ssl, 'OP_NO_TLSv1_3', 0)
    return context


def _remaining(http):
    deadline = getattr(http, "deadline", None)
    if deadline is None:
        return http.timeout
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise MediaVerificationError("verification_deadline_exceeded")
    return min(http.timeout, remaining)


def _transfer_proxy(http, context, method, url, headers, body, sink, limit):
    with httpx.Client(verify=context, proxy=http.proxy, timeout=_remaining(http), follow_redirects=False, trust_env=False) as client:
        with client.stream(method, url, headers=headers, content=body, follow_redirects=False) as response:
            if 300 <= response.status_code < 400:
                raise MediaVerificationError("redirect_rejected")
            if response.status_code != 200:
                raise MediaVerificationError("http_status_%d" % response.status_code)
            stream = response.extensions.get("network_stream")
            tls = stream.get_extra_info("ssl_object") if stream else None
            if tls is None or tls.version() != "TLSv1.3":
                raise MediaVerificationError("tls13_required")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise MediaVerificationError("content_encoding_rejected")
            length = response.headers.get("Content-Length")
            if length is not None and (not length.isascii() or not length.isdecimal()):
                raise MediaVerificationError("invalid_content_length")
            expected = int(length) if length is not None else None
            if expected is not None and expected > limit:
                raise MediaVerificationError("size_limit_exceeded")
            total = 0
            iterator = iter(response.iter_raw())
            while True:
                remaining = _remaining(http)
                sock = stream.get_extra_info("socket") if stream else None
                if sock is not None:
                    sock.settimeout(remaining)
                try:
                    block = next(iterator)
                except StopIteration:
                    break
                _remaining(http)
                total += len(block)
                if total > limit:
                    raise MediaVerificationError("size_limit_exceeded")
                sink(block)
            if expected is not None and total != expected:
                raise MediaVerificationError("incomplete_response")
            return total


def _transfer(http, context, method, url, headers, body, sink, limit):
    """每次请求使用新的无 Cookie 连接，所有重定向均作为失败处理。"""
    parts = _https_parts(url)
    if getattr(http, "proxy", None):
        return _transfer_proxy(http, context, method, url, headers, body, sink, limit)
    target = parts.path or '/'
    if parts.query:
        target += '?' + parts.query
    connection = HTTPSConnection(parts.hostname, port=443, context=context,
                                 timeout=_remaining(http))
    response = None
    try:
        connection.connect()
        if connection.sock is None or connection.sock.version() != 'TLSv1.3':
            raise MediaVerificationError('tls13_required')
        connection.request(method, target, body=body, headers=headers)
        response = connection.getresponse()
        if 300 <= response.status < 400:
            raise MediaVerificationError('redirect_rejected')
        if response.status != 200:
            raise MediaVerificationError('http_status_%d' % response.status)
        encoding = response.getheader('Content-Encoding', 'identity')
        if encoding.lower() != 'identity':
            raise MediaVerificationError('content_encoding_rejected')
        raw_length = response.getheader('Content-Length')
        expected = None
        if raw_length is not None:
            if not raw_length.isascii() or not raw_length.isdecimal():
                raise MediaVerificationError('invalid_content_length')
            expected = int(raw_length)
            if expected > limit:
                raise MediaVerificationError('size_limit_exceeded')
        total = 0
        while True:
            if getattr(http, "deadline", None) is not None and connection.sock is not None:
                connection.sock.settimeout(_remaining(http))
            block = response.read(min(65536, limit - total + 1))
            _remaining(http)
            if not block:
                break
            total += len(block)
            if total > limit:
                raise MediaVerificationError('size_limit_exceeded')
            sink(block)
        if expected is not None and total != expected:
            raise MediaVerificationError('incomplete_response')
        return total
    finally:
        if response is not None:
            response.close()
        connection.close()


def _json_request(http, context, method, url, headers, body=None):
    chunks = []
    _transfer(http, context, method, url, headers, body, chunks.append, MAX_JSON_BYTES)
    try:
        document = json.loads(b''.join(chunks))
    except (ValueError, UnicodeError):
        raise MediaVerificationError('invalid_json_response') from None
    if not isinstance(document, dict):
        raise MediaVerificationError('invalid_json_document')
    return document


def _single_asset(document):
    if document.get('dialog'):
        raise MediaVerificationError('playback_dialog')
    songs = document.get('songList')
    if not isinstance(songs, list) or len(songs) != 1 or not isinstance(songs[0], dict):
        raise MediaVerificationError('single_song_required')
    song = songs[0]
    assets = song.get('assets')
    if not isinstance(assets, list) or len(assets) != 1 or not isinstance(assets[0], dict):
        raise MediaVerificationError('single_asset_required')
    asset = assets[0]
    for item in (song, asset):
        if any(item.get(key) for key in ('drm', 'encryption', 'isProtected',
                                        'licenseUrl', 'keyServerUrl', 'keyURLs')):
            raise MediaVerificationError('protected_asset_rejected')
    metadata = asset.get('metadata')
    if not isinstance(metadata, dict) or metadata.get('fileExtension') != 'm4a':
        raise MediaVerificationError('m4a_asset_required')
    url = asset.get('URL')
    _https_parts(url)
    return url


def _source_digest(source):
    if not source.is_file():
        raise MediaVerificationError('source_file_required')
    digest = hashlib.sha256()
    size = 0
    with source.open('rb') as handle:
        while block := handle.read(65536):
            size += len(block)
            if size > MAX_MEDIA_BYTES:
                raise MediaVerificationError('source_size_limit_exceeded')
            digest.update(block)
    if not size:
        raise MediaVerificationError('empty_source')
    return digest.hexdigest(), size


def verify_uploaded_media(http: HttpClient, store_client, session, universal_id,
                          source: Path, destination: Path, *, event=None, deadline=None) -> dict:
    """回读普通资产并按 SHA256 比较，成功后原子安装目标。

    event 接收一个仅含阶段、状态和校验结果的字典。TLS 上下文复用
    http.context 的信任配置并收紧到 TLS1.3；本函数不读取账号状态。
    调用方负责提供自生成的短 AAC/M4A 源文件，不执行转码或内容解密。
    """
    temporary = None
    try:
        source, destination = Path(source), Path(destination)
        if source.resolve() == destination.resolve():
            raise MediaVerificationError('distinct_destination_required')
        if not isinstance(universal_id, str) or not universal_id or len(universal_id) > 256:
            raise MediaVerificationError('invalid_universal_id')
        source_sha, source_size = _source_digest(source)
        context = _tls_context(http)
        transfer_http = SimpleNamespace(context=context, timeout=http.timeout, proxy=getattr(http, "proxy", None), deadline=deadline)
        _remaining(transfer_http)
        try:
            tokens = live.acquire_amp_tokens(store_client, session)
        except Exception:
            raise MediaVerificationError('token_acquisition_failed') from None
        if not tokens.api_token or not tokens.media_user_token:
            raise MediaVerificationError('tokens_required')
        headers = {'Authorization': 'Bearer ' + tokens.api_token,
                   'media-user-token': tokens.media_user_token,
                   'Origin': 'https://music.apple.com',
                   'User-Agent': getattr(session, 'user_agent', 'Hiro'),
                   'Accept': 'application/json', 'Accept-Encoding': 'identity'}
        library_url = (LIBRARY_BASE + quote(universal_id, safe='') +
                       '?include=catalog&extend=extendedAssetUrls')
        library = _json_request(transfer_http, context, 'GET', library_url, headers)
        data = library.get('data')
        if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
            raise MediaVerificationError('library_song_required')
        if data[0].get('id') != universal_id:
            raise MediaVerificationError('library_song_mismatch')
        if event:
            event({'stage': 'library', 'status': 'ok'})
        payload = json.dumps({'universalLibraryId': universal_id,
                              'language': 'en-US'}).encode('utf-8')
        playback = _json_request(transfer_http, context, 'POST', PLAYBACK_URL,
                                 {**headers, 'Content-Type': 'application/json'}, payload)
        url = _single_asset(playback)
        digest = hashlib.sha256()
        with tempfile.NamedTemporaryFile(mode='wb', prefix='.media-', suffix='.tmp',
                                         dir=destination.parent, delete=False) as output:
            temporary = Path(output.name)

            def write_block(block):
                output.write(block)
                digest.update(block)

            size = _transfer(transfer_http, context, 'GET', url,
                             {'Accept-Encoding': 'identity'}, None, write_block,
                             MAX_MEDIA_BYTES)
            output.flush()
            os.fsync(output.fileno())
        sha256 = digest.hexdigest()
        if size != source_size or sha256 != source_sha:
            raise MediaVerificationError('sha256_mismatch')
        if _source_digest(source) != (source_sha, source_size):
            raise MediaVerificationError('source_changed')
        os.replace(temporary, destination)
        temporary = None
        result = {'media_verified': True, 'sha256': sha256, 'bytes': size,
                  'status': 'verified', 'http_status': 200,
                  'tls': {'required': 'TLSv1.3', 'negotiated': 'TLSv1.3',
                          'certificate_verification': True,
                          'hostname_verification': True, 'trust': 'http.context'}}
        if event:
            try:
                event({'stage': 'media', **result})
            except Exception:
                pass
        return result
    except MediaVerificationError:
        raise
    except Exception:
        raise MediaVerificationError('media_verification_failed') from None
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                raise MediaVerificationError('temporary_cleanup_failed') from None
