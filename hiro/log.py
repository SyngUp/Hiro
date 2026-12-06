"""Structured stderr logging and secret redaction for Hiro CLI and runtime."""
from __future__ import annotations

from collections.abc import Sequence
import json
import logging
import re
import sys
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

LOGGER_ROOT = "hiro"
REDACTED = "<redacted>"

# Query parameter names (lowercased) whose values must never appear in logs.
_SENSITIVE_QUERY_KEYS = frozenset({
    "a",
    "access_token",
    "acl",
    "adsid",
    "auth",
    "auth_token",
    "authorization",
    "bearer",
    "ckc",
    "code",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "developer-token",
    "developer_token",
    "dsid",
    "hdnea",
    "hdnts",
    "hmac",
    "jwt",
    "kbsync",
    "key",
    "media-user-token",
    "media_user_token",
    "otp",
    "pass",
    "passwd",
    "password",
    "password_token",
    "passwordtoken",
    "pet",
    "sbsync",
    "secret",
    "session",
    "session_id",
    "sid",
    "sig",
    "signature",
    "spc",
    "spck",
    "ticket",
    "token",
    "x-dsid",
})

_SENSITIVE_QUERY_SUBSTRINGS = (
    "token",
    "secret",
    "passwd",
    "password",
    "cookie",
    "dsid",
    "auth",
    "signature",
    "session",
    "credential",
    "ticket",
    "sbsync",
    "kbsync",
    "hmac",
)

_URL_RE = re.compile(r"https?://[^\s\x27\x22<>\)\]]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_COOKIE_HEADER_RE = re.compile(r"(?i)\b((?:set-)?cookie)(\s*[:=]\s*)([^\r\n]+)")
_AKAMAI_TOKEN_RE = re.compile(r"(?i)(?:hdnts|hdnea)=[^\s&;\x27\x22]+|~hmac=[0-9a-f]{16,}")
_KV_SECRET_RE = re.compile(
    r"(?i)(?P<q1>[\x27\x22]?)"
    r"(?P<key>"
    r"password[_-]?token|password|passwd|pwd|"
    r"media[_-]user[_-]token|developer[_-]token|access[_-]token|auth[_-]token|session[_-]?token|token|"
    r"authorization|x-dsid|adsid|dsid|pet|"
    r"x-actionsignature|x-apple-amd(?:-m)?|x-apple-i-md(?:-m)?|"
    r"sbsync|kbsync|spck|secret"
    r")"
    r"(?P=q1)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<val>\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\s,;&}\]\)]+)"
)


def _is_sensitive_query_key(name: str) -> bool:
    lowered = name.strip().lower()
    if lowered in _SENSITIVE_QUERY_KEYS:
        return True
    return any(part in lowered for part in _SENSITIVE_QUERY_SUBSTRINGS)


def _looks_like_opaque_secret(value: str) -> bool:
    if not value:
        return False
    if _JWT_RE.search(value) or "hmac=" in value.lower() or "exp=" in value.lower():
        return True
    if len(value) >= 32 and re.fullmatch(r"[A-Za-z0-9._~+/=%:-]+", value):
        has_alpha = any(ch.isalpha() for ch in value)
        has_digit = any(ch.isdigit() for ch in value)
        if has_alpha and has_digit:
            return True
    return False


def sanitize_url(url: str) -> str:
    """Strip userinfo and redact sensitive query/path tokens from an HTTP(S) URL."""
    if not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return REDACTED
    if not parts.scheme or not parts.netloc:
        return url

    netloc = parts.netloc
    if "@" in netloc:
        _userinfo, hostport = netloc.rsplit("@", 1)
        netloc = f"{REDACTED}@{hostport}"

    path = _JWT_RE.sub(REDACTED, parts.path)
    path = _AKAMAI_TOKEN_RE.sub(REDACTED, path)

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        sanitized_pairs = []
        for key, value in pairs:
            if _is_sensitive_query_key(key) or _looks_like_opaque_secret(value):
                sanitized_pairs.append((key, REDACTED))
            else:
                sanitized_pairs.append((key, value))
        query = urlencode(sanitized_pairs, doseq=True, safe="<>")

    fragment = REDACTED if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, path, query, fragment))


def mask_dsid(dsid: str | int | None) -> str:
    """Mask a DSID so the full numeric/hex identifier never appears in logs."""
    if dsid is None:
        return ""
    text = str(dsid).strip()
    if not text:
        return ""
    if text.startswith("***") or text == REDACTED:
        return text
    if len(text) <= 4:
        return REDACTED
    return f"***{text[-4:]}"


def _redact_url_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    trailing = ""
    while raw and raw[-1] in ".,;":
        trailing = raw[-1] + trailing
        raw = raw[:-1]
    return sanitize_url(raw) + trailing


def _redact_kv_match(match: re.Match[str]) -> str:
    q1 = match.group("q1")
    key = match.group("key")
    sep = match.group("sep")
    val = match.group("val")
    unquoted = val[1:-1] if (len(val) >= 2 and val[0] == val[-1] and val[0] in ("\x27", "\x22")) else val
    if unquoted == REDACTED:
        return match.group(0)
    if key.lower() in ("dsid", "x-dsid", "adsid") and unquoted.startswith("***"):
        return match.group(0)
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("\x27", "\x22"):
        replaced = val[0] + REDACTED + val[-1]
    else:
        replaced = REDACTED
    return f"{q1}{key}{q1}{sep}{replaced}"


def redact_text(text: str) -> str:
    """Redact credentials, cookies, tokens, sensitive URL params, and full DSIDs."""
    if not text:
        return text
    out = _URL_RE.sub(_redact_url_match, text)
    out = _COOKIE_HEADER_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", out)
    out = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    out = _JWT_RE.sub(REDACTED, out)
    out = _AKAMAI_TOKEN_RE.sub(REDACTED, out)
    out = _KV_SECRET_RE.sub(_redact_kv_match, out)
    return out


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a compact human-readable string."""
    value = float(max(0, int(num_bytes)))
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024.0 or unit == "GiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{int(num_bytes)} B"


class RedactingFilter(logging.Filter):
    """Logging filter that scrubs secrets from formatted log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Scrub secrets from the formatted log record message in place."""
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = redact_text(rendered)
        record.args = ()
        return True


class _HiroFormatter(logging.Formatter):
    """Concise single-line formatter compatible with Hiro stderr conventions."""

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()
        if record.levelno >= logging.ERROR:
            if message.startswith("[ERROR]"):
                return message
            return f"[ERROR] {message}"
        if record.levelno >= logging.WARNING:
            if message.startswith("[hiro]"):
                return message
            return f"[hiro] [WARN] {message}"
        if record.levelno >= logging.INFO:
            if message.startswith("[hiro]"):
                return message
            return f"[hiro] {message}"
        return f"[hiro] [DEBUG] {message}"


class _DynamicStderrHandler(logging.StreamHandler):
    """StreamHandler that follows sys.stderr dynamically unless pinned."""

    def __init__(self, stream=None) -> None:
        super().__init__(stream)
        self._pinned = stream is not None

    def emit(self, record: logging.LogRecord) -> None:
        if not self._pinned:
            self.stream = sys.stderr
        super().emit(record)


def get_logger(name: str) -> logging.Logger:
    """Return a logger under the hiro.* namespace."""
    if name == LOGGER_ROOT or name.startswith(LOGGER_ROOT + "."):
        return logging.getLogger(name)
    return logging.getLogger(f"{LOGGER_ROOT}.{name}")


def setup_logging(verbose: bool = False, quiet: bool = False, *, stream=None) -> logging.Logger:
    """Configure the hiro.* logging hierarchy on stderr.

    - default: INFO (concise single-line stage progress)
    - verbose=True: DEBUG (includes per-request HTTP method/url/status/duration)
    - quiet=True: ERROR (errors only; takes precedence over verbose)
    """
    root = logging.getLogger(LOGGER_ROOT)
    if quiet:
        level = logging.ERROR
    elif verbose:
        level = logging.DEBUG
    else:
        level = logging.INFO
    root.setLevel(level)
    root.propagate = False

    for existing in list(root.handlers):
        if getattr(existing, "_hiro_managed", False):
            root.removeHandler(existing)

    handler = _DynamicStderrHandler(stream=stream)
    handler._hiro_managed = True  # type: ignore[attr-defined]
    handler.setLevel(level)
    handler.setFormatter(_HiroFormatter())
    handler.addFilter(RedactingFilter())
    root.addHandler(handler)
    return root


def print_stdout(text: str) -> None:
    """Print text to stdout, falling back cleanly on strict legacy encodings."""
    try:
        print(text)
    except UnicodeEncodeError:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        safe = text.encode(encoding, errors="backslashreplace").decode(encoding, errors="replace")
        print(safe)


def print_json(payload: object) -> None:
    """Print a JSON payload to stdout with legacy-encoding fallback."""
    print_stdout(json.dumps(payload, indent=2, ensure_ascii=False))


def emit_action_output(args: object, payload: object, summary: str | Sequence[str]) -> None:
    """Emit JSON when ``--json`` is set, else emit human-readable summary unless ``--quiet``."""
    if bool(getattr(args, "json", False)):
        print_json(payload)
        return
    if bool(getattr(args, "quiet", False)):
        return
    text = summary if isinstance(summary, str) else "\n".join(line for line in summary if line)
    if text:
        print_stdout(text)
