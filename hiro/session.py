"""Run-compatible store session serialization and loading (auth-free)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .errors import ConfigError

DEFAULT_SESSION_FILENAME = 'session.json'
DEFAULT_COOKIE_DOMAIN = '.apple.com'
DEFAULT_STOREFRONT = '143441'
DEFAULT_AGENT = 'Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)'


def session_path_for(out: Path | str) -> Path:
    """Resolve the default flat run-session path alongside an output target."""
    target = Path(out)
    if target.name == DEFAULT_SESSION_FILENAME:
        return target
    return target.parent / DEFAULT_SESSION_FILENAME


def normalize_cookies(raw_cookies: Any) -> list[dict]:
    """Normalize CookieJar, list[dict], {list: [...]}, or {name: value} into cookie dicts."""
    if raw_cookies is None:
        return []
    if hasattr(raw_cookies, "to_list") and callable(raw_cookies.to_list):
        items: Any = raw_cookies.to_list()
    elif isinstance(raw_cookies, dict):
        if isinstance(raw_cookies.get("list"), list):
            items = raw_cookies["list"]
        else:
            items = [
                {
                    "name": str(key),
                    "value": "" if value is None else str(value),
                    "domain": DEFAULT_COOKIE_DOMAIN,
                    "path": "/",
                    "expires": None,
                }
                for key, value in raw_cookies.items()
                if key
            ]
    elif isinstance(raw_cookies, (list, tuple)):
        items = raw_cookies
    else:
        return []

    normalized: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            continue
        value = item.get("value")
        normalized.append({
            "name": name,
            "value": "" if value is None else str(value),
            "domain": item.get("domain") or DEFAULT_COOKIE_DOMAIN,
            "path": item.get("path") or "/",
            "expires": item.get("expires"),
        })
    return normalized


def build_run_session(
    session: Any,
    *,
    guid: str = "",
    machine_id: str = "",
    user_agent: str = "",
    storefront: str = "",
) -> dict:
    """Build a flat session payload consumable directly by `hiro run --session`."""
    if isinstance(session, dict):
        account = session.get("account") if isinstance(session.get("account"), dict) else {}
        dsid = str(
            session.get("dsid")
            if session.get("dsid") is not None
            else account.get("dsPersonId", "")
        )
        password_token = str(
            session.get("passwordToken")
            or session.get("password_token")
            or account.get("passwordToken", "")
        )
        resolved_storefront = storefront or str(session.get("storefront") or DEFAULT_STOREFRONT)
        resolved_ua = user_agent or str(session.get("userAgent") or session.get("user_agent") or DEFAULT_AGENT)
        resolved_guid = guid or str(session.get("guid") or "")
        resolved_mid = machine_id or str(session.get("machine_id") or session.get("machineId") or "")
        cookies = normalize_cookies(session.get("cookies"))
    else:
        dsid = str(getattr(session, "dsid", "") or "")
        password_token = str(getattr(session, "password_token", "") or "")
        resolved_storefront = storefront or str(getattr(session, "storefront", "") or DEFAULT_STOREFRONT)
        resolved_ua = user_agent or str(getattr(session, "user_agent", "") or DEFAULT_AGENT)
        resolved_guid = guid or str(getattr(session, "guid", "") or "")
        resolved_mid = machine_id or str(getattr(session, "machine_id", "") or "")
        cookies = normalize_cookies(getattr(session, "cookies", None))

    if not dsid:
        raise ConfigError("store session is missing dsid")
    if not password_token:
        raise ConfigError("store session is missing passwordToken")

    payload: dict[str, Any] = {
        "dsid": dsid,
        "passwordToken": password_token,
        "storefront": resolved_storefront,
        "cookies": cookies,
        "userAgent": resolved_ua,
    }
    if resolved_guid:
        payload["guid"] = resolved_guid
    if resolved_mid:
        payload["machine_id"] = resolved_mid
    return payload


def to_store_session_dict(
    data: dict,
    *,
    default_agent: str = DEFAULT_AGENT,
    default_storefront: str = DEFAULT_STOREFRONT,
) -> dict:
    """Convert flat or nested session JSON into StoreSession.from_dict() shape."""
    if not isinstance(data, dict):
        raise ConfigError("store session file must contain a JSON object")
    if "account" in data:
        normalized = dict(data)
        normalized["cookies"] = normalize_cookies(data.get("cookies"))
        return normalized
    if any(key in data for key in ("dsid", "passwordToken", "password_token")):
        account: dict[str, str] = {}
        if data.get("dsid") is not None:
            account["dsPersonId"] = str(data["dsid"])
        token = data.get("passwordToken") if data.get("passwordToken") is not None else data.get("password_token")
        if token is not None:
            account["passwordToken"] = str(token)
        return {
            "guid": str(data.get("guid") or ""),
            "user_agent": str(data.get("user_agent") or data.get("userAgent") or default_agent),
            "machine_id": str(data.get("machine_id") or data.get("machineId") or ""),
            "storefront": str(data.get("storefront") or default_storefront),
            "cookies": normalize_cookies(data.get("cookies")),
            "account": account,
        }
    return data


def write_run_session(
    path: Path | str,
    session: Any,
    *,
    guid: str = "",
    machine_id: str = "",
    user_agent: str = "",
    storefront: str = "",
) -> Path:
    """Atomically write a flat run-compatible session JSON file."""
    target = Path(path).expanduser()
    payload = build_run_session(
        session,
        guid=guid,
        machine_id=machine_id,
        user_agent=user_agent,
        storefront=storefront,
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    fd, tmp_name = tempfile.mkstemp(prefix=".session-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def read_run_session_dict(
    path: Path | str,
    *,
    default_agent: str = DEFAULT_AGENT,
    default_storefront: str = DEFAULT_STOREFRONT,
) -> dict:
    """Read a flat or nested session JSON file and normalize it for StoreSession.from_dict."""
    target = Path(path).expanduser()
    if not target.exists():
        raise ConfigError("missing store state: " + str(target))
    data = json.loads(target.read_text(encoding="utf-8"))
    return to_store_session_dict(
        data,
        default_agent=default_agent,
        default_storefront=default_storefront,
    )
