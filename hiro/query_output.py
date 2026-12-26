"""Readable query summaries with explicit JSON output for automation."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .log import REDACTED, print_json, print_stdout, redact_text


def _field_name(key: object) -> str:
    name = str(key).replace("_", " ")
    return name[:1].upper() + name[1:]


def _scalar_text(value: Any) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    if value is None:
        return "not available"
    text = " ".join(str(value).splitlines())
    return text if text else "(empty)"


def _private_field(key: object, value: Any) -> bool:
    name = str(key).lower().replace("-", "_").replace(" ", "_")
    if name.startswith("has_") and isinstance(value, bool):
        return False
    if name.endswith(("_token", "_password", "_secret", "_credential", "_key", "_iv")):
        return True
    # Presence flags, expiry metadata and cookie summaries are safe diagnostics.
    if name in {"cookies", "cookie"} and isinstance(value, Mapping):
        return not set(value).issubset({"count", "domains", "expired_count", "usable_count"})
    return name in {
        "password", "passwd", "pwd", "passwordtoken", "password_token",
        "token", "access_token", "auth_token", "session_token", "secret",
        "authorization", "credentials", "credential", "cookie", "cookies",
        "media_user_token", "developer_token", "api_token", "two_factor",
        "dsid", "ds_person_id", "dspersonid", "adsid", "x_dsid",
        "pet", "sbsync", "kbsync", "spck", "keys_json", "key", "iv", "spc", "ckc",
        "accesstoken", "authtoken", "sessiontoken", "mediausertoken", "developertoken", "apitoken",
    }


def _preview_record(item: Mapping, parent: Mapping) -> dict[str, Any]:
    """Select user-facing preview facts, excluding request and credential details."""
    result = {}
    for key in ("index", "adam_id", "kind", "title", "name", "artist", "station_type", "ok"):
        if key in item:
            result[key] = item[key]
    for key in ("requested_quality", "quality", "selected_quality", "actual_quality"):
        value = item.get(key)
        if value is None and key == "requested_quality":
            value = parent.get("requested_quality", parent.get("quality"))
        if value is not None:
            result[key] = value
    selected = item.get("selected_variant")
    if "actual_quality" not in result and isinstance(selected, Mapping):
        actual = selected.get("quality_tier", selected.get("quality"))
        if actual is not None:
            result["actual_quality"] = actual
    interpretation = item.get("output_interpretation")
    resolved = interpretation.get("resolved_path") if isinstance(interpretation, Mapping) else None
    output = resolved or item.get("output") or item.get("planned_output")
    if output is not None:
        result["output"] = output
    for key in ("planned_output_dir", "output_dir", "selection_reason", "duration_requested"):
        if item.get(key) is not None:
            result[key] = item[key]
    preflight = item.get("output_preflight")
    reason = item.get("reason") or item.get("error")
    if not reason and isinstance(preflight, Mapping) and preflight.get("ok") is False:
        reason = preflight.get("reason") or preflight.get("error")
    if not reason and item.get("ok") is False:
        reason = "Output planning failed; review the selected destination and retry."
    if reason:
        result["failure_reason"] = reason
    if isinstance(preflight, Mapping) and preflight.get("ok") is False:
        result["output_check"] = {name: preflight[name] for name in ("ok", "action", "reason")
                                  if name in preflight}
    for key in ("lyrics_status", "lyrics_sidecar_status", "artwork_sidecar_status",
                "subtitle_status", "subtitles_status", "lyrics_sidecar", "artwork_sidecar",
                "subtitle_sidecar", "subtitles_output", "playlist_output"):
        if item.get(key) is not None:
            result[key] = item[key]
    station = item.get("station")
    if isinstance(station, Mapping):
        result["station"] = {key: station[key] for key in ("id", "name", "title", "type") if key in station}

    def variant(entry: Any) -> Any:
        if not isinstance(entry, Mapping):
            return entry
        return {key: entry[key] for key in (
            "index", "selected", "quality_tier", "quality", "codec", "codecs", "audio",
            "bitrate_kbps", "bandwidth", "sample_rate", "channels", "resolution", "frame_rate", "describe",
        ) if key in entry}

    if isinstance(selected, Mapping):
        result["selected_variant"] = variant(selected)
    variants = item.get("variants")
    if isinstance(variants, (list, tuple)):
        result["variants"] = [variant(entry) for entry in variants]
    tracks = item.get("tracks")
    if isinstance(tracks, (list, tuple)):
        result["tracks"] = [_preview_record(entry, item) if isinstance(entry, Mapping) else entry for entry in tracks]
    failures = item.get("failed")
    if isinstance(failures, (list, tuple)) and failures:
        result["failed"] = [_preview_record(entry, item) if isinstance(entry, Mapping) else entry for entry in failures]
    return result


def _preview_payload(payload: Mapping) -> dict[str, Any]:
    tracks = payload.get("tracks", ())
    tracks = tracks if isinstance(tracks, (list, tuple)) else ()
    failures = payload.get("failed", ())
    failures = failures if isinstance(failures, (list, tuple)) else ()
    failed = payload.get("failed_count", len(failures) or sum(
        isinstance(item, Mapping) and item.get("ok") is False for item in tracks))
    planned = payload.get("planned_count", sum(
        not isinstance(item, Mapping) or item.get("ok") is not False for item in tracks))
    result = {
        "mode": payload.get("mode", "dry-run"),
        "total": payload.get("total", len(tracks) + len(failures) if tracks or failures else 1),
        "planned_count": planned if tracks or failures else payload.get("planned_count", 1),
        "failed_count": failed,
        **_preview_record(payload, payload),
    }
    requests = payload.get("control_requests")
    if isinstance(requests, (list, tuple)):
        statuses: dict[str, int] = {}
        for request in requests:
            status = request.get("status", request.get("http_status")) if isinstance(request, Mapping) else None
            name = _scalar_text(status) if not isinstance(status, (Mapping, list, tuple)) else "not available"
            statuses[name] = statuses.get(name, 0) + 1
        result["control_requests"] = {"count": len(requests), "status_counts": statuses}
    if "media_request_count" in payload:
        result["media_request_count"] = payload["media_request_count"]
    result["more_details"] = "Use --json for complete inspection data."
    return result


def format_query_result(payload: Any, *, label: str) -> str:
    """Render values as indented fields, keeping metadata and diagnostic detail intact."""
    config = isinstance(payload, Mapping) and isinstance(payload.get("settings"), Mapping)
    if not config and isinstance(payload, Mapping) and (
        payload.get("mode") in ("dry-run", "list-variants") or payload.get("dry_run") is True
    ):
        payload = _preview_payload(payload)
    heading = "Effective configuration" if config else label
    lines = [heading + ":"]
    active: set[int] = set()

    def inline(value: Any) -> str:
        if isinstance(value, Mapping):
            return "; ".join(_field_name(name) + ": " +
                             (REDACTED if _private_field(name, item) else inline(item))
                             for name, item in value.items() if item is not None)
        if isinstance(value, (list, tuple)):
            return ", ".join(inline(item) for item in value)
        return redact_text(_scalar_text(value))

    def render_track(item: Mapping, indent: str, number: int) -> None:
        title = item.get("title") or item.get("name") or "Track"
        heading = f"{number}. Title: {inline(title)}"
        if item.get("artist"):
            heading += " | Artist: " + inline(item["artist"])
        lines.append(indent + heading)
        indent += "  "
        if isinstance(item.get("ok"), bool):
            lines.append(indent + "Status: " + ("planned" if item["ok"] else "failed"))
        qualities = [(_field_name(name) + ": " + inline(item[name]))
                     for name in ("requested_quality", "selected_quality", "actual_quality")
                     if name in item]
        if qualities:
            lines.append(indent + "; ".join(qualities))
        handled = {"index", "adam_id", "kind", "title", "name", "artist", "ok",
                   "requested_quality", "quality", "selected_quality", "actual_quality"}
        for name, value in item.items():
            if name in handled:
                continue
            if name == "selected_variant" and isinstance(value, Mapping):
                lines.append(indent + "Selected variant: " + inline(value))
            elif name == "selection_reason" and isinstance(value, str):
                reasons = {
                    "requested_quality_available": "Requested quality is available.",
                    "requested_quality_unavailable_using_fallback": "Requested quality is unavailable; using fallback.",
                    "no_candidate_quality_available": "No requested or fallback quality is available.",
                }
                lines.append(indent + "Selection reason: " + reasons.get(value, value.replace("_", " ")))
            else:
                render(value, indent, name)

    def render(value: Any, indent: str, key: object | None = None) -> None:
        prefix = _field_name(key) + ": " if key is not None else ""
        if key is not None and _private_field(key, value):
            lines.append(indent + prefix + REDACTED)
            return
        if not isinstance(value, (Mapping, list, tuple)):
            text = redact_text(_scalar_text(value))
            lines.append(indent + prefix + text)
            return
        if id(value) in active:
            lines.append(indent + prefix + "(repeated reference)")
            return
        if not value:
            lines.append(indent + prefix + "(none)")
            return
        active.add(id(value))
        if key is not None:
            count = f" ({len(value)})" if isinstance(value, (list, tuple)) else ""
            lines.append(indent + _field_name(key) + count + ":")
            indent += "  "
        if isinstance(value, Mapping):
            for name, item in value.items():
                render(item, indent, name)
        else:
            for number, item in enumerate(value, 1):
                if key in {"tracks", "failed"} and isinstance(item, Mapping):
                    render_track(item, indent, number)
                elif isinstance(item, (Mapping, list, tuple)):
                    lines.append(indent + f"{number}.")
                    render(item, indent + "  ")
                else:
                    lines.append(indent + "- " + redact_text(_scalar_text(item)))
        active.remove(id(value))

    if isinstance(payload, Mapping):
        state = next((payload[name] for name in ("valid", "ready", "ok")
                      if isinstance(payload.get(name), bool)), None)
        if state is not None:
            lines.append("  Result: " + ("ready" if state else "needs attention"))
        if payload.get("mode") in ("dry-run", "list-variants") or payload.get("dry_run") is True:
            lines.append("  Preview only; no media files were written.")
        if label == "session show" and payload.get("readiness_scope") == "local-credentials":
            lines.append("  Local credentials only; online validity has not been checked.")
        if state is False and not payload.get("reason") and not payload.get("error"):
            if label.startswith("session"):
                missing = [name for name in ("has_dsid", "has_password_token") if payload.get(name) is False]
                reason = "Missing required session fields: " + ", ".join(missing) if missing else "The session is not ready; review the checks below."
            elif label.startswith("doctor"):
                reason = "One or more capability, state or network checks need attention; review the checks below."
            else:
                reason = "One or more checks did not pass; review the details below."
            lines.append("  Reason: " + reason)
        if state is False and not payload.get("guidance") and not payload.get("next_step"):
            if label.startswith("session"):
                step = "check the selected session path and run `hiro login` to refresh the session."
            elif label.startswith("doctor"):
                step = "resolve the missing requirements below, then run `hiro doctor` again."
            else:
                step = "resolve the reported issues and check the selected state path before retrying."
            lines.append("  Next: " + step)

    if config:
        command = payload.get("command", ())
        if isinstance(command, (list, tuple)) and all(isinstance(item, str) for item in command):
            lines.append("  Command: hiro" + (" " + " ".join(command) if command else ""))
        else:
            render(command, "  ", "command")
        settings = payload["settings"]
        lines.append("  Settings" + (":" if settings else ": (none)"))
        for name, setting in settings.items():
            if isinstance(setting, Mapping) and "value" in setting:
                value = setting["value"]
                if _private_field(name, value):
                    value = REDACTED
                elif not isinstance(value, (Mapping, list, tuple)):
                    value = redact_text(_scalar_text(value))
                source = redact_text(_scalar_text(setting.get("source", "not available")))
                if isinstance(value, (Mapping, list, tuple)):
                    lines.append("    " + _field_name(name) + " (source: " + source + "):")
                    render(value, "      ")
                else:
                    lines.append("    " + _field_name(name) + ": " + _scalar_text(value) + " (source: " + source + ")")
                for field, detail in setting.items():
                    if field not in {"value", "source"}:
                        render(detail, "      ", field)
            else:
                render(setting, "    ", name)
        for name, value in payload.items():
            if name not in {"command", "settings"}:
                render(value, "  ", name)
    else:
        render(payload, "  ")
    return "\n".join(lines)


def emit_query_output(args: Any, payload: Any) -> None:
    """Emit JSON only when explicitly selected by the CLI; otherwise use readable text."""
    if getattr(args, "json", False):
        print_json(payload)
        return
    label = str(getattr(args, "command", None) or "query")
    child = getattr(args, label + "_command", None)
    if child:
        label += " " + str(child)
    print_stdout(format_query_result(payload, label=label))
