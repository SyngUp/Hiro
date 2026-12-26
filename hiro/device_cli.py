"""CLI subcommand registration for `hiro device` identity and remote slot management."""
from __future__ import annotations

import argparse
import getpass
import os
from pathlib import Path
import shlex

from .cli_support import TWO_FACTOR_HELP, positive_int, read_password_file, two_factor_callback, validate_net_options
from .device_admin import (
    _mask_identifier,
    classify_guid_shape,
    _resolve_store_profile_for_slots,
    export_device,
    import_device_dir,
    list_devices,
    list_device_backups,
    list_remote_device_slots,
    restore_device_backup,
    staged_device_directory,
    validate_unbind_options,
    remove_device,
    remove_remote_device_slot,
    show_device,
    verify_device,
)
from .errors import ConfigError
from .log import emit_action_output, get_logger
from .query_output import emit_query_output
from .runtime import Runtime
from .session import build_relogin_command

DEFAULT_STATE = Path("state")
_log = get_logger("device")

def _backup_recovery(result: dict, target: Path | str) -> str:
    backup = result.get("directory_backup") or result.get("backup")
    if not backup:
        return ""
    # Reuse the platform-specific quoting of path arguments.
    quote = (lambda value: "'" + str(value).replace("'", "''") + "'") if os.name == "nt" else lambda value: shlex.quote(str(value))
    command = f"hiro device restore-backup {quote(target)} --from {quote(backup)}"
    result["restore_command"] = command
    result["backup_type"] = result.get("backup_type", "directory")
    result["backup_scope"] = "complete directory snapshot"
    return f" | directory backup={backup} (complete snapshot) | undo: {command}"

def _resolve_target(args) -> str:
    explicit = getattr(args, "directory", None)
    return explicit if explicit else args.state

def _device_new(args) -> int:
    target = Path(args.state).expanduser()
    with staged_device_directory(
        target, overwrite=args.overwrite, keep_backup=True,
    ) as (stage, transaction):
        runtime = Runtime.create(
            stage,
            proxy=args.proxy,
            cafile=args.cacert,
            insecure=args.insecure,
        )
        storefront = getattr(args, "storefront", None)
        if storefront:
            profile = runtime.provision_device(
                args.username, start_url=args.start_url, storefront=storefront,
            )
        else:
            profile = runtime.provision_device(args.username, start_url=args.start_url)
    payload = {
        "android_id": profile.android_id,
        "guid": profile.guid,
        "storefront": profile.storefront,
        "state": str(target),
        "backup": transaction.get("backup"),
    }
    guid_shape = classify_guid_shape(profile.guid)
    guid_preview = _mask_identifier(profile.guid)
    recovery = _backup_recovery(payload, target)
    emit_action_output(
        args,
        payload,
        f"device new: state={target} | storefront={profile.storefront} | android_id={profile.android_id} | guid={guid_shape} ({guid_preview}) | backup={transaction.get('backup') or 'none'}{recovery}",
    )
    return 0

def _device_import(args) -> int:
    result = import_device_dir(
        args.directory,
        args.state,
        adi_name=args.name,
        storefront=args.storefront,
        overwrite=getattr(args, "overwrite", False),
    )
    recovery = _backup_recovery(result, args.state)
    emit_action_output(
        args,
        result,
        f"device import: state={result.get('state')} | layout={result.get('source_layout')} | storefront={result.get('storefront')} | profile={result.get('profile')} | guid={result.get('guid_shape')} | verified={'yes' if result.get('verified') else 'no'} | backup={result.get('backup') or 'none'}{recovery}",
    )
    return 0


def _device_migrate_wrapper(args) -> int:
    from .wrapper_migrate import migrate_wrapper
    result = migrate_wrapper(args.directory, args.state, overwrite=args.overwrite)
    for warning in result["warnings"]:
        _log.warning(warning)
    emit_action_output(
        args, result,
        "device migrate-wrapper: verified=yes | precheck=active (source=session) | subscriptionStatus=inferred",
    )
    return 0

def _device_list(args) -> int:
    root = _resolve_target(args)
    exists = Path(root).expanduser().exists()
    if not exists and getattr(args, "_state_explicit", False):
        raise ConfigError("device directory does not exist; check --state or the selected directory", path=str(root))
    devices = list_devices(root)
    result = {"state_root": str(root), "count": len(devices), "devices": devices}
    if not exists:
        result["guidance"] = "No default device directory yet. Use hiro device new --help to create one, or --state to select an existing directory."
    emit_query_output(args, result)
    return 0

def _device_show(args) -> int:
    summary = show_device(_resolve_target(args))
    emit_query_output(args, summary)
    return 0

def _device_verify(args) -> int:
    result = verify_device(_resolve_target(args), adi_name=getattr(args, "name", None))
    emit_query_output(args, result)
    return 0 if result["ok"] else 1

def _device_export(args) -> int:
    result = export_device(
        args.state,
        args.dest,
        include_sessions=getattr(args, "include_sessions", False),
        overwrite=getattr(args, "overwrite", False),
    )
    emit_query_output(args, result)
    return 0

def _device_remove(args) -> int:
    result = remove_device(_resolve_target(args), yes=getattr(args, "yes", False))
    recovery = _backup_recovery(result, _resolve_target(args))
    emit_action_output(
        args,
        result,
        f"device remove: removed={result.get('removed')} | backup={result.get('backup')} | files={result.get('files_backed_up')}{recovery}",
    )
    return 0

def _device_restore_backup(args) -> int:
    directory = Path(_resolve_target(args)).expanduser()
    if args.list:
        backups = list_device_backups(directory)
        emit_query_output(args, {"state": str(directory), "backups": [str(p) for p in reversed(backups)], "count": len(backups),
                    "backup_details": [{"path": str(p), "type": "directory" if p.is_dir() else "profile",
                                        "scope": "complete directory snapshot" if p.is_dir() else "device.json only"} for p in reversed(backups)]})
        return 0
    payload = restore_device_backup(directory, source=args.source)
    recovery = _backup_recovery(payload, directory)
    payload["next_command"] = build_relogin_command(state=directory, store_state=directory, session_path=directory / "session.json")
    emit_action_output(args, payload, f"device restore-backup: restored {payload['restored']} from {payload['from']} | type={payload['backup_type']} | scope={payload['scope']} | sessions/account materials cleared: {', '.join(payload['cleared_files']) or 'none present'}{recovery} | next: {payload['next_command']}")
    return 0

def register_device_commands(
    subparsers,
    *,
    default_state: Path | str = DEFAULT_STATE,
) -> argparse.ArgumentParser:
    """Register the `device` command group on an argparse subparsers action."""
    state_default = str(default_state)
    device = subparsers.add_parser("device", help="Manage device identities and ADI state directories.")
    device_sub = device.add_subparsers(dest="device_command", required=True)

    device_new = device_sub.add_parser("new", help="Provision a new device identity for an account.")
    device_new.add_argument("--username", required=True, help="Account username or email address.")
    device_new.add_argument("--state", default=state_default, help="Device state directory.")
    device_new.add_argument("--start-url", help="Override the provisioning start endpoint.")
    device_new.add_argument("--storefront", help="Provisioning storefront (default: 143441-1,29).")
    device_new.add_argument("--overwrite", action="store_true", help="Replace an existing identity after provisioning succeeds; keep a full directory backup.")
    device_new.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    device_new.add_argument("--cacert", help="Custom CA certificate bundle path.")
    device_new.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    device_new.set_defaults(func=_device_new)

    device_import = device_sub.add_parser(
        "import",
        help="Import a reference ADI state directory or a Hiro device directory.",
    )
    device_import.add_argument("directory", help="Source device or ADI state directory.")
    device_import.add_argument("--name", default="adi.pb", help="ADI state filename (default: adi.pb).")
    device_import.add_argument(
        "--storefront",
        default=None,
        help="Override storefront (defaults to source storefront or 143441-1,29 for reference dirs).",
    )
    device_import.add_argument("--state", default=state_default, help="Target device state directory.")
    device_import.add_argument("--overwrite", action="store_true", help="Replace identity/account files and clear saved sessions; retain unrelated files and a full backup.")
    device_import.set_defaults(func=_device_import)

    device_migrate = device_sub.add_parser("migrate-wrapper", help="Migrate a complete wrapper data directory into Hiro state.")
    device_migrate.add_argument("directory", help="Complete wrapper data directory.")
    device_migrate.add_argument("--state", default=state_default, help="Target Hiro state directory.")
    device_migrate.add_argument("--overwrite", action="store_true", help="Replace an existing target state directory.")
    device_migrate.set_defaults(func=_device_migrate_wrapper)

    device_list = device_sub.add_parser("list", help="List device directories under a state root.")
    device_list.add_argument("directory", nargs="?", default=None, help="Optional state root directory.")
    device_list.add_argument("--state", default=state_default, help="Default state directory.")
    device_list.set_defaults(func=_device_list)

    device_show = device_sub.add_parser("show", help="Show a sanitized summary of a device directory.")
    device_show.add_argument("directory", nargs="?", default=None, help="Optional device directory.")
    device_show.add_argument("--state", default=state_default, help="Default device directory.")
    device_show.set_defaults(func=_device_show)

    device_verify = device_sub.add_parser("verify", help="Verify device identity and adi.pb integrity.")
    device_verify.add_argument("directory", nargs="?", default=None, help="Optional device directory.")
    device_verify.add_argument("--state", default=state_default, help="Default device directory.")
    device_verify.add_argument("--name", default=None, help="Explicit adi*.pb filename to check.")
    device_verify.set_defaults(func=_device_verify)

    device_export = device_sub.add_parser("export", help="Export device identity files to a directory.")
    device_export.add_argument("dest", help="Destination directory for exported files.")
    device_export.add_argument("--state", default=state_default, help="Source device state directory.")
    device_export.add_argument("--include-sessions", action="store_true", help="Include saved sessions and validated Classic account materials (IC-Info.sids/media_d80.bin).")
    device_export.add_argument("--overwrite", action="store_true", help="Replace known identity/session files; clear stale files and retain unrelated files.")
    device_export.set_defaults(func=_device_export)

    device_remove = device_sub.add_parser(
        "remove",
        help="Back up a device directory to <dir>.removed-<ts> and remove it (requires --yes).",
    )
    device_remove.add_argument("directory", nargs="?", default=None, help="Optional device directory.")
    device_remove.add_argument("--state", default=state_default, help="Default device directory.")
    device_remove.add_argument("--yes", action="store_true", help="Confirm removal after backup.")
    device_remove.set_defaults(func=_device_remove)

    device_restore = device_sub.add_parser(
        "restore-backup",
        help="Restore a profile or full directory backup, preserve the current directory, and clear sessions/account materials before relogin.",
    )
    device_restore.add_argument("directory", nargs="?", default=None, help="Optional device directory.")
    device_restore.add_argument("--state", default=state_default, help="Default device directory.")
    restore_mode = device_restore.add_mutually_exclusive_group()
    restore_mode.add_argument("--from", dest="source", metavar="BACKUP", help="Profile backup file or sibling .removed-/.replaced- directory (default: newest timestamp and numeric suffix).")
    restore_mode.add_argument("--list", action="store_true", help="List available backups newest first without restoring.")
    device_restore.set_defaults(func=_device_restore_backup)

    device_slots = device_sub.add_parser(
        "slots",
        help="List remote device slots bound to the account (diagnose/resolve 3058 slot limit).",
    )
    _add_remote_slot_arguments(device_slots, state_default=state_default)
    device_slots.add_argument(
        "--full-guid",
        action="store_true",
        help="Include full remote slot GUIDs in output (masked preview by default).",
    )
    device_slots.set_defaults(func=_device_slots)

    device_unbind = device_sub.add_parser(
        "unbind",
        help="Unbind a remote slot; requires --remote and either --yes or --dry-run.",
    )
    _add_remote_slot_arguments(device_unbind, state_default=state_default)
    device_unbind.add_argument(
        "--remote",
        action="store_true",
        help="Confirm targeting a remote account device slot.",
    )
    device_unbind.add_argument(
        "--guid",
        default=None,
        help="Target remote slot GUID (exact match or unique prefix >=6 chars).",
    )
    device_unbind.add_argument(
        "--index",
        type=positive_int,
        default=None,
        help="1-based index from `hiro device slots`; indices may change. Prefer --guid or guard with --expect-guid.",
    )
    device_unbind.add_argument(
        "--expect-guid",
        default=None,
        help="Require --index to still match this full GUID from a previous `slots --full-guid` result.",
    )
    device_unbind.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview the matched remote slot without removing it.",
    )
    device_unbind.add_argument(
        "--yes",
        action="store_true",
        help="Confirm irreversible remote slot unbinding.",
    )
    device_unbind.set_defaults(func=_device_unbind)

    return device

def _read_password_argument(email: str | None, password_file: str | None) -> str | None:
    if not email:
        if password_file:
            raise ConfigError("--password-file requires --email")
        return None
    if password_file:
        return read_password_file(password_file)
    try:
        password = getpass.getpass("Password: ")
    except (EOFError, KeyboardInterrupt) as exc:
        raise ConfigError("password input cancelled; use --password-file for non-interactive authentication") from exc
    if not password:
        raise ConfigError("fresh authentication with --email requires a nonempty password")
    return password


def _make_two_factor_callback(spec: str | None):
    return two_factor_callback(spec)


def _validate_remote_arguments(args) -> tuple[float, int]:
    timeout, retries = validate_net_options(args, default_timeout=25.0)
    if args.email is not None and not args.email.strip():
        raise ConfigError("--email must not be empty")
    if not args.email and args.password_file:
        raise ConfigError("--password-file requires --email")
    if not args.email and args.two_factor is not None:
        raise ConfigError("--two-factor requires --email")
    if args.email and args.no_sap:
        raise ConfigError("--no-sap cannot be used with --email; fresh authentication requires SAP")
    if args.email and args.session:
        raise ConfigError("--session and --email select different authentication sources; use one")
    if args.pod is not None and (not args.pod or not args.pod.isdigit()):
        raise ConfigError("--pod must be a numeric pod identifier")
    if args.email or args.store_state:
        _resolve_store_profile_for_slots(state=args.state, store_state=args.store_state, required=bool(args.email))
    return timeout, retries

def _add_remote_slot_arguments(parser: argparse.ArgumentParser, *, state_default: str) -> None:
    parser.add_argument("--state", default=state_default, help="Device state directory (default: state).")
    parser.add_argument("--store-state", default=None, help="Optional store device directory (device.json for AMD/SAP).")
    parser.add_argument("--session", default=None, help="Saved session.json path (default: <state>/session.json).")
    parser.add_argument("--email", default=None, help="Optional account email for fresh in-memory direct sign-in.")
    parser.add_argument("--password-file", default=None, help="Read account password from file (used with --email; never cached).")
    parser.add_argument("--two-factor", default=None, help=TWO_FACTOR_HELP + " Requires --email.")
    parser.add_argument("--pod", default=None, help="Override store pod number (auto-detected from session cookies).")
    parser.add_argument("--bag-url", default=None, help="Override store bag URL.")
    parser.add_argument("--no-sap", action="store_true", help="Skip SAP handshake when using an existing session file.")
    parser.add_argument("--proxy", default=None, help="HTTP/HTTPS proxy URL.")
    parser.add_argument("--cacert", default=None, help="Custom CA certificate bundle path.")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    parser.add_argument("--timeout", type=float, default=25.0, help="HTTP timeout in seconds (default: 25).")
    parser.add_argument("--retries", type=int, default=1, help="HTTP retry count (default: 1).")

def _device_slots(args) -> int:
    timeout, retries = _validate_remote_arguments(args)
    two_factor = _make_two_factor_callback(args.two_factor) if args.email else None
    password = _read_password_argument(args.email, args.password_file)
    result = list_remote_device_slots(
        session_path=args.session,
        state=args.state,
        store_state=args.store_state,
        email=args.email,
        password=password,
        two_factor=two_factor,
        pod=args.pod,
        bag_url=args.bag_url,
        full_guid=bool(args.full_guid),
        use_sap=not bool(args.no_sap),
        proxy=args.proxy,
        cafile=args.cacert,
        insecure=bool(args.insecure),
        timeout=timeout,
        retries=retries,
    )
    emit_query_output(args, result)
    return 0

def _device_unbind(args) -> int:
    validate_unbind_options(
        guid=args.guid, slot_index=args.index, remote=bool(args.remote),
        yes=bool(args.yes), dry_run=bool(args.dry_run), expect_guid=args.expect_guid,
    )
    timeout, retries = _validate_remote_arguments(args)
    two_factor = _make_two_factor_callback(args.two_factor) if args.email else None
    password = _read_password_argument(args.email, args.password_file)
    result = remove_remote_device_slot(
        guid=args.guid,
        slot_index=args.index,
        expect_guid=args.expect_guid,
        remote=bool(args.remote),
        yes=bool(args.yes),
        dry_run=bool(args.dry_run),
        session_path=args.session,
        state=args.state,
        store_state=args.store_state,
        email=args.email,
        password=password,
        two_factor=two_factor,
        pod=args.pod,
        bag_url=args.bag_url,
        use_sap=not bool(args.no_sap),
        proxy=args.proxy,
        cafile=args.cacert,
        insecure=bool(args.insecure),
        timeout=timeout,
        retries=retries,
    )
    if bool(args.dry_run):
        emit_query_output(args, result)
    else:
        raw_target = result.get("target")
        target: dict[str, object] = raw_target if isinstance(raw_target, dict) else {}
        label = target.get("device_name") or target.get("guid_preview") or "unknown"
        shape = target.get("guid_shape") or ""
        target_str = f"{label} ({shape})" if shape else str(label)
        emit_action_output(
            args,
            result,
            f"device unbind: target={target_str} | pod={result.get('pod')} | method={result.get('method')} | status={result.get('http_status')}",
        )
    return 0
