"""CLI subcommand registration for `hiro device` identity management."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from . import __version__
from .device_admin import (
    DEFAULT_STOREFRONT,
    DEVICE_FILE,
    detect_directory_layout,
    export_device,
    import_device_dir,
    list_devices,
    remove_device,
    show_device,
    verify_device,
)
from .errors import HiroError
from .log import get_logger, setup_logging
from .runtime import Runtime

DEFAULT_STATE = Path("state")
_log = get_logger("device")


def _resolve_target(args) -> str:
    explicit = getattr(args, "directory", None)
    return explicit if explicit else args.state


def _device_new(args) -> int:
    runtime = Runtime.create(
        args.state,
        proxy=args.proxy,
        cafile=args.cacert,
        insecure=args.insecure,
        backend=getattr(args, "backend", "port"),
    )
    profile = runtime.provision_device(args.username, start_url=args.start_url)
    print(
        json.dumps(
            {
                "android_id": profile.android_id,
                "guid": profile.guid,
                "storefront": profile.storefront,
                "state": str(runtime.state_dir),
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


def _device_import(args) -> int:
    src = Path(args.directory).expanduser()
    is_hiro_dir = src.is_dir() and (src / DEVICE_FILE).is_file()
    # Preserve existing runtime.import_device path for reference/missing directories.
    if not is_hiro_dir:
        runtime = Runtime.create(
            args.state,
            proxy=args.proxy,
            cafile=args.cacert,
            insecure=args.insecure,
        )
        storefront = args.storefront or "143441-1,29"
        profile = runtime.import_device(args.directory, args.name, storefront=storefront)
        print(
            json.dumps(
                {
                    "guid": profile.guid,
                    "storefront": profile.storefront,
                    "profile": hex(profile.state.profile),
                    "state": str(runtime.state_dir),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    result = import_device_dir(
        args.directory,
        args.state,
        adi_name=args.name,
        storefront=args.storefront,
        overwrite=getattr(args, "overwrite", False),
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


def _device_list(args) -> int:
    root = _resolve_target(args)
    devices = list_devices(root)
    print(
        json.dumps(
            {"state_root": str(root), "count": len(devices), "devices": devices},
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


def _device_show(args) -> int:
    summary = show_device(_resolve_target(args))
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def _device_verify(args) -> int:
    result = verify_device(_resolve_target(args), adi_name=getattr(args, "name", None))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["ok"] else 1


def _device_export(args) -> int:
    result = export_device(
        args.state,
        args.dest,
        include_sessions=getattr(args, "include_sessions", False),
        overwrite=getattr(args, "overwrite", False),
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


def _device_remove(args) -> int:
    result = remove_device(_resolve_target(args), yes=getattr(args, "yes", False))
    print(json.dumps(result, indent=2, ensure_ascii=False))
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
    device_new.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    device_new.add_argument("--cacert", help="Custom CA certificate bundle path.")
    device_new.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    device_new.add_argument(
        "--backend",
        choices=("port", "native"),
        default="port",
        help="Auth backend to use (default: port).",
    )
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
    device_import.add_argument("--overwrite", action="store_true", help="Overwrite existing target files.")
    device_import.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    device_import.add_argument("--cacert", help="Custom CA certificate bundle path.")
    device_import.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    device_import.set_defaults(func=_device_import)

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
    device_export.add_argument("--include-sessions", action="store_true", help="Include saved session files.")
    device_export.add_argument("--overwrite", action="store_true", help="Overwrite existing destination files.")
    device_export.set_defaults(func=_device_export)

    device_remove = device_sub.add_parser(
        "remove",
        help="Back up a device directory to <dir>.removed-<ts> and remove it (requires --yes).",
    )
    device_remove.add_argument("directory", nargs="?", default=None, help="Optional device directory.")
    device_remove.add_argument("--state", default=state_default, help="Default device directory.")
    device_remove.add_argument("--yes", action="store_true", help="Confirm removal after backup.")
    device_remove.set_defaults(func=_device_remove)

    return device


def _add_logging_arguments(parser: argparse.ArgumentParser, *, suppress_default: bool = False) -> None:
    default = argparse.SUPPRESS if suppress_default else False
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=default,
        help="Enable verbose DEBUG logging on stderr (includes sanitized HTTP requests).",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=default,
        help="Suppress progress logs on stderr (errors only).",
    )


def _attach_logging_to_subparsers(parser: argparse.ArgumentParser) -> None:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for subparser in action.choices.values():
                _add_logging_arguments(subparser, suppress_default=True)
                _attach_logging_to_subparsers(subparser)


def build_device_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hiro", description="Hiro device identity management.")
    parser.add_argument("--version", action="version", version=f"hiro {__version__}")
    _add_logging_arguments(parser, suppress_default=False)
    sub = parser.add_subparsers(dest="command", required=True)
    register_device_commands(sub)
    _attach_logging_to_subparsers(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_device_parser()
    args = parser.parse_args(argv)
    setup_logging(
        verbose=bool(getattr(args, 'verbose', False)),
        quiet=bool(getattr(args, 'quiet', False)),
    )
    try:
        return args.func(args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1
    except HiroError as error:
        _log.error("%s", error)
        return 2
    except Exception as exc:  # boundary: report and fail cleanly
        _log.error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
