"""Shared CLI parsing, credential input, and network option validation."""
from __future__ import annotations

import argparse
import math
from pathlib import Path
import re
import subprocess
import sys

from .errors import ConfigError
from .net import DEFAULT_RETRIES

TWO_FACTOR_HELP = (
    "2FA source: six-digit code, file:<path> (read once, never deleted), "
    "or cmd:<command>; omitted prompts on stderr."
)


def read_password_file(path: str | Path) -> str:
    """Read a single password, preserving spaces and removing one final line ending."""
    target = Path(path).expanduser()
    try:
        text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ConfigError("cannot read password file", path=str(target), detail=str(exc)) from exc
    if text.endswith("\n"):
        text = text[:-1]
        if text.endswith("\r"):
            text = text[:-1]
    if not text:
        raise ConfigError("password file is empty", path=str(target))
    if "\n" in text or "\r" in text:
        raise ConfigError("password file must contain one line", path=str(target))
    return text


def two_factor_callback(spec: str | None):
    """Return a validated 2FA reader; file sources are immediate and non-consuming."""
    source = spec.strip() if spec is not None else ""
    if source.startswith("file:"):
        target = Path(source[5:]).expanduser()
        if not source[5:]:
            raise ConfigError("2FA file source requires a path")

        def read() -> str:
            try:
                code = target.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeError) as exc:
                raise ConfigError("cannot read 2FA file", path=str(target), detail=str(exc)) from exc
            return _validate_code(code)
        return read
    if source.startswith("cmd:"):
        command = source[4:]
        if not command.strip():
            raise ConfigError("2FA command source requires a command")

        def run() -> str:
            try:
                result = subprocess.run(command, shell=True, text=True, capture_output=True, check=True)
            except (OSError, subprocess.SubprocessError) as exc:
                raise ConfigError("2FA command failed") from exc
            return _validate_code(result.stdout.strip())
        return run
    if source:
        code = _validate_code(source)
        return lambda: code

    def prompt() -> str:
        print("Six-digit verification code: ", end="", file=sys.stderr, flush=True)
        try:
            return _validate_code(input().strip())
        except EOFError as exc:
            raise ConfigError("2FA requires a code; use --two-factor file:<path> in non-interactive use") from exc
    return prompt


def _validate_code(code: str) -> str:
    if not re.fullmatch(r"[0-9]{6}", code):
        raise ConfigError("2FA code must contain exactly six digits")
    return code


def validate_net_options(args, *, default_timeout: float) -> tuple[float, int]:
    """Return finite positive timeout and nonnegative retry settings."""
    raw_timeout = getattr(args, "timeout", None)
    timeout = default_timeout if raw_timeout is None else float(raw_timeout)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ConfigError("--timeout must be a finite number > 0", timeout=timeout)
    retries = int(getattr(args, "retries", DEFAULT_RETRIES))
    if retries < 0:
        raise ConfigError("--retries must be >= 0", retries=retries)
    return timeout, retries


def positive_int(value: str) -> int:
    """Parse a positive integer or report an argparse usage error."""
    try:
        result = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if result <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return result


class HiroArgumentParser(argparse.ArgumentParser):
    """Disable ambiguous abbreviations and keep validation errors inside argparse."""

    intermixed_urls: bool = False
    _parsing_intermixed: bool = False

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def _get_value(self, action, arg_string):
        try:
            return super()._get_value(action, arg_string)
        except ConfigError as exc:
            raise argparse.ArgumentError(action, str(exc)) from exc

    def parse_known_args(self, args=None, namespace=None):
        """Parse URL intermixing and let explicit modes replace config defaults."""
        tokens = list(sys.argv[1:] if args is None else args)
        if getattr(self, "intermixed_urls", False) and not getattr(self, "_parsing_intermixed", False):
            self._parsing_intermixed = True
            try:
                parsed, extras = self.parse_known_intermixed_args(tokens, namespace)
            finally:
                self._parsing_intermixed = False
        else:
            parsed, extras = super().parse_known_args(tokens, namespace)
        # An explicit member supersedes conflicting configuration defaults. argparse
        # only checks explicit CLI members for mutual exclusion, not their defaults.
        before_separator = tokens[:tokens.index("--")] if "--" in tokens else tokens
        options = {token.split("=", 1)[0] for token in before_separator if token.startswith("-")}
        for group in self._mutually_exclusive_groups:
            explicit = [a for a in group._group_actions if options.intersection(a.option_strings)]
            if explicit:
                selected = explicit[-1]
                for action in group._group_actions:
                    if action.dest != selected.dest:
                        if isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
                            setattr(parsed, action.dest, not isinstance(action, argparse._StoreTrueAction))
                        elif isinstance(action, argparse._StoreAction):
                            setattr(parsed, action.dest, None)
            elif sum(bool(getattr(parsed, a.dest, False)) for a in group._group_actions if isinstance(a, argparse._StoreTrueAction)) > 1:
                self.error("conflicting configuration defaults: " + ", ".join(a.option_strings[0] for a in group._group_actions))
        return parsed, extras
