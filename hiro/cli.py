"""Command line interface: python -m hiro {run,login,device,session,doctor,identity,link,spc,ckc}.

Subcommands
-----------
run       Resolve a media link, acquire the key, and decrypt.
login     Sign in to the account and store.
device    Manage device identities and ADI state directories.
session   Inspect or verify saved store session files.
doctor    Inspect local capabilities or probe remote endpoints.
identity  Derive android_id and GUID from an identifier.
link      Parse a media URL into resource identifiers.
spc       Build an SPC v2 message and its session materials.
ckc       Unwrap a CKC payload using saved SPC materials.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import ckc as ckc_mod
from . import spc as spc_mod
from .device_cli import register_device_commands
from .errors import ConfigError, HiroError
from .identity import build_identity, identity_from_username
from .log import get_logger, setup_logging
from .media_pipeline import DEFAULT_CONCURRENCY, MAX_CONCURRENCY, MIN_CONCURRENCY, validate_concurrency
from .net import DEFAULT_RETRIES
from .runtime import Runtime
from .session import check_session_online, resolve_session_target, summarize_session_file
from .urls import DEFAULT_NAME_TEMPLATE, SUPPORTED_QUALITIES, parse_link, read_batch_file

DEFAULT_STATE = Path('state')
_log = get_logger('cli')


def _identity(args) -> int:
    identity = (
        identity_from_username(args.username)
        if args.username
        else build_identity(args.android_id)
    )
    print(json.dumps(identity.to_dict(), indent=2, ensure_ascii=False))
    return 0


def _link(args) -> int:
    print(json.dumps(parse_link(args.url).to_dict(), indent=2, ensure_ascii=False))
    return 0


def _spc(args) -> int:
    artifact = spc_mod.build_spc(
        Path(args.cert).read_bytes(), args.key_uri, int(args.adam_id),
        config=args.config, seed=args.seed,
    )
    Path(args.out).write_bytes(artifact.data)
    materials = Path(args.out).with_suffix('.materials.json')
    materials.write_text(json.dumps(artifact.materials.to_dict(), indent=2), encoding='utf-8')
    print(json.dumps({'spc': args.out, 'materials': str(materials), 'bytes': len(artifact.data)}, indent=2))
    return 0


def _ckc(args) -> int:
    materials = spc_mod.SpcMaterials.from_dict(json.loads(Path(args.materials).read_text(encoding='utf-8')))
    message = ckc_mod.parse_ckc(Path(args.ckc).read_bytes())
    result = ckc_mod.unwrap_ckc(message, r1=materials.r1,
                               anti_replay_seed=materials.anti_replay_seed, sk=materials.sk)
    print(json.dumps({'key_hex': result.key.hex(), 'iv_hex': result.iv.hex()}, indent=2))
    return 0


def _read_secret(path: str | None, prompt: str) -> str:
    if path:
        return Path(path).read_text(encoding='utf-8').strip()
    import getpass
    return getpass.getpass(prompt)


def _two_factor(channel: str | None):
    if not channel:
        def prompt() -> str:
            _log.warning('需要 6 位双重认证（2FA）验证码（请在受信设备上查看）')
            return input('verification code: ').strip()
        return prompt
    if channel.startswith('file:'):
        import time
        target = Path(channel[5:])

        def read() -> str:
            _log.warning('等待 6 位 2FA 验证码文件：%s', target)
            for _ in range(200):
                if target.exists():
                    code = target.read_text(encoding='utf-8').strip()
                    target.unlink()
                    return code
                time.sleep(3)
            raise HiroError('timed out waiting for ' + str(target))
        return read
    if channel.startswith('cmd:'):
        import subprocess
        return lambda: subprocess.check_output(channel[4:], shell=True, text=True).strip()
    raise HiroError('unknown 2FA channel: ' + channel)


def _verification(args):
    from .backends.port import SMS, VerificationOptions

    if not getattr(args, 'sms', False):
        return VerificationOptions()
    if args.sms_phone:
        return VerificationOptions(method=SMS, phone_number_id=int(args.sms_phone))

    def select(choices):
        if len(choices) == 1:
            return choices[0].id
        for index, choice in enumerate(choices, 1):
            print('%d) %s' % (index, choice.number or choice.id))
        answer = input('trusted phone number: ').strip()
        if not answer.isdigit() or not 0 < int(answer) <= len(choices):
            raise HiroError('no such trusted phone number: ' + answer)
        return choices[int(answer) - 1].id

    return VerificationOptions(method=SMS, select_phone=select)


def _validate_net_options(args, *, default_timeout: float) -> tuple[float, int]:
    raw_timeout = getattr(args, 'timeout', None)
    timeout = default_timeout if raw_timeout is None else float(raw_timeout)
    if timeout <= 0:
        raise ConfigError('--timeout must be > 0', timeout=timeout)
    retries = int(getattr(args, 'retries', DEFAULT_RETRIES))
    if retries < 0:
        raise ConfigError('--retries must be >= 0', retries=retries)
    return timeout, retries


def _login(args) -> int:
    timeout, retries = _validate_net_options(args, default_timeout=30.0)
    runtime = Runtime.create(args.state, proxy=args.proxy, cafile=args.cacert,
                             insecure=args.insecure,
                             backend=getattr(args, 'backend', 'port'),
                             timeout=timeout, retries=retries)
    password = _read_secret(args.password_file, 'account password: ')
    store_state = getattr(args, 'store_state', None)
    if store_state is None:
        store_state = args.state
    kwargs = {
        'store_state': store_state,
        'use_pet': getattr(args, 'use_pet', None),
    }
    if getattr(args, 'session_out', None):
        kwargs['session_out'] = args.session_out
    if getattr(args, 'platform', None):
        kwargs['platform'] = args.platform
    result = runtime.login(args.email, password, _two_factor(args.two_factor),
                           _verification(args), **kwargs)
    print(json.dumps(result, indent=2))
    return 0


def _run(args) -> int:
    timeout, retries = _validate_net_options(args, default_timeout=30.0)
    urls = list(getattr(args, 'urls', ()) or ())
    batch_file = getattr(args, 'batch_file', None)
    if batch_file:
        urls.extend(read_batch_file(batch_file))
    if not urls:
        raise ConfigError('provide at least one URL or --batch-file <path>')
    runtime = Runtime.create(args.state, proxy=args.proxy, cafile=args.cacert,
                             insecure=args.insecure,
                             backend=getattr(args, 'backend', 'port'),
                             timeout=timeout, retries=retries)
    store_state = getattr(args, 'store_state', None)
    if store_state is None:
        store_state = args.state
    kwargs = {
        'store_state': store_state,
        'source': getattr(args, 'source', 'subplayback'),
    }
    if getattr(args, 'session', None):
        kwargs['session_path'] = args.session
    if getattr(args, 'cert', None):
        kwargs['cert_path'] = args.cert
    if getattr(args, 'tracks', None):
        kwargs['tracks'] = args.tracks
    if getattr(args, 'overwrite', False):
        kwargs['overwrite'] = True
    if getattr(args, 'name_template', None) is not None:
        kwargs['name_template'] = args.name_template
    if getattr(args, 'no_metadata', False):
        kwargs['embed_metadata'] = False
    if getattr(args, 'no_artwork', False):
        kwargs['embed_artwork'] = False
    if getattr(args, 'artwork_size', None) is not None and args.artwork_size != 600:
        kwargs['artwork_size'] = args.artwork_size
    if getattr(args, 'no_faststart', False):
        kwargs['faststart'] = False
    if not getattr(args, 'fetch_lyrics', True):
        kwargs['fetch_lyrics'] = False
    concurrency = validate_concurrency(getattr(args, 'concurrency', DEFAULT_CONCURRENCY))
    if concurrency != DEFAULT_CONCURRENCY:
        kwargs['concurrency'] = concurrency
    if getattr(args, 'relogin', False):
        kwargs['relogin'] = True
        if getattr(args, 'email', None):
            kwargs['email'] = args.email
        pw_file = getattr(args, 'password_file', None)
        if pw_file:
            kwargs['password_file'] = pw_file
            kwargs['password_provider'] = lambda _p=pw_file: _read_secret(_p, 'password: ')
        elif sys.stdin is not None and sys.stdin.isatty():
            kwargs['password_provider'] = lambda: _read_secret(None, 'password: ')
        if getattr(args, 'two_factor', None):
            kwargs['two_factor'] = _two_factor(args.two_factor)
        elif sys.stdin is not None and sys.stdin.isatty():
            kwargs['two_factor'] = _two_factor(None)
        if getattr(args, 'sms', False) or getattr(args, 'sms_phone', None):
            kwargs['verification'] = _verification(args)
        if getattr(args, 'use_pet', False):
            kwargs['use_pet'] = True
        if getattr(args, 'platform', None):
            kwargs['login_platform'] = args.platform
    if getattr(args, 'skip_precheck', False):
        kwargs['skip_precheck'] = True
    if batch_file or len(urls) > 1:
        summary = runtime.run_batch(urls, args.quality, args.out, **kwargs)
    else:
        summary = runtime.run(urls[0], args.quality, args.out, **kwargs)
    fps_cert = summary.get('fps_cert') if isinstance(summary, dict) else None
    if isinstance(fps_cert, dict) and not getattr(runtime, '_fps_cert_logged', False):
        cert_source = fps_cert.get('source')
        cert_loc = fps_cert.get('path', '')
        if cert_source == 'fetched':
            _log.info('FPS certificate fetched and cached at %s', cert_loc)
        elif cert_source == 'cache':
            _log.info('FPS certificate loaded from cache: %s', cert_loc)
        elif cert_source == 'explicit':
            _log.info('FPS certificate loaded from --cert: %s', cert_loc)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if isinstance(summary, dict) and summary.get('mode') == 'batch' and int(summary.get('failed_count', 0)) > 0:
        return 1
    return 0


def _doctor(args) -> int:
    timeout, retries = _validate_net_options(args, default_timeout=15.0)
    if getattr(args, 'net', False):
        from .doctor import probe_endpoints
        from .net import HttpClient
        http = HttpClient(timeout=timeout, proxy=args.proxy, cafile=args.cacert,
                          insecure=args.insecure, retries=retries)
        print(json.dumps(probe_endpoints(http), indent=2, ensure_ascii=False))
        return 0
    from .doctor import build_doctor_report
    report = build_doctor_report(
        state_dir=getattr(args, 'state', str(DEFAULT_STATE)),
        cert_path=getattr(args, 'cert', None),
        selftest=bool(getattr(args, 'selftest', False)),
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


def _session_show(args) -> int:
    target = resolve_session_target(
        getattr(args, "path", None),
        session=getattr(args, "session", None),
        state=getattr(args, "state", str(DEFAULT_STATE)),
    )
    summary = summarize_session_file(target)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def _session_check(args) -> int:
    timeout, retries = _validate_net_options(args, default_timeout=15.0)
    target = resolve_session_target(
        getattr(args, "path", None),
        session=getattr(args, "session", None),
        state=getattr(args, "state", str(DEFAULT_STATE)),
    )
    result = check_session_online(
        target,
        store_state=getattr(args, "store_state", None),
        state=getattr(args, "state", str(DEFAULT_STATE)),
        proxy=getattr(args, "proxy", None),
        cafile=getattr(args, "cacert", None),
        insecure=bool(getattr(args, "insecure", False)),
        timeout=timeout,
        retries=retries,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if not result.get("valid", False):
        _log.error(
            "session check failed (%s): %s",
            result.get("reason") or result.get("status") or "invalid",
            result.get("guidance") or "请重新运行 `hiro login`",
        )
        return 1
    return 0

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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hiro",
        description="Pure Python key acquisition and sample decryption toolkit.",
    )
    parser.add_argument("--version", action="version", version=f"hiro {__version__}")
    _add_logging_arguments(parser, suppress_default=False)
    sub = parser.add_subparsers(dest="command", required=True)

    identity = sub.add_parser("identity", help="Derive android_id and GUID from an identifier.")
    group = identity.add_mutually_exclusive_group(required=True)
    group.add_argument("--username", help="Account username or email address.")
    group.add_argument("--android-id", help="16-hex Android ID.")
    identity.set_defaults(func=_identity)

    link = sub.add_parser("link", help="Parse a media URL into resource identifiers.")
    link.add_argument("url", help="Media link URL to parse.")
    link.set_defaults(func=_link)

    spc = sub.add_parser("spc", help="Build an SPC v2 message and its session materials.")
    spc.add_argument("--cert", required=True, help="FPS certificate DER path.")
    spc.add_argument("--key-uri", required=True, help="Content key URI (skd://...).")
    spc.add_argument("--adam-id", required=True, help="Numeric track adamId.")
    spc.add_argument("--config", help="Optional hex device config identifier.")
    spc.add_argument("--seed", type=int, help="Optional deterministic RNG seed.")
    spc.add_argument("-o", "--out", required=True, help="Output path for the generated SPC.")
    spc.set_defaults(func=_spc)

    ckc = sub.add_parser("ckc", help="Unwrap a CKC payload using saved SPC materials.")
    ckc.add_argument("--ckc", required=True, help="Path to the CKC binary payload.")
    ckc.add_argument("--materials", required=True, help="Path to the .materials.json file.")
    ckc.set_defaults(func=_ckc)

    register_device_commands(sub, default_state=DEFAULT_STATE)

    login = sub.add_parser(
        "login",
        help="默认密码直连 Android native 商店登录（可选 --use-pet 经 GSA PET 加速）。",
        description="默认直接通过密码直连 Android native 商店登录（无需主设备 GSA 档案）；仅在显式指定 --use-pet 时启用 GSA + PET。",
    )
    login.add_argument("--email", required=True, help="Account email address.")
    login.add_argument("--password-file", help="Path to a file containing the account password.")
    login.add_argument("--two-factor", help="2FA code source (file:<path> or cmd:<command>).")
    login.add_argument(
        "--sms",
        action="store_true",
        help="Force the SMS verification channel when the account requests 2FA.",
    )
    login.add_argument("--sms-phone", help="Trusted phone number identifier for SMS verification.")
    login.add_argument("--state", default=str(DEFAULT_STATE), help="Account state directory (default: state).")
    login.add_argument(
        "--store-state",
        default=None,
        help="Store profile directory (defaults to --state).",
    )
    login.add_argument(
        "--session-out",
        default=None,
        help="Optional run-compatible session JSON output path (defaults to <state>/session.json).",
    )
    login.add_argument(
        "--platform",
        choices=("auto", "android", "macos"),
        default=None,
        help="Store login platform domain (default: auto by store device profile).",
    )
    pet = login.add_mutually_exclusive_group()
    pet.add_argument(
        "--use-pet",
        dest="use_pet",
        action="store_const",
        const=True,
        help="可选：经 GSA PET 免 2FA 加速（需主设备档案）。",
    )
    pet.add_argument(
        "--no-pet",
        dest="use_pet",
        action="store_const",
        const=False,
        help="兼容别名（已为默认行为）：密码直连 Android native 商店登录。",
    )
    login.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    login.add_argument("--cacert", help="Custom CA certificate bundle path.")
    login.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    login.add_argument(
        "--backend",
        choices=("port", "native"),
        default="port",
        help="Auth backend to use (default: port).",
    )
    login.set_defaults(func=_login, use_pet=None)

    run = sub.add_parser("run", help="Resolve song/album/playlist links, acquire keys, and decrypt.")
    run.add_argument("urls", nargs="*", metavar="URL", help="One or more media link URLs (song, album, playlist, or video).")
    run.add_argument("--batch-file", default=None, help="Path to a text file with one URL per line (# comments and blank lines ignored).")
    run.add_argument("--tracks", default=None, help="1-based track selection for albums/playlists (e.g. 1,3,5-7).")
    run.add_argument("--quality", choices=SUPPORTED_QUALITIES, default="alac", help="Preferred audio quality (default: alac).")
    run.add_argument("--name-template", default=None, help=f"Filename template for directory/batch output (default: {DEFAULT_NAME_TEMPLATE}).")
    run.add_argument("--artwork-size", type=int, default=600, help="Square artwork dimension in pixels (default: 600).")
    run.add_argument("--no-metadata", action="store_true", help="Skip writing MP4 metadata tags.")
    run.add_argument("--no-artwork", action="store_true", help="Skip downloading and embedding cover artwork.")
    run.add_argument("--no-faststart", action="store_true", help="Disable M4A faststart remuxing (moov before mdat).")
    lyrics_group = run.add_mutually_exclusive_group()
    lyrics_group.add_argument(
        "--lyrics",
        dest="fetch_lyrics",
        action="store_true",
        help="Fetch TTML lyrics via apiToken -> createAmpToken (cached in session.json) and embed ©lyr (default).",
    )
    lyrics_group.add_argument(
        "--no-lyrics",
        dest="fetch_lyrics",
        action="store_false",
        help="Skip fetching and embedding TTML lyrics.",
    )
    run.set_defaults(fetch_lyrics=True)
    run.add_argument(
        "--source",
        choices=("subplayback", "enhanced-hls"),
        default="subplayback",
        help="Playback dispatch source (default: subplayback).",
    )
    run.add_argument("-o", "--out", help="Output file path (single track) or directory (album/playlist/batch; default dir: out).")
    run.add_argument("--overwrite", action="store_true", help="Overwrite existing output files instead of refusing.")
    run.add_argument("--state", default=str(DEFAULT_STATE), help="Account state directory (default: state).")
    run.add_argument(
        "--store-state",
        default=None,
        help="Store profile directory (defaults to --state).",
    )
    run.add_argument(
        "--session",
        default=None,
        help="Optional store session JSON path (supports login session.json or <state>/store.json).",
    )
    run.add_argument(
        "--cert",
        default=None,
        help="Optional FPS certificate DER path (overrides auto-fetched cache at <state>/fps_cert.der).",
    )
    run.add_argument(
        "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help=f"Concurrent segment download workers ({MIN_CONCURRENCY}-{MAX_CONCURRENCY}, default: {DEFAULT_CONCURRENCY}).",
    )
    run.add_argument(
        "--relogin",
        action="store_true",
        help="Automatically re-authenticate once when the session expires (reads --password-file or prompts; never caches password).",
    )
    run.add_argument("--email", default=None, help="Account email used when --relogin is triggered.")
    run.add_argument("--password-file", default=None, help="Password file read on demand when --relogin is triggered.")
    run.add_argument("--two-factor", default=None, help="Optional 2FA code source for --relogin (file:<path> or cmd:<command>).")
    run.add_argument("--sms", action="store_true", help="Force SMS verification if --relogin requests 2FA.")
    run.add_argument("--sms-phone", default=None, help="Trusted phone number identifier for SMS verification during --relogin.")
    run.add_argument("--use-pet", action="store_true", help="Use GSA PET flow if --relogin is triggered.")
    run.add_argument(
        "--platform",
        choices=("auto", "android", "macos"),
        default=None,
        help="Store login platform domain if --relogin is triggered.",
    )
    run.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    run.add_argument("--cacert", help="Custom CA certificate bundle path.")
    run.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    run.add_argument(
        "--backend",
        choices=("port", "native"),
        default="port",
        help="Auth backend to use (default: port).",
    )
    run.add_argument(
        "--skip-precheck",
        action="store_true",
        help="Skip the lightweight subscription precheck before playback dispatch.",
    )
    run.set_defaults(func=_run)

    doctor = sub.add_parser("doctor", help="Inspect local capabilities or probe remote endpoints.")
    doctor.add_argument("--net", action="store_true", help="Probe remote endpoints over the network.")
    doctor.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    doctor.add_argument("--cacert", help="Custom CA certificate bundle path.")
    doctor.add_argument("--state", default=str(DEFAULT_STATE), help="Account/store state directory to inspect (default: state).")
    doctor.add_argument("--cert", default=None, help="Optional FPS certificate DER path to validate.")
    doctor.add_argument("--selftest", action="store_true", help="Run offline kotone SPC/GUID self-test checks.")
    doctor.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    doctor.set_defaults(func=_doctor)

    session_cmd = sub.add_parser(
        "session",
        help="Inspect local session summaries or verify session validity online.",
    )
    session_sub = session_cmd.add_subparsers(dest="session_command", required=True)

    session_show = session_sub.add_parser(
        "show",
        help="Summarize local session.json metadata without printing credential values.",
    )
    session_show.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Optional session JSON path or directory containing session.json.",
    )
    session_show.add_argument(
        "--session",
        default=None,
        help="Explicit store session JSON path (overrides --state).",
    )
    session_show.add_argument(
        "--state",
        default=str(DEFAULT_STATE),
        help="State directory containing session.json (default: state).",
    )
    session_show.set_defaults(func=_session_show)

    session_check = session_sub.add_parser(
        "check",
        help="Perform a lightweight online check (<=2 requests) of session validity.",
    )
    session_check.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Optional session JSON path or directory containing session.json.",
    )
    session_check.add_argument(
        "--session",
        default=None,
        help="Explicit store session JSON path (overrides --state).",
    )
    session_check.add_argument(
        "--state",
        default=str(DEFAULT_STATE),
        help="State directory containing session.json (default: state).",
    )
    session_check.add_argument(
        "--store-state",
        default=None,
        help="Optional store device profile directory containing device.json.",
    )
    session_check.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    session_check.add_argument("--cacert", help="Custom CA certificate bundle path.")
    session_check.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    session_check.set_defaults(func=_session_check)

    for sub_p in (login, run, doctor, session_check):
        sub_p.add_argument(
            "--timeout", type=float, default=None,
            help="HTTP request timeout in seconds (default: 30.0, doctor/session check: 15.0).",
        )
        sub_p.add_argument(
            "--retries", type=int, default=DEFAULT_RETRIES,
            help="Max automatic retries for idempotent GET/HEAD connection/read-timeout errors (default: 2).",
        )
    _attach_logging_to_subparsers(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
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