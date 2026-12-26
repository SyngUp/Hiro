"""Command-line integration for uploading local audio with a saved session."""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from .cli_support import positive_int, validate_net_options
from .errors import ConfigError
from .log import emit_action_output, format_bytes, redact_text


def _format_upload_summary(result: dict[str, Any], *, verify: bool, mode: str = 'auto') -> str:
    dry_run = result.get('mode') == 'upload-dry-run'
    label = 'upload dry-run' if dry_run else 'upload'
    total = int(result.get('total', 0))
    succeeded = int(result.get('succeeded_count', 0))
    failed = int(result.get('failed_count', 0))
    lines = [f'{label}: {succeeded}/{total} succeeded, {failed} failed']
    for item in result.get('items', []):
        source = redact_text(str(item.get('source', 'unknown')))
        if not item.get('ok'):
            error = redact_text(str(item.get('error') or 'failed'))
            context = [f"stage={item.get('stage', 'unknown')}", f"code={item.get('code', 'upload_failed')}"]
            if item.get('cloud_id'):
                context.append(f"cloud_id={item['cloud_id']}")
            if item.get('work_completed'):
                context.append('work=complete')
            if item.get('library_verified'):
                context.append('library=verified')
            context.append(f"retryable={'yes' if item.get('retryable') else 'no'}")
            lines.append(f"  failed: {source}: {error} | {' | '.join(context)}")
            if item.get('next_step'):
                lines.append('    ' + redact_text(str(item['next_step'])))
            continue
        if dry_run:
            lines.append(f'  prepared: {source}')
            continue
        status = [f"work={'complete' if item.get('work_completed') else 'pending'}"]
        for field, name in (('library_verified', 'library'), ('media_verified', 'media')):
            if field == 'media_verified' and (not verify or mode == 'fingerprint' or item.get('verification') == 'library-only'):
                value = 'skipped'
            else:
                value = 'verified' if item.get(field) else 'unverified'
            status.append(f'{name}={value}')
        if mode == 'fingerprint' or item.get('verification') == 'library-only':
            status.append('verification=library-only')
        status.append(f"source_size={format_bytes(int(item.get('source_size', item.get('prepared', {}).get('size', 0)) or 0))}")
        status.append(f"transferred={format_bytes(int(item.get('transferred_bytes', item.get('uploaded_bytes', 0)) or 0))}")
        if item.get('skip_reason'):
            status.append('reason=' + str(item['skip_reason']))
        status.append(f"transcoded={'yes' if item.get('transcoded') else 'no'}")
        action = 'reused' if item.get('reused') else ('matched' if item.get('matched') else ('added (fingerprint)' if mode == 'fingerprint' else 'uploaded'))
        lines.append(f"  {action}: {source} | {' | '.join(status)}")
    return '\n'.join(lines)


def _upload(args) -> int:
    if args.files[0] == 'fingerprint':
        return _compute_fingerprint(args)
    if args.output is not None or args.duration is not None or args.overwrite:
        raise ConfigError('--output, --duration, and --overwrite are only available for upload fingerprint')
    timeout, retries = validate_net_options(args, default_timeout=30.0)
    if args.insecure:
        raise ConfigError('upload requires TLS certificate verification; use --cacert for a custom CA')
    if not math.isfinite(args.deadline) or args.deadline <= 0:
        raise ConfigError('--deadline must be a finite number > 0')
    if len(args.files) > 1 and (args.title is not None or args.track_number is not None):
        raise ConfigError('--title and --track-number require exactly one input file')
    for name in ('bitrate', 'track_number', 'track_count', 'year'):
        value = getattr(args, name)
        if value is not None and value <= 0:
            raise ConfigError(f"--{name.replace('_', '-')} must be a positive integer")
    if args.track_number is not None and args.track_count is not None and args.track_number > args.track_count:
        raise ConfigError('--track-number must not exceed --track-count')
    if args.transcode not in ('auto', 'always', 'never'):
        raise ConfigError('--transcode must be auto, always, or never')
    if args.mode not in ('auto', 'file', 'fingerprint'):
        raise ConfigError('--mode must be auto, file, or fingerprint')
    if args.fingerprint_file is not None and len(args.files) != 1:
        raise ConfigError('--fingerprint-file requires exactly one input file')
    if args.fingerprint_file is not None and args.mode == 'file':
        raise ConfigError('--fingerprint-file cannot be combined with --mode file')

    from .upload import UploadOptions, upload_files

    options = UploadOptions(
        state=args.state, store_state=args.store_state, session_file=args.session,
        proxy=args.proxy, cafile=args.cacert, insecure=False, timeout=timeout,
        retries=retries, deadline=args.deadline, verify=args.verify,
        transcode=args.transcode, bitrate=args.bitrate, title=args.title,
        artist=args.artist, album=args.album, album_artist=args.album_artist,
        track_number=args.track_number, track_count=args.track_count, year=args.year,
        mode=args.mode, fingerprint_file=Path(args.fingerprint_file).expanduser() if args.fingerprint_file else None,
    )
    paths = [Path(path).expanduser() for path in args.files]
    if args.dry_run:
        result = upload_files(paths, options, dry_run=True)
    else:
        result = upload_files(paths, options)
    for item in result.get('items', []):
        if item.get('error'):
            item['error'] = redact_text(str(item['error']))
    emit_action_output(args, result, _format_upload_summary(result, verify=args.verify, mode=args.mode))
    return 1 if int(result.get('failed_count', 0)) else 0


def _compute_fingerprint(args) -> int:
    if len(args.files) != 2:
        raise ConfigError('upload fingerprint requires exactly one source file')
    if args.dry_run or args.fingerprint_file is not None:
        raise ConfigError('--dry-run and --fingerprint-file are upload options; local fingerprint calculation writes a bundle')
    duration = 120.0 if args.duration is None else args.duration
    if not math.isfinite(duration) or duration <= 0:
        raise ConfigError('--duration must be a finite number > 0')
    from .upload import compute_fingerprint

    source = Path(args.files[1]).expanduser()
    output = Path(args.output).expanduser() if args.output else None
    result = compute_fingerprint(source, output, duration=duration, overwrite=args.overwrite)
    destination = result.get('output') or output or source.with_suffix(source.suffix + '.fingerprint.json')
    emit_action_output(args, result, f'fingerprint: saved {redact_text(str(destination))}')
    return 0


def register_upload_command(subparsers, *, default_state: Path) -> None:
    """Register the upload command, its options, and local fingerprint calculation."""
    parser = subparsers.add_parser(
        'upload', help='Upload local audio files using an existing login session.',
        description='Upload local audio or fingerprint bundles using a saved session. Use upload fingerprint FILE to compute a local acoustic fingerprint without network requests.',
        epilog='Examples: hiro upload song.m4a --mode auto; hiro upload fingerprint song.flac -o song.fingerprint.json. To upload a file literally named fingerprint, use ./fingerprint.',
    )
    parser.add_argument('files', nargs='+', metavar='FILE', help='Local audio files to upload.')
    parser.add_argument('--mode', choices=('auto', 'file', 'fingerprint'), default='auto',
                        help='auto: fingerprint matching with file fallback; file: direct file upload; fingerprint: matching only (default: auto).')
    parser.add_argument('--fingerprint-file', help='Use a precomputed fingerprint for exactly one source file.')
    parser.add_argument('--state', default=str(default_state), help='Account state directory (default: state).')
    parser.add_argument('--store-state', help='Store profile directory (defaults to --state).')
    parser.add_argument('--session', help='Saved session file (defaults to the account session).')
    parser.add_argument('--proxy', help='HTTP/HTTPS proxy URL.')
    parser.add_argument('--cacert', help='Custom CA certificate bundle path.')
    parser.add_argument('--insecure', action='store_true', help='Disable TLS certificate verification (refused for uploads).')
    parser.add_argument('--timeout', type=float, default=30.0, help='HTTP request timeout in seconds (default: 30).')
    parser.add_argument('--retries', type=int, default=0, help='Automatic retry count (default: 0).')
    parser.add_argument('--deadline', type=float, default=300.0, help='Upload completion deadline in seconds (default: 300).')
    parser.add_argument('--no-verify', dest='verify', action='store_false', default=True, help='Skip media verification; the library entry and TLS certificates are still verified.')
    parser.add_argument('--transcode', choices=('auto', 'always', 'never'), default='auto', help='AAC conversion policy (default: auto).')
    parser.add_argument('--bitrate', type=positive_int, default=256, help='AAC conversion bitrate in kbps (default: 256).')
    for flag in ('title', 'artist', 'album', 'album-artist'):
        parser.add_argument(f'--{flag}', help=f"Override {flag.replace('-', ' ')} metadata.")
    for flag in ('track-number', 'track-count', 'year'):
        parser.add_argument(f'--{flag}', type=positive_int, help=f"Override {flag.replace('-', ' ')} metadata.")
    parser.add_argument('--dry-run', action='store_true', help='Prepare and inspect local media without network requests or uploading.')
    fingerprint = parser.add_argument_group('Local fingerprint calculation: upload fingerprint FILE')
    fingerprint.add_argument('-o', '--output', help='Fingerprint bundle output path (default: FILE.fingerprint.json).')
    fingerprint.add_argument('--duration', type=float, help='Audio duration to fingerprint in seconds (default: 120).')
    fingerprint.add_argument('--overwrite', action='store_true', help='Replace an existing fingerprint bundle.')
    parser.set_defaults(func=_upload)
