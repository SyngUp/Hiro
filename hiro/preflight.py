"""Read-only checks for planned output files before starting media work."""
from __future__ import annotations

import os
from pathlib import Path
import stat


def inspect_output_target(target: Path, *, overwrite: bool = False) -> dict:
    """Describe current path conflicts without creating files or directories."""
    target = Path(target).expanduser()
    try:
        exists = target.exists() or target.is_symlink()
        if exists:
            if not target.is_symlink() and not target.is_file():
                return {'action': 'reject', 'ok': False, 'reason': 'target_is_not_file'}
            if not overwrite:
                return {'action': 'reject', 'ok': False, 'reason': 'target_exists_overwrite_disabled'}
        ancestor = target.parent
        while not ancestor.exists():
            if ancestor == ancestor.parent:
                return {'action': 'reject', 'ok': False, 'reason': 'no_existing_parent'}
            ancestor = ancestor.parent
        if not ancestor.is_dir():
            return {'action': 'reject', 'ok': False, 'reason': 'parent_is_not_directory'}
        mode = ancestor.stat().st_mode
        if not mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH) or not os.access(ancestor, os.W_OK | os.X_OK):
            return {'action': 'reject', 'ok': False, 'reason': 'parent_not_writable'}
        if target.exists() and not target.is_symlink() and not os.access(target, os.W_OK):
            return {'action': 'reject', 'ok': False, 'reason': 'target_not_writable'}
        return {'action': 'overwrite' if exists else 'create', 'ok': True,
                'reason': 'overwrite_requested' if exists else 'target_missing',
                'permissions': 'current_snapshot_only'}
    except (OSError, ValueError):
        return {'action': 'reject', 'ok': False, 'reason': 'path_not_accessible'}


def inspect_planned_outputs(summary: dict, *, overwrite: bool = False) -> int:
    """Check exposed output paths in a radio plan without resolving media."""
    items = summary.get('tracks') or [summary]
    failures = 0
    for item in items:
        target = item.get('planned_output')
        if target:
            result = inspect_output_target(Path(target), overwrite=overwrite)
            item['output_preflight'] = result
            item['ok'] = result['ok']
            failures += int(not result['ok'])
    summary['failed_count'] = int(summary.get('failed_count', 0)) + failures
    summary['ok'] = not summary['failed_count']
    return failures
