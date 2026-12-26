"""Cancellation summaries and durable per-item progress for batch operations."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile

from .batch_report import _safe_item
from .log import get_logger, redact_text


class RunCancelled(KeyboardInterrupt):
    """A user cancellation carrying completed, interrupted and unstarted work."""

    def __init__(self, partial_summary: dict, cause: KeyboardInterrupt | None = None):
        super().__init__('Operation cancelled')
        self.partial_summary = partial_summary
        self.partial_summary['status'] = 'cancelled'
        self.cancel_notified = bool(getattr(cause, 'cancel_notified', False))
        notes = [redact_text(str(note)) for note in getattr(cause, '__notes__', ())]
        if notes:
            self.partial_summary.setdefault('recovery_notes', []).extend(notes)
            for note in notes:
                self.add_note(note)


def notify_cancel(error: KeyboardInterrupt) -> None:
    """Mark a cancellation as reported and print the notice once."""
    if not getattr(error, 'cancel_notified', False):
        print('Cancellation requested: stopping new work; finishing active items and saving partial results.', file=sys.stderr, flush=True)
        setattr(error, 'cancel_notified', True)


class ProgressJournal:
    """Append sanitized outcomes as soon as each item finishes."""

    def __init__(self, directory=None):
        self.directory = Path(directory or 'downloads') / '.hiro-reports'
        self.path = None

    def record(self, state: str, item: dict) -> None:
        """Append one sanitized item outcome to the progress journal."""
        try:
            if self.path is None:
                self.directory.mkdir(parents=True, exist_ok=True)
                descriptor, name = tempfile.mkstemp(prefix='progress-', suffix='.jsonl', dir=self.directory)
                os.close(descriptor)
                self.path = Path(name)
            with self.path.open('a', encoding='utf-8', newline='\n') as output:
                output.write(json.dumps({'state': state, 'item': _safe_item(item)}, ensure_ascii=True) + '\n')
                output.flush()
                os.fsync(output.fileno())
        except OSError as error:
            get_logger('progress').warning('Could not save item progress: {}', error)
