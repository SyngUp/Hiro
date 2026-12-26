"""Readable summaries for queries with an explicit machine-output compatibility mode."""
from __future__ import annotations

from typing import Any
from .log import print_json, print_stdout, redact_text


def format_query_result(payload: Any, *, label: str) -> str:
    """Present query status, location and next steps without requiring JSON literacy."""
    lines = [label + ':']
    def render(value: Any, indent: str, depth: int = 0) -> None:
        if isinstance(value, dict):
            if not value:
                lines.append(indent + '(none)')
            for key, item in value.items():
                name = str(key).replace('_', ' ')
                if isinstance(item, (dict, list, tuple)):
                    lines.append(indent + name + ':')
                    if depth >= 4:
                        lines.append(indent + '  (additional details available with --json)')
                    else:
                        render(item, indent + '  ', depth + 1)
                else:
                    text = 'yes' if item is True else 'no' if item is False else 'not available' if item is None else str(item)
                    lines.append(indent + name + ': ' + ' '.join(text.splitlines()))
        elif isinstance(value, (list, tuple)):
            if not value:
                lines.append(indent + '(none)')
            for number, item in enumerate(value, 1):
                if isinstance(item, dict):
                    lines.append(indent + str(number) + '.')
                    render(item, indent + '  ', depth + 1)
                else:
                    lines.append(indent + '- ' + str(item))
        else:
            lines.append(indent + str(value))
    if isinstance(payload, dict):
        state = payload.get('valid', payload.get('ready', payload.get('ok')))
        if state is not None:
            lines.append('  Result: ' + ('ready' if state else 'needs attention'))
        if state is False and not payload.get('guidance'):
            lines.append('  Next: check the reasons below and the selected state/session path before retrying.')
    render(payload, '  ')
    return redact_text('\n'.join(lines))


def emit_query_output(args: Any, payload: Any) -> None:
    """Keep legacy query JSON unless the user explicitly selects readable output."""
    if getattr(args, '_query_human', False) or getattr(args, 'human', False):
        label = str(getattr(args, 'command', 'query'))
        child = getattr(args, label + '_command', None)
        if child:
            label += ' ' + str(child)
        print_stdout(format_query_result(payload, label=label))
    else:
        print_json(payload)