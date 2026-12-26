"""hiro - pure Python key acquisition and sample decryption toolkit."""

from __future__ import annotations

from importlib import metadata as _metadata
from pathlib import Path
import re


def _read_pyproject_version(pyproject_path: Path | None = None) -> str:
    target = pyproject_path or (Path(__file__).resolve().parent.parent / "pyproject.toml")
    if not target.is_file():
        return "0.0.0"
    text = target.read_text(encoding="utf-8")
    try:
        import tomllib
    except ImportError:
        match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
        return match.group(1) if match else "0.0.0"
    data = tomllib.loads(text)
    return str(data.get("project", {}).get("version") or "0.0.0")


def _source_project_version(dist_name: str, pyproject_path: Path | None) -> str:
    """Read an adjacent source project's version only when its package matches this module."""
    if dist_name != 'hiro':
        return ''
    module_path = Path(__file__).resolve()
    target = pyproject_path or (module_path.parent.parent / 'pyproject.toml')
    package_path = target.parent / 'hiro' / '__init__.py'
    try:
        if not package_path.is_file() or package_path.resolve() != module_path:
            return ''
        import tomllib
        project = tomllib.loads(target.read_text(encoding='utf-8-sig')).get('project', {})
    except (OSError, ValueError):
        return ''
    if not isinstance(project, dict) or project.get('name') != 'hiro':
        return ''
    version = project.get('version')
    return version.strip() if isinstance(version, str) else ''


def _resolve_version(dist_name: str = "hiro", *, pyproject_path: Path | None = None) -> str:
    source_version = _source_project_version(dist_name, pyproject_path)
    if source_version:
        return source_version
    try:
        return _metadata.version(dist_name)
    except _metadata.PackageNotFoundError:
        return _read_pyproject_version(pyproject_path)


__version__ = _resolve_version()

__all__ = ["__version__"]
