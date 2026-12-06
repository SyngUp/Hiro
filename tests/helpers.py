import os
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent


def fixture(*parts: str) -> pathlib.Path | None:
    # Fixtures live outside the repo by design (session material is sensitive).
    base = os.environ.get('HIRO_FIXTURES')
    if not base:
        return None
    path = pathlib.Path(base).joinpath(*parts)
    return path if path.exists() else None
