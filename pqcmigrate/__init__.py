"""AI-assisted post-quantum migration model: Discover, Score, Migrate, Govern."""

import glob as _glob
import os as _os
from pathlib import Path as _Path


def load_dotenv(path: str = ".env") -> None:
    """Load KEY=value lines from .env into the environment (existing variables win).

    Lets the app pick up ANTHROPIC_API_KEY on any OS without shell-specific commands.
    """
    p = _Path(path)
    if not p.is_file():
        return
    for line in p.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip().removeprefix("export ").strip(), v.strip().strip('"').strip("'")
        if k and v and k not in _os.environ:
            _os.environ[k] = v


def expand_globs(paths: list[str]) -> list[str]:
    """Expand wildcards ourselves: Windows PowerShell and cmd pass `*` through literally."""
    out = []
    for p in paths:
        out += sorted(_glob.glob(p)) if any(c in p for c in "*?[") else [p]
    return out
