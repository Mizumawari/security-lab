"""Defensive Lab 02: Path boundary (realpath) and same-origin relative path checks.

No network I/O, no external credentials. Standard library only.
"""

from pathlib import Path
from urllib.parse import urlsplit
import os


def resolve_within(base_dir: str | os.PathLike[str], user_path: str) -> Path:
    """Resolve `user_path` under `base_dir`, rejecting traversal and symlink escapes.

    Uses `os.path.realpath` (not `abspath`) so symlinks pointing outside `base_dir`
    are rejected fail-closed.
    """
    if not isinstance(user_path, str) or not user_path.strip() or "\x00" in user_path:
        raise ValueError("invalid path")
    if os.path.isabs(user_path):
        raise ValueError("absolute path is not allowed")

    base = Path(os.path.realpath(base_dir))
    candidate = Path(os.path.realpath(base / user_path))
    try:
        candidate.relative_to(base)
    except ValueError as exc:
        raise ValueError("path escapes base directory") from exc
    if candidate == base:
        raise ValueError("path must point to a file under base directory")
    return candidate


def safe_same_origin_path(raw: str, default: str = "../state/") -> str:
    """Allow only same-origin relative paths (rejecting external URLs, //, schemes).

    Strips query strings and fragments so the returned base path cannot smuggle parameters.
    """
    if not isinstance(raw, str):
        return default
    text = raw.strip()
    if not text or text.startswith("//") or "\\" in text:
        return default
    parts = urlsplit(text)
    if parts.scheme or parts.netloc:
        return default
    path = parts.path
    if not path or "\x00" in path:
        return default
    return path if path.endswith("/") else path + "/"
